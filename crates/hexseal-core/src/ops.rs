//! High-level encrypt / decrypt operations on files and folders.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::UNIX_EPOCH;

use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::format::{self, Header, Slot, Suite};
use crate::kdf::{self, KdfParams};
use crate::keys::{self, Identity, PublicKey};
use crate::stream::{self, ChunkCipher, DecryptReader, EncryptWriter};

pub const EXTENSION: &str = "hxs";
const META_MAGIC: &[u8; 4] = b"HXM1";
const KIND_FILE: u8 = 1;
const KIND_DIR: u8 = 2;
const TAR_ROOT: &str = "d";
const IO_BUF: usize = 1024 * 1024;

pub enum Protector<'a> {
    Password { password: &'a str, keyfiles: &'a [PathBuf], params: KdfParams },
    Recipient(&'a PublicKey),
}

pub enum Unlock<'a> {
    Password { password: &'a str, keyfiles: &'a [PathBuf] },
    Identity(&'a Identity),
}

#[derive(Debug, Clone)]
pub struct EncryptOptions {
    pub suite: Suite,
    pub chunk_size: u32,
    /// Store the original name only inside the encrypted payload and give
    /// the output a random file name.
    pub hide_name: bool,
    /// Re-read and authenticate the written file before reporting success.
    pub verify: bool,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self { suite: Suite::XChaCha20Poly1305, chunk_size: format::DEFAULT_CHUNK, hide_name: false, verify: true }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    DerivingKey,
    Processing,
    Verifying,
}

pub trait Progress {
    fn phase(&self, _phase: Phase) {}
    fn bytes(&self, _done: u64, _total: u64) {}
}

pub struct NoProgress;
impl Progress for NoProgress {}

#[derive(Debug, Clone)]
pub struct EncryptOutcome {
    pub output: PathBuf,
    pub skipped_links: u32,
    pub plaintext_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct DecryptOutcome {
    pub output: PathBuf,
    pub is_dir: bool,
}

#[derive(Debug, Clone)]
pub struct FileInfo {
    pub suite: Suite,
    pub chunk_size: u32,
    pub password_slots: Vec<(KdfParams, bool)>,
    pub recipient_slots: usize,
}

// ---------------------------------------------------------------------------

fn check_cancel(c: &AtomicBool) -> io::Result<()> {
    if c.load(Ordering::Relaxed) {
        Err(io::Error::other(Error::Cancelled))
    } else {
        Ok(())
    }
}

struct Counting<'a, T> {
    inner: T,
    done: u64,
    total: u64,
    progress: &'a dyn Progress,
    cancel: &'a AtomicBool,
    last_report: u64,
}

impl<'a, T> Counting<'a, T> {
    fn new(inner: T, total: u64, progress: &'a dyn Progress, cancel: &'a AtomicBool) -> Self {
        Self { inner, done: 0, total, progress, cancel, last_report: 0 }
    }
    fn tick(&mut self, n: usize) -> io::Result<()> {
        self.done += n as u64;
        if self.done - self.last_report >= 512 * 1024 || n == 0 {
            self.last_report = self.done;
            self.progress.bytes(self.done.min(self.total), self.total);
            check_cancel(self.cancel)?;
        }
        Ok(())
    }
}

impl<T: Read> Read for Counting<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.tick(n)?;
        Ok(n)
    }
}

impl<T: Write> Write for Counting<'_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.tick(n)?;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Temp file that is removed unless `keep` is called.
struct TempGuard {
    path: PathBuf,
    is_dir: bool,
    armed: bool,
}

impl TempGuard {
    fn keep(mut self) -> PathBuf {
        self.armed = false;
        self.path.clone()
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = if self.is_dir { fs::remove_dir_all(&self.path) } else { fs::remove_file(&self.path) };
        }
    }
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    OsRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Returns `dir/name`, or `dir/name (2)`, `(3)` … if it already exists.
pub fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let candidate = dir.join(name);
    if !candidate.exists() {
        return candidate;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    for i in 2..10_000 {
        let p = dir.join(format!("{stem} ({i}){ext}"));
        if !p.exists() {
            return p;
        }
    }
    dir.join(format!("{stem}-{}{ext}", random_hex(4)))
}

/// Make a name from an (untrusted) decrypted header safe for every OS.
pub fn sanitize_name(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let mut s: String = base
        .chars()
        .map(|c| if c.is_control() || "<>:\"/\\|?*".contains(c) { '_' } else { c })
        .collect();
    while s.ends_with('.') || s.ends_with(' ') {
        s.pop();
    }
    if s.is_empty() || s == "." || s == ".." {
        return "decrypted".to_string();
    }
    let upper = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1",
        "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&upper.as_str()) {
        s.insert(0, '_');
    }
    s.chars().take(240).collect()
}

fn mtime_secs(md: &fs::Metadata) -> i64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn write_meta<W: Write>(w: &mut W, kind: u8, name: &str, mtime: i64, size: u64) -> io::Result<()> {
    let n = name.as_bytes();
    let n = &n[..n.len().min(u16::MAX as usize)];
    w.write_all(META_MAGIC)?;
    w.write_all(&[kind])?;
    w.write_all(&(n.len() as u16).to_le_bytes())?;
    w.write_all(n)?;
    w.write_all(&mtime.to_le_bytes())?;
    w.write_all(&size.to_le_bytes())
}

struct Meta {
    kind: u8,
    name: String,
    mtime: i64,
}

fn read_meta<R: Read>(r: &mut R) -> io::Result<Meta> {
    let mut m = [0u8; 7];
    r.read_exact(&mut m)?;
    if &m[..4] != META_MAGIC || !(m[4] == KIND_FILE || m[4] == KIND_DIR) {
        return Err(io::Error::other(Error::Malformed("payload metadata")));
    }
    let len = u16::from_le_bytes([m[5], m[6]]) as usize;
    let mut name = vec![0u8; len];
    r.read_exact(&mut name)?;
    let mut rest = [0u8; 16];
    r.read_exact(&mut rest)?;
    Ok(Meta {
        kind: m[4],
        name: String::from_utf8_lossy(&name).into_owned(),
        mtime: i64::from_le_bytes(rest[..8].try_into().unwrap()),
    })
}

/// Collect a directory tree without following symlinks / junctions.
fn walk(root: &Path) -> io::Result<(Vec<(PathBuf, bool, u64)>, u32)> {
    let mut out = Vec::new();
    let mut skipped = 0u32;
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(root.join(&rel))?.collect::<io::Result<_>>()?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let md = fs::symlink_metadata(e.path())?;
            let r = rel.join(e.file_name());
            if md.file_type().is_symlink() || is_reparse_point(&md) {
                skipped += 1;
            } else if md.is_dir() {
                out.push((r.clone(), true, 0));
                stack.push(r);
            } else if md.is_file() {
                out.push((r, false, md.len()));
            } else {
                skipped += 1;
            }
        }
    }
    Ok((out, skipped))
}

#[cfg(windows)]
fn is_reparse_point(md: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    md.file_attributes() & 0x400 != 0
}
#[cfg(not(windows))]
fn is_reparse_point(_md: &fs::Metadata) -> bool {
    false
}

fn build_header(protectors: &[Protector], opts: &EncryptOptions, file_key: &[u8; 32], progress: &dyn Progress) -> Result<Header> {
    if protectors.is_empty() {
        return Err(Error::Invalid("no password or recipient given".into()));
    }
    let mut header = Header::new(opts.suite, opts.chunk_size)?;
    for p in protectors {
        match p {
            Protector::Password { password, keyfiles, params } => {
                if password.is_empty() && keyfiles.is_empty() {
                    return Err(Error::Invalid("empty password".into()));
                }
                params.validate()?;
                progress.phase(Phase::DerivingKey);
                let kf = kdf::keyfile_secret(keyfiles)?;
                let mut salt = [0u8; 32];
                OsRng.fill_bytes(&mut salt);
                let kek = kdf::derive_kek(password, kf.as_deref(), &salt, *params)?;
                let (nonce, wrapped) = header.wrap(&kek, 1, file_key)?;
                header.slots.push(Slot::Password { params: *params, uses_keyfiles: kf.is_some(), salt, nonce, wrapped });
            }
            Protector::Recipient(pk) => {
                let enc = keys::encapsulate(pk)?;
                let (nonce, wrapped) = header.wrap(&enc.shared, 2, file_key)?;
                header.slots.push(Slot::Recipient { x_ephemeral: enc.x_ephemeral, mlkem_ct: enc.mlkem_ct, nonce, wrapped });
            }
        }
    }
    Ok(header)
}

/// Encrypt a file or folder into `out_dir`. Returns the created `.hxs` path.
pub fn encrypt_path(
    input: &Path,
    out_dir: &Path,
    protectors: &[Protector],
    opts: &EncryptOptions,
    progress: &dyn Progress,
    cancel: &AtomicBool,
) -> Result<EncryptOutcome> {
    let md = fs::metadata(input)?;
    let name = input
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::Invalid("unsupported file name".into()))?
        .to_string();

    let mut file_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(file_key.as_mut());
    let header = build_header(protectors, opts, &file_key, progress)?;
    let raw = header.to_bytes()?;
    let cipher = ChunkCipher::new(header.suite, &file_key, &header.file_id, format::header_hash(&raw));

    fs::create_dir_all(out_dir)?;
    let tmp_path = out_dir.join(format!(".hexseal-{}.tmp", random_hex(8)));
    let tmp_file = OpenOptions::new().write(true).create_new(true).open(&tmp_path)?;
    let guard = TempGuard { path: tmp_path.clone(), is_dir: false, armed: true };
    let mut bw = BufWriter::with_capacity(IO_BUF, tmp_file);
    bw.write_all(&raw)?;

    progress.phase(Phase::Processing);
    let mut enc = EncryptWriter::new(bw, cipher, opts.chunk_size);
    let mut skipped = 0;
    let mut plain_total = 0u64;
    let run = (|| -> io::Result<()> {
        if md.is_dir() {
            let (entries, sk) = walk(input)?;
            skipped = sk;
            let total: u64 = entries.iter().map(|e| e.2).sum();
            plain_total = total;
            write_meta(&mut enc, KIND_DIR, &name, mtime_secs(&md), total)?;
            let counting = Counting::new(&mut enc, total, progress, cancel);
            let mut tar = tar::Builder::new(counting);
            tar.follow_symlinks(false);
            tar.append_dir(TAR_ROOT, input)?;
            for (rel, is_dir, _) in &entries {
                let src = input.join(rel);
                let dst = Path::new(TAR_ROOT).join(rel);
                if *is_dir {
                    tar.append_dir(&dst, &src)?;
                } else {
                    let mut f = File::open(&src)?;
                    tar.append_file(&dst, &mut f)?;
                }
            }
            tar.finish()?;
            let mut c = tar.into_inner()?;
            c.tick(0)?;
        } else if md.is_file() {
            plain_total = md.len();
            write_meta(&mut enc, KIND_FILE, &name, mtime_secs(&md), md.len())?;
            let f = File::open(input)?;
            let mut src = Counting::new(BufReader::with_capacity(IO_BUF, f), md.len(), progress, cancel);
            io::copy(&mut src, &mut enc)?;
            src.tick(0)?;
        } else {
            return Err(io::Error::other(Error::Invalid("not a file or folder".into())));
        }
        Ok(())
    })();
    run.map_err(stream::unwrap_io)?;
    let bw = enc.finish().map_err(stream::unwrap_io)?;
    let file = bw.into_inner().map_err(|e| Error::Io(e.into_error()))?;
    file.sync_all()?;
    drop(file);

    if opts.verify {
        progress.phase(Phase::Verifying);
        verify_with_key(&tmp_path, &file_key, progress, cancel)?;
    }

    let out_name = if opts.hide_name { format!("{}.{EXTENSION}", random_hex(12)) } else { format!("{name}.{EXTENSION}") };
    let final_path = unique_path(out_dir, &out_name);
    fs::rename(&tmp_path, &final_path)?;
    guard.keep();
    Ok(EncryptOutcome { output: final_path, skipped_links: skipped, plaintext_bytes: plain_total })
}

fn open_container(path: &Path) -> Result<(BufReader<File>, Header, Vec<u8>, u64)> {
    let f = File::open(path)?;
    let len = f.metadata()?.len();
    let mut r = BufReader::with_capacity(IO_BUF, f);
    let (h, raw) = Header::read_from(&mut r)?;
    Ok((r, h, raw, len))
}

fn verify_with_key(path: &Path, key: &[u8; 32], progress: &dyn Progress, cancel: &AtomicBool) -> Result<()> {
    let (r, h, raw, len) = open_container(path)?;
    let cipher = ChunkCipher::new(h.suite, key, &h.file_id, format::header_hash(&raw));
    let mut dr = Counting::new(DecryptReader::new(r, cipher, h.chunk_size), len, progress, cancel);
    io::copy(&mut dr, &mut io::sink()).map_err(stream::unwrap_io)?;
    Ok(())
}

/// Read only the public header (no secrets needed).
pub fn inspect(path: &Path) -> Result<FileInfo> {
    let (_, h, _, _) = open_container(path)?;
    let mut info = FileInfo { suite: h.suite, chunk_size: h.chunk_size, password_slots: vec![], recipient_slots: 0 };
    for s in &h.slots {
        match s {
            Slot::Password { params, uses_keyfiles, .. } => info.password_slots.push((*params, *uses_keyfiles)),
            Slot::Recipient { .. } => info.recipient_slots += 1,
        }
    }
    Ok(info)
}

fn recover_key(h: &Header, unlock: &Unlock, progress: &dyn Progress) -> Result<Zeroizing<[u8; 32]>> {
    match unlock {
        Unlock::Password { password, keyfiles } => {
            let kf = kdf::keyfile_secret(keyfiles)?;
            progress.phase(Phase::DerivingKey);
            for s in &h.slots {
                if let Slot::Password { params, uses_keyfiles, salt, nonce, wrapped } = s {
                    if *uses_keyfiles != kf.is_some() {
                        continue;
                    }
                    let kek = kdf::derive_kek(password, kf.as_deref(), salt, *params)?;
                    if let Some(k) = h.unwrap(&kek, 1, nonce, wrapped) {
                        return Ok(k);
                    }
                }
            }
        }
        Unlock::Identity(id) => {
            for s in &h.slots {
                if let Slot::Recipient { x_ephemeral, mlkem_ct, nonce, wrapped } = s {
                    let Ok(shared) = keys::decapsulate(id, x_ephemeral, mlkem_ct) else { continue };
                    if let Some(k) = h.unwrap(&shared, 2, nonce, wrapped) {
                        return Ok(k);
                    }
                }
            }
        }
    }
    Err(Error::WrongCredentials)
}

/// Decrypt a `.hxs` file into `out_dir`. Output appears only after the
/// complete file has been authenticated.
pub fn decrypt_file(
    input: &Path,
    out_dir: &Path,
    unlock: &Unlock,
    progress: &dyn Progress,
    cancel: &AtomicBool,
) -> Result<DecryptOutcome> {
    let (r, h, raw, len) = open_container(input)?;
    let key = recover_key(&h, unlock, progress)?;
    let cipher = ChunkCipher::new(h.suite, &key, &h.file_id, format::header_hash(&raw));
    drop(key);
    progress.phase(Phase::Processing);
    let mut dr = Counting::new(DecryptReader::new(r, cipher, h.chunk_size), len, progress, cancel);
    let meta = read_meta(&mut dr).map_err(stream::unwrap_io)?;
    let name = sanitize_name(&meta.name);
    fs::create_dir_all(out_dir)?;

    match meta.kind {
        KIND_FILE => {
            let tmp_path = out_dir.join(format!(".hexseal-{}.tmp", random_hex(8)));
            let f = OpenOptions::new().write(true).create_new(true).open(&tmp_path)?;
            let guard = TempGuard { path: tmp_path.clone(), is_dir: false, armed: true };
            let mut w = BufWriter::with_capacity(IO_BUF, f);
            io::copy(&mut dr, &mut w).map_err(stream::unwrap_io)?;
            if !dr.inner.is_done() {
                return Err(Error::Tampered);
            }
            let f = w.into_inner().map_err(|e| Error::Io(e.into_error()))?;
            if meta.mtime > 0 {
                let _ = f.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(meta.mtime as u64));
            }
            f.sync_all()?;
            drop(f);
            let final_path = unique_path(out_dir, &name);
            fs::rename(&tmp_path, &final_path)?;
            guard.keep();
            Ok(DecryptOutcome { output: final_path, is_dir: false })
        }
        _ => {
            let tmp_dir = out_dir.join(format!(".hexseal-{}.tmp", random_hex(8)));
            fs::create_dir(&tmp_dir)?;
            let guard = TempGuard { path: tmp_dir.clone(), is_dir: true, armed: true };
            {
                let mut ar = tar::Archive::new(&mut dr);
                ar.set_preserve_permissions(false);
                ar.set_unpack_xattrs(false);
                ar.set_overwrite(false);
                ar.set_preserve_mtime(true);
                for entry in ar.entries().map_err(stream::unwrap_io)? {
                    let mut entry = entry.map_err(stream::unwrap_io)?;
                    let et = entry.header().entry_type();
                    if !(et.is_file() || et.is_dir()) {
                        continue; // never materialize links or devices
                    }
                    entry.unpack_in(&tmp_dir).map_err(stream::unwrap_io)?;
                }
            }
            io::copy(&mut dr, &mut io::sink()).map_err(stream::unwrap_io)?;
            if !dr.inner.is_done() {
                return Err(Error::Tampered);
            }
            let root = tmp_dir.join(TAR_ROOT);
            if !root.is_dir() {
                return Err(Error::Malformed("folder archive"));
            }
            let final_path = unique_path(out_dir, &name);
            fs::rename(&root, &final_path)?;
            drop(guard); // removes the now-empty temp dir
            Ok(DecryptOutcome { output: final_path, is_dir: true })
        }
    }
}

/// Change password, keyfiles or recipients of an existing file without
/// changing the content. The original is replaced only after the new file
/// has been written and verified.
pub fn change_protection(
    input: &Path,
    unlock: &Unlock,
    new_protectors: &[Protector],
    progress: &dyn Progress,
    cancel: &AtomicBool,
) -> Result<PathBuf> {
    // The payload is bound to the header hash, so the payload must be
    // re-encrypted under the new header. Decrypt-stream → encrypt-stream,
    // never touching disk with plaintext.
    let (r, h, raw, len) = open_container(input)?;
    let key = recover_key(&h, unlock, progress)?;
    let cipher = ChunkCipher::new(h.suite, &key, &h.file_id, format::header_hash(&raw));
    let opts = EncryptOptions { suite: h.suite, chunk_size: h.chunk_size, hide_name: false, verify: true };
    let mut new_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(new_key.as_mut());
    let nh = build_header(new_protectors, &opts, &new_key, progress)?;
    let nraw = nh.to_bytes()?;
    let ncipher = ChunkCipher::new(nh.suite, &new_key, &nh.file_id, format::header_hash(&nraw));

    let dir = input.parent().unwrap_or(Path::new("."));
    let tmp_path = dir.join(format!(".hexseal-{}.tmp", random_hex(8)));
    let f = OpenOptions::new().write(true).create_new(true).open(&tmp_path)?;
    let guard = TempGuard { path: tmp_path.clone(), is_dir: false, armed: true };
    let mut bw = BufWriter::with_capacity(IO_BUF, f);
    bw.write_all(&nraw)?;
    progress.phase(Phase::Processing);
    let mut dr = Counting::new(DecryptReader::new(r, cipher, h.chunk_size), len, progress, cancel);
    let mut enc = EncryptWriter::new(bw, ncipher, nh.chunk_size);
    io::copy(&mut dr, &mut enc).map_err(stream::unwrap_io)?;
    if !dr.inner.is_done() {
        return Err(Error::Tampered);
    }
    let bw = enc.finish().map_err(stream::unwrap_io)?;
    let f = bw.into_inner().map_err(|e| Error::Io(e.into_error()))?;
    f.sync_all()?;
    drop(f);
    progress.phase(Phase::Verifying);
    verify_with_key(&tmp_path, &new_key, progress, cancel)?;
    drop(dr);
    fs::rename(&tmp_path, input)?;
    guard.keep();
    Ok(input.to_path_buf())
}
