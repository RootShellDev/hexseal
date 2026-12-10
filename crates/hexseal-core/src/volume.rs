//! Encrypted volumes ("Tresore") with optional hidden volume.
//!
//! Physical layout of a volume file or partition:
//!
//! ```text
//! 0        64 KiB    128 KiB                               end-128K  end-64K   end
//! [slot 0 ][ slot 1 ][ sector 0 | sector 1 | … | sector N ][ slot 2 ][ slot 3 ]
//!  outer    hidden                                          outer     hidden
//!  header   header                                          backup    backup
//! ```
//!
//! * Nothing in the file has a recognizable structure: every header slot is
//!   `salt ‖ nonce ‖ ciphertext ‖ random padding`, and every sector is
//!   `nonce ‖ ciphertext ‖ tag`. An unused hidden slot is pure randomness, so
//!   the existence of a hidden volume cannot be proven without its password.
//! * Each 4 KiB sector is sealed with XChaCha20-Poly1305 under a fresh random
//!   nonce on every write, with sector number and volume id authenticated.
//!   A hidden volume rejects any modified, swapped or moved sector.
//!   An outer volume must not reveal that a hidden volume exists, so reading
//!   a sector that fails authentication there (the hidden area looks exactly
//!   like that) returns unauthenticated decryption – random-looking bytes –
//!   instead of an error, as VeraCrypt does for every sector.
//!   (Replaying an older version of the *same* sector is never detected.)
//! * The hidden volume occupies the last sectors of the outer volume's data
//!   area. Mounting the outer volume with the hidden password as well enables
//!   protection: writes that would overwrite the hidden volume are refused.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use chacha20::XChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::kdf::{self, KdfParams};

pub const SECTOR: usize = 4096;
const NONCE: usize = 24;
const TAG: usize = 16;
pub const PHYS: usize = SECTOR + NONCE + TAG;
const SLOT: u64 = 64 * 1024;
const FRONT: u64 = 2 * SLOT;
const BACK: u64 = 2 * SLOT;
const HDR_PLAIN: usize = 256;
const HDR_MAGIC: &[u8; 4] = b"HXV1";
/// Smallest volume: 1 MiB of payload.
pub const MIN_SECTORS: u64 = 256;

/// Optional "personal iterations multiplier" like VeraCrypt's PIM. It is
/// never stored; it must be entered again when mounting.
pub fn volume_kdf(pim: u32) -> KdfParams {
    if pim == 0 {
        KdfParams { m_kib: 256 * 1024, t: 3, p: 4 }
    } else {
        let m = (64u64 * 1024 + pim as u64 * 32 * 1024).min(kdf::MAX_M_KIB as u64) as u32;
        KdfParams { m_kib: m, t: 3 + (pim / 16).min(20), p: 4 }
    }
}

#[derive(Clone, Copy)]
pub struct Credentials<'a> {
    pub password: &'a str,
    pub keyfiles: &'a [std::path::PathBuf],
    pub pim: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Outer,
    Hidden,
}

struct Header {
    volume_id: [u8; 16],
    data_start: u64,
    sectors: u64,
    master: Zeroizing<[u8; 32]>,
    created: u64,
}

impl Header {
    fn encode(&self) -> Zeroizing<[u8; HDR_PLAIN]> {
        let mut b = Zeroizing::new([0u8; HDR_PLAIN]);
        b[0..4].copy_from_slice(HDR_MAGIC);
        b[4..6].copy_from_slice(&1u16.to_le_bytes());
        b[8..24].copy_from_slice(&self.volume_id);
        b[24..32].copy_from_slice(&self.data_start.to_le_bytes());
        b[32..40].copy_from_slice(&self.sectors.to_le_bytes());
        b[40..72].copy_from_slice(self.master.as_ref());
        b[72..80].copy_from_slice(&self.created.to_le_bytes());
        b
    }

    fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != HDR_PLAIN || &b[0..4] != HDR_MAGIC || u16::from_le_bytes([b[4], b[5]]) != 1 {
            return None;
        }
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let mut master = Zeroizing::new([0u8; 32]);
        master.copy_from_slice(&b[40..72]);
        Some(Self {
            volume_id: b[8..24].try_into().unwrap(),
            data_start: u64_at(24),
            sectors: u64_at(32),
            master,
            created: u64_at(72),
        })
    }
}

// ------------------------------------------------------------- raw I/O ---

#[cfg(unix)]
fn read_at(f: &File, buf: &mut [u8], off: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    f.read_exact_at(buf, off)
}
#[cfg(unix)]
fn write_at(f: &File, buf: &[u8], off: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    f.write_all_at(buf, off)
}
#[cfg(windows)]
fn read_at(f: &File, mut buf: &mut [u8], mut off: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = f.seek_read(buf, off)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buf = &mut buf[n..];
        off += n as u64;
    }
    Ok(())
}
#[cfg(windows)]
fn write_at(f: &File, mut buf: &[u8], mut off: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = f.seek_write(buf, off)?;
        if n == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        buf = &buf[n..];
        off += n as u64;
    }
    Ok(())
}

fn slot_offset(total: u64, slot: u8) -> u64 {
    match slot {
        0 => 0,
        1 => SLOT,
        2 => total - BACK,
        _ => total - SLOT,
    }
}

/// Number of payload sectors that fit into a volume of `total` bytes.
pub fn capacity(total: u64) -> u64 {
    total.saturating_sub(FRONT + BACK) / PHYS as u64
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn slot_key(c: &Credentials, salt: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let kf = kdf::keyfile_secret(c.keyfiles)?;
    kdf::derive_kek(c.password, kf.as_deref(), salt, volume_kdf(c.pim))
}

fn write_header(f: &File, total: u64, slots: [u8; 2], h: &Header, c: &Credentials) -> Result<()> {
    if c.password.is_empty() && c.keyfiles.is_empty() {
        return Err(Error::Invalid("empty password".into()));
    }
    for slot in slots {
        let mut buf = vec![0u8; SLOT as usize];
        OsRng.fill_bytes(&mut buf);
        let salt: [u8; 32] = buf[..32].try_into().unwrap();
        let nonce: [u8; NONCE] = buf[32..56].try_into().unwrap();
        let key = slot_key(c, &salt)?;
        let mut body = h.encode().to_vec();
        XChaCha20Poly1305::new((&*key).into())
            .encrypt_in_place(XNonce::from_slice(&nonce), b"hexseal-volume-header", &mut body)
            .map_err(|_| Error::Crypto)?;
        buf[56..56 + body.len()].copy_from_slice(&body);
        body.zeroize();
        write_at(f, &buf, slot_offset(total, slot))?;
    }
    Ok(())
}

fn try_slot(f: &File, total: u64, slot: u8, c: &Credentials) -> Result<Option<Header>> {
    let mut buf = vec![0u8; 56 + HDR_PLAIN + TAG];
    read_at(f, &mut buf, slot_offset(total, slot))?;
    let salt: [u8; 32] = buf[..32].try_into().unwrap();
    let key = slot_key(c, &salt)?;
    let mut body = buf[56..].to_vec();
    let ok = XChaCha20Poly1305::new((&*key).into())
        .decrypt_in_place(XNonce::from_slice(&buf[32..56]), b"hexseal-volume-header", &mut body)
        .is_ok();
    let h = if ok { Header::decode(&body) } else { None };
    body.zeroize();
    Ok(h)
}

fn total_size(f: &File) -> Result<u64> {
    Ok(f.metadata()?.len())
}

// ---------------------------------------------------------------- volume ---

/// An opened (decrypted view of a) volume. Sector I/O is thread-safe.
pub struct Volume {
    file: File,
    cipher: XChaCha20Poly1305,
    master: Zeroizing<[u8; 32]>,
    volume_id: [u8; 16],
    data_start: u64,
    sectors: u64,
    /// Writes at or beyond this sector are refused (hidden-volume protection).
    write_limit: u64,
    pub kind: Kind,
    read_only: bool,
}

pub struct CreateOptions<'a> {
    pub size: u64,
    pub outer: Credentials<'a>,
    /// Size in bytes and credentials of an optional hidden volume.
    pub hidden: Option<(u64, Credentials<'a>)>,
}

pub trait InitProgress {
    fn progress(&self, _done: u64, _total: u64) {}
}
impl InitProgress for () {}

impl Volume {
    /// Create a new volume file. Every sector is initialised with encrypted
    /// zeros, so used and free space are indistinguishable.
    pub fn create(path: &Path, o: &CreateOptions, progress: &dyn InitProgress, cancel: &AtomicBool) -> Result<()> {
        let sectors = capacity(o.size);
        if sectors < MIN_SECTORS {
            return Err(Error::Invalid("volume too small".into()));
        }
        let hidden_sectors = match &o.hidden {
            Some((sz, _)) => {
                let hs = sz / SECTOR as u64;
                if hs < MIN_SECTORS || hs + MIN_SECTORS > sectors {
                    return Err(Error::Invalid("hidden volume size out of range".into()));
                }
                hs
            }
            None => 0,
        };
        let total = FRONT + sectors * PHYS as u64 + BACK;
        let file = OpenOptions::new().read(true).write(true).create_new(true).open(path)?;
        let res = (|| -> Result<()> {
            file.set_len(total)?;
            // Random bytes in all four slots first; real headers overwrite theirs.
            let mut rnd = vec![0u8; SLOT as usize];
            for s in 0..4u8 {
                OsRng.fill_bytes(&mut rnd);
                write_at(&file, &rnd, slot_offset(total, s))?;
            }
            let mk = |count: u64, start: u64| {
                let mut h = Header { volume_id: [0; 16], data_start: start, sectors: count, master: Zeroizing::new([0; 32]), created: now() };
                OsRng.fill_bytes(&mut h.volume_id);
                OsRng.fill_bytes(h.master.as_mut());
                h
            };
            let outer = mk(sectors, FRONT);
            write_header(&file, total, [0, 2], &outer, &o.outer)?;
            let outer_vol = Self::from_header(file.try_clone()?, &outer, Kind::Outer, sectors);
            let hidden = if let Some((_, hc)) = &o.hidden {
                let start = FRONT + (sectors - hidden_sectors) * PHYS as u64;
                let h = mk(hidden_sectors, start);
                write_header(&file, total, [1, 3], &h, hc)?;
                Some(Self::from_header(file.try_clone()?, &h, Kind::Hidden, hidden_sectors))
            } else {
                None
            };
            let outer_part = sectors - hidden_sectors;
            const BATCH: u64 = 256; // 1 MiB of payload per write
            let zeros = vec![0u8; SECTOR * BATCH as usize];
            let mut done = 0u64;
            let mut idx = 0u64;
            while idx < outer_part {
                let n = BATCH.min(outer_part - idx);
                outer_vol.write_sectors(idx, &zeros[..(n as usize) * SECTOR])?;
                idx += n;
                done += n;
                progress.progress(done, sectors);
                if cancel.load(Ordering::Relaxed) {
                    return Err(Error::Cancelled);
                }
            }
            if let Some(hv) = &hidden {
                let mut i = 0u64;
                while i < hidden_sectors {
                    let n = BATCH.min(hidden_sectors - i);
                    hv.write_sectors(i, &zeros[..(n as usize) * SECTOR])?;
                    i += n;
                    done += n;
                    progress.progress(done, sectors);
                    if cancel.load(Ordering::Relaxed) {
                        return Err(Error::Cancelled);
                    }
                }
            }
            file.sync_all()?;
            Ok(())
        })();
        if res.is_err() {
            drop(file);
            let _ = std::fs::remove_file(path);
        }
        res
    }

    fn from_header(file: File, h: &Header, kind: Kind, write_limit: u64) -> Self {
        Self {
            file,
            cipher: XChaCha20Poly1305::new((&*h.master).into()),
            master: h.master.clone(),
            volume_id: h.volume_id,
            data_start: h.data_start,
            sectors: h.sectors,
            write_limit,
            kind,
            read_only: false,
        }
    }

    /// Open a volume. The password decides whether the outer or the hidden
    /// volume is opened. Passing `protect` (the hidden volume's credentials)
    /// while opening the outer volume blocks writes into the hidden area.
    pub fn open(path: &Path, c: &Credentials, protect: Option<&Credentials>, read_only: bool) -> Result<Self> {
        let file = OpenOptions::new().read(true).write(!read_only).open(path)?;
        let total = total_size(&file)?;
        if total < FRONT + BACK + MIN_SECTORS * PHYS as u64 {
            return Err(Error::WrongCredentials);
        }
        let max_sectors = capacity(total);
        for (slot, kind) in [(0u8, Kind::Outer), (1, Kind::Hidden), (2, Kind::Outer), (3, Kind::Hidden)] {
            if let Some(h) = try_slot(&file, total, slot, c)? {
                let end = h.data_start.checked_add(h.sectors.checked_mul(PHYS as u64).ok_or(Error::Tampered)?).ok_or(Error::Tampered)?;
                if h.sectors > max_sectors || h.data_start < FRONT || end > total - BACK {
                    return Err(Error::Tampered);
                }
                let mut limit = h.sectors;
                if kind == Kind::Outer
                    && let Some(pc) = protect {
                        let hidden = match try_slot(&file, total, 1, pc)? {
                            Some(x) => Some(x),
                            None => try_slot(&file, total, 3, pc)?,
                        }
                        .ok_or(Error::WrongCredentials)?;
                        limit = (hidden.data_start - h.data_start) / PHYS as u64;
                    }
                let mut v = Self::from_header(file, &h, kind, limit);
                v.read_only = read_only;
                return Ok(v);
            }
        }
        Err(Error::WrongCredentials)
    }

    pub fn sector_count(&self) -> u64 {
        self.sectors
    }

    pub fn size_bytes(&self) -> u64 {
        self.sectors * SECTOR as u64
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn is_protected(&self) -> bool {
        self.write_limit < self.sectors
    }

    fn aad(&self, idx: u64) -> [u8; 24] {
        let mut a = [0u8; 24];
        a[..16].copy_from_slice(&self.volume_id);
        a[16..].copy_from_slice(&idx.to_le_bytes());
        a
    }

    fn phys(&self, idx: u64) -> u64 {
        self.data_start + idx * PHYS as u64
    }

    /// Read `buf.len() / 4096` sectors starting at `first`.
    pub fn read_sectors(&self, first: u64, buf: &mut [u8]) -> Result<()> {
        if !buf.len().is_multiple_of(SECTOR) {
            return Err(Error::Invalid("unaligned read".into()));
        }
        let n = (buf.len() / SECTOR) as u64;
        if first.checked_add(n).is_none_or(|e| e > self.sectors) {
            return Err(Error::Invalid("read beyond volume".into()));
        }
        let mut raw = Zeroizing::new(vec![0u8; n as usize * PHYS]);
        read_at(&self.file, &mut raw, self.phys(first))?;
        for i in 0..n as usize {
            let p = &mut raw[i * PHYS..(i + 1) * PHYS];
            let (nonce, rest) = p.split_at_mut(NONCE);
            let (ct, tag) = rest.split_at_mut(SECTOR);
            let backup = if self.kind == Kind::Outer { Some(Zeroizing::new(ct.to_vec())) } else { None };
            if self
                .cipher
                .decrypt_in_place_detached(XNonce::from_slice(nonce), &self.aad(first + i as u64), ct, (&*tag).into())
                .is_err()
            {
                match backup {
                    // Outer volume: behave like plain XTS-style encryption so the
                    // hidden area cannot be told apart from free space.
                    Some(orig) => {
                        ct.copy_from_slice(&orig);
                        let mut c = XChaCha20::new((&*self.master).into(), XNonce::from_slice(nonce));
                        c.seek(64u64);
                        c.apply_keystream(ct);
                    }
                    None => return Err(Error::Tampered),
                }
            }
            buf[i * SECTOR..(i + 1) * SECTOR].copy_from_slice(ct);
        }
        Ok(())
    }

    /// Write `data.len() / 4096` sectors starting at `first`.
    pub fn write_sectors(&self, first: u64, data: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::WriteProtected);
        }
        if !data.len().is_multiple_of(SECTOR) {
            return Err(Error::Invalid("unaligned write".into()));
        }
        let n = (data.len() / SECTOR) as u64;
        let end = first.checked_add(n).ok_or_else(|| Error::Invalid("overflow".into()))?;
        if end > self.sectors {
            return Err(Error::Invalid("write beyond volume".into()));
        }
        if end > self.write_limit {
            return Err(Error::WriteProtected);
        }
        let mut raw = Zeroizing::new(vec![0u8; n as usize * PHYS]);
        for i in 0..n as usize {
            let p = &mut raw[i * PHYS..(i + 1) * PHYS];
            let (nonce, rest) = p.split_at_mut(NONCE);
            let (ct, tag_out) = rest.split_at_mut(SECTOR);
            OsRng.fill_bytes(nonce);
            ct.copy_from_slice(&data[i * SECTOR..(i + 1) * SECTOR]);
            let tag = self
                .cipher
                .encrypt_in_place_detached(XNonce::from_slice(nonce), &self.aad(first + i as u64), ct)
                .map_err(|_| Error::Crypto)?;
            tag_out.copy_from_slice(&tag);
        }
        write_at(&self.file, &raw, self.phys(first))?;
        Ok(())
    }

    pub fn flush(&self) -> Result<()> {
        if !self.read_only {
            self.file.sync_data()?;
        }
        Ok(())
    }
}

/// Change the password, keyfiles or PIM of the volume that `old` opens.
/// Only that volume's two header copies are rewritten; the other volume
/// (outer or hidden) is untouched.
pub fn change_credentials(path: &Path, old: &Credentials, new: &Credentials) -> Result<Kind> {
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    let total = total_size(&file)?;
    for (slot, kind) in [(0u8, Kind::Outer), (1, Kind::Hidden), (2, Kind::Outer), (3, Kind::Hidden)] {
        if let Some(h) = try_slot(&file, total, slot, old)? {
            let slots = if kind == Kind::Outer { [0, 2] } else { [1, 3] };
            write_header(&file, total, slots, &h, new)?;
            file.sync_all()?;
            return Ok(kind);
        }
    }
    Err(Error::WrongCredentials)
}

/// Restore damaged primary headers from the backup copies at the end.
pub fn restore_headers(path: &Path, c: &Credentials) -> Result<Kind> {
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    let total = total_size(&file)?;
    for (slot, kind) in [(2u8, Kind::Outer), (3, Kind::Hidden)] {
        if let Some(h) = try_slot(&file, total, slot, c)? {
            write_header(&file, total, if kind == Kind::Outer { [0, 2] } else { [1, 3] }, &h, c)?;
            file.sync_all()?;
            return Ok(kind);
        }
    }
    Err(Error::WrongCredentials)
}
