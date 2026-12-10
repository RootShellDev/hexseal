//! Overwrite-then-delete for original files after encryption.
//!
//! On SSDs, USB sticks and copy-on-write file systems the controller may keep
//! old blocks, so overwriting is best effort there. The UI says so; full
//! protection on such drives comes from never storing plaintext at all.

use std::fs::{self, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use rand_core::{OsRng, RngCore};

use crate::error::{Error, Result};

fn shred_file(path: &Path, passes: u8, cancel: &AtomicBool) -> Result<()> {
    let len = fs::metadata(path)?.len();
    {
        let mut f = OpenOptions::new().write(true).open(path)?;
        let mut buf = vec![0u8; 1024 * 1024];
        for _ in 0..passes.max(1) {
            f.seek(SeekFrom::Start(0))?;
            let mut left = len;
            while left > 0 {
                if cancel.load(Ordering::Relaxed) {
                    return Err(Error::Cancelled);
                }
                let n = left.min(buf.len() as u64) as usize;
                OsRng.fill_bytes(&mut buf[..n]);
                f.write_all(&buf[..n])?;
                left -= n as u64;
            }
            f.sync_all()?;
        }
        f.set_len(0)?;
        f.sync_all()?;
    }
    // Rename to a random name so the original name does not linger in the
    // directory entry, then delete.
    let mut b = [0u8; 12];
    OsRng.fill_bytes(&mut b);
    let rnd: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let target = path.parent().map(|p| p.join(&rnd)).unwrap_or_else(|| PathBuf::from(&rnd));
    let victim = if fs::rename(path, &target).is_ok() { target } else { path.to_path_buf() };
    fs::remove_file(victim)?;
    Ok(())
}

/// Securely remove a file or a folder tree. Symlinks are removed without
/// following them.
pub fn shred_path(path: &Path, passes: u8, cancel: &AtomicBool) -> Result<()> {
    let md = fs::symlink_metadata(path)?;
    if md.file_type().is_symlink() {
        return fs::remove_file(path).or_else(|_| fs::remove_dir(path)).map_err(Error::Io);
    }
    if md.is_dir() {
        for e in fs::read_dir(path)? {
            shred_path(&e?.path(), passes, cancel)?;
        }
        fs::remove_dir(path).map_err(Error::Io)
    } else {
        shred_file(path, passes, cancel)
    }
}

pub fn exists(path: &Path) -> io::Result<bool> {
    fs::symlink_metadata(path).map(|_| true).or_else(|e| {
        if e.kind() == io::ErrorKind::NotFound { Ok(false) } else { Err(e) }
    })
}
