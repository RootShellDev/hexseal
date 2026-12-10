//! Password + keyfile → key-encryption-key derivation (Argon2id).

use std::fs::File;
use std::io::Read;
use std::path::Path;

use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha512};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Upper bounds accepted when *reading* a file, so a manipulated header
/// cannot be used to exhaust memory or CPU.
pub const MAX_M_KIB: u32 = 4 * 1024 * 1024; // 4 GiB
pub const MAX_T: u32 = 32;
pub const MAX_P: u32 = 16;
pub const MIN_M_KIB: u32 = 64 * 1024; // 64 MiB
pub const MIN_T: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfPreset {
    /// 256 MiB, 3 passes – about 0.5–1 s on a modern desktop CPU.
    Standard,
    /// 1 GiB, 4 passes.
    Strong,
    /// 2 GiB, 6 passes – for long-term archives.
    Paranoid,
}

impl KdfPreset {
    pub fn params(self) -> KdfParams {
        match self {
            KdfPreset::Standard => KdfParams { m_kib: 256 * 1024, t: 3, p: 4 },
            KdfPreset::Strong => KdfParams { m_kib: 1024 * 1024, t: 4, p: 4 },
            KdfPreset::Paranoid => KdfParams { m_kib: 2048 * 1024, t: 6, p: 4 },
        }
    }
}

impl KdfParams {
    pub fn validate(&self) -> Result<()> {
        if self.m_kib < MIN_M_KIB || self.m_kib > MAX_M_KIB {
            return Err(Error::Malformed("argon2 memory out of range"));
        }
        if self.t < MIN_T || self.t > MAX_T {
            return Err(Error::Malformed("argon2 passes out of range"));
        }
        if self.p == 0 || self.p > MAX_P {
            return Err(Error::Malformed("argon2 lanes out of range"));
        }
        Ok(())
    }
}

/// Hash every keyfile with SHA-512, sort the digests (order of selection
/// must not matter) and hash the result again. Only the first 64 MiB of a
/// keyfile are used so huge files remain practical.
pub fn keyfile_secret<P: AsRef<Path>>(paths: &[P]) -> Result<Option<Zeroizing<[u8; 64]>>> {
    if paths.is_empty() {
        return Ok(None);
    }
    const LIMIT: u64 = 64 * 1024 * 1024;
    let mut digests: Vec<[u8; 64]> = Vec::with_capacity(paths.len());
    for p in paths {
        let f = File::open(p.as_ref())?;
        let mut h = Sha512::new();
        let mut reader = f.take(LIMIT);
        let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        digests.push(h.finalize().into());
    }
    digests.sort_unstable();
    let mut h = Sha512::new();
    h.update(b"hexseal-v1-keyfiles");
    for d in &digests {
        h.update(d);
    }
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&h.finalize());
    Ok(Some(out))
}

/// Normalize to NFC so the same password typed on different systems
/// (precomposed vs. decomposed umlauts) derives the same key.
pub fn normalize_password(pw: &str) -> Zeroizing<String> {
    Zeroizing::new(pw.nfc().collect::<String>())
}

pub fn derive_kek(
    password: &str,
    keyfiles: Option<&[u8; 64]>,
    salt: &[u8; 32],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>> {
    params.validate()?;
    let pw = normalize_password(password);
    let p = Params::new(params.m_kib, params.t, params.p, Some(32)).map_err(|_| Error::Kdf)?;
    let argon = match keyfiles {
        Some(secret) => Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, p)
            .map_err(|_| Error::Kdf)?,
        None => Argon2::new(Algorithm::Argon2id, Version::V0x13, p),
    };
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(pw.as_bytes(), salt, out.as_mut())
        .map_err(|_| Error::Kdf)?;
    Ok(out)
}
