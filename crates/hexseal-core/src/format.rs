//! `.hxs` container header.
//!
//! ```text
//! magic        8   "HEXSEAL" 0x01
//! suite        1   1 = XChaCha20-Poly1305, 2 = cascade AES-256-GCM → XChaCha20-Poly1305
//! chunk_size   4   u32 LE, plaintext bytes per chunk
//! file_id     32   random, HKDF salt for payload keys
//! slot_count   1   1..=32
//! slots        …   key slots, each wraps the 256-bit file key
//! ```
//! Every payload chunk authenticates SHA-512(header) as associated data, so
//! any change to the header (including slots) makes decryption fail.

use std::io::Read;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::kdf::KdfParams;
use crate::keys::{MLKEM_CT_LEN};

pub const MAGIC: &[u8; 7] = b"HEXSEAL";
pub const VERSION: u8 = 1;
pub const MAX_SLOTS: usize = 32;
pub const MIN_CHUNK: u32 = 64 * 1024;
pub const MAX_CHUNK: u32 = 16 * 1024 * 1024;
pub const DEFAULT_CHUNK: u32 = 1024 * 1024;
const WRAPPED_LEN: usize = 32 + 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    XChaCha20Poly1305 = 1,
    CascadeAesXChaCha = 2,
}

impl Suite {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Suite::XChaCha20Poly1305),
            2 => Ok(Suite::CascadeAesXChaCha),
            _ => Err(Error::Malformed("unknown cipher suite")),
        }
    }
    pub fn overhead(self) -> usize {
        match self {
            Suite::XChaCha20Poly1305 => 16,
            Suite::CascadeAesXChaCha => 32,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Suite::XChaCha20Poly1305 => "XChaCha20-Poly1305",
            Suite::CascadeAesXChaCha => "AES-256-GCM + XChaCha20-Poly1305",
        }
    }
}

#[derive(Debug, Clone)]
pub enum Slot {
    Password {
        params: KdfParams,
        uses_keyfiles: bool,
        salt: [u8; 32],
        nonce: [u8; 24],
        wrapped: [u8; WRAPPED_LEN],
    },
    Recipient {
        x_ephemeral: [u8; 32],
        mlkem_ct: Vec<u8>,
        nonce: [u8; 24],
        wrapped: [u8; WRAPPED_LEN],
    },
}

#[derive(Debug, Clone)]
pub struct Header {
    pub suite: Suite,
    pub chunk_size: u32,
    pub file_id: [u8; 32],
    pub slots: Vec<Slot>,
}

/// Associated data used when wrapping the file key into a slot. Binds the
/// slot to this file and its type.
fn slot_aad(suite: Suite, chunk: u32, file_id: &[u8; 32], kind: u8) -> Vec<u8> {
    let mut v = Vec::with_capacity(64);
    v.extend_from_slice(b"hexseal-v1-slot");
    v.push(suite as u8);
    v.extend_from_slice(&chunk.to_le_bytes());
    v.extend_from_slice(file_id);
    v.push(kind);
    v
}

impl Header {
    pub fn new(suite: Suite, chunk_size: u32) -> Result<Self> {
        if !(MIN_CHUNK..=MAX_CHUNK).contains(&chunk_size) {
            return Err(Error::Invalid("chunk size".into()));
        }
        let mut file_id = [0u8; 32];
        OsRng.fill_bytes(&mut file_id);
        Ok(Self { suite, chunk_size, file_id, slots: Vec::new() })
    }

    pub fn wrap(&self, kek: &[u8; 32], kind: u8, file_key: &[u8; 32]) -> Result<([u8; 24], [u8; WRAPPED_LEN])> {
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let aad = slot_aad(self.suite, self.chunk_size, &self.file_id, kind);
        let ct = XChaCha20Poly1305::new(kek.into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: file_key, aad: &aad })
            .map_err(|_| Error::Crypto)?;
        let mut w = [0u8; WRAPPED_LEN];
        w.copy_from_slice(&ct);
        Ok((nonce, w))
    }

    pub fn unwrap(&self, kek: &[u8; 32], kind: u8, nonce: &[u8; 24], wrapped: &[u8; WRAPPED_LEN]) -> Option<Zeroizing<[u8; 32]>> {
        let aad = slot_aad(self.suite, self.chunk_size, &self.file_id, kind);
        let pt = XChaCha20Poly1305::new(kek.into())
            .decrypt(XNonce::from_slice(nonce), Payload { msg: wrapped, aad: &aad })
            .ok()?;
        let pt = Zeroizing::new(pt);
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&pt);
        Some(k)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.slots.is_empty() || self.slots.len() > MAX_SLOTS {
            return Err(Error::Invalid("1 to 32 key slots required".into()));
        }
        let mut v = Vec::with_capacity(256);
        v.extend_from_slice(MAGIC);
        v.push(VERSION);
        v.push(self.suite as u8);
        v.extend_from_slice(&self.chunk_size.to_le_bytes());
        v.extend_from_slice(&self.file_id);
        v.push(self.slots.len() as u8);
        for s in &self.slots {
            match s {
                Slot::Password { params, uses_keyfiles, salt, nonce, wrapped } => {
                    v.push(1);
                    v.push(1); // KDF id: Argon2id v1.3
                    v.extend_from_slice(&params.m_kib.to_le_bytes());
                    v.extend_from_slice(&params.t.to_le_bytes());
                    v.extend_from_slice(&params.p.to_le_bytes());
                    v.push(*uses_keyfiles as u8);
                    v.extend_from_slice(salt);
                    v.extend_from_slice(nonce);
                    v.extend_from_slice(wrapped);
                }
                Slot::Recipient { x_ephemeral, mlkem_ct, nonce, wrapped } => {
                    v.push(2);
                    v.extend_from_slice(x_ephemeral);
                    v.extend_from_slice(mlkem_ct);
                    v.extend_from_slice(nonce);
                    v.extend_from_slice(wrapped);
                }
            }
        }
        Ok(v)
    }

    /// Parse a header from a reader. Returns the header and its raw bytes
    /// (needed for the authenticated header hash).
    pub fn read_from<R: Read>(r: &mut R) -> Result<(Self, Vec<u8>)> {
        let mut raw = Vec::with_capacity(256);
        let mut take = |n: usize, raw: &mut Vec<u8>| -> Result<Vec<u8>> {
            let mut b = vec![0u8; n];
            r.read_exact(&mut b).map_err(|e| match e.kind() {
                std::io::ErrorKind::UnexpectedEof => Error::NotHexSeal,
                _ => Error::Io(e),
            })?;
            raw.extend_from_slice(&b);
            Ok(b)
        };
        let m = take(8, &mut raw)?;
        if &m[..7] != MAGIC {
            return Err(Error::NotHexSeal);
        }
        if m[7] != VERSION {
            return Err(Error::UnsupportedVersion(m[7]));
        }
        let suite = Suite::from_u8(take(1, &mut raw)?[0])?;
        let chunk_size = u32::from_le_bytes(take(4, &mut raw)?.try_into().unwrap());
        if !(MIN_CHUNK..=MAX_CHUNK).contains(&chunk_size) {
            return Err(Error::Malformed("chunk size"));
        }
        let file_id: [u8; 32] = take(32, &mut raw)?.try_into().unwrap();
        let count = take(1, &mut raw)?[0] as usize;
        if count == 0 || count > MAX_SLOTS {
            return Err(Error::Malformed("slot count"));
        }
        let mut slots = Vec::with_capacity(count);
        for _ in 0..count {
            match take(1, &mut raw)?[0] {
                1 => {
                    if take(1, &mut raw)?[0] != 1 {
                        return Err(Error::Malformed("unknown KDF"));
                    }
                    let b = take(12, &mut raw)?;
                    let u = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
                    let params = KdfParams { m_kib: u(0), t: u(4), p: u(8) };
                    params.validate()?;
                    let kf = take(1, &mut raw)?[0];
                    if kf > 1 {
                        return Err(Error::Malformed("keyfile flag"));
                    }
                    slots.push(Slot::Password {
                        params,
                        uses_keyfiles: kf == 1,
                        salt: take(32, &mut raw)?.try_into().unwrap(),
                        nonce: take(24, &mut raw)?.try_into().unwrap(),
                        wrapped: take(WRAPPED_LEN, &mut raw)?.try_into().unwrap(),
                    });
                }
                2 => slots.push(Slot::Recipient {
                    x_ephemeral: take(32, &mut raw)?.try_into().unwrap(),
                    mlkem_ct: take(MLKEM_CT_LEN, &mut raw)?,
                    nonce: take(24, &mut raw)?.try_into().unwrap(),
                    wrapped: take(WRAPPED_LEN, &mut raw)?.try_into().unwrap(),
                }),
                _ => return Err(Error::Malformed("unknown slot type")),
            }
        }
        Ok((Self { suite, chunk_size, file_id, slots }, raw))
    }
}

pub fn header_hash(raw: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(b"hexseal-v1-header");
    h.update(raw);
    h.finalize().into()
}
