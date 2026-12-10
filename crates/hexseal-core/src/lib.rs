//! HexSeal core: authenticated, post-quantum-ready file and folder encryption.
//!
//! * Payload: XChaCha20-Poly1305 (optionally cascaded with AES-256-GCM) in
//!   1 MiB authenticated chunks (STREAM construction).
//! * Passwords: Argon2id + optional keyfiles.
//! * Sharing: hybrid ML-KEM-1024 (FIPS 203) + X25519.
//!
//! See `docs/FORMAT.md` for the byte-level specification.

#![forbid(unsafe_code)]

pub mod error;
pub mod format;
pub mod kdf;
pub mod keys;
pub mod ops;
pub mod password;
pub mod shred;
pub mod stream;
pub mod volume;

pub use error::{Error, Result};
pub use format::Suite;
pub use kdf::{KdfParams, KdfPreset};
pub use keys::{Identity, PublicKey};
pub use ops::{
    DecryptOutcome, EncryptOptions, EncryptOutcome, FileInfo, Phase, Progress, Protector, Unlock, decrypt_file,
    encrypt_path, inspect,
};
