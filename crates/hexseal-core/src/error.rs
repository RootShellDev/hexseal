use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("not a HexSeal file")]
    NotHexSeal,
    #[error("unsupported format version {0}")]
    UnsupportedVersion(u8),
    #[error("malformed header: {0}")]
    Malformed(&'static str),
    #[error("wrong password, keyfile or key")]
    WrongCredentials,
    #[error("data was modified or is incomplete")]
    Tampered,
    #[error("operation cancelled")]
    Cancelled,
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("key derivation failed")]
    Kdf,
    #[error("encryption failure")]
    Crypto,
    #[error("write refused: volume is read-only or protects a hidden volume")]
    WriteProtected,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Stable machine-readable code for the UI layer.
    pub fn code(&self) -> &'static str {
        match self {
            Error::Io(_) => "io",
            Error::NotHexSeal => "not_hexseal",
            Error::UnsupportedVersion(_) => "unsupported_version",
            Error::Malformed(_) => "malformed",
            Error::WrongCredentials => "wrong_credentials",
            Error::Tampered => "tampered",
            Error::Cancelled => "cancelled",
            Error::Invalid(_) => "invalid",
            Error::Kdf => "kdf",
            Error::Crypto => "crypto",
            Error::WriteProtected => "write_protected",
        }
    }
}
