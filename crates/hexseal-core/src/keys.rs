//! Hybrid post-quantum identities: ML-KEM-1024 (FIPS 203) + X25519.
//!
//! A file key is only exposed if *both* primitives are broken, so the
//! scheme stays secure against classical attackers even if a flaw in
//! ML-KEM is found, and against quantum attackers via ML-KEM.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use kem::{Decapsulate, Encapsulate};
use ml_kem::{B32, EncodedSizeUser, KemCore, MlKem1024};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::kdf::{self, KdfParams};

pub const MLKEM_EK_LEN: usize = 1568;
pub const MLKEM_CT_LEN: usize = 1568;
pub const X25519_LEN: usize = 32;
pub const PUBLIC_LEN: usize = MLKEM_EK_LEN + X25519_LEN;
const SEED_LEN: usize = 64 + 32; // ML-KEM d||z + X25519 secret

const PUB_BEGIN: &str = "-----BEGIN HEXSEAL PUBLIC KEY-----";
const PUB_END: &str = "-----END HEXSEAL PUBLIC KEY-----";
const ID_MAGIC: &[u8; 8] = b"HXSID\0\0\x01";

type DecapKey = <MlKem1024 as KemCore>::DecapsulationKey;
type EncapKey = <MlKem1024 as KemCore>::EncapsulationKey;

#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub label: String,
    bytes: Vec<u8>, // MLKEM_EK || X25519
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({}, {})", self.label, self.fingerprint())
    }
}

impl PublicKey {
    fn from_bytes(label: String, bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() != PUBLIC_LEN {
            return Err(Error::Malformed("public key length"));
        }
        Ok(Self { label, bytes })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn mlkem(&self) -> Result<EncapKey> {
        let arr = ml_kem::array::Array::try_from(&self.bytes[..MLKEM_EK_LEN])
            .map_err(|_| Error::Malformed("ml-kem key"))?;
        Ok(EncapKey::from_bytes(&arr))
    }

    fn x25519(&self) -> XPublic {
        let mut a = [0u8; 32];
        a.copy_from_slice(&self.bytes[MLKEM_EK_LEN..]);
        XPublic::from(a)
    }

    /// 128-bit fingerprint shown to users, e.g. `3F2A-91C0-…`.
    pub fn fingerprint(&self) -> String {
        let h = Sha512::digest(&self.bytes);
        h[..16]
            .chunks(2)
            .map(|c| format!("{:02X}{:02X}", c[0], c[1]))
            .collect::<Vec<_>>()
            .join("-")
    }

    pub fn to_armored(&self) -> String {
        let mut body = B64.encode(&self.bytes);
        let mut out = String::new();
        out.push_str(PUB_BEGIN);
        out.push('\n');
        out.push_str(&format!("Label: {}\n\n", self.label.replace(['\r', '\n'], " ")));
        while !body.is_empty() {
            let rest = body.split_off(body.len().min(64));
            out.push_str(&body);
            out.push('\n');
            body = rest;
        }
        out.push_str(PUB_END);
        out.push('\n');
        out
    }

    pub fn from_armored(text: &str) -> Result<Self> {
        let start = text.find(PUB_BEGIN).ok_or(Error::Malformed("public key armor"))?;
        let end = text.find(PUB_END).ok_or(Error::Malformed("public key armor"))?;
        if end <= start {
            return Err(Error::Malformed("public key armor"));
        }
        let inner = &text[start + PUB_BEGIN.len()..end];
        let mut label = String::new();
        let mut b64 = String::new();
        for line in inner.lines() {
            let line = line.trim();
            if let Some(l) = line.strip_prefix("Label:") {
                label = l.trim().chars().take(128).collect();
            } else if !line.is_empty() {
                b64.push_str(line);
            }
        }
        let bytes = B64.decode(b64.as_bytes()).map_err(|_| Error::Malformed("public key base64"))?;
        Self::from_bytes(label, bytes)
    }
}

/// Secret half of an identity. Seeds are wiped from memory on drop.
pub struct Identity {
    pub label: String,
    seed: Zeroizing<[u8; SEED_LEN]>,
    public: PublicKey,
}

impl Identity {
    pub fn generate(label: &str) -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        OsRng.fill_bytes(seed.as_mut());
        Self::from_seed(label.to_string(), seed)
    }

    fn from_seed(label: String, seed: Zeroizing<[u8; SEED_LEN]>) -> Self {
        let (_, ek) = Self::mlkem_pair(&seed);
        let x = StaticSecret::from(Self::x_bytes(&seed));
        let mut bytes = Vec::with_capacity(PUBLIC_LEN);
        bytes.extend_from_slice(&ek.as_bytes());
        bytes.extend_from_slice(XPublic::from(&x).as_bytes());
        let public = PublicKey { label: label.clone(), bytes };
        Self { label, seed, public }
    }

    fn x_bytes(seed: &[u8; SEED_LEN]) -> [u8; 32] {
        let mut a = [0u8; 32];
        a.copy_from_slice(&seed[64..]);
        a
    }

    fn mlkem_pair(seed: &[u8; SEED_LEN]) -> (DecapKey, EncapKey) {
        let d = B32::try_from(&seed[..32]).expect("32 bytes");
        let z = B32::try_from(&seed[32..64]).expect("32 bytes");
        MlKem1024::generate_deterministic(&d, &z)
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// Serialize, protected by a password (Argon2id + XChaCha20-Poly1305).
    pub fn export_protected(&self, password: &str, params: KdfParams) -> Result<Vec<u8>> {
        let mut salt = [0u8; 32];
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        let kek = kdf::derive_kek(password, None, &salt, params)?;
        let label = self.label.as_bytes();
        if label.len() > u16::MAX as usize {
            return Err(Error::Invalid("label too long".into()));
        }
        let mut header = Vec::new();
        header.extend_from_slice(ID_MAGIC);
        header.extend_from_slice(&params.m_kib.to_le_bytes());
        header.extend_from_slice(&params.t.to_le_bytes());
        header.extend_from_slice(&params.p.to_le_bytes());
        header.extend_from_slice(&salt);
        header.extend_from_slice(&nonce);
        header.extend_from_slice(&(label.len() as u16).to_le_bytes());
        header.extend_from_slice(label);
        let cipher = XChaCha20Poly1305::new((&*kek).into());
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: self.seed.as_ref(), aad: &header })
            .map_err(|_| Error::Crypto)?;
        header.extend_from_slice(&ct);
        Ok(header)
    }

    pub fn import_protected(data: &[u8], password: &str) -> Result<Self> {
        let fixed = 8 + 12 + 32 + 24 + 2;
        if data.len() < fixed || &data[..8] != ID_MAGIC {
            return Err(Error::Malformed("identity file"));
        }
        let u32_at = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap());
        let params = KdfParams { m_kib: u32_at(8), t: u32_at(12), p: u32_at(16) };
        let salt: [u8; 32] = data[20..52].try_into().unwrap();
        let nonce: [u8; 24] = data[52..76].try_into().unwrap();
        let llen = u16::from_le_bytes([data[76], data[77]]) as usize;
        if data.len() < fixed + llen + SEED_LEN + 16 {
            return Err(Error::Malformed("identity file"));
        }
        let label = String::from_utf8_lossy(&data[fixed..fixed + llen]).into_owned();
        let header = &data[..fixed + llen];
        let ct = &data[fixed + llen..];
        let kek = kdf::derive_kek(password, None, &salt, params)?;
        let cipher = XChaCha20Poly1305::new((&*kek).into());
        let mut pt = cipher
            .decrypt(XNonce::from_slice(&nonce), Payload { msg: ct, aad: header })
            .map_err(|_| Error::WrongCredentials)?;
        if pt.len() != SEED_LEN {
            pt.zeroize();
            return Err(Error::Malformed("identity seed"));
        }
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        seed.copy_from_slice(&pt);
        pt.zeroize();
        Ok(Self::from_seed(label, seed))
    }
}

/// Output of a hybrid encapsulation: what is stored in the file header.
pub struct Encapsulated {
    pub x_ephemeral: [u8; 32],
    pub mlkem_ct: Vec<u8>,
    pub shared: Zeroizing<[u8; 32]>,
}

fn combine(
    ss_mlkem: &[u8],
    ss_x: &[u8; 32],
    x_eph: &[u8; 32],
    mlkem_ct: &[u8],
    recipient: &PublicKey,
) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(ss_mlkem);
    ikm.extend_from_slice(ss_x);
    let mut info = Sha512::new();
    info.update(b"hexseal-v1-hybrid-kem");
    info.update(x_eph);
    info.update(mlkem_ct);
    info.update(recipient.as_bytes());
    let info = info.finalize();
    let hk = Hkdf::<Sha512>::new(Some(b"hexseal-v1-hybrid"), &ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, out.as_mut()).expect("valid length");
    out
}

pub fn encapsulate(recipient: &PublicKey) -> Result<Encapsulated> {
    let ek = recipient.mlkem()?;
    let (ct, ss_m) = ek.encapsulate(&mut OsRng).map_err(|_| Error::Crypto)?;
    let mut eph_bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(eph_bytes.as_mut());
    let eph = StaticSecret::from(*eph_bytes);
    let eph_pub = XPublic::from(&eph);
    let dh = eph.diffie_hellman(&recipient.x25519());
    if !dh.was_contributory() {
        return Err(Error::Invalid("invalid X25519 public key".into()));
    }
    let ss_x = Zeroizing::new(*dh.as_bytes());
    let ct_bytes = ct.to_vec();
    let shared = combine(&ss_m, &ss_x, eph_pub.as_bytes(), &ct_bytes, recipient);
    Ok(Encapsulated { x_ephemeral: *eph_pub.as_bytes(), mlkem_ct: ct_bytes, shared })
}

pub fn decapsulate(id: &Identity, x_eph: &[u8; 32], mlkem_ct: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if mlkem_ct.len() != MLKEM_CT_LEN {
        return Err(Error::Malformed("ml-kem ciphertext"));
    }
    let (dk, _) = Identity::mlkem_pair(&id.seed);
    let ct = ml_kem::array::Array::try_from(mlkem_ct).map_err(|_| Error::Malformed("ml-kem ciphertext"))?;
    let ss_m = dk.decapsulate(&ct).map_err(|_| Error::Crypto)?;
    let x = StaticSecret::from(Identity::x_bytes(&id.seed));
    let dh = x.diffie_hellman(&XPublic::from(*x_eph));
    if !dh.was_contributory() {
        return Err(Error::Tampered);
    }
    let ss_x = Zeroizing::new(*dh.as_bytes());
    Ok(combine(&ss_m, &ss_x, x_eph, mlkem_ct, &id.public))
}
