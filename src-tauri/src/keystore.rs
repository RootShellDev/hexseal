//! Local key store: own identities (password-protected) and contacts
//! (public keys only), kept in the app data directory.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use hexseal_core::{Identity, KdfPreset, PublicKey};
use serde::Serialize;

use crate::commands::CmdError;

const ID_EXT: &str = "hxid";
const PUB_EXT: &str = "hxpub";

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct KeyEntry {
    pub id: String,
    pub label: String,
    pub fingerprint: String,
    pub kind: &'static str,
    pub created: u64,
}

pub struct KeyStore {
    root: PathBuf,
}

fn id_from_fp(fp: &str) -> String {
    fp.replace('-', "").to_ascii_lowercase()
}

fn valid_id(id: &str) -> Result<(), CmdError> {
    if id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(CmdError::invalid("invalid key id"))
    }
}

fn created(p: &Path) -> u64 {
    fs::metadata(p)
        .and_then(|m| m.created().or_else(|_| m.modified()))
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl KeyStore {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn ids_dir(&self) -> Result<PathBuf, CmdError> {
        let d = self.root.join("identities");
        fs::create_dir_all(&d)?;
        Ok(d)
    }

    fn contacts_dir(&self) -> Result<PathBuf, CmdError> {
        let d = self.root.join("contacts");
        fs::create_dir_all(&d)?;
        Ok(d)
    }

    fn pub_cache(&self, id: &str) -> Result<PathBuf, CmdError> {
        Ok(self.ids_dir()?.join(format!("{id}.{PUB_EXT}")))
    }

    pub fn list(&self) -> Result<Vec<KeyEntry>, CmdError> {
        let mut out = Vec::new();
        for (dir, kind) in [(self.ids_dir()?, "identity"), (self.contacts_dir()?, "contact")] {
            for e in fs::read_dir(&dir)? {
                let p = e?.path();
                if p.extension().and_then(|x| x.to_str()) != Some(PUB_EXT) {
                    continue;
                }
                let Ok(text) = fs::read_to_string(&p) else { continue };
                let Ok(pk) = PublicKey::from_armored(&text) else { continue };
                let fp = pk.fingerprint();
                out.push(KeyEntry { id: id_from_fp(&fp), label: pk.label.clone(), fingerprint: fp, kind, created: created(&p) });
            }
        }
        out.sort_by(|a, b| a.kind.cmp(b.kind).then(a.label.to_lowercase().cmp(&b.label.to_lowercase())));
        Ok(out)
    }

    pub fn create_identity(&self, label: &str, password: &str, preset: KdfPreset) -> Result<KeyEntry, CmdError> {
        let label = label.trim();
        if label.is_empty() || label.chars().count() > 64 {
            return Err(CmdError::invalid("label must be 1–64 characters"));
        }
        let id = Identity::generate(label);
        let blob = id.export_protected(password, preset.params())?;
        let fp = id.public().fingerprint();
        let key_id = id_from_fp(&fp);
        fs::write(self.ids_dir()?.join(format!("{key_id}.{ID_EXT}")), blob)?;
        fs::write(self.pub_cache(&key_id)?, id.public().to_armored())?;
        Ok(KeyEntry { id: key_id, label: label.to_string(), fingerprint: fp, kind: "identity", created: 0 })
    }

    pub fn import_identity(&self, file: &Path, password: &str) -> Result<KeyEntry, CmdError> {
        let blob = fs::read(file)?;
        let id = Identity::import_protected(&blob, password)?;
        let fp = id.public().fingerprint();
        let key_id = id_from_fp(&fp);
        fs::write(self.ids_dir()?.join(format!("{key_id}.{ID_EXT}")), blob)?;
        fs::write(self.pub_cache(&key_id)?, id.public().to_armored())?;
        Ok(KeyEntry { id: key_id, label: id.label.clone(), fingerprint: fp, kind: "identity", created: 0 })
    }

    pub fn unlock(&self, id: &str, password: &str) -> Result<Identity, CmdError> {
        valid_id(id)?;
        let blob = fs::read(self.ids_dir()?.join(format!("{id}.{ID_EXT}")))?;
        Ok(Identity::import_protected(&blob, password)?)
    }

    pub fn identity_file(&self, id: &str) -> Result<PathBuf, CmdError> {
        valid_id(id)?;
        Ok(self.ids_dir()?.join(format!("{id}.{ID_EXT}")))
    }

    pub fn public(&self, id: &str) -> Result<PublicKey, CmdError> {
        valid_id(id)?;
        for p in [self.pub_cache(id)?, self.contacts_dir()?.join(format!("{id}.{PUB_EXT}"))] {
            if p.exists() {
                return Ok(PublicKey::from_armored(&fs::read_to_string(p)?)?);
            }
        }
        Err(CmdError::invalid("key not found"))
    }

    pub fn import_contact(&self, armored: &str) -> Result<KeyEntry, CmdError> {
        let pk = PublicKey::from_armored(armored)?;
        let fp = pk.fingerprint();
        let key_id = id_from_fp(&fp);
        fs::write(self.contacts_dir()?.join(format!("{key_id}.{PUB_EXT}")), pk.to_armored())?;
        Ok(KeyEntry { id: key_id, label: pk.label.clone(), fingerprint: fp, kind: "contact", created: 0 })
    }

    pub fn delete(&self, id: &str) -> Result<(), CmdError> {
        valid_id(id)?;
        let secret = self.ids_dir()?.join(format!("{id}.{ID_EXT}"));
        if secret.exists() {
            let never = std::sync::atomic::AtomicBool::new(false);
            hexseal_core::shred::shred_path(&secret, 1, &never)?;
        }
        for p in [
            self.pub_cache(id)?,
            self.contacts_dir()?.join(format!("{id}.{PUB_EXT}")),
        ] {
            if p.exists() {
                fs::remove_file(p)?;
            }
        }
        Ok(())
    }
}
