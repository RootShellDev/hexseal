use std::cell::Cell;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hexseal_core::ops::{self, Phase, Progress, Protector, Unlock};
use hexseal_core::password::{self, GenOptions};
use hexseal_core::{EncryptOptions, KdfPreset, Suite};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use zeroize::Zeroizing;

use crate::keystore::{KeyEntry, KeyStore};

// ---------------------------------------------------------------- errors ---

#[derive(Debug, Serialize)]
pub struct CmdError {
    pub code: String,
    pub message: String,
}

impl CmdError {
    pub fn invalid(msg: &str) -> Self {
        Self { code: "invalid".into(), message: msg.into() }
    }
}

impl From<hexseal_core::Error> for CmdError {
    fn from(e: hexseal_core::Error) -> Self {
        Self { code: e.code().into(), message: e.to_string() }
    }
}

impl From<std::io::Error> for CmdError {
    fn from(e: std::io::Error) -> Self {
        let code = match e.kind() {
            std::io::ErrorKind::PermissionDenied => "permission_denied",
            std::io::ErrorKind::NotFound => "not_found",
            std::io::ErrorKind::StorageFull => "disk_full",
            _ => "io",
        };
        Self { code: code.into(), message: e.to_string() }
    }
}

type CmdResult<T> = Result<T, CmdError>;

// ----------------------------------------------------------------- state ---

#[derive(Default)]
pub struct Jobs(Mutex<HashMap<String, Arc<AtomicBool>>>);

impl Jobs {
    pub fn start(&self, id: &str) -> Arc<AtomicBool> {
        let flag = Arc::new(AtomicBool::new(false));
        self.0.lock().unwrap().insert(id.to_string(), flag.clone());
        flag
    }
    pub fn finish(&self, id: &str) {
        self.0.lock().unwrap().remove(id);
    }
}

#[derive(Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct LaunchRequest {
    pub mode: String,
    pub paths: Vec<String>,
}

pub struct Launch(pub Mutex<Option<LaunchRequest>>);

pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Option<LaunchRequest> {
    let mut mode = "auto".to_string();
    let mut paths = Vec::new();
    for a in args.into_iter().skip(1) {
        match a.as_str() {
            "--encrypt" => mode = "encrypt".into(),
            "--decrypt" => mode = "decrypt".into(),
            "--shred" => mode = "shred".into(),
            s if s.starts_with("--") => {}
            _ => paths.push(a),
        }
    }
    if paths.is_empty() { None } else { Some(LaunchRequest { mode, paths }) }
}

// -------------------------------------------------------------- progress ---

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct ProgressEvent<'a> {
    job_id: &'a str,
    item: usize,
    items: usize,
    name: &'a str,
    phase: &'a str,
    done: u64,
    total: u64,
}

struct Emitter2 {
    app: AppHandle,
    job: String,
    item: usize,
    items: usize,
    name: String,
    phase: Cell<&'static str>,
    last: Cell<Instant>,
}

impl Emitter2 {
    fn send(&self, done: u64, total: u64) {
        let _ = self.app.emit(
            "hexseal://progress",
            ProgressEvent {
                job_id: &self.job,
                item: self.item,
                items: self.items,
                name: &self.name,
                phase: self.phase.get(),
                done,
                total,
            },
        );
    }
}

impl Progress for Emitter2 {
    fn phase(&self, p: Phase) {
        self.phase.set(match p {
            Phase::DerivingKey => "kdf",
            Phase::Processing => "process",
            Phase::Verifying => "verify",
        });
        self.send(0, 0);
    }
    fn bytes(&self, done: u64, total: u64) {
        if self.last.get().elapsed() >= Duration::from_millis(60) || done >= total {
            self.last.set(Instant::now());
            self.send(done, total);
        }
    }
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemResult {
    path: String,
    ok: bool,
    output: Option<String>,
    error_code: Option<String>,
    error_message: Option<String>,
    skipped_links: u32,
    shredded: bool,
}

impl ItemResult {
    fn err(path: &str, e: CmdError) -> Self {
        Self { path: path.into(), ok: false, output: None, error_code: Some(e.code), error_message: Some(e.message), skipped_links: 0, shredded: false }
    }
}

fn out_dir_for(src: &Path, output_dir: &Option<String>) -> PathBuf {
    match output_dir {
        Some(d) if !d.is_empty() => PathBuf::from(d),
        _ => src.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from(".")),
    }
}

fn preset(s: &str) -> KdfPreset {
    match s {
        "strong" => KdfPreset::Strong,
        "paranoid" => KdfPreset::Paranoid,
        _ => KdfPreset::Standard,
    }
}

// ------------------------------------------------------------- commands ---

#[tauri::command]
pub fn launch_request(state: State<'_, Launch>) -> Option<LaunchRequest> {
    state.0.lock().unwrap().take()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PathInfo {
    path: String,
    name: String,
    is_dir: bool,
    size: u64,
    files: u64,
    is_hxs: bool,
    exists: bool,
    suite: Option<String>,
    password_slots: usize,
    keyfiles: bool,
    recipient_slots: usize,
}

fn dir_stats(p: &Path) -> (u64, u64) {
    let (mut size, mut files) = (0u64, 0u64);
    let mut stack = vec![p.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let Ok(md) = fs::symlink_metadata(e.path()) else { continue };
            if md.is_dir() {
                stack.push(e.path());
            } else if md.is_file() {
                size += md.len();
                files += 1;
            }
            if files > 500_000 {
                return (size, files);
            }
        }
    }
    (size, files)
}

#[tauri::command]
pub async fn inspect_paths(paths: Vec<String>) -> CmdResult<Vec<PathInfo>> {
    tauri::async_runtime::spawn_blocking(move || {
        paths
            .into_iter()
            .map(|s| {
                let p = PathBuf::from(&s);
                let md = fs::metadata(&p).ok();
                let is_dir = md.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                let (size, files) = match &md {
                    Some(m) if m.is_dir() => dir_stats(&p),
                    Some(m) => (m.len(), 1),
                    None => (0, 0),
                };
                let mut info = PathInfo {
                    name: file_name(&p),
                    path: s,
                    is_dir,
                    size,
                    files,
                    is_hxs: false,
                    exists: md.is_some(),
                    suite: None,
                    password_slots: 0,
                    keyfiles: false,
                    recipient_slots: 0,
                };
                if !is_dir && md.is_some() {
                    if let Ok(fi) = ops::inspect(&p) {
                        info.is_hxs = true;
                        info.suite = Some(fi.suite.name().into());
                        info.password_slots = fi.password_slots.len();
                        info.keyfiles = fi.password_slots.iter().any(|s| s.1);
                        info.recipient_slots = fi.recipient_slots;
                    }
                }
                info
            })
            .collect()
    })
    .await
    .map_err(|_| CmdError::invalid("worker failed"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptRequest {
    job_id: String,
    paths: Vec<String>,
    output_dir: Option<String>,
    password: Option<String>,
    keyfiles: Vec<String>,
    recipients: Vec<String>,
    kdf: String,
    suite: String,
    hide_name: bool,
    shred_originals: bool,
    shred_passes: u8,
}

#[tauri::command]
pub async fn encrypt(app: AppHandle, jobs: State<'_, Jobs>, keys: State<'_, KeyStore>, req: EncryptRequest) -> CmdResult<Vec<ItemResult>> {
    let cancel = jobs.start(&req.job_id);
    let mut recipients = Vec::new();
    for id in &req.recipients {
        recipients.push(keys.public(id)?);
    }
    let job_id = req.job_id.clone();
    let res = tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(req.password.clone().unwrap_or_default());
        let keyfiles: Vec<PathBuf> = req.keyfiles.iter().map(PathBuf::from).collect();
        let mut protectors: Vec<Protector> = Vec::new();
        if !password.is_empty() || !keyfiles.is_empty() {
            protectors.push(Protector::Password { password: &password, keyfiles: &keyfiles, params: preset(&req.kdf).params() });
        }
        for r in &recipients {
            protectors.push(Protector::Recipient(r));
        }
        let opts = EncryptOptions {
            suite: if req.suite == "cascade" { Suite::CascadeAesXChaCha } else { Suite::XChaCha20Poly1305 },
            hide_name: req.hide_name,
            verify: true,
            ..Default::default()
        };
        let items = req.paths.len();
        let mut results = Vec::with_capacity(items);
        for (i, s) in req.paths.iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                results.push(ItemResult::err(s, hexseal_core::Error::Cancelled.into()));
                continue;
            }
            let src = PathBuf::from(s);
            let em = Emitter2 { app: app.clone(), job: req.job_id.clone(), item: i, items, name: file_name(&src), phase: Cell::new("kdf"), last: Cell::new(Instant::now()) };
            match ops::encrypt_path(&src, &out_dir_for(&src, &req.output_dir), &protectors, &opts, &em, &cancel) {
                Ok(o) => {
                    let mut shredded = false;
                    if req.shred_originals {
                        em.phase.set("shred");
                        em.send(0, 0);
                        shredded = hexseal_core::shred::shred_path(&src, req.shred_passes.clamp(1, 7), &cancel).is_ok();
                    }
                    results.push(ItemResult {
                        path: s.clone(),
                        ok: true,
                        output: Some(o.output.to_string_lossy().into_owned()),
                        error_code: None,
                        error_message: None,
                        skipped_links: o.skipped_links,
                        shredded,
                    });
                }
                Err(e) => results.push(ItemResult::err(s, e.into())),
            }
        }
        results
    })
    .await
    .map_err(|_| CmdError::invalid("worker failed"));
    jobs.finish(&job_id);
    res
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptRequest {
    job_id: String,
    paths: Vec<String>,
    output_dir: Option<String>,
    password: Option<String>,
    keyfiles: Vec<String>,
    identity_id: Option<String>,
    identity_password: Option<String>,
    delete_encrypted: bool,
}

#[tauri::command]
pub async fn decrypt(app: AppHandle, jobs: State<'_, Jobs>, keys: State<'_, KeyStore>, req: DecryptRequest) -> CmdResult<Vec<ItemResult>> {
    let identity = match &req.identity_id {
        Some(id) if !id.is_empty() => {
            let pw = Zeroizing::new(req.identity_password.clone().unwrap_or_default());
            let ks = KeyStore::new(keys.root().to_path_buf());
            let id = id.clone();
            let ident = tauri::async_runtime::spawn_blocking(move || ks.unlock(&id, &pw))
                .await
                .map_err(|_| CmdError::invalid("worker failed"))??;
            Some(ident)
        }
        _ => None,
    };
    let cancel = jobs.start(&req.job_id);
    let job_id = req.job_id.clone();
    let res = tauri::async_runtime::spawn_blocking(move || {
        let password = Zeroizing::new(req.password.clone().unwrap_or_default());
        let keyfiles: Vec<PathBuf> = req.keyfiles.iter().map(PathBuf::from).collect();
        let unlock = match &identity {
            Some(id) => Unlock::Identity(id),
            None => Unlock::Password { password: &password, keyfiles: &keyfiles },
        };
        let items = req.paths.len();
        let mut results = Vec::with_capacity(items);
        for (i, s) in req.paths.iter().enumerate() {
            if cancel.load(Ordering::Relaxed) {
                results.push(ItemResult::err(s, hexseal_core::Error::Cancelled.into()));
                continue;
            }
            let src = PathBuf::from(s);
            let em = Emitter2 { app: app.clone(), job: req.job_id.clone(), item: i, items, name: file_name(&src), phase: Cell::new("kdf"), last: Cell::new(Instant::now()) };
            match ops::decrypt_file(&src, &out_dir_for(&src, &req.output_dir), &unlock, &em, &cancel) {
                Ok(o) => {
                    if req.delete_encrypted {
                        let _ = fs::remove_file(&src);
                    }
                    results.push(ItemResult {
                        path: s.clone(),
                        ok: true,
                        output: Some(o.output.to_string_lossy().into_owned()),
                        error_code: None,
                        error_message: None,
                        skipped_links: 0,
                        shredded: false,
                    });
                }
                Err(e) => results.push(ItemResult::err(s, e.into())),
            }
        }
        results
    })
    .await
    .map_err(|_| CmdError::invalid("worker failed"));
    jobs.finish(&job_id);
    res
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeRequest {
    job_id: String,
    path: String,
    old_password: Option<String>,
    old_keyfiles: Vec<String>,
    new_password: Option<String>,
    new_keyfiles: Vec<String>,
    recipients: Vec<String>,
    kdf: String,
}

#[tauri::command]
pub async fn change_protection(app: AppHandle, jobs: State<'_, Jobs>, keys: State<'_, KeyStore>, req: ChangeRequest) -> CmdResult<String> {
    let mut recipients = Vec::new();
    for id in &req.recipients {
        recipients.push(keys.public(id)?);
    }
    let cancel = jobs.start(&req.job_id);
    let job_id = req.job_id.clone();
    let res = tauri::async_runtime::spawn_blocking(move || -> CmdResult<String> {
        let oldpw = Zeroizing::new(req.old_password.clone().unwrap_or_default());
        let newpw = Zeroizing::new(req.new_password.clone().unwrap_or_default());
        let oldkf: Vec<PathBuf> = req.old_keyfiles.iter().map(PathBuf::from).collect();
        let newkf: Vec<PathBuf> = req.new_keyfiles.iter().map(PathBuf::from).collect();
        let mut prot = Vec::new();
        if !newpw.is_empty() || !newkf.is_empty() {
            prot.push(Protector::Password { password: &newpw, keyfiles: &newkf, params: preset(&req.kdf).params() });
        }
        for r in &recipients {
            prot.push(Protector::Recipient(r));
        }
        let src = PathBuf::from(&req.path);
        let em = Emitter2 { app, job: req.job_id.clone(), item: 0, items: 1, name: file_name(&src), phase: Cell::new("kdf"), last: Cell::new(Instant::now()) };
        let out = ops::change_protection(&src, &Unlock::Password { password: &oldpw, keyfiles: &oldkf }, &prot, &em, &cancel)?;
        Ok(out.to_string_lossy().into_owned())
    })
    .await
    .map_err(|_| CmdError::invalid("worker failed"))?;
    jobs.finish(&job_id);
    res
}

#[tauri::command]
pub async fn shred(jobs: State<'_, Jobs>, job_id: String, paths: Vec<String>, passes: u8) -> CmdResult<Vec<ItemResult>> {
    let cancel = jobs.start(&job_id);
    let res = tauri::async_runtime::spawn_blocking(move || {
        paths
            .iter()
            .map(|s| match hexseal_core::shred::shred_path(Path::new(s), passes.clamp(1, 7), &cancel) {
                Ok(()) => ItemResult { path: s.clone(), ok: true, output: None, error_code: None, error_message: None, skipped_links: 0, shredded: true },
                Err(e) => ItemResult::err(s, e.into()),
            })
            .collect()
    })
    .await
    .map_err(|_| CmdError::invalid("worker failed"));
    jobs.finish(&job_id);
    res
}

#[tauri::command]
pub fn cancel_job(jobs: State<'_, Jobs>, job_id: String) {
    if let Some(f) = jobs.0.lock().unwrap().get(&job_id) {
        f.store(true, Ordering::Relaxed);
    }
}

// -------------------------------------------------------------- password ---

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Strength {
    score: u8,
    guesses_log10: f64,
}

#[tauri::command]
pub fn password_strength(password: String) -> Strength {
    let pw = Zeroizing::new(password);
    if pw.is_empty() {
        return Strength { score: 0, guesses_log10: 0.0 };
    }
    let e = zxcvbn::zxcvbn(&pw, &[]);
    Strength { score: u8::from(e.score()), guesses_log10: e.guesses_log10() }
}

#[derive(Serialize)]
pub struct Generated {
    password: String,
    bits: f64,
}

#[tauri::command]
pub fn generate_password(length: usize, upper: bool, digits: bool, symbols: bool) -> Generated {
    let o = GenOptions { length, upper, digits, symbols };
    let pw = password::generate(o);
    Generated { password: pw.to_string(), bits: password::entropy_bits(o) }
}

// ------------------------------------------------------------------ keys ---

#[tauri::command]
pub fn keys_list(keys: State<'_, KeyStore>) -> CmdResult<Vec<KeyEntry>> {
    keys.list()
}

#[tauri::command]
pub async fn key_create(keys: State<'_, KeyStore>, label: String, password: String, kdf: String) -> CmdResult<KeyEntry> {
    let ks = KeyStore::new(keys.root().to_path_buf());
    let pw = Zeroizing::new(password);
    if pw.chars().count() < 8 {
        return Err(CmdError::invalid("password too short"));
    }
    tauri::async_runtime::spawn_blocking(move || ks.create_identity(&label, &pw, preset(&kdf)))
        .await
        .map_err(|_| CmdError::invalid("worker failed"))?
}

#[tauri::command]
pub async fn key_import_identity(keys: State<'_, KeyStore>, path: String, password: String) -> CmdResult<KeyEntry> {
    let ks = KeyStore::new(keys.root().to_path_buf());
    let pw = Zeroizing::new(password);
    tauri::async_runtime::spawn_blocking(move || ks.import_identity(Path::new(&path), &pw))
        .await
        .map_err(|_| CmdError::invalid("worker failed"))?
}

#[tauri::command]
pub fn key_public_armored(keys: State<'_, KeyStore>, id: String) -> CmdResult<String> {
    Ok(keys.public(&id)?.to_armored())
}

#[tauri::command]
pub fn key_save_public(keys: State<'_, KeyStore>, id: String, path: String) -> CmdResult<()> {
    fs::write(path, keys.public(&id)?.to_armored())?;
    Ok(())
}

#[tauri::command]
pub fn key_backup_identity(keys: State<'_, KeyStore>, id: String, path: String) -> CmdResult<()> {
    fs::copy(keys.identity_file(&id)?, path)?;
    Ok(())
}

#[tauri::command]
pub fn contact_import_text(keys: State<'_, KeyStore>, text: String) -> CmdResult<KeyEntry> {
    keys.import_contact(&text)
}

#[tauri::command]
pub fn contact_import_file(keys: State<'_, KeyStore>, path: String) -> CmdResult<KeyEntry> {
    let meta = fs::metadata(&path)?;
    if meta.len() > 64 * 1024 {
        return Err(CmdError::invalid("file too large for a public key"));
    }
    keys.import_contact(&fs::read_to_string(path)?)
}

#[tauri::command]
pub fn key_delete(keys: State<'_, KeyStore>, id: String) -> CmdResult<()> {
    keys.delete(&id)
}
