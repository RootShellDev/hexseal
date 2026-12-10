//! Tauri commands for encrypted vaults ("Tresore") and BitLocker status.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use hexseal_core::volume::{self, CreateOptions, Credentials, InitProgress, Volume};
use serde::Deserialize;
use serde_json::{Value, json};
use tauri::{AppHandle, Emitter, State};
use zeroize::Zeroizing;

use crate::commands::{CmdError, Jobs};
use crate::vault::{self, MountRequest, Mounted};

type CmdResult<T> = Result<T, CmdError>;

fn err(code: &str, message: impl Into<String>) -> CmdError {
    CmdError { code: code.into(), message: message.into() }
}

fn call(cmd: Value, secs: u64) -> CmdResult<Value> {
    let r = vault::request(cmd, Duration::from_secs(secs)).map_err(|c| err(&c, c.clone()))?;
    if r.ok {
        Ok(r.data)
    } else {
        Err(err(r.code.as_deref().unwrap_or("io"), r.message.unwrap_or_default()))
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> CmdResult<T> + Send + 'static) -> CmdResult<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|_| err("invalid", "worker failed"))?
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Cred {
    password: String,
    #[serde(default)]
    keyfiles: Vec<String>,
    #[serde(default)]
    pim: u32,
}

impl Cred {
    fn paths(&self) -> Vec<PathBuf> {
        self.keyfiles.iter().map(PathBuf::from).collect()
    }
}

#[tauri::command]
pub async fn vault_service_status() -> bool {
    blocking(|| Ok(vault::is_running())).await.unwrap_or(false)
}

#[tauri::command]
pub async fn vault_service_start() -> CmdResult<()> {
    blocking(|| vault::start_service().map_err(|c| err(&c, c.clone()))).await
}

#[tauri::command]
pub async fn vault_list() -> CmdResult<Vec<Mounted>> {
    blocking(|| {
        if !vault::is_running() {
            return Ok(Vec::new());
        }
        serde_json::from_value(call(json!({"cmd": "list"}), 5)?).map_err(|e| err("invalid", e.to_string()))
    })
    .await
}

fn mount_blocking(req: MountRequest) -> CmdResult<Mounted> {
    vault::start_service().map_err(|c| err(&c, c.clone()))?;
    let mut v = serde_json::to_value(&req).map_err(|e| err("invalid", e.to_string()))?;
    v["cmd"] = Value::String("mount".into());
    let data = call(v, 180)?;
    serde_json::from_value(data).map_err(|e| err("invalid", e.to_string()))
}

#[tauri::command]
pub async fn vault_mount(req: MountRequest) -> CmdResult<Mounted> {
    blocking(move || mount_blocking(req)).await
}

#[tauri::command]
pub async fn vault_unmount(id: String) -> CmdResult<()> {
    blocking(move || call(json!({"cmd": "unmount", "id": id}), 60).map(|_| ())).await
}

#[tauri::command]
pub async fn vault_unmount_all() -> CmdResult<()> {
    blocking(|| {
        if vault::is_running() {
            call(json!({"cmd": "unmount_all"}), 120)?;
        }
        Ok(())
    })
    .await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRequest {
    job_id: String,
    path: String,
    size: u64,
    filesystem: String,
    label: String,
    outer: Cred,
    hidden: Option<HiddenSpec>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HiddenSpec {
    size: u64,
    filesystem: String,
    cred: Cred,
}

struct InitEmitter {
    app: AppHandle,
    job: String,
    last: std::cell::Cell<Instant>,
}

impl InitProgress for InitEmitter {
    fn progress(&self, done: u64, total: u64) {
        if self.last.get().elapsed() >= Duration::from_millis(80) || done >= total {
            self.last.set(Instant::now());
            let _ = self.app.emit(
                "hexseal://progress",
                json!({"jobId": self.job, "item": 0, "items": 1, "name": "", "phase": "process",
                       "done": done * volume::SECTOR as u64, "total": total * volume::SECTOR as u64}),
            );
        }
    }
}

/// Create a vault file, then attach and format it (outer, and hidden if requested).
/// Returns the mounted outer volume when no hidden volume was created.
#[tauri::command]
pub async fn vault_create(app: AppHandle, jobs: State<'_, Jobs>, req: CreateRequest) -> CmdResult<Option<Mounted>> {
    let cancel = jobs.start(&req.job_id);
    let job = req.job_id.clone();
    let res = blocking(move || {
        let path = PathBuf::from(&req.path);
        let opw = Zeroizing::new(req.outer.password.clone());
        let okf = req.outer.paths();
        let outer = Credentials { password: &opw, keyfiles: &okf, pim: req.outer.pim };
        let hpw = req.hidden.as_ref().map(|h| Zeroizing::new(h.cred.password.clone()));
        let hkf = req.hidden.as_ref().map(|h| h.cred.paths()).unwrap_or_default();
        let hidden = match (&req.hidden, &hpw) {
            (Some(h), Some(pw)) => Some((h.size, Credentials { password: pw, keyfiles: &hkf, pim: h.cred.pim })),
            _ => None,
        };
        let em = InitEmitter { app: app.clone(), job: req.job_id.clone(), last: std::cell::Cell::new(Instant::now()) };
        Volume::create(&path, &CreateOptions { size: req.size, outer, hidden }, &em, &cancel)?;

        let _ = app.emit("hexseal://progress", json!({"jobId": req.job_id, "item": 0, "items": 1, "name": "", "phase": "format", "done": 0, "total": 0}));
        let base = MountRequest {
            path: req.path.clone(),
            password: req.outer.password.clone(),
            keyfiles: req.outer.keyfiles.clone(),
            pim: req.outer.pim,
            label: Some(req.label.clone()),
            ..Default::default()
        };
        match &req.hidden {
            None => {
                let m = mount_blocking(MountRequest { format: Some(req.filesystem.clone()), ..base })?;
                Ok(Some(m))
            }
            Some(h) => {
                // Outer volume: exFAT keeps its metadata at the start, so it never
                // touches the hidden area. Protection is on while formatting.
                let outer = mount_blocking(MountRequest {
                    format: Some("exFAT".into()),
                    protect_password: Some(h.cred.password.clone()),
                    protect_keyfiles: h.cred.keyfiles.clone(),
                    protect_pim: h.cred.pim,
                    ..base.clone()
                })?;
                call(json!({"cmd": "unmount", "id": outer.id}), 60)?;
                let inner = mount_blocking(MountRequest {
                    password: h.cred.password.clone(),
                    keyfiles: h.cred.keyfiles.clone(),
                    pim: h.cred.pim,
                    format: Some(h.filesystem.clone()),
                    ..base
                })?;
                call(json!({"cmd": "unmount", "id": inner.id}), 60)?;
                Ok(None)
            }
        }
    })
    .await;
    jobs.finish(&job);
    res
}

#[tauri::command]
pub async fn vault_change_password(path: String, old: Cred, new: Cred) -> CmdResult<String> {
    blocking(move || {
        let (opw, npw) = (Zeroizing::new(old.password.clone()), Zeroizing::new(new.password.clone()));
        let (okf, nkf) = (old.paths(), new.paths());
        let kind = volume::change_credentials(
            &PathBuf::from(path),
            &Credentials { password: &opw, keyfiles: &okf, pim: old.pim },
            &Credentials { password: &npw, keyfiles: &nkf, pim: new.pim },
        )?;
        Ok(if kind == volume::Kind::Hidden { "hidden" } else { "outer" }.into())
    })
    .await
}

#[tauri::command]
pub async fn vault_restore_headers(path: String, cred: Cred) -> CmdResult<()> {
    blocking(move || {
        let pw = Zeroizing::new(cred.password.clone());
        let kf = cred.paths();
        volume::restore_headers(&PathBuf::from(path), &Credentials { password: &pw, keyfiles: &kf, pim: cred.pim })?;
        Ok(())
    })
    .await
}

#[tauri::command]
pub fn vault_capacity(size: u64) -> u64 {
    volume::capacity(size) * volume::SECTOR as u64
}

#[tauri::command]
pub async fn bitlocker_status() -> CmdResult<Value> {
    blocking(|| {
        vault::start_service().map_err(|c| err(&c, c.clone()))?;
        call(json!({"cmd": "bitlocker"}), 60)
    })
    .await
}

#[tauri::command]
pub fn bitlocker_open_settings() -> CmdResult<()> {
    std::process::Command::new("control.exe")
        .args(["/name", "Microsoft.BitLockerDriveEncryption"])
        .spawn()
        .map(|_| ())
        .map_err(|e| err("io", e.to_string()))
}

/// Before an update: unmount every vault and stop the elevated service, so the
/// installer can replace HexSeal.exe.
#[tauri::command]
pub async fn vault_prepare_update() -> CmdResult<()> {
    blocking(|| {
        if vault::is_running() {
            call(json!({"cmd": "unmount_all"}), 120)?;
            call(json!({"cmd": "shutdown"}), 10)?;
            for _ in 0..40 {
                if !vault::is_running() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        }
        Ok(())
    })
    .await
}

/// Stop the service when the app closes, unless vaults are still mounted.
pub fn shutdown_if_idle() {
    if vault::is_running() {
        let _ = vault::request(json!({"cmd": "shutdown"}), Duration::from_secs(3));
    }
}
