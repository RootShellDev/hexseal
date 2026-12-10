//! Vault service: mounts HexSeal volumes as Windows drives.
//!
//! The service runs as a second, elevated instance of HexSeal
//! (`HexSeal.exe --vault-service <state-file>`), because attaching disks needs
//! administrator rights. For every mounted volume it serves the decrypted
//! sectors through a private iSCSI target on 127.0.0.1 (random port, random
//! CHAP secret, one session only) and attaches it with the iSCSI initiator
//! that ships with Windows. No kernel driver is installed.
//!
//! The UI talks to the service over a localhost TCP socket using JSON lines,
//! authenticated with a random token from the state file in the user's
//! local app-data folder.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use hexseal_core::volume::{self, Credentials, Kind, Volume};
use hexseal_iscsi::{BlockDevice, Config, IoError, Target};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

// ------------------------------------------------------------- protocol ---

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct MountRequest {
    pub path: String,
    pub password: String,
    pub keyfiles: Vec<String>,
    pub pim: u32,
    pub protect_password: Option<String>,
    pub protect_keyfiles: Vec<String>,
    pub protect_pim: u32,
    pub read_only: bool,
    pub letter: Option<String>,
    /// Format the volume after attaching it: "NTFS" or "exFAT".
    pub format: Option<String>,
    pub label: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Mounted {
    pub id: String,
    pub path: String,
    pub letter: String,
    pub hidden: bool,
    pub protected: bool,
    pub read_only: bool,
    pub size: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum Cmd {
    Ping,
    List,
    Mount(MountRequest),
    Unmount { id: String },
    UnmountAll,
    Bitlocker,
    Shutdown,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    token: String,
    #[serde(flatten)]
    cmd: Cmd,
}

#[derive(Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    pub code: Option<String>,
    pub message: Option<String>,
    pub data: Value,
}

impl Reply {
    fn ok(data: Value) -> Self {
        Self { ok: true, code: None, message: None, data }
    }
    fn err(code: &str, message: impl Into<String>) -> Self {
        Self { ok: false, code: Some(code.into()), message: Some(message.into()), data: Value::Null }
    }
}

#[derive(Serialize, Deserialize)]
struct StateFile {
    port: u16,
    token: String,
}

pub fn state_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join("HexSeal").join("vault-service.json")
}

fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    OsRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// --------------------------------------------------------------- client ---

pub fn request(cmd: Value, timeout: Duration) -> Result<Reply, String> {
    let st: StateFile = serde_json::from_slice(&fs::read(state_path()).map_err(|_| "service_not_running".to_string())?)
        .map_err(|_| "service_not_running".to_string())?;
    let mut s = TcpStream::connect(("127.0.0.1", st.port)).map_err(|_| "service_not_running".to_string())?;
    s.set_read_timeout(Some(timeout)).ok();
    let mut obj = cmd;
    obj["token"] = Value::String(st.token);
    let mut line = serde_json::to_vec(&obj).map_err(|e| e.to_string())?;
    line.push(b'\n');
    s.write_all(&line).map_err(|e| e.to_string())?;
    let mut out = String::new();
    BufReader::new(s).read_line(&mut out).map_err(|_| "service_timeout".to_string())?;
    serde_json::from_str(&out).map_err(|e| e.to_string())
}

pub fn is_running() -> bool {
    request(json!({"cmd": "ping"}), Duration::from_secs(2)).map(|r| r.ok).unwrap_or(false)
}

/// Start the elevated service (one UAC prompt) and wait until it answers.
pub fn start_service() -> Result<(), String> {
    if is_running() {
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let state = state_path();
    if let Some(dir) = state.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let _ = fs::remove_file(&state);
    let script = format!(
        "Start-Process -FilePath {} -ArgumentList '--vault-service',{} -Verb RunAs -WindowStyle Hidden",
        ps_quote(&exe.to_string_lossy()),
        ps_quote(&format!("\"{}\"", state.to_string_lossy()))
    );
    powershell(&script).map_err(|_| "elevation_declined".to_string())?;
    for _ in 0..100 {
        thread::sleep(Duration::from_millis(150));
        if is_running() {
            return Ok(());
        }
    }
    Err("service_not_running".into())
}

// ------------------------------------------------------------ powershell ---

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

pub fn powershell(script: &str) -> Result<String, String> {
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]);
    cmd.arg(format!("$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; {script}"));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd.output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().chars().take(600).collect())
    }
}

// -------------------------------------------------------------- service ---

struct VolumeDev(Volume);

impl BlockDevice for VolumeDev {
    fn block_size(&self) -> u32 {
        volume::SECTOR as u32
    }
    fn blocks(&self) -> u64 {
        self.0.sector_count()
    }
    fn read_only(&self) -> bool {
        self.0.is_read_only()
    }
    fn read(&self, lba: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.0.read_sectors(lba, buf).map_err(map_err)
    }
    fn write(&self, lba: u64, data: &[u8]) -> Result<(), IoError> {
        self.0.write_sectors(lba, data).map_err(map_err)
    }
    fn flush(&self) -> Result<(), IoError> {
        self.0.flush().map_err(map_err)
    }
}

fn map_err(e: hexseal_core::Error) -> IoError {
    match e {
        hexseal_core::Error::Tampered => IoError::Corrupt,
        hexseal_core::Error::WriteProtected => IoError::WriteProtected,
        hexseal_core::Error::Invalid(_) => IoError::OutOfRange,
        _ => IoError::Other,
    }
}

struct Active {
    info: Mounted,
    iqn: String,
    port: u16,
    stop: Arc<AtomicBool>,
}

struct Service {
    token: String,
    mounts: Mutex<HashMap<String, Active>>,
    quit: AtomicBool,
}

/// Entry point for `HexSeal.exe --vault-service <state-file>`.
pub fn run_service(state: &Path) -> ! {
    let code = match serve(state) {
        Ok(()) => 0,
        Err(_) => 1,
    };
    std::process::exit(code)
}

fn serve(state: &Path) -> std::io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    let token = random_hex(32);
    if let Some(d) = state.parent() {
        fs::create_dir_all(d)?;
    }
    fs::write(state, serde_json::to_vec(&StateFile { port, token: token.clone() }).unwrap())?;
    let svc = Arc::new(Service { token, mounts: Mutex::new(HashMap::new()), quit: AtomicBool::new(false) });
    listener.set_nonblocking(true)?;
    while !svc.quit.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((s, peer)) if peer.ip().is_loopback() => {
                s.set_nonblocking(false)?;
                let svc = svc.clone();
                thread::spawn(move || handle_client(svc, s));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(e),
        }
    }
    unmount_all(&svc);
    let _ = fs::remove_file(state);
    Ok(())
}

fn handle_client(svc: Arc<Service>, s: TcpStream) {
    s.set_read_timeout(Some(Duration::from_secs(30))).ok();
    // The request contains passwords: keep it in a buffer that is wiped on drop.
    let mut line = Zeroizing::new(String::new());
    let Ok(mut w) = s.try_clone() else { return };
    if BufReader::new(s).take(1 << 20).read_line(&mut line).is_err() {
        return;
    }
    let reply = match serde_json::from_str::<Envelope>(&line) {
        Ok(env) if bool::from(subtle_eq(env.token.as_bytes(), svc.token.as_bytes())) => dispatch(&svc, env.cmd),
        Ok(_) => Reply::err("unauthorized", "bad token"),
        Err(e) => Reply::err("invalid", e.to_string()),
    };
    drop(line);
    let mut out = serde_json::to_vec(&reply).unwrap_or_default();
    out.push(b'\n');
    let _ = w.write_all(&out);
}

fn subtle_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn dispatch(svc: &Arc<Service>, cmd: Cmd) -> Reply {
    match cmd {
        Cmd::Ping => Reply::ok(json!({"pid": std::process::id()})),
        Cmd::List => {
            let m = svc.mounts.lock().unwrap();
            Reply::ok(serde_json::to_value(m.values().map(|a| a.info.clone()).collect::<Vec<_>>()).unwrap())
        }
        Cmd::Mount(req) => match mount(svc, req) {
            Ok(info) => Reply::ok(serde_json::to_value(info).unwrap()),
            Err((code, msg)) => Reply::err(&code, msg),
        },
        Cmd::Unmount { id } => match unmount(svc, &id) {
            Ok(()) => Reply::ok(Value::Null),
            Err(e) => Reply::err("unmount_failed", e),
        },
        Cmd::UnmountAll => {
            unmount_all(svc);
            Reply::ok(Value::Null)
        }
        Cmd::Bitlocker => match bitlocker_status() {
            Ok(v) => Reply::ok(v),
            Err(e) => Reply::err("bitlocker", e),
        },
        Cmd::Shutdown => {
            if svc.mounts.lock().unwrap().is_empty() {
                svc.quit.store(true, Ordering::Relaxed);
                Reply::ok(Value::Null)
            } else {
                Reply::err("busy", "vaults still mounted")
            }
        }
    }
}

fn valid_letter(l: &Option<String>) -> Result<Option<char>, (String, String)> {
    match l.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(s) => {
            let c = s.chars().next().unwrap().to_ascii_uppercase();
            if s.chars().count() <= 2 && ('D'..='Z').contains(&c) {
                Ok(Some(c))
            } else {
                Err(("invalid".into(), "invalid drive letter".into()))
            }
        }
    }
}

fn mount(svc: &Arc<Service>, req: MountRequest) -> Result<Mounted, (String, String)> {
    let letter = valid_letter(&req.letter)?;
    let format = match req.format.as_deref() {
        None => None,
        Some("NTFS") => Some("NTFS"),
        Some("exFAT") => Some("exFAT"),
        Some(_) => return Err(("invalid".into(), "unsupported file system".into())),
    };
    let label: String = req.label.clone().unwrap_or_else(|| "HexSeal".into()).chars().filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-').take(32).collect();
    let path = PathBuf::from(&req.path);
    {
        let m = svc.mounts.lock().unwrap();
        if m.values().any(|a| Path::new(&a.info.path) == path) {
            return Err(("already_mounted".into(), "volume is already mounted".into()));
        }
    }
    let pw = Zeroizing::new(req.password.clone());
    let kf: Vec<PathBuf> = req.keyfiles.iter().map(PathBuf::from).collect();
    let ppw = req.protect_password.as_ref().map(|p| Zeroizing::new(p.clone()));
    let pkf: Vec<PathBuf> = req.protect_keyfiles.iter().map(PathBuf::from).collect();
    let cred = Credentials { password: &pw, keyfiles: &kf, pim: req.pim };
    let protect = ppw.as_ref().map(|p| Credentials { password: p, keyfiles: &pkf, pim: req.protect_pim });
    let vol = Volume::open(&path, &cred, protect.as_ref(), req.read_only).map_err(|e| (e.code().to_string(), e.to_string()))?;
    let hidden = vol.kind == Kind::Hidden;
    let protected = vol.is_protected();
    let size = vol.size_bytes();

    let id = random_hex(6);
    let serial = format!("HXS{}", id.to_ascii_uppercase());
    let iqn = format!("iqn.2026-12.org.rootshelldev:hexseal.{id}");
    let cfg = Config { target_name: iqn.clone(), chap_user: "hexseal".into(), chap_secret: Config::random_secret(), serial: serial.clone() };
    let secret = cfg.chap_secret.clone();
    let target = Target::new(Arc::new(VolumeDev(vol)), cfg);
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| ("io".to_string(), e.to_string()))?;
    let port = listener.local_addr().map_err(|e| ("io".to_string(), e.to_string()))?.port();
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        thread::spawn(move || {
            let _ = target.serve(listener, stop);
        });
    }

    let fmt = match format {
        Some(fs) => format!(
            "Initialize-Disk -Number $d.Number -PartitionStyle MBR; \
             $p = New-Partition -DiskNumber $d.Number -UseMaximumSize {}; \
             Format-Volume -Partition $p -FileSystem {} -NewFileSystemLabel {} -Confirm:$false | Out-Null; \
             $p = Get-Partition -DiskNumber $d.Number -PartitionNumber $p.PartitionNumber;",
            match letter {
                Some(c) => format!("-DriveLetter {c}"),
                None => "-AssignDriveLetter".into(),
            },
            fs,
            ps_quote(&label)
        ),
        None => format!(
            "$p = Get-Partition -DiskNumber $d.Number | Where-Object {{ $_.Type -eq 'Basic' -or $_.Type -eq 'IFS' }} | Select-Object -First 1; \
             if (-not $p) {{ throw 'no partition' }} \
             {}",
            match letter {
                Some(c) => format!("if ($p.DriveLetter -ne '{c}') {{ Set-Partition -InputObject $p -NewDriveLetter {c} }}; $p = Get-Partition -DiskNumber $d.Number -PartitionNumber $p.PartitionNumber;"),
                None => "if (-not $p.DriveLetter -or $p.DriveLetter -eq [char]0) { Add-PartitionAccessPath -InputObject $p -AssignDriveLetter; $p = Get-Partition -DiskNumber $d.Number -PartitionNumber $p.PartitionNumber }".into(),
            }
        ),
    };
    let script = format!(
        "$svc = Get-Service MSiSCSI; if ($svc.StartType -ne 'Automatic') {{ Set-Service MSiSCSI -StartupType Automatic }}; \
         if ($svc.Status -ne 'Running') {{ Start-Service MSiSCSI }}; \
         New-IscsiTargetPortal -TargetPortalAddress 127.0.0.1 -TargetPortalPortNumber {port} | Out-Null; \
         Connect-IscsiTarget -NodeAddress {iqn} -TargetPortalAddress 127.0.0.1 -TargetPortalPortNumber {port} -AuthenticationType ONEWAYCHAP -ChapUsername 'hexseal' -ChapSecret {secret} | Out-Null; \
         $d = $null; for ($i = 0; $i -lt 40 -and -not $d; $i++) {{ Start-Sleep -Milliseconds 250; $d = Get-Disk | Where-Object {{ $_.SerialNumber -and $_.SerialNumber.Trim() -eq {serial} }} }}; \
         if (-not $d) {{ throw 'disk did not appear' }}; \
         if ($d.IsOffline) {{ Set-Disk -Number $d.Number -IsOffline $false }}; \
         if (-not {ro}) {{ if ($d.IsReadOnly) {{ Set-Disk -Number $d.Number -IsReadOnly $false }} }}; \
         {fmt} \
         Write-Output $p.DriveLetter",
        iqn = ps_quote(&iqn),
        secret = ps_quote(&secret),
        serial = ps_quote(&serial),
        ro = if req.read_only { "$true" } else { "$false" },
    );
    match powershell(&script) {
        Ok(out) => {
            let letter = out.lines().last().unwrap_or("").trim().to_string();
            let info = Mounted { id: id.clone(), path: req.path.clone(), letter, hidden, protected, read_only: req.read_only, size };
            svc.mounts.lock().unwrap().insert(id, Active { info: info.clone(), iqn, port, stop });
            Ok(info)
        }
        Err(e) => {
            let _ = detach(&iqn, port);
            stop.store(true, Ordering::Relaxed);
            Err(("attach_failed".into(), e))
        }
    }
}

fn detach(iqn: &str, port: u16) -> Result<String, String> {
    powershell(&format!(
        "$t = Get-IscsiTarget | Where-Object {{ $_.NodeAddress -eq {iqn} }}; \
         if ($t -and $t.IsConnected) {{ Disconnect-IscsiTarget -NodeAddress {iqn} -Confirm:$false }}; \
         Get-IscsiTargetPortal | Where-Object {{ $_.TargetPortalAddress -eq '127.0.0.1' -and $_.TargetPortalPortNumber -eq {port} }} | Remove-IscsiTargetPortal -Confirm:$false",
        iqn = ps_quote(iqn)
    ))
}

fn unmount(svc: &Arc<Service>, id: &str) -> Result<(), String> {
    let a = svc.mounts.lock().unwrap().remove(id).ok_or("not mounted")?;
    if a.info.letter.len() == 1 {
        let _ = powershell(&format!("Write-VolumeCache -DriveLetter {}", a.info.letter));
    }
    let r = detach(&a.iqn, a.port);
    a.stop.store(true, Ordering::Relaxed);
    r.map(|_| ())
}

fn unmount_all(svc: &Arc<Service>) {
    let ids: Vec<String> = svc.mounts.lock().unwrap().keys().cloned().collect();
    for id in ids {
        let _ = unmount(svc, &id);
    }
}

fn bitlocker_status() -> Result<Value, String> {
    let out = powershell(
        "Get-BitLockerVolume | ForEach-Object { [pscustomobject]@{ \
           mount = $_.MountPoint; type = [string]$_.VolumeType; status = [string]$_.VolumeStatus; \
           protection = [string]$_.ProtectionStatus; percent = $_.EncryptionPercentage; \
           method = [string]$_.EncryptionMethod; \
           recovery = @($_.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' }).Count } } | ConvertTo-Json -Compress",
    )?;
    let v: Value = serde_json::from_str(if out.is_empty() { "[]" } else { &out }).map_err(|e| e.to_string())?;
    Ok(if v.is_array() { v } else { Value::Array(vec![v]) })
}
