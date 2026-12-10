//! Minimal iSCSI target (RFC 7143) exposing one block device as LUN 0.
//!
//! It exists so a decrypted HexSeal volume can appear in Windows as a real
//! disk through the built-in Microsoft iSCSI initiator, without a custom
//! kernel driver. The target only listens on 127.0.0.1, accepts a single
//! normal session at a time and requires CHAP authentication for it.

#![forbid(unsafe_code)]

mod pdu;
mod scsi;

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use md5::{Digest, Md5};
use rand_core::{OsRng, RngCore};
use subtle::ConstantTimeEq;

use pdu::{Bhs, op};

/// A device addressed in fixed-size logical blocks.
pub trait BlockDevice: Send + Sync {
    fn block_size(&self) -> u32;
    fn blocks(&self) -> u64;
    fn read_only(&self) -> bool;
    fn read(&self, lba: u64, buf: &mut [u8]) -> Result<(), IoError>;
    fn write(&self, lba: u64, data: &[u8]) -> Result<(), IoError>;
    fn flush(&self) -> Result<(), IoError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoError {
    /// Authentication of stored data failed.
    Corrupt,
    /// Write refused (read-only volume or protected hidden volume).
    WriteProtected,
    OutOfRange,
    Other,
}

#[derive(Clone)]
pub struct Config {
    pub target_name: String,
    pub chap_user: String,
    pub chap_secret: String,
    pub serial: String,
}

impl Config {
    /// Random CHAP secret of 16 characters (Windows accepts 12–16).
    pub fn random_secret() -> String {
        const A: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        let mut b = [0u8; 16];
        OsRng.fill_bytes(&mut b);
        b.iter().map(|x| A[*x as usize % A.len()] as char).collect()
    }
}

const OUR_MAX_RECV: u32 = 256 * 1024;
const MAX_BURST: u32 = 256 * 1024;
const FIRST_BURST: u32 = 64 * 1024;
const CMD_WINDOW: u32 = 64;

pub struct Target {
    dev: Arc<dyn BlockDevice>,
    cfg: Config,
    session_busy: Arc<AtomicBool>,
    tsih: Mutex<u16>,
}

impl Target {
    pub fn new(dev: Arc<dyn BlockDevice>, cfg: Config) -> Arc<Self> {
        Arc::new(Self { dev, cfg, session_busy: Arc::new(AtomicBool::new(false)), tsih: Mutex::new(0) })
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Accept connections until `stop` is set.
    pub fn serve(self: &Arc<Self>, listener: TcpListener, stop: Arc<AtomicBool>) -> io::Result<()> {
        listener.set_nonblocking(true)?;
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((s, peer)) => {
                    if !peer.ip().is_loopback() {
                        let _ = s.shutdown(Shutdown::Both);
                        continue;
                    }
                    s.set_nonblocking(false)?;
                    let _ = s.set_nodelay(true);
                    let me = self.clone();
                    let stop = stop.clone();
                    thread::spawn(move || {
                        let r = Conn::new(me, s, stop).run();
                    if std::env::var_os("HEXSEAL_ISCSI_DEBUG").is_some() {
                        eprintln!("connection closed: {r:?}");
                    }
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(50)),
                Err(e) => return Err(e),
            }
        }
        let _ = self.dev.flush();
        Ok(())
    }

    fn next_tsih(&self) -> u16 {
        let mut t = self.tsih.lock().unwrap();
        *t = t.wrapping_add(1).max(1);
        *t
    }
}

// ------------------------------------------------------------- key/value ---

fn parse_kv(data: &[u8]) -> Vec<(String, String)> {
    data.split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| {
            let s = String::from_utf8_lossy(s);
            let (k, v) = s.split_once('=')?;
            Some((k.to_string(), v.to_string()))
        })
        .collect()
}

fn encode_kv(kv: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, v) in kv {
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(v.as_bytes());
        out.push(0);
    }
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

// ------------------------------------------------------------ connection ---

#[derive(PartialEq)]
enum Stage {
    Security,
    Operational,
    FullFeature,
}

struct Conn {
    t: Arc<Target>,
    s: TcpStream,
    stop: Arc<AtomicBool>,
    stage: Stage,
    discovery: bool,
    authenticated: bool,
    holds_session: bool,
    chap: Option<(u8, [u8; 16])>,
    tsih: u16,
    isid: [u8; 6],
    stat_sn: u32,
    exp_cmd_sn: u32,
    peer_max_recv: u32,
    max_burst: u32,
    first_burst: u32,
    immediate_data: bool,
    initial_r2t: bool,
    ttt: u32,
    /// Commands that arrived while a write was waiting for its data.
    pending: VecDeque<(Bhs, Vec<u8>)>,
}

impl Drop for Conn {
    fn drop(&mut self) {
        if self.holds_session {
            let _ = self.t.dev.flush();
            self.t.session_busy.store(false, Ordering::SeqCst);
        }
    }
}

impl Conn {
    fn new(t: Arc<Target>, s: TcpStream, stop: Arc<AtomicBool>) -> Self {
        Self {
            t,
            s,
            stop,
            stage: Stage::Security,
            discovery: false,
            authenticated: false,
            holds_session: false,
            chap: None,
            tsih: 0,
            isid: [0; 6],
            stat_sn: 0,
            exp_cmd_sn: 0,
            peer_max_recv: 8192,
            max_burst: MAX_BURST,
            first_burst: FIRST_BURST,
            immediate_data: true,
            initial_r2t: true,
            ttt: 1,
            pending: VecDeque::new(),
        }
    }

    fn run(&mut self) -> io::Result<()> {
        self.s.set_read_timeout(Some(Duration::from_millis(500)))?;
        loop {
            if self.stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            if let Some((bhs, data)) = self.pending.pop_front() {
                if !self.handle(bhs, data)? {
                    return Ok(());
                }
                continue;
            }
            let (bhs, data) = match self.read_pdu() {
                Ok(x) => x,
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => continue,
                Err(e) => return Err(e),
            };
            if !self.handle(bhs, data)? {
                return Ok(());
            }
        }
    }

    fn read_full(&mut self, buf: &mut [u8]) -> io::Result<()> {
        let mut off = 0;
        while off < buf.len() {
            match self.s.read(&mut buf[off..]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => off += n,
                Err(e) if off > 0 && matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                    if self.stop.load(Ordering::Relaxed) {
                        return Err(e);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn read_pdu(&mut self) -> io::Result<(Bhs, Vec<u8>)> {
        let mut h = [0u8; 48];
        self.read_full(&mut h)?;
        let bhs = Bhs(h);
        let ahs = bhs.ahs_len() as usize * 4;
        let dlen = bhs.data_len() as usize;
        if dlen > OUR_MAX_RECV as usize || ahs > 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "PDU too large"));
        }
        if ahs > 0 {
            let mut skip = vec![0u8; ahs];
            self.read_full(&mut skip)?;
        }
        let mut data = vec![0u8; (dlen + 3) & !3];
        self.read_full(&mut data)?;
        data.truncate(dlen);
        Ok((bhs, data))
    }

    fn send(&mut self, bhs: &Bhs, data: &[u8]) -> io::Result<()> {
        let mut b = bhs.clone();
        b.set_data_len(data.len() as u32);
        let mut out = Vec::with_capacity(48 + data.len() + 3);
        out.extend_from_slice(&b.0);
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        self.s.write_all(&out)
    }

    fn max_cmd_sn(&self) -> u32 {
        self.exp_cmd_sn.wrapping_add(CMD_WINDOW)
    }

    fn fill_sn(&self, b: &mut Bhs, stat: u32) {
        b.set_u32(24, stat);
        b.set_u32(28, self.exp_cmd_sn);
        b.set_u32(32, self.max_cmd_sn());
    }

    fn handle(&mut self, bhs: Bhs, data: Vec<u8>) -> io::Result<bool> {
        let opcode = bhs.opcode();
        if std::env::var_os("HEXSEAL_ISCSI_DEBUG").is_some() {
            eprintln!("pdu op={opcode:02x} cdb0={:02x} len={}", bhs.0[32], data.len());
        }
        if self.stage != Stage::FullFeature && opcode != op::LOGIN_REQ {
            return Ok(false);
        }
        // CmdSN bookkeeping for non-immediate commands.
        if opcode != op::LOGIN_REQ && opcode != op::DATA_OUT && !bhs.immediate() {
            let cmd_sn = bhs.u32(24);
            if cmd_sn != self.exp_cmd_sn {
                // Outside the command window (RFC 7143 §3.2.2.1): silently ignore.
                return Ok(true);
            }
            self.exp_cmd_sn = self.exp_cmd_sn.wrapping_add(1);
        }
        match opcode {
            op::LOGIN_REQ => self.login(bhs, data),
            op::TEXT_REQ => self.text(bhs, data).map(|_| true),
            op::NOP_OUT => self.nop(bhs, data).map(|_| true),
            op::SCSI_CMD => self.scsi(bhs, data).map(|_| true),
            op::TASK_MGMT => {
                let mut r = Bhs::new(op::TASK_MGMT_RESP);
                r.0[1] = 0x80;
                r.0[2] = 0; // function complete
                r.set_u32(16, bhs.itt());
                let sn = self.stat_sn;
                self.stat_sn = sn.wrapping_add(1);
                self.fill_sn(&mut r, sn);
                self.send(&r, &[]).map(|_| true)
            }
            op::LOGOUT_REQ => {
                let mut r = Bhs::new(op::LOGOUT_RESP);
                r.0[1] = 0x80;
                r.set_u32(16, bhs.itt());
                let sn = self.stat_sn;
                self.stat_sn = sn.wrapping_add(1);
                self.fill_sn(&mut r, sn);
                self.send(&r, &[])?;
                let _ = self.t.dev.flush();
                Ok(false)
            }
            _ => {
                let mut r = Bhs::new(op::REJECT);
                r.0[1] = 0x80;
                r.0[2] = 0x04; // command not supported
                r.set_u32(16, 0xffff_ffff);
                let sn = self.stat_sn;
                self.stat_sn = sn.wrapping_add(1);
                self.fill_sn(&mut r, sn);
                let hdr = bhs.0;
                self.send(&r, &hdr).map(|_| true)
            }
        }
    }

    // ---------------------------------------------------------------- login

    fn login_reply(&mut self, req: &Bhs, transit: bool, nsg: u8, kv: &[(String, String)], status: (u8, u8)) -> io::Result<()> {
        let mut r = Bhs::new(op::LOGIN_RESP);
        let csg = (req.0[1] >> 2) & 3;
        r.0[1] = if transit { 0x80 | (csg << 2) | nsg } else { csg << 2 };
        r.0[2] = 0; // version max
        r.0[3] = 0; // version active
        r.0[8..14].copy_from_slice(&self.isid);
        if transit && nsg == 3 {
            r.0[14..16].copy_from_slice(&self.tsih.to_be_bytes());
        }
        r.set_u32(16, req.itt());
        let sn = self.stat_sn;
        self.stat_sn = sn.wrapping_add(1);
        self.fill_sn(&mut r, sn);
        r.0[36] = status.0;
        r.0[37] = status.1;
        let data = encode_kv(kv);
        self.send(&r, &data)
    }

    fn login(&mut self, req: Bhs, data: Vec<u8>) -> io::Result<bool> {
        if self.stage == Stage::FullFeature {
            return Ok(false);
        }
        self.isid.copy_from_slice(&req.0[8..14]);
        self.exp_cmd_sn = req.u32(24);
        if self.stat_sn == 0 {
            self.stat_sn = req.u32(28);
        }
        let kv = parse_kv(&data);
        if std::env::var_os("HEXSEAL_ISCSI_DEBUG").is_some() {
            eprintln!("login flags={:02x} kv={:?}", req.0[1], kv);
        }
        let get = |k: &str| kv.iter().find(|(a, _)| a == k).map(|(_, v)| v.clone());
        let flags = req.0[1];
        let transit = flags & 0x80 != 0;
        let csg = (flags >> 2) & 3;
        let nsg = flags & 3;

        if let Some(st) = get("SessionType") {
            self.discovery = st == "Discovery";
        }
        if !self.discovery
            && let Some(tn) = get("TargetName")
                && tn != self.t.cfg.target_name {
                    self.login_reply(&req, false, 0, &[], (0x02, 0x03))?; // not found
                    return Ok(false);
                }

        let mut out: Vec<(String, String)> = Vec::new();
        if csg == 0 {
            // Security negotiation.
            if self.discovery {
                if get("AuthMethod").is_some() {
                    out.push(("AuthMethod".into(), "None".into()));
                }
                self.authenticated = true;
            } else if let Some(methods) = get("AuthMethod") {
                if !methods.split(',').any(|m| m == "CHAP") {
                    self.login_reply(&req, false, 0, &[], (0x02, 0x01))?; // auth failure
                    return Ok(false);
                }
                out.push(("AuthMethod".into(), "CHAP".into()));
                out.push(("TargetPortalGroupTag".into(), "1".into()));
            } else if let Some(alg) = get("CHAP_A") {
                if !alg.split(',').any(|a| a == "5") {
                    self.login_reply(&req, false, 0, &[], (0x02, 0x01))?;
                    return Ok(false);
                }
                let mut id = [0u8; 1];
                let mut challenge = [0u8; 16];
                OsRng.fill_bytes(&mut id);
                OsRng.fill_bytes(&mut challenge);
                self.chap = Some((id[0], challenge));
                out.push(("CHAP_A".into(), "5".into()));
                out.push(("CHAP_I".into(), id[0].to_string()));
                out.push(("CHAP_C".into(), format!("0x{}", hex(&challenge))));
            } else if let (Some(user), Some(resp)) = (get("CHAP_N"), get("CHAP_R")) {
                let Some((id, challenge)) = self.chap.take() else {
                    self.login_reply(&req, false, 0, &[], (0x02, 0x01))?;
                    return Ok(false);
                };
                let mut h = Md5::new();
                h.update([id]);
                h.update(self.t.cfg.chap_secret.as_bytes());
                h.update(challenge);
                let expected = h.finalize();
                let got = unhex(&resp).unwrap_or_default();
                let user_ok = user.as_bytes().ct_eq(self.t.cfg.chap_user.as_bytes());
                let resp_ok = got.ct_eq(expected.as_slice());
                if !bool::from(user_ok & resp_ok) {
                    self.login_reply(&req, false, 0, &[], (0x02, 0x01))?;
                    return Ok(false);
                }
                self.authenticated = true;
            }
        } else if csg == 1 {
            if self.discovery {
                self.authenticated = true;
            }
            if !self.authenticated {
                self.login_reply(&req, false, 0, &[], (0x02, 0x01))?;
                return Ok(false);
            }
            for (k, v) in &kv {
                let reply: Option<String> = match k.as_str() {
                    "HeaderDigest" | "DataDigest" => Some("None".into()),
                    "MaxConnections" => Some("1".into()),
                    "InitialR2T" => {
                        self.initial_r2t = true;
                        Some("Yes".into())
                    }
                    "ImmediateData" => {
                        self.immediate_data = v == "Yes";
                        Some(v.clone())
                    }
                    "MaxRecvDataSegmentLength" => {
                        self.peer_max_recv = v.parse().unwrap_or(8192).clamp(512, 16 * 1024 * 1024);
                        None
                    }
                    "MaxBurstLength" => {
                        self.max_burst = v.parse::<u32>().unwrap_or(MAX_BURST).clamp(512, MAX_BURST);
                        Some(self.max_burst.to_string())
                    }
                    "FirstBurstLength" => {
                        self.first_burst = v.parse::<u32>().unwrap_or(FIRST_BURST).clamp(512, FIRST_BURST);
                        Some(self.first_burst.to_string())
                    }
                    "DefaultTime2Wait" => Some("2".into()),
                    "DefaultTime2Retain" => Some("0".into()),
                    "MaxOutstandingR2T" => Some("1".into()),
                    "DataPDUInOrder" | "DataSequenceInOrder" => Some("Yes".into()),
                    "ErrorRecoveryLevel" => Some("0".into()),
                    "IFMarker" | "OFMarker" => Some("No".into()),
                    "InitiatorName" | "InitiatorAlias" | "SessionType" | "TargetName" => None,
                    _ => Some("NotUnderstood".into()),
                };
                if let Some(r) = reply {
                    out.push((k.clone(), r));
                }
            }
            out.push(("MaxRecvDataSegmentLength".into(), OUR_MAX_RECV.to_string()));
            if !self.discovery {
                out.push(("TargetPortalGroupTag".into(), "1".into()));
            }
        }

        // Stay in the security stage until CHAP has succeeded.
        let transit = transit && self.authenticated;
        if transit && nsg == 3 {
            if !self.discovery {
                if self.t.session_busy.swap(true, Ordering::SeqCst) {
                    self.login_reply(&req, false, 0, &[], (0x03, 0x02))?; // out of resources
                    return Ok(false);
                }
                self.holds_session = true;
            }
            self.tsih = self.t.next_tsih();
            self.login_reply(&req, true, 3, &out, (0, 0))?;
            self.stage = Stage::FullFeature;
        } else {
            let go = transit && nsg > csg;
            if go && nsg == 1 {
                self.stage = Stage::Operational;
            }
            self.login_reply(&req, go, if go { nsg } else { 0 }, &out, (0, 0))?;
        }
        Ok(true)
    }

    // ----------------------------------------------------------- full feat.

    fn text(&mut self, req: Bhs, data: Vec<u8>) -> io::Result<()> {
        let kv = parse_kv(&data);
        let mut out = Vec::new();
        if kv.iter().any(|(k, _)| k == "SendTargets") {
            let port = self.s.local_addr().map(|a| a.port()).unwrap_or(3260);
            out.push(("TargetName".to_string(), self.t.cfg.target_name.clone()));
            out.push(("TargetAddress".to_string(), format!("127.0.0.1:{port},1")));
        }
        let mut r = Bhs::new(op::TEXT_RESP);
        r.0[1] = 0x80;
        r.set_u32(16, req.itt());
        r.set_u32(20, 0xffff_ffff);
        let sn = self.stat_sn;
        self.stat_sn = sn.wrapping_add(1);
        self.fill_sn(&mut r, sn);
        self.send(&r, &encode_kv(&out))
    }

    fn nop(&mut self, req: Bhs, data: Vec<u8>) -> io::Result<()> {
        if req.itt() == 0xffff_ffff {
            return Ok(());
        }
        let mut r = Bhs::new(op::NOP_IN);
        r.0[1] = 0x80;
        r.set_u32(16, req.itt());
        r.set_u32(20, 0xffff_ffff);
        let sn = self.stat_sn;
        self.stat_sn = sn.wrapping_add(1);
        self.fill_sn(&mut r, sn);
        let echo = &data[..data.len().min(self.peer_max_recv as usize)];
        self.send(&r, echo)
    }

    fn scsi(&mut self, req: Bhs, immediate: Vec<u8>) -> io::Result<()> {
        let flags = req.0[1];
        let write = flags & 0x20 != 0;
        let edtl = req.u32(20);
        let cdb: [u8; 16] = req.0[32..48].try_into().unwrap();
        let itt = req.itt();

        let mut wdata = Vec::new();
        if write {
            if edtl as usize > 32 * 1024 * 1024 {
                return self.respond(itt, scsi::Outcome::check(scsi::ILLEGAL_REQUEST, 0x24, 0), edtl, 0);
            }
            wdata = immediate;
            while (wdata.len() as u32) < edtl {
                let offset = wdata.len() as u32;
                let want = (edtl - offset).min(self.max_burst);
                let ttt = self.ttt;
                self.ttt = self.ttt.wrapping_add(1).max(1);
                let mut r2t = Bhs::new(op::R2T);
                r2t.0[1] = 0x80;
                r2t.0[8..16].copy_from_slice(&req.0[8..16]);
                r2t.set_u32(16, itt);
                r2t.set_u32(20, ttt);
                let sn = self.stat_sn;
                self.fill_sn(&mut r2t, sn);
                r2t.set_u32(36, 0);
                r2t.set_u32(40, offset);
                r2t.set_u32(44, want);
                self.send(&r2t, &[])?;
                let mut got = 0u32;
                while got < want {
                    let (b, d) = loop {
                        match self.read_pdu() {
                            Ok(x) => break x,
                            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                                if self.stop.load(Ordering::Relaxed) {
                                    return Err(e);
                                }
                            }
                            Err(e) => return Err(e),
                        }
                    };
                    if b.opcode() != op::DATA_OUT {
                        // Pipelined command from the initiator: run it after this one.
                        if self.pending.len() >= 256 {
                            return Err(io::Error::new(io::ErrorKind::InvalidData, "too many queued commands"));
                        }
                        self.pending.push_back((b, d));
                        continue;
                    }
                    if b.itt() != itt {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "Data-Out for unknown task"));
                    }
                    let off = b.u32(40);
                    if off as usize != wdata.len() {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "out-of-order Data-Out"));
                    }
                    got += d.len() as u32;
                    wdata.extend_from_slice(&d);
                    if b.0[1] & 0x80 != 0 {
                        break;
                    }
                }
                if got == 0 {
                    break;
                }
            }
            wdata.truncate(edtl as usize);
        }

        let outcome = scsi::execute(&*self.t.dev, &cdb, &wdata, &self.t.cfg);
        if outcome.status != 0 && std::env::var_os("HEXSEAL_ISCSI_DEBUG").is_some() {
            eprintln!("check cdb={:02x?} edtl={edtl} wlen={} flags={flags:02x} sense={:02x?}", &cdb[..10], wdata.len(), outcome.sense.get(..14));
        }
        if !write && outcome.status == 0 && !outcome.data.is_empty() && edtl > 0 {
            return self.data_in(&req, &outcome.data, edtl);
        }
        let transferred = if write { wdata.len() as u32 } else { outcome.data.len() as u32 };
        self.respond(itt, outcome, edtl, transferred)
    }

    fn data_in(&mut self, req: &Bhs, full: &[u8], edtl: u32) -> io::Result<()> {
        let itt = req.itt();
        let payload = &full[..full.len().min(edtl as usize)];
        let seg = self.peer_max_recv.min(OUR_MAX_RECV) as usize;
        let chunks: Vec<&[u8]> = if payload.is_empty() { vec![&[][..]] } else { payload.chunks(seg).collect() };
        let n = chunks.len();
        let mut offset = 0u32;
        for (i, c) in chunks.into_iter().enumerate() {
            let last = i + 1 == n;
            let mut r = Bhs::new(op::DATA_IN);
            r.0[1] = if last { 0x80 | 0x01 } else { 0 };
            if last {
                let (o, u) = residual(edtl, full.len() as u32);
                r.0[1] |= if o { 0x04 } else if u { 0x02 } else { 0 };
                r.0[3] = 0; // GOOD
                r.set_u32(44, edtl.abs_diff(full.len() as u32));
            }
            r.0[8..16].copy_from_slice(&req.0[8..16]);
            r.set_u32(16, itt);
            r.set_u32(20, 0xffff_ffff);
            if last {
                let sn = self.stat_sn;
                self.stat_sn = sn.wrapping_add(1);
                self.fill_sn(&mut r, sn);
            } else {
                r.set_u32(28, self.exp_cmd_sn);
                r.set_u32(32, self.max_cmd_sn());
            }
            r.set_u32(36, i as u32);
            r.set_u32(40, offset);
            offset += c.len() as u32;
            self.send(&r, c)?;
        }
        Ok(())
    }

    fn respond(&mut self, itt: u32, o: scsi::Outcome, edtl: u32, transferred: u32) -> io::Result<()> {
        let mut r = Bhs::new(op::SCSI_RESP);
        r.0[1] = 0x80;
        let (over, under) = residual(edtl, transferred);
        if o.status == 0 {
            r.0[1] |= if over { 0x04 } else if under { 0x02 } else { 0 };
            r.set_u32(44, edtl.abs_diff(transferred));
        }
        r.0[2] = 0;
        r.0[3] = o.status;
        r.set_u32(16, itt);
        let sn = self.stat_sn;
        self.stat_sn = sn.wrapping_add(1);
        self.fill_sn(&mut r, sn);
        let mut data = Vec::new();
        if !o.sense.is_empty() {
            data.extend_from_slice(&(o.sense.len() as u16).to_be_bytes());
            data.extend_from_slice(&o.sense);
        }
        self.send(&r, &data)
    }
}

fn residual(expected: u32, actual: u32) -> (bool, bool) {
    (actual > expected, actual < expected)
}
