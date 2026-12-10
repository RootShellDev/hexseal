//! Serves an in-memory disk for protocol testing: `cargo run --example memdisk -- <port> <MiB>`
use std::net::TcpListener;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};

use hexseal_iscsi::{BlockDevice, Config, IoError, Target};

struct Mem(RwLock<Vec<u8>>);
impl BlockDevice for Mem {
    fn block_size(&self) -> u32 { 4096 }
    fn blocks(&self) -> u64 { self.0.read().unwrap().len() as u64 / 4096 }
    fn read_only(&self) -> bool { false }
    fn read(&self, lba: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let d = self.0.read().unwrap();
        let o = lba as usize * 4096;
        buf.copy_from_slice(d.get(o..o + buf.len()).ok_or(IoError::OutOfRange)?);
        Ok(())
    }
    fn write(&self, lba: u64, data: &[u8]) -> Result<(), IoError> {
        let mut d = self.0.write().unwrap();
        let o = lba as usize * 4096;
        d.get_mut(o..o + data.len()).ok_or(IoError::OutOfRange)?.copy_from_slice(data);
        Ok(())
    }
    fn flush(&self) -> Result<(), IoError> { Ok(()) }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let port: u16 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(3260);
    let mib: usize = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(64);
    let dev = Arc::new(Mem(RwLock::new(vec![0u8; mib << 20])));
    let cfg = Config {
        target_name: "iqn.2026-12.org.rootshelldev:hexseal.test".into(),
        chap_user: "hexseal".into(),
        chap_secret: "TestSecret123456".into(),
        serial: "TEST0001".into(),
    };
    let t = Target::new(dev, cfg);
    let l = TcpListener::bind(("127.0.0.1", port)).unwrap();
    t.serve(l, Arc::new(AtomicBool::new(false))).unwrap();
}
