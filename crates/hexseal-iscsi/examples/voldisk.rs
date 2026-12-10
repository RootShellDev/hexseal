//! Serves a real HexSeal volume over iSCSI for end-to-end testing.
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use hexseal_core::volume::{CreateOptions, Credentials, Volume};
use hexseal_iscsi::{BlockDevice, Config, IoError, Target};

struct Dev(Volume);
impl BlockDevice for Dev {
    fn block_size(&self) -> u32 { 4096 }
    fn blocks(&self) -> u64 { self.0.sector_count() }
    fn read_only(&self) -> bool { self.0.is_read_only() }
    fn read(&self, lba: u64, buf: &mut [u8]) -> Result<(), IoError> { self.0.read_sectors(lba, buf).map_err(|_| IoError::Corrupt) }
    fn write(&self, lba: u64, d: &[u8]) -> Result<(), IoError> {
        self.0.write_sectors(lba, d).map_err(|e| if matches!(e, hexseal_core::Error::WriteProtected) { IoError::WriteProtected } else { IoError::Other })
    }
    fn flush(&self) -> Result<(), IoError> { self.0.flush().map_err(|_| IoError::Other) }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let path = PathBuf::from(&a[1]);
    let port: u16 = a[2].parse().unwrap();
    let protect = a.get(3).is_some();
    let kf: &[PathBuf] = &[];
    let o = Credentials { password: "outer", keyfiles: kf, pim: 1 };
    let h = Credentials { password: "hidden", keyfiles: kf, pim: 1 };
    if !path.exists() {
        Volume::create(&path, &CreateOptions { size: 48 << 20, outer: o, hidden: Some((16 << 20, h)) }, &(), &AtomicBool::new(false)).unwrap();
    }
    let v = Volume::open(&path, &o, if protect { Some(&h) } else { None }, false).unwrap();
    let cfg = Config { target_name: "iqn.2026-12.org.rootshelldev:hexseal.vol".into(), chap_user: "hexseal".into(), chap_secret: "TestSecret123456".into(), serial: "VOL1".into() };
    Target::new(Arc::new(Dev(v)), cfg).serve(TcpListener::bind(("127.0.0.1", port)).unwrap(), Arc::new(AtomicBool::new(false))).unwrap();
}
