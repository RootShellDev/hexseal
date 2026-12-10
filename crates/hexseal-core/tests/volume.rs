use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use hexseal_core::volume::*;
use hexseal_core::Error;

const NO: &[PathBuf] = &[];
fn cred(p: &str) -> Credentials<'_> {
    Credentials { password: p, keyfiles: NO, pim: 1 }
}
fn pattern(seed: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}
const MB: u64 = 1024 * 1024;

#[test]
fn outer_volume_roundtrip_and_wrong_password() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("tresor.hxv");
    Volume::create(&p, &CreateOptions { size: 8 * MB, outer: cred("außen"), hidden: None }, &(), &AtomicBool::new(false)).unwrap();
    let v = Volume::open(&p, &cred("außen"), None, false).unwrap();
    assert_eq!(v.kind, Kind::Outer);
    assert!(v.sector_count() >= MIN_SECTORS);
    // Fresh sectors read back as zeros.
    let mut buf = vec![1u8; SECTOR * 3];
    v.read_sectors(10, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0));
    let data = pattern(7, SECTOR * 5);
    v.write_sectors(100, &data).unwrap();
    let mut back = vec![0u8; SECTOR * 5];
    v.read_sectors(100, &mut back).unwrap();
    assert_eq!(back, data);
    assert!(v.read_sectors(v.sector_count(), &mut vec![0u8; SECTOR]).is_err());
    drop(v);
    assert!(matches!(Volume::open(&p, &cred("falsch"), None, false), Err(Error::WrongCredentials)));
    let v = Volume::open(&p, &cred("außen"), None, true).unwrap();
    assert!(v.write_sectors(0, &vec![0u8; SECTOR]).is_err());
}

#[test]
fn hidden_volume_and_protection() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("tresor.hxv");
    Volume::create(&p, &CreateOptions { size: 12 * MB, outer: cred("decoy"), hidden: Some((4 * MB, cred("geheim"))) }, &(), &AtomicBool::new(false)).unwrap();

    let h = Volume::open(&p, &cred("geheim"), None, false).unwrap();
    assert_eq!(h.kind, Kind::Hidden);
    assert_eq!(h.size_bytes(), 4 * MB);
    let secret = pattern(42, SECTOR * 4);
    h.write_sectors(3, &secret).unwrap();
    drop(h);

    // Outer volume with protection: writing into the hidden area is refused.
    let o = Volume::open(&p, &cred("decoy"), Some(&cred("geheim")), false).unwrap();
    assert_eq!(o.kind, Kind::Outer);
    assert!(o.is_protected());
    let last = o.sector_count() - 1;
    assert!(o.write_sectors(last, &vec![9u8; SECTOR]).is_err());
    o.write_sectors(0, &vec![9u8; SECTOR]).unwrap();
    drop(o);
    // Wrong protection password is rejected rather than silently ignored.
    assert!(Volume::open(&p, &cred("decoy"), Some(&cred("nope")), false).is_err());

    let h = Volume::open(&p, &cred("geheim"), None, false).unwrap();
    let mut back = vec![0u8; SECTOR * 4];
    h.read_sectors(3, &mut back).unwrap();
    assert_eq!(back, secret);
}

#[test]
fn no_plaintext_structure_in_file() {
    let t = tempfile::tempdir().unwrap();
    for (name, hidden) in [("a", None), ("b", Some((2 * MB, cred("h"))))] {
        let p = t.path().join(name);
        Volume::create(&p, &CreateOptions { size: 6 * MB, outer: cred("o"), hidden }, &(), &AtomicBool::new(false)).unwrap();
        let raw = fs::read(&p).unwrap();
        assert!(!raw.windows(4).any(|w| w == b"HXV1"));
        assert!(!raw.windows(4096).take(2000).any(|w| w.iter().all(|&b| b == 0)));
        // Byte histogram of the whole file is close to uniform.
        let mut hist = [0u64; 256];
        raw.iter().for_each(|&b| hist[b as usize] += 1);
        let exp = raw.len() as f64 / 256.0;
        assert!(hist.iter().all(|&c| (c as f64 - exp).abs() < exp * 0.05), "{name}");
    }
}

#[test]
fn tampering_is_detected() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("t");
    Volume::create(&p, &CreateOptions { size: 4 * MB, outer: cred("pw"), hidden: None }, &(), &AtomicBool::new(false)).unwrap();
    let v = Volume::open(&p, &cred("pw"), None, false).unwrap();
    v.write_sectors(5, &pattern(1, SECTOR)).unwrap();
    v.write_sectors(6, &pattern(2, SECTOR)).unwrap();
    drop(v);
    // Flip one byte inside sector 5.
    let off = 128 * 1024 + 5 * PHYS as u64 + 100;
    let mut f = fs::OpenOptions::new().read(true).write(true).open(&p).unwrap();
    f.seek(SeekFrom::Start(off)).unwrap();
    f.write_all(&[0xFF]).unwrap();
    drop(f);
    let v = Volume::open(&p, &cred("pw"), None, false).unwrap();
    // Outer volume: no error (deniability), but the data is no longer the original.
    let mut bad = vec![0u8; SECTOR];
    v.read_sectors(5, &mut bad).unwrap();
    assert_ne!(bad, pattern(1, SECTOR));
    let mut ok = vec![0u8; SECTOR];
    v.read_sectors(6, &mut ok).unwrap();
    assert_eq!(ok, pattern(2, SECTOR));
    drop(v);
    // Swapping two sectors is detected too.
    let raw = fs::read(&p).unwrap();
    let s = |i: u64| (128 * 1024 + i * PHYS as u64) as usize;
    let mut sw = raw.clone();
    sw[s(6)..s(7)].copy_from_slice(&raw[s(7)..s(8)]);
    sw[s(7)..s(8)].copy_from_slice(&raw[s(6)..s(7)]);
    fs::write(&p, &sw).unwrap();
    let v = Volume::open(&p, &cred("pw"), None, false).unwrap();
    let mut x = vec![0u8; SECTOR];
    v.read_sectors(6, &mut x).unwrap();
    assert_ne!(x, pattern(2, SECTOR));
}

#[test]
fn hidden_volume_is_strict_and_outer_view_is_deniable() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("t");
    Volume::create(&p, &CreateOptions { size: 8 * MB, outer: cred("o"), hidden: Some((2 * MB, cred("h"))) }, &(), &AtomicBool::new(false)).unwrap();
    let h = Volume::open(&p, &cred("h"), None, false).unwrap();
    h.write_sectors(1, &pattern(9, SECTOR)).unwrap();
    drop(h);
    // The outer volume can read its whole range, hidden area included, without errors.
    let o = Volume::open(&p, &cred("o"), None, true).unwrap();
    let mut all = vec![0u8; o.sector_count() as usize * SECTOR];
    o.read_sectors(0, &mut all).unwrap();
    drop(o);
    // Flip a byte in the hidden volume's sector 1: the hidden volume refuses it.
    let raw = fs::read(&p).unwrap();
    let total = raw.len() as u64;
    let outer_sectors = (total - 256 * 1024) / PHYS as u64;
    let hidden_sectors = 2 * MB / SECTOR as u64;
    let off = 128 * 1024 + (outer_sectors - hidden_sectors + 1) * PHYS as u64 + 50;
    let mut f = fs::OpenOptions::new().write(true).open(&p).unwrap();
    f.seek(SeekFrom::Start(off)).unwrap();
    f.write_all(&[raw[off as usize] ^ 1]).unwrap();
    drop(f);
    let h = Volume::open(&p, &cred("h"), None, false).unwrap();
    assert!(matches!(h.read_sectors(1, &mut vec![0u8; SECTOR]), Err(Error::Tampered)));
}

#[test]
fn change_password_and_restore_backup_header() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("t");
    Volume::create(&p, &CreateOptions { size: 6 * MB, outer: cred("alt"), hidden: Some((2 * MB, cred("h"))) }, &(), &AtomicBool::new(false)).unwrap();
    assert_eq!(change_credentials(&p, &cred("alt"), &cred("neu")).unwrap(), Kind::Outer);
    assert!(Volume::open(&p, &cred("alt"), None, false).is_err());
    Volume::open(&p, &cred("neu"), None, false).unwrap();
    assert_eq!(Volume::open(&p, &cred("h"), None, false).unwrap().kind, Kind::Hidden);
    // Destroy the primary outer header; the backup still opens the volume.
    let mut f = fs::OpenOptions::new().write(true).open(&p).unwrap();
    f.write_all(&vec![0u8; 4096]).unwrap();
    drop(f);
    Volume::open(&p, &cred("neu"), None, false).unwrap();
    restore_headers(&p, &cred("neu")).unwrap();
    let raw = fs::read(&p).unwrap();
    assert!(raw[..4096].iter().any(|&b| b != 0));
}
