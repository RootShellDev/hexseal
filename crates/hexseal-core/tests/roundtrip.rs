use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use hexseal_core::ops::{NoProgress, change_protection, sanitize_name};
use hexseal_core::*;

const FAST: KdfParams = KdfParams { m_kib: 64 * 1024, t: 2, p: 1 };
const CHUNK: u32 = 64 * 1024;

fn opts(suite: Suite) -> EncryptOptions {
    EncryptOptions { suite, chunk_size: CHUNK, hide_name: false, verify: true }
}

fn pw<'a>(p: &'a str, kf: &'a [PathBuf]) -> Protector<'a> {
    Protector::Password { password: p, keyfiles: kf, params: FAST }
}

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 + i / 7) as u8).collect()
}

fn enc_file(dir: &Path, name: &str, content: &[u8], prot: &[Protector], suite: Suite) -> PathBuf {
    let src = dir.join(name);
    fs::write(&src, content).unwrap();
    let out = dir.join("enc");
    encrypt_path(&src, &out, prot, &opts(suite), &NoProgress, &AtomicBool::new(false)).unwrap().output
}

#[test]
fn file_roundtrip_boundaries_both_suites() {
    for suite in [Suite::XChaCha20Poly1305, Suite::CascadeAesXChaCha] {
        for n in [0usize, 1, 65_535, 65_536, 65_537, 3 * 65_536, 200_001] {
            let t = tempfile::tempdir().unwrap();
            let content = data(n);
            let hxs = enc_file(t.path(), "bild.jpg", &content, &[pw("Korrekt Pferd Batterie", &[])], suite);
            let out = t.path().join("dec");
            let r = decrypt_file(&hxs, &out, &Unlock::Password { password: "Korrekt Pferd Batterie", keyfiles: &[] }, &NoProgress, &AtomicBool::new(false)).unwrap();
            assert_eq!(r.output.file_name().unwrap(), "bild.jpg");
            assert_eq!(fs::read(&r.output).unwrap(), content, "suite {suite:?} size {n}");
        }
    }
}

#[test]
fn wrong_password_rejected() {
    let t = tempfile::tempdir().unwrap();
    let hxs = enc_file(t.path(), "a.txt", b"geheim", &[pw("richtig", &[])], Suite::XChaCha20Poly1305);
    let e = decrypt_file(&hxs, &t.path().join("d"), &Unlock::Password { password: "falsch", keyfiles: &[] }, &NoProgress, &AtomicBool::new(false)).unwrap_err();
    assert!(matches!(e, Error::WrongCredentials));
    assert!(!t.path().join("d").join("a.txt").exists());
}

#[test]
fn every_byte_flip_is_detected() {
    let t = tempfile::tempdir().unwrap();
    let content = data(70_000);
    let hxs = enc_file(t.path(), "x.bin", &content, &[pw("pw", &[])], Suite::XChaCha20Poly1305);
    let orig = fs::read(&hxs).unwrap();
    // Sample positions across header, slot, first and last chunk.
    for pos in (0..orig.len()).step_by(997).chain([orig.len() - 1]) {
        let mut bad = orig.clone();
        bad[pos] ^= 0x01;
        let p = t.path().join("bad.hxs");
        fs::write(&p, &bad).unwrap();
        let out = t.path().join(format!("o{pos}"));
        let r = decrypt_file(&p, &out, &Unlock::Password { password: "pw", keyfiles: &[] }, &NoProgress, &AtomicBool::new(false));
        assert!(r.is_err(), "flip at {pos} not detected");
        // No plaintext may be left behind.
        if out.exists() {
            assert_eq!(fs::read_dir(&out).unwrap().count(), 0, "leftover at {pos}");
        }
    }
}

#[test]
fn truncation_and_extension_detected() {
    let t = tempfile::tempdir().unwrap();
    let hxs = enc_file(t.path(), "x.bin", &data(3 * 65_536 + 10), &[pw("pw", &[])], Suite::XChaCha20Poly1305);
    let orig = fs::read(&hxs).unwrap();
    let chunk_ct = 65_536 + 16;
    for cut in [1usize, 10, chunk_ct, chunk_ct + 5] {
        let p = t.path().join("cut.hxs");
        fs::write(&p, &orig[..orig.len() - cut]).unwrap();
        assert!(decrypt_file(&p, &t.path().join("o"), &Unlock::Password { password: "pw", keyfiles: &[] }, &NoProgress, &AtomicBool::new(false)).is_err(), "cut {cut}");
    }
    let mut f = fs::OpenOptions::new().append(true).open(&hxs).unwrap();
    f.write_all(&[0u8; 32]).unwrap();
    assert!(decrypt_file(&hxs, &t.path().join("o2"), &Unlock::Password { password: "pw", keyfiles: &[] }, &NoProgress, &AtomicBool::new(false)).is_err());
}

#[test]
fn keyfiles_required_and_order_independent() {
    let t = tempfile::tempdir().unwrap();
    let k1 = t.path().join("k1.png");
    let k2 = t.path().join("k2.dat");
    fs::write(&k1, data(5000)).unwrap();
    fs::write(&k2, b"zweiter keyfile").unwrap();
    let kfs = vec![k1.clone(), k2.clone()];
    let hxs = enc_file(t.path(), "doc.pdf", b"inhalt", &[pw("pw", &kfs)], Suite::XChaCha20Poly1305);
    let none: Vec<PathBuf> = vec![];
    assert!(decrypt_file(&hxs, &t.path().join("a"), &Unlock::Password { password: "pw", keyfiles: &none }, &NoProgress, &AtomicBool::new(false)).is_err());
    let rev = vec![k2, k1];
    let r = decrypt_file(&hxs, &t.path().join("b"), &Unlock::Password { password: "pw", keyfiles: &rev }, &NoProgress, &AtomicBool::new(false)).unwrap();
    assert_eq!(fs::read(r.output).unwrap(), b"inhalt");
}

#[test]
fn folder_roundtrip_with_unicode_and_nesting() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("Urlaubsfotos Ä");
    fs::create_dir_all(root.join("Tag 1/Strand")).unwrap();
    fs::create_dir_all(root.join("leer")).unwrap();
    fs::write(root.join("Tag 1/Strand/möwe.jpg"), data(150_000)).unwrap();
    fs::write(root.join("notiz.txt"), b"hallo").unwrap();
    let long = "x".repeat(150);
    fs::write(root.join(format!("{long}.bin")), data(10)).unwrap();
    let out = t.path().join("enc");
    let e = encrypt_path(&root, &out, &[pw("pw", &[])], &opts(Suite::CascadeAesXChaCha), &NoProgress, &AtomicBool::new(false)).unwrap();
    assert_eq!(e.output.file_name().unwrap(), "Urlaubsfotos Ä.hxs");
    let d = decrypt_file(&e.output, &t.path().join("dec"), &Unlock::Password { password: "pw", keyfiles: &[] }, &NoProgress, &AtomicBool::new(false)).unwrap();
    assert!(d.is_dir);
    assert_eq!(fs::read(d.output.join("Tag 1/Strand/möwe.jpg")).unwrap(), data(150_000));
    assert_eq!(fs::read(d.output.join("notiz.txt")).unwrap(), b"hallo");
    assert!(d.output.join("leer").is_dir());
    assert_eq!(fs::read(d.output.join(format!("{long}.bin"))).unwrap(), data(10));
    // No temp directories left behind.
    let left: Vec<_> = fs::read_dir(t.path().join("dec")).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(left.len(), 1, "{left:?}");
}

#[test]
fn hybrid_pq_recipients() {
    let t = tempfile::tempdir().unwrap();
    let alice = Identity::generate("Alice");
    let bob = Identity::generate("Bob");
    let eve = Identity::generate("Eve");
    let pa = PublicKey::from_armored(&alice.public().to_armored()).unwrap();
    assert_eq!(pa, *alice.public());
    assert_eq!(pa.label, "Alice");
    let hxs = enc_file(t.path(), "vertrag.docx", b"pq geheim", &[Protector::Recipient(&pa), Protector::Recipient(bob.public()), pw("backup", &[])], Suite::XChaCha20Poly1305);
    for (i, id) in [&alice, &bob].iter().enumerate() {
        let r = decrypt_file(&hxs, &t.path().join(format!("d{i}")), &Unlock::Identity(id), &NoProgress, &AtomicBool::new(false)).unwrap();
        assert_eq!(fs::read(r.output).unwrap(), b"pq geheim");
    }
    assert!(matches!(decrypt_file(&hxs, &t.path().join("e"), &Unlock::Identity(&eve), &NoProgress, &AtomicBool::new(false)), Err(Error::WrongCredentials)));
    let r = decrypt_file(&hxs, &t.path().join("p"), &Unlock::Password { password: "backup", keyfiles: &[] }, &NoProgress, &AtomicBool::new(false)).unwrap();
    assert_eq!(fs::read(r.output).unwrap(), b"pq geheim");
}

#[test]
fn identity_export_import() {
    let id = Identity::generate("Heiko PC");
    let blob = id.export_protected("schlüssel-passwort", FAST).unwrap();
    assert!(Identity::import_protected(&blob, "falsch").is_err());
    let back = Identity::import_protected(&blob, "schlüssel-passwort").unwrap();
    assert_eq!(back.public(), id.public());
    assert_eq!(back.label, "Heiko PC");
}

#[test]
fn unicode_password_normalization() {
    let t = tempfile::tempdir().unwrap();
    let nfc = "M\u{00FC}nchen"; // ü precomposed
    let nfd = "Mu\u{0308}nchen"; // u + combining diaeresis
    let hxs = enc_file(t.path(), "a", b"x", &[pw(nfc, &[])], Suite::XChaCha20Poly1305);
    assert!(decrypt_file(&hxs, &t.path().join("d"), &Unlock::Password { password: nfd, keyfiles: &[] }, &NoProgress, &AtomicBool::new(false)).is_ok());
}

#[test]
fn hidden_name_and_change_password() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("Steuer 2026.pdf");
    fs::write(&src, data(80_000)).unwrap();
    let mut o = opts(Suite::XChaCha20Poly1305);
    o.hide_name = true;
    let e = encrypt_path(&src, &t.path().join("enc"), &[pw("alt", &[])], &o, &NoProgress, &AtomicBool::new(false)).unwrap();
    assert!(!e.output.to_string_lossy().contains("Steuer"));
    change_protection(&e.output, &Unlock::Password { password: "alt", keyfiles: &[] }, &[pw("neu", &[])], &NoProgress, &AtomicBool::new(false)).unwrap();
    assert!(decrypt_file(&e.output, &t.path().join("x"), &Unlock::Password { password: "alt", keyfiles: &[] }, &NoProgress, &AtomicBool::new(false)).is_err());
    let d = decrypt_file(&e.output, &t.path().join("y"), &Unlock::Password { password: "neu", keyfiles: &[] }, &NoProgress, &AtomicBool::new(false)).unwrap();
    assert_eq!(d.output.file_name().unwrap(), "Steuer 2026.pdf");
    assert_eq!(fs::read(d.output).unwrap(), data(80_000));
}

#[test]
fn cancel_leaves_nothing() {
    let t = tempfile::tempdir().unwrap();
    let src = t.path().join("gross.bin");
    fs::write(&src, data(4_000_000)).unwrap();
    let out = t.path().join("enc");
    let r = encrypt_path(&src, &out, &[pw("pw", &[])], &opts(Suite::XChaCha20Poly1305), &NoProgress, &AtomicBool::new(true));
    assert!(matches!(r, Err(Error::Cancelled)));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
}

#[test]
fn header_param_dos_rejected() {
    let t = tempfile::tempdir().unwrap();
    let hxs = enc_file(t.path(), "a", b"x", &[pw("pw", &[])], Suite::XChaCha20Poly1305);
    // Slot starts after magic(8)+suite(1)+chunk(4)+id(32)+count(1)+type(1)+kdf(1) = 48
    let mut f = fs::OpenOptions::new().write(true).open(&hxs).unwrap();
    f.seek(SeekFrom::Start(48)).unwrap();
    f.write_all(&u32::MAX.to_le_bytes()).unwrap();
    drop(f);
    assert!(matches!(inspect(&hxs), Err(Error::Malformed(_))));
}

#[test]
fn names_are_sanitized() {
    assert_eq!(sanitize_name("../../evil"), "evil");
    assert_eq!(sanitize_name("..\\..\\win.ini"), "win.ini");
    assert_eq!(sanitize_name("CON.txt"), "_CON.txt");
    assert_eq!(sanitize_name("a:b?.txt. "), "a_b_.txt");
    assert_eq!(sanitize_name(".."), "decrypted");
}

#[test]
fn password_generator() {
    use hexseal_core::password::*;
    let o = GenOptions { length: 24, upper: true, digits: true, symbols: true };
    let a = generate(o);
    let b = generate(o);
    assert_eq!(a.chars().count(), 24);
    assert_ne!(*a, *b);
    assert!(entropy_bits(o) > 140.0);
}
