//! Whole-file signatures of flashable zips.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use tgzx_sign::keys::{generate_keypair, GenerateArgs};
use tgzx_sign::signers::ota::{sign, verify, Hash, OtaKey};

fn make(dir: &Path, comment: &str) -> PathBuf {
    let p = dir.join("a.zip");
    let mut w = zip::ZipWriter::new(std::fs::File::create(&p).unwrap());
    w.start_file("system.img", zip::write::SimpleFileOptions::default()).unwrap();
    w.write_all(&[7; 9000]).unwrap();
    if !comment.is_empty() {
        w.set_comment(comment);
    }
    w.finish().unwrap();
    p
}

fn own() -> (OtaKey, String, String) {
    let a = GenerateArgs { name: String::new(), key_type: "rsa".into(), common_name: "test".into(), organisation: String::new(), country: String::new(), validity_days: 100 };
    let k = generate_keypair(&a).unwrap();
    (OtaKey::new(k.private_pem.as_bytes(), &k.cert_pem).unwrap(), k.private_pem, k.cert_pem)
}

#[test]
fn a_signed_zip_verifies_and_still_opens() {
    let d = tempfile::tempdir().unwrap();
    let p = make(d.path(), "");
    assert!(verify(&p, None).unwrap_err().contains("not signed"));
    sign(&p, &OtaKey::testkey()).unwrap();
    let s = verify(&p, None).unwrap();
    assert!(s.testkey && s.key == "testkey");
    // the certificate of the test key is signed with SHA-1, and recoveries follow it
    assert_eq!(s.hash, Hash::Sha1);
    let mut z = zip::ZipArchive::new(std::fs::File::open(&p).unwrap()).unwrap();
    let mut b = Vec::new();
    z.by_name("system.img").unwrap().read_to_end(&mut b).unwrap();
    assert_eq!(b, [7; 9000]);
}

#[test]
fn an_own_key_replaces_the_signature_and_is_told_apart() {
    let d = tempfile::tempdir().unwrap();
    let p = make(d.path(), "");
    let bare = std::fs::read(&p).unwrap();
    let (k, _, cert) = own();
    sign(&p, &OtaKey::testkey()).unwrap();
    sign(&p, &k).unwrap();
    let s = verify(&p, Some(&cert)).unwrap();
    assert!(!s.testkey && s.key == k.name() && s.hash == Hash::Sha256);
    assert!(verify(&p, Some(OtaKey::testkey().cert_pem())).is_err());
    // only the comment is new
    assert_eq!(std::fs::read(&p).unwrap()[..bare.len() - 2], bare[..bare.len() - 2]);
}

#[test]
fn every_changed_byte_is_found() {
    let d = tempfile::tempdir().unwrap();
    let p = make(d.path(), "");
    let bare = std::fs::metadata(&p).unwrap().len() as usize;
    sign(&p, &OtaKey::testkey()).unwrap();
    let good = std::fs::read(&p).unwrap();
    for at in (0..bare - 2).step_by(7).chain([bare - 3]) {
        let mut b = good.clone();
        b[at] ^= 1;
        std::fs::write(&p, &b).unwrap();
        assert!(verify(&p, None).is_err(), "byte {at}");
    }
    std::fs::write(&p, &good[..good.len() - 1]).unwrap();
    assert!(verify(&p, None).is_err());
}

#[test]
fn files_that_cannot_be_signed_stay_as_they_are() {
    let d = tempfile::tempdir().unwrap();
    let p = make(d.path(), "hello");
    let before = std::fs::read(&p).unwrap();
    assert!(sign(&p, &OtaKey::testkey()).unwrap_err().contains("comment"));
    assert_eq!(std::fs::read(&p).unwrap(), before);
    std::fs::write(&p, b"PK").unwrap();
    assert!(sign(&p, &OtaKey::testkey()).is_err());
}

#[test]
fn a_key_needs_its_own_certificate() {
    let (_, key, _) = own();
    let (_, _, other) = own();
    assert!(OtaKey::new(key.as_bytes(), &other).unwrap_err().contains("another key"));
    assert!(OtaKey::new(b"nothing", &other).is_err());
}
