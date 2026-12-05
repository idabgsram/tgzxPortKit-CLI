//! Streaming read/write of ext4 file content (no whole-file buffers).

mod common;

use common::{find, CTX};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use tgzx_fs::ext4::creator::Ext4Creator;
use tgzx_fs::ext4::Ext4Image;

const ROOT: u32 = 2;
const SIZES: [usize; 6] = [0, 1, 4095, 4096, 4097, 5 << 20];
const UUID: Option<[u8; 16]> = Some([9u8; 16]);

fn content(len: usize, seed: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 31 + seed) % 253) as u8).collect()
}

/// Reader yielding byte i = (i * 31 % 253) for `len` bytes, without holding them.
struct Gen {
    pos: u64,
    len: u64,
}
impl Read for Gen {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = (self.len - self.pos).min(buf.len() as u64) as usize;
        for (k, b) in buf[..n].iter_mut().enumerate() {
            *b = (((self.pos + k as u64) * 31) % 253) as u8;
        }
        self.pos += n as u64;
        Ok(n)
    }
}

struct HashW(Sha256, u64);
impl Write for HashW {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.update(b);
        self.1 += b.len() as u64;
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn ino_of(img: &Ext4Image, path: &str) -> u32 {
    let tree = img.build_tree().unwrap();
    find(&tree, path).unwrap_or_else(|| panic!("{path} missing")).id as u32
}

fn build(streaming: bool) -> Vec<u8> {
    let mut c = Ext4Creator::new_for_file_count_with_params(32 << 20, 50, None, UUID).unwrap();
    for (i, &n) in SIZES.iter().enumerate() {
        let data = content(n, i);
        let name = format!("f{n}");
        if streaming {
            c.add_file_from_reader(ROOT, &name, n as u64, &mut &data[..], 0o644, 0, 0, 0, Some(CTX))
                .unwrap();
        } else {
            c.add_file(ROOT, &name, &data, 0o644, 0, 0, 0, Some(CTX)).unwrap();
        }
    }
    c.finish()
}

#[test]
fn read_file_to_matches_read_file() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("a.img");
    std::fs::write(&p, build(false)).unwrap();
    let img = Ext4Image::open(&p).unwrap();
    for (i, &n) in SIZES.iter().enumerate() {
        let ino = ino_of(&img, &format!("f{n}"));
        let mut out = Vec::new();
        let written = img.read_file_to(ino, &mut out).unwrap();
        assert_eq!(written, n as u64);
        assert_eq!(out, img.read_file(ino).unwrap());
        assert_eq!(out, content(n, i));
        assert_eq!(img.file_size(ino).unwrap(), n as u64);
    }
}

#[test]
fn add_file_from_reader_matches_add_file() {
    assert!(build(true) == build(false), "streamed image differs from add_file image");
}

#[test]
fn add_file_from_reader_short_input_is_error() {
    let mut c = Ext4Creator::new_for_file_count(16 << 20, 20).unwrap();
    let data = content(10_000, 0);
    let r = c.add_file_from_reader(ROOT, "short", 10_001, &mut &data[..], 0o644, 0, 0, 0, None);
    assert!(r.is_err());
    c.add_file(ROOT, "ok", b"fine", 0o644, 0, 0, 0, None).unwrap();

    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("a.img");
    std::fs::write(&p, c.finish()).unwrap();
    let img = Ext4Image::open(&p).unwrap();
    let tree = img.build_tree().unwrap();
    assert!(find(&tree, "short").is_none());
    assert_eq!(img.read_file(ino_of(&img, "ok")).unwrap(), b"fine");
}

#[test]
fn big_file_roundtrip_streams() {
    const N: u64 = 200 << 20;
    let t = tempfile::tempdir().unwrap();
    let a = t.path().join("a.img");
    let mut c = Ext4Creator::create_in_file(&a, 512 << 20, 10).unwrap();
    c.add_file_from_reader(ROOT, "big", N, &mut Gen { pos: 0, len: N }, 0o644, 0, 0, 0, Some(CTX))
        .unwrap();
    c.finish_file().unwrap();

    let mut want = HashW(Sha256::new(), 0);
    std::io::copy(&mut Gen { pos: 0, len: N }, &mut want).unwrap();
    let want = want.0.finalize();

    let img = Ext4Image::open(&a).unwrap();
    let mut got = HashW(Sha256::new(), 0);
    assert_eq!(img.read_file_to(ino_of(&img, "big"), &mut got).unwrap(), N);
    assert_eq!(got.0.finalize(), want);

    let b = t.path().join("b.img");
    let mut c2 = Ext4Creator::create_in_file(&b, 512 << 20, 10).unwrap();
    img.copy_tree_to(&mut c2, &img.build_tree().unwrap()).unwrap();
    c2.finish_file().unwrap();
    let img2 = Ext4Image::open(&b).unwrap();
    let mut got2 = HashW(Sha256::new(), 0);
    img2.read_file_to(ino_of(&img2, "big"), &mut got2).unwrap();
    assert_eq!(got2.0.finalize(), want);
}
