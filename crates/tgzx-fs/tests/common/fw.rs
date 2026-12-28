//! Tiny synthetic firmware containers: Sony `.sin`, LG DZ / KDZ.
#![allow(dead_code)]

use std::io::Write;

use md5::{Digest as _, Md5};
use sha2::Sha256;

pub fn pattern(len: usize, seed: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 7 + seed * 13 + i / 251) % 251) as u8).collect()
}

// ── tar ─────────────────────────────────────────────────────────────────────

/// ustar entry header + data, padded to 512.
pub fn tar_entry(name: &str, data: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..108].copy_from_slice(b"0000755\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[156] = b'0';
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let mut v = h.to_vec();
    v.extend_from_slice(data);
    v.resize(v.len().div_ceil(512) * 512, 0);
    v
}

pub fn tar(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut v = Vec::new();
    for (n, d) in files {
        v.extend(tar_entry(n, d));
    }
    v.extend([0u8; 1024]);
    v
}

pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

// ── Sony sin ────────────────────────────────────────────────────────────────

pub enum Chunk {
    Raw(Vec<u8>),
    Fill([u8; 4], u32),
    Skip(u32),
    Crc,
    /// Raw data stored as one LZ4 block (chunk type 0xCAC5).
    Lz4(Vec<u8>),
    /// A chunk type nobody defines, with 4 data bytes.
    Unknown(u16),
}

pub const BLK: usize = 4096;

/// Android sparse image of `total_blks` blocks.
pub fn sparse(total_blks: u32, chunks: &[Chunk]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(0xED26FF3Au32.to_le_bytes());
    v.extend(1u16.to_le_bytes());
    v.extend(0u16.to_le_bytes());
    v.extend(28u16.to_le_bytes());
    v.extend(12u16.to_le_bytes());
    v.extend((BLK as u32).to_le_bytes());
    v.extend(total_blks.to_le_bytes());
    v.extend((chunks.len() as u32).to_le_bytes());
    v.extend(0u32.to_le_bytes());
    for c in chunks {
        let (t, blocks, data): (u16, u32, Vec<u8>) = match c {
            Chunk::Raw(d) => (0xCAC1, (d.len() / BLK) as u32, d.clone()),
            Chunk::Fill(p, n) => (0xCAC2, *n, p.to_vec()),
            Chunk::Skip(n) => (0xCAC3, *n, vec![]),
            Chunk::Crc => (0xCAC4, 0, vec![0; 4]),
            Chunk::Lz4(d) => (0xCAC5, (d.len() / BLK) as u32, lz4_flex::block::compress(d)),
            Chunk::Unknown(t) => (*t, 1, vec![0; 4]),
        };
        v.extend(t.to_le_bytes());
        v.extend(0u16.to_le_bytes());
        v.extend(blocks.to_le_bytes());
        v.extend((12 + data.len() as u32).to_le_bytes());
        v.extend(data);
    }
    v
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = content.len();
    if n < 128 {
        v.push(n as u8);
    } else if n < 256 {
        v.extend([0x81, n as u8]);
    } else {
        v.extend([0x82, (n >> 8) as u8, n as u8]);
    }
    v.extend(content);
    v
}

/// CMS signed data whose content is the SHA-256 of every part (no signer: nothing checks it).
pub fn cms(parts: &[Vec<u8>]) -> Vec<u8> {
    let hashes: Vec<u8> = parts.iter().flat_map(|p| Sha256::digest(p).to_vec()).collect();
    let oid_signed = der(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
    let oid_data = der(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]);
    let oid_sha256 = der(0x06, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]);
    let encap = der(0x30, &[oid_data, der(0xA0, &der(0x04, &hashes))].concat());
    let signed = der(0x30, &[der(0x02, &[1]), der(0x31, &der(0x30, &oid_sha256)), encap, der(0x31, &[])].concat());
    der(0x30, &[oid_signed, der(0xA0, &signed)].concat())
}

/// `.sin` tar of image `name`: the signature file, then the parts.
pub fn sin(name: &str, parts: &[Vec<u8>]) -> Vec<u8> {
    let mut files = vec![(format!("{name}.cms"), cms(parts))];
    for (i, p) in parts.iter().enumerate() {
        files.push((format!("{name}.{i:03}"), p.clone()));
    }
    tar(&files)
}

// ── LG DZ / KDZ ─────────────────────────────────────────────────────────────

/// GPT (protective MBR left empty, header in sector 1, entries from sector 2) of `len` bytes.
pub fn gpt(sector: usize, parts: &[(&str, u64, u64)], len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    let h = sector;
    v[h..h + 8].copy_from_slice(b"EFI PART");
    v[h + 8..h + 12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    v[h + 12..h + 16].copy_from_slice(&92u32.to_le_bytes());
    v[h + 72..h + 80].copy_from_slice(&2u64.to_le_bytes());
    v[h + 80..h + 84].copy_from_slice(&(parts.len() as u32 + 1).to_le_bytes()); // one unused entry
    v[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
    for (i, (name, first, last)) in parts.iter().enumerate() {
        let e = 2 * sector + (i + 1) * 128; // entry 0 stays unused (zero type GUID)
        v[e..e + 16].copy_from_slice(&[0xA5; 16]);
        v[e + 16..e + 32].copy_from_slice(&[i as u8 + 1; 16]);
        v[e + 32..e + 40].copy_from_slice(&first.to_le_bytes());
        v[e + 40..e + 48].copy_from_slice(&last.to_le_bytes());
        for (k, u) in name.encode_utf16().enumerate() {
            v[e + 56 + 2 * k..e + 58 + 2 * k].copy_from_slice(&u.to_le_bytes());
        }
    }
    v
}

pub struct DzChunk {
    pub slice: &'static str,
    pub name: &'static str,
    pub dev: u32,
    /// First block on the device.
    pub addr: u32,
    pub data: Vec<u8>,
    /// First block of the partition (extended header field); 0 = not recorded.
    pub part_start: u32,
}

pub fn zlib(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn put_str(dst: &mut [u8], s: &str) {
    dst[..s.len()].copy_from_slice(s.as_bytes());
}

/// One chunk: 512-byte header + compressed data.
pub fn dz_chunk(c: &DzChunk, block: usize) -> Vec<u8> {
    let z = zlib(&c.data);
    let mut h = vec![0u8; 512];
    h[0..4].copy_from_slice(&[0x30, 0x12, 0x95, 0x78]);
    put_str(&mut h[4..36], c.slice);
    put_str(&mut h[36..100], c.name);
    h[100..104].copy_from_slice(&(c.data.len() as u32).to_le_bytes());
    h[104..108].copy_from_slice(&(z.len() as u32).to_le_bytes());
    h[108..124].copy_from_slice(&Md5::digest(&c.data));
    h[124..128].copy_from_slice(&c.addr.to_le_bytes());
    h[128..132].copy_from_slice(&(c.data.len().div_ceil(block) as u32).to_le_bytes());
    h[132..136].copy_from_slice(&c.dev.to_le_bytes());
    h[152..156].copy_from_slice(&c.part_start.to_le_bytes());
    h.extend(z);
    h
}

/// DZ file (format 2.1) of already built chunks.
pub fn dz_of(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut md5 = Md5::new();
    for c in chunks {
        md5.update(&c[..512]);
    }
    let mut h = vec![0u8; 512];
    h[0..4].copy_from_slice(&[0x32, 0x96, 0x18, 0x74]);
    h[4..8].copy_from_slice(&2u32.to_le_bytes());
    h[8..12].copy_from_slice(&1u32.to_le_bytes());
    put_str(&mut h[0x10..0x30], "LM-TEST");
    put_str(&mut h[0x30..0xA9], "TEST10a");
    h[0xC0..0xC4].copy_from_slice(&(chunks.len() as u32).to_le_bytes());
    h[0xC4..0xD4].copy_from_slice(&md5.finalize());
    put_str(&mut h[0x120..0x134], "user");
    put_str(&mut h[0x138..0x142], "13");
    for c in chunks {
        h.extend(c);
    }
    h
}

pub fn dz(chunks: &[DzChunk], block: usize) -> Vec<u8> {
    dz_of(&chunks.iter().map(|c| dz_chunk(c, block)).collect::<Vec<_>>())
}

/// KDZ file holding `dz` and two helper files, in the layout of 2020+ firmware.
pub fn kdz(dz: &[u8]) -> Vec<u8> {
    let dll = b"MZ helper".to_vec();
    let dylib = b"dylib helper".to_vec();
    let mut h = vec![0u8; 1320];
    h[0..4].copy_from_slice(&1320u32.to_le_bytes());
    h[4..8].copy_from_slice(&0x2522_3824u32.to_le_bytes());
    let rec = |h: &mut Vec<u8>, at: usize, name: &str, len: usize, off: usize| {
        put_str(&mut h[at..at + 256], name);
        h[at + 256..at + 264].copy_from_slice(&(len as u64).to_le_bytes());
        h[at + 264..at + 272].copy_from_slice(&(off as u64).to_le_bytes());
    };
    let dll_off = 2048;
    let dylib_off = dll_off + dll.len();
    let dz_off = dylib_off + dylib.len() + 7; // some bytes between the files, like the real thing
    rec(&mut h, 8, "TEST10a_00.dz", dz.len(), dz_off);
    rec(&mut h, 280, "LGUP_c.dll", dll.len(), dll_off);
    h[552] = 3;
    rec(&mut h, 553, "LGUP_c.dylib", dylib.len(), dylib_off);
    h.resize(dll_off, 0xEE); // the signed partition table sits here in real files
    h.extend(dll);
    h.extend(dylib);
    h.extend([0u8; 7]);
    h.extend(dz);
    h
}
