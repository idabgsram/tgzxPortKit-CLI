//! Sony `.sin` firmware files (the tar container XperiFirm downloads).
//!
//! A `.sin` is a tar archive, sometimes gzip-compressed, holding one partition image:
//!
//! ```text
//!  <name>.cms   CMS (PKCS#7) signed data; its content is the SHA-256 of every data
//!               part, 32 bytes each, in part order
//!  <name>.000   data part 0
//!  <name>.001   data part 1, ...
//! ```
//!
//! A data part is either the raw image itself (boot, vbmeta, ...) or an Android sparse
//! image. Every sparse part describes the whole image and skips to its own range with
//! DONT_CARE chunks, so the parts are simply applied one after the other. Besides the
//! standard chunk types Sony uses `0xCAC5`: an LZ4 block that decompresses to
//! `blocks * block_size` bytes.
//!
//! Reading is one sequential pass with a few MiB of buffers, whatever the image size.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::rawout::RawOut;
use crate::{FsError, FsResult};

const SPARSE_MAGIC: u32 = 0xED26_FF3A;
const CHUNK_RAW: u16 = 0xCAC1;
const CHUNK_FILL: u16 = 0xCAC2;
const CHUNK_DONT_CARE: u16 = 0xCAC3;
const CHUNK_CRC32: u16 = 0xCAC4;
const CHUNK_LZ4: u16 = 0xCAC5;

const BUF: usize = 1 << 20;
/// LZ4 matches reach back at most this far.
const LZ4_WINDOW: usize = 65536;
const LZ4_FLUSH: usize = 4 << 20;
/// A `.cms` member larger than this is not read.
const CMS_MAX: u64 = 1 << 20;

/// One data part of a `.sin`.
#[derive(Debug, Clone)]
pub struct SinPart {
    /// Member name (`super.000`).
    pub name: String,
    /// Bytes in the container.
    pub size: u64,
    /// Android sparse (true) or the raw image itself.
    pub sparse: bool,
    /// SHA-256 the signature file lists for this part.
    pub sha256: Option<[u8; 32]>,
}

/// What a `.sin` holds.
#[derive(Debug, Clone)]
pub struct SinInfo {
    /// Image name (`super` for `super.000`).
    pub name: String,
    /// The tar is gzip-compressed.
    pub gzip: bool,
    pub parts: Vec<SinPart>,
    /// Size of the raw image.
    pub image_size: u64,
    /// Block size of the sparse parts.
    pub block_size: Option<u32>,
    /// A `.cms` member is present.
    pub signed: bool,
    /// Why the part hashes could not be read from the `.cms`, if so.
    pub note: Option<String>,
}

fn bad(msg: impl Into<String>) -> FsError {
    FsError::InvalidFormat(msg.into())
}

// ── container ───────────────────────────────────────────────────────────────

enum Src {
    Plain(BufReader<File>),
    Gz(Box<flate2::read::GzDecoder<BufReader<File>>>),
}

impl Read for Src {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Src::Plain(r) => r.read(buf),
            Src::Gz(r) => r.read(buf),
        }
    }
}

impl Src {
    fn open(path: &Path) -> FsResult<(Self, bool)> {
        let mut f = File::open(path)?;
        let mut m = [0u8; 2];
        let n = f.read(&mut m)?;
        f.seek(SeekFrom::Start(0))?;
        let r = BufReader::with_capacity(BUF, f);
        if n == 2 && m == [0x1f, 0x8b] {
            Ok((Src::Gz(Box::new(flate2::read::GzDecoder::new(r))), true))
        } else {
            Ok((Src::Plain(r), false))
        }
    }

    fn skip(&mut self, n: u64) -> std::io::Result<()> {
        match self {
            Src::Plain(r) => {
                // a seek past the end is caught by the next read
                r.seek_relative(n as i64)
            }
            Src::Gz(r) => {
                let got = std::io::copy(&mut r.take(n), &mut std::io::sink())?;
                if got == n {
                    Ok(())
                } else {
                    Err(std::io::ErrorKind::UnexpectedEof.into())
                }
            }
        }
    }
}

fn fill(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

/// Next regular member of the tar: `(name, size)`; `None` at the end of the archive.
fn tar_next(src: &mut Src) -> FsResult<Option<(String, u64)>> {
    loop {
        let mut h = [0u8; 512];
        let n = fill(src, &mut h)?;
        if n == 0 || h.iter().all(|&b| b == 0) {
            return Ok(None);
        }
        if n < 512 {
            return Err(bad("truncated tar header"));
        }
        let field = |f: &[u8]| -> String { String::from_utf8_lossy(&f[..f.iter().position(|&b| b == 0).unwrap_or(f.len())]).into_owned() };
        let size_f = &h[124..136];
        let size = if size_f[0] & 0x80 != 0 {
            size_f[1..].iter().fold(0u64, |a, &b| (a << 8) | b as u64)
        } else {
            let s: String = size_f.iter().take_while(|&&b| b != 0 && b != b' ').map(|&b| b as char).collect();
            u64::from_str_radix(s.trim(), 8).map_err(|_| bad("bad size in tar header"))?
        };
        match h[156] {
            b'0' | 0 => return Ok(Some((field(&h[0..100]), size))),
            // directories, links, extended headers: not part of a .sin
            _ => src.skip(size.div_ceil(512) * 512).map_err(|_| bad("truncated tar member"))?,
        }
    }
}

/// `super.000` -> (`super`, Some(0)); `super.cms` -> (`super`, None).
fn member_kind(name: &str) -> Option<(&str, Option<u32>)> {
    let base = name.rsplit('/').next().unwrap_or(name);
    let (stem, ext) = base.rsplit_once('.')?;
    // the stem becomes the image's file name
    if stem.is_empty() || !stem.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return None;
    }
    if ext == "cms" {
        return Some((stem, None));
    }
    if ext.len() == 3 && ext.bytes().all(|b| b.is_ascii_digit()) {
        return Some((stem, ext.parse().ok()));
    }
    None
}

/// Whether `path` looks like a `.sin` tar: its first member is `<name>.cms` or `<name>.000`.
pub fn is_sin(path: &Path) -> bool {
    let Ok((mut src, _)) = Src::open(path) else { return false };
    let mut h = [0u8; 512];
    if !matches!(fill(&mut src, &mut h), Ok(512)) || &h[257..262] != b"ustar" {
        return false;
    }
    let name = String::from_utf8_lossy(&h[..h[..100].iter().position(|&b| b == 0).unwrap_or(100)]).into_owned();
    matches!(member_kind(&name), Some((_, None | Some(0))))
}

// ── signature file ──────────────────────────────────────────────────────────

/// One DER element: (tag, content, rest).
fn der(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&l0, b) = b.split_first()?;
    let (len, b) = if l0 & 0x80 == 0 {
        (l0 as usize, b)
    } else {
        let n = (l0 & 0x7f) as usize;
        if n == 0 || n > 4 || b.len() < n {
            return None;
        }
        (b[..n].iter().fold(0usize, |a, &x| (a << 8) | x as usize), &b[n..])
    };
    (b.len() >= len).then(|| (tag, &b[..len], &b[len..]))
}

/// The part hashes of a `.cms`: ContentInfo -> SignedData -> encapContentInfo -> eContent.
fn cms_hashes(cms: &[u8]) -> Option<Vec<[u8; 32]>> {
    let (0x30, content_info, _) = der(cms)? else { return None };
    let (0x06, _oid, rest) = der(content_info)? else { return None };
    let (0xA0, wrapped, _) = der(rest)? else { return None };
    let (0x30, signed, _) = der(wrapped)? else { return None };
    let (0x02, _version, rest) = der(signed)? else { return None };
    let (0x31, _digests, rest) = der(rest)? else { return None };
    let (0x30, encap, _) = der(rest)? else { return None };
    let (0x06, _oid, rest) = der(encap)? else { return None };
    let (0xA0, wrapped, _) = der(rest)? else { return None };
    let (0x04, content, _) = der(wrapped)? else { return None };
    if content.is_empty() || content.len() % 32 != 0 {
        return None;
    }
    Some(content.chunks(32).map(|c| c.try_into().unwrap()).collect())
}

// ── data parts ──────────────────────────────────────────────────────────────

/// Reads at most `left` bytes of a member, hashing everything that passes.
struct PartReader<'a> {
    src: &'a mut Src,
    left: u64,
    hash: Sha256,
}

impl Read for PartReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let want = (buf.len() as u64).min(self.left) as usize;
        if want == 0 {
            return Ok(0);
        }
        let n = self.src.read(&mut buf[..want])?;
        self.hash.update(&buf[..n]);
        self.left -= n as u64;
        Ok(n)
    }
}

fn need(r: &mut impl Read, buf: &mut [u8], what: &str) -> FsResult<()> {
    if fill(r, buf)? != buf.len() {
        return Err(bad(format!("truncated {what}")));
    }
    Ok(())
}

fn discard(r: &mut impl Read, n: u64, what: &str) -> FsResult<()> {
    if std::io::copy(&mut r.take(n), &mut std::io::sink())? != n {
        return Err(bad(format!("truncated {what}")));
    }
    Ok(())
}

/// Copies `len` bytes of `r` to `sink` in pieces.
fn pump(r: &mut impl Read, len: u64, what: &str, sink: &mut dyn FnMut(&[u8]) -> FsResult<()>) -> FsResult<()> {
    let mut buf = vec![0u8; BUF.min(len as usize).max(1)];
    let mut left = len;
    while left > 0 {
        let n = buf.len().min(left as usize);
        need(r, &mut buf[..n], what)?;
        sink(&buf[..n])?;
        left -= n as u64;
    }
    Ok(())
}

fn lz4_byte(r: &mut impl Read) -> Option<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).ok().map(|_| b[0])
}

/// Decompresses one LZ4 block of `clen` bytes from `r` into `sink`, keeping only the
/// 64 KiB of history a match can refer to. The result must be `expect` bytes long.
fn lz4_block(r: &mut impl Read, clen: u64, expect: u64, what: &str, sink: &mut dyn FnMut(&[u8]) -> FsResult<()>) -> FsResult<()> {
    let mut r = BufReader::with_capacity(BUF, r.take(clen));
    let trunc = || bad(format!("truncated LZ4 data in {what}"));
    let corrupt = || bad(format!("corrupt LZ4 data in {what}"));
    let mut buf: Vec<u8> = Vec::with_capacity(LZ4_WINDOW + LZ4_FLUSH + (1 << 16));
    let mut flushed = 0usize; // bytes of `buf` already given to the sink
    let mut total = 0u64;
    let byte = |r: &mut BufReader<_>| lz4_byte(r).ok_or_else(trunc);
    loop {
        if r.fill_buf()?.is_empty() {
            break;
        }
        let token = byte(&mut r)?;
        let mut lit = (token >> 4) as usize;
        if lit == 15 {
            loop {
                let b = byte(&mut r)?;
                lit += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        total += lit as u64;
        if total > expect {
            return Err(corrupt());
        }
        // literals may be long: take them in pieces so the buffer stays small
        let mut left = lit;
        while left > 0 {
            let n = left.min(LZ4_FLUSH);
            let at = buf.len();
            buf.resize(at + n, 0);
            r.read_exact(&mut buf[at..]).map_err(|_| trunc())?;
            left -= n;
            if buf.len() - flushed >= LZ4_FLUSH {
                sink(&buf[flushed..])?;
                let keep = buf.len().min(LZ4_WINDOW);
                buf.drain(..buf.len() - keep);
                flushed = buf.len();
            }
        }
        if r.fill_buf()?.is_empty() {
            break; // the last sequence has literals only
        }
        let off = u16::from_le_bytes([byte(&mut r)?, byte(&mut r)?]) as usize;
        let mut mlen = (token & 15) as usize + 4;
        if token & 15 == 15 {
            loop {
                let b = byte(&mut r)?;
                mlen += b as usize;
                if b != 255 {
                    break;
                }
            }
        }
        if off == 0 || off > buf.len() {
            return Err(corrupt());
        }
        total += mlen as u64;
        if total > expect {
            return Err(corrupt());
        }
        let mut left = mlen;
        while left > 0 {
            let n = left.min(off).min(LZ4_FLUSH);
            let start = buf.len() - off;
            buf.extend_from_within(start..start + n);
            left -= n;
            if buf.len() - flushed >= LZ4_FLUSH {
                sink(&buf[flushed..])?;
                let keep = buf.len().min(LZ4_WINDOW);
                buf.drain(..buf.len() - keep);
                flushed = buf.len();
            }
        }
    }
    sink(&buf[flushed..])?;
    if total != expect {
        return Err(bad(format!("LZ4 data in {what} gives {total} bytes, {expect} expected")));
    }
    Ok(())
}

/// Sparse file header: (block size, total blocks, chunks, file header size, chunk header size).
fn sparse_header(h: &[u8; 28], what: &str) -> FsResult<(u32, u32, u32, u16, u16)> {
    let u16_at = |o: usize| u16::from_le_bytes([h[o], h[o + 1]]);
    let u32_at = |o: usize| u32::from_le_bytes(h[o..o + 4].try_into().unwrap());
    let (major, fh, ch, blk) = (u16_at(4), u16_at(8), u16_at(10), u32_at(12));
    if major != 1 {
        return Err(FsError::UnsupportedFeature(format!("{what}: sparse format version {major}")));
    }
    if fh < 28 || ch < 12 || blk == 0 || blk % 4 != 0 {
        return Err(bad(format!("{what}: bad sparse header")));
    }
    Ok((blk, u32_at(16), u32_at(20), fh, ch))
}

/// Applies the sparse image read from `r` (after its 28 header bytes `h`) to `out`.
/// Returns the image size the part declares.
fn apply_sparse(r: &mut impl Read, h: &[u8; 28], what: &str, mut out: Option<&mut RawOut>) -> FsResult<(u64, u32)> {
    let (blk, total_blks, chunks, fh, ch) = sparse_header(h, what)?;
    let image = total_blks as u64 * blk as u64;
    let Some(out) = out.as_mut() else { return Ok((image, blk)) };
    discard(r, fh as u64 - 28, what)?;
    let mut pos = 0u64; // in blocks
    for _ in 0..chunks {
        let mut c = [0u8; 12];
        need(r, &mut c, what)?;
        let ctype = u16::from_le_bytes([c[0], c[1]]);
        let nblk = u32::from_le_bytes(c[4..8].try_into().unwrap()) as u64;
        let total_sz = u32::from_le_bytes(c[8..12].try_into().unwrap()) as u64;
        discard(r, ch as u64 - 12, what)?;
        let dlen = total_sz.checked_sub(ch as u64).ok_or_else(|| bad(format!("{what}: bad chunk size")))?;
        let size = nblk * blk as u64;
        if ctype != CHUNK_CRC32 && pos + nblk > total_blks as u64 {
            return Err(bad(format!("{what}: chunks pass the end of the image")));
        }
        let mut at = pos * blk as u64;
        let mut write = |d: &[u8]| -> FsResult<()> {
            out.write_at(at, d)?;
            at += d.len() as u64;
            Ok(())
        };
        match ctype {
            CHUNK_RAW => {
                if dlen != size {
                    return Err(bad(format!("{what}: raw chunk of {dlen} bytes for {size}")));
                }
                pump(r, dlen, what, &mut write)?;
            }
            CHUNK_FILL => {
                if dlen != 4 {
                    return Err(bad(format!("{what}: bad fill chunk")));
                }
                let mut v = [0u8; 4];
                need(r, &mut v, what)?;
                if v != [0; 4] {
                    let piece: Vec<u8> = v.iter().copied().cycle().take(BUF.min(size as usize)).collect();
                    let mut left = size;
                    while left > 0 {
                        let n = (piece.len() as u64).min(left) as usize;
                        write(&piece[..n])?;
                        left -= n as u64;
                    }
                }
            }
            CHUNK_DONT_CARE => discard(r, dlen, what)?,
            CHUNK_CRC32 => {
                discard(r, dlen, what)?;
                continue;
            }
            CHUNK_LZ4 => lz4_block(r, dlen, size, what, &mut write)?,
            t => return Err(FsError::UnsupportedFeature(format!("{what}: sparse chunk type {t:#06x}"))),
        }
        pos += nblk;
    }
    Ok((image, blk))
}

// ── whole file ──────────────────────────────────────────────────────────────

fn walk(path: &Path, mut out: Option<&mut RawOut>) -> FsResult<SinInfo> {
    let (mut src, gzip) = Src::open(path)?;
    let mut info = SinInfo { name: String::new(), gzip, parts: Vec::new(), image_size: 0, block_size: None, signed: false, note: None };
    let mut hashes: Option<Vec<[u8; 32]>> = None;
    let mut got: Vec<(u32, [u8; 32])> = Vec::new(); // (part number, hash of what was read)
    let mut raw_parts = 0;
    while let Some((name, size)) = tar_next(&mut src)? {
        let pad = size.div_ceil(512) * 512 - size;
        let Some((stem, num)) = member_kind(&name) else {
            return Err(bad(format!("unexpected member {name:?} (not <name>.cms or <name>.NNN)")));
        };
        if info.name.is_empty() {
            info.name = stem.to_string();
        } else if info.name != stem {
            return Err(bad(format!("members of two images: {} and {stem}", info.name)));
        }
        let Some(num) = num else {
            info.signed = true;
            if size > CMS_MAX {
                return Err(bad(format!("{name}: {size} bytes is too large for a signature file")));
            }
            let mut cms = vec![0u8; size as usize];
            need(&mut src, &mut cms, &name)?;
            hashes = cms_hashes(&cms);
            if hashes.is_none() {
                info.note = Some(format!("{name}: part hashes not readable, parts are not verified"));
            }
            src.skip(pad).map_err(|_| bad("truncated tar member"))?;
            continue;
        };
        let mut part = PartReader { src: &mut src, left: size, hash: Sha256::new() };
        let mut h = [0u8; 28];
        let n = fill(&mut part, &mut h)?;
        if n < 28.min(size as usize) {
            return Err(bad(format!("truncated {name}")));
        }
        let sparse = n == 28 && u32::from_le_bytes(h[..4].try_into().unwrap()) == SPARSE_MAGIC;
        if sparse {
            let (image, blk) = apply_sparse(&mut part, &h, &name, out.as_deref_mut())?;
            info.image_size = info.image_size.max(image);
            info.block_size = Some(blk);
        } else {
            raw_parts += 1;
            if let Some(out) = out.as_deref_mut() {
                out.write_at(0, &h[..n])?;
                let mut at = n as u64;
                pump(&mut part, size - n as u64, &name, &mut |d| {
                    out.write_at(at, d)?;
                    at += d.len() as u64;
                    Ok(())
                })?;
            }
            info.image_size = info.image_size.max(size);
        }
        if out.is_some() {
            // whatever the part holds after its last chunk still counts for the hash
            let rest = part.left;
            discard(&mut part, rest, &name)?;
            got.push((num, part.hash.finalize().into()));
        } else {
            let rest = part.left;
            src.skip(rest).map_err(|_| bad(format!("truncated {name}")))?;
        }
        src.skip(pad).map_err(|_| bad("truncated tar member"))?;
        info.parts.push(SinPart { name, size, sparse, sha256: None });
        if raw_parts > 0 && info.parts.len() > 1 {
            return Err(FsError::UnsupportedFeature(format!("{}: several parts that are not sparse images", info.name)));
        }
    }
    if info.parts.is_empty() {
        return Err(bad("no data parts"));
    }
    if out.is_none() {
        // a plain tar is walked by seeking: make sure the last part is really there
        if let Src::Plain(r) = &mut src {
            let end = r.stream_position()?;
            if end > r.get_ref().metadata()?.len() {
                return Err(bad("truncated: the file ends inside a part"));
            }
        }
    }
    if let Some(hashes) = &hashes {
        if hashes.len() != info.parts.len() {
            return Err(bad(format!("the signature file lists {} parts, {} found (incomplete file?)", hashes.len(), info.parts.len())));
        }
        for p in info.parts.iter_mut() {
            let num = member_kind(&p.name).and_then(|(_, n)| n).unwrap_or(u32::MAX) as usize;
            p.sha256 = Some(*hashes.get(num).ok_or_else(|| bad(format!("{}: no hash in the signature file", p.name)))?);
        }
        for (num, h) in &got {
            if hashes[*num as usize] != *h {
                return Err(bad(format!("{}.{num:03}: SHA-256 differs from the signature file (damaged download?)", info.name)));
            }
        }
    }
    Ok(info)
}

/// Reads the member list and the header of every part; no data is decompressed.
pub fn info(path: &Path) -> FsResult<SinInfo> {
    walk(path, None)
}

/// Writes the raw image of a `.sin` to `out` and checks every part against the SHA-256
/// list of the signature file. Ranges the firmware does not define stay holes. On an
/// error `out` is removed.
pub fn extract(path: &Path, out: &Path) -> FsResult<SinInfo> {
    let mut raw = RawOut::create(out)?;
    let r = walk(path, Some(&mut raw)).and_then(|i| {
        raw.finish(i.image_size)?;
        Ok(i)
    });
    if r.is_err() {
        let _ = std::fs::remove_file(out);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(data: &[u8]) {
        let c = lz4_flex::block::compress(data);
        let mut got = Vec::new();
        lz4_block(&mut &c[..], c.len() as u64, data.len() as u64, "t", &mut |d| {
            got.extend_from_slice(d);
            Ok(())
        })
        .unwrap();
        assert!(got == data);
    }

    #[test]
    fn lz4_block_matches_reference_encoder() {
        roundtrip(b"");
        roundtrip(b"a");
        roundtrip(&[7u8; 100_000]); // overlapping matches
        let mixed: Vec<u8> = (0..300_000u32).map(|i| if i % 1000 < 700 { (i % 13) as u8 } else { (i.wrapping_mul(2654435761) >> 24) as u8 }).collect();
        roundtrip(&mixed);
    }

    #[test]
    fn lz4_block_larger_than_the_buffer() {
        // long repeats and incompressible stretches, well past the flush size
        let mut v = Vec::with_capacity(11 << 20);
        let mut x = 0x1234_5678u32;
        while v.len() < 11 << 20 {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            if x & 0x300 == 0 {
                let n = 20_000 + (x >> 12) as usize % 3_000_000;
                v.extend(std::iter::repeat((x >> 24) as u8).take(n));
            } else {
                for _ in 0..50_000 {
                    x = x.wrapping_mul(1664525).wrapping_add(1013904223);
                    v.push((x >> 24) as u8);
                }
            }
        }
        roundtrip(&v);
    }

    #[test]
    fn lz4_wrong_length_and_bad_offset_are_errors() {
        let c = lz4_flex::block::compress(&[1u8; 1000]);
        let run = |c: &[u8], expect: u64| lz4_block(&mut &c[..], c.len() as u64, expect, "t", &mut |_| Ok(()));
        assert!(run(&c, 999).is_err());
        assert!(run(&c, 1001).is_err());
        assert!(run(&c[..c.len() - 1], 1000).is_err());
        // token: 1 literal, match with offset 5 (nothing that far back)
        assert!(run(&[0x10, b'x', 5, 0], 5).is_err());
    }

    #[test]
    fn cms_content_is_the_hash_list() {
        assert!(cms_hashes(b"not der").is_none());
        assert!(cms_hashes(&[]).is_none());
    }
}
