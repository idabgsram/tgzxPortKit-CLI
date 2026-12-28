//! LG firmware: the KDZ container and the DZ archive inside it.
//!
//! **KDZ** (the layout LG has shipped since about 2020: header size 1320, magic
//! `0x25223824`) starts with a table of the files it carries:
//!
//! ```text
//!  0      u32 header size (1320)      u32 magic
//!  8      record: name[256], size u64, offset u64      the .dz
//!  280    record                                       LGUP_c.dll
//!  552    u8 3                                         marks one more record
//!  553    record                                       LGUP_c.dylib
//!  825    u8 0, then fields extraction does not need
//!  1320   signed partition table, then the files at their offsets
//! ```
//!
//! **DZ** (format 2.1) is a 512-byte file header followed by chunks, each a 512-byte
//! header and zlib data:
//!
//! ```text
//!  file header                         chunk header
//!  0x00  magic 32 96 18 74             0    magic 30 12 95 78
//!  0x04  u32 major (2), u32 minor (1)  4    partition name[32]
//!  0x10  device[32]                    36   chunk name[64]
//!  0x30  firmware version[..]          100  u32 size when decompressed
//!  0xB0  build time (8 x u16)          104  u32 size in the file
//!  0xC0  u32 chunk count               108  MD5 of the decompressed data
//!  0xC4  MD5 of all chunk headers      124  u32 first block on the device
//!  0x120 build type[20]                128  u32 blocks to discard first
//!  0x138 Android version[10]           132  u32 device (UFS LUN)
//!                                      136  u32 CRC32
//!                                      140  u32 bytes used in the last block (0 = all)
//!                                      144  u32 1 when cut from a sparse image
//!                                      152  u32 first block of the partition
//! ```
//!
//! A chunk says where on which device its data goes. A partition's image is therefore put
//! together from the partition table (GPT) each device's first chunk carries: the chunks
//! that fall inside a partition are written at their place, everything between them is
//! zero and stays a hole in the output.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use md5::{Digest, Md5};

use crate::rawout::RawOut;
use crate::{FsError, FsResult};

/// KDZ header this reader knows: (header size, magic).
pub const KDZ_HEADER: (u32, u32) = (1320, 0x2522_3824);
/// Magic numbers of older KDZ layouts, recognised only to say so.
const KDZ_OLD_MAGICS: [u32; 2] = [0x8025_3134, 0x5044_7932];
pub const DZ_FILE_MAGIC: [u8; 4] = [0x32, 0x96, 0x18, 0x74];
pub const DZ_CHUNK_MAGIC: [u8; 4] = [0x30, 0x12, 0x95, 0x78];

const HDR: u64 = 512;
const KDZ_RECORD: usize = 272;
const BUF: usize = 1 << 20;
/// A partition table chunk larger than this is not decompressed.
const GPT_MAX: u32 = 16 << 20;

fn bad(msg: impl Into<String>) -> FsError {
    FsError::InvalidFormat(msg.into())
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]).into_owned()
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

// ── KDZ ─────────────────────────────────────────────────────────────────────

/// One file inside a KDZ.
#[derive(Debug, Clone)]
pub struct KdzEntry {
    pub name: String,
    pub size: u64,
    pub offset: u64,
}

/// The file table of a KDZ.
#[derive(Debug, Clone)]
pub struct Kdz {
    pub header_size: u32,
    pub magic: u32,
    pub entries: Vec<KdzEntry>,
}

/// Whether `head` (the first bytes of a file) starts a KDZ of any layout.
pub fn is_kdz(head: &[u8]) -> bool {
    head.len() >= 8 && {
        let m = u32_at(head, 4);
        m == KDZ_HEADER.1 || KDZ_OLD_MAGICS.contains(&m)
    }
}

/// Whether `head` starts a DZ archive.
pub fn is_dz(head: &[u8]) -> bool {
    head.starts_with(&DZ_FILE_MAGIC)
}

/// Reads the file table of a KDZ. Other header layouts than [`KDZ_HEADER`] are refused.
pub fn read_kdz(path: &Path) -> FsResult<Kdz> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let mut h = vec![0u8; KDZ_HEADER.0 as usize];
    let n = read_full(&mut f, &mut h)?;
    if n < 8 {
        return Err(bad("not a KDZ file"));
    }
    let (size, magic) = (u32_at(&h, 0), u32_at(&h, 4));
    if (size, magic) != KDZ_HEADER {
        return Err(FsError::UnsupportedFeature(format!(
            "KDZ header layout (size {size}, magic {magic:#010x}); only size {} with magic {:#010x} is read",
            KDZ_HEADER.0, KDZ_HEADER.1
        )));
    }
    if n < h.len() {
        return Err(bad("truncated KDZ header"));
    }
    let mut entries = Vec::new();
    let mut pos = 8;
    let mut last = false;
    while pos + KDZ_RECORD <= h.len() {
        let r = &h[pos..pos + KDZ_RECORD];
        let e = KdzEntry { name: text(&r[..256]), size: u64_at(r, 256), offset: u64_at(r, 264) };
        if e.name.is_empty() {
            break;
        }
        if e.offset.checked_add(e.size).is_none_or(|end| end > len) {
            return Err(bad(format!("KDZ truncated: {} ({} bytes at {}) goes past the end of the file", e.name, e.size, e.offset)));
        }
        entries.push(e);
        pos += KDZ_RECORD;
        if last {
            break;
        }
        match h.get(pos) {
            // one more record follows the marker byte
            Some(3) => {
                pos += 1;
                last = true;
            }
            Some(0) | None => break,
            Some(_) => {}
        }
    }
    Ok(Kdz { header_size: size, magic, entries })
}

fn read_full(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

// ── DZ ──────────────────────────────────────────────────────────────────────

/// One chunk of a DZ archive.
#[derive(Debug, Clone)]
pub struct DzChunk {
    /// Partition the chunk belongs to, as the firmware names it.
    pub slice: String,
    pub name: String,
    /// Bytes when decompressed.
    pub target_size: u32,
    /// Bytes in the file.
    pub data_size: u32,
    pub md5: [u8; 16],
    /// First block on the device.
    pub target_addr: u32,
    pub trim_count: u32,
    /// Storage device (UFS LUN).
    pub lun: u32,
    pub crc32: u32,
    /// First block of the partition, when the header records it (0 otherwise).
    pub part_start: u32,
    /// Where the compressed data starts in the file.
    pub data_offset: u64,
}

/// A partition the DZ has data for.
#[derive(Debug, Clone)]
pub struct DzPartition {
    /// Output name: the firmware's partition name, with `_lun<N>` added when several
    /// devices have a partition of that name.
    pub name: String,
    pub lun: u32,
    /// Byte offset on the device.
    pub start: u64,
    /// Size of the image in bytes.
    pub size: u64,
    /// Indexes into [`DzFile::chunks`], in device order.
    pub chunks: Vec<usize>,
    /// Bytes the chunks hold when decompressed.
    pub data_size: u64,
    /// Start and size come from the device's partition table (otherwise: the range the
    /// chunks cover).
    pub in_gpt: bool,
    /// Name of the partition table entry the data lies in, when there is one (it can
    /// differ from the firmware's name: `OP_S` data goes to `OP_a`).
    pub gpt_name: Option<String>,
}

/// An opened DZ archive (a `.dz` file, or the one inside a `.kdz`).
pub struct DzFile {
    path: PathBuf,
    /// The KDZ file table, when opened from a KDZ.
    pub kdz: Option<Kdz>,
    pub major: u32,
    pub minor: u32,
    pub device: String,
    /// Firmware version (`ro.lge.factoryversion`).
    pub version: String,
    pub build_type: String,
    pub android_version: String,
    /// Build time as `YYYY-MM-DD hh:mm:ss`, when the header has one.
    pub build_time: Option<String>,
    /// Block size of the device addresses (512 when no partition table says otherwise).
    pub block_size: u32,
    pub chunks: Vec<DzChunk>,
    pub partitions: Vec<DzPartition>,
}

/// A GPT entry: name, first and last block.
struct GptPart {
    name: String,
    first: u64,
    last: u64,
}

/// Parses a GPT from the first blocks of a device; returns the sector size and the entries.
fn parse_gpt(blob: &[u8]) -> Option<(u32, Vec<GptPart>)> {
    let sector = [512usize, 4096].into_iter().find(|&s| blob.get(s..s + 8) == Some(b"EFI PART"))?;
    let h = &blob[sector..];
    if h.len() < 92 {
        return None;
    }
    let (entries_lba, count, esize) = (u64_at(h, 72), u32_at(h, 80) as usize, u32_at(h, 84) as usize);
    if esize < 128 {
        return None;
    }
    let mut parts = Vec::new();
    for i in 0..count {
        let Some(at) = (entries_lba as usize).checked_mul(sector).and_then(|b| b.checked_add(i * esize)) else { break };
        let Some(e) = blob.get(at..at + 128) else { break };
        if e[..16].iter().all(|&b| b == 0) {
            continue;
        }
        let units: Vec<u16> = e[56..128].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
        parts.push(GptPart { name: String::from_utf16_lossy(&units), first: u64_at(e, 32), last: u64_at(e, 40) });
    }
    Some((sector as u32, parts))
}

fn check_name(name: &str) -> FsResult<()> {
    let ok = !name.is_empty() && name != "." && name != ".." && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(bad(format!("partition name {name:?} cannot be used as a file name")))
    }
}

impl DzFile {
    /// Opens a `.dz` file or a `.kdz` holding one. Reads and checks every chunk header
    /// and the partition table of each device; chunk data is only read on extraction.
    pub fn open(path: &Path) -> FsResult<Self> {
        let mut f = File::open(path)?;
        let mut head = [0u8; 8];
        let n = read_full(&mut f, &mut head)?;
        let (kdz, base, len) = if is_dz(&head[..n]) {
            (None, 0, f.metadata()?.len())
        } else if is_kdz(&head[..n]) {
            let k = read_kdz(path)?;
            let e = k
                .entries
                .iter()
                .find(|e| e.name.to_ascii_lowercase().ends_with(".dz"))
                .ok_or_else(|| bad("this KDZ holds no .dz file"))?;
            let (base, len) = (e.offset, e.size);
            (Some(k), base, len)
        } else {
            return Err(bad("not a DZ or KDZ file"));
        };

        let mut h = [0u8; HDR as usize];
        f.seek(SeekFrom::Start(base))?;
        if len < HDR || read_full(&mut f, &mut h)? != h.len() {
            return Err(bad("truncated DZ header"));
        }
        if !is_dz(&h) {
            return Err(bad("bad DZ file header"));
        }
        let (major, minor) = (u32_at(&h, 4), u32_at(&h, 8));
        if major != 2 || minor > 1 {
            return Err(FsError::UnsupportedFeature(format!("DZ format {major}.{minor} (2.0 and 2.1 are read)")));
        }
        let count = u32_at(&h, 0xC0) as usize;
        let t: Vec<u16> = h[0xB0..0xC0].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let build_time = (t[0] >= 2000 && (1..=12).contains(&t[1]) && (1..=31).contains(&t[3]))
            .then(|| format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", t[0], t[1], t[3], t[4], t[5], t[6]));

        // chunk headers, to the end of the archive
        let mut chunks = Vec::new();
        let mut md5 = Md5::new();
        let mut pos = HDR;
        while pos < len {
            let mut c = [0u8; HDR as usize];
            f.seek(SeekFrom::Start(base + pos))?;
            if pos + HDR > len || read_full(&mut f, &mut c)? != c.len() {
                return Err(bad(format!("DZ truncated: chunk header {} goes past the end of the file", chunks.len())));
            }
            if c[..4] != DZ_CHUNK_MAGIC {
                return Err(bad(format!("bad DZ chunk header {} at offset {pos}", chunks.len())));
            }
            md5.update(c);
            let ch = DzChunk {
                slice: text(&c[4..36]),
                name: text(&c[36..100]),
                target_size: u32_at(&c, 100),
                data_size: u32_at(&c, 104),
                md5: c[108..124].try_into().unwrap(),
                target_addr: u32_at(&c, 124),
                trim_count: u32_at(&c, 128),
                lun: u32_at(&c, 132),
                crc32: u32_at(&c, 136),
                part_start: u32_at(&c, 152),
                data_offset: base + pos + HDR,
            };
            pos += HDR + ch.data_size as u64;
            if pos > len {
                return Err(bad(format!("DZ truncated: chunk {} goes past the end of the file", ch.name)));
            }
            chunks.push(ch);
        }
        if chunks.len() != count {
            return Err(bad(format!("the DZ header lists {count} chunks, {} found", chunks.len())));
        }
        let sum: [u8; 16] = md5.finalize().into();
        if sum[..] != h[0xC4..0xD4] {
            return Err(bad("MD5 of the DZ chunk headers differs from the file header (damaged file?)"));
        }

        let mut dz = DzFile {
            path: path.to_path_buf(),
            kdz,
            major,
            minor,
            device: text(&h[0x10..0x30]),
            version: text(&h[0x30..0xA9]),
            build_type: text(&h[0x120..0x134]),
            android_version: text(&h[0x138..0x142]),
            build_time,
            block_size: 512,
            chunks,
            partitions: Vec::new(),
        };
        dz.map_partitions()?;
        Ok(dz)
    }

    /// Reads each device's partition table and assigns the chunks to partitions.
    fn map_partitions(&mut self) -> FsResult<()> {
        let mut luns: Vec<u32> = self.chunks.iter().map(|c| c.lun).collect();
        luns.sort();
        luns.dedup();
        // partition table per device
        let mut tables: Vec<(u32, u32, Vec<GptPart>)> = Vec::new();
        for &lun in &luns {
            let first = self.chunks.iter().position(|c| c.lun == lun && c.target_addr == 0 && c.target_size <= GPT_MAX);
            let Some(i) = first else { continue };
            let mut blob = Vec::new();
            if self.chunk_data(i, &mut |d| {
                blob.extend_from_slice(d);
                Ok(())
            })
            .is_err()
            {
                continue; // reported when that chunk is extracted
            }
            if let Some((sector, parts)) = parse_gpt(&blob) {
                tables.push((lun, sector, parts));
            }
        }
        if let Some((_, sector, _)) = tables.first() {
            self.block_size = *sector;
        }
        if tables.iter().any(|t| t.1 != self.block_size) {
            return Err(FsError::UnsupportedFeature("DZ whose devices have different block sizes".into()));
        }
        let bs = self.block_size as u64;

        let mut parts: Vec<DzPartition> = Vec::new();
        for &lun in &luns {
            let table = tables.iter().find(|t| t.0 == lun).map(|t| &t.2);
            let mut idx: Vec<usize> = (0..self.chunks.len()).filter(|&i| self.chunks[i].lun == lun).collect();
            idx.sort_by_key(|&i| self.chunks[i].target_addr);
            let first_of_lun = parts.len();
            for i in idx {
                let c = &self.chunks[i];
                check_name(&c.slice)?;
                match parts[first_of_lun..].iter_mut().find(|p| p.name == c.slice) {
                    Some(p) => p.chunks.push(i),
                    None => parts.push(DzPartition { name: c.slice.clone(), lun, start: 0, size: 0, chunks: vec![i], data_size: 0, in_gpt: false, gpt_name: None }),
                }
            }
            for p in &mut parts[first_of_lun..] {
                let first = &self.chunks[p.chunks[0]];
                let entry = table.and_then(|t| t.iter().find(|g| (g.first..=g.last).contains(&(first.target_addr as u64))));
                let end = p.chunks.iter().map(|&i| self.chunks[i].target_addr as u64 * bs + self.chunks[i].target_size as u64).max().unwrap_or(0);
                match entry {
                    Some(g) => {
                        p.start = g.first * bs;
                        p.size = (g.last - g.first + 1) * bs;
                        p.in_gpt = true;
                        p.gpt_name = Some(g.name.clone());
                    }
                    None => {
                        p.start = first.target_addr as u64 * bs;
                        p.size = end - p.start;
                    }
                }
                p.data_size = p.chunks.iter().map(|&i| self.chunks[i].target_size as u64).sum();
                if let Some(&i) = p.chunks.iter().find(|&&i| {
                    let c = &self.chunks[i];
                    c.target_addr as u64 * bs + c.target_size as u64 > p.start + p.size
                }) {
                    let c = &self.chunks[i];
                    return Err(bad(format!(
                        "chunk {} ({} bytes at block {}) does not fit partition {} ({} bytes at block {})",
                        c.name,
                        c.target_size,
                        c.target_addr,
                        p.name,
                        p.size,
                        p.start / bs
                    )));
                }
            }
        }
        // the same name on several devices (the partition tables themselves): tell them apart
        let names: Vec<String> = parts.iter().map(|p| p.name.clone()).collect();
        for p in &mut parts {
            if names.iter().filter(|n| **n == p.name).count() > 1 {
                p.name = format!("{}_lun{}", p.name, p.lun);
            }
        }
        self.partitions = parts;
        Ok(())
    }

    /// The partition with output name `name`.
    pub fn partition(&self, name: &str) -> Option<&DzPartition> {
        self.partitions.iter().find(|p| p.name == name)
    }

    /// Decompresses chunk `i` into `sink` piece by piece and checks its size and MD5.
    fn chunk_data(&self, i: usize, sink: &mut dyn FnMut(&[u8]) -> FsResult<()>) -> FsResult<()> {
        let c = &self.chunks[i];
        let mut f = File::open(&self.path)?;
        f.seek(SeekFrom::Start(c.data_offset))?;
        let mut head = [0u8; 4];
        let n = read_full(&mut f, &mut head[..(c.data_size as usize).min(4)])?;
        f.seek(SeekFrom::Start(c.data_offset))?;
        if head[..n] == [0x28, 0xB5, 0x2F, 0xFD] {
            return Err(FsError::UnsupportedFeature(format!("chunk {}: zstd-compressed DZ chunks are not read yet (zlib only)", c.name)));
        }
        if n < 2 || head[0] & 0x0f != 8 || u16::from_be_bytes([head[0], head[1]]) % 31 != 0 {
            return Err(bad(format!("chunk {}: data is not a zlib stream", c.name)));
        }
        let mut z = flate2::read::ZlibDecoder::new(std::io::BufReader::with_capacity(BUF, f.take(c.data_size as u64)));
        let mut buf = vec![0u8; BUF];
        let mut md5 = Md5::new();
        let mut total = 0u64;
        loop {
            let n = z.read(&mut buf).map_err(|e| bad(format!("chunk {}: {e}", c.name)))?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > c.target_size as u64 {
                break;
            }
            md5.update(&buf[..n]);
            sink(&buf[..n])?;
        }
        if total != c.target_size as u64 {
            return Err(bad(format!("chunk {}: decompressed size differs from its header ({} bytes expected)", c.name, c.target_size)));
        }
        let sum: [u8; 16] = md5.finalize().into();
        if sum != c.md5 {
            return Err(bad(format!("chunk {}: MD5 of the data differs from its header (damaged file?)", c.name)));
        }
        Ok(())
    }

    /// Writes partition `name` to `out` as a raw image of the partition's size: every
    /// chunk at its place, the rest holes. Each chunk is checked against its MD5; on an
    /// error `out` is removed.
    pub fn extract_partition(&self, name: &str, out: &Path) -> FsResult<()> {
        let p = self.partition(name).ok_or_else(|| bad(format!("no data for partition {name} in this firmware")))?;
        let bs = self.block_size as u64;
        let mut raw = RawOut::create(out)?;
        let mut run = || -> FsResult<()> {
            for &i in &p.chunks {
                let mut at = self.chunks[i].target_addr as u64 * bs - p.start;
                self.chunk_data(i, &mut |d| {
                    raw.write_at(at, d)?;
                    at += d.len() as u64;
                    Ok(())
                })?;
            }
            Ok(())
        };
        let r = run().and_then(|_| Ok(raw.finish(p.size)?));
        if r.is_err() {
            let _ = std::fs::remove_file(out);
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_sniffing() {
        assert!(is_dz(&DZ_FILE_MAGIC));
        assert!(is_kdz(&[0x28, 5, 0, 0, 0x24, 0x38, 0x22, 0x25]));
        assert!(is_kdz(&[0x18, 5, 0, 0, 0x32, 0x79, 0x44, 0x50]));
        assert!(!is_kdz(b"PK\x03\x04abcd") && !is_kdz(b"") && !is_dz(b"CrAU"));
    }

    #[test]
    fn gpt_needs_the_signature() {
        assert!(parse_gpt(&[0u8; 8192]).is_none());
        assert!(parse_gpt(b"short").is_none());
    }
}
