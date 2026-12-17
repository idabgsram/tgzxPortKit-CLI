//! Ramdisks: cpio `newc` archives, raw or compressed (gzip, lz4 legacy).
//!
//! [`read_cpio`] accepts `070701` and `070702` headers and concatenated archives (later
//! entries replace earlier ones of the same path). [`write_cpio`] is deterministic: paths
//! sorted (parents first), inode numbers counted from 300000 like `mkbootfs`, one link
//! each, then `TRAILER!!!`.

use std::io::{Read, Write};

use crate::{FsError, FsResult};

const LZ4_LEGACY_MAGIC: u32 = 0x184C_2102;
const LZ4_LEGACY_BLOCK: usize = 8 << 20;

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;

/// One cpio member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioEntry {
    /// Relative path without a leading `./` or `/`; never empty (`.` is not kept).
    pub path: String,
    /// Full mode: type and permission bits.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u32,
    pub rdev_major: u32,
    pub rdev_minor: u32,
    /// File content, or the target of a symlink.
    pub data: Vec<u8>,
}

impl CpioEntry {
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    pub fn is_file(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }
    pub fn is_symlink(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }
    /// Target of a symlink.
    pub fn symlink_target(&self) -> Option<String> {
        self.is_symlink().then(|| String::from_utf8_lossy(&self.data).into_owned())
    }
}

/// Compression of a ramdisk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    Gzip,
    /// lz4 legacy frames (`lz4 -l`), what kernels decompress as lz4 initramfs.
    Lz4Legacy,
    Raw,
}

/// Compression of `data`, by magic. Anything that is not gzip or lz4 legacy is `Raw`.
pub fn detect(data: &[u8]) -> Compression {
    if data.starts_with(&[0x1f, 0x8b]) {
        Compression::Gzip
    } else if data.len() >= 4 && u32::from_le_bytes(data[..4].try_into().unwrap()) == LZ4_LEGACY_MAGIC {
        Compression::Lz4Legacy
    } else {
        Compression::Raw
    }
}

/// Decompresses a ramdisk; also returns the compression found.
pub fn decompress(data: &[u8]) -> FsResult<(Vec<u8>, Compression)> {
    let c = detect(data);
    let out = match c {
        Compression::Raw => data.to_vec(),
        Compression::Gzip => {
            let mut v = Vec::new();
            flate2::read::MultiGzDecoder::new(data).read_to_end(&mut v)?;
            v
        }
        Compression::Lz4Legacy => lz4_legacy_decompress(data)?,
    };
    Ok((out, c))
}

/// Compresses a ramdisk (gzip at level 9).
pub fn compress(data: &[u8], c: Compression) -> FsResult<Vec<u8>> {
    Ok(match c {
        Compression::Raw => data.to_vec(),
        Compression::Gzip => {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
            e.write_all(data)?;
            e.finish()?
        }
        Compression::Lz4Legacy => {
            let mut out = LZ4_LEGACY_MAGIC.to_le_bytes().to_vec();
            for chunk in data.chunks(LZ4_LEGACY_BLOCK) {
                let b = lz4_flex::block::compress(chunk);
                out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                out.extend_from_slice(&b);
            }
            out
        }
    })
}

fn lz4_legacy_decompress(data: &[u8]) -> FsResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 4;
    let mut buf = vec![0u8; LZ4_LEGACY_BLOCK];
    while pos + 4 <= data.len() {
        let n = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if n == LZ4_LEGACY_MAGIC as usize {
            continue; // concatenated stream
        }
        if n == 0 || pos + n > data.len() {
            break; // padding after the last block
        }
        let k = lz4_flex::block::decompress_into(&data[pos..pos + n], &mut buf)
            .map_err(|e| FsError::InvalidFormat(format!("lz4 legacy block: {e}")))?;
        out.extend_from_slice(&buf[..k]);
        pos += n;
    }
    Ok(out)
}

fn hex(b: &[u8]) -> FsResult<u32> {
    let s = std::str::from_utf8(b).map_err(|_| FsError::InvalidFormat("cpio header is not ASCII".into()))?;
    u32::from_str_radix(s, 16).map_err(|_| FsError::InvalidFormat(format!("cpio header field {s:?}")))
}

fn align4(n: usize) -> usize {
    n.div_ceil(4) * 4
}

fn clean_path(name: &str) -> String {
    let mut p = name;
    loop {
        if let Some(r) = p.strip_prefix("./") {
            p = r;
        } else if let Some(r) = p.strip_prefix('/') {
            p = r;
        } else {
            break;
        }
    }
    p.trim_end_matches('/').to_string()
}

/// Members of an uncompressed newc archive. Hard links get the data of their group.
pub fn read_cpio(data: &[u8]) -> FsResult<Vec<CpioEntry>> {
    let mut out: Vec<CpioEntry> = Vec::new();
    let mut index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    // (dev, ino) -> entries of a hard link group (newc stores the data once, on the last)
    let mut links: LinkGroups = LinkGroups::new();
    let mut pos = 0usize;
    let mut archive = 0u32;
    loop {
        // skip zero padding between concatenated archives
        while pos < data.len() && data[pos] == 0 {
            pos += 1;
        }
        if pos >= data.len() {
            break;
        }
        if pos + 110 > data.len() {
            return Err(FsError::InvalidFormat(format!("cpio truncated at {pos}")));
        }
        let h = &data[pos..pos + 110];
        if &h[..6] != b"070701" && &h[..6] != b"070702" {
            return Err(FsError::InvalidFormat(format!("cpio: bad header magic at {pos}")));
        }
        let f = |i: usize| hex(&h[6 + i * 8..14 + i * 8]);
        let (ino, mode, uid, gid, nlink, mtime, size) = (f(0)?, f(1)?, f(2)?, f(3)?, f(4)?, f(5)?, f(6)? as usize);
        let (rmaj, rmin, namesize) = (f(9)?, f(10)?, f(11)? as usize);
        let name_start = pos + 110;
        if namesize == 0 || name_start + namesize > data.len() {
            return Err(FsError::InvalidFormat(format!("cpio: bad name size at {pos}")));
        }
        let name = String::from_utf8_lossy(&data[name_start..name_start + namesize - 1]).into_owned();
        let data_start = align4(name_start + namesize);
        if data_start + size > data.len() {
            return Err(FsError::InvalidFormat(format!("cpio: {name} data runs past the end")));
        }
        let body = data[data_start..data_start + size].to_vec();
        pos = align4(data_start + size);
        if name == "TRAILER!!!" {
            // link groups end with their archive: later archives may replace members
            resolve_links(&mut out, &mut links);
            archive += 1;
            continue;
        }
        let path = clean_path(&name);
        if path.is_empty() || path == "." {
            continue;
        }
        let e = CpioEntry { path: path.clone(), mode, uid, gid, mtime, rdev_major: rmaj, rdev_minor: rmin, data: body };
        let i = match index.get(&path) {
            Some(&i) => {
                out[i] = e;
                i
            }
            None => {
                index.insert(path, out.len());
                out.push(e);
                out.len() - 1
            }
        };
        if nlink > 1 && mode & S_IFMT == S_IFREG {
            links.entry((archive, ino, f(7)? ^ f(8)?.rotate_left(16))).or_default().push(i);
        }
    }
    resolve_links(&mut out, &mut links);
    Ok(out)
}

type LinkGroups = std::collections::HashMap<(u32, u32, u32), Vec<usize>>;

/// Gives every member of a hard link group the data stored on one of them.
fn resolve_links(out: &mut [CpioEntry], links: &mut LinkGroups) {
    for group in links.values() {
        if let Some(&with) = group.iter().find(|&&i| !out[i].data.is_empty()) {
            let d = out[with].data.clone();
            for &i in group {
                out[i].data = d.clone();
            }
        }
    }
    links.clear();
}

fn header(out: &mut Vec<u8>, ino: u32, e: Option<&CpioEntry>, name: &str, size: usize) {
    let (mode, uid, gid, mtime, rmaj, rmin) = e.map_or((0, 0, 0, 0, 0, 0), |e| (e.mode, e.uid, e.gid, e.mtime, e.rdev_major, e.rdev_minor));
    let fields = [ino, mode, uid, gid, 1, mtime, size as u32, 0, 0, rmaj, rmin, name.len() as u32 + 1, 0];
    out.extend_from_slice(b"070701");
    for v in fields {
        out.extend_from_slice(format!("{v:08x}").as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    out.resize(align4(out.len()), 0);
}

/// An uncompressed newc archive of `entries` (sorted by path, inodes from 300000).
pub fn write_cpio(entries: &[CpioEntry]) -> Vec<u8> {
    let mut sorted: Vec<&CpioEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut out = Vec::new();
    for (i, e) in sorted.iter().enumerate() {
        let body: &[u8] = if e.is_dir() { &[] } else { &e.data };
        header(&mut out, 300000 + i as u32, Some(e), &e.path, body.len());
        out.extend_from_slice(body);
        out.resize(align4(out.len()), 0);
    }
    header(&mut out, 0, None, "TRAILER!!!", 0);
    out
}

/// Magic of the 512-byte MediaTek header (`KERNEL`, `ROOTFS`, `RECOVERY`) that older MTK
/// boot images put in front of the kernel and the ramdisk.
pub const MTK_MAGIC: [u8; 4] = [0x88, 0x16, 0x88, 0x58];
/// Size of the MediaTek header.
pub const MTK_HEADER_SIZE: usize = 512;

/// Splits a MediaTek header off `data`: its name (`ROOTFS`, ...) and the payload. Data without
/// the header comes back whole with `None`.
pub fn mtk_split(data: &[u8]) -> FsResult<(Option<String>, &[u8])> {
    if data.len() < 8 || data[..4] != MTK_MAGIC {
        return Ok((None, data));
    }
    if data.len() < MTK_HEADER_SIZE {
        return Err(FsError::InvalidFormat("MTK header: shorter than 512 bytes".into()));
    }
    let size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let body = &data[MTK_HEADER_SIZE..];
    if size > body.len() {
        return Err(FsError::InvalidFormat(format!("MTK header: size {size} past the end ({})", body.len())));
    }
    let name = &data[8..40];
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    Ok((Some(String::from_utf8_lossy(&name[..end]).into_owned()), &body[..size]))
}

/// `payload` behind a MediaTek header named `name` (at most 32 bytes), as MTK tools write it:
/// magic, size, name zero padded to 32 bytes, the rest of the 512 bytes 0xff.
pub fn mtk_wrap(name: &str, payload: &[u8]) -> FsResult<Vec<u8>> {
    if name.len() > 32 {
        return Err(FsError::InvalidFormat(format!("MTK header: name {name:?} longer than 32 bytes")));
    }
    let size = u32::try_from(payload.len()).map_err(|_| FsError::InvalidFormat("MTK header: payload over 4 GiB".into()))?;
    let mut out = vec![0xffu8; MTK_HEADER_SIZE];
    out[..4].copy_from_slice(&MTK_MAGIC);
    out[4..8].copy_from_slice(&size.to_le_bytes());
    out[8..40].fill(0);
    out[8..8 + name.len()].copy_from_slice(name.as_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decompresses and reads a ramdisk image.
pub fn read_ramdisk(data: &[u8]) -> FsResult<(Vec<CpioEntry>, Compression)> {
    let (raw, c) = decompress(data)?;
    Ok((read_cpio(&raw)?, c))
}

/// Writes and compresses a ramdisk image.
pub fn write_ramdisk(entries: &[CpioEntry], c: Compression) -> FsResult<Vec<u8>> {
    compress(&write_cpio(entries), c)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(path: &str, mode: u32, data: &[u8]) -> CpioEntry {
        CpioEntry { path: path.into(), mode, uid: 0, gid: if mode & S_IFMT == S_IFDIR { 2000 } else { 0 }, mtime: 1234, rdev_major: 0, rdev_minor: 0, data: data.to_vec() }
    }

    fn sample() -> Vec<CpioEntry> {
        vec![
            e("sbin", S_IFDIR | 0o750, b""),
            e("init", S_IFREG | 0o750, b"\x7fELF binary"),
            e("init.rc", S_IFREG | 0o644, b"on init\n"),
            e("sbin/adbd", S_IFREG | 0o750, &[5u8; 4097]),
            e("charger", S_IFLNK | 0o777, b"/sbin/charger"),
            CpioEntry { rdev_major: 5, rdev_minor: 1, ..e("dev/console", 0o020600, b"") },
            e("dev", S_IFDIR | 0o755, b""),
        ]
    }

    #[test]
    fn newc_round_trip() {
        let a = write_cpio(&sample());
        let r = read_cpio(&a).unwrap();
        let mut want = sample();
        want.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(r, want);
        assert_eq!(write_cpio(&r), a, "deterministic");
        assert_eq!(r.iter().find(|x| x.path == "charger").unwrap().symlink_target().as_deref(), Some("/sbin/charger"));
    }

    #[test]
    fn mtk_header_round_trip() {
        let img = write_ramdisk(&sample(), Compression::Gzip).unwrap();
        let w = mtk_wrap("ROOTFS", &img).unwrap();
        assert_eq!(w.len(), img.len() + MTK_HEADER_SIZE);
        assert_eq!(&w[..4], &MTK_MAGIC);
        assert!(w[40..MTK_HEADER_SIZE].iter().all(|&b| b == 0xff));
        let (name, body) = mtk_split(&w).unwrap();
        assert_eq!(name.as_deref(), Some("ROOTFS"));
        assert_eq!(body, &img[..]);
        // trailing padding after the payload is not part of it
        let mut padded = w.clone();
        padded.extend_from_slice(&[0u8; 100]);
        assert_eq!(mtk_split(&padded).unwrap().1, &img[..]);
        // no header: data comes back whole
        let (none, same) = mtk_split(&img).unwrap();
        assert!(none.is_none());
        assert_eq!(same, &img[..]);
        assert!(mtk_wrap(&"x".repeat(33), b"").is_err());
        let mut short = w[..MTK_HEADER_SIZE].to_vec();
        short[4..8].copy_from_slice(&10u32.to_le_bytes());
        assert!(mtk_split(&short).is_err());
    }

    #[test]
    fn compressions_round_trip() {
        for c in [Compression::Gzip, Compression::Lz4Legacy, Compression::Raw] {
            let img = write_ramdisk(&sample(), c).unwrap();
            assert_eq!(detect(&img), c);
            let (r, got) = read_ramdisk(&img).unwrap();
            assert_eq!(got, c);
            assert_eq!(r.len(), sample().len());
        }
    }

    #[test]
    fn dot_prefix_concat_and_hardlinks() {
        let mut a = Vec::new();
        // "./" names, the root "." entry, and a hard link pair (data on the last link)
        header(&mut a, 1, Some(&e(".", S_IFDIR | 0o755, b"")), ".", 0);
        let mut l1 = Vec::new();
        header(&mut l1, 7, Some(&e("x", S_IFREG | 0o644, b"")), "./a", 0);
        // patch nlink=2 into both link headers
        l1[6 + 4 * 8..6 + 5 * 8].copy_from_slice(b"00000002");
        a.extend_from_slice(&l1);
        let mut l2 = Vec::new();
        header(&mut l2, 7, Some(&e("x", S_IFREG | 0o644, b"")), "./b", 3);
        l2[6 + 4 * 8..6 + 5 * 8].copy_from_slice(b"00000002");
        l2.extend_from_slice(b"abc");
        l2.resize(align4(l2.len()), 0);
        a.extend_from_slice(&l2);
        header(&mut a, 0, None, "TRAILER!!!", 0);
        a.extend_from_slice(&[0u8; 100]);
        a.extend_from_slice(&write_cpio(&[e("b", S_IFREG | 0o600, b"new")]));
        let r = read_cpio(&a).unwrap();
        let paths: Vec<&str> = r.iter().map(|x| x.path.as_str()).collect();
        assert_eq!(paths, ["a", "b"]);
        assert_eq!(r[0].data, b"abc");
        assert_eq!(r[1].data, b"new");
        assert_eq!(r[1].mode, S_IFREG | 0o600);
    }

    #[test]
    fn rejects_bad_magic() {
        assert!(read_cpio(b"070799aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_err());
    }
}
