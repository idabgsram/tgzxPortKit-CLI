//! Firmware containers used as recipe inputs: super images (raw or sparse), zips,
//! tars (Samsung `.tar.md5` included), `payload.bin`, lz4 frames, Sony `.sin` files and
//! LG `.kdz` / `.dz` files. Members ending in `.lz4` are decompressed on extraction.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::{io, PError, PResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// LP super image, raw or sparse.
    Super,
    Zip,
    Tar,
    /// A/B OTA `payload.bin`.
    Payload,
    /// lz4 frame.
    Lz4,
    /// Sony `.sin`: a tar (plain or gzip) of one image's signature file and data parts.
    Sin,
    /// LG `.dz`, or the `.kdz` holding one.
    Dz,
    Other,
}

const LP_GEOMETRY_MAGIC: u32 = 0x616C4467;
const LZ4_FRAME_MAGIC: u32 = 0x184D2204;

/// What `p` holds, by magic numbers.
pub fn kind(p: &Path) -> PResult<Kind> {
    let mut f = io(p, File::open(p))?;
    let mut head = vec![0u8; 4096 + 4];
    let n = io(p, read_full(&mut f, &mut head))?;
    head.truncate(n);
    let u32_at = |o: usize| head.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    Ok(match () {
        _ if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") => Kind::Zip,
        _ if head.starts_with(b"CrAU") => Kind::Payload,
        _ if u32_at(0) == Some(LZ4_FRAME_MAGIC) => Kind::Lz4,
        _ if tgzx_fs::kdz::is_dz(&head) || tgzx_fs::kdz::is_kdz(&head) => Kind::Dz,
        _ if u32_at(0) == Some(tgzx_fs::sparse::SPARSE_MAGIC) || u32_at(4096) == Some(LP_GEOMETRY_MAGIC) => {
            // a sparse image is only taken as super when LP metadata parses
            if tgzx_fs::lp::open_super_img(p).is_ok() {
                Kind::Super
            } else {
                Kind::Other
            }
        }
        _ if head.get(257..262) == Some(b"ustar") => {
            if tgzx_fs::sin::is_sin(p) {
                Kind::Sin
            } else {
                Kind::Tar
            }
        }
        _ if head.starts_with(&[0x1f, 0x8b]) && tgzx_fs::sin::is_sin(p) => Kind::Sin,
        _ => Kind::Other,
    })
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

/// One tar member: name, data offset, size.
struct TarMember {
    name: String,
    offset: u64,
    size: u64,
}

fn tar_number(f: &[u8]) -> u64 {
    if f[0] & 0x80 != 0 {
        // GNU base-256 (members over 8 GiB)
        return f[1..].iter().fold(0u64, |a, &b| (a << 8) | b as u64);
    }
    let s: String = f.iter().take_while(|&&b| b != 0 && b != b' ').map(|&b| b as char).collect();
    u64::from_str_radix(s.trim(), 8).unwrap_or(0)
}

fn tar_str(f: &[u8]) -> String {
    String::from_utf8_lossy(&f[..f.iter().position(|&b| b == 0).unwrap_or(f.len())]).into_owned()
}

/// Regular files of a tar, stopping at the end-of-archive blocks (so the md5 line of a
/// `.tar.md5` is ignored). Handles GNU long names and pax `path`.
fn tar_members(p: &Path) -> PResult<Vec<TarMember>> {
    let mut f = BufReader::new(io(p, File::open(p))?);
    let len = io(p, f.get_ref().metadata())?.len();
    let mut out = Vec::new();
    let mut pos = 0u64;
    let mut long_name: Option<String> = None;
    let mut h = [0u8; 512];
    while pos + 512 <= len {
        io(p, f.seek(SeekFrom::Start(pos)))?;
        io(p, f.read_exact(&mut h))?;
        if h.iter().all(|&b| b == 0) {
            break;
        }
        let size = tar_number(&h[124..136]);
        let data = pos + 512;
        let typ = h[156];
        let mut name = tar_str(&h[0..100]);
        if &h[257..262] == b"ustar" {
            let prefix = tar_str(&h[345..500]);
            if !prefix.is_empty() {
                name = format!("{prefix}/{name}");
            }
        }
        match typ {
            b'L' | b'x' => {
                let mut b = vec![0u8; size as usize];
                io(p, f.read_exact(&mut b))?;
                long_name = if typ == b'L' {
                    Some(tar_str(&b))
                } else {
                    // pax records: "<len> key=value\n"
                    String::from_utf8_lossy(&b)
                        .lines()
                        .find_map(|l| l.split_once(' ').and_then(|(_, kv)| kv.strip_prefix("path=")).map(String::from))
                };
            }
            b'0' | 0 => out.push(TarMember { name: long_name.take().unwrap_or(name), offset: data, size }),
            _ => long_name = None,
        }
        pos = data + size.div_ceil(512) * 512;
    }
    Ok(out)
}

/// File names in a zip or tar.
pub fn members(archive: &Path) -> PResult<Vec<String>> {
    match kind(archive)? {
        Kind::Tar => Ok(tar_members(archive)?.into_iter().map(|m| m.name).collect()),
        Kind::Zip => {
            let z = open_zip(archive)?;
            Ok(z.file_names().filter(|n| !n.ends_with('/')).map(String::from).collect())
        }
        k => Err(PError::Input(format!("{}: not an archive ({k:?})", archive.display()))),
    }
}

fn open_zip(p: &Path) -> PResult<zip::ZipArchive<BufReader<File>>> {
    zip::ZipArchive::new(BufReader::new(io(p, File::open(p))?)).map_err(|e| PError::Input(format!("{}: {e}", p.display())))
}

/// Copies `r` to `out`, through an lz4 frame decoder when `lz4`.
fn write_out(mut r: impl Read, lz4: bool, out: &Path) -> PResult<()> {
    if let Some(d) = out.parent() {
        io(d, std::fs::create_dir_all(d))?;
    }
    let tmp = out.with_extension("part");
    let mut w = BufWriter::with_capacity(1 << 20, io(&tmp, File::create(&tmp))?);
    if lz4 {
        let mut d = lz4_flex::frame::FrameDecoder::new(BufReader::with_capacity(1 << 20, r));
        io(&tmp, std::io::copy(&mut d, &mut w))?;
    } else {
        io(&tmp, std::io::copy(&mut r, &mut w))?;
    }
    io(&tmp, w.flush())?;
    drop(w);
    io(out, std::fs::rename(&tmp, out))
}

/// Extracts `member` of a zip or tar to `out` (decompressed when it ends in `.lz4`).
pub fn extract_member(archive: &Path, member: &str, out: &Path) -> PResult<()> {
    let lz4 = member.ends_with(".lz4");
    match kind(archive)? {
        Kind::Tar => {
            let m = tar_members(archive)?
                .into_iter()
                .find(|m| m.name == member)
                .ok_or_else(|| PError::Input(format!("{member} not in {}", archive.display())))?;
            let mut f = io(archive, File::open(archive))?;
            io(archive, f.seek(SeekFrom::Start(m.offset)))?;
            write_out(f.take(m.size), lz4, out)
        }
        Kind::Zip => {
            let mut z = open_zip(archive)?;
            let e = z.by_name(member).map_err(|e| PError::Input(format!("{member} in {}: {e}", archive.display())))?;
            write_out(e, lz4, out)
        }
        k => Err(PError::Input(format!("{}: not an archive ({k:?})", archive.display()))),
    }
}

/// Decompresses an lz4 frame file.
pub fn unlz4(src: &Path, out: &Path) -> PResult<()> {
    write_out(io(src, File::open(src))?, true, out)
}

/// The member of `names` that holds `want` (`<want>` or `<want>.lz4`, in any folder).
pub fn find_member<'a>(names: &'a [String], want: &str) -> Option<&'a String> {
    let base = |n: &'a String| n.rsplit('/').next().unwrap_or(n);
    let lz = format!("{want}.lz4");
    names.iter().find(|n| base(n) == want).or_else(|| names.iter().find(|n| base(n) == lz))
}

/// Samsung firmware zips carry `AP_*.tar.md5` next to BL/CP/CSC tars: the AP one.
pub fn find_ap_tar(names: &[String]) -> Option<&String> {
    names.iter().find(|n| {
        let b = n.rsplit('/').next().unwrap_or(n);
        b.starts_with("AP_") && (b.ends_with(".tar") || b.ends_with(".tar.md5"))
    })
}

fn open_payload(payload: &Path) -> PResult<tgzx_fs::payload::PayloadReader> {
    tgzx_fs::payload::PayloadReader::open(payload).map_err(|e| PError::Input(format!("{}: {e}", payload.display())))
}

/// Whether a `payload.bin` carries partition `name` (no slot suffix).
pub fn payload_has(payload: &Path, name: &str) -> PResult<bool> {
    Ok(open_payload(payload)?.partition(name).is_some())
}

/// Extracts partition `name` (no slot suffix) of a full `payload.bin` to `out`.
pub fn payload_partition(payload: &Path, name: &str, out: &Path) -> PResult<()> {
    let mut r = open_payload(payload)?;
    if r.is_delta() {
        return Err(PError::Input(format!("{}: incremental payload, a full OTA is needed", payload.display())));
    }
    if let Some(d) = out.parent() {
        io(d, std::fs::create_dir_all(d))?;
    }
    let tmp = out.with_extension("part");
    r.extract_partition(name, &tmp, None, |_| {})
        .map_err(|e| PError::Input(format!("{name} from {}: {e}", payload.display())))?;
    io(out, std::fs::rename(&tmp, out))
}

/// Where an OTA zip keeps its `payload.bin`: the byte offset of the stored data, which
/// [`tgzx_fs::payload::PayloadReader::open_at`] reads in place. `None` without a
/// `payload.bin`; an error when it is compressed (OTA zips store it as is).
pub fn payload_in_zip(zip: &Path) -> PResult<Option<u64>> {
    let mut z = open_zip(zip)?;
    let names: Vec<String> = z.file_names().map(String::from).collect();
    let Some(member) = find_member(&names, "payload.bin").filter(|m| m.ends_with("payload.bin")) else {
        return Ok(None);
    };
    let e = z.by_name(member).map_err(|e| PError::Input(format!("{member} in {}: {e}", zip.display())))?;
    if e.compression() != zip::CompressionMethod::Stored {
        return Err(PError::Input(format!("{}: {member} is compressed inside the zip; unzip it and use the payload.bin", zip.display())));
    }
    Ok(Some(e.data_start()))
}

fn fw_err(file: &Path, e: tgzx_fs::FsError) -> PError {
    PError::Input(format!("{}: {e}", file.display()))
}

/// Name of the image a Sony `.sin` holds (`super`, `boot`, ...).
pub fn sin_name(sin: &Path) -> PResult<String> {
    Ok(tgzx_fs::sin::info(sin).map_err(|e| fw_err(sin, e))?.name)
}

/// Writes the raw image of a Sony `.sin` to `out` (parts checked against the hash list
/// of its signature file).
pub fn sin_image(sin: &Path, out: &Path) -> PResult<()> {
    let tmp = out.with_extension("part");
    tgzx_fs::sin::extract(sin, &tmp).map_err(|e| fw_err(sin, e))?;
    io(out, std::fs::rename(&tmp, out))
}

/// Whether an LG `.kdz` / `.dz` has data for partition `name`.
pub fn dz_has(dz: &Path, name: &str) -> PResult<bool> {
    Ok(tgzx_fs::kdz::DzFile::open(dz).map_err(|e| fw_err(dz, e))?.partition(name).is_some())
}

/// Writes partition `name` of an LG `.kdz` / `.dz` to `out` as a raw image.
pub fn dz_partition(dz: &Path, name: &str, out: &Path) -> PResult<()> {
    let d = tgzx_fs::kdz::DzFile::open(dz).map_err(|e| fw_err(dz, e))?;
    if let Some(dir) = out.parent() {
        io(dir, std::fs::create_dir_all(dir))?;
    }
    let tmp = out.with_extension("part");
    d.extract_partition(name, &tmp).map_err(|e| fw_err(dz, e))?;
    io(out, std::fs::rename(&tmp, out))
}
