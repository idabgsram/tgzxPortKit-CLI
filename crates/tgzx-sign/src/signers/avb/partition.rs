//! Verity data and AVB footer at the end of a partition image, and checks of images against
//! their descriptors.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use sha2::{Digest, Sha256, Sha512};

use super::vbmeta::{Descriptor, Hash, Hashtree, VbMeta};
use super::verity::{fec, fec_size, hashtree, tree_size, BLOCK, FEC_ROOTS};

const FOOTER: u64 = 64;
/// Room avbtool keeps for the vbmeta data at the end of a partition.
const MAX_VBMETA: u64 = 64 * 1024;

/// The last bytes of a partition image with AVB data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Footer {
    /// Size of the image without AVB data.
    pub original_size: u64,
    pub vbmeta_offset: u64,
    pub vbmeta_size: u64,
}

fn at<T>(path: &Path, r: std::io::Result<T>) -> Result<T, String> {
    r.map_err(|e| format!("{}: {e}", path.display()))
}

/// The AVB footer of an image, if it has one.
pub fn footer(path: &Path) -> Result<Option<Footer>, String> {
    let mut f = at(path, File::open(path))?;
    let len = at(path, f.metadata())?.len();
    if len < FOOTER {
        return Ok(None);
    }
    let mut b = [0u8; FOOTER as usize];
    at(path, f.seek(SeekFrom::Start(len - FOOTER)))?;
    at(path, f.read_exact(&mut b))?;
    if &b[..4] != b"AVBf" {
        return Ok(None);
    }
    let n = |i: usize| u64::from_be_bytes(b[i..i + 8].try_into().unwrap());
    let ft = Footer { original_size: n(12), vbmeta_offset: n(20), vbmeta_size: n(28) };
    let ok = ft.original_size <= len && ft.vbmeta_offset.checked_add(ft.vbmeta_size).is_some_and(|e| e <= len);
    ok.then_some(Some(ft)).ok_or_else(|| format!("{}: damaged AVB footer", path.display()))
}

/// Cuts AVB data off an image. True when there was some.
pub fn strip_footer(path: &Path) -> Result<bool, String> {
    let Some(ft) = footer(path)? else { return Ok(false) };
    let f = at(path, OpenOptions::new().write(true).open(path))?;
    at(path, f.set_len(ft.original_size))?;
    Ok(true)
}

/// Bytes to keep free in a partition of `size` bytes for its AVB data.
pub fn hashtree_overhead(size: u64, with_fec: bool) -> u64 {
    tree_size(size) + if with_fec { fec_size(size) } else { 0 } + MAX_VBMETA + BLOCK as u64
}

/// Appends hash tree, FEC data and an AVB footer to an image (existing AVB data is
/// replaced) and returns the descriptor for the vbmeta image. The file grows to
/// `partition_size`, or only as much as needed.
pub fn add_hashtree(path: &Path, partition: &str, salt: &[u8], with_fec: bool, partition_size: Option<u64>) -> Result<Hashtree, String> {
    strip_footer(path)?;
    let original = at(path, std::fs::metadata(path))?.len();
    if original == 0 {
        return Err(format!("{}: empty image", path.display()));
    }
    let block = BLOCK as u64;
    let size = original.next_multiple_of(block);
    let mut f = at(path, OpenOptions::new().write(true).open(path))?;
    at(path, f.set_len(size))?;
    let (root, tree) = at(path, hashtree(path, size, salt))?;
    at(path, f.seek(SeekFrom::Start(size)))?;
    at(path, f.write_all(&tree))?;
    let mut h = Hashtree {
        partition: partition.into(),
        image_size: size,
        tree_offset: size,
        tree_size: tree.len() as u64,
        data_block: BLOCK as u32,
        hash_block: BLOCK as u32,
        algorithm: "sha256".into(),
        salt: salt.to_vec(),
        root: root.to_vec(),
        ..Default::default()
    };
    let mut end = size + tree.len() as u64;
    if with_fec {
        let data = at(path, fec(path, end))?;
        at(path, f.write_all(&data))?;
        (h.fec_roots, h.fec_offset, h.fec_size) = (FEC_ROOTS as u32, end, data.len() as u64);
        end += data.len() as u64;
    }
    let vb = VbMeta { descriptors: vec![Descriptor::Hashtree(h.clone())], ..Default::default() }.to_bytes(None)?;
    at(path, f.write_all(&vb))?;
    let least = end + (vb.len() as u64).next_multiple_of(block) + block;
    let total = partition_size.unwrap_or(least);
    if total < least || total % block != 0 {
        return Err(format!("{}: needs {least} bytes with its verity data, the partition has {total}", path.display()));
    }
    let mut ft = b"AVBf".to_vec();
    [1u32, 0].iter().for_each(|v| ft.extend(v.to_be_bytes()));
    [original, end, vb.len() as u64].iter().for_each(|v| ft.extend(v.to_be_bytes()));
    ft.resize(FOOTER as usize, 0);
    at(path, f.set_len(total))?;
    at(path, f.seek(SeekFrom::Start(total - FOOTER)))?;
    at(path, f.write_all(&ft))?;
    Ok(h)
}

/// Checks an image that carries its own signed vbmeta data behind its footer: the signature,
/// the key the chain names, and the content.
pub fn check_chained(path: &Path, public_key: &[u8]) -> Result<(), String> {
    let ft = footer(path)?.ok_or_else(|| format!("{}: no AVB footer", path.display()))?;
    let mut f = at(path, File::open(path))?;
    let mut data = vec![0; ft.vbmeta_size as usize];
    at(path, f.seek(SeekFrom::Start(ft.vbmeta_offset)))?;
    at(path, f.read_exact(&mut data))?;
    let v = VbMeta::verify(&data).map_err(|e| format!("{}: {e}", path.display()))?;
    if v.public_key != public_key {
        return Err(format!("{}: signed with another key than the vbmeta image expects", path.display()));
    }
    v.descriptors.iter().filter(|d| matches!(d, Descriptor::Hash(_) | Descriptor::Hashtree(_))).try_for_each(|d| check_partition(path, d))
}

fn digest(path: &Path, size: u64, salt: &[u8], algorithm: &str) -> Result<Vec<u8>, String> {
    fn run<D: Digest>(f: File, size: u64, salt: &[u8]) -> std::io::Result<Vec<u8>> {
        let (mut d, mut r) = (D::new().chain_update(salt), f.take(size));
        let mut buf = vec![0u8; 1 << 20];
        loop {
            match r.read(&mut buf)? {
                0 => return Ok(d.finalize().to_vec()),
                n => d.update(&buf[..n]),
            }
        }
    }
    let f = at(path, File::open(path))?;
    match algorithm {
        "sha256" => at(path, run::<Sha256>(f, size, salt)),
        "sha512" => at(path, run::<Sha512>(f, size, salt)),
        a => Err(format!("hash algorithm {a} is not known")),
    }
}

/// The descriptor of an image that is loaded at once (boot, dtbo, ...). The file is only
/// read; AVB data it ends with is left out.
pub fn hash_image(path: &Path, partition: &str, salt: &[u8]) -> Result<Hash, String> {
    let size = match footer(path)? {
        Some(f) => f.original_size,
        None => at(path, std::fs::metadata(path))?.len(),
    };
    Ok(Hash { partition: partition.into(), image_size: size, algorithm: "sha256".into(), salt: salt.to_vec(), digest: digest(path, size, salt, "sha256")?, flags: 0 })
}

/// Checks a partition image against its descriptor: digest, hash tree and FEC data.
pub fn check_partition(path: &Path, d: &Descriptor) -> Result<(), String> {
    let len = at(path, std::fs::metadata(path))?.len();
    let bad = |what: &str| Err(format!("{}: {what}", path.display()));
    match d {
        Descriptor::Hash(h) => {
            if len < h.image_size {
                return bad("smaller than its descriptor says");
            }
            if digest(path, h.image_size, &h.salt, &h.algorithm)? != h.digest {
                return bad("does not match its digest");
            }
            Ok(())
        }
        Descriptor::Hashtree(h) => {
            if h.algorithm != "sha256" || h.data_block != BLOCK as u32 || h.hash_block != BLOCK as u32 {
                return Err(format!("{}: hash tree with {} and {}-byte blocks is not supported", path.display(), h.algorithm, h.data_block));
            }
            let end = |o: u64, n: u64| o.checked_add(n).is_some_and(|e| e <= len);
            if h.image_size == 0 || h.image_size % BLOCK as u64 != 0 || !end(0, h.image_size) || !end(h.tree_offset, h.tree_size) || !end(h.fec_offset, h.fec_size) {
                return bad("smaller than its descriptor says");
            }
            let read = |o: u64, n: u64| -> Result<Vec<u8>, String> {
                let mut f = at(path, File::open(path))?;
                let mut b = vec![0; n as usize];
                at(path, f.seek(SeekFrom::Start(o)))?;
                at(path, f.read_exact(&mut b))?;
                Ok(b)
            };
            let (root, tree) = at(path, hashtree(path, h.image_size, &h.salt))?;
            if h.root != root {
                return bad("does not match its root digest");
            }
            if h.tree_size != tree.len() as u64 || read(h.tree_offset, h.tree_size)? != tree {
                return bad("damaged hash tree");
            }
            if h.fec_size > 0 {
                if h.fec_roots != FEC_ROOTS as u32 || h.fec_offset != h.tree_offset + h.tree_size {
                    return Err(format!("{}: FEC data with {} roots is not supported", path.display(), h.fec_roots));
                }
                if h.fec_size != fec_size(h.fec_offset) || read(h.fec_offset, h.fec_size)? != at(path, fec(path, h.fec_offset))? {
                    return bad("damaged FEC data");
                }
            }
            Ok(())
        }
        _ => Err(format!("{}: nothing to check it against", path.display())),
    }
}
