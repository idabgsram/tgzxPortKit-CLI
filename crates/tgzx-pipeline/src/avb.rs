//! Verified boot: dm-verity data in the built partitions and `vbmeta` images signed with the
//! user's key, so a ROM can be flashed without switching verification off.
//!
//! The phone's own vbmeta images are the pattern. What they say about partitions the build
//! does not touch stays; built partitions get new entries; everything is signed again.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tgzx_sign::signers::avb::{add_hashtree, check_chained, check_partition, hash_image, hashtree_overhead, AvbKey, Descriptor, VbMeta};

use crate::config::{is_true, list};
use crate::{io, PError, PResult, Recipe};

/// The vbmeta image the bootloader starts with.
const TOP: &str = "vbmeta";

/// `DEVICE_AVB=true`: the build is signed for verified boot.
pub fn enabled(r: &Recipe) -> bool {
    is_true(&r.device_cfg, "DEVICE_AVB")
}

fn with_fec(r: &Recipe) -> bool {
    r.device_cfg.get("DEVICE_AVB_FEC").is_none_or(|v| !v.eq_ignore_ascii_case("false"))
}

/// Bytes a partition of `size` must keep free for its verity data.
pub fn reserve(r: &Recipe, size: u64) -> u64 {
    if enabled(r) {
        hashtree_overhead(size, with_fec(r))
    } else {
        0
    }
}

/// Where `tgzx key avb-init` puts the key: `$TGZX_AVB_KEY`, else `~/.config/tgzx/avb.pem`.
pub fn default_avb_key_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("TGZX_AVB_KEY") {
        return Some(PathBuf::from(p));
    }
    Some(std::env::home_dir()?.join(".config/tgzx/avb.pem"))
}

/// Creates an RSA key at `path` (dir 0700, file 0600) and its public part next to it as
/// `<name>.avbpubkey`. Refuses to replace a key unless `force`. Returns the fingerprint.
pub fn init_avb_key(path: &Path, bits: usize, force: bool) -> PResult<String> {
    if path.exists() && !force {
        return Err(PError::Config(format!("{}: an AVB key exists; --force replaces it", path.display())));
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    io(dir, std::fs::create_dir_all(dir))?;
    let pem = AvbKey::generate_pem(bits).map_err(PError::Avb)?;
    let public = AvbKey::from_pem(&pem).and_then(|k| k.public()).map_err(PError::Avb)?;
    let tmp = path.with_extension("pem.part");
    {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = io(&tmp, o.open(&tmp))?;
        io(&tmp, f.write_all(pem.as_bytes()))?;
        io(&tmp, f.sync_all())?;
    }
    io(path, std::fs::rename(&tmp, path))?;
    let pk = path.with_extension("avbpubkey");
    io(&pk, std::fs::write(&pk, &public))?;
    Ok(fingerprint(&public))
}

/// First 8 hex digits of the public key's SHA-256.
pub fn fingerprint(public: &[u8]) -> String {
    Sha256::digest(public)[..4].iter().map(|b| format!("{b:02x}")).collect()
}

pub fn read_avb_key(path: Option<&Path>) -> PResult<AvbKey> {
    let p = path.ok_or_else(|| PError::Config("DEVICE_AVB needs a key: set TGZX_AVB_KEY".into()))?;
    if !p.is_file() {
        return Err(PError::Config(format!("{}: no AVB key; create it with `tgzx key avb-init`", p.display())));
    }
    AvbKey::from_pem(&io(p, std::fs::read_to_string(p))?).map_err(|e| PError::Config(format!("{}: {e}", p.display())))
}

/// The phone's vbmeta images by name, the top one checked to be there.
fn stock(r: &Recipe, files: &BTreeMap<String, PathBuf>) -> PResult<BTreeMap<String, VbMeta>> {
    let names = list(&r.device_cfg, "DEVICE_AVB_VBMETA");
    if !names.iter().any(|n| n == TOP) {
        return Err(PError::Config("DEVICE_AVB needs the phone's own vbmeta images: DEVICE_AVB_VBMETA=vbmeta,vbmeta_system,...".into()));
    }
    let mut all = BTreeMap::new();
    for n in names {
        let p = files.get(&n).ok_or_else(|| PError::Input(format!("vbmeta image {n} (DEVICE_AVB_VBMETA) not found")))?;
        let v = VbMeta::parse(&io(p, std::fs::read(p))?).map_err(|e| PError::Input(format!("{}: {e}", p.display())))?;
        all.insert(n, v);
    }
    Ok(all)
}

/// Everything that can be refused before hours of work.
pub fn precheck(r: &Recipe, files: &BTreeMap<String, PathBuf>, key: Option<&Path>) -> PResult<()> {
    if enabled(r) {
        read_avb_key(key)?;
        stock(r, files)?;
    }
    Ok(())
}

#[derive(Debug, Default)]
pub struct Signed {
    /// New vbmeta images: name and file.
    pub vbmeta: Vec<(String, PathBuf)>,
    /// Fingerprint of the public key.
    pub key: String,
    pub warnings: Vec<String>,
}

/// Adds verity data to the built `images` (in place) and writes the signed vbmeta images and
/// the public key (`avb_pkmd.bin`) to `out`. `extra` are images that are flashed as they are
/// (boot, dtbo, ...): they are only hashed.
pub fn sign(
    r: &Recipe,
    images: &BTreeMap<String, PathBuf>,
    extra: &BTreeMap<String, PathBuf>,
    files: &BTreeMap<String, PathBuf>,
    key: Option<&Path>,
    sizes: impl Fn(&str) -> PResult<Option<u64>>,
    out: &Path,
) -> PResult<Signed> {
    let key = read_avb_key(key)?;
    let public = key.public().map_err(PError::Avb)?;
    let mut all = stock(r, files)?;
    let mut fresh = Vec::new();
    for (p, img) in images {
        fresh.push(Descriptor::Hashtree(add_hashtree(img, p, &salt(p)?, with_fec(r), sizes(p)?).map_err(PError::Avb)?));
    }
    for (p, img) in extra {
        fresh.push(Descriptor::Hash(hash_image(img, p, &salt(p)?).map_err(PError::Avb)?));
    }
    let mut rep = Signed { key: fingerprint(&public), ..Default::default() };
    for d in fresh {
        let p = d.partition().unwrap_or_default().to_string();
        // the entry stays in the image it is in; a chain to a footer inside the partition
        // becomes a plain entry, since that footer is signed by somebody else
        let home = all.iter().find(|(_, v)| v.partition(&p).is_some()).map_or(TOP.to_string(), |(n, _)| n.clone());
        all.get_mut(&home).expect("known image").set(d);
    }
    let names: Vec<String> = all.keys().cloned().collect();
    for v in all.values_mut() {
        v.flags &= !(VbMeta::VERITY_OFF | VbMeta::VERIFICATION_OFF);
        for d in &mut v.descriptors {
            if let Descriptor::Chain(c) = d {
                if names.contains(&c.partition) {
                    c.public_key = public.clone();
                }
            }
        }
    }
    for n in names.iter().filter(|n| *n != TOP) {
        if !all.values().any(|v| matches!(v.partition(n), Some(Descriptor::Chain(_)))) {
            rep.warnings.push(format!("AVB: no vbmeta image points to {n}; the phone will not read it"));
        }
    }
    for (n, v) in &all {
        let mut data = v.to_bytes(Some(&key)).map_err(PError::Avb)?;
        data.resize(data.len().next_multiple_of(4096), 0);
        if data.len() > 64 * 1024 {
            return Err(PError::Avb(format!("{n}: {} bytes, a bootloader reads at most 65536", data.len())));
        }
        VbMeta::verify(&data).map_err(PError::Avb)?;
        let f = out.join(format!("{n}.img"));
        io(&f, std::fs::write(&f, data))?;
        rep.vbmeta.push((n.clone(), f));
    }
    let pk = out.join("avb_pkmd.bin");
    io(&pk, std::fs::write(&pk, public))?;
    Ok(rep)
}

fn salt(p: &str) -> PResult<[u8; 32]> {
    let mut s = [0u8; 32];
    getrandom::getrandom(&mut s).map_err(|e| PError::Avb(format!("{p}: no random salt: {e}")))?;
    Ok(s)
}

/// Signed partitions that the vendor's fstab mounts without the `avb` flag: Android does not
/// check those, and says nothing about it.
pub fn unchecked(vendor: &Path, signed: &[&str]) -> Option<String> {
    let mut bad: Vec<String> = Vec::new();
    let etc = vendor.join("etc");
    for f in std::fs::read_dir(etc).into_iter().flatten().flatten() {
        let name = f.file_name().to_string_lossy().into_owned();
        if !name.starts_with("fstab") {
            continue;
        }
        let text = std::fs::read(f.path()).map(|t| String::from_utf8_lossy(&t).into_owned()).unwrap_or_default();
        for l in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
            let w: Vec<&str> = l.split_whitespace().collect();
            let [dev, _, _, _, flags, ..] = w[..] else { continue };
            let part = dev.rsplit('/').next().unwrap_or(dev);
            if signed.contains(&part) && !flags.split(',').any(|x| x == "avb" || x.starts_with("avb=") || x.starts_with("avb_keys")) {
                bad.push(format!("{part} ({name})"));
            }
        }
    }
    bad.sort();
    bad.dedup();
    (!bad.is_empty()).then(|| {
        format!("AVB: signed, but Android will not check it because the fstab has no avb flag: {}. The fstab in the vendor_boot or boot ramdisk needs the flag too", bad.join(", "))
    })
}

/// Checks images against signed vbmeta images. Returns what was checked, and what was not.
pub fn verify(vbmeta: &[(String, PathBuf)], images: &BTreeMap<String, PathBuf>) -> PResult<(Vec<String>, Vec<String>)> {
    let mut all = BTreeMap::new();
    for (n, p) in vbmeta {
        let v = VbMeta::verify(&io(p, std::fs::read(p))?).map_err(|e| PError::Avb(format!("{}: {e}", p.display())))?;
        all.insert(n.as_str(), v);
    }
    let (mut done, mut open) = (Vec::new(), Vec::new());
    for (n, v) in &all {
        if v.flags & (VbMeta::VERITY_OFF | VbMeta::VERIFICATION_OFF) != 0 {
            return Err(PError::Avb(format!("{n}: verification is switched off (flags {})", v.flags)));
        }
        for d in &v.descriptors {
            let Some(p) = d.partition() else { continue };
            match (d, all.get(p), images.get(p)) {
                (Descriptor::Chain(c), Some(next), _) if c.public_key != next.public_key => {
                    return Err(PError::Avb(format!("{p}: signed with another key than {n} expects")));
                }
                (Descriptor::Chain(_), Some(_), _) => done.push(p.to_string()),
                (Descriptor::Chain(c), None, Some(img)) => {
                    check_chained(img, &c.public_key).map_err(PError::Avb)?;
                    done.push(p.to_string());
                }
                (_, _, None) => open.push(p.to_string()),
                (_, _, Some(img)) => {
                    check_partition(img, d).map_err(PError::Avb)?;
                    done.push(p.to_string());
                }
            }
        }
    }
    Ok((done, open))
}
