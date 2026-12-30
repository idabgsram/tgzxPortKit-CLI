//! Loading a recipe pair (source ROM + target device) and locating every partition image.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use tgzx_fs::erofs::ErofsImage;
use tgzx_fs::ext4::Ext4Image;
use tgzx_fs::lp::{lpunpack_partition, open_super_img, LpMetadata};
use tgzx_fs::{FileNode, FileSource};

use crate::config::{is_true, list, parse_config, read_config};
use crate::firmware::{self, Kind};
use crate::{io, PError, PResult};

pub type Config = BTreeMap<String, String>;

/// A source ROM recipe and a target device recipe, resolved for one build.
#[derive(Debug, Clone)]
pub struct Recipe {
    pub resources: PathBuf,
    pub rom: String,
    pub device: String,
    pub build_type: String,
    pub source_dir: PathBuf,
    pub device_dir: PathBuf,
    pub source_cfg: Config,
    pub device_cfg: Config,
    /// Source ROM SDK (`ro.build.version.sdk` of the source system image).
    pub sdk: u32,
    /// Source ROM Android version (`ro.build.version.release`).
    pub android: String,
}

impl Recipe {
    /// `debug`, `debug_*` and anything not starting with `release` count as debug-like for
    /// exclude lists only when exactly `debug` or `debug*`.
    pub fn is_debug(&self) -> bool {
        self.build_type.starts_with("debug")
    }
    pub fn is_release(&self) -> bool {
        self.build_type.starts_with("release")
    }
    pub fn feature_config(&self) -> String {
        self.device_cfg.get("DEVICE_FEATURE_CONFIG").cloned().unwrap_or_default()
    }
}

/// Every partition image the build reads, raw (never sparse).
#[derive(Debug, Clone, Default)]
pub struct Inputs {
    /// `SOURCE_MAKE_FILE` partitions found in the source ROM.
    pub source: BTreeMap<String, PathBuf>,
    /// `DEVICE_MAKE_FILE` partitions found for the target device.
    pub target: BTreeMap<String, PathBuf>,
    /// `SOURCE_MAKE_FILE` in config order.
    pub make: Vec<String>,
    /// `SOURCE_COPY_IMAGE`: built from the source ROM.
    pub copy: Vec<String>,
    /// `DEVICE_USE_IMAGE`: built from the target device.
    pub use_: Vec<String>,
    /// `SOURCE_CREATE_IMAGE`: built from scratch.
    pub create: Vec<String>,
    /// `SOURCE_EMBED_SYSTEM_IMAGE`: merged into the system root.
    pub embed: Vec<String>,
    /// `DEVICE_BOOT_IMAGE`: the target's boot image (its ramdisk is edited, its kernel and
    /// cmdline may be replaced; written as `boot.img`).
    pub boot_target: Option<PathBuf>,
    /// `DEVICE_AVB_VBMETA` and `DEVICE_AVB_IMAGES` of a build with `DEVICE_AVB=true`.
    pub avb: BTreeMap<String, PathBuf>,
    /// `SOURCE_BOOT_IMAGE`: the source's boot image, whose ramdisk recipes read.
    pub boot_source: Option<PathBuf>,
    pub warnings: Vec<String>,
}

fn load_cfg(path: &Path, what: &str) -> PResult<Config> {
    if !path.is_file() {
        return Err(PError::Config(format!("{what} configuration not found: {}", path.display())));
    }
    let c = read_config(path)?;
    if c.is_empty() {
        return Err(PError::Config(format!("{what} configuration is empty: {}", path.display())));
    }
    Ok(c)
}

/// Loads `sources/<rom>` and `base_devices/sdk<N>/<device>` (N = the source system's SDK) and
/// resolves every partition image; images taken out of a super image or unsparsed are written
/// under `inputs_dir`.
pub fn load(resources: &Path, rom: &str, device: &str, build_type: &str, inputs_dir: &Path) -> PResult<(Recipe, Inputs)> {
    let source_dir = resources.join("sources").join(rom);
    let source_cfg = load_cfg(&source_dir.join("config"), &format!("source rom {rom}"))?;
    let mut inp = Inputs {
        make: list(&source_cfg, "SOURCE_MAKE_FILE"),
        copy: list(&source_cfg, "SOURCE_COPY_IMAGE"),
        create: list(&source_cfg, "SOURCE_CREATE_IMAGE"),
        embed: list(&source_cfg, "SOURCE_EMBED_SYSTEM_IMAGE"),
        ..Default::default()
    };
    let src_ab = is_true(&source_cfg, "SOURCE_AB_SLOT");
    let mut finder = Finder::new(
        &source_dir,
        source_cfg.get("SOURCE_IMAGE_FILE").map(String::as_str),
        if src_ab { "_a" } else { "" },
        &inputs_dir.join("source"),
    );
    for p in inp.make.clone() {
        match finder.find(&p)? {
            Some(path) => {
                inp.source.insert(p, path);
            }
            None if inp.create.contains(&p) => {}
            None => inp.warnings.push(format!("source partition {p} not found in {rom}; skipped")),
        }
    }

    if let Some(b) = source_cfg.get("SOURCE_BOOT_IMAGE").filter(|b| !b.is_empty()) {
        inp.boot_source = Some(finder.find(b)?.ok_or_else(|| PError::Input(format!("source boot image {b} (SOURCE_BOOT_IMAGE) not found in {rom}")))?);
    }

    let system = inp
        .source
        .get("system")
        .ok_or_else(|| PError::Input(format!("source rom {rom} has no system image")))?;
    let prop = read_image_file(system, "system/build.prop")?
        .or(read_image_file(system, "build.prop")?)
        .ok_or_else(|| PError::Input(format!("build.prop not found in {}", system.display())))?;
    let prop = parse_config(&String::from_utf8_lossy(&prop));
    let sdk: u32 = prop
        .get("ro.build.version.sdk")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| PError::Input("ro.build.version.sdk not found in the source build.prop".into()))?;
    let android = prop
        .get("ro.build.version.release")
        .cloned()
        .ok_or_else(|| PError::Input("ro.build.version.release not found in the source build.prop".into()))?;

    let device_dir = resources.join("base_devices").join(format!("sdk{sdk}")).join(device);
    if !device_dir.is_dir() {
        return Err(PError::Input(format!("target device {device} with sdk{sdk} not found ({})", device_dir.display())));
    }
    let device_cfg = load_cfg(&device_dir.join("config"), &format!("target {device}"))?;
    inp.use_ = list(&device_cfg, "DEVICE_USE_IMAGE");
    for p in &inp.copy {
        if inp.use_.contains(p) {
            return Err(PError::Config(format!("partition {p} is in both SOURCE_COPY_IMAGE and DEVICE_USE_IMAGE")));
        }
        if inp.create.contains(p) {
            return Err(PError::Config(format!("partition {p} is in both SOURCE_COPY_IMAGE and SOURCE_CREATE_IMAGE")));
        }
    }
    for p in &inp.copy {
        if !inp.source.contains_key(p) {
            return Err(PError::Input(format!("source partition {p} (SOURCE_COPY_IMAGE) not found in {rom}")));
        }
    }

    let dev_ab = is_true(&device_cfg, "DEVICE_AB_SLOT");
    let mut tfinder = Finder::new(
        &device_dir,
        device_cfg.get("DEVICE_IMAGE_FILE").map(String::as_str),
        if dev_ab { "_a" } else { "" },
        &inputs_dir.join("target"),
    );
    for p in list(&device_cfg, "DEVICE_MAKE_FILE") {
        match tfinder.find(&p)? {
            Some(path) => {
                inp.target.insert(p, path);
            }
            None => inp.warnings.push(format!("target partition {p} not found for {device}; skipped")),
        }
    }
    if let Some(b) = device_cfg.get("DEVICE_BOOT_IMAGE").filter(|b| !b.is_empty()) {
        inp.boot_target = Some(tfinder.find(b)?.ok_or_else(|| PError::Input(format!("target boot image {b} (DEVICE_BOOT_IMAGE) not found for {device}")))?);
    }
    if is_true(&device_cfg, "DEVICE_AVB") {
        for key in ["DEVICE_AVB_VBMETA", "DEVICE_AVB_IMAGES"] {
            for p in list(&device_cfg, key) {
                let f = tfinder.find(&p)?.ok_or_else(|| PError::Input(format!("image {p} ({key}) not found for {device}")))?;
                inp.avb.insert(p, f);
            }
        }
    }
    for p in &inp.use_ {
        if !inp.target.contains_key(p) {
            return Err(PError::Input(format!("target partition {p} (DEVICE_USE_IMAGE) not found for {device}")));
        }
    }

    let recipe = Recipe {
        resources: resources.to_path_buf(),
        rom: rom.into(),
        device: device.into(),
        build_type: build_type.into(),
        source_dir,
        device_dir,
        source_cfg,
        device_cfg,
        sdk,
        android,
    };
    Ok((recipe, inp))
}

/// Finds `images/<p><suffix>.img|.ext` in a recipe dir, else takes `<p><suffix>` out of the
/// recipe's image file (`SOURCE_IMAGE_FILE` / `DEVICE_IMAGE_FILE`): a super image, a zip
/// or tar (Samsung AP `.tar.md5`, lz4 members) holding partition images, a super image,
/// a `payload.bin` or an AP tar, a `payload.bin`, a Sony `.sin` holding the super image, or
/// an LG `.kdz` / `.dz` (its super image, and its other partitions by name). With no image file, `images/payload.bin`
/// is used like the old engine did. Everything taken out is cached under `out`.
struct Finder {
    images: PathBuf,
    super_file: Option<PathBuf>,
    suffix: &'static str,
    out: PathBuf,
    meta: Option<LpMetadata>,
    resolved: bool,
    /// An archive holding partition images, with its member names.
    archive: Option<(PathBuf, Vec<String>)>,
    /// A Samsung firmware zip: its other tars (`CSC_*`, `HOME_CSC_*`) are searched for
    /// partitions the AP tar lacks (odm, ...).
    samsung: Option<(PathBuf, Vec<String>)>,
    payload: Option<PathBuf>,
    /// An LG `.kdz` / `.dz`: partitions outside its super image (boot, ...) come from it.
    dz: Option<PathBuf>,
}

impl Finder {
    fn new(dir: &Path, super_file: Option<&str>, suffix: &'static str, out: &Path) -> Self {
        let images = dir.join("images");
        let super_file = super_file.filter(|s| !s.is_empty()).map(|s| images.join(s));
        Finder { images, super_file, suffix, out: out.to_path_buf(), meta: None, resolved: false, archive: None, samsung: None, payload: None, dz: None }
    }

    /// Runs `make` to produce `dst` from `src` unless `dst` already came from this `src`.
    fn cached(&self, dst: &Path, src: &Path, make: impl FnOnce(&Path) -> PResult<()>) -> PResult<PathBuf> {
        let stamp_file = PathBuf::from(format!("{}.from", dst.display()));
        let stamp = super_stamp(src)?;
        if dst.is_file() && std::fs::read_to_string(&stamp_file).is_ok_and(|s| s == stamp) {
            return Ok(dst.to_path_buf());
        }
        let _ = std::fs::remove_file(&stamp_file);
        io(&self.out, std::fs::create_dir_all(&self.out))?;
        make(dst)?;
        io(&stamp_file, std::fs::write(&stamp_file, &stamp))?;
        Ok(dst.to_path_buf())
    }

    /// Looks inside the image file once: what it is and where partitions come from.
    fn resolve(&mut self) -> PResult<()> {
        if self.resolved {
            return Ok(());
        }
        self.resolved = true;
        match self.super_file.take().filter(|s| s.is_file()) {
            Some(f) => self.open(f, 0),
            None => {
                let p = self.images.join("payload.bin");
                if p.is_file() {
                    self.payload = Some(p);
                }
                Ok(())
            }
        }
    }

    fn open(&mut self, f: PathBuf, depth: u32) -> PResult<()> {
        match firmware::kind(&f)? {
            Kind::Payload => self.payload = Some(f),
            Kind::Lz4 => {
                let name = f.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "image".into());
                let dst = self.cached(&self.out.join(&name), &f, |d| firmware::unlz4(&f, d))?;
                return self.open(dst, depth + 1);
            }
            Kind::Sin => {
                // one image per file: the super image is what a recipe names here
                let name = firmware::sin_name(&f)?;
                let dst = self.cached(&self.out.join(format!("{name}.img")), &f, |d| firmware::sin_image(&f, d))?;
                return self.open(dst, depth + 1);
            }
            Kind::Dz => {
                let has_super = firmware::dz_has(&f, "super")?;
                if !has_super && !firmware::dz_has(&f, "system")? && !firmware::dz_has(&f, &format!("system{}", self.suffix))? {
                    return Err(PError::Input(format!("{}: this firmware has neither a super nor a system partition", f.display())));
                }
                self.dz = Some(f.clone());
                if has_super {
                    let dst = self.cached(&self.out.join("super.img"), &f, |d| firmware::dz_partition(&f, "super", d))?;
                    return self.open(dst, depth + 1);
                }
            }
            Kind::Zip | Kind::Tar => {
                let names = firmware::members(&f)?;
                let inner = firmware::find_member(&names, "super.img")
                    .map(|m| (m.clone(), "super.img"))
                    .or_else(|| firmware::find_member(&names, "payload.bin").map(|m| (m.clone(), "payload.bin")))
                    .or_else(|| (depth < 2).then(|| firmware::find_ap_tar(&names).map(|m| (m.clone(), "ap.tar"))).flatten());
                self.archive = Some((f.clone(), names));
                if let Some((member, local)) = inner {
                    let dst = self.cached(&self.out.join(local), &f, |d| firmware::extract_member(&f, &member, d))?;
                    if local == "ap.tar" {
                        self.samsung = self.archive.take();
                    }
                    return self.open(dst, depth + 1);
                }
            }
            // a super image, or something only the LP parser can judge
            Kind::Super | Kind::Other => self.super_file = Some(f),
        }
        Ok(())
    }

    fn find(&mut self, p: &str) -> PResult<Option<PathBuf>> {
        let name = format!("{p}{}", self.suffix);
        for ext in ["img", "ext"] {
            let f = self.images.join(format!("{name}.{ext}"));
            if f.is_file() {
                return self.raw(&f, &name).map(Some);
            }
        }
        self.resolve()?;
        if let Some((arc, names)) = self.archive.clone() {
            if let Some(found) = self.archive_part(&arc, &names, p, &name)? {
                return Ok(Some(found));
            }
        }
        if let Some((zip, names)) = self.samsung.clone() {
            for tar in names.iter().filter(|n| is_csc_tar(n)) {
                let local = tar.rsplit('/').next().unwrap_or(tar).to_string();
                let t = self.cached(&self.out.join(&local), &zip, |d| firmware::extract_member(&zip, tar, d))?;
                let members = firmware::members(&t)?;
                if let Some(found) = self.archive_part(&t, &members, p, &name)? {
                    return Ok(Some(found));
                }
            }
        }
        if let Some(dz) = self.dz.clone() {
            for n in [name.as_str(), p] {
                if firmware::dz_has(&dz, n)? {
                    let dst = self.cached(&self.out.join(format!("{n}.img")), &dz, |d| firmware::dz_partition(&dz, n, d))?;
                    return self.raw(&dst, &name).map(Some);
                }
            }
        }
        if let Some(sup) = self.super_file.clone().filter(|s| s.is_file()) {
            if self.meta.is_none() {
                self.meta = Some(open_super_img(&sup)?);
            }
            let meta = self.meta.as_ref().unwrap();
            let Some(part) = meta.partitions.iter().find(|x| x.name == name) else {
                return Ok(None);
            };
            if meta.partition_extents(part).is_empty() {
                return Ok(None);
            }
            let size = meta.partition_size(&name).unwrap_or(0);
            io(&self.out, std::fs::create_dir_all(&self.out))?;
            let out = self.out.join(format!("{name}.img"));
            // the extraction is reused only while the super image it came from is unchanged
            let stamp_file = self.out.join(format!("{name}.img.from"));
            let stamp = super_stamp(&sup)?;
            let cached = std::fs::metadata(&out).map(|m| m.len() == size).unwrap_or(false)
                && std::fs::read_to_string(&stamp_file).is_ok_and(|s| s == stamp);
            if !cached {
                let _ = std::fs::remove_file(&stamp_file);
                lpunpack_partition(&sup, &name, &out)?;
                io(&stamp_file, std::fs::write(&stamp_file, &stamp))?;
            }
            return self.raw(&out, &name).map(Some);
        }
        if let Some(pl) = self.payload.clone() {
            // payload partitions carry no slot suffix
            if !firmware::payload_has(&pl, p)? {
                return Ok(None);
            }
            let dst = self.cached(&self.out.join(format!("{p}.img")), &pl, |d| firmware::payload_partition(&pl, p, d))?;
            return self.raw(&dst, &name).map(Some);
        }
        Ok(None)
    }

    /// Partition `p` (`name` with the slot suffix) out of a zip or tar: a member
    /// `<name>.img`, `<p>.img` or Samsung `<p>.img.ext4` (each also `.lz4`), else a block
    /// OTA (`<p>.transfer.list` with its new data) rebuilt into a raw image.
    fn archive_part(&self, arc: &Path, names: &[String], p: &str, name: &str) -> PResult<Option<PathBuf>> {
        let want = [format!("{name}.img"), format!("{p}.img"), format!("{p}.img.ext4")];
        if let Some(m) = want.iter().find_map(|w| firmware::find_member(names, w)) {
            let m = m.clone();
            let dst = self.cached(&self.out.join(format!("{name}.img")), arc, |d| firmware::extract_member(arc, &m, d))?;
            return self.raw(&dst, name).map(Some);
        }
        if names.iter().any(|n| n == &format!("{p}.transfer.list")) {
            let dst = self.cached(&self.out.join(format!("{name}.img")), arc, |d| crate::release::rebuild_from_ota(arc, p, None, d))?;
            return Ok(Some(dst));
        }
        Ok(None)
    }

    /// The image itself when raw; an unsparsed copy under `out` when sparse, kept for the
    /// next build while the sparse image does not change.
    fn raw(&self, f: &Path, name: &str) -> PResult<PathBuf> {
        if !is_sparse(f)? {
            return Ok(f.to_path_buf());
        }
        let out = self.out.join(format!("{name}.unsparsed.img"));
        self.cached(&out, f, |d| Ok(tgzx_fs::sparse::unsparse(f, d)?))
    }
}

/// `CSC_*.tar(.md5)` / `HOME_CSC_*.tar(.md5)` of a Samsung firmware zip.
fn is_csc_tar(n: &str) -> bool {
    let b = n.rsplit('/').next().unwrap_or(n);
    (b.starts_with("CSC_") || b.starts_with("HOME_CSC_")) && (b.ends_with(".tar") || b.ends_with(".tar.md5"))
}

/// Path, size and mtime of a super image: what an extraction from it is keyed by.
fn super_stamp(sup: &Path) -> PResult<String> {
    let m = io(sup, std::fs::metadata(sup))?;
    let mtime = m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).unwrap_or_default();
    Ok(format!("{}\n{}\n{}\n", sup.display(), m.len(), mtime.as_nanos()))
}

fn is_sparse(f: &Path) -> PResult<bool> {
    let mut b = [0u8; 4];
    let mut h = io(f, std::fs::File::open(f))?;
    Ok(h.read_exact(&mut b).is_ok() && u32::from_le_bytes(b) == tgzx_fs::sparse::SPARSE_MAGIC)
}

/// Content of `path` (no leading `/`) inside a raw ext4 or EROFS image; `None` when absent.
pub fn read_image_file(image: &Path, path: &str) -> PResult<Option<Vec<u8>>> {
    let mut f = io(image, std::fs::File::open(image))?;
    let mut b = [0u8; 4];
    io(image, f.seek(SeekFrom::Start(1024)))?;
    io(image, f.read_exact(&mut b))?;
    let get = |root: &FileNode, src: &dyn FileSource| -> PResult<Option<Vec<u8>>> {
        let mut n = root;
        for part in path.split('/') {
            match n.children.iter().find(|c| c.name == part) {
                Some(c) => n = c,
                None => return Ok(None),
            }
        }
        if n.mode & 0o170000 != 0o100000 {
            return Ok(None);
        }
        let mut v = Vec::new();
        src.read_to(n.id, &mut v)?;
        Ok(Some(v))
    };
    if u32::from_le_bytes(b) == 0xE0F5_E1E2 {
        let img = ErofsImage::open(image)?;
        let root = img.build_tree()?;
        get(&root, &img)
    } else {
        let img = Ext4Image::open(image)?;
        let root = img.build_tree()?;
        get(&root, &img)
    }
}
