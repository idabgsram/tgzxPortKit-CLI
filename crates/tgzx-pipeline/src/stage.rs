//! Per partition `<p>_src`, `<p>_target` and `<p>_build` workspaces, exclude lists and the
//! system-as-root merge (the old engine's mount/clone stage).

use std::path::{Path, PathBuf};

use tgzx_fs::bootimg::BootImage;
use tgzx_fs::cpio::{mtk_split, read_ramdisk};
use tgzx_workspace::{copy_into, extract_image_lazy, ramdisk_to_workspace, Kind, Workspace};

use crate::config::is_true;
use crate::{io, Inputs, PError, PResult, Recipe};

/// Workspace name of the boot ramdisk (`ramdisk_src`, `ramdisk_target`, `ramdisk_build`).
pub const RAMDISK: &str = "ramdisk";

/// Where the workspaces of one build live.
#[derive(Debug, Clone)]
pub struct Layout {
    pub work: PathBuf,
}

impl Layout {
    pub fn new(work: &Path) -> Self {
        Layout { work: work.to_path_buf() }
    }
    pub fn src(&self, p: &str) -> PathBuf {
        self.work.join(format!("{p}_src"))
    }
    pub fn target(&self, p: &str) -> PathBuf {
        self.work.join(format!("{p}_target"))
    }
    pub fn build(&self, p: &str) -> PathBuf {
        self.work.join(format!("{p}_build"))
    }
    /// The `tree/` dir of a workspace dir: what scripts receive as a path.
    pub fn tree(ws: &Path) -> PathBuf {
        ws.join("tree")
    }
}

fn fresh(dir: &Path) -> PResult<()> {
    if dir.exists() {
        io(dir, std::fs::remove_dir_all(dir))?;
    }
    Ok(())
}

fn extract(img: &Path, dir: &Path, label: &str) -> PResult<()> {
    fresh(dir)?;
    let mut ws = Workspace::create(dir)?;
    extract_image_lazy(img, &mut ws, label)?;
    Ok(())
}

/// Exclude list file name for a partition and build type (old engine rules; the target side
/// has no `release` special case).
fn list_name(p: &str, build_type: &str, source: bool) -> String {
    if build_type.starts_with("debug") {
        format!("{p}.list")
    } else if source && build_type.starts_with("release") {
        format!("{p}_release.list")
    } else {
        format!("{p}_{}.list", build_type.to_lowercase())
    }
}

/// Applies an exclude list: one path per line, `#` and blank lines skipped, `X/*` removes
/// the children of X, anything else removes the path and everything below it; missing
/// paths are ignored.
pub fn apply_excludes(ws: &mut Workspace, list: &Path) -> PResult<u64> {
    let text = io(list, std::fs::read_to_string(list))?;
    let mut n = 0;
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let l = l.trim_start_matches('/');
        if let Some(dir) = l.strip_suffix("/*") {
            let dir = dir.trim_end_matches('/');
            if ws.get(dir)?.is_some_and(|e| e.kind == Kind::Dir) {
                for c in ws.children(dir)? {
                    n += ws.delete_tree(&c.path)?;
                }
            }
        } else {
            let p = l.trim_end_matches('/');
            if !p.is_empty() && ws.get(p)?.is_some() {
                n += ws.delete_tree(p)?;
            }
        }
    }
    Ok(n)
}

fn clone(from: &Path, to: &Path) -> PResult<Workspace> {
    fresh(to)?;
    Ok(Workspace::open(from)?.clone_to(to)?)
}

/// Extracts every input image, applies exclude lists and creates the build workspaces.
/// Returns warnings.
pub fn prepare(r: &Recipe, inp: &Inputs, l: &Layout) -> PResult<Vec<String>> {
    let mut warn = Vec::new();
    io(&l.work, std::fs::create_dir_all(&l.work))?;
    for (p, img) in &inp.source {
        extract(img, &l.src(p), &format!("source:{p}"))?;
        let list = r.source_dir.join("excludes").join(list_name(p, &r.build_type, true));
        if list.is_file() {
            apply_excludes(&mut Workspace::open(&l.src(p))?, &list)?;
        }
    }
    for (p, img) in &inp.target {
        extract(img, &l.target(p), &format!("target:{p}"))?;
        let list = r.device_dir.join("excludes").join(list_name(p, &r.build_type, false));
        if list.is_file() {
            apply_excludes(&mut Workspace::open(&l.target(p))?, &list)?;
        }
    }
    let target_sar = is_true(&r.device_cfg, "DEVICE_SYSTEM_AS_ROOT");
    for p in &inp.copy {
        if p == "system" && target_sar {
            merge_system(r, inp, l, &mut warn)?;
        } else if p == "system" && is_true(&r.source_cfg, "SOURCE_SYSTEM_AS_ROOT") {
            // system-as-root source on a legacy target: the image is the source's /system
            fresh(&l.build(p))?;
            let mut b = Workspace::create(&l.build(p))?;
            copy_into(&mut b, "", &Workspace::open(&l.src(p))?, "system")?;
        } else {
            clone(&l.src(p), &l.build(p))?;
        }
    }
    for p in &inp.use_ {
        clone(&l.target(p), &l.build(p))?;
    }
    for p in &inp.create {
        fresh(&l.build(p))?;
        Workspace::create(&l.build(p))?;
    }
    if let Some(b) = &inp.boot_target {
        ramdisk_into(b, &l.target(RAMDISK), "target:ramdisk")?;
        clone(&l.target(RAMDISK), &l.build(RAMDISK))?;
    }
    if let Some(b) = &inp.boot_source {
        ramdisk_into(b, &l.src(RAMDISK), "source:ramdisk")?;
    }
    Ok(warn)
}

/// The ramdisk of boot image `boot` as a fresh workspace at `dir`.
fn ramdisk_into(boot: &Path, dir: &Path, label: &str) -> PResult<()> {
    let img = BootImage::parse(&io(boot, std::fs::read(boot))?)?;
    // older MediaTek boot images carry a 512-byte ROOTFS header in front of the ramdisk
    let (entries, _) = read_ramdisk(mtk_split(img.ramdisk())?.1)?;
    fresh(dir)?;
    let mut ws = Workspace::create(dir)?;
    ramdisk_to_workspace(&entries, &mut ws, label)?;
    Ok(())
}

/// Target system root (its `/system` removed) + embedded partitions + source system.
fn merge_system(r: &Recipe, inp: &Inputs, l: &Layout, warn: &mut Vec<String>) -> PResult<()> {
    if !inp.target.contains_key("system") {
        return Err(PError::Input("DEVICE_SYSTEM_AS_ROOT=true needs the target system image".into()));
    }
    let mut b = clone(&l.target("system"), &l.build("system"))?;
    if b.get("system")?.is_some() {
        b.delete_tree("system")?;
    }
    for e in &inp.embed {
        if !inp.source.contains_key(e) {
            warn.push(format!("embedded partition {e} not found; not merged into system"));
            continue;
        }
        if b.get(e)?.is_some() {
            b.delete_tree(e)?;
        }
        copy_into(&mut b, e, &Workspace::open(&l.src(e))?, "")?;
    }
    let src = Workspace::open(&l.src("system"))?;
    let from = if is_true(&r.source_cfg, "SOURCE_SYSTEM_AS_ROOT") { "system" } else { "" };
    copy_into(&mut b, "system", &src, from)?;
    Ok(())
}
