//! Optional reodex stage. Recipes that patch boot class path jars (framework.jar, ...),
//! system server jars (services.jar, ...) or apps leave the ROM's prebuilt boot image and
//! odex files stale, so ART throws them away and compiles everything again on the first
//! boot. This stage finds what went stale and either
//!
//! - **reodex**: compiles it again with the ROM's own dex2oat (the exact ART version),
//!   run on the host under qemu user-mode emulation with the built partitions as its root,
//!   with the arguments the platform build uses for that Android release; then checks
//!   that every odex points at the new boot image; or
//! - **deodex**: removes the stale files, so ART compiles on the device (slow first boot,
//!   but always safe).
//!
//! Turned on with `DEVICE_REODEX` (else `SOURCE_REODEX`) = `true` / `deodex`, or
//! `tgzx make --reodex[=deodex]`. Off by default.

pub mod args;
pub mod ctx;
pub mod exec;
pub mod oat;
pub mod plan;
pub mod sysroot;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use tgzx_workspace::Workspace;

use crate::config::{is_true, parse_config};
use crate::stage::{Layout, RAMDISK};
use crate::{io, Inputs, PError, PResult, Recipe};
use args::{BootJob, Common, OdexJob};
use exec::{find_qemu, Runner};
use plan::{Changes, Found, Image, IsaImages, Work};
use sysroot::Sysroot;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    #[default]
    Off,
    Reodex,
    Deodex,
}

impl Mode {
    pub fn parse(v: &str) -> PResult<Mode> {
        match v.trim().to_ascii_lowercase().as_str() {
            "" | "false" | "off" | "no" | "0" => Ok(Mode::Off),
            "true" | "on" | "yes" | "1" | "reodex" => Ok(Mode::Reodex),
            "deodex" => Ok(Mode::Deodex),
            o => Err(PError::Config(format!("reodex: unknown mode `{o}` (use true, false or deodex)"))),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Reodex => "reodex",
            Mode::Deodex => "deodex",
        }
    }
}

/// The mode of a build: the command line wins, then `DEVICE_REODEX`, then `SOURCE_REODEX`.
pub fn mode(r: &Recipe, cli: Option<Mode>) -> PResult<Mode> {
    if let Some(m) = cli {
        return Ok(m);
    }
    if let Some(v) = r.device_cfg.get("DEVICE_REODEX") {
        return Mode::parse(v);
    }
    match r.source_cfg.get("SOURCE_REODEX") {
        Some(v) => Mode::parse(v),
        None => Ok(Mode::Off),
    }
}

#[derive(Debug, Clone, Default)]
pub struct ReodexReport {
    pub mode: Mode,
    /// Boot images rebuilt (reodex) or removed (deodex), as `<isa>:<location>`.
    pub images: Vec<String>,
    /// Odex files recompiled (reodex) or removed (deodex).
    pub odex: usize,
    /// Odex files removed because their jar/apk is gone.
    pub removed: usize,
    /// Odex files that were already stale in the source ROM (left alone).
    pub stale: usize,
    /// Boot class path jars the recipes changed.
    pub changed_bcp: Vec<String>,
    pub warnings: Vec<String>,
}

impl ReodexReport {
    pub fn summary(&self) -> String {
        let verb = if self.mode == Mode::Deodex { "removed" } else { "rebuilt" };
        format!(
            "{}: {} boot image(s) {verb}, {} odex {verb}, {} odex removed with their jar, {} already stale in the source",
            self.mode.name(),
            self.images.len(),
            self.odex,
            self.removed,
            self.stale
        )
    }
}

#[derive(Debug, Clone)]
pub struct ReodexOptions {
    pub mode: Mode,
    /// Work dir of the stage (sysroots, outputs); removed by the caller with the build dir.
    pub work: PathBuf,
    /// Logs of every dex2oat run go below it.
    pub logs: PathBuf,
}

/// Build props merged in the order init loads them (later files win).
fn props(s: &Sysroot) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for f in [
        "/system/build.prop",
        "/system_ext/etc/build.prop",
        "/system_ext/build.prop",
        "/vendor/default.prop",
        "/vendor/build.prop",
        "/odm/etc/build.prop",
        "/odm/build.prop",
        "/vendor/odm/etc/build.prop",
        "/product/etc/build.prop",
        "/product/build.prop",
    ] {
        if let Ok(t) = std::fs::read(s.host(f)) {
            m.extend(parse_config(&String::from_utf8_lossy(&t)));
        }
    }
    m
}

/// `init.environ.rc` exports: the build's root or ramdisk, else the source's.
fn environ(build: &Sysroot, src: &Sysroot, l: &Layout) -> BTreeMap<String, String> {
    let cands = [
        build.host("/init.environ.rc"),
        Layout::tree(&l.build(RAMDISK)).join("init.environ.rc"),
        src.host("/init.environ.rc"),
        Layout::tree(&l.src(RAMDISK)).join("init.environ.rc"),
    ];
    for c in cands {
        if let Ok(t) = std::fs::read_to_string(&c) {
            let m = plan::parse_environ(&t);
            if m.contains_key("BOOTCLASSPATH") {
                return m;
            }
        }
    }
    BTreeMap::new()
}

fn same_file(a: &Path, b: &Path) -> bool {
    let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) else { return false };
    if ma.len() != mb.len() {
        return false;
    }
    let (Ok(mut fa), Ok(mut fb)) = (std::fs::File::open(a), std::fs::File::open(b)) else { return false };
    let mut ba = vec![0u8; 1 << 20];
    let mut bb = vec![0u8; 1 << 20];
    loop {
        let na = fa.read(&mut ba).unwrap_or(0);
        if na == 0 {
            return true;
        }
        if fb.read_exact(&mut bb[..na]).is_err() || ba[..na] != bb[..na] {
            return false;
        }
    }
}

/// Lays out the source and build partitions as two sysroots. Returns (src, build).
fn sysroots(r: &Recipe, inp: &Inputs, l: &Layout, work: &Path) -> PResult<(Sysroot, Sysroot)> {
    let mut src = Sysroot::new(&work.join("src_root"))?;
    let mut build = Sysroot::new(&work.join("root"))?;
    let has = |d: PathBuf| d.join("meta.db").is_file();
    if has(l.src("system")) {
        let at = if is_true(&r.source_cfg, "SOURCE_SYSTEM_AS_ROOT") { "/" } else { "/system" };
        src.add_workspace(&l.src("system"), at)?;
    }
    for p in inp.copy.iter().chain(&inp.embed) {
        if p != "system" && has(l.src(p)) && !src.mounts.iter().any(|m| m.dev == format!("/{p}")) {
            src.add_workspace(&l.src(p), &format!("/{p}"))?;
        }
    }
    let mut built: Vec<&String> = inp.copy.iter().chain(&inp.use_).chain(&inp.create).collect();
    built.dedup();
    if has(l.build("system")) {
        let at = if is_true(&r.device_cfg, "DEVICE_SYSTEM_AS_ROOT") { "/" } else { "/system" };
        build.add_workspace(&l.build("system"), at)?;
    }
    for p in built {
        if p != "system" && has(l.build(p)) {
            build.add_workspace(&l.build(p), &format!("/{p}"))?;
        }
    }
    let apex = build.host("/apex");
    io(&apex, std::fs::create_dir_all(&apex))?;
    let link = src.host("/apex");
    let _ = std::fs::remove_dir_all(&link);
    let _ = std::fs::remove_file(&link);
    #[cfg(unix)]
    io(&link, std::os::unix::fs::symlink(&apex, &link))?;
    Ok((src, build))
}

/// Writes into and removes from the build workspaces through device paths.
struct Installer<'a> {
    sys: &'a Sysroot,
    open: HashMap<PathBuf, Workspace>,
    installed: BTreeSet<String>,
}

impl<'a> Installer<'a> {
    fn new(sys: &'a Sysroot) -> Self {
        Installer { sys, open: HashMap::new(), installed: BTreeSet::new() }
    }

    fn ws(&mut self, dev: &str) -> PResult<(PathBuf, String)> {
        let (m, rel) = self.sys.locate(dev).ok_or_else(|| PError::Reodex(format!("{dev} is not on a partition this build writes")))?;
        let key = m.ws.clone();
        if !self.open.contains_key(&key) {
            let w = Workspace::open(&key)?;
            self.open.insert(key.clone(), w);
        }
        Ok((key, rel))
    }

    /// Installs `file` at device path `dev` (through symlinks); false when that file was
    /// already installed by this stage (a vdex shared by two ISAs).
    fn install(&mut self, dev: &str, file: &Path) -> PResult<bool> {
        let c = self.sys.canonical(dev);
        if !self.installed.insert(c.clone()) {
            return Ok(false);
        }
        let (key, rel) = self.ws(&c)?;
        let host = self.open[&key].host_path(&rel)?;
        if let Some(p) = host.parent() {
            io(p, std::fs::create_dir_all(p))?;
        }
        let _ = std::fs::remove_file(&host);
        io(&host, std::fs::copy(file, &host))?;
        let sh = self.sys.host(&c);
        if let Some(p) = sh.parent() {
            io(p, std::fs::create_dir_all(p))?;
        }
        sysroot::link_or_copy(&host, &sh)?;
        // fs-verity metadata of the old file no longer matches
        self.remove(&format!("{c}.fsv_meta"))?;
        Ok(true)
    }

    /// Removes device path `dev` (the path itself, not what a symlink points to).
    fn remove(&mut self, dev: &str) -> PResult<bool> {
        let (parent, name) = dev.rsplit_once('/').unwrap_or(("", dev));
        let c = format!("{}/{name}", self.sys.canonical(if parent.is_empty() { "/" } else { parent }).trim_end_matches('/'));
        let Ok((key, rel)) = self.ws(&c) else { return Ok(false) };
        let ws = self.open.get_mut(&key).unwrap();
        let gone = if ws.get(&rel)?.is_some() { ws.delete_tree(&rel)? > 0 } else { false };
        let sh = self.sys.host_itself(&c);
        if std::fs::symlink_metadata(&sh).is_ok() {
            let _ = std::fs::remove_file(&sh);
        }
        Ok(gone)
    }

    /// Removes `dev`, what it links to, and their fs-verity metadata.
    fn remove_all(&mut self, dev: &str) -> PResult<bool> {
        let target = self.sys.canonical(dev);
        let mut gone = false;
        for p in [dev.to_string(), target] {
            gone |= self.remove(&p)?;
            self.remove(&format!("{p}.fsv_meta"))?;
        }
        Ok(gone)
    }

    fn finish(mut self) -> PResult<()> {
        for (_, mut w) in self.open.drain() {
            w.reconcile()?;
        }
        Ok(())
    }
}

/// Every device path of a boot image's files (`.art`, `.oat`, `.vdex`, `.art.rel`).
fn image_files(img: &Image) -> Vec<String> {
    let mut v = Vec::new();
    for n in &img.names {
        for ext in ["art", "oat", "vdex", "art.rel"] {
            v.push(img.file(n, ext));
        }
    }
    v
}

/// Runs the stage on the build workspaces (after the recipe scripts).
pub fn run(r: &Recipe, inp: &Inputs, l: &Layout, o: &ReodexOptions, progress: &mut dyn FnMut(&str)) -> PResult<ReodexReport> {
    let mut rep = ReodexReport { mode: o.mode, ..Default::default() };
    if o.mode == Mode::Off {
        return Ok(rep);
    }
    let sdk = r.sdk;
    if sdk < args::MIN_SDK {
        return Err(PError::Config(format!("{}: Android {} (SDK {sdk}) is older than 8.1, the first release it supports", o.mode.name(), r.android)));
    }
    if o.work.exists() {
        io(&o.work, std::fs::remove_dir_all(&o.work))?;
    }
    progress(&format!("{}: laying out the partitions", o.mode.name()));
    let (src, build) = sysroots(r, inp, l, &o.work)?;
    let env = environ(&build, &src, l);

    // APEXes: the ones dex2oat runs from, then every one named on the boot class path
    let apexes = sysroot::find_apexes(&build)?;
    let scratch = o.work.join("apex_scratch");
    for name in args::runtime_apexes(sdk) {
        if let Some(c) = apexes.get(name) {
            sysroot::mount_apex(&build, name, c, &scratch)?;
        }
    }
    let found = plan::discover(&src, sdk, &env)?;
    if found.images.is_empty() {
        rep.warnings.push("the source ROM has no boot image: nothing to do".into());
        return Ok(rep);
    }
    let mut wanted: BTreeSet<String> = BTreeSet::new();
    let mut note = |p: &str| {
        if let Some(rest) = p.strip_prefix("/apex/") {
            wanted.insert(rest.split('/').next().unwrap_or("").to_string());
        }
    };
    found.bootclasspath.iter().for_each(|p| note(p));
    for ii in &found.images {
        ii.jars(ii.chain.len()).iter().for_each(|p| note(p));
    }
    for od in found.odex.iter().filter(|x| x.valid) {
        note(&od.dex);
        od.context_jars().iter().for_each(|p| note(p));
    }
    let mut changed_apexes = BTreeSet::new();
    for name in &wanted {
        let Some(c) = apexes.get(name) else { continue };
        let added = !src.is_file(c) && !src.host(c).is_dir();
        if added || (build.is_file(c) && !same_file(&src.host(c), &build.host(c))) {
            changed_apexes.insert(name.clone());
        }
        if o.mode == Mode::Reodex && cfg!(target_os = "linux") {
            sysroot::mount_apex(&build, name, c, &scratch)?;
        }
    }
    let _ = std::fs::remove_dir_all(&scratch);
    let mut ch = Changes::new(&src, &build, changed_apexes);
    let work = plan::decide(&found, &mut ch)?;
    rep.stale = work.stale.len();
    rep.changed_bcp = work.changed_bcp.clone();
    if !found.unknown.is_empty() {
        rep.warnings.push(format!("{} odex file(s) whose jar/apk could not be identified were left alone", found.unknown.len()));
    }
    if work.is_empty() {
        progress(&format!("{}: nothing went stale", o.mode.name()));
        return Ok(rep);
    }
    progress(&format!(
        "{}: {} boot image(s) and {} odex file(s) are stale ({} boot class path jar(s) changed)",
        o.mode.name(),
        work.images.len(),
        work.odex.len(),
        work.changed_bcp.len()
    ));
    match o.mode {
        Mode::Deodex => deodex(&found, &work, &build, &mut rep)?,
        Mode::Reodex if !cfg!(target_os = "linux") => {
            return Err(PError::Reodex("rebuilding odex files runs the ROM's own dex2oat, which needs Linux; set DEVICE_REODEX=deodex to only remove the stale files".into()))
        }
        Mode::Reodex => reodex(r, &found, &work, &build, o, &mut rep, progress)?,
        Mode::Off => {}
    }
    Ok(rep)
}

fn deodex(f: &Found, w: &Work, build: &Sysroot, rep: &mut ReodexReport) -> PResult<()> {
    let mut ins = Installer::new(build);
    for &(a, k) in &w.images {
        let img = &f.images[a].chain[k];
        for p in image_files(img) {
            ins.remove_all(&p)?;
        }
        rep.images.push(format!("{}:{}", img.isa, img.location()));
    }
    for &i in w.odex.iter().chain(&w.remove) {
        let od = &f.odex[i];
        for ext in ["odex", "vdex", "art"] {
            ins.remove_all(&od.sibling(ext))?;
        }
    }
    rep.odex = w.odex.len();
    rep.removed = w.remove.len();
    ins.finish()
}

/// The ART tools of the build: dex2oat (required), oatdump and patchoat (optional).
struct Tools {
    runner: Runner,
    dex2oat: String,
    oatdump: Option<String>,
    patchoat: Option<String>,
}

fn first_file(s: &Sysroot, cands: &[&str]) -> Option<String> {
    cands.iter().find(|c| s.is_file(c)).map(|c| c.to_string())
}

fn tools(sdk: u32, build: &Sysroot, f: &Found, o: &ReodexOptions) -> PResult<Tools> {
    let dex2oat = first_file(build, &args::dex2oat_paths(sdk)).ok_or_else(|| {
        PError::Reodex(format!(
            "dex2oat of this ROM not found (looked for {}); its ART APEX may be missing from the build",
            args::dex2oat_paths(sdk).join(", ")
        ))
    })?;
    let head = oat::read_head(&build.host(&dex2oat), 64)?;
    let arch = exec::elf_qemu_arch(&head).ok_or_else(|| PError::Reodex(format!("{dex2oat} is not an ELF binary")))?;
    let lib = if head.get(4) == Some(&2) { "lib64" } else { "lib" };
    let qemu = find_qemu(arch).ok_or_else(|| PError::Reodex(format!("qemu-{arch} not found: it runs the ROM's own dex2oat on this PC; {}", exec::QEMU_HINT)))?;
    let data = o.work.join("data");
    io(&data, std::fs::create_dir_all(data.join("dalvik-cache")))?;
    let d2o_bcp: Vec<String> = f.images.first().map(|ii| ii.jars(ii.chain.len())).unwrap_or_default();
    // Android 8.1 / 9 odex files do not record the boot class path: the image's jars are it
    let bcp = if f.bootclasspath.is_empty() { &d2o_bcp } else { &f.bootclasspath };
    let env = args::environment(sdk, bcp, &d2o_bcp, &data.to_string_lossy(), lib);
    Ok(Tools {
        runner: Runner { qemu, sysroot: build.root.clone(), env },
        dex2oat,
        oatdump: first_file(build, &args::oatdump_paths(sdk)),
        patchoat: if sdk <= 28 { first_file(build, &["/system/bin/patchoat"]) } else { None },
    })
}

fn common(r: &Recipe, sdk: u32, isa: &str, props: &BTreeMap<String, String>, gc: Option<String>, empty: &Path, threads: u32) -> Common {
    let up = isa.to_ascii_uppercase();
    let get = |cfg_key: String, prop: String, def: &str| {
        r.device_cfg.get(&cfg_key).filter(|v| !v.is_empty()).or(props.get(&prop).filter(|v| !v.is_empty())).cloned().unwrap_or_else(|| def.to_string())
    };
    Common {
        sdk,
        isa: isa.into(),
        variant: get(format!("DEVICE_REODEX_{up}_VARIANT"), format!("dalvik.vm.isa.{isa}.variant"), "generic"),
        features: get(format!("DEVICE_REODEX_{up}_FEATURES"), format!("dalvik.vm.isa.{isa}.features"), "default"),
        android_root: if sdk <= 28 { "/system".into() } else { empty.to_string_lossy().into_owned() },
        gc,
        mini_debug_info: props.get("dalvik.vm.dex2oat-minidebuginfo").is_none_or(|v| v != "false"),
        threads,
    }
}

fn prop_or(props: &BTreeMap<String, String>, k: &str, def: &str) -> String {
    props.get(k).filter(|v| !v.is_empty()).cloned().unwrap_or_else(|| def.to_string())
}

fn log_name(dev: &str) -> String {
    dev.trim_start_matches('/').replace('/', "@")
}

fn reodex(r: &Recipe, f: &Found, w: &Work, build: &Sysroot, o: &ReodexOptions, rep: &mut ReodexReport, progress: &mut dyn FnMut(&str)) -> PResult<()> {
    let sdk = f.sdk;
    let t = tools(sdk, build, f, o)?;
    let props = props(build);
    let empty = o.work.join("empty");
    io(&empty, std::fs::create_dir_all(&empty))?;
    let cpus = std::thread::available_parallelism().map_or(4, |n| n.get() as u32);
    let logs = o.logs.join("reodex");
    let out = o.work.join("out");
    let gc_of = |ii: &IsaImages| -> Option<String> {
        if sdk < 34 {
            return None;
        }
        ii.chain[0].oat.as_ref().and_then(|h| h.get("concurrent-copying")).map(|v| if v == "true" { "CC".to_string() } else { "CMC".to_string() })
    };
    let mut ins = Installer::new(build);

    // boot images, primary first
    for &(a, k) in &w.images {
        let ii = &f.images[a];
        let img = &ii.chain[k];
        progress(&format!("reodex: boot image {} ({})", img.location(), img.isa));
        let c = common(r, sdk, &img.isa, &props, gc_of(ii), &empty, cpus);
        let stage = out.join(&img.isa).join(&img.names[0]);
        io(&stage, std::fs::create_dir_all(&stage))?;
        let mut filter = img.oat.as_ref().and_then(|h| h.filter()).unwrap_or("speed-profile").to_string();
        let mut profiles = vec!["/system/etc/boot-image.prof".to_string()];
        if sdk >= 30 && k == 0 && img.jars.iter().any(|j| j.starts_with("/apex/com.android.art/")) {
            profiles.insert(0, "/apex/com.android.art/etc/boot-image.prof".into());
        }
        profiles.retain(|p| build.is_file(p));
        if filter == "speed-profile" && profiles.is_empty() {
            rep.warnings.push(format!("{}: no boot image profile in the ROM; compiled with the speed filter", img.location()));
            filter = "speed".into();
        }
        let opt = |p: &str| build.is_file(p).then(|| p.to_string());
        let job = BootJob {
            jars: img.jars.clone(),
            classpath: ii.jars(k + 1),
            base_images: ii.chain[..k].iter().map(Image::location).collect(),
            base: (k == 0).then_some(img.header.image_begin),
            filter,
            profiles,
            dirty_image_objects: opt("/system/etc/dirty-image-objects"),
            preloaded_classes: opt("/system/etc/preloaded-classes"),
            compiled_classes: opt("/system/etc/compiled-classes"),
            single_image: sdk >= 30 && img.single && img.jars.len() > 1,
            out_image: stage.join(format!("{}.art", img.names[0])).to_string_lossy().into_owned(),
            out_oat: stage.join(format!("{}.oat", img.names[0])).to_string_lossy().into_owned(),
            oat_location: img.file(&img.names[0], "oat"),
            xms: prop_or(&props, "dalvik.vm.image-dex2oat-Xms", "64m"),
            xmx: prop_or(&props, "dalvik.vm.image-dex2oat-Xmx", "64m"),
        };
        let argv = args::boot_args(&c, &job);
        let log = logs.join(format!("{}-{}.log", img.isa, img.names[0]));
        let res = t.runner.run(&t.dex2oat, &build.host(&t.dex2oat), &argv, &log)?;
        if !res.ok {
            return Err(PError::Reodex(format!("dex2oat failed on {} ({}), log {}:\n{}", img.location(), img.isa, log.display(), exec::tail(&res.output, 15))));
        }
        for n in &img.names {
            for ext in ["art", "oat", "vdex"] {
                let p = stage.join(format!("{n}.{ext}"));
                if !p.is_file() {
                    return Err(PError::Reodex(format!("dex2oat did not write {} (log {})", p.display(), log.display())));
                }
                ins.install(&img.file(n, ext), &p)?;
            }
            // relocation files of the old image are wrong now; 8.1 / 9 get new ones below
            ins.remove_all(&img.file(n, "art.rel"))?;
        }
        rep.images.push(format!("{}:{}", img.isa, img.location()));
    }
    if sdk <= 28 && !w.images.is_empty() {
        relocation_files(f, w, build, &t, &out, &logs, &mut ins, rep)?;
    }

    // odex files, in parallel
    for &i in &w.remove {
        let od = &f.odex[i];
        for ext in ["odex", "vdex", "art"] {
            ins.remove_all(&od.sibling(ext))?;
        }
    }
    rep.removed = w.remove.len();
    let mut jobs: Vec<(usize, Common, OdexJob, PathBuf)> = Vec::new();
    let workers = (cpus / 2).max(1);
    for &i in &w.odex {
        let od = &f.odex[i];
        let Some(ii) = f.images.iter().find(|x| x.isa == od.isa) else { continue };
        let c = common(r, sdk, &od.isa, &props, gc_of(ii), &empty, 2);
        let mut filter = od.header.filter().unwrap_or("speed").to_string();
        let mut profile = None;
        if filter == "speed-profile" {
            let p = format!("{}.prof", od.dex);
            if build.is_file(&p) {
                profile = Some(p);
            } else {
                filter = if od.dex.ends_with(".apk") { args::app_fallback_filter(sdk).into() } else { "speed".into() };
            }
        }
        let stage = out.join("odex").join(i.to_string());
        io(&stage, std::fs::create_dir_all(&stage))?;
        let name = od.odex.rsplit('/').next().unwrap_or("x.odex").to_string();
        let k = if sdk <= 28 { 1 } else { od.images };
        let job = OdexJob {
            dex: od.dex.clone(),
            bootclasspath: if sdk >= 29 { f.bootclasspath.clone() } else { Vec::new() },
            boot_images: ii.chain[..k.min(ii.chain.len())].iter().map(Image::location).collect(),
            context: od.header.get("classpath").map(ctx::strip_checksums),
            filter,
            out_oat: stage.join(&name).to_string_lossy().into_owned(),
            out_app_image: (od.app_image && profile.is_some()).then(|| stage.join(name.replace(".odex", ".art")).to_string_lossy().into_owned()),
            profile,
            xms: prop_or(&props, "dalvik.vm.dex2oat-Xms", "64m"),
            xmx: prop_or(&props, "dalvik.vm.dex2oat-Xmx", "512m"),
        };
        jobs.push((i, c, job, logs.join("odex").join(format!("{}.log", log_name(&od.odex)))));
    }
    if !jobs.is_empty() {
        progress(&format!("reodex: compiling {} odex file(s), {workers} at a time", jobs.len()));
        let pool = rayon::ThreadPoolBuilder::new().num_threads(workers as usize).build().map_err(|e| PError::Reodex(e.to_string()))?;
        let results: Vec<(usize, PResult<exec::RunOutput>)> = pool.install(|| {
            jobs.par_iter()
                .map(|(i, c, j, log)| (*i, t.runner.run(&t.dex2oat, &build.host(&t.dex2oat), &args::odex_args(c, j), log)))
                .collect()
        });
        let mut failed = Vec::new();
        for ((i, res), (_, _, job, log)) in results.into_iter().zip(&jobs) {
            let od = &f.odex[i];
            match res {
                Ok(x) if x.ok => {}
                Ok(x) => {
                    failed.push(format!("{} ({}), log {}:\n{}", od.odex, od.dex, log.display(), exec::tail(&x.output, 6)));
                    continue;
                }
                Err(e) => {
                    failed.push(format!("{}: {e}", od.odex));
                    continue;
                }
            }
            let odex = PathBuf::from(&job.out_oat);
            let vdex = odex.with_extension("vdex");
            ins.install(&od.odex, &odex)?;
            if vdex.is_file() {
                ins.install(&od.sibling("vdex"), &vdex)?;
            } else {
                ins.remove_all(&od.sibling("vdex"))?;
            }
            match &job.out_app_image {
                Some(a) if Path::new(a).is_file() => {
                    ins.install(&od.sibling("art"), Path::new(a))?;
                }
                _ => {
                    ins.remove_all(&od.sibling("art"))?;
                }
            }
            rep.odex += 1;
        }
        if !failed.is_empty() {
            ins.finish()?;
            return Err(PError::Reodex(format!("dex2oat failed on {} of {} odex file(s):\n{}", failed.len(), jobs.len(), failed.iter().take(5).cloned().collect::<Vec<_>>().join("\n"))));
        }
    }
    ins.finish()?;
    progress("reodex: checking the new files");
    let mut problems = validate(f, w, build)?;
    if let Some(od) = &t.oatdump {
        problems.extend(oatdump_check(f, w, build, &t, od, &logs, rep)?);
    } else {
        rep.warnings.push("no oatdump in this ROM: the new files were checked with the built-in OAT reader only".into());
    }
    if !problems.is_empty() {
        return Err(PError::Reodex(format!(
            "the new files do not match the new boot image (set DEVICE_REODEX=deodex to build without them):\n{}",
            problems.iter().take(10).cloned().collect::<Vec<_>>().join("\n")
        )));
    }
    Ok(())
}

/// Android 8.1 / 9: `.art.rel` files that let the runtime check a relocated boot image,
/// made by the ROM's patchoat like the build does.
#[allow(clippy::too_many_arguments)]
fn relocation_files(f: &Found, w: &Work, build: &Sysroot, t: &Tools, out: &Path, logs: &Path, ins: &mut Installer, rep: &mut ReodexReport) -> PResult<()> {
    let isas: BTreeSet<usize> = w.images.iter().map(|&(a, _)| a).collect();
    for a in isas {
        let ii = &f.images[a];
        let img = &ii.chain[0];
        let Some(patchoat) = &t.patchoat else {
            rep.warnings.push(format!("{}: no patchoat in this ROM, the boot image has no .art.rel files", img.isa));
            continue;
        };
        let dir = out.join("rel").join(&img.isa);
        io(&dir, std::fs::create_dir_all(&dir))?;
        let argv = vec![
            format!("--input-image-location={}", img.location()),
            format!("--output-image-relocation-directory={}", dir.display()),
            format!("--instruction-set={}", img.isa),
            "--base-offset-delta=0x10000000".to_string(),
        ];
        let log = logs.join(format!("{}-patchoat.log", img.isa));
        let res = t.runner.run(patchoat, &build.host(patchoat), &argv, &log)?;
        if !res.ok {
            rep.warnings.push(format!("{}: patchoat failed (log {}); the boot image has no .art.rel files", img.isa, log.display()));
            continue;
        }
        for n in &img.names {
            let p = dir.join(format!("{n}.art.rel"));
            if p.is_file() {
                ins.install(&img.file(n, "art.rel"), &p)?;
            }
        }
    }
    Ok(())
}

/// Reads the new boot image headers of every ISA from the build.
fn new_chains(f: &Found, build: &Sysroot) -> PResult<Vec<IsaImages>> {
    let mut v = Vec::new();
    for ii in &f.images {
        let mut chain = Vec::new();
        for img in &ii.chain {
            let mut n = img.clone();
            n.header = oat::read_art(&build.host(&img.file(&img.names[0], "art")), f.sdk)?;
            n.oat = oat::read_oat(&build.host(&img.file(&img.names[0], "oat"))).ok();
            chain.push(n);
        }
        v.push(IsaImages { isa: ii.isa.clone(), chain });
    }
    Ok(v)
}

/// Every odex that was valid in the source and is still in the build must point at the
/// boot images now in the build; rebuilt images must hold their jars.
fn validate(f: &Found, w: &Work, build: &Sysroot) -> PResult<Vec<String>> {
    let sdk = f.sdk;
    let chains = new_chains(f, build)?;
    let mut bad = Vec::new();
    for &(a, k) in &w.images {
        let img = &chains[a].chain[k];
        if sdk >= 29 && img.header.component_count as usize != img.jars.len() {
            bad.push(format!("{}: {} components, expected {}", img.location(), img.header.component_count, img.jars.len()));
        }
        if sdk >= 29 && k > 0 {
            let rec = img.oat.as_ref().map(|o| o.image_checksums()).unwrap_or_default();
            if rec != chains[a].checksums(k) {
                bad.push(format!("{}: built on {} instead of {}", img.location(), oat::format_image_checksums(&rec), plan::chain_string(&chains[a], k)));
            }
        }
        let old = f.images[a].chain[k].oat.as_ref().and_then(|o| o.get("concurrent-copying").map(String::from));
        let new = img.oat.as_ref().and_then(|o| o.get("concurrent-copying").map(String::from));
        if let (Some(old), Some(new)) = (old, new) {
            if old != new {
                bad.push(format!("{}: concurrent-copying {new} but the ROM's runtime expects {old}", img.location()));
            }
        }
    }
    let removed: BTreeSet<usize> = w.remove.iter().copied().collect();
    for (i, od) in f.odex.iter().enumerate() {
        if !od.valid || removed.contains(&i) {
            continue;
        }
        let Some(ii) = chains.iter().find(|x| x.isa == od.isa) else { continue };
        let h = match oat::read_oat(&build.host(&od.odex)) {
            Ok(h) => h,
            Err(_) if !build.is_file(&od.odex) => {
                // removed by a recipe and not stale: nothing on the device to load
                if w.odex.contains(&i) {
                    bad.push(format!("{}: missing after the rebuild", od.odex));
                }
                continue;
            }
            Err(e) => {
                bad.push(e.to_string());
                continue;
            }
        };
        if sdk <= 28 {
            let want = ii.chain[0].header.oat_checksum;
            if h.image_oat_checksum() != Some(want) {
                bad.push(format!("{}: boot image oat checksum {:08x?}, expected {want:08x}", od.odex, h.image_oat_checksum()));
            }
        } else {
            let want = ii.checksums(od.images);
            if h.image_checksums() != want {
                bad.push(format!("{}: compiled against {}, the boot image is now {}", od.odex, oat::format_image_checksums(&h.image_checksums()), oat::format_image_checksums(&want)));
            }
        }
        if w.odex.contains(&i) {
            let (a, b) = (od.header.get("concurrent-copying"), h.get("concurrent-copying"));
            if let (Some(a), Some(b)) = (a, b) {
                if a != b {
                    bad.push(format!("{}: concurrent-copying {b} but the source had {a}", od.odex));
                }
            }
        }
    }
    Ok(bad)
}

/// The same check through the ROM's own oatdump, for the files this stage wrote.
fn oatdump_check(f: &Found, w: &Work, build: &Sysroot, t: &Tools, oatdump: &str, logs: &Path, rep: &mut ReodexReport) -> PResult<Vec<String>> {
    let chains = new_chains(f, build)?;
    let mut bad = Vec::new();
    for &i in &w.odex {
        let od = &f.odex[i];
        let Some(ii) = chains.iter().find(|x| x.isa == od.isa) else { continue };
        let want = if f.sdk <= 28 { format!("{:08x}", ii.chain[0].header.oat_checksum) } else { plan::chain_string(ii, od.images) };
        let argv = vec![format!("--oat-file={}", od.odex), "--header-only".to_string()];
        let log = logs.join("oatdump").join(format!("{}.log", log_name(&od.odex)));
        let res = t.runner.run(oatdump, &build.host(oatdump), &argv, &log)?;
        if !res.ok {
            rep.warnings.push(format!("oatdump could not read {} (log {}); checked with the built-in reader only", od.odex, log.display()));
            return Ok(bad);
        }
        if !res.output.to_ascii_lowercase().contains(&want.to_ascii_lowercase()) {
            bad.push(format!("{}: oatdump does not show the boot image checksum {want}", od.odex));
        }
    }
    Ok(bad)
}
