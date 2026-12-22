//! `tgzx make`: the whole build.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::config::is_true;
use crate::images::{build_boot, build_images, check_vintf, build_super, find_secilc, selinux_check};
use crate::release::{finish, flat_partition_map, new_data_format, output_packages, stamp, target_slot, today, wants_super, FinishOptions};
use crate::reodex::exec::{find_qemu, QEMU_HINT};
use crate::reodex::{Mode, ReodexOptions, ReodexReport};
use crate::scripts::run_all;
use crate::stage::{prepare, Layout};
use crate::{io, load, PError, PResult};

#[derive(Debug, Clone)]
pub struct MakeOptions {
    pub resources: PathBuf,
    pub rom: String,
    pub device: String,
    pub build_type: String,
    /// Work root: `inputs/`, `build/`, `out/`, `logs/` go below it.
    pub work: PathBuf,
    /// Tools directory passed to recipe scripts (`toolsDirectory`).
    pub tools: PathBuf,
    /// Keep the partition workspaces after a successful build.
    pub keep_work: bool,
    /// Key file for `tbp` release new data (`TGZX_TBP_KEY`); see [`FinishOptions`].
    pub tbp_key: Option<PathBuf>,
    /// adb public keys (`adbkey.pub` format) put in the boot ramdisk as `/adb_keys` of debug
    /// builds, so adb is authorized from the first boot. Never stored in a recipe.
    pub adb_keys: Option<PathBuf>,
    /// Reodex mode from the command line; `None` takes `DEVICE_REODEX` / `SOURCE_REODEX`.
    pub reodex: Option<Mode>,
}

#[derive(Debug, Clone, Default)]
pub struct MakeReport {
    pub sdk: u32,
    pub out_dir: PathBuf,
    pub images: BTreeMap<String, PathBuf>,
    pub super_img: Option<PathBuf>,
    pub scripts: usize,
    /// Post-build scripts that ran.
    pub post_scripts: usize,
    /// Release packages written (zips).
    pub packages: Vec<PathBuf>,
    /// New-data format of the dynamic zip, if one was written.
    pub new_data: Option<String>,
    pub warnings: Vec<String>,
    /// What the reodex stage did, when it ran.
    pub reodex: Option<ReodexReport>,
}

/// Runs every stage; `progress` receives one line per stage.
pub fn make(o: &MakeOptions, progress: &mut dyn FnMut(&str)) -> PResult<MakeReport> {
    let name = format!("{}_{}", o.rom, o.device);
    let inputs = o.work.join("inputs").join(&name);
    let build = o.work.join("build").join(format!("{name}_{}", o.build_type));
    let out = o.work.join("out").join(format!("{name}_out"));
    let logs = o.work.join("logs").join(&name);

    progress("loading recipes and partition images");
    let (r, inp) = load(&o.resources, &o.rom, &o.device, &o.build_type, &inputs)?;
    let mut rep = MakeReport { sdk: r.sdk, out_dir: out.clone(), warnings: inp.warnings.clone(), ..Default::default() };
    if r.is_release() && !wants_super(&r) {
        // a dynamic zip comes last: refuse a missing tbp key or a bad slot before hours of work
        new_data_format(&r, o.tbp_key.as_deref())?;
        target_slot(&r)?;
    }
    if output_packages(&r).contains("flat_zip") {
        // the flat zip is written for every build type: same early checks
        new_data_format(&r, o.tbp_key.as_deref())?;
        flat_partition_map(&r)?;
    }
    let reodex = crate::reodex::mode(&r, o.reodex)?;
    if reodex == Mode::Reodex && find_qemu("aarch64").is_none() && find_qemu("arm").is_none() {
        // the ROM's dex2oat only runs under qemu: say so before hours of work
        return Err(PError::Reodex(format!("qemu-aarch64 not found: it runs the ROM's own dex2oat on this PC; {QEMU_HINT}")));
    }
    if build.exists() {
        io(&build, std::fs::remove_dir_all(&build))?;
    }
    let l = Layout::new(&build);
    progress("extracting partitions into workspaces");
    rep.warnings.extend(prepare(&r, &inp, &l)?);

    progress("running recipe scripts");
    let runs = run_all(&r, &inp, &l, &o.tools, &build.join("scratch"))?;
    rep.scripts = runs.len();
    for s in &runs {
        rep.warnings.extend(s.warnings.iter().map(|w| format!("{}: {w}", s.script.display())));
    }

    if reodex != Mode::Off {
        // dex2oat reads the workspaces' files directly: give every lazy file its content
        for ent in io(&build, std::fs::read_dir(&build))? {
            let tree = Layout::tree(&io(&build, ent)?.path());
            if tree.is_dir() {
                io(&tree, tgzx_workspace::materialize_tree(&tree))?;
            }
        }
        let ro = ReodexOptions { mode: reodex, work: build.join("reodex"), logs: logs.clone() };
        let rr = crate::reodex::run(&r, &inp, &l, &ro, progress)?;
        progress(&rr.summary());
        rep.warnings.extend(rr.warnings.iter().map(|w| format!("reodex: {w}")));
        rep.reodex = Some(rr);
        if !o.keep_work && ro.work.exists() {
            io(&ro.work, std::fs::remove_dir_all(&ro.work))?;
        }
    }

    progress("checking VINTF manifests");
    let mut built: Vec<String> = inp.copy.iter().chain(&inp.use_).chain(&inp.create).cloned().collect();
    built.dedup();
    check_vintf(&l, &built)?;

    progress("checking SELinux policy");
    if let Some(w) = selinux_check(&inp, &l, &logs, find_secilc().as_deref())? {
        rep.warnings.push(w);
    }

    progress("building partition images");
    if out.exists() {
        io(&out, std::fs::remove_dir_all(&out))?;
    }
    rep.images = build_images(&r, &inp, &l, &out.join("images"))?;
    if is_true(&r.device_cfg, "DEVICE_SUPER_IMAGE") && wants_super(&r) {
        progress("building super image");
        let s = out.join("super.img");
        build_super(&r, &rep.images, &s)?;
        rep.super_img = Some(s);
    }
    if let Some(boot) = build_boot(&r, &inp, &l, &out.join("images"), o.adb_keys.as_deref())? {
        progress("built boot image");
        rep.images.insert("boot".into(), boot);
    }
    progress("post-build scripts and release packages");
    let fo = FinishOptions {
        tools: o.tools.clone(),
        date: today(),
        project: format!("{}_{}_{}_{}", o.rom, stamp(), o.device, o.build_type),
        tbp_key: o.tbp_key.clone(),
    };
    let fin = finish(&r, &rep.images, &out, &fo)?;
    rep.post_scripts = fin.scripts;
    rep.packages = fin.packages;
    rep.new_data = fin.new_data;
    rep.warnings.extend(fin.warnings);
    if !o.keep_work {
        io(&build, std::fs::remove_dir_all(&build))?;
    }
    Ok(rep)
}
