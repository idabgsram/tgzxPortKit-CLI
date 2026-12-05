//! `tgzx make`: the whole build.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::config::{is_true, list};
use crate::images::{build_images, build_super, find_secilc, selinux_check};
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
}

#[derive(Debug, Clone, Default)]
pub struct MakeReport {
    pub sdk: u32,
    pub out_dir: PathBuf,
    pub images: BTreeMap<String, PathBuf>,
    pub super_img: Option<PathBuf>,
    pub scripts: usize,
    pub warnings: Vec<String>,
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
    if r.is_release() {
        let outputs = list(&r.device_cfg, "DEVICE_BUILD_OUTPUT");
        if outputs.iter().any(|x| x == "dynamic_zip" || x == "super_zip") {
            return Err(PError::Config("release zip packages are not supported yet".into()));
        }
    }
    for f in [r.source_dir.join(format!("post-build.{}.sh", r.device)), r.device_dir.join("post-build.sh")] {
        if f.is_file() {
            return Err(PError::Config(format!("{}: post-build scripts are not supported yet", f.display())));
        }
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

    progress("checking SELinux policy");
    if let Some(w) = selinux_check(&inp, &l, &logs, find_secilc().as_deref())? {
        rep.warnings.push(w);
    }

    progress("building partition images");
    if out.exists() {
        io(&out, std::fs::remove_dir_all(&out))?;
    }
    rep.images = build_images(&r, &inp, &l, &out.join("images"))?;
    if is_true(&r.device_cfg, "DEVICE_SUPER_IMAGE") {
        progress("building super image");
        let s = out.join("super.img");
        build_super(&r, &rep.images, &s)?;
        rep.super_img = Some(s);
    }
    if !o.keep_work {
        io(&build, std::fs::remove_dir_all(&build))?;
    }
    Ok(rep)
}
