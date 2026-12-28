//! Recipe scripts in the old engine's order, with its argument lists.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use tgzx_sh::{run_script, RunOptions};

use crate::stage::{Layout, RAMDISK};
use crate::{Inputs, PError, PResult, Recipe};

/// One script that ran, with its warnings.
#[derive(Debug, Clone)]
pub struct ScriptRun {
    pub script: PathBuf,
    pub warnings: Vec<String>,
}

/// Super image order; partitions not listed come after, by name.
pub const PARTITION_ORDER: &[&str] = &["odm_dlkm", "product", "system", "system_ext", "vendor", "vendor_dlkm"];

/// `parts` in super order (then by name).
pub fn ordered(parts: &[String]) -> Vec<String> {
    let mut v = parts.to_vec();
    v.sort_by_key(|p| (PARTITION_ORDER.iter().position(|x| x == p).unwrap_or(usize::MAX), p.clone()));
    v
}

fn builder_name() -> String {
    std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_else(|_| "tgzx".into())
}

fn machine_name() -> String {
    if let Ok(t) = std::fs::read_to_string("/etc/os-release") {
        for l in t.lines() {
            if let Some(v) = l.strip_prefix("PRETTY_NAME=") {
                return v.trim_matches('"').to_string();
            }
        }
    }
    std::env::consts::OS.to_string()
}

struct Runner {
    opts: RunOptions,
    runs: Vec<ScriptRun>,
}

impl Runner {
    fn run(&mut self, script: PathBuf, args: Vec<Arg>) -> PResult<bool> {
        if !script.is_file() {
            return Ok(false);
        }
        let args: Vec<String> = args.into_iter().map(|a| a.0).collect();
        let rep = run_script(&script, &args, &self.opts)?;
        if let Some(d) = rep.error {
            return Err(PError::Script { script, message: d.to_string() });
        }
        if rep.exit_code != 0 {
            return Err(PError::Script { script, message: format!("exited with status {}", rep.exit_code) });
        }
        self.runs.push(ScriptRun { script, warnings: rep.warnings.iter().map(|w| w.to_string()).collect() });
        Ok(true)
    }
}

/// Old recipes reach other partitions as `$dir/../<p>_src`: each workspace dir gets a
/// `<other workspace>` link to that workspace's tree, and the shell is told about them.
fn sibling_links(workspaces: &[PathBuf]) -> PResult<Vec<(PathBuf, PathBuf)>> {
    let mut out = Vec::new();
    for w in workspaces {
        for o in workspaces {
            let Some(name) = o.file_name().filter(|_| o != w) else { continue };
            let link = w.join(name);
            if std::fs::symlink_metadata(&link).is_err() {
                link_dir(&Path::new("..").join(name).join("tree"), &link).map_err(|err| PError::Io { path: link.clone(), err })?;
            }
            out.push((link, Layout::tree(o)));
        }
    }
    Ok(out)
}

/// Makes `link` lead to the folder `target`.
#[cfg(unix)]
pub fn link_dir(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

/// Makes `link` lead to the folder `target`. Windows lets only administrators and
/// Developer Mode make symlinks; anyone may make a junction.
#[cfg(windows)]
pub fn link_dir(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_dir(target, link).or_else(|_| junction(target, link))
}

#[cfg(windows)]
fn junction(target: &Path, link: &Path) -> std::io::Result<()> {
    use std::os::windows::process::CommandExt;
    // a junction needs a full path; like a symlink's, a relative target starts at the link
    let link = std::path::absolute(link)?;
    let target = std::path::absolute(link.parent().unwrap_or(&link).join(target))?;
    let out = std::process::Command::new("cmd")
        .raw_arg(format!("/C mklink /J \"{}\" \"{}\"", link.display(), target.display()))
        .output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(String::from_utf8_lossy(&out.stderr).trim().to_string()))
    }
}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn junction_leads_to_the_folder() {
        let t = tempfile::tempdir().unwrap();
        let (dir, link) = (t.path().join("a dir"), t.path().join("a link"));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("f"), "x").unwrap();
        super::junction(&dir, &link).unwrap();
        assert_eq!(std::fs::read(link.join("f")).unwrap(), b"x");
        let near = t.path().join("near");
        super::junction(std::path::Path::new("a dir"), &near).unwrap();
        assert_eq!(std::fs::read(near.join("f")).unwrap(), b"x");
        // removing the link leaves the target alone
        std::fs::remove_dir(&link).unwrap();
        assert!(dir.join("f").exists());
    }
}

struct Arg(String);
fn a(p: &Path) -> Arg {
    Arg(p.to_string_lossy().into_owned())
}
fn s(v: &str) -> Arg {
    Arg(v.to_string())
}

/// Runs every recipe script of the build:
/// copy partitions: global, sdk, source, source.<device>, target;
/// use partitions: global, sdk, source, target;
/// the boot ramdisk (when the target has one): global, sdk, source, source.<device>, target;
/// global scripts are skipped with `DEVICE_GLOBAL_SCRIPTS=false`;
/// then source scripts of `SOURCE_MAKE_FILE` partitions that have not run yet.
/// A script error stops everything.
pub fn run_all(r: &Recipe, inp: &Inputs, l: &Layout, tools: &Path, scratch: &Path) -> PResult<Vec<ScriptRun>> {
    let mut workspaces = Vec::new();
    for ent in std::fs::read_dir(&l.work).map_err(|err| PError::Io { path: l.work.clone(), err })? {
        let p = ent.map_err(|err| PError::Io { path: l.work.clone(), err })?.path();
        if p.join("meta.db").is_file() {
            workspaces.push(p);
        }
    }
    workspaces.sort();
    let aliases = sibling_links(&workspaces)?;
    let opts = RunOptions {
        cwd: r.resources.parent().unwrap_or(&r.resources).to_path_buf(),
        workspaces,
        resources: vec![r.resources.clone(), tools.to_path_buf()],
        scratch: scratch.to_path_buf(),
        env: vec![],
        aliases,
    };
    let mut x = Runner { opts, runs: Vec::new() };

    let res = &r.resources;
    let global = res.join("common/global");
    // common/global targets current SDKs; older targets opt out with DEVICE_GLOBAL_SCRIPTS=false
    let run_global = !r.device_cfg.get("DEVICE_GLOBAL_SCRIPTS").is_some_and(|v| v.eq_ignore_ascii_case("false"));
    let sdkdir = res.join(format!("common/sdk{}", r.sdk));
    let srcdir = &r.source_dir;
    let devdir = &r.device_dir;
    let bt = r.build_type.as_str();
    let sar = r.device_cfg.get("DEVICE_SYSTEM_AS_ROOT").cloned().unwrap_or_default();
    let feat = r.feature_config();
    let (builder, machine) = (builder_name(), machine_name());
    let dev = &r.device;
    let tree = |ws: PathBuf| Layout::tree(&ws);

    let mut done: BTreeSet<String> = BTreeSet::new();
    let part = |x: &mut Runner, p: &str, with_device: bool, done: &mut BTreeSet<String>| -> PResult<()> {
        let b = tree(l.build(p));
        let g = if run_global { global.join(format!("{p}.sh")) } else { PathBuf::new() };
        x.run(
            g,
            vec![a(&b), a(&global), s(bt), a(tools), s(&sar), s(&builder), s(&machine), s(&r.rom), s(dev), s(&feat)],
        )?;
        x.run(sdkdir.join(format!("{p}.sh")), vec![a(&b), a(&sdkdir), s(bt), a(tools), s(&sar), s(&feat)])?;
        let sd = tree(l.src(p));
        if srcdir.join(format!("{p}.sh")).is_file() {
            done.insert(p.to_string());
        }
        x.run(srcdir.join(format!("{p}.sh")), vec![a(&b), a(&sd), a(srcdir), s(bt), a(tools), s(&feat)])?;
        if with_device {
            let f = srcdir.join(format!("{p}.{dev}.sh"));
            if f.is_file() {
                done.insert(format!("{p}.{dev}"));
            }
            x.run(f, vec![a(&b), a(&sd), a(srcdir), s(bt), a(tools), a(devdir), s(&feat)])?;
        }
        x.run(devdir.join(format!("{p}.sh")), vec![a(&b), a(&tree(l.target(p))), a(devdir), s(bt), a(tools), s(&feat)])?;
        Ok(())
    };
    for p in ordered(&inp.copy) {
        part(&mut x, &p, true, &mut done)?;
    }
    for p in ordered(&inp.use_) {
        part(&mut x, &p, false, &mut done)?;
    }
    // boot ramdisk (non system-as-root targets): runs like a copied partition
    if l.build(RAMDISK).join("meta.db").is_file() {
        part(&mut x, RAMDISK, true, &mut done)?;
    }
    for p in &inp.make {
        let b = if l.build(p).join("meta.db").is_file() { tree(l.build(p)) } else { tree(l.src(p)) };
        let sd = tree(l.src(p));
        if !done.contains(p.as_str()) {
            x.run(srcdir.join(format!("{p}.sh")), vec![a(&b), a(&sd), a(srcdir), s(bt), a(tools), s(&feat)])?;
        }
        if !done.contains(&format!("{p}.{dev}")) {
            x.run(srcdir.join(format!("{p}.{dev}.sh")), vec![a(&b), a(&sd), a(srcdir), s(bt), a(tools), a(devdir), s(&feat)])?;
        }
    }
    Ok(x.runs)
}

/// Post-build scripts after the images are built: the source recipe's
/// `post-build.<device>.sh`, then the device recipe's `post-build.sh`. They get the old
/// arguments (`outDirectory outName recipeDir buildType toolsDirectory [deviceDir]`,
/// `$1/$2` being `out`) and may write anywhere below `out`'s parent.
pub fn run_post_build(r: &Recipe, out: &Path, tools: &Path) -> PResult<Vec<ScriptRun>> {
    let parent = out.parent().unwrap_or(out).to_path_buf();
    let name = out.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let opts = RunOptions {
        cwd: r.resources.parent().unwrap_or(&r.resources).to_path_buf(),
        workspaces: vec![],
        resources: vec![r.resources.clone(), tools.to_path_buf()],
        scratch: parent.clone(),
        env: vec![],
        aliases: vec![],
    };
    let mut x = Runner { opts, runs: Vec::new() };
    let bt = r.build_type.as_str();
    x.run(
        r.source_dir.join(format!("post-build.{}.sh", r.device)),
        vec![a(&parent), s(&name), a(&r.source_dir), s(bt), a(tools), a(&r.device_dir)],
    )?;
    x.run(r.device_dir.join("post-build.sh"), vec![a(&parent), s(&name), a(&r.device_dir), s(bt), a(tools)])?;
    Ok(x.runs)
}
