//! SELinux check: the policy files `init` of the built system would compile, checked the way
//! its `secilc` does. A policy that fails there is a phone that does not boot.

use std::path::{Path, PathBuf};

use tgzx_sepolicy::{check, Problem, Sdk, Source};

use crate::config::parse_config;
use crate::stage::Layout;
use crate::{io, PError, PResult};

/// The policy a phone with these partitions compiles at boot.
#[derive(Debug, PartialEq)]
pub struct SplitPolicy {
    /// Path on the phone and file in the build, in init's order.
    pub files: Vec<(String, PathBuf)>,
    /// Files init cannot do without that are not there.
    pub missing: Vec<String>,
    /// The Android release, whose rules apply.
    pub sdk: Sdk,
    /// The policy version of the vendor, which names the mapping files.
    pub version: String,
    /// `precompiled_sepolicy` that init would load instead of compiling.
    pub precompiled: Option<String>,
}

/// The built partitions as the phone mounts them.
struct Phone<'a> {
    l: &'a Layout,
    parts: &'a [String],
}

impl Phone<'_> {
    fn part(&self, p: &str) -> Option<PathBuf> {
        self.parts.iter().any(|x| x == p).then(|| Layout::tree(&self.l.build(p)))
    }

    /// The file behind an absolute path. A partition that is not built is a directory of the
    /// system (or, for odm, of the vendor). A system image is either the root of the phone or
    /// only its `/system`.
    fn file(&self, path: &str) -> Option<PathBuf> {
        let (p, rest) = path.trim_start_matches('/').split_once('/')?;
        let mut at = Vec::new();
        let sys = self.part("system")?;
        match (p, self.part(p)) {
            ("system", _) => {}
            (_, Some(t)) => at.push(t.join(rest)),
            ("odm", None) => at.extend(self.part("vendor").map(|v| v.join("odm").join(rest))),
            _ => {}
        }
        if p == "system" {
            at.push(sys.join("system").join(rest));
            at.push(sys.join(rest));
        } else {
            at.push(sys.join("system").join(p).join(rest));
            at.push(sys.join(p).join(rest));
        }
        at.into_iter().find(|f| f.is_file())
    }

    fn line(&self, path: &str) -> Option<String> {
        let t = std::fs::read_to_string(self.file(path)?).ok()?;
        t.lines().next().map(|l| l.trim().to_string()).filter(|l| !l.is_empty())
    }

    fn prop(&self, path: &str, keys: &[&str]) -> Option<String> {
        let t = std::fs::read(self.file(path)?).ok()?;
        let m = parse_config(&String::from_utf8_lossy(&t));
        keys.iter().find_map(|k| m.get(*k).map(|v| v.to_string()))
    }
}

/// Finds the policy files of the built partitions like `init` of that Android release.
/// None: the system has no split policy (the policy is in the boot image).
pub fn split_policy(l: &Layout, parts: &[String]) -> Option<SplitPolicy> {
    let phone = Phone { l, parts };
    const PLAT: &str = "/system/etc/selinux/plat_sepolicy.cil";
    phone.file(PLAT)?;
    // sdk_full has the quarterly release too, for example 36.1
    let prop = |k: &[&str]| phone.prop("/system/build.prop", k).and_then(|v| v.parse::<Sdk>().ok());
    let full = prop(&["ro.build.version.sdk_full", "ro.system.build.version.sdk_full"]);
    // without a build.prop: the rules of the newest release
    let release = full.or_else(|| prop(&["ro.build.version.sdk", "ro.system.build.version.sdk"])).unwrap_or(Sdk::NEWEST);
    let sdk = release.0;
    let vers = "/vendor/etc/selinux/plat_sepolicy_vers.txt";
    let version = phone.line(vers);
    let mut s = SplitPolicy { sdk: release, files: Vec::new(), missing: Vec::new(), version: String::new(), precompiled: None };
    if version.is_none() {
        s.missing.push(vers.into());
    }
    s.version = version.unwrap_or_default();
    let v = &s.version;
    let map = |p: &str, end: &str| format!("/{p}/etc/selinux/mapping/{v}{end}");
    let vendor = |f: &str| format!("/vendor/etc/selinux/{f}");
    // file, and whether init stops without it
    let mut want = vec![(PLAT.to_string(), true)];
    if !v.is_empty() {
        want.push((map("system", ".cil"), true));
    }
    if sdk >= 30 {
        want.push((map("system", ".compat.cil"), false));
        want.push(("/system_ext/etc/selinux/system_ext_sepolicy.cil".into(), false));
        want.push((map("system_ext", ".cil"), false));
        want.push((map("system_ext", ".compat.cil"), false));
    }
    if sdk >= 29 {
        want.push(("/product/etc/selinux/product_sepolicy.cil".into(), false));
    }
    if sdk >= 30 {
        want.push((map("product", ".cil"), false));
    }
    let own = vendor("vendor_sepolicy.cil");
    if sdk <= 27 {
        want.push((vendor("nonplat_sepolicy.cil"), true));
    } else if sdk <= 32 && phone.file(&own).is_none() {
        want.push((vendor("plat_pub_versioned.cil"), false));
        want.push((vendor("nonplat_sepolicy.cil"), true));
    } else {
        want.push((vendor("plat_pub_versioned.cil"), sdk >= 33));
        want.push((own, true));
    }
    if sdk >= 28 {
        want.push(("/odm/etc/selinux/odm_sepolicy.cil".into(), false));
    }
    if sdk >= 36 {
        // the version of the labels in sysfs and other generated file systems that the vendor knows
        let genfs = phone.line("/vendor/etc/selinux/genfs_labels_version.txt").and_then(|v| v.parse().ok()).unwrap_or(202404u32);
        want.push((format!("/system/etc/selinux/plat_sepolicy_genfs_{genfs}.cil"), sdk >= 37 && genfs >= 202504));
    }
    for (path, needed) in want {
        match phone.file(&path) {
            Some(f) => s.files.push((path, f)),
            None if needed => s.missing.push(path),
            None => {}
        }
    }
    s.precompiled = precompiled(&phone, sdk);
    Some(s)
}

/// The precompiled policy whose checksums match the system side: init loads it as it is.
fn precompiled(phone: &Phone, sdk: u32) -> Option<String> {
    let base = ["/odm/etc/selinux/precompiled_sepolicy", "/vendor/etc/selinux/precompiled_sepolicy"].into_iter().find(|f| phone.file(f).is_some())?;
    let same = |system: &str, own: &str| match phone.line(system) {
        Some(a) => phone.line(&format!("{base}.{own}.sha256")) == Some(a),
        // the partition has no policy
        None => !system.starts_with("/system/"),
    };
    let ok = if sdk <= 28 {
        same("/system/etc/selinux/plat_and_mapping_sepolicy.cil.sha256", "plat_and_mapping")
    } else {
        same("/system/etc/selinux/plat_sepolicy_and_mapping.sha256", "plat_sepolicy_and_mapping")
            && (sdk < 30 || same("/system_ext/etc/selinux/system_ext_sepolicy_and_mapping.sha256", "system_ext_sepolicy_and_mapping"))
            && same("/product/etc/selinux/product_sepolicy_and_mapping.sha256", "product_sepolicy_and_mapping")
    };
    ok.then(|| base.to_string())
}

/// Checks the policy of the built partitions. The files and the result go to `logs/selinux/`.
/// A policy that init could not compile is an error; the returned text is a warning.
pub fn selinux_check(l: &Layout, parts: &[String], logs: &Path) -> PResult<Option<String>> {
    if !parts.iter().any(|p| p == "vendor") {
        return Ok(Some("SELinux policy not checked: the build has no vendor".into()));
    }
    let Some(p) = split_policy(l, parts) else {
        return Ok(Some("SELinux policy not checked: the system has no plat_sepolicy.cil".into()));
    };
    let dir = logs.join("selinux");
    if dir.exists() {
        io(&dir, std::fs::remove_dir_all(&dir))?;
    }
    io(&dir, std::fs::create_dir_all(&dir))?;
    let mut texts = Vec::new();
    for (i, (path, f)) in p.files.iter().enumerate() {
        let name = path.rsplit('/').next().unwrap_or(path);
        io(f, std::fs::copy(f, dir.join(format!("{}_{name}", i + 1))))?;
        texts.push(String::from_utf8_lossy(&io(f, std::fs::read(f))?).into_owned());
    }
    let src: Vec<Source> = p.files.iter().zip(&texts).map(|((path, _), text)| Source { name: path.clone(), text }).collect();
    let r = check(&src, p.sdk);
    let mut bad: Vec<String> = p.missing.iter().map(|m| format!("{m} is missing, init needs it")).collect();
    bad.extend(r.errors.iter().map(Problem::to_string));
    let notes: Vec<String> = r.unsupported.iter().map(Problem::to_string).collect();
    let mut log = format!("rules of SDK {}, vendor policy version {}\n", p.sdk, p.version);
    p.files.iter().for_each(|(path, _)| log += &format!("{path}\n"));
    log += &format!("{} types, {} attributes, {} allow rules\n", r.types, r.attributes, r.rules);
    bad.iter().chain(&notes).for_each(|e| log += &format!("{e}\n"));
    io(&dir, std::fs::write(dir.join("check.log"), &log))?;
    const SHOWN: usize = 15;
    let some = |v: &[String]| {
        let more = if v.len() > SHOWN { format!("\n... and {} more, see {}", v.len() - SHOWN, dir.join("check.log").display()) } else { String::new() };
        format!("{}{more}", v[..v.len().min(SHOWN)].join("\n"))
    };
    if !bad.is_empty() {
        return match &p.precompiled {
            Some(f) => Ok(Some(format!("SELinux: the policy files do not compile; the phone boots only as long as {f} matches:\n{}", some(&bad)))),
            None => Err(PError::Selinux(some(&bad))),
        };
    }
    if !notes.is_empty() {
        return Ok(Some(format!("SELinux policy only partly checked:\n{}", some(&notes))));
    }
    Ok(None)
}
