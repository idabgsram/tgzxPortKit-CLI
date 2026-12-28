//! SELinux check, partition images and the super image.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use tgzx_fs::lp::{lpmake, LpGroup, LpMakeArgs, LpPartition};
use tgzx_fs::bootimg::BootImage;
use tgzx_fs::cpio::{mtk_split, mtk_wrap, read_ramdisk, write_ramdisk};
use tgzx_workspace::{build_erofs, build_ext4, workspace_to_cpio, Workspace};

use crate::config::{is_true, parse_config};
use crate::scripts::ordered;
use crate::stage::{Layout, RAMDISK};
use crate::{io, Inputs, PError, PResult, Recipe};

/// Space the old engine adds to the super contents for metadata and alignment.
pub const SUPER_RESERVE: u64 = 80_879_616;

/// `secilc` on PATH, if any.
pub fn find_secilc() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join("secilc")).find(|p| p.is_file())
}

/// VINTF manifests and compatibility matrices of the build workspaces (`etc/vintf/*.xml`,
/// also below `system/` for system-as-root trees) must be well-formed XML: a broken device
/// manifest makes hwservicemanager drop every vendor HAL at boot. Returns the files checked.
pub fn check_vintf(l: &Layout, parts: &[String]) -> PResult<usize> {
    let mut n = 0;
    for p in parts {
        let t = Layout::tree(&l.build(p));
        for dir in [t.join("etc/vintf"), t.join("system/etc/vintf")] {
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            let mut files: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|f| f.extension().is_some_and(|x| x == "xml")).collect();
            files.sort();
            for f in files {
                let text = io(&f, std::fs::read_to_string(&f))?;
                if let Err(e) = roxmltree::Document::parse(&text) {
                    let rel: Vec<_> = f.strip_prefix(&t).unwrap_or(&f).iter().map(|c| c.to_string_lossy()).collect();
                    return Err(PError::Config(format!("{p}: {}: not well-formed XML: {e}", rel.join("/"))));
                }
                n += 1;
            }
        }
    }
    Ok(n)
}

/// `ro.vendor.build.version.sdk` of the vendor build workspace, if there is one.
pub fn vendor_sdk(l: &Layout) -> Option<u32> {
    let t = std::fs::read_to_string(Layout::tree(&l.build("vendor")).join("build.prop")).ok()?;
    parse_config(&t).get("ro.vendor.build.version.sdk")?.parse().ok()
}

/// Platform policy version the vendor was built against (`28.0`, ...): the vendor's
/// `plat_sepolicy_vers.txt`, else `ro.vendor.build.version.sdk`.0.
pub fn vendor_policy_version(l: &Layout) -> Option<String> {
    let t = Layout::tree(&l.build("vendor")).join("etc/selinux/plat_sepolicy_vers.txt");
    if let Some(v) = std::fs::read_to_string(t).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
        return Some(v);
    }
    vendor_sdk(l).map(|n| format!("{n}.0"))
}

/// Compiles the platform, vendor and partition policies together like the old engine
/// (`secilc -m -M true -G -N -c 30`). The files are copied to `logs/selinux/`. Without
/// `secilc` the check is skipped and a warning returned. The platform policy is read from
/// `system/etc/selinux` (system-as-root image) or `etc/selinux` (legacy system image);
/// a partition's own policy is `<p>_sepolicy.cil`, or `nonplat_sepolicy.cil` for an 8.x
/// vendor. Copied (`SOURCE_COPY_IMAGE`) and created (`SOURCE_CREATE_IMAGE`) partitions add
/// their policy and their mapping file, used (`DEVICE_USE_IMAGE`) partitions their policy.
pub fn selinux_check(inp: &Inputs, l: &Layout, logs: &Path, secilc: Option<&Path>) -> PResult<Option<String>> {
    let ver = vendor_policy_version(l).unwrap_or_else(|| "0.0".into());
    let sys = Layout::tree(&l.build("system"));
    let sys_se = if sys.join("system/etc/selinux/plat_sepolicy.cil").is_file() || !sys.join("etc/selinux/plat_sepolicy.cil").is_file() {
        sys.join("system/etc/selinux")
    } else {
        sys.join("etc/selinux")
    };
    let mut files = vec![sys_se.join("plat_sepolicy.cil"), Layout::tree(&l.build("vendor")).join("etc/selinux/plat_pub_versioned.cil")];
    let m = sys_se.join(format!("mapping/{ver}.cil"));
    if m.is_file() {
        files.push(m);
    }
    let own = |p: &str, t: &Path| -> Option<PathBuf> {
        let f = t.join(format!("etc/selinux/{p}_sepolicy.cil"));
        if f.is_file() {
            return Some(f);
        }
        let legacy = t.join("etc/selinux/nonplat_sepolicy.cil");
        (p == "vendor" && legacy.is_file()).then_some(legacy)
    };
    // created partitions hold system-side policy like copied ones
    let system_side: Vec<String> = inp.copy.iter().chain(&inp.create).cloned().collect();
    for p in ordered(&system_side) {
        let t = Layout::tree(&l.build(&p));
        if let Some(f) = own(&p, &t) {
            files.push(f);
        }
        let f = t.join(format!("etc/selinux/mapping/{ver}.cil"));
        if f.is_file() {
            files.push(f);
        }
    }
    for p in ordered(&inp.use_) {
        if let Some(f) = own(&p, &Layout::tree(&l.build(&p))) {
            files.push(f);
        }
    }
    let mut seen = std::collections::HashSet::new();
    files.retain(|f| seen.insert(f.clone()));
    let dir = logs.join("selinux");
    io(&dir, std::fs::create_dir_all(&dir))?;
    for (i, f) in files.iter().enumerate() {
        if f.is_file() {
            let name = format!("{}_{}", i + 1, f.file_name().unwrap().to_string_lossy());
            io(f, std::fs::copy(f, dir.join(name)))?;
        }
    }
    let Some(secilc) = secilc else {
        return Ok(Some("secilc not found on PATH; SELinux policy not checked".into()));
    };
    let missing: Vec<_> = files.iter().filter(|f| !f.is_file()).collect();
    if !missing.is_empty() {
        return Ok(Some(format!("SELinux policy not checked; files missing: {missing:?}")));
    }
    let out = std::process::Command::new(secilc)
        .args(&files)
        .args(["-m", "-M", "true", "-G", "-N", "-c", "30", "-o", "/dev/null", "-v"])
        .output()
        .map_err(|err| PError::Io { path: secilc.to_path_buf(), err })?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    io(&dir, std::fs::write(dir.join("secilc.log"), &text))?;
    if !out.status.success() {
        let tail: Vec<&str> = text.lines().rev().take(15).collect();
        return Err(PError::Selinux(tail.into_iter().rev().collect::<Vec<_>>().join("\n")));
    }
    Ok(None)
}

/// Bytes of a workspace's files plus 4096 per directory (like `du -sb`).
pub fn content_size(tree: &Path) -> PResult<u64> {
    let mut n = 4096;
    for ent in io(tree, std::fs::read_dir(tree))? {
        let ent = io(tree, ent)?;
        let m = io(&ent.path(), ent.metadata())?;
        n += if m.is_dir() { content_size(&ent.path())? } else { io(&ent.path(), tgzx_workspace::content_len(&ent.path()))? };
    }
    Ok(n)
}

/// ext4 size for a partition: content + the old engine's extras and spare.
pub fn ext4_size(r: &Recipe, p: &str, content: u64) -> u64 {
    let mut size = content;
    size += match p {
        "system" => 92_337_984,
        "vendor" => 189_337_984,
        _ => 0,
    };
    let key = |side: &str| format!("{side}_PARTITION_{}_EXTRA_SIZE", p.to_uppercase());
    for (cfg, side) in [(&r.source_cfg, "SOURCE"), (&r.device_cfg, "DEVICE")] {
        size += cfg.get(&key(side)).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    }
    size += size * 3 / 100 + 39_337_984;
    size.div_ceil(4096) * 4096
}

/// `DEVICE_PARTITION_<P>_SIZE`: the fixed size of a flat (non-super) partition, if set.
pub fn fixed_size(r: &Recipe, p: &str) -> PResult<Option<u64>> {
    let key = format!("DEVICE_PARTITION_{}_SIZE", p.to_uppercase());
    match r.device_cfg.get(&key) {
        None => Ok(None),
        Some(v) => match v.parse::<u64>() {
            Ok(n) if n > 0 && n % 4096 == 0 => Ok(Some(n)),
            _ => Err(PError::Config(format!("{key}={v}: expected a size in bytes, a multiple of 4096"))),
        },
    }
}

/// Whether this build writes EROFS (dlkm partitions are always ext4).
pub fn use_erofs(r: &Recipe, p: &str) -> bool {
    let key = if r.is_debug() { "DEVICE_IMAGE_OUTPUT_FILESYSTEM" } else { "DEVICE_IMAGE_RELEASE_OUTPUT_FILESYSTEM" };
    !p.contains("dlkm") && r.device_cfg.get(key).is_some_and(|v| v.eq_ignore_ascii_case("erofs"))
}

/// Builds `<out>/<p>.img` for every copy, use and create partition. A partition with
/// `DEVICE_PARTITION_<P>_SIZE` gets exactly that size and fails when its files do not fit.
pub fn build_images(r: &Recipe, inp: &Inputs, l: &Layout, out: &Path) -> PResult<BTreeMap<String, PathBuf>> {
    io(out, std::fs::create_dir_all(out))?;
    let mut all: Vec<String> = inp.copy.iter().chain(&inp.use_).chain(&inp.create).cloned().collect();
    all.dedup();
    let mut imgs = BTreeMap::new();
    for p in ordered(&all) {
        let img = out.join(format!("{p}.img"));
        let mut ws = Workspace::open(&l.build(&p))?;
        let fixed = fixed_size(r, &p)?;
        if use_erofs(r, &p) {
            build_erofs(&mut ws, &img, true)?;
            // LP partition sizes are 512-byte sectors; pad to a whole block.
            let len = io(&img, std::fs::metadata(&img))?.len();
            let f = io(&img, std::fs::OpenOptions::new().write(true).open(&img))?;
            let len = len.div_ceil(4096) * 4096;
            if let Some(max) = fixed {
                if len > max {
                    return Err(too_big(&p, len, max));
                }
            }
            io(&img, f.set_len(fixed.unwrap_or(len)))?;
        } else {
            ws.reconcile()?;
            let content = content_size(ws.tree())?;
            let size = match fixed {
                Some(max) if content > max => return Err(too_big(&p, content, max)),
                Some(max) => max,
                None => ext4_size(r, &p, content),
            };
            build_ext4(&mut ws, &img, Some(size)).map_err(|e| match fixed {
                Some(max) => PError::Config(format!("{p}: does not fit DEVICE_PARTITION_{}_SIZE {max}: {e}", p.to_uppercase())),
                None => e.into(),
            })?;
        }
        imgs.insert(p, img);
    }
    Ok(imgs)
}

/// `<out>/boot.img` from the target boot image (`DEVICE_BOOT_IMAGE`): the edited ramdisk
/// (same compression), the kernel from `DEVICE_BOOT_KERNEL` (a file of the device recipe;
/// `DEVICE_BOOT_KERNEL_DEBUG` instead for debug builds when set) when set, `DEVICE_BOOT_CMDLINE_APPEND` and, for debug builds,
/// `DEVICE_BOOT_CMDLINE_APPEND_DEBUG` added to the cmdline. Debug builds also get `adb_keys`
/// as `/adb_keys` in the ramdisk. `None` without a boot image.
pub fn build_boot(r: &Recipe, inp: &Inputs, l: &Layout, out: &Path, adb_keys: Option<&Path>) -> PResult<Option<PathBuf>> {
    let Some(src) = &inp.boot_target else { return Ok(None) };
    let mut img = BootImage::parse(&io(src, std::fs::read(src))?)?;
    // older MediaTek boot images: keep the ramdisk header (ROOTFS) the bootloader expects
    let (mtk, rd) = mtk_split(img.ramdisk())?;
    let mtk = mtk.map(|n| n.to_string());
    let (_, comp) = read_ramdisk(rd)?;
    let mut ws = Workspace::open(&l.build(RAMDISK))?;
    ws.reconcile()?;
    let mut entries = workspace_to_cpio(&ws)?;
    if let Some(k) = adb_keys.filter(|_| r.is_debug()) {
        let data = io(k, std::fs::read(k))?;
        entries.retain(|e| e.path != "adb_keys");
        entries.push(tgzx_fs::cpio::CpioEntry {
            path: "adb_keys".into(),
            mode: 0o100644,
            uid: 0,
            gid: 0,
            mtime: 0,
            rdev_major: 0,
            rdev_minor: 0,
            data,
        });
        entries.sort_by(|a, b| a.path.cmp(&b.path));
    }
    let rd = write_ramdisk(&entries, comp)?;
    img.set_ramdisk(match &mtk {
        Some(name) => mtk_wrap(name, &rd)?,
        None => rd,
    });
    let pick = |key: &'static str| r.device_cfg.get(key).filter(|k| !k.is_empty()).map(|k| (key, k));
    let kernel = if r.is_debug() { pick("DEVICE_BOOT_KERNEL_DEBUG").or_else(|| pick("DEVICE_BOOT_KERNEL")) } else { pick("DEVICE_BOOT_KERNEL") };
    if let Some((key, k)) = kernel {
        let kp = r.device_dir.join(k);
        if !kp.is_file() {
            return Err(PError::Config(format!("{key}: {} not found", kp.display())));
        }
        img.set_kernel(io(&kp, std::fs::read(&kp))?);
    }
    let mut keys = vec!["DEVICE_BOOT_CMDLINE_APPEND"];
    if r.is_debug() {
        keys.push("DEVICE_BOOT_CMDLINE_APPEND_DEBUG");
    }
    for key in keys {
        if let Some(v) = r.device_cfg.get(key).filter(|v| !v.is_empty()) {
            img.append_cmdline(v).map_err(|e| PError::Config(format!("{key}: {e}")))?;
        }
    }
    io(out, std::fs::create_dir_all(out))?;
    let dst = out.join("boot.img");
    io(&dst, std::fs::write(&dst, img.to_bytes()))?;
    Ok(Some(dst))
}

fn too_big(p: &str, need: u64, max: u64) -> PError {
    PError::Config(format!("{p}: needs {need} bytes, more than DEVICE_PARTITION_{}_SIZE {max}", p.to_uppercase()))
}

/// Builds the sparse super image the old engine builds; refuses when the images do not fit.
pub fn build_super(r: &Recipe, imgs: &BTreeMap<String, PathBuf>, out: &Path) -> PResult<()> {
    let super_size: u64 = r
        .device_cfg
        .get("DEVICE_SUPER_SIZE")
        .and_then(|v| v.parse().ok())
        .filter(|&v| v > 0)
        .ok_or_else(|| PError::Config("DEVICE_SUPER_SIZE must be > 0".into()))?;
    let ab = is_true(&r.device_cfg, "DEVICE_AB_SLOT");
    let mut total = SUPER_RESERVE;
    let mut partitions = Vec::new();
    let mut images = std::collections::HashMap::new();
    let names: Vec<String> = imgs.keys().cloned().collect();
    for p in ordered(&names) {
        let size = io(&imgs[&p], std::fs::metadata(&imgs[&p]))?.len();
        total += size;
        let name = if ab { format!("{p}_a") } else { p.clone() };
        let group = if ab { "main_a" } else { "main" };
        partitions.push(LpPartition { name: name.clone(), readonly: !r.is_debug(), size, group: group.into() });
        images.insert(name, imgs[&p].clone());
        if ab {
            partitions.push(LpPartition { name: format!("{p}_b"), readonly: true, size: 0, group: "main_b".into() });
        }
    }
    if total > super_size {
        return Err(PError::Config(format!(
            "built partitions need {total} bytes of super (with {SUPER_RESERVE} reserve), more than DEVICE_SUPER_SIZE {super_size}"
        )));
    }
    let groups = if ab {
        vec![LpGroup { name: "main_a".into(), max_size: super_size }, LpGroup { name: "main_b".into(), max_size: super_size }]
    } else {
        vec![LpGroup { name: "main".into(), max_size: super_size }]
    };
    let args = LpMakeArgs {
        device_size: super_size,
        metadata_size: 65536,
        metadata_slots: if ab { 3 } else { 1 },
        sparse: true,
        virtual_ab: ab,
        groups,
        partitions,
        images,
        super_name: "super".into(),
    };
    lpmake(&args, out)?;
    Ok(())
}
