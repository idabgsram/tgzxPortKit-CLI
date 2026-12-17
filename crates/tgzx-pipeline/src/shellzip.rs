//! `shell_zip`: a flashable zip for old recoveries (KitKat-era CWM on 32-bit ARM) whose
//! `update-binary` is a shell script run by the recovery's own `/sbin/sh` and busybox.
//!
//! Partition images are written raw to block nodes (`DEVICE_SHELL_PARTITIONS`), the boot
//! image to a raw region of a disk (`DEVICE_SHELL_BOOT`, for MediaTek phones without
//! by-name links or a boot partition node). Nothing is written before every check passed:
//! the hardware (`DEVICE_SHELL_HARDWARE`, from `/proc/cpuinfo`), the device in the current
//! `/system/build.prop` (`DEVICE_ASSERT_DEVICE`, as `ro.product.device` or the
//! `ro.tgzx.device` a port sets), the size of every target partition, an Android boot
//! image already at the boot offset, and a backup of the boot region on the SD card. Every
//! write is read back and compared with the sha256 of the image; a boot image that does
//! not read back is replaced by the backup again.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::config::list;
use crate::release::{banner, zip_dir, FinishOptions};
use crate::scripts::ordered;
use crate::{io, PError, PResult, Recipe};

/// Raw boot region: `disk:offset:size` (offset and size in bytes, decimal or 0x hex).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootRegion {
    pub disk: String,
    pub offset: u64,
    pub size: u64,
}

/// What a shell zip writes and checks.
#[derive(Debug, Clone, Default)]
pub struct ShellScript {
    pub rom: String,
    pub device: String,
    pub date: String,
    /// `Hardware` line of `/proc/cpuinfo` the zip accepts (empty: no check).
    pub hardware: String,
    /// `ro.product.device` / `ro.tgzx.device` values the zip accepts.
    pub devices: Vec<String>,
    /// `(image file, block node, image size, sha256)`.
    pub parts: Vec<(String, String, u64, String)>,
    /// `(image file, region, image size, sha256)` of the boot image.
    pub boot: Option<(String, BootRegion, u64, String)>,
    /// Mount points emptied after the writes (`DEVICE_SHELL_WIPE`, e.g. `data`, `cache`).
    pub wipe: Vec<String>,
    /// Extra banner line (debug builds: marked as a test build).
    pub note: String,
}

fn num(v: &str) -> Option<u64> {
    let v = v.trim();
    match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => v.parse().ok(),
    }
}

/// `DEVICE_SHELL_BOOT` (`/dev/block/mmcblk0:0x988000:0x600000`).
pub fn boot_region(v: &str) -> PResult<BootRegion> {
    let bad = || PError::Config(format!("DEVICE_SHELL_BOOT: bad value {v:?}, expected disk:offset:size"));
    let mut it = v.split(':');
    let (Some(disk), Some(off), Some(size), None) = (it.next(), it.next(), it.next(), it.next()) else {
        return Err(bad());
    };
    let (offset, size) = (num(off).ok_or_else(bad)?, num(size).ok_or_else(bad)?);
    if !disk.starts_with("/dev/") || offset % 512 != 0 || size % 512 != 0 || size == 0 {
        return Err(bad());
    }
    Ok(BootRegion { disk: disk.to_string(), offset, size })
}

/// `DEVICE_SHELL_PARTITIONS` (`system:/dev/block/mmcblk0p3,...`): block node by image name.
pub fn partition_nodes(r: &Recipe) -> PResult<BTreeMap<String, String>> {
    let mut m = BTreeMap::new();
    for item in list(&r.device_cfg, "DEVICE_SHELL_PARTITIONS") {
        let (p, node) = item
            .split_once(':')
            .map(|(a, b)| (a.trim(), b.trim()))
            .filter(|(a, b)| !a.is_empty() && b.starts_with("/dev/"))
            .ok_or_else(|| PError::Config(format!("DEVICE_SHELL_PARTITIONS: bad item {item:?}, expected image:/dev/block/node")))?;
        m.insert(p.to_string(), node.to_string());
    }
    Ok(m)
}

fn sha256_file(p: &Path) -> PResult<String> {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    let mut f = io(p, std::fs::File::open(p))?;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = io(p, f.read(&mut buf))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Single-quoted for `/bin/sh`.
fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The banner of the edify updaters, as shell `ui_print` lines.
fn banner_sh() -> Vec<String> {
    banner()
        .iter()
        .map(|l| {
            let t = l.trim_start_matches("ui_print(\"").trim_end_matches("\");").replace("\\\"", "\"").replace("\\\\", "\\");
            format!("ui_print {}", sq(&t))
        })
        .collect()
}

/// The shell `update-binary` (`update-binary <api> <outfd> <zip>`).
pub fn shell_update_binary(s: &ShellScript) -> String {
    let mut v: Vec<String> = vec![
        "#!/sbin/sh".into(),
        format!("# {} for {}, built {} by tgzxPortKit (shell installer for old recoveries).", s.rom, s.device, s.date),
        "OUTFD=$2".into(),
        "ZIP=$3".into(),
        "TMP=/tmp/tgzx".into(),
        "".into(),
        "ui_print() { echo \"ui_print $1\" >&$OUTFD; echo \"ui_print\" >&$OUTFD; }".into(),
        "line() { ui_print \"================================\"; }".into(),
        "abort() { ui_print \"ERROR: $1\"; [ -n \"$2\" ] && ui_print \"$2\"; line; cleanup; exit 1; }".into(),
        "cleanup() { [ -n \"$SYS_MOUNTED\" ] && umount /system 2>/dev/null; cd /; rm -rf $TMP; }".into(),
        "prop() { sed -n \"s/^$1=//p\" /system/build.prop 2>/dev/null | head -n 1; }".into(),
        "".into(),
    ];
    v.extend(banner_sh());
    v.push("rm -rf $TMP; mkdir -p $TMP || abort \"cannot create $TMP\"".into());
    if !s.hardware.is_empty() {
        v.push(format!(
            "grep -q {} /proc/cpuinfo || abort {} \"Nothing written.\"",
            sq(&format!("^Hardware.*{}", s.hardware)),
            sq(&format!("this is not an {} device", s.hardware))
        ));
    }
    if !s.devices.is_empty() {
        v.extend([
            "if [ ! -f /system/build.prop ]; then".into(),
            "  mount -o ro /system 2>/dev/null && SYS_MOUNTED=1".into(),
            "fi".into(),
            "[ -f /system/build.prop ] || abort \"cannot read /system/build.prop\" \"Mount /system and try again.\"".into(),
            "DEVICE=$(prop ro.product.device); TGZXDEV=$(prop ro.tgzx.device)".into(),
            "ui_print \"Device: $DEVICE $TGZXDEV\"".into(),
        ]);
        let conds: Vec<String> = s
            .devices
            .iter()
            .flat_map(|d| [format!("[ \"$DEVICE\" = {} ]", sq(d)), format!("[ \"$TGZXDEV\" = {} ]", sq(d))])
            .collect();
        v.push(format!(
            "{} || abort {} \"Found '$DEVICE'; nothing written.\"",
            conds.join(" || "),
            sq(&format!("this package is for {}", s.devices.join(",")))
        ));
        v.push("[ -n \"$SYS_MOUNTED\" ] && umount /system; SYS_MOUNTED=".into());
    }
    v.push("umount /system 2>/dev/null".into());
    for (img, node, size, _) in &s.parts {
        let name = node.rsplit('/').next().unwrap_or(node);
        v.push(format!("[ -b {n} ] || abort {m}", n = sq(node), m = sq(&format!("{node} not found"))));
        v.push(format!(
            "set -- $(grep ' {name}$' /proc/partitions); KB=$3; [ -n \"$KB\" ] && [ \"$KB\" -ge {kb} ] || abort {m} \"Partition layout differs; nothing written.\"",
            kb = size.div_ceil(1024),
            m =sq(&format!("{img} ({size} bytes) does not fit {node}"))
        ));
    }
    if let Some((_, b, size, _)) = &s.boot {
        if *size > b.size {
            v.push(format!("abort {}", sq(&format!("boot image larger than the {} byte boot region", b.size))));
        }
        v.extend([
            format!("dd if={} of=$TMP/boot_backup.img bs=512 skip={} count={} 2>/dev/null || abort \"cannot read the boot region\"", sq(&b.disk), b.offset / 512, b.size / 512),
            "[ \"$(dd if=$TMP/boot_backup.img bs=8 count=1 2>/dev/null)\" = \"ANDROID!\" ] || abort \"no boot image at the boot offset\" \"Partition layout differs; nothing written.\"".into(),
            "BACKUP_DIR=\"\"".into(),
            "for d in /sdcard /external_sd /emmc /storage/sdcard0 /storage/sdcard1; do".into(),
            "  [ -d $d ] || continue".into(),
            "  mount $d 2>/dev/null".into(),
            "  if mkdir -p $d/tgzx 2>/dev/null && touch $d/tgzx/.w 2>/dev/null; then rm -f $d/tgzx/.w; BACKUP_DIR=$d/tgzx; break; fi".into(),
            "done".into(),
            "[ -n \"$BACKUP_DIR\" ] || abort \"no writable storage for the boot backup\" \"Insert or mount an SD card; nothing written.\"".into(),
            "BACKUP=$BACKUP_DIR/boot_backup_$(date +%Y%m%d-%H%M%S).img".into(),
            "cp $TMP/boot_backup.img $BACKUP && [ \"$(sha256sum < $BACKUP)\" = \"$(sha256sum < $TMP/boot_backup.img)\" ] || abort \"boot backup failed\" \"Nothing written.\"".into(),
            "sync".into(),
            "ui_print \"Boot backup: $BACKUP\"".into(),
        ]);
    }
    v.push("line".into());
    v.push(format!("ui_print {}", sq(&format!("Flashing {} for {}", s.rom, s.device))));
    v.push("ui_print \"This Port made using Guzram's tgzxPortKit tool\"".into());
    v.push(format!("ui_print {}", sq(&format!("Build {}", s.date))));
    if !s.note.is_empty() {
        v.push(format!("ui_print {}", sq(&s.note)));
    }
    v.push("line".into());
    for (img, node, size, sha) in &s.parts {
        let (bs, n) = if size % (1 << 20) == 0 { (1u64 << 20, size >> 20) } else { (512, size / 512) };
        v.extend([
            format!("ui_print {}", sq(&format!("Patching {node} ..."))),
            format!("unzip -p \"$ZIP\" {i} | dd of={n} bs=1048576 2>/dev/null; sync", i = sq(img), n = sq(node)),
            format!(
                "[ \"$(dd if={n} bs={bs} count={c} 2>/dev/null | sha256sum | cut -d' ' -f1)\" = {sha} ] || abort {m} \"Flash this zip again.\"",
                n = sq(node),
                bs = bs,
                c = n,
                sha = sq(sha),
                m = sq(&format!("{node} did not read back"))
            ),
            "ui_print \"Verify OK\"".into(),
        ]);
    }
    if let Some((img, b, size, sha)) = &s.boot {
        let blocks = size / 512;
        v.extend([
            "ui_print \"Patching boot ...\"".into(),
            format!("unzip -o \"$ZIP\" {} -d $TMP >/dev/null 2>&1 || abort \"cannot extract the boot image\"", sq(img)),
            format!("[ \"$(sha256sum $TMP/{} | cut -d' ' -f1)\" = {} ] || abort \"boot image damaged in the zip\" \"Boot not written.\"", img, sq(sha)),
            format!("[ \"$(dd if=$TMP/{img} bs=8 count=1 2>/dev/null)\" = \"ANDROID!\" ] || abort \"not an Android boot image\" \"Boot not written.\""),
            format!("dd if=$TMP/{img} of={d} bs=512 seek={s} count={blocks} conv=notrunc 2>/dev/null; sync", d = sq(&b.disk), s = b.offset / 512),
            format!(
                "if [ \"$(dd if={d} bs=512 skip={s} count={blocks} 2>/dev/null | sha256sum | cut -d' ' -f1)\" != {sha} ]; then",
                d = sq(&b.disk),
                s = b.offset / 512,
                sha = sq(sha)
            ),
            "  ui_print \"Verify FAILED, restoring the boot backup...\"".into(),
            format!("  dd if=$TMP/boot_backup.img of={d} bs=512 seek={s} count={c} conv=notrunc 2>/dev/null; sync", d = sq(&b.disk), s = b.offset / 512, c = b.size / 512),
            "  abort \"boot did not read back, old boot restored\" \"Backup kept at $BACKUP\"".into(),
            "fi".into(),
            "ui_print \"Verify OK\"".into(),
        ]);
    }
    // a new system on old data does not boot cleanly: empty the listed mount points
    // (through the recovery fstab), the partitions themselves stay
    for w in &s.wipe {
        v.extend([
            format!("ui_print {}", sq(&format!("Wiping /{w} ..."))),
            format!("mount /{w} 2>/dev/null; [ -d /{w} ] && cd /{w} && rm -rf ./* ./.[!.]* 2>/dev/null; cd /; sync"),
        ]);
    }
    v.extend([
        "line".into(),
        "ui_print \"Flash done! Enjooy\"".into(),
        "ui_print \"Take a time to visit t.me/tgzxupdates later :D\"".into(),
        "cleanup".into(),
        "exit 0".into(),
    ]);
    v.join("\n") + "\n"
}

/// `release/shell_zip`: images + the shell updater, `<project>_shell.zip`.
pub fn shell_zip(r: &Recipe, images: &BTreeMap<String, PathBuf>, out: &Path, o: &FinishOptions) -> PResult<PathBuf> {
    let nodes = partition_nodes(r)?;
    let devices = list(&r.device_cfg, "DEVICE_ASSERT_DEVICE");
    if devices.is_empty() {
        return Err(PError::Config("shell_zip needs DEVICE_ASSERT_DEVICE".into()));
    }
    let stage = out.join("shell");
    if stage.exists() {
        io(&stage, std::fs::remove_dir_all(&stage))?;
    }
    io(&stage, std::fs::create_dir_all(&stage))?;
    let names: Vec<String> = ordered(&images.keys().filter(|p| p.as_str() != "boot").cloned().collect::<Vec<_>>());
    let mut parts = Vec::new();
    for p in &names {
        let node = nodes.get(p).ok_or_else(|| PError::Config(format!("DEVICE_SHELL_PARTITIONS has no block node for {p}")))?;
        let file = format!("{p}.img");
        let size = io(&images[p], std::fs::metadata(&images[p]))?.len();
        if size % 512 != 0 {
            return Err(PError::Config(format!("{p}.img is {size} bytes, not a multiple of 512")));
        }
        io(&images[p], std::fs::copy(&images[p], stage.join(&file)))?;
        parts.push((file, node.clone(), size, sha256_file(&images[p])?));
    }
    let mut boot = None;
    if let Some(b) = images.get("boot") {
        let v = r.device_cfg.get("DEVICE_SHELL_BOOT").filter(|v| !v.is_empty()).ok_or_else(|| PError::Config("shell_zip with a boot image needs DEVICE_SHELL_BOOT".into()))?;
        let region = boot_region(v)?;
        let size = io(b, std::fs::metadata(b))?.len();
        if size % 512 != 0 {
            return Err(PError::Config(format!("boot.img is {size} bytes, not a multiple of 512")));
        }
        if size > region.size {
            return Err(PError::Config(format!("boot.img is {size} bytes, more than the {} byte DEVICE_SHELL_BOOT region", region.size)));
        }
        io(b, std::fs::copy(b, stage.join("boot.img")))?;
        boot = Some(("boot.img".to_string(), region, size, sha256_file(b)?));
    }
    let wipe = list(&r.device_cfg, "DEVICE_SHELL_WIPE");
    for w in &wipe {
        if w.is_empty() || !w.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') || w == "system" {
            return Err(PError::Config(format!("DEVICE_SHELL_WIPE: bad mount point {w:?} (a plain name like data or cache)")));
        }
    }
    let s = ShellScript {
        rom: r.rom.clone(),
        device: r.device.clone(),
        date: o.date.clone(),
        hardware: r.device_cfg.get("DEVICE_SHELL_HARDWARE").cloned().unwrap_or_default(),
        devices,
        parts,
        boot,
        wipe,
        note: if r.is_debug() { "TEST BUILD (debug), untested: not for daily use".into() } else { String::new() },
    };
    let meta = stage.join("META-INF/com/google/android");
    io(&meta, std::fs::create_dir_all(&meta))?;
    let ub = meta.join("update-binary");
    io(&ub, std::fs::write(&ub, shell_update_binary(&s)))?;
    let us = meta.join("updater-script");
    io(&us, std::fs::write(&us, "# the installer is the shell script update-binary\n"))?;
    let zip = out.join(format!("{}_shell.zip", o.project));
    zip_dir(&stage, &zip)?;
    io(&stage, std::fs::remove_dir_all(&stage))?;
    Ok(zip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ShellScript {
        ShellScript {
            rom: "kk".into(),
            device: "crossa7s".into(),
            date: "15/12/2026".into(),
            hardware: "MT6577".into(),
            devices: vec!["cross77_3776".into()],
            parts: vec![("system.img".into(), "/dev/block/mmcblk0p3".into(), 805306368, "ab".repeat(32))],
            boot: Some(("boot.img".into(), boot_region("/dev/block/mmcblk0:0x988000:0x600000").unwrap(), 5638144, "cd".repeat(32))),
            wipe: vec!["data".into(), "cache".into()],
            note: "TEST BUILD".into(),
        }
    }

    #[test]
    fn boot_region_parses_hex_and_decimal() {
        let b = boot_region("/dev/block/mmcblk0:0x988000:6291456").unwrap();
        assert_eq!(b, BootRegion { disk: "/dev/block/mmcblk0".into(), offset: 0x988000, size: 6291456 });
        for bad in ["/dev/block/mmcblk0:0x988000", "mmcblk0:0:512", "/dev/x:1:512", "/dev/x:0:0", "/dev/x:0:512:1"] {
            assert!(boot_region(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn script_checks_before_writing() {
        let t = shell_update_binary(&sample());
        assert!(t.starts_with("#!/sbin/sh\n"));
        assert!(t.contains("ui_print '  _________________  _  __'"), "banner");
        let first_write = t.find("of='/dev/block/mmcblk0p3'").unwrap();
        for check in ["^Hardware.*MT6577", "ro.tgzx.device", "' mmcblk0p3$'", "-ge 786432 ]", "ANDROID!", "boot backup failed"] {
            let at = t.find(check).unwrap_or_else(|| panic!("{check} missing"));
            assert!(at < first_write, "{check} after the first write");
        }
        // boot: 0x988000 / 512 = 19520, 5638144 bytes = 11012 blocks, region 12288 blocks
        assert!(t.contains("seek=19520 count=11012 conv=notrunc"));
        assert!(t.contains("skip=19520 count=12288"));
        assert!(t.contains(&"ab".repeat(32)) && t.contains(&"cd".repeat(32)));
        assert!(t.contains("restoring the boot backup"));
        let last_write = t.find("seek=19520 count=11012").unwrap();
        let wipe = t.find("mount /data 2>/dev/null; [ -d /data ] && cd /data && rm -rf ./*").unwrap();
        assert!(wipe > last_write, "wipe after the writes");
        assert!(t.contains("mount /cache 2>/dev/null"));
        assert!(t.contains("ui_print 'TEST BUILD'"));
    }

    #[test]
    fn quoting() {
        assert_eq!(sq("it's"), "'it'\\''s'");
        assert!(banner_sh().iter().all(|l| l.starts_with("ui_print '")));
    }
}
