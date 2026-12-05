//! Release stage, run after the images are built (old engine order):
//! post-build scripts, then the release package the device recipe asks for in
//! `DEVICE_BUILD_OUTPUT` (`dynamic_zip`: block OTA zip with updater script,
//! `super_zip`: the out dir zipped with `release/super_zip/` extras).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use crate::config::{list, read_config};
use crate::images::SUPER_RESERVE;
use crate::scripts::{ordered, run_post_build};
use crate::{io, PError, PResult, Recipe};

/// Group every partition of a dynamic zip goes into.
pub const DYNAMIC_GROUP: &str = "tgzx_dynamic_partitions";
/// Block size of transfer lists.
pub const BLOCK: usize = 4096;
/// Most blocks one `new` command writes (recovery shows progress per command).
pub const NEW_CHUNK: usize = 1024;
/// Name the old engine gives the brotli-compressed `new.dat` (`<p>.image.7z`).
pub const NEW_DATA_SUFFIX: &str = "image.7z";

/// A partition of a dynamic zip: name without slot suffix, image size.
#[derive(Debug, Clone)]
pub struct OtaPart {
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct FinishOptions {
    /// Tools directory passed to post-build scripts.
    pub tools: PathBuf,
    /// Build date for the updater script, `dd/mm/yyyy`.
    pub date: String,
    /// Package name: `<project>.zip` / `<project>_ota.zip`.
    pub project: String,
}

#[derive(Debug, Default)]
pub struct FinishReport {
    /// Zips written, in the out dir.
    pub packages: Vec<PathBuf>,
    /// Post-build scripts that ran.
    pub scripts: usize,
    pub warnings: Vec<String>,
}

/// `DEVICE_BUILD_OUTPUT` entries (`super_zip`, `dynamic_zip`, ...).
pub fn output_packages(r: &Recipe) -> BTreeSet<String> {
    list(&r.device_cfg, "DEVICE_BUILD_OUTPUT").into_iter().collect()
}

/// False when the build ships partitions as a dynamic zip instead of a super image
/// (release builds with `dynamic_zip` and no `super_zip`).
pub fn wants_super(r: &Recipe) -> bool {
    let o = output_packages(r);
    !(r.is_release() && o.contains("dynamic_zip") && !o.contains("super_zip"))
}

/// Today as `dd/mm/yyyy` (UTC).
pub fn today() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{d:02}/{m:02}/{y}")
}

fn range_str(r: &[(usize, usize)]) -> String {
    let mut s = (r.len() * 2).to_string();
    for (a, b) in r {
        s.push_str(&format!(",{a},{b}"));
    }
    s
}

/// Full-image block OTA data (transfer list version 4): writes the image's non-zero
/// blocks to `new_dat` and returns the transfer list (`new` for those blocks, `zero`
/// for the rest; no stash, no patches). The image must be raw and 4096-byte aligned.
pub fn img2sdat(img: &Path, new_dat: &mut dyn Write) -> PResult<String> {
    let len = io(img, std::fs::metadata(img))?.len();
    if len % BLOCK as u64 != 0 {
        return Err(PError::Input(format!("{}: size {len} is not a multiple of {BLOCK}", img.display())));
    }
    let blocks = (len / BLOCK as u64) as usize;
    let mut f = BufReader::with_capacity(1 << 20, io(img, File::open(img))?);
    let mut magic = [0u8; 4];
    let mut buf = vec![0u8; BLOCK];
    let mut new_cmds: Vec<Vec<(usize, usize)>> = Vec::new();
    let mut cur: Vec<(usize, usize)> = Vec::new();
    let mut cur_n = 0;
    let mut zeros: Vec<(usize, usize)> = Vec::new();
    for b in 0..blocks {
        io(img, f.read_exact(&mut buf))?;
        if b == 0 {
            magic.copy_from_slice(&buf[..4]);
            if u32::from_le_bytes(magic) == tgzx_fs::sparse::SPARSE_MAGIC {
                return Err(PError::Input(format!("{}: sparse image, expected raw", img.display())));
            }
        }
        if buf.iter().all(|&x| x == 0) {
            match zeros.last_mut() {
                Some(r) if r.1 == b => r.1 += 1,
                _ => zeros.push((b, b + 1)),
            }
            continue;
        }
        io(img, new_dat.write_all(&buf))?;
        match cur.last_mut() {
            Some(r) if r.1 == b => r.1 += 1,
            _ => cur.push((b, b + 1)),
        }
        cur_n += 1;
        if cur_n == NEW_CHUNK {
            new_cmds.push(std::mem::take(&mut cur));
            cur_n = 0;
        }
    }
    if !cur.is_empty() {
        new_cmds.push(cur);
    }
    let mut out = format!("4\n{blocks}\n0\n0\n");
    for c in &new_cmds {
        out.push_str(&format!("new {}\n", range_str(c)));
    }
    if !zeros.is_empty() {
        out.push_str(&format!("zero {}\n", range_str(&zeros)));
    }
    Ok(out)
}

/// `<dir>/<name>.transfer.list`, `<name>.image.7z` (brotli of new.dat, quality 6) and an
/// empty `<name>.patch.dat` for one raw image.
pub fn write_block_ota(img: &Path, dir: &Path, name: &str) -> PResult<()> {
    let br = dir.join(format!("{name}.{NEW_DATA_SUFFIX}"));
    let file = BufWriter::with_capacity(1 << 20, io(&br, File::create(&br))?);
    let mut enc = brotli::CompressorWriter::new(file, 1 << 16, 6, 22);
    let list = img2sdat(img, &mut enc)?;
    io(&br, enc.flush())?;
    io(&br, enc.into_inner().flush())?;
    let tl = dir.join(format!("{name}.transfer.list"));
    io(&tl, std::fs::write(&tl, list))?;
    let pd = dir.join(format!("{name}.patch.dat"));
    io(&pd, std::fs::write(&pd, b""))?;
    Ok(())
}

/// `dynamic_partitions_op_list`: drop all groups, one group of `super_size`, every
/// partition added and grown to its image size.
pub fn op_list(parts: &[OtaPart], super_size: u64) -> String {
    let mut v = vec![
        "# Remove all existing dynamic partitions and groups before applying full OTA".to_string(),
        "remove_all_groups".into(),
        format!("# Add group {DYNAMIC_GROUP} with maximum size {super_size}"),
        format!("add_group {DYNAMIC_GROUP} {super_size}"),
    ];
    for p in parts {
        v.push(format!("# Add partition {} to group {DYNAMIC_GROUP}", p.name));
        v.push(format!("add {} {DYNAMIC_GROUP}", p.name));
        v.push(format!("# Grow partition {} from 0 to {}", p.name, p.size));
        v.push(format!("resize {} {}", p.name, p.size));
    }
    v.join("\n")
}

/// The old engine's updater script: banner, model and slot checks, dynamic partition
/// update, one block_image_update per partition, then `extras` (`(file, partition)`)
/// written raw to `/dev/block/by-name/<partition>`.
pub fn updater_script(models: &[String], rom: &str, device: &str, date: &str, parts: &[String], extras: &[(String, String)]) -> String {
    let conds: Vec<String> = models.iter().map(|m| format!("getprop(\"ro.product.model\") == \"{m}\"")).collect();
    let assert_line = format!(
        "({}) || abort(\"E3004: This package is for \\\"{}\\\" model; this is a \\\"\" + getprop(\"ro.product.model\") + \"\\\".\");",
        conds.join(" || "),
        models.join(",")
    );
    let mut v: Vec<String> = [
        "ui_print(\"================================\");",
        "ui_print(\"\");",
        "ui_print(\"  _________________  _  __\");",
        "ui_print(\" /_  __/ ____/__  / | |/ /\");",
        "ui_print(\"  / / / / __   / /  |   / \");",
        "ui_print(\" / / / /_/ /  / /__/   |  \");",
        "ui_print(\"/_/ /_____/  /____/_/|_|  \");",
        "ui_print(\"                          \");",
        "ui_print(\"\");",
        "ui_print(\"================================\");",
        "ui_print(\"WARNING: THIS ROM IS FREE\");",
        "ui_print(\"NOT FOR SALE\");",
        "ui_print(\"ASK REFUND IF YOU BUY THIS\");",
        "ui_print(\"================================\");",
        "ui_print(\"Checking Device Model...\");",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    v.push(assert_line);
    v.push("(getprop(\"ro.boot.slot_suffix\") == \"_a\") || abort(\"E3004: You're on slot \\\"\" + getprop(\"ro.boot.slot_suffix\") + \"\\\". Switch to slot _a first and flash again\");".into());
    v.push(format!("ui_print(\"Flashing {rom} for {device}\");"));
    v.push("ui_print(\"This Port made using Guzram's tgzxPortKit tool\");".into());
    v.push(format!("ui_print(\"Build {date}\");"));
    v.push("ui_print(\"================================\");".into());
    v.push("run_program(\"/sbin/mkdir\", \"-p\", \"/tmp/tgzxguzram\");".into());
    v.push("# --- Start patching dynamic partitions ---".into());
    v.extend(["".into(), "".into(), "".into()]);
    v.push("# Update dynamic partition metadata".into());
    v.push("".into());
    v.push("assert(update_dynamic_partitions(package_extract_file(\"dynamic_partitions_op_list\")));".into());
    for p in parts {
        v.push("".into());
        v.push(format!("# Patch partition {p}"));
        v.push("".into());
        v.push(format!("ui_print(\"Patching {p} image unconditionally...\");"));
        v.push("show_progress(0.100000, 0);".into());
        v.push(format!(
            "block_image_update(map_partition(\"{p}\"), package_extract_file(\"{p}.transfer.list\"), \"{p}.{NEW_DATA_SUFFIX}\", \"{p}.patch.dat\") ||"
        ));
        v.push(format!("  abort(\"E1001: Failed to update {p} image.\");"));
    }
    v.extend(["".into(), "# Additional Files".into(), "".into()]);
    for (file, part) in extras {
        v.push(format!("ui_print(\"Patching {part} image unconditionally...\");"));
        v.push(format!("package_extract_file(\"{file}\", \"/dev/block/by-name/{part}\");"));
    }
    v.push("ui_print(\"================================\");".into());
    v.push("ui_print(\"Flash done! Enjooy\");".into());
    v.push("set_progress(1.000000);".into());
    v.push("ui_print(\"Take a time to visit t.me/tgzxupdates later :D\");".into());
    v.join("\n")
}

/// Copies the contents of `src` into `dst` (merging, overwriting files).
pub fn copy_contents(src: &Path, dst: &Path) -> PResult<()> {
    io(dst, std::fs::create_dir_all(dst))?;
    for e in io(src, std::fs::read_dir(src))? {
        let e = io(src, e)?;
        let (from, to) = (e.path(), dst.join(e.file_name()));
        if io(&from, std::fs::metadata(&from))?.is_dir() {
            copy_contents(&from, &to)?;
        } else {
            io(&to, std::fs::copy(&from, &to))?;
        }
    }
    Ok(())
}

/// Zips the contents of `dir` (not `dir` itself) into `zip`, skipping `zip` when it is
/// inside `dir`. Directories get their own entries; files are deflated.
pub fn zip_dir(dir: &Path, zip: &Path) -> PResult<()> {
    let tmp = zip.with_extension("zip.part");
    let f = BufWriter::new(io(&tmp, File::create(&tmp))?);
    let mut w = zip::ZipWriter::new(f);
    let opt = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .large_file(true);
    let zerr = |e: zip::result::ZipError| PError::Io { path: zip.to_path_buf(), err: std::io::Error::other(e) };
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let mut ents: Vec<PathBuf> = io(&d, std::fs::read_dir(&d))?.filter_map(|e| e.ok().map(|e| e.path())).collect();
        ents.sort();
        for p in ents.into_iter().rev() {
            if p == zip || p == tmp {
                continue;
            }
            let rel = p.strip_prefix(dir).unwrap().to_string_lossy().replace('\\', "/");
            if io(&p, std::fs::metadata(&p))?.is_dir() {
                w.add_directory(format!("{rel}/"), opt).map_err(zerr)?;
                stack.push(p);
            } else {
                w.start_file(rel, opt).map_err(zerr)?;
                let mut r = io(&p, File::open(&p))?;
                io(&p, std::io::copy(&mut r, &mut w))?;
            }
        }
    }
    w.finish().map_err(zerr)?.flush().map_err(|err| PError::Io { path: tmp.clone(), err })?;
    io(zip, std::fs::rename(&tmp, zip))?;
    Ok(())
}

/// `release/dynamic_zip/{images,config}` of a recipe dir: copies the images into `stage`
/// and returns `(file, partition)` pairs from the config.
fn dynamic_zip_extras(dir: &Path, stage: &Path) -> PResult<Vec<(String, String)>> {
    let images = dir.join("release/dynamic_zip/images");
    if !images.is_dir() {
        return Ok(vec![]);
    }
    copy_contents(&images, stage)?;
    let cfg = read_config(&dir.join("release/dynamic_zip/config"))?;
    Ok(cfg.into_iter().collect())
}

fn dynamic_zip(r: &Recipe, images: &BTreeMap<String, PathBuf>, out: &Path, o: &FinishOptions) -> PResult<PathBuf> {
    let super_size: u64 = r
        .device_cfg
        .get("DEVICE_SUPER_SIZE")
        .and_then(|v| v.parse().ok())
        .filter(|&v| v > 0)
        .ok_or_else(|| PError::Config("DEVICE_SUPER_SIZE must be > 0".into()))?;
    let names = ordered(&images.keys().cloned().collect::<Vec<_>>());
    let mut parts = Vec::new();
    let mut total = SUPER_RESERVE;
    for p in &names {
        let size = io(&images[p], std::fs::metadata(&images[p]))?.len();
        total += size;
        parts.push(OtaPart { name: p.clone(), size });
    }
    if total > super_size {
        return Err(PError::Config(format!(
            "partitions need {total} bytes of super (with {SUPER_RESERVE} reserve), more than DEVICE_SUPER_SIZE {super_size}"
        )));
    }
    let stage = out.join("ota");
    if stage.exists() {
        io(&stage, std::fs::remove_dir_all(&stage))?;
    }
    io(&stage, std::fs::create_dir_all(&stage))?;
    for p in &names {
        write_block_ota(&images[p], &stage, p)?;
    }
    let template = r.resources.join("common/global/release/dynamic_zip");
    if !template.is_dir() {
        return Err(PError::Config(format!("{}: release template missing", template.display())));
    }
    copy_contents(&template, &stage)?;
    let mut extras = dynamic_zip_extras(&r.device_dir, &stage)?;
    // the source recipe keeps its extras for this device in release/<device>/dynamic_zip
    extras.extend(dynamic_zip_extras(&r.source_dir.join("release").join(&r.device), &stage)?);
    let models: Vec<String> = r
        .device_cfg
        .get("DEVICE_ASSERT_MODEL")
        .map(|m| m.split(',').map(|x| x.trim().to_string()).collect())
        .unwrap_or_else(|| vec![String::new()]);
    let script = updater_script(&models, &r.rom, &r.device, &o.date, &names, &extras);
    let us = stage.join("META-INF/com/google/android/updater-script");
    io(&us, std::fs::create_dir_all(us.parent().unwrap()))?;
    io(&us, std::fs::write(&us, script))?;
    let ol = stage.join("dynamic_partitions_op_list");
    io(&ol, std::fs::write(&ol, op_list(&parts, super_size)))?;
    let zip = out.join(format!("{}_ota.zip", o.project));
    zip_dir(&stage, &zip)?;
    io(&stage, std::fs::remove_dir_all(&stage))?;
    Ok(zip)
}

fn super_zip(r: &Recipe, out: &Path, o: &FinishOptions) -> PResult<PathBuf> {
    let extra = r.device_dir.join("release/super_zip");
    if extra.is_dir() {
        copy_contents(&extra, out)?;
    }
    let zip = out.join(format!("{}.zip", o.project));
    zip_dir(out, &zip)?;
    Ok(zip)
}

/// Everything the old engine did after building the images: post-build scripts
/// (source `post-build.<device>.sh`, then device `post-build.sh`), then for release
/// builds the `super_zip` or else `dynamic_zip` package, for `debug_public` the
/// `super_zip`. `images` are the raw partition images of `out` (by partition name).
pub fn finish(r: &Recipe, images: &BTreeMap<String, PathBuf>, out: &Path, o: &FinishOptions) -> PResult<FinishReport> {
    let mut rep = FinishReport::default();
    let runs = run_post_build(r, out, &o.tools)?;
    rep.scripts = runs.len();
    for s in &runs {
        rep.warnings.extend(s.warnings.iter().map(|w| format!("{}: {w}", s.script.display())));
    }
    let pk = output_packages(r);
    let bt = r.build_type.to_lowercase();
    if bt.starts_with("release") {
        if pk.contains("super_zip") {
            rep.packages.push(super_zip(r, out, o)?);
        } else if pk.contains("dynamic_zip") {
            rep.packages.push(dynamic_zip(r, images, out, o)?);
        }
    } else if bt == "debug_public" && pk.contains("super_zip") {
        rep.packages.push(super_zip(r, out, o)?);
    }
    Ok(rep)
}
