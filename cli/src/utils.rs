//! `tgzx utils`: image tools on top of tgzx-fs. Every command streams; none loads a whole
//! image or file into memory.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{json, Value};
use tgzx_fs::erofs::builder::ErofsBuilder;
use tgzx_fs::erofs::ErofsImage;
use tgzx_fs::ext4::Ext4Image;
use tgzx_fs::lp::{LpGroup, LpMakeArgs, LpPartition};
use tgzx_fs::sparse::RawView;
use tgzx_fs::{FileNode, FileSource};

#[derive(Subcommand)]
pub enum UtilsCommand {
    /// Show what an image or firmware file is (LP super, ext4, EROFS, payload.bin, OTA zip,
    /// Sony .sin, LG .kdz/.dz; raw or sparse)
    Info { file: PathBuf },
    /// Take the partition images out of a firmware file: payload.bin, an OTA zip holding
    /// one, a Sony .sin, an LG .kdz/.dz, or a super image. Writes <outdir>/<partition>.img
    Extract {
        file: PathBuf,
        outdir: PathBuf,
        /// Only this partition (repeatable)
        #[arg(long = "partition")]
        partitions: Vec<String>,
    },
    /// Check SELinux policy files (.cil) as one policy, the way `secilc` on the phone does.
    /// Give them in init's order: plat, mapping, system_ext, product, vendor, odm
    Sepolicy {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Follow the rules of this Android release: its SDK version, for example 34 or 36.1
        /// (default: the newest one)
        #[arg(long)]
        sdk: Option<tgzx_sepolicy::Sdk>,
    },
    /// Show the verified boot data of a vbmeta image, or of a partition image with an AVB footer
    AvbInfo { file: PathBuf },
    /// Check signed vbmeta images, and the partition images they describe: signature, digest,
    /// hash tree and FEC data. Give images as NAME=FILE; a name starting with vbmeta is a
    /// vbmeta image
    AvbVerify {
        #[arg(required = true, value_name = "NAME=FILE")]
        images: Vec<String>,
    },
    /// Sign a flashable zip in place for the recovery's signature check (replaces the
    /// signature it has)
    ZipSign {
        zip: PathBuf,
        /// Key file, or `testkey` (default: $TGZX_OTA_KEY, else your own key, else testkey)
        #[arg(long, value_name = "KEY")]
        ota_key: Option<String>,
    },
    /// Check the signature of a flashable zip the way a recovery does
    ZipVerify {
        zip: PathBuf,
        /// Certificate (.x509.pem) the recovery trusts (default: the one inside the signature,
        /// which only shows that the zip is unchanged)
        #[arg(long)]
        cert: Option<PathBuf>,
    },
    /// Extract partitions from a raw or sparse super image
    Lpunpack {
        super_img: PathBuf,
        outdir: PathBuf,
        /// Only this partition (repeatable)
        #[arg(long = "partition")]
        partitions: Vec<String>,
    },
    /// Build a super image (flags follow AOSP lpmake)
    Lpmake(LpmakeArgs),
    /// Android sparse image to raw
    Simg2img { input: PathBuf, output: PathBuf },
    /// Raw image to Android sparse
    Img2simg { input: PathBuf, output: PathBuf },
    /// Convert a filesystem image between ext4 and EROFS
    Convert {
        input: PathBuf,
        output: PathBuf,
        #[arg(long, value_enum)]
        to: FsKind,
        /// ext4 output size in bytes (default: content + 10 %, rounded up to 1 MiB)
        #[arg(long)]
        size: Option<u64>,
        /// EROFS output without compression
        #[arg(long)]
        no_compress: bool,
    },
    /// List a directory of a filesystem image
    Ls {
        image: PathBuf,
        path: Option<String>,
        /// Recursive
        #[arg(short = 'R')]
        recursive: bool,
    },
    /// Write a file of a filesystem image to stdout
    Cat { image: PathBuf, path: String },
    /// Unpack a raw ext4 or EROFS image into a new workspace directory (files + meta.db)
    Unpack { image: PathBuf, dir: PathBuf },
    /// Build an ext4 or EROFS image from a workspace directory
    Repack {
        dir: PathBuf,
        output: PathBuf,
        #[arg(long, value_enum)]
        to: FsKind,
        /// ext4 output size in bytes (default: content + 10 %, rounded up to 1 MiB)
        #[arg(long)]
        size: Option<u64>,
        /// EROFS output without compression
        #[arg(long)]
        no_compress: bool,
    },
}

#[derive(Args)]
pub struct LpmakeArgs {
    #[arg(long)]
    device_size: u64,
    #[arg(long)]
    metadata_size: u32,
    #[arg(long)]
    metadata_slots: u32,
    #[arg(long)]
    sparse: bool,
    #[arg(long)]
    virtual_ab: bool,
    /// NAME:MAX_SIZE (0 = unlimited), repeatable
    #[arg(long = "group")]
    groups: Vec<String>,
    /// NAME:readonly|none:SIZE[:GROUP], repeatable
    #[arg(long = "partition")]
    partitions: Vec<String>,
    /// NAME=PATH, repeatable
    #[arg(long = "image")]
    images: Vec<String>,
    /// Block device name recorded in the metadata (super_b for a slot's own super)
    #[arg(long, default_value = "super")]
    super_name: String,
    #[arg(long)]
    output: PathBuf,
}

#[derive(Clone, Copy, ValueEnum, PartialEq)]
pub enum FsKind {
    Ext4,
    Erofs,
}

pub fn run(cmd: UtilsCommand, json_out: bool) -> Result<()> {
    match cmd {
        UtilsCommand::Info { file } => info(&file, json_out),
        UtilsCommand::Extract { file, outdir, partitions } => extract(&file, &outdir, &partitions, json_out),
        UtilsCommand::Sepolicy { files, sdk } => sepolicy(&files, sdk, json_out),
        UtilsCommand::AvbInfo { file } => avb_info(&file, json_out),
        UtilsCommand::AvbVerify { images } => avb_verify(&images, json_out),
        UtilsCommand::ZipSign { zip, ota_key } => {
            let k = crate::key::ota_key(ota_key)?.ok_or_else(|| anyhow!("no key: `none` signs nothing"))?;
            tgzx_sign::signers::ota::sign(&zip, &k).map_err(|e| anyhow!("{}: {e}", zip.display()))?;
            if !json_out {
                println!("{}: signed with key {}", zip.display(), k.name());
                return Ok(());
            }
            done(json_out, json!({ "zip": zip, "key": k.name() }))
        }
        UtilsCommand::ZipVerify { zip, cert } => {
            let pem = cert.map(|c| std::fs::read_to_string(&c).map_err(|e| anyhow!("{}: {e}", c.display()))).transpose()?;
            let s = tgzx_sign::signers::ota::verify(&zip, pem.as_deref()).map_err(|e| anyhow!("{}: {e}", zip.display()))?;
            if !json_out {
                println!("{}: signature is right, key {}, {}", zip.display(), s.key, s.hash.name());
                return Ok(());
            }
            done(json_out, json!({ "zip": zip, "key": s.key, "testkey": s.testkey, "hash": s.hash.name() }))
        }
        UtilsCommand::Lpunpack { super_img, outdir, partitions } => lpunpack(&super_img, &outdir, &partitions, json_out),
        UtilsCommand::Lpmake(a) => lpmake(a, json_out),
        UtilsCommand::Simg2img { input, output } => {
            tgzx_fs::sparse::unsparse(&input, &output)?;
            done(json_out, json!({ "output": output }))
        }
        UtilsCommand::Img2simg { input, output } => {
            tgzx_fs::simg::img2simg(&input, &output, 4096)?;
            done(json_out, json!({ "output": output }))
        }
        UtilsCommand::Convert { input, output, to, size, no_compress } => {
            convert(&input, &output, to, size, !no_compress, json_out)
        }
        UtilsCommand::Ls { image, path, recursive } => ls(&image, path.as_deref().unwrap_or(""), recursive, json_out),
        UtilsCommand::Cat { image, path } => cat(&image, &path),
        UtilsCommand::Unpack { image, dir } => {
            let mut ws = tgzx_workspace::Workspace::create(&dir)?;
            let label = image.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let st = tgzx_workspace::extract_image(&image, &mut ws, &label)?;
            if !json_out {
                println!("{}: {} files, {} dirs, {} links, {} bytes", dir.display(), st.files, st.dirs, st.links, st.bytes);
            }
            done(json_out, json!({ "dir": dir, "files": st.files, "dirs": st.dirs, "links": st.links, "special": st.special, "bytes": st.bytes }))
        }
        UtilsCommand::Repack { dir, output, to, size, no_compress } => {
            let mut ws = tgzx_workspace::Workspace::open(&dir)?;
            match to {
                FsKind::Ext4 => {
                    tgzx_workspace::build_ext4(&mut ws, &output, size).context("building the ext4 image (pass a larger --size?)")?;
                }
                FsKind::Erofs => tgzx_workspace::build_erofs(&mut ws, &output, !no_compress)?,
            }
            done(json_out, json!({ "output": output }))
        }
    }
}

fn done(json_out: bool, v: Value) -> Result<()> {
    if json_out {
        println!("{v}");
    }
    Ok(())
}

// ── type detection ──────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Super,
    Ext4,
    Erofs,
    Payload,
    /// A zip without a payload.bin.
    Zip,
    Sin,
    Kdz,
    Dz,
    Unknown,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Super => "super",
            Kind::Ext4 => "ext4",
            Kind::Erofs => "erofs",
            Kind::Payload => "payload",
            Kind::Zip => "zip",
            Kind::Sin => "sin",
            Kind::Kdz => "kdz",
            Kind::Dz => "dz",
            Kind::Unknown => "unknown",
        }
    }
}

fn detect(view: &mut RawView) -> Kind {
    let mut h = vec![0u8; 8192.min(view.len() as usize)];
    if view.read_at(0, &mut h).is_err() {
        return Kind::Unknown;
    }
    let u32_at = |o: usize| h.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    let u16_at = |o: usize| h.get(o..o + 2).map(|b| u16::from_le_bytes(b.try_into().unwrap()));
    if h.starts_with(b"CrAU") {
        Kind::Payload
    } else if u32_at(4096) == Some(tgzx_fs::lp::types::LP_METADATA_GEOMETRY_MAGIC) {
        Kind::Super
    } else if u32_at(1024) == Some(0xE0F5_E1E2) {
        Kind::Erofs
    } else if u16_at(1024 + 0x38) == Some(0xEF53) {
        Kind::Ext4
    } else {
        Kind::Unknown
    }
}

/// A firmware container, told by the first bytes of the file (`None`: look at it as an image).
fn container(file: &Path) -> Result<Option<Kind>> {
    use std::io::Read;
    let mut head = [0u8; 8];
    let mut f = std::fs::File::open(file).with_context(|| format!("open {}", file.display()))?;
    let mut n = 0;
    while n < head.len() {
        match f.read(&mut head[n..])? {
            0 => break,
            k => n += k,
        }
    }
    let head = &head[..n];
    Ok(if tgzx_fs::kdz::is_kdz(head) {
        Some(Kind::Kdz)
    } else if tgzx_fs::kdz::is_dz(head) {
        Some(Kind::Dz)
    } else if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        Some(Kind::Zip)
    } else if tgzx_fs::sin::is_sin(file) {
        Some(Kind::Sin)
    } else {
        None
    })
}

fn open_payload(file: &Path, base: u64) -> Result<tgzx_fs::payload::PayloadReader> {
    tgzx_fs::payload::PayloadReader::open_at(file, base).map_err(|e| anyhow!("{}: {e}", file.display()))
}

fn payload_info(p: &tgzx_fs::payload::PayloadReader, v: &mut Value) {
    v["block_size"] = json!(p.block_size());
    v["partitions"] = p.partition_names().iter().map(|n| json!({ "name": n, "size": p.partition_size(n).unwrap_or(0) })).collect();
    if !p.skipped_fields.is_empty() {
        // a vendor's own data under AOSP field numbers; nothing extraction needs
        v["skipped_manifest_fields"] = json!(p.skipped_fields);
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn container_info(file: &Path, kind: Kind, v: &mut Value) -> Result<Kind> {
    match kind {
        Kind::Zip => {
            let Some(off) = tgzx_pipeline::firmware::payload_in_zip(file)? else {
                v["files"] = json!(tgzx_pipeline::firmware::members(file)?.len());
                return Ok(Kind::Zip);
            };
            payload_info(&open_payload(file, off)?, v);
            v["container"] = json!("zip");
            v["payload_offset"] = json!(off);
            return Ok(Kind::Payload);
        }
        Kind::Sin => {
            let i = tgzx_fs::sin::info(file)?;
            v["image"] = json!(i.name);
            v["container"] = json!(if i.gzip { "tar.gz" } else { "tar" });
            v["image_size"] = json!(i.image_size);
            if let Some(b) = i.block_size {
                v["block_size"] = json!(b);
            }
            v["signed"] = json!(i.signed);
            if let Some(n) = &i.note {
                v["note"] = json!(n);
            }
            v["partitions"] = json!([{ "name": i.name, "size": i.image_size }]);
            v["parts"] = i
                .parts
                .iter()
                .map(|p| json!({ "name": p.name, "size": p.size, "sparse": p.sparse, "sha256": p.sha256.map(|h| hex(&h)) }))
                .collect();
        }
        Kind::Kdz | Kind::Dz => {
            let d = tgzx_fs::kdz::DzFile::open(file)?;
            if let Some(k) = &d.kdz {
                v["kdz_header"] = json!(format!("size {}, magic {:#010x}", k.header_size, k.magic));
                v["files"] = k.entries.iter().map(|e| json!({ "name": e.name, "size": e.size, "offset": e.offset })).collect();
            }
            v["format"] = json!(format!("{}.{}", d.major, d.minor));
            v["device"] = json!(d.device);
            v["version"] = json!(d.version);
            v["android"] = json!(d.android_version);
            v["build_type"] = json!(d.build_type);
            if let Some(t) = &d.build_time {
                v["build_time"] = json!(t);
            }
            v["block_size"] = json!(d.block_size);
            v["chunks"] = json!(d.chunks.len());
            v["partitions"] = d
                .partitions
                .iter()
                .map(|p| {
                    json!({
                        "name": p.name,
                        "size": p.size,
                        "lun": p.lun,
                        "start": p.start,
                        "chunks": p.chunks.len(),
                        "data_size": p.data_size,
                        "gpt_name": p.gpt_name,
                    })
                })
                .collect();
        }
        _ => {}
    }
    Ok(kind)
}

fn print_info(kind: Kind, sparse: bool, v: &Value) {
    use std::fmt::Write as _;
    let mut o = String::new();
    let _ = writeln!(o, "type: {}{}", kind.name(), if sparse { " (sparse)" } else { "" });
    let _ = writeln!(o, "size: {}", v["size"]);
    const KEYS: [&str; 20] = [
        "container", "kdz_header", "format", "device", "version", "android", "build_type", "build_time", "image", "image_size", "signed",
        "block_size", "chunks", "super_name", "slots", "metadata_size", "entries", "file_bytes", "skipped_manifest_fields", "note",
    ];
    for key in KEYS {
        match &v[key] {
            Value::Null => {}
            Value::String(s) => {
                let _ = writeln!(o, "{key}: {s}");
            }
            x => {
                let _ = writeln!(o, "{key}: {x}");
            }
        }
    }
    if let Some(n) = v["files"].as_u64() {
        let _ = writeln!(o, "files: {n}");
    }
    if let Some(files) = v["files"].as_array() {
        let _ = writeln!(o, "files:");
        for f in files {
            let _ = writeln!(o, "  {:<24} {:>14}", f["name"].as_str().unwrap_or(""), f["size"]);
        }
    }
    if let Some(parts) = v["partitions"].as_array() {
        let _ = writeln!(o, "partitions:");
        for p in parts {
            let detail = match (p["group"].as_str(), p["lun"].as_u64()) {
                (Some(g), _) => g.to_string(),
                (None, Some(lun)) => format!("lun{lun}, {} chunks, {} bytes of data", p["chunks"], p["data_size"]),
                _ => String::new(),
            };
            let _ = writeln!(o, "  {:<24} {:>14}  {}", p["name"].as_str().unwrap_or(""), p["size"], detail);
        }
    }
    if let Some(parts) = v["parts"].as_array() {
        let _ = writeln!(o, "parts:");
        for p in parts {
            let _ = writeln!(o, 
                "  {:<24} {:>14}  {}",
                p["name"].as_str().unwrap_or(""),
                p["size"],
                if p["sparse"] == true { "sparse" } else { "raw" }
            );
        }
    }
    // a closed pipe (`| head`) is not an error
    let _ = std::io::stdout().lock().write_all(o.as_bytes());
}

/// An opened raw filesystem image.
enum Fs {
    Ext4(Ext4Image),
    Erofs(ErofsImage),
}

impl Fs {
    fn open(path: &Path) -> Result<Self> {
        let mut view = RawView::open(path).with_context(|| format!("open {}", path.display()))?;
        let sparse = matches!(view, RawView::Sparse(_));
        let kind = detect(&mut view);
        if sparse && matches!(kind, Kind::Ext4 | Kind::Erofs) {
            bail!("{} is a sparse image; convert it with `tgzx utils simg2img` first", path.display());
        }
        Ok(match kind {
            Kind::Ext4 => Fs::Ext4(Ext4Image::open(path)?),
            Kind::Erofs => Fs::Erofs(ErofsImage::open(path)?),
            k => bail!("{} is not an ext4 or EROFS image (detected: {})", path.display(), k.name()),
        })
    }

    fn tree(&self) -> Result<FileNode> {
        Ok(match self {
            Fs::Ext4(i) => i.build_tree()?,
            Fs::Erofs(i) => i.build_tree()?,
        })
    }

    fn source(&self) -> &dyn FileSource {
        match self {
            Fs::Ext4(i) => i,
            Fs::Erofs(i) => i,
        }
    }
}

// ── info ────────────────────────────────────────────────────────────────────

fn count(n: &FileNode) -> (u64, u64) {
    // (entries below root, bytes of regular files)
    let mut e = 0;
    let mut b = 0;
    for c in &n.children {
        e += 1;
        if c.mode & 0o170000 == 0o100000 {
            b += c.size;
        }
        let (ce, cb) = count(c);
        e += ce;
        b += cb;
    }
    (e, b)
}

fn info(file: &Path, json_out: bool) -> Result<()> {
    if let Some(kind) = container(file)? {
        let mut v = json!({ "type": "", "sparse": false, "size": std::fs::metadata(file)?.len() });
        let kind = container_info(file, kind, &mut v)?;
        v["type"] = json!(kind.name());
        if json_out {
            println!("{v}");
        } else {
            print_info(kind, false, &v);
        }
        return Ok(());
    }
    let mut view = RawView::open(file).with_context(|| format!("open {}", file.display()))?;
    let sparse = matches!(view, RawView::Sparse(_));
    let kind = detect(&mut view);
    let mut v = json!({ "type": kind.name(), "sparse": sparse, "size": view.len() });

    match kind {
        Kind::Super => {
            let meta = tgzx_fs::lp::parser::read_metadata(&mut view)?;
            let parts: Vec<Value> = meta
                .partitions
                .iter()
                .map(|p| {
                    json!({
                        "name": p.name,
                        "size": meta.partition_size(&p.name).unwrap_or(0),
                        "group": meta.groups.get(p.group_index as usize).map(|g| g.name.clone()).unwrap_or_default(),
                        "readonly": p.is_readonly(),
                    })
                })
                .collect();
            v["super_name"] = json!(meta.block_devices.first().map(|b| b.partition_name.clone()).unwrap_or_default());
            v["slots"] = json!(meta.geometry.metadata_slot_count);
            v["metadata_size"] = json!(meta.geometry.metadata_max_size);
            v["groups"] = meta.groups.iter().map(|g| json!({ "name": g.name, "max_size": g.maximum_size })).collect();
            v["partitions"] = Value::Array(parts);
        }
        Kind::Ext4 | Kind::Erofs if !sparse => {
            let fs = Fs::open(file)?;
            let (entries, bytes) = count(&fs.tree()?);
            v["entries"] = json!(entries);
            v["file_bytes"] = json!(bytes);
            match &fs {
                Fs::Ext4(i) => {
                    let sb = &i.superblock;
                    v["block_size"] = json!(sb.block_size);
                    v["features"] = json!({
                        "compat": format!("{:#x}", sb.feature_compat),
                        "incompat": format!("{:#x}", sb.feature_incompat),
                        "ro_compat": format!("{:#x}", sb.feature_ro_compat),
                    });
                }
                Fs::Erofs(i) => {
                    let sb = &i.superblock;
                    v["block_size"] = json!(sb.block_size);
                    v["features"] = json!({
                        "compat": format!("{:#x}", sb.feature_compat),
                        "incompat": format!("{:#x}", sb.feature_incompat),
                    });
                }
            }
        }
        Kind::Payload => {
            payload_info(&open_payload(file, 0)?, &mut v);
        }
        _ => {}
    }

    if json_out {
        println!("{v}");
        return Ok(());
    }
    print_info(kind, sparse, &v);
    Ok(())
}

// ── firmware containers ─────────────────────────────────────────────────────

/// `only` when given, else `all`; every name must be in `all`.
fn pick(all: Vec<String>, only: &[String], what: &str) -> Result<Vec<String>> {
    if only.is_empty() {
        return Ok(all);
    }
    for n in only {
        if !all.contains(n) {
            bail!("{what} has no partition {n} (it has: {})", all.join(", "));
        }
    }
    Ok(only.to_vec())
}

fn extract(file: &Path, outdir: &Path, only: &[String], json_out: bool) -> Result<()> {
    let img = |n: &str| outdir.join(format!("{n}.img"));
    let what = file.display().to_string();
    let payload = |base: u64| -> Result<Vec<String>> {
        let mut r = open_payload(file, base)?;
        if r.is_delta() {
            bail!("{what}: incremental payload; a full OTA is needed");
        }
        let names = pick(r.partition_names().iter().map(|n| n.to_string()).collect(), only, &what)?;
        for n in &names {
            tgzx_fs::lp::check_partition_name(n)?;
            let tmp = outdir.join(format!("{n}.img.part"));
            r.extract_partition(n, &tmp, None, |_| {}).map_err(|e| {
                let _ = std::fs::remove_file(&tmp);
                anyhow!("{n} from {what}: {e}")
            })?;
            std::fs::rename(&tmp, img(n))?;
        }
        Ok(names)
    };
    let names = match container(file)? {
        Some(Kind::Kdz | Kind::Dz) => {
            let d = tgzx_fs::kdz::DzFile::open(file)?;
            let names = pick(d.partitions.iter().map(|p| p.name.clone()).collect(), only, &what)?;
            std::fs::create_dir_all(outdir)?;
            for n in &names {
                d.extract_partition(n, &img(n))?;
            }
            names
        }
        Some(Kind::Sin) => {
            let name = tgzx_fs::sin::info(file)?.name;
            let names = pick(vec![name], only, &what)?;
            std::fs::create_dir_all(outdir)?;
            tgzx_fs::sin::extract(file, &img(&names[0]))?;
            names
        }
        Some(_) => match tgzx_pipeline::firmware::payload_in_zip(file)? {
            Some(off) => payload(off)?,
            None => bail!("{what}: no payload.bin in this zip"),
        },
        None => {
            let mut view = RawView::open(file).with_context(|| format!("open {what}"))?;
            match detect(&mut view) {
                Kind::Payload => payload(0)?,
                Kind::Super => return lpunpack(file, outdir, only, json_out),
                k => bail!("{what}: not a firmware file to take partitions out of (detected: {})", k.name()),
            }
        }
    };
    if !json_out {
        for n in &names {
            println!("{}", img(n).display());
        }
    }
    done(json_out, json!({ "partitions": names }))
}

// ── lp ──────────────────────────────────────────────────────────────────────

fn avb_info(file: &Path, json_out: bool) -> Result<()> {
    use tgzx_sign::signers::avb::{footer, Descriptor, VbMeta};
    let ft = footer(file).map_err(|e| anyhow!(e))?;
    let mut f = std::fs::File::open(file).with_context(|| file.display().to_string())?;
    let (at, len) = ft.map_or((0, 1 << 20), |f| (f.vbmeta_offset, f.vbmeta_size.min(1 << 20)));
    let mut data = Vec::new();
    std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(at))?;
    std::io::Read::read_to_end(&mut std::io::Read::take(f, len), &mut data)?;
    let v = VbMeta::parse(&data).map_err(|e| anyhow!("{}: {e}", file.display()))?;
    let state = match VbMeta::verify(&data) {
        _ if v.algorithm == 0 => "not signed".to_string(),
        Ok(_) => "signature ok".into(),
        Err(e) => e,
    };
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let key = |k: &[u8]| if k.is_empty() { "none".into() } else { tgzx_pipeline::avb::fingerprint(k) };
    let lines: Vec<(String, String, String)> = v
        .descriptors
        .iter()
        .map(|d| match d {
            Descriptor::Property { key, value } => ("property".into(), key.clone(), String::from_utf8_lossy(value).into_owned()),
            Descriptor::Hashtree(h) => ("hashtree".into(), h.partition.clone(), format!("{} bytes, root {}, FEC {} bytes", h.image_size, hex(&h.root), h.fec_size)),
            Descriptor::Hash(h) => ("hash".into(), h.partition.clone(), format!("{} bytes, digest {}", h.image_size, hex(&h.digest))),
            Descriptor::Cmdline { flags, text } => ("cmdline".into(), flags.to_string(), text.clone()),
            Descriptor::Chain(c) => ("chain".into(), c.partition.clone(), format!("rollback location {}, key {}", c.rollback_location, key(&c.public_key))),
            Descriptor::Other { tag, data } => ("unknown".into(), tag.to_string(), format!("{} bytes", data.len())),
        })
        .collect();
    if json_out {
        let d: Vec<_> = lines.iter().map(|(k, n, t)| json!({ "kind": k, "name": n, "value": t })).collect();
        println!("{}", json!({ "state": state, "algorithm": v.algorithm, "key": key(&v.public_key), "flags": v.flags, "rollback_index": v.rollback_index, "rollback_location": v.rollback_location, "release": v.release, "descriptors": d }));
        return Ok(());
    }
    println!("{state}, algorithm {}, key {}, made by {}", v.algorithm, key(&v.public_key), v.release);
    println!("flags {}, rollback index {} at {}", v.flags, v.rollback_index, v.rollback_location);
    lines.iter().for_each(|(k, n, t)| println!("{k:9} {n}: {t}"));
    Ok(())
}

fn avb_verify(images: &[String], json_out: bool) -> Result<()> {
    let mut all = std::collections::BTreeMap::new();
    for i in images {
        let (n, f) = i.split_once('=').ok_or_else(|| anyhow!("{i}: expected NAME=FILE"))?;
        all.insert(n.to_string(), PathBuf::from(f));
    }
    let vbmeta: Vec<_> = all.iter().filter(|(n, _)| n.starts_with("vbmeta")).map(|(n, f)| (n.clone(), f.clone())).collect();
    if vbmeta.is_empty() {
        bail!("no vbmeta image given (vbmeta=FILE)");
    }
    let (done, open) = tgzx_pipeline::avb::verify(&vbmeta, &all)?;
    if json_out {
        println!("{}", json!({ "ok": true, "checked": done, "not_checked": open }));
    } else {
        println!("ok: {}", done.join(", "));
        if !open.is_empty() {
            println!("not given, not checked: {}", open.join(", "));
        }
    }
    Ok(())
}

fn sepolicy(files: &[PathBuf], sdk: Option<tgzx_sepolicy::Sdk>, json_out: bool) -> Result<()> {
    let mut texts = Vec::new();
    for f in files {
        texts.push(String::from_utf8_lossy(&std::fs::read(f).with_context(|| f.display().to_string())?).into_owned());
    }
    let src: Vec<_> = files.iter().zip(&texts).map(|(f, text)| tgzx_sepolicy::Source { name: f.display().to_string(), text }).collect();
    let r = tgzx_sepolicy::check(&src, sdk.unwrap_or(tgzx_sepolicy::Sdk::NEWEST));
    let list = |v: &[tgzx_sepolicy::Problem]| v.iter().map(|p| p.to_string()).collect::<Vec<_>>();
    if json_out {
        println!("{}", json!({ "ok": r.ok(), "types": r.types, "attributes": r.attributes, "rules": r.rules, "errors": list(&r.errors), "unsupported": list(&r.unsupported) }));
    } else {
        list(&r.errors).iter().for_each(|e| println!("{e}"));
        list(&r.unsupported).iter().for_each(|e| println!("not checked: {e}"));
        println!("{} types, {} attributes, {} allow rules", r.types, r.attributes, r.rules);
    }
    if !r.errors.is_empty() {
        bail!("the policy has {} errors", r.errors.len());
    }
    Ok(())
}

fn lpunpack(sup: &Path, outdir: &Path, only: &[String], json_out: bool) -> Result<()> {
    let names = if only.is_empty() {
        tgzx_fs::lp::lpunpack(sup, outdir)?
    } else {
        std::fs::create_dir_all(outdir)?;
        for n in only {
            tgzx_fs::lp::check_partition_name(n)?;
            tgzx_fs::lp::lpunpack_partition(sup, n, &outdir.join(format!("{n}.img")))?;
        }
        only.to_vec()
    };
    if !json_out {
        for n in &names {
            println!("{}", outdir.join(format!("{n}.img")).display());
        }
    }
    done(json_out, json!({ "partitions": names }))
}

fn lpmake(a: LpmakeArgs, json_out: bool) -> Result<()> {
    let groups = a
        .groups
        .iter()
        .map(|g| {
            let (name, max) = g.split_once(':').ok_or_else(|| anyhow!("--group {g}: expected NAME:MAX_SIZE"))?;
            Ok(LpGroup { name: name.into(), max_size: max.parse().with_context(|| format!("--group {g}"))? })
        })
        .collect::<Result<Vec<_>>>()?;
    let partitions = a
        .partitions
        .iter()
        .map(|p| {
            let f: Vec<&str> = p.split(':').collect();
            if !(3..=4).contains(&f.len()) {
                bail!("--partition {p}: expected NAME:readonly|none:SIZE[:GROUP]");
            }
            let readonly = match f[1] {
                "readonly" => true,
                "none" => false,
                x => bail!("--partition {p}: unknown attribute '{x}'"),
            };
            Ok(LpPartition {
                name: f[0].into(),
                readonly,
                size: f[2].parse().with_context(|| format!("--partition {p}"))?,
                group: f.get(3).unwrap_or(&"default").to_string(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let images = a
        .images
        .iter()
        .map(|i| {
            let (n, p) = i.split_once('=').ok_or_else(|| anyhow!("--image {i}: expected NAME=PATH"))?;
            Ok((n.to_string(), PathBuf::from(p)))
        })
        .collect::<Result<HashMap<_, _>>>()?;
    let args = LpMakeArgs {
        device_size: a.device_size,
        metadata_size: a.metadata_size,
        metadata_slots: a.metadata_slots,
        sparse: a.sparse,
        virtual_ab: a.virtual_ab,
        groups,
        partitions,
        images,
        super_name: a.super_name,
    };
    tgzx_fs::lp::lpmake(&args, &a.output)?;
    done(json_out, json!({ "output": a.output }))
}

// ── filesystems ─────────────────────────────────────────────────────────────

fn find<'a>(root: &'a FileNode, path: &str) -> Result<&'a FileNode> {
    let mut cur = root;
    for part in path.split('/').filter(|p| !p.is_empty()) {
        cur = cur
            .children
            .iter()
            .find(|c| c.name == part)
            .ok_or_else(|| anyhow!("{path}: no such file or directory"))?;
    }
    Ok(cur)
}

fn mode_string(mode: u16) -> String {
    let t = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o100000 => '-',
        0o020000 => 'c',
        0o060000 => 'b',
        0o010000 => 'p',
        0o140000 => 's',
        _ => '?',
    };
    let mut s = String::from(t);
    for shift in [6, 3, 0] {
        let b = (mode >> shift) & 7;
        s.push(if b & 4 != 0 { 'r' } else { '-' });
        s.push(if b & 2 != 0 { 'w' } else { '-' });
        s.push(if b & 1 != 0 { 'x' } else { '-' });
    }
    s
}

fn ls(image: &Path, path: &str, recursive: bool, json_out: bool) -> Result<()> {
    let fs = Fs::open(image)?;
    let tree = fs.tree()?;
    let start = find(&tree, path)?;
    let base = path.trim_matches('/').to_string();
    let mut rows = Vec::new();
    fn walk(n: &FileNode, prefix: &str, recursive: bool, rows: &mut Vec<Value>) {
        for c in &n.children {
            let p = if prefix.is_empty() { c.name.clone() } else { format!("{prefix}/{}", c.name) };
            rows.push(json!({
                "path": p,
                "mode": c.mode,
                "uid": c.uid,
                "gid": c.gid,
                "size": c.size,
                "selinux": c.selinux,
                "target": c.symlink_target,
            }));
            if recursive {
                walk(c, &p, recursive, rows);
            }
        }
    }
    walk(start, &base, recursive, &mut rows);
    if json_out {
        println!("{}", Value::Array(rows));
        return Ok(());
    }
    let out = std::io::stdout();
    let mut out = out.lock();
    for r in rows {
        let mut line = format!(
            "{} {:>5} {:>5} {:>12} {} {}",
            mode_string(r["mode"].as_u64().unwrap_or(0) as u16),
            r["uid"],
            r["gid"],
            r["size"],
            r["selinux"].as_str().unwrap_or("-"),
            r["path"].as_str().unwrap_or("")
        );
        if let Some(t) = r["target"].as_str() {
            line.push_str(&format!(" -> {t}"));
        }
        if writeln!(out, "{line}").is_err() {
            break; // closed pipe
        }
    }
    Ok(())
}

fn cat(image: &Path, path: &str) -> Result<()> {
    let fs = Fs::open(image)?;
    let tree = fs.tree()?;
    let n = find(&tree, path)?;
    if n.mode & 0o170000 != 0o100000 {
        bail!("{path}: not a regular file");
    }
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::with_capacity(1 << 20, stdout.lock());
    fs.source().read_to(n.id, &mut out)?;
    out.flush()?;
    Ok(())
}

fn convert(input: &Path, output: &Path, to: FsKind, size: Option<u64>, compress: bool, json_out: bool) -> Result<()> {
    let fs = Fs::open(input)?;
    let tree = fs.tree()?;
    match to {
        FsKind::Erofs => {
            let mut b = ErofsBuilder::new();
            b.compress = compress;
            b.build(&tree, fs.source(), output)?;
        }
        FsKind::Ext4 => {
            tgzx_fs::ext4::build::build_image(&tree, fs.source(), output, size)
                .context("building the ext4 image (pass a larger --size?)")?;
        }
    }
    done(json_out, json!({ "output": output }))
}
