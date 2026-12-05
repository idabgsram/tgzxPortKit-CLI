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
use tgzx_fs::ext4::creator::Ext4Creator;
use tgzx_fs::ext4::Ext4Image;
use tgzx_fs::lp::{LpGroup, LpMakeArgs, LpPartition};
use tgzx_fs::backing::{ensure_free_space, PendingOutput};
use tgzx_fs::sparse::RawView;
use tgzx_fs::{FileNode, FileSource};

#[derive(Subcommand)]
pub enum UtilsCommand {
    /// Show what an image is (LP super, ext4, EROFS, payload; raw or sparse)
    Info { file: PathBuf },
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
    Unknown,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Super => "super",
            Kind::Ext4 => "ext4",
            Kind::Erofs => "erofs",
            Kind::Payload => "payload",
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
            let p = tgzx_fs::payload::PayloadReader::open(file).map_err(|e| anyhow!("{e:?}"))?;
            v["block_size"] = json!(p.block_size());
            v["partitions"] = p
                .partition_names()
                .iter()
                .map(|n| json!({ "name": n, "size": p.partition_size(n).unwrap_or(0) }))
                .collect();
        }
        _ => {}
    }

    if json_out {
        println!("{v}");
        return Ok(());
    }
    println!("type: {}{}", kind.name(), if sparse { " (sparse)" } else { "" });
    println!("size: {}", v["size"]);
    for key in ["block_size", "slots", "metadata_size", "entries", "file_bytes"] {
        if !v[key].is_null() {
            println!("{key}: {}", v[key]);
        }
    }
    if let Some(parts) = v["partitions"].as_array() {
        println!("partitions:");
        for p in parts {
            println!(
                "  {:<24} {:>14}  {}",
                p["name"].as_str().unwrap_or(""),
                p["size"],
                p["group"].as_str().unwrap_or("")
            );
        }
    }
    Ok(())
}

// ── lp ──────────────────────────────────────────────────────────────────────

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

/// ext4 size for `tree`: block-rounded content + directories + inode tables, + 10 %,
/// rounded up to 1 MiB.
fn ext4_size_for(tree: &FileNode) -> u64 {
    fn walk(n: &FileNode, acc: &mut (u64, u64)) {
        acc.1 += 1;
        match n.mode & 0o170000 {
            0o100000 => acc.0 += n.size.div_ceil(4096) * 4096,
            0o040000 => {
                let names: u64 = n.children.iter().map(|c| 8 + c.name.len() as u64 + 4).sum();
                acc.0 += (names + 24).div_ceil(4096).max(1) * 4096;
            }
            0o120000 if n.symlink_target.as_deref().map_or(0, str::len) >= 60 => acc.0 += 4096,
            _ => {}
        }
        for c in &n.children {
            walk(c, acc);
        }
    }
    let mut acc = (0u64, 0u64);
    walk(tree, &mut acc);
    let (data, nodes) = acc;
    let inodes = (nodes + 10) * 12 / 10 * 256;
    let raw = data + inodes + (data / (128 << 20) + 1) * 3 * 4096 + (4 << 20);
    (raw + raw / 10).div_ceil(1 << 20) * (1 << 20)
}

fn count_nodes(n: &FileNode) -> u64 {
    1 + n.children.iter().map(count_nodes).sum::<u64>()
}

/// Bytes the ext4 image will allocate: file data in 4 KiB blocks, one block per node
/// for directories, symlinks and xattrs, plus 64 MiB for metadata.
fn ext4_data_bytes(node: &FileNode) -> u64 {
    let own = if node.mode & 0o170000 == 0o100000 { node.size.div_ceil(4096) * 4096 } else { 0 } + 4096;
    own + node.children.iter().map(ext4_data_bytes).sum::<u64>() + if node.depth == 0 { 64 << 20 } else { 0 }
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
            let size = size.unwrap_or_else(|| ext4_size_for(&tree));
            let files = u32::try_from(count_nodes(&tree)).context("too many files")?;
            // The image is written through a mapping, where a full disk would kill the
            // process: check the space for the data first, and build under a temporary
            // name so the output path only ever holds a finished image.
            let pending = PendingOutput::new(output)?;
            let dir = pending.path().parent().map(Path::to_path_buf).unwrap_or_default();
            ensure_free_space(&dir, ext4_data_bytes(&tree))?;
            let mut c = Ext4Creator::create_in_file(pending.path(), size, files)?;
            c.copy_tree_from(&tree, 2, fs.source())
                .and_then(|_| c.finish_file())
                .with_context(|| format!("ext4 image of {size} bytes; pass a larger --size?"))?;
            pending.commit(output)?;
        }
    }
    done(json_out, json!({ "output": output }))
}
