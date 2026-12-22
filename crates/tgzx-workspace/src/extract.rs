//! Image (ext4 or EROFS, raw) -> workspace, one file at a time.

use std::collections::{BTreeMap, HashMap};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use tgzx_fs::erofs::ErofsImage;
use tgzx_fs::ext4::Ext4Image;
use tgzx_fs::{FileNode, FileSource};

use crate::{Entry, Kind, Workspace, WsError, WsResult};

/// What an extraction wrote.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExtractStats {
    pub files: u64,
    pub dirs: u64,
    pub links: u64,
    pub special: u64,
    pub bytes: u64,
}

const BATCH: usize = 10_000;

/// Extracts a raw ext4 or EROFS image into `ws`, checking first that the host
/// filesystem can hold every name.
pub fn extract_image(image: &Path, ws: &mut Workspace, source_label: &str) -> WsResult<ExtractStats> {
    let ci = host_is_case_insensitive(ws.tree())?;
    extract_image_checked(image, ws, source_label, ci, cfg!(windows))
}

/// [`extract_image`] with the host's name rules given explicitly.
pub fn extract_image_checked(
    image: &Path,
    ws: &mut Workspace,
    source_label: &str,
    case_insensitive: bool,
    windows_names: bool,
) -> WsResult<ExtractStats> {
    checked(image, ws, source_label, case_insensitive, windows_names, None)
}

/// [`extract_image`], leaving large binary files in `image` as lazy files (see the `lazy`
/// module): `image` must stay where it is for as long as the workspace is used.
pub fn extract_image_lazy(image: &Path, ws: &mut Workspace, source_label: &str) -> WsResult<ExtractStats> {
    let ci = host_is_case_insensitive(ws.tree())?;
    let abs = std::path::absolute(image)?;
    checked(image, ws, source_label, ci, cfg!(windows), Some(&abs))
}

/// The image at `image` as a content source (file ids are those of its tree).
pub(crate) fn open_source(image: &Path) -> WsResult<std::rc::Rc<dyn FileSource>> {
    Ok(match detect(image)? {
        Fs::Ext4 => std::rc::Rc::new(Ext4Image::open(image)?),
        Fs::Erofs => std::rc::Rc::new(ErofsImage::open(image)?),
    })
}

fn checked(
    image: &Path,
    ws: &mut Workspace,
    source_label: &str,
    case_insensitive: bool,
    windows_names: bool,
    lazy: Option<&Path>,
) -> WsResult<ExtractStats> {
    let check = |root: &FileNode| {
        let p = host_name_problems(root, case_insensitive, windows_names);
        if p.is_empty() { Ok(()) } else { Err(WsError::Collision(p)) }
    };
    match detect(image)? {
        Fs::Ext4 => {
            let img = Ext4Image::open(image)?;
            let root = img.build_tree()?;
            check(&root)?;
            tree_into(&root, &img, ws, source_label, lazy)
        }
        Fs::Erofs => {
            let img = ErofsImage::open(image)?;
            let root = img.build_tree()?;
            check(&root)?;
            tree_into(&root, &img, ws, source_label, lazy)
        }
    }
}

enum Fs {
    Ext4,
    Erofs,
}

fn detect(image: &Path) -> WsResult<Fs> {
    let mut f = std::fs::File::open(image)?;
    let mut b = [0u8; 4];
    f.read_exact(&mut b)?;
    if u32::from_le_bytes(b) == tgzx_fs::sparse::SPARSE_MAGIC {
        return Err(tgzx_fs::FsError::InvalidFormat(
            "Android sparse image detected. Convert to raw first (tgzx utils simg2img).".into(),
        )
        .into());
    }
    f.seek(SeekFrom::Start(1024))?;
    f.read_exact(&mut b)?;
    if u32::from_le_bytes(b) == 0xE0F5_E1E2 {
        return Ok(Fs::Erofs);
    }
    let mut m = [0u8; 2];
    f.seek(SeekFrom::Start(1024 + 0x38))?;
    f.read_exact(&mut m)?;
    if u16::from_le_bytes(m) == 0xEF53 {
        return Ok(Fs::Ext4);
    }
    Err(tgzx_fs::FsError::InvalidFormat(format!("{}: neither ext4 nor EROFS", image.display())).into())
}

/// Whether the filesystem holding `dir` folds case (probe file).
pub fn host_is_case_insensitive(dir: &Path) -> WsResult<bool> {
    let probe = dir.join(".tgzxCaseProbe");
    std::fs::write(&probe, b"")?;
    let folded = dir.join(".TGZXCASEPROBE").exists();
    std::fs::remove_file(&probe)?;
    Ok(folded)
}

/// Paths (relative, '/'-separated) the host cannot store: names equal to a
/// sibling's when case is folded, and on Windows names with reserved
/// characters, a trailing dot or space, or a reserved device name.
pub fn host_name_problems(root: &FileNode, case_insensitive: bool, windows_names: bool) -> Vec<String> {
    let mut out = Vec::new();
    walk_names(root, "", case_insensitive, windows_names, &mut out);
    out
}

fn walk_names(n: &FileNode, prefix: &str, ci: bool, win: bool, out: &mut Vec<String>) {
    let join = |name: &str| if prefix.is_empty() { name.to_string() } else { format!("{prefix}/{name}") };
    if ci {
        let mut seen: HashMap<String, Vec<&str>> = HashMap::new();
        for c in &n.children {
            seen.entry(c.name.to_lowercase()).or_default().push(&c.name);
        }
        for names in seen.values().filter(|v| v.len() > 1) {
            out.extend(names.iter().map(|s| join(s)));
        }
    }
    for c in &n.children {
        if win && !windows_name_ok(&c.name) {
            out.push(join(&c.name));
        }
        if c.mode & 0o170000 == 0o040000 {
            walk_names(c, &join(&c.name), ci, win, out);
        }
    }
}

fn windows_name_ok(name: &str) -> bool {
    if name.ends_with('.') || name.ends_with(' ') {
        return false;
    }
    if name.chars().any(|c| (c as u32) < 32 || "<>:\"|?*\\".contains(c)) {
        return false;
    }
    let stem = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0');
    !reserved
}

/// Extracts `root` (a tree of `src`) into `ws`.
pub fn extract_tree(root: &FileNode, src: &dyn FileSource, ws: &mut Workspace, source_label: &str) -> WsResult<ExtractStats> {
    tree_into(root, src, ws, source_label, None)
}

fn tree_into(
    root: &FileNode,
    src: &dyn FileSource,
    ws: &mut Workspace,
    source_label: &str,
    lazy: Option<&Path>,
) -> WsResult<ExtractStats> {
    let mut st = ExtractStats::default();
    let mut pending: Vec<Entry> = Vec::with_capacity(BATCH);
    let root_entry = entry_for(root, String::new(), src, source_label)?;
    pending.push(root_entry);
    extract_children(root, "", src, ws, source_label, &mut st, &mut pending, lazy)?;
    flush(ws, &mut pending)?;
    Ok(st)
}

fn flush(ws: &mut Workspace, pending: &mut Vec<Entry>) -> WsResult<()> {
    let b = ws.begin()?;
    for e in pending.drain(..) {
        b.put(&e)?;
    }
    b.commit()
}

fn entry_for(n: &FileNode, path: String, src: &dyn FileSource, label: &str) -> WsResult<Entry> {
    let kind = match n.mode & 0o170000 {
        0o040000 => Kind::Dir,
        0o120000 => Kind::Symlink,
        0o020000 => Kind::CharDev,
        0o060000 => Kind::BlockDev,
        0o010000 => Kind::Fifo,
        0o140000 => Kind::Socket,
        _ => Kind::File,
    };
    let xattrs: BTreeMap<String, Vec<u8>> = src.xattrs(n.id)?.into_iter().collect();
    Ok(Entry {
        path,
        kind,
        mode: n.mode & 0o7777,
        uid: n.uid,
        gid: n.gid,
        mtime: n.mtime,
        mtime_nsec: n.mtime_nsec,
        target: if kind == Kind::Symlink { n.symlink_target.clone() } else { None },
        rdev: 0,
        xattrs,
        source: Some(label.to_string()),
    })
}

fn extract_children(
    dir: &FileNode,
    prefix: &str,
    src: &dyn FileSource,
    ws: &mut Workspace,
    label: &str,
    st: &mut ExtractStats,
    pending: &mut Vec<Entry>,
    lazy: Option<&Path>,
) -> WsResult<()> {
    for c in &dir.children {
        let rel = if prefix.is_empty() { c.name.clone() } else { format!("{prefix}/{}", c.name) };
        let e = entry_for(c, rel.clone(), src, label)?;
        let host = ws.host_path(&rel)?;
        match e.kind {
            Kind::Dir => {
                std::fs::create_dir_all(&host)?;
                st.dirs += 1;
            }
            Kind::File => {
                st.files += 1;
                match lazy {
                    Some(img) if cfg!(unix) && c.size >= crate::LINK_MIN && crate::lazy::head_is_binary(src, c.id) => {
                        crate::lazy::write_stub(&host, img, c.id, c.size)?;
                    }
                    _ => {
                        let mut w = BufWriter::with_capacity(1 << 20, std::fs::File::create(&host)?);
                        st.bytes += src.read_to(c.id, &mut w)?;
                        w.flush()?;
                    }
                }
            }
            Kind::Symlink => {
                std::fs::write(&host, b"")?;
                st.links += 1;
            }
            _ => {
                std::fs::write(&host, b"")?;
                st.special += 1;
            }
        }
        let is_dir = e.kind == Kind::Dir;
        pending.push(e);
        if pending.len() >= BATCH {
            flush(ws, pending)?;
        }
        if is_dir {
            extract_children(c, &rel, src, ws, label, st, pending, lazy)?;
        }
    }
    Ok(())
}
