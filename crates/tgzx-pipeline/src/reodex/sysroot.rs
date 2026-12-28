//! A host directory laid out like the device's root (`/system`, `/system_ext`, `/apex/...`)
//! made of hard links to the build workspaces: dex2oat runs under qemu with this directory
//! as its root (`qemu -L`), so device paths in its arguments resolve to the ROM's files.
//! Symlinks of the workspaces (only stored in meta.db) become real symlinks here, with
//! absolute targets turned into relative ones that stay inside the sysroot. Windows lets only
//! administrators make symlinks: there they stay in [`Sysroot::links`] and are followed here.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use tgzx_fs::erofs::ErofsImage;
use tgzx_fs::ext4::Ext4Image;
use tgzx_fs::{FileNode, FileSource};
use tgzx_workspace::{Kind, Workspace};

use crate::{io, PError, PResult};

/// Where a workspace is mounted in a sysroot.
#[derive(Debug, Clone)]
pub struct Mount {
    /// Device path of the mount point (`/`, `/system`, `/system_ext`, ...).
    pub dev: String,
    /// Workspace dir (holding `tree/` and `meta.db`).
    pub ws: PathBuf,
}

#[derive(Debug, Clone)]
pub struct Sysroot {
    pub root: PathBuf,
    pub mounts: Vec<Mount>,
    /// Device path of each symlink that is not on disk (Windows) -> its target.
    links: BTreeMap<String, String>,
}

/// `rel` relative to `from` (both below the same root; `rel` given as root-relative).
fn relative_to(from_dir: &Path, root: &Path, target_rel: &str) -> PathBuf {
    let from = from_dir.strip_prefix(root).unwrap_or(from_dir);
    let depth = from.components().filter(|c| matches!(c, Component::Normal(_))).count();
    let mut p = PathBuf::new();
    for _ in 0..depth {
        p.push("..");
    }
    for c in target_rel.split('/').filter(|c| !c.is_empty()) {
        p.push(c);
    }
    if p.as_os_str().is_empty() {
        p.push(".");
    }
    p
}

#[cfg(unix)]
fn symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::windows::fs::symlink_file(target, link)
}

fn remove_any(p: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(p),
        Ok(_) => std::fs::remove_file(p),
        Err(_) => Ok(()),
    }
}

/// A symlink at `link` (inside `root`) to device path or relative `target`.
pub fn link_in_root(root: &Path, link: &Path, target: &str) -> PResult<()> {
    let t = if let Some(abs) = target.strip_prefix('/') {
        relative_to(link.parent().unwrap_or(root), root, abs)
    } else {
        PathBuf::from(target)
    };
    io(link, remove_any(link))?;
    io(link, symlink(&t, link))
}

/// Hard link `from` at `to`, copying when the file system refuses.
pub fn link_or_copy(from: &Path, to: &Path) -> PResult<()> {
    io(to, remove_any(to))?;
    if std::fs::hard_link(from, to).is_err() {
        io(to, std::fs::copy(from, to))?;
    }
    Ok(())
}

impl Sysroot {
    pub fn new(root: &Path) -> PResult<Self> {
        if root.exists() {
            io(root, std::fs::remove_dir_all(root))?;
        }
        io(root, std::fs::create_dir_all(root))?;
        let root = io(root, tgzx_sh::paths::canonicalize(root))?;
        Ok(Sysroot { root, mounts: Vec::new(), links: BTreeMap::new() })
    }

    /// Host path to read a device path at.
    pub fn host(&self, dev: &str) -> PathBuf {
        if self.links.is_empty() {
            self.host_itself(dev)
        } else {
            self.host_itself(&self.follow(dev))
        }
    }

    /// `dev` with the symlinks of `links` followed.
    fn follow(&self, dev: &str) -> String {
        let split = |p: &str| p.split('/').rev().filter(|c| !c.is_empty() && *c != ".").map(String::from).collect::<Vec<_>>();
        let mut todo = split(dev);
        let mut out = String::new();
        let mut left = 40; // like the kernel's limit
        while let Some(c) = todo.pop() {
            let parent = out.len();
            if c == ".." {
                out.truncate(out.rfind('/').unwrap_or(0));
                continue;
            }
            out.push('/');
            out.push_str(&c);
            if let Some(t) = self.links.get(&out) {
                if left == 0 {
                    return dev.to_string();
                }
                left -= 1;
                out.truncate(if t.starts_with('/') { 0 } else { parent });
                todo.extend(split(t));
            }
        }
        if out.is_empty() {
            out.push('/');
        }
        out
    }

    /// Names in a device directory, sorted.
    pub fn list(&self, dev: &str) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.host(dev))
            .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default();
        if !self.links.is_empty() {
            let dir = format!("{}/", self.follow(dev).trim_end_matches('/'));
            v.extend(self.links.keys().filter_map(|k| k.strip_prefix(&dir)).filter(|n| !n.contains('/')).map(String::from));
        }
        v.sort();
        v
    }

    /// Host path of the device path itself (a symlink is not followed).
    pub fn host_itself(&self, dev: &str) -> PathBuf {
        let mut p = self.root.clone();
        for c in dev.split('/').filter(|c| !c.is_empty()) {
            p.push(c);
        }
        p
    }

    /// Whether a device path exists (symlinks followed).
    pub fn exists(&self, dev: &str) -> bool {
        self.host(dev).exists()
    }

    pub fn is_file(&self, dev: &str) -> bool {
        self.host(dev).is_file()
    }

    /// Device path with every symlink resolved; a missing tail is kept as given.
    pub fn canonical(&self, dev: &str) -> String {
        if !self.links.is_empty() {
            return self.follow(dev);
        }
        let mut parts: Vec<&str> = dev.split('/').filter(|c| !c.is_empty()).collect();
        let mut tail: Vec<&str> = Vec::new();
        while !parts.is_empty() {
            let h = self.host(&parts.join("/"));
            if let Ok(c) = tgzx_sh::paths::canonicalize(&h) {
                if let Ok(rel) = c.strip_prefix(&self.root) {
                    let mut s = String::from("/");
                    s.push_str(&rel.to_string_lossy().replace('\\', "/"));
                    for t in tail.iter().rev() {
                        if !s.ends_with('/') {
                            s.push('/');
                        }
                        s.push_str(t);
                    }
                    return s;
                }
            }
            tail.push(parts.pop().unwrap());
        }
        let mut s = String::new();
        for t in tail.iter().rev() {
            s.push('/');
            s.push_str(t);
        }
        if s.is_empty() {
            s.push('/');
        }
        s
    }

    /// The workspace holding canonical device path `dev` and its path inside it.
    pub fn locate(&self, dev: &str) -> Option<(&Mount, String)> {
        let mut best: Option<(&Mount, String)> = None;
        for m in &self.mounts {
            let rel = if m.dev == "/" {
                Some(dev.trim_start_matches('/').to_string())
            } else if dev == m.dev {
                Some(String::new())
            } else {
                dev.strip_prefix(&format!("{}/", m.dev)).map(String::from)
            };
            if let Some(rel) = rel {
                if best.as_ref().is_none_or(|(b, _)| b.dev.len() < m.dev.len()) {
                    best = Some((m, rel));
                }
            }
        }
        best
    }

    /// Lays out workspace `ws` at device path `at` (`/` for a system-as-root tree). What is
    /// already at `at` is replaced unless it is a directory (a mount point).
    pub fn add_workspace(&mut self, ws_dir: &Path, at: &str) -> PResult<usize> {
        let ws = Workspace::open(ws_dir)?;
        let dest = self.host_itself(at);
        self.links.remove(at);
        if std::fs::symlink_metadata(&dest).is_ok_and(|m| !m.is_dir()) {
            io(&dest, std::fs::remove_file(&dest))?;
        }
        io(&dest, std::fs::create_dir_all(&dest))?;
        let mut n = 0;
        for e in ws.subtree("")? {
            if e.path.is_empty() {
                continue;
            }
            let host = dest.join(&e.path);
            match e.kind {
                Kind::Dir => {
                    if std::fs::symlink_metadata(&host).is_ok_and(|m| !m.is_dir()) {
                        io(&host, std::fs::remove_file(&host))?;
                    }
                    io(&host, std::fs::create_dir_all(&host))?;
                }
                Kind::File => {
                    link_or_copy(&ws.host_path(&e.path)?, &host)?;
                    n += 1;
                }
                Kind::Symlink => {
                    if let Some(t) = &e.target {
                        if cfg!(windows) {
                            self.links.insert(format!("{}/{}", at.trim_end_matches('/'), e.path), t.clone());
                        } else {
                            link_in_root(&self.root, &host, t)?;
                        }
                    }
                }
                _ => {}
            }
        }
        self.mounts.push(Mount { dev: if at.is_empty() { "/".into() } else { at.to_string() }, ws: ws_dir.to_path_buf() });
        Ok(n)
    }
}

/// Name of an APEX from its manifest (`apex_manifest.pb`, or the JSON one of Android 10).
fn manifest_name(pb: Option<&[u8]>, json: Option<&[u8]>) -> Option<String> {
    if let Some(b) = pb {
        // field 1 (name), wire type 2: tag 0x0a, varint length, bytes
        let mut i = 0;
        while i < b.len() {
            let tag = b[i];
            i += 1;
            let mut len = 0usize;
            let mut shift = 0;
            if tag & 7 == 2 || tag & 7 == 0 {
                loop {
                    let x = *b.get(i)?;
                    i += 1;
                    len |= ((x & 0x7f) as usize) << shift;
                    shift += 7;
                    if x & 0x80 == 0 {
                        break;
                    }
                }
            } else {
                return None;
            }
            if tag & 7 == 0 {
                continue;
            }
            if tag == 0x0a {
                return Some(String::from_utf8_lossy(b.get(i..i + len)?).into_owned());
            }
            i += len;
        }
    }
    if let Some(j) = json {
        let s = String::from_utf8_lossy(j);
        let k = s.find("\"name\"")?;
        let rest = &s[k + 6..];
        let q1 = rest.find('"')? + 1;
        let q2 = rest[q1..].find('"')? + q1;
        return Some(rest[q1..q2].to_string());
    }
    None
}

fn zip_member(z: &mut zip::ZipArchive<std::fs::File>, name: &str) -> Option<Vec<u8>> {
    let mut f = z.by_name(name).ok()?;
    let mut v = Vec::new();
    f.read_to_end(&mut v).ok()?;
    Some(v)
}

fn open_zip(p: &Path) -> PResult<zip::ZipArchive<std::fs::File>> {
    let f = io(p, std::fs::File::open(p))?;
    zip::ZipArchive::new(f).map_err(|e| PError::Input(format!("{}: {e}", p.display())))
}

/// Name of an `.apex` / `.capex` file.
pub fn apex_name(p: &Path) -> PResult<Option<String>> {
    let mut z = open_zip(p)?;
    let pb = zip_member(&mut z, "apex_manifest.pb");
    let json = zip_member(&mut z, "apex_manifest.json");
    Ok(manifest_name(pb.as_deref(), json.as_deref()))
}

fn copy_member(z: &mut zip::ZipArchive<std::fs::File>, name: &str, to: &Path) -> PResult<bool> {
    let Ok(mut f) = z.by_name(name) else { return Ok(false) };
    let mut out = io(to, std::fs::File::create(to))?;
    io(to, std::io::copy(&mut f, &mut out))?;
    Ok(true)
}

fn write_node(n: &FileNode, src: &dyn FileSource, dir: &Path, root: &Path) -> PResult<()> {
    for c in &n.children {
        if c.name.is_empty() || c.name == "." || c.name == ".." || c.name.contains('/') {
            continue;
        }
        let host = dir.join(&c.name);
        match c.mode & 0o170000 {
            0o040000 => {
                io(&host, std::fs::create_dir_all(&host))?;
                write_node(c, src, &host, root)?;
            }
            0o100000 => {
                let mut f = io(&host, std::fs::File::create(&host))?;
                src.read_to(c.id, &mut f)?;
                drop(f);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    io(&host, std::fs::set_permissions(&host, std::fs::Permissions::from_mode((c.mode & 0o777) as u32 | 0o600)))?;
                }
            }
            0o120000 => {
                if let Some(t) = &c.symlink_target {
                    link_in_root(root, &host, t)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Unpacks the payload of an `.apex` (or the APEX inside a `.capex`) to `dest`; `scratch`
/// holds the payload image while it is read.
pub fn extract_apex(apex: &Path, dest: &Path, root: &Path, scratch: &Path) -> PResult<()> {
    io(scratch, std::fs::create_dir_all(scratch))?;
    let mut z = open_zip(apex)?;
    let inner = scratch.join("original_apex");
    if copy_member(&mut z, "original_apex", &inner)? {
        let r = extract_apex(&inner, dest, root, &scratch.join("inner"));
        let _ = std::fs::remove_file(&inner);
        return r;
    }
    let img = scratch.join("apex_payload.img");
    if !copy_member(&mut z, "apex_payload.img", &img)? {
        return Err(PError::Input(format!("{}: no apex_payload.img", apex.display())));
    }
    io(dest, std::fs::create_dir_all(dest))?;
    let mut magic = [0u8; 4];
    let mut f = io(&img, std::fs::File::open(&img))?;
    let is_erofs = f.seek(SeekFrom::Start(1024)).is_ok() && f.read_exact(&mut magic).is_ok() && u32::from_le_bytes(magic) == 0xE0F5_E1E2;
    drop(f);
    let r = if is_erofs {
        let i = ErofsImage::open(&img)?;
        let t = i.build_tree()?;
        write_node(&t, &i, dest, root)
    } else {
        let i = Ext4Image::open(&img)?;
        let t = i.build_tree()?;
        write_node(&t, &i, dest, root)
    };
    let _ = std::fs::remove_file(&img);
    r
}

/// APEX containers of a sysroot: name -> device path of the `.apex`/`.capex` file or of a
/// flattened APEX dir.
pub fn find_apexes(s: &Sysroot) -> PResult<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for dir in ["/system/apex", "/system_ext/apex", "/product/apex", "/vendor/apex"] {
        let host = s.host(dir);
        let Ok(rd) = std::fs::read_dir(&host) else { continue };
        let mut items: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        items.sort_by_key(|e| e.file_name());
        for e in items {
            let name = e.file_name().to_string_lossy().into_owned();
            let dev = format!("{dir}/{name}");
            let p = e.path();
            if p.is_dir() {
                out.entry(name).or_insert(dev);
            } else if name.ends_with(".apex") || name.ends_with(".capex") {
                if let Ok(Some(n)) = apex_name(&p) {
                    out.entry(n).or_insert(dev);
                }
            }
        }
    }
    Ok(out)
}

/// Mounts APEX `name` (from [`find_apexes`]) at `/apex/<name>`.
pub fn mount_apex(s: &Sysroot, name: &str, container: &str, scratch: &Path) -> PResult<()> {
    let at = s.host(&format!("/apex/{name}"));
    if at.exists() {
        return Ok(());
    }
    io(&at, std::fs::create_dir_all(at.parent().unwrap()))?;
    let host = s.host(container);
    if host.is_dir() {
        return link_in_root(&s.root, &at, container);
    }
    extract_apex(&host, &at, &s.root, &scratch.join(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_links() {
        let root = Path::new("/r");
        assert_eq!(relative_to(Path::new("/r/system/bin"), root, "apex/com.android.runtime/bin/linker64"), PathBuf::from("../../apex/com.android.runtime/bin/linker64"));
        assert_eq!(relative_to(Path::new("/r"), root, "system/etc"), PathBuf::from("system/etc"));
    }

    #[test]
    fn manifest_names() {
        let mut pb = vec![0x0a, 15];
        pb.extend_from_slice(b"com.android.art");
        pb.extend_from_slice(&[0x10, 0x96, 0x01]);
        assert_eq!(manifest_name(Some(&pb), None).as_deref(), Some("com.android.art"));
        // version first, then name
        let mut pb2 = vec![0x10, 0x01, 0x0a, 3];
        pb2.extend_from_slice(b"abc");
        assert_eq!(manifest_name(Some(&pb2), None).as_deref(), Some("abc"));
        let json = br#"{"name": "com.android.runtime", "version": 1}"#;
        assert_eq!(manifest_name(None, Some(json)).as_deref(), Some("com.android.runtime"));
    }

    #[test]
    fn sysroot_from_workspaces() {
        let t = tempfile::tempdir().unwrap();
        let sys = t.path().join("system_build");
        let mut ws = Workspace::create(&sys).unwrap();
        let e = |p: &str, k: Kind, target: Option<&str>| {
            let mut e = ws_entry(p, k);
            e.target = target.map(String::from);
            e
        };
        for (p, k, tg) in [
            ("system", Kind::Dir, None),
            ("system/framework", Kind::Dir, None),
            ("system/framework/arm64", Kind::Dir, None),
            ("system/framework/boot.vdex", Kind::File, None),
            ("system/framework/arm64/boot.vdex", Kind::Symlink, Some("../boot.vdex")),
            ("system/bin", Kind::Dir, None),
            ("system/bin/linker64", Kind::Symlink, Some("/apex/com.android.runtime/bin/linker64")),
            ("system_ext", Kind::Symlink, Some("/system/system_ext")),
        ] {
            ws.put(&e(p, k, tg)).unwrap();
        }
        std::fs::create_dir_all(ws.host_path("system/framework/arm64").unwrap()).unwrap();
        std::fs::write(ws.host_path("system/framework/boot.vdex").unwrap(), b"vdex").unwrap();
        drop(ws);
        let ext = t.path().join("system_ext_build");
        let mut w2 = Workspace::create(&ext).unwrap();
        w2.put(&ws_entry("framework", Kind::Dir)).unwrap();
        w2.put(&ws_entry("framework/x.jar", Kind::File)).unwrap();
        std::fs::create_dir_all(w2.host_path("framework").unwrap()).unwrap();
        std::fs::write(w2.host_path("framework/x.jar").unwrap(), b"jar").unwrap();
        drop(w2);

        let mut s = Sysroot::new(&t.path().join("root")).unwrap();
        s.add_workspace(&sys, "/").unwrap();
        s.add_workspace(&ext, "/system_ext").unwrap();
        assert_eq!(std::fs::read(s.host("/system/framework/arm64/boot.vdex")).unwrap(), b"vdex");
        assert_eq!(s.canonical("/system/framework/arm64/boot.vdex"), "/system/framework/boot.vdex");
        assert_eq!(s.canonical("/system/framework/oat/arm64/new.odex"), "/system/framework/oat/arm64/new.odex");
        assert!(s.is_file("/system_ext/framework/x.jar"), "the partition replaces the root symlink");
        // a dangling link to an APEX not mounted yet still points inside the sysroot
        #[cfg(unix)]
        {
            let l = std::fs::read_link(s.host("/system/bin/linker64")).unwrap();
            assert_eq!(l, PathBuf::from("../../apex/com.android.runtime/bin/linker64"));
        }
        #[cfg(windows)]
        assert_eq!(s.canonical("/system/bin/linker64"), "/apex/com.android.runtime/bin/linker64");
        assert_eq!(s.list("/system/framework/arm64"), ["boot.vdex"]);
        let (m, rel) = s.locate("/system_ext/framework/x.jar").unwrap();
        assert_eq!((m.dev.as_str(), rel.as_str()), ("/system_ext", "framework/x.jar"));
        let (m, rel) = s.locate("/system/framework/boot.vdex").unwrap();
        assert_eq!((m.dev.as_str(), rel.as_str()), ("/", "system/framework/boot.vdex"));
    }

    pub(crate) fn ws_entry(p: &str, k: Kind) -> tgzx_workspace::Entry {
        tgzx_workspace::Entry {
            path: p.into(),
            kind: k,
            mode: if k == Kind::Dir { 0o755 } else { 0o644 },
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
            target: None,
            rdev: 0,
            xattrs: Default::default(),
            source: None,
        }
    }
}
