//! Whole-workspace clone and `cp -fa SRC/. DST` between workspaces.

use std::path::Path;

use crate::{check_rel, parent_rel, Kind, Workspace, WsError, WsResult};

/// Files at least this large whose head holds a NUL byte (binary content) are shared between
/// workspaces with a hard link instead of copied. Text files are always copied: scripts
/// append to them through shell redirections, which cannot be made to copy first.
pub const LINK_MIN: u64 = 64 * 1024;

fn set_readonly(p: &Path, ro: bool) -> std::io::Result<()> {
    let mut perm = std::fs::metadata(p)?.permissions();
    if perm.readonly() == ro {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perm.set_mode(if ro { 0o444 } else { 0o644 });
    }
    #[cfg(not(unix))]
    perm.set_readonly(ro);
    std::fs::set_permissions(p, perm)
}

fn is_binary(p: &Path) -> std::io::Result<bool> {
    use std::io::Read;
    let mut head = [0u8; 4096];
    let mut f = std::fs::File::open(p)?;
    let mut n = 0;
    while n < head.len() {
        match f.read(&mut head[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(head[..n].contains(&0))
}

/// Host file `from` at `to`, replacing what is there. A large binary file is shared (hard
/// link) and marked read-only on the host, so a write in place fails instead of changing
/// the other workspace; [`unshare`] or [`release`] comes before such a write. Anything
/// else, and any file the host cannot link, is copied. Host modes of workspace files carry
/// no meaning (meta.db has the mode), so the read-only bit is free to use.
pub(crate) fn link_or_copy(from: &Path, to: &Path) -> std::io::Result<()> {
    release(to)?;
    if let Some(s) = crate::lazy::stub(from)? {
        return crate::lazy::write_stub(to, &s.image, s.id, s.size);
    }
    if std::fs::metadata(from)?.len() >= LINK_MIN && is_binary(from)? {
        let was_ro = std::fs::metadata(from)?.permissions().readonly();
        if set_readonly(from, true).is_ok() {
            if std::fs::hard_link(from, to).is_ok() {
                return Ok(());
            }
            if !was_ro {
                set_readonly(from, false)?;
            }
        }
    }
    std::fs::copy(from, to)?;
    set_readonly(to, false)
}

/// `std::fs::copy` for a workspace file: never writes through a shared `to`, and the copy
/// is private and writable even when `from` is a shared (read-only) file.
pub fn copy_private(from: &Path, to: &Path) -> std::io::Result<()> {
    release(to)?;
    if let Some(s) = crate::lazy::stub(from)? {
        // a lazy file stays lazy: its copy names the same content in the image
        return crate::lazy::write_stub(to, &s.image, s.id, s.size);
    }
    std::fs::copy(from, to)?;
    set_readonly(to, false)
}

fn shared(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && m.permissions().readonly())
}

/// Before changing host file `p` in place: gives it content of its own when it is shared
/// with another workspace. A private or missing file is left alone.
pub fn unshare(p: &Path) -> std::io::Result<()> {
    if !shared(p) {
        return Ok(());
    }
    if crate::lazy::stub(p)?.is_some() {
        return crate::lazy::readable(p);
    }
    let mut name = std::ffi::OsString::from(".tgzx-unshare.");
    name.push(p.file_name().unwrap_or_default());
    let tmp = p.with_file_name(name);
    std::fs::copy(p, &tmp)?;
    set_readonly(&tmp, false)?;
    #[cfg(not(unix))]
    std::fs::remove_file(p)?;
    std::fs::rename(&tmp, p)
}

/// Before creating a new file at host path `p`: removes a file shared with another
/// workspace, so the new content never lands in the shared one. A private or missing file
/// is left alone.
pub fn release(p: &Path) -> std::io::Result<()> {
    if shared(p) {
        std::fs::remove_file(p)?;
    }
    Ok(())
}

fn copy_dir(from: &Path, to: &Path) -> WsResult<()> {
    std::fs::create_dir_all(to)?;
    for ent in std::fs::read_dir(from)? {
        let ent = ent?;
        let (f, t) = (ent.path(), to.join(ent.file_name()));
        if ent.file_type()?.is_dir() {
            copy_dir(&f, &t)?;
        } else {
            link_or_copy(&f, &t)?;
        }
    }
    Ok(())
}

fn remove_host(p: &Path) -> WsResult<()> {
    let r = match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(p),
        Ok(_) => std::fs::remove_file(p),
        Err(_) => Ok(()),
    };
    Ok(r?)
}

impl Workspace {
    /// Copies this workspace (tree/ and meta.db) to a new workspace at `dst`.
    pub fn clone_to(&self, dst: &Path) -> WsResult<Workspace> {
        let db = dst.join("meta.db");
        if db.exists() {
            return Err(WsError::BadPath(format!("{} already exists", db.display())));
        }
        std::fs::create_dir_all(dst)?;
        self.conn.execute("VACUUM INTO ?1", [db.to_string_lossy()])?;
        copy_dir(&self.tree, &dst.join("tree"))?;
        Workspace::open(dst)
    }

    /// Removes `rel` and everything below it, from meta.db and the host; returns the number
    /// of entries removed (0 when absent). The root cannot be removed.
    pub fn delete_tree(&mut self, rel: &str) -> WsResult<u64> {
        check_rel(rel)?;
        if rel.is_empty() {
            return Err(WsError::BadPath("cannot delete the workspace root".into()));
        }
        let n = self.remove_tree(rel)?;
        remove_host(&self.host_path(rel)?)?;
        Ok(n)
    }
}

/// `cp -fa SRC/. DST`: every entry at and below `src_rel` in `src` (metadata, xattrs,
/// content, placeholders) lands at and below `dst_rel` in `dst`, replacing what is there.
/// `dst_rel` itself takes the metadata of `src_rel`. An existing entry of another kind
/// (directory vs non-directory) is removed first. The parent of `dst_rel` must exist.
/// Returns the number of entries copied.
pub fn copy_into(dst: &mut Workspace, dst_rel: &str, src: &Workspace, src_rel: &str) -> WsResult<u64> {
    check_rel(dst_rel)?;
    if let Some(p) = parent_rel(dst_rel) {
        if dst.get(p)?.is_none_or(|e| e.kind != Kind::Dir) {
            return Err(WsError::BadPath(format!("{dst_rel}: parent directory missing")));
        }
    }
    let entries = src.subtree(src_rel)?;
    if entries.is_empty() {
        return Err(WsError::BadPath(format!("{src_rel}: not in the source workspace")));
    }
    let mut out = Vec::with_capacity(entries.len());
    for mut e in entries {
        let suffix = e.path[src_rel.len()..].trim_start_matches('/');
        let path = match (dst_rel.is_empty(), suffix.is_empty()) {
            (true, _) => suffix.to_string(),
            (false, true) => dst_rel.to_string(),
            (false, false) => format!("{dst_rel}/{suffix}"),
        };
        let from = src.host_path(&e.path)?;
        if let Some(old) = dst.get(&path)? {
            if (old.kind == Kind::Dir) != (e.kind == Kind::Dir) && !path.is_empty() {
                dst.delete_tree(&path)?;
            }
        }
        let to = dst.host_path(&path)?;
        match e.kind {
            Kind::Dir => std::fs::create_dir_all(&to)?,
            Kind::File => link_or_copy(&from, &to)?,
            _ => {
                release(&to)?;
                std::fs::write(&to, b"")?;
            }
        }
        e.path = path;
        out.push(e);
    }
    let b = dst.begin()?;
    for e in &out {
        b.put(e)?;
    }
    b.commit()?;
    Ok(out.len() as u64)
}
