//! Whole-workspace clone and `cp -fa SRC/. DST` between workspaces.

use std::path::Path;

use crate::{check_rel, parent_rel, Kind, Workspace, WsError, WsResult};

fn copy_dir(from: &Path, to: &Path) -> WsResult<()> {
    std::fs::create_dir_all(to)?;
    for ent in std::fs::read_dir(from)? {
        let ent = ent?;
        let (f, t) = (ent.path(), to.join(ent.file_name()));
        if ent.file_type()?.is_dir() {
            copy_dir(&f, &t)?;
        } else {
            std::fs::copy(&f, &t)?;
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
            Kind::File => {
                std::fs::copy(&from, &to)?;
            }
            _ => std::fs::write(&to, b"")?,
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
