//! Workspace -> FileNode tree + FileSource -> ext4 / EROFS image.

use std::collections::HashMap;
use std::path::Path;

use rusqlite::params;
use tgzx_fs::erofs::builder::ErofsBuilder;
use tgzx_fs::{FileNode, FileSource, FsError, FsResult};

use crate::{db, Kind, Workspace, WsResult};

fn type_bits(k: Kind) -> u16 {
    match k {
        Kind::File => 0o100000,
        Kind::Dir => 0o040000,
        Kind::Symlink => 0o120000,
        Kind::CharDev => 0o020000,
        Kind::BlockDev => 0o060000,
        Kind::Fifo => 0o010000,
        Kind::Socket => 0o140000,
    }
}

impl Workspace {
    /// The workspace as a `FileNode` tree; `FileNode::id` is the entry's rowid in
    /// meta.db (what the `FileSource` impl takes). Sizes come from the host files.
    pub fn file_tree(&self) -> WsResult<FileNode> {
        let mut st = self.conn.prepare(&format!("SELECT rowid, {} FROM entries ORDER BY path", db::COLS))?;
        let rows = st.query_map([], |r| {
            let id: i64 = r.get(0)?;
            let path: String = r.get(1)?;
            let kind = Kind::from_i64(r.get(2)?);
            Ok((id, path, kind, r.get::<_, u16>(3)?, r.get::<_, u32>(4)?, r.get::<_, u32>(5)?, r.get::<_, u32>(6)?, r.get::<_, Option<String>>(7)?, r.get::<_, u32>(10)?))
        })?;
        // Nodes in path order: a parent always sorts before its children.
        let mut nodes: Vec<FileNode> = Vec::new();
        let mut parent_of: Vec<Option<usize>> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        for r in rows {
            let (id, path, kind, mode, uid, gid, mtime, target, mtime_nsec) = r?;
            let size = match kind {
                Kind::File => crate::lazy::content_len(&self.host_path(&path)?)?,
                Kind::Symlink => target.as_deref().map_or(0, |t| t.len() as u64),
                _ => 0,
            };
            let (parent, name) = match path.rfind('/') {
                Some(i) => (Some(&path[..i]), path[i + 1..].to_string()),
                None if path.is_empty() => (None, String::new()),
                None => (Some(""), path.clone()),
            };
            let pidx = match parent {
                Some(p) => Some(*index.get(p).ok_or_else(|| {
                    crate::WsError::BadPath(format!("{path}: parent directory has no entry"))
                })?),
                None => None,
            };
            let selinux = self.selinux(&path)?;
            index.insert(path.clone(), nodes.len());
            parent_of.push(pidx);
            nodes.push(FileNode {
                id: id as u64,
                name,
                path: format!("/{path}"),
                mode: type_bits(kind) | (mode & 0o7777),
                size,
                uid,
                gid,
                mtime,
                mtime_nsec,
                nlink: 1,
                selinux,
                symlink_target: target,
                children: Vec::new(),
                depth: 0,
            });
        }
        if nodes.first().map(|n| n.path.as_str()) != Some("/") {
            return Err(crate::WsError::BadPath("workspace has no root entry".into()));
        }
        // Attach children bottom-up (reverse path order keeps each child list sorted).
        for i in (1..nodes.len()).rev() {
            let n = std::mem::replace(&mut nodes[i], placeholder());
            let p = parent_of[i].expect("non-root has a parent");
            if nodes[p].mode & 0o170000 != 0o040000 {
                return Err(crate::WsError::BadPath(format!("{} is below a non-directory", n.path)));
            }
            nodes[p].children.push(n);
        }
        let mut root = nodes.swap_remove(0);
        fix(&mut root, 0);
        Ok(root)
    }

    fn path_of(&self, id: u64) -> FsResult<String> {
        self.conn
            .prepare_cached("SELECT path FROM entries WHERE rowid = ?1")
            .and_then(|mut s| s.query_row(params![id as i64], |r| r.get(0)))
            .map_err(|e| FsError::InvalidFormat(format!("workspace entry {id}: {e}")))
    }
}

fn placeholder() -> FileNode {
    FileNode {
        id: 0, name: String::new(), path: String::new(), mode: 0, size: 0, uid: 0, gid: 0, mtime: 0,
        mtime_nsec: 0, nlink: 0, selinux: None, symlink_target: None, children: Vec::new(), depth: 0,
    }
}

fn fix(n: &mut FileNode, depth: u32) {
    n.depth = depth;
    n.children.reverse();
    for c in &mut n.children {
        fix(c, depth + 1);
    }
}

impl FileSource for Workspace {
    fn size(&self, id: u64) -> FsResult<u64> {
        let p = self.path_of(id)?;
        Ok(crate::lazy::content_len(&self.host_path(&p).map_err(|e| FsError::InvalidFormat(e.to_string()))?)?)
    }

    fn read_to(&self, id: u64, out: &mut dyn std::io::Write) -> FsResult<u64> {
        let p = self.path_of(id)?;
        let host = self.host_path(&p).map_err(|e| FsError::InvalidFormat(e.to_string()))?;
        if let Some(s) = crate::lazy::stub(&host)? {
            return Ok(crate::lazy::stub_read_to(&s, out)?);
        }
        let mut f = std::fs::File::open(host)?;
        Ok(std::io::copy(&mut f, out)?)
    }

    fn xattrs(&self, id: u64) -> FsResult<HashMap<String, Vec<u8>>> {
        let p = self.path_of(id)?;
        let x = db::xattrs(&self.conn, &p).map_err(|e| FsError::InvalidFormat(e.to_string()))?;
        Ok(x.into_iter().collect())
    }
}

/// Builds an ext4 image of the workspace (size defaults to what fits), reconciling first.
pub fn build_ext4(ws: &mut Workspace, out: &Path, size: Option<u64>) -> WsResult<u64> {
    ws.reconcile()?;
    let tree = ws.file_tree()?;
    Ok(tgzx_fs::ext4::build::build_image(&tree, ws, out, size)?)
}

/// Builds an EROFS image of the workspace (LZ4 when `compress`), reconciling first.
pub fn build_erofs(ws: &mut Workspace, out: &Path, compress: bool) -> WsResult<()> {
    ws.reconcile()?;
    let tree = ws.file_tree()?;
    let mut b = ErofsBuilder::new();
    b.compress = compress;
    b.build(&tree, ws, out)?;
    Ok(())
}
