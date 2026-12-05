//! Partition workspace: the files of one partition as a real directory tree
//! (`tree/`), plus `meta.db` (SQLite) with everything a host filesystem cannot
//! hold portably: owner, mode, extended attributes (SELinux context,
//! capabilities), symlinks and device nodes. Symlinks and special files exist
//! only in `meta.db`, so a workspace works on any host without root.

mod build;
mod db;
mod extract;

pub use build::{build_erofs, build_ext4};

pub use extract::{extract_image, extract_image_checked, extract_tree, host_is_case_insensitive, host_name_problems, ExtractStats};

use rusqlite::{params, Connection};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Type of a workspace entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File = 1,
    Dir = 2,
    Symlink = 3,
    CharDev = 4,
    BlockDev = 5,
    Fifo = 6,
    Socket = 7,
}

impl Kind {
    fn from_i64(v: i64) -> Self {
        match v {
            2 => Kind::Dir,
            3 => Kind::Symlink,
            4 => Kind::CharDev,
            5 => Kind::BlockDev,
            6 => Kind::Fifo,
            7 => Kind::Socket,
            _ => Kind::File,
        }
    }

    /// Whether entries of this kind have a host object in `tree/`.
    pub fn on_host(self) -> bool {
        matches!(self, Kind::File | Kind::Dir)
    }
}

/// One path of the partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Relative, '/'-separated; "" is the partition root.
    pub path: String,
    pub kind: Kind,
    /// Permission bits including suid/sgid/sticky, without type bits.
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u32,
    /// Symlink target.
    pub target: Option<String>,
    pub rdev: u64,
    /// Raw extended attributes (security.selinux, security.capability, ...).
    pub xattrs: BTreeMap<String, Vec<u8>>,
    /// Image or override this entry came from.
    pub source: Option<String>,
}

#[derive(Debug)]
pub enum WsError {
    Io(std::io::Error),
    Db(rusqlite::Error),
    BadPath(String),
    Fs(tgzx_fs::FsError),
    /// Names the host filesystem cannot hold.
    Collision(Vec<String>),
}

impl std::fmt::Display for WsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WsError::Io(e) => write!(f, "I/O error: {e}"),
            WsError::Db(e) => write!(f, "meta.db: {e}"),
            WsError::BadPath(p) => write!(f, "bad workspace path: {p}"),
            WsError::Fs(e) => write!(f, "{e}"),
            WsError::Collision(l) => {
                write!(f, "{} names cannot be stored on this host filesystem: {}", l.len(), l.join(", "))
            }
        }
    }
}

impl std::error::Error for WsError {}

impl From<std::io::Error> for WsError {
    fn from(e: std::io::Error) -> Self {
        WsError::Io(e)
    }
}
impl From<rusqlite::Error> for WsError {
    fn from(e: rusqlite::Error) -> Self {
        WsError::Db(e)
    }
}
impl From<tgzx_fs::FsError> for WsError {
    fn from(e: tgzx_fs::FsError) -> Self {
        WsError::Fs(e)
    }
}

pub type WsResult<T> = Result<T, WsError>;

/// A partition workspace on disk: `<dir>/tree/` and `<dir>/meta.db`.
pub struct Workspace {
    dir: PathBuf,
    tree: PathBuf,
    conn: Connection,
}

/// Checks a relative workspace path: '/'-separated, no empty, "." or ".."
/// components, no backslash, not absolute. "" is the root.
pub fn check_rel(rel: &str) -> WsResult<()> {
    if rel.is_empty() {
        return Ok(());
    }
    let bad = rel.contains('\\')
        || rel.contains('\0')
        || rel.split('/').any(|c| c.is_empty() || c == "." || c == "..");
    if bad {
        return Err(WsError::BadPath(rel.to_string()));
    }
    Ok(())
}

impl Workspace {
    /// Creates `dir` with an empty `tree/` and `meta.db` holding the root entry
    /// (directory, 0755, 0:0). Fails if `dir/meta.db` exists.
    pub fn create(dir: &Path) -> WsResult<Self> {
        let tree = dir.join("tree");
        std::fs::create_dir_all(&tree)?;
        let db = dir.join("meta.db");
        if db.exists() {
            return Err(WsError::BadPath(format!("{} already exists", db.display())));
        }
        let conn = Connection::open(&db)?;
        db::init(&conn)?;
        let mut ws = Self { dir: dir.to_path_buf(), tree, conn };
        ws.put(&Entry {
            path: String::new(),
            kind: Kind::Dir,
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            target: None,
            rdev: 0,
            xattrs: BTreeMap::new(),
            source: None,
        })?;
        Ok(ws)
    }

    /// Opens an existing workspace.
    pub fn open(dir: &Path) -> WsResult<Self> {
        let db = dir.join("meta.db");
        let tree = dir.join("tree");
        if !db.is_file() || !tree.is_dir() {
            return Err(WsError::BadPath(format!("{} is not a workspace", dir.display())));
        }
        let conn = Connection::open(&db)?;
        db::check_version(&conn)?;
        Ok(Self { dir: dir.to_path_buf(), tree, conn })
    }

    /// The workspace directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The host directory holding the partition's files.
    pub fn tree(&self) -> &Path {
        &self.tree
    }

    /// Host path of a relative workspace path.
    pub fn host_path(&self, rel: &str) -> WsResult<PathBuf> {
        check_rel(rel)?;
        let mut p = self.tree.clone();
        for c in rel.split('/').filter(|c| !c.is_empty()) {
            p.push(c);
        }
        Ok(p)
    }

    pub fn get(&self, rel: &str) -> WsResult<Option<Entry>> {
        db::get(&self.conn, rel)
    }

    /// Inserts or replaces an entry, xattrs included.
    pub fn put(&mut self, e: &Entry) -> WsResult<()> {
        check_rel(&e.path)?;
        db::put(&self.conn, e)
    }

    /// Removes `rel` and everything below it; returns the number of entries removed.
    pub fn remove_tree(&mut self, rel: &str) -> WsResult<u64> {
        check_rel(rel)?;
        let tx = self.conn.transaction()?;
        let like = db::below(rel);
        tx.execute("DELETE FROM xattrs WHERE path = ?1 OR path LIKE ?2 ESCAPE '\\'", params![rel, like])?;
        let n = tx.execute("DELETE FROM entries WHERE path = ?1 OR path LIKE ?2 ESCAPE '\\'", params![rel, like])?;
        tx.commit()?;
        Ok(n as u64)
    }

    /// Moves `from` and everything below it to `to` (replacing entries there).
    pub fn rename_tree(&mut self, from: &str, to: &str) -> WsResult<()> {
        check_rel(from)?;
        check_rel(to)?;
        if from.is_empty() || to.is_empty() {
            return Err(WsError::BadPath("cannot rename the root".into()));
        }
        self.remove_tree(to)?;
        let tx = self.conn.transaction()?;
        let like = db::below(from);
        let n = from.chars().count() as i64;
        for table in ["entries", "xattrs"] {
            tx.execute(
                &format!(
                    "UPDATE {table} SET path = ?3 || substr(path, ?4 + 1)
                     WHERE path = ?1 OR path LIKE ?2 ESCAPE '\\'"
                ),
                params![from, like, to, n],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Direct children of `rel`, sorted by path (byte order).
    pub fn children(&self, rel: &str) -> WsResult<Vec<Entry>> {
        check_rel(rel)?;
        let like = db::below(rel);
        let mut st = self.conn.prepare_cached(&format!(
            "SELECT {} FROM entries WHERE path LIKE ?1 ESCAPE '\\' AND path <> '' ORDER BY path",
            db::COLS
        ))?;
        let prefix = if rel.is_empty() { 0 } else { rel.len() + 1 };
        let rows = st.query_map(params![like], db::row_to_entry)?;
        let mut out = Vec::new();
        for r in rows {
            let e = r?;
            if !e.path[prefix..].contains('/') {
                out.push(e);
            }
        }
        for e in &mut out {
            e.xattrs = db::xattrs(&self.conn, &e.path)?;
        }
        Ok(out)
    }

    /// Starts a transaction for many `put`s; dropped without `commit` it rolls back.
    pub fn begin(&mut self) -> WsResult<Batch<'_>> {
        Ok(Batch { tx: self.conn.transaction()? })
    }

    /// SELinux context of `rel` without a trailing NUL.
    pub fn selinux(&self, rel: &str) -> WsResult<Option<String>> {
        let v: Option<Vec<u8>> = self
            .conn
            .prepare_cached("SELECT value FROM xattrs WHERE path = ?1 AND name = 'security.selinux'")?
            .query_row(params![rel], |r| r.get(0))
            .ok();
        Ok(v.map(|v| {
            let end = v.iter().position(|&b| b == 0).unwrap_or(v.len());
            String::from_utf8_lossy(&v[..end]).into_owned()
        }))
    }
}

/// A transaction over the workspace's meta.db.
pub struct Batch<'a> {
    tx: rusqlite::Transaction<'a>,
}

impl Batch<'_> {
    pub fn put(&self, e: &Entry) -> WsResult<()> {
        check_rel(&e.path)?;
        db::put(&self.tx, e)
    }

    pub fn commit(self) -> WsResult<()> {
        self.tx.commit()?;
        Ok(())
    }
}
