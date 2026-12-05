//! meta.db schema and queries.

use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;

use crate::{Entry, Kind, WsResult};

pub(crate) const SCHEMA_VERSION: i32 = 2;

pub(crate) fn init(c: &Connection) -> WsResult<()> {
    c.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA case_sensitive_like=ON;
         CREATE TABLE IF NOT EXISTS entries(
             path TEXT PRIMARY KEY, kind INTEGER NOT NULL, mode INTEGER NOT NULL,
             uid INTEGER NOT NULL, gid INTEGER NOT NULL, mtime INTEGER NOT NULL,
             target TEXT, rdev INTEGER NOT NULL, source TEXT,
             mtime_nsec INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE IF NOT EXISTS xattrs(
             path TEXT NOT NULL, name TEXT NOT NULL, value BLOB NOT NULL,
             PRIMARY KEY(path, name));",
    )?;
    c.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    Ok(())
}

pub(crate) fn check_version(c: &Connection) -> WsResult<()> {
    let mut v: i32 = c.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if v == 1 {
        // v2 adds the sub-second part of mtime.
        c.execute_batch("ALTER TABLE entries ADD COLUMN mtime_nsec INTEGER NOT NULL DEFAULT 0;")?;
        c.pragma_update(None, "user_version", 2)?;
        v = 2;
    }
    if v != SCHEMA_VERSION {
        return Err(crate::WsError::BadPath(format!("meta.db schema version {v}, expected {SCHEMA_VERSION}")));
    }
    c.pragma_update(None, "journal_mode", "WAL")?;
    // Android paths are case-sensitive; LIKE must not reach case siblings (a/App vs a/app).
    c.pragma_update(None, "case_sensitive_like", true)?;
    Ok(())
}

/// `LIKE` pattern matching everything strictly below `path`.
pub(crate) fn below(path: &str) -> String {
    let mut s = String::with_capacity(path.len() + 3);
    for ch in path.chars() {
        if matches!(ch, '%' | '_' | '\\') {
            s.push('\\');
        }
        s.push(ch);
    }
    if !path.is_empty() {
        s.push('/');
    }
    s.push('%');
    s
}

pub(crate) fn put(c: &Connection, e: &Entry) -> WsResult<()> {
    c.execute(
        "INSERT OR REPLACE INTO entries(path, kind, mode, uid, gid, mtime, target, rdev, source, mtime_nsec)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![e.path, e.kind as i64, e.mode, e.uid, e.gid, e.mtime, e.target, e.rdev as i64, e.source, e.mtime_nsec],
    )?;
    c.execute("DELETE FROM xattrs WHERE path = ?1", params![e.path])?;
    let mut st = c.prepare_cached("INSERT INTO xattrs(path, name, value) VALUES (?1, ?2, ?3)")?;
    for (n, v) in &e.xattrs {
        st.execute(params![e.path, n, v])?;
    }
    Ok(())
}

pub(crate) fn row_to_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<Entry> {
    Ok(Entry {
        path: r.get(0)?,
        kind: Kind::from_i64(r.get(1)?),
        mode: r.get(2)?,
        uid: r.get(3)?,
        gid: r.get(4)?,
        mtime: r.get(5)?,
        target: r.get(6)?,
        rdev: r.get::<_, i64>(7)? as u64,
        xattrs: BTreeMap::new(),
        source: r.get(8)?,
        mtime_nsec: r.get(9)?,
    })
}

pub(crate) const COLS: &str = "path, kind, mode, uid, gid, mtime, target, rdev, source, mtime_nsec";

pub(crate) fn xattrs(c: &Connection, path: &str) -> WsResult<BTreeMap<String, Vec<u8>>> {
    let mut st = c.prepare_cached("SELECT name, value FROM xattrs WHERE path = ?1")?;
    let rows = st.query_map(params![path], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub(crate) fn get(c: &Connection, path: &str) -> WsResult<Option<Entry>> {
    let e = c
        .prepare_cached(&format!("SELECT {COLS} FROM entries WHERE path = ?1"))?
        .query_row(params![path], row_to_entry)
        .optional()?;
    match e {
        Some(mut e) => {
            e.xattrs = xattrs(c, path)?;
            Ok(Some(e))
        }
        None => Ok(None),
    }
}
