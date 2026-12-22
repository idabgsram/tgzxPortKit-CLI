//! Ramdisk (cpio) <-> workspace. cpio carries no xattrs, so none are written or read;
//! device numbers are kept in `Entry::rdev` as `major << 32 | minor`.

use std::collections::BTreeMap;

use tgzx_fs::cpio::{CpioEntry, S_IFMT};

use crate::{Entry, Kind, Workspace, WsError, WsResult};

fn kind_of(mode: u32) -> Kind {
    match mode & S_IFMT {
        0o040000 => Kind::Dir,
        0o120000 => Kind::Symlink,
        0o020000 => Kind::CharDev,
        0o060000 => Kind::BlockDev,
        0o010000 => Kind::Fifo,
        0o140000 => Kind::Socket,
        _ => Kind::File,
    }
}

fn type_bits(k: Kind) -> u32 {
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

/// Writes the cpio members into `ws` (an empty or existing workspace). Parent
/// directories missing from the archive get 0755 0:0 entries. Returns the entries written.
pub fn ramdisk_to_workspace(entries: &[CpioEntry], ws: &mut Workspace, source_label: &str) -> WsResult<u64> {
    let mut sorted: Vec<&CpioEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut made: BTreeMap<String, Entry> = BTreeMap::new();
    for c in &sorted {
        // implied parents
        let mut p = c.path.as_str();
        let mut parents = Vec::new();
        while let Some(i) = p.rfind('/') {
            p = &p[..i];
            parents.push(p.to_string());
        }
        for d in parents.into_iter().rev() {
            if made.contains_key(&d) || ws.get(&d)?.is_some_and(|e| e.kind == Kind::Dir) {
                continue;
            }
            std::fs::create_dir_all(ws.host_path(&d)?)?;
            let mut e = ws.default_entry(&d, Kind::Dir)?;
            e.mtime = 0;
            e.xattrs.clear();
            e.source = Some(source_label.to_string());
            made.insert(d, e);
        }
        let kind = kind_of(c.mode);
        let host = ws.host_path(&c.path)?;
        if host.is_dir() && kind != Kind::Dir {
            std::fs::remove_dir_all(&host)?;
        }
        match kind {
            Kind::Dir => {
                if host.exists() && !host.is_dir() {
                    std::fs::remove_file(&host)?;
                }
                std::fs::create_dir_all(&host)?
            }
            Kind::File => std::fs::write(&host, &c.data)?,
            _ => std::fs::write(&host, b"")?,
        }
        made.insert(
            c.path.clone(),
            Entry {
                path: c.path.clone(),
                kind,
                mode: (c.mode & 0o7777) as u16,
                uid: c.uid,
                gid: c.gid,
                mtime: c.mtime,
                mtime_nsec: 0,
                target: c.symlink_target(),
                rdev: ((c.rdev_major as u64) << 32) | c.rdev_minor as u64,
                xattrs: BTreeMap::new(),
                source: Some(source_label.to_string()),
            },
        );
    }
    let n = made.len() as u64;
    let b = ws.begin()?;
    for e in made.values() {
        b.put(e)?;
    }
    b.commit()?;
    Ok(n)
}

/// Every entry of `ws` below its root as cpio members (the root itself is not stored).
/// Run [`Workspace::reconcile`] first when the tree was changed on the host.
pub fn workspace_to_cpio(ws: &Workspace) -> WsResult<Vec<CpioEntry>> {
    let mut out = Vec::new();
    for e in ws.subtree("")? {
        if e.path.is_empty() {
            continue;
        }
        let data = match e.kind {
            Kind::File => crate::lazy::content(&ws.host_path(&e.path)?)?,
            Kind::Symlink => e
                .target
                .clone()
                .ok_or_else(|| WsError::BadPath(format!("{}: symlink without a target", e.path)))?
                .into_bytes(),
            _ => Vec::new(),
        };
        out.push(CpioEntry {
            path: e.path.clone(),
            mode: type_bits(e.kind) | e.mode as u32,
            uid: e.uid,
            gid: e.gid,
            mtime: e.mtime,
            rdev_major: (e.rdev >> 32) as u32,
            rdev_minor: e.rdev as u32,
            data,
        });
    }
    Ok(out)
}
