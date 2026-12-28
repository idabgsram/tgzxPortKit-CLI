//! File builtins. Inside a workspace they change `tree/` and meta.db together;
//! meta.db is the truth for owner, mode, xattrs and symlinks (whose host object is
//! an empty placeholder file).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::path::PathBuf;

use brush_core::builtins::{self, Registration};
use brush_core::{ExecutionContext, ExecutionResult};
use tgzx_workspace::{parent_rel, Entry, Kind, Workspace};

use super::{failed, stop_if_failed};
use crate::engine::{Ext, Here};
use crate::paths::{Resolved, Roots};

const SELINUX: &str = "security.selinux";

/// Where an operand lands.
#[derive(Clone, Debug)]
enum Loc {
    Ws(usize, String),
    /// Host path; `true` when writable (scratch), `false` for read-only roots.
    Host(PathBuf, bool),
    Null,
}

/// What is at a location.
#[derive(Clone, Debug)]
struct Node {
    kind: Kind,
    /// The meta.db entry (workspace locations only; `None` when the host object has none yet).
    entry: Option<Entry>,
    host: Option<PathBuf>,
    target: Option<String>,
}

type R<T> = Result<T, String>;

struct Op<'a> {
    wss: &'a mut Vec<Workspace>,
    roots: &'a Roots,
    cwd: PathBuf,
    errors: Vec<String>,
    out: Vec<u8>,
}

fn e2s(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn basename(s: &str) -> String {
    super::basename(s, None)
}

/// Options and operands of one invocation.
#[derive(Debug)]
struct Parsed {
    flags: HashSet<String>,
    vals: HashMap<String, String>,
    ops: Vec<String>,
}

impl Parsed {
    fn has(&self, f: &str) -> bool {
        self.flags.contains(f)
    }
}

/// Parses GNU-style options. `shorts`: allowed single-letter flags; `longs`: allowed
/// long flags; `valued`: options taking a value (`-m`, `--reference`). Anything else
/// starting with `-` is an error naming it.
fn parse(args: &[String], shorts: &str, longs: &[&str], valued: &[&str]) -> R<Parsed> {
    let mut p = Parsed { flags: HashSet::new(), vals: HashMap::new(), ops: Vec::new() };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            p.ops.extend(it.cloned());
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, val) = match long.split_once('=') {
                Some((n, v)) => (format!("--{n}"), Some(v.to_string())),
                None => (a.clone(), None),
            };
            if valued.contains(&name.as_str()) {
                let v = match val {
                    Some(v) => v,
                    None => it.next().cloned().ok_or_else(|| format!("option {name} needs a value"))?,
                };
                p.vals.insert(name, v);
            } else if longs.contains(&name.as_str()) && val.is_none() {
                p.flags.insert(name);
            } else {
                return Err(format!("unsupported option {a}"));
            }
            continue;
        }
        if a.len() > 1 && a.starts_with('-') {
            let chars: Vec<char> = a[1..].chars().collect();
            let mut i = 0;
            while i < chars.len() {
                let f = format!("-{}", chars[i]);
                if valued.contains(&f.as_str()) {
                    let rest: String = chars[i + 1..].iter().collect();
                    let v = if rest.is_empty() {
                        it.next().cloned().ok_or_else(|| format!("option {f} needs a value"))?
                    } else {
                        rest
                    };
                    p.vals.insert(f, v);
                    break;
                } else if shorts.contains(chars[i]) {
                    p.flags.insert(f);
                } else {
                    return Err(format!("unsupported option {f}"));
                }
                i += 1;
            }
            continue;
        }
        p.ops.push(a.clone());
    }
    Ok(p)
}

fn join_rel(rel: &str, name: &str) -> String {
    if rel.is_empty() {
        name.to_string()
    } else {
        format!("{rel}/{name}")
    }
}

impl Op<'_> {
    fn loc(&self, arg: &str) -> R<Loc> {
        Ok(match self.roots.resolve(&self.cwd, arg)? {
            Resolved::Ws { ws_index, rel } => Loc::Ws(ws_index, rel),
            Resolved::ReadOnly(p) => Loc::Host(p, false),
            Resolved::Scratch(p) => Loc::Host(p, true),
            Resolved::DevNull => Loc::Null,
        })
    }

    fn join(&self, l: &Loc, name: &str) -> Loc {
        match l {
            Loc::Ws(i, rel) => Loc::Ws(*i, join_rel(rel, name)),
            Loc::Host(p, w) => Loc::Host(p.join(name), *w),
            Loc::Null => Loc::Null,
        }
    }

    fn writable(&self, l: &Loc, arg: &str) -> R<()> {
        match l {
            Loc::Host(_, false) => Err(format!("{arg}: read-only path")),
            _ => Ok(()),
        }
    }

    fn host_kind(p: &std::path::Path) -> Option<(Kind, Option<String>)> {
        let m = std::fs::symlink_metadata(p).ok()?;
        if m.file_type().is_symlink() {
            let t = std::fs::read_link(p).ok()?.to_string_lossy().into_owned();
            Some((Kind::Symlink, Some(t)))
        } else if m.is_dir() {
            Some((Kind::Dir, None))
        } else {
            Some((Kind::File, None))
        }
    }

    fn stat(&self, l: &Loc) -> R<Option<Node>> {
        match l {
            Loc::Ws(i, rel) => {
                let w = &self.wss[*i];
                let host = w.host_path(rel).map_err(e2s)?;
                if let Some(e) = w.get(rel).map_err(e2s)? {
                    return Ok(Some(Node { kind: e.kind, target: e.target.clone(), entry: Some(e), host: Some(host) }));
                }
                Ok(Self::host_kind(&host).map(|(kind, _)| Node {
                    kind: if kind == Kind::Dir { Kind::Dir } else { Kind::File },
                    entry: None,
                    host: Some(host),
                    target: None,
                }))
            }
            Loc::Host(p, _) => {
                Ok(Self::host_kind(p).map(|(kind, target)| Node { kind, entry: None, host: Some(p.clone()), target }))
            }
            Loc::Null => Ok(None),
        }
    }

    /// The entry at a workspace path, or a default one for a host object without one.
    fn entry_at(&self, i: usize, rel: &str) -> R<Option<Entry>> {
        let w = &self.wss[i];
        if let Some(e) = w.get(rel).map_err(e2s)? {
            return Ok(Some(e));
        }
        let host = w.host_path(rel).map_err(e2s)?;
        match std::fs::symlink_metadata(&host) {
            Ok(m) => Ok(Some(w.default_entry(rel, if m.is_dir() { Kind::Dir } else { Kind::File }).map_err(e2s)?)),
            Err(_) => Ok(None),
        }
    }

    /// Entries at and below `rel`: meta.db plus host objects not in it yet.
    fn walk(&self, i: usize, rel: &str) -> R<Vec<Entry>> {
        let w = &self.wss[i];
        let mut out: BTreeMap<String, Entry> =
            w.subtree(rel).map_err(e2s)?.into_iter().map(|e| (e.path.clone(), e)).collect();
        let mut stack = vec![rel.to_string()];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(w.host_path(&d).map_err(e2s)?) else { continue };
            for de in rd.flatten() {
                let r = join_rel(&d, &de.file_name().to_string_lossy());
                let is_dir = de.file_type().is_ok_and(|t| t.is_dir());
                if !out.contains_key(&r) {
                    let e = w.default_entry(&r, if is_dir { Kind::Dir } else { Kind::File }).map_err(e2s)?;
                    out.insert(r.clone(), e);
                }
                if is_dir {
                    stack.push(r);
                }
            }
        }
        if out.is_empty() {
            if let Some(e) = self.entry_at(i, rel)? {
                out.insert(e.path.clone(), e);
            }
        }
        Ok(out.into_values().collect())
    }

    fn children(&self, l: &Loc) -> R<Vec<String>> {
        let mut names: Vec<String> = Vec::new();
        let host = match l {
            Loc::Ws(i, rel) => {
                names.extend(
                    self.wss[*i].children(rel).map_err(e2s)?.into_iter().map(|e| basename(&e.path)),
                );
                Some(self.wss[*i].host_path(rel).map_err(e2s)?)
            }
            Loc::Host(p, _) => Some(p.clone()),
            Loc::Null => None,
        };
        if let Some(h) = host {
            if let Ok(rd) = std::fs::read_dir(h) {
                names.extend(rd.flatten().map(|d| d.file_name().to_string_lossy().into_owned()));
            }
        }
        names.sort();
        names.dedup();
        Ok(names)
    }

    fn remove(&mut self, l: &Loc, arg: &str) -> R<()> {
        let host = match l {
            Loc::Ws(i, rel) => {
                if rel.is_empty() {
                    return Err(format!("{arg}: refusing to remove the partition root"));
                }
                let h = self.wss[*i].host_path(rel).map_err(e2s)?;
                self.wss[*i].remove_tree(rel).map_err(e2s)?;
                h
            }
            Loc::Host(p, true) => p.clone(),
            Loc::Host(_, false) => return Err(format!("{arg}: read-only path")),
            Loc::Null => return Ok(()),
        };
        match std::fs::symlink_metadata(&host) {
            Ok(m) if m.is_dir() => std::fs::remove_dir_all(&host).map_err(|e| format!("{arg}: {e}")),
            Ok(_) => std::fs::remove_file(&host).map_err(|e| format!("{arg}: {e}")),
            Err(_) => Ok(()),
        }
    }

    fn put(&mut self, i: usize, e: &Entry) -> R<()> {
        self.wss[i].put(e).map_err(e2s)
    }

    /// Whether `inner` is `outer` or below it.
    fn inside(&self, inner: &Loc, outer: &Loc) -> bool {
        match (inner, outer) {
            (Loc::Ws(a, x), Loc::Ws(b, y)) => {
                a == b && (x == y || y.is_empty() || (x.starts_with(y.as_str()) && x.as_bytes().get(y.len()) == Some(&b'/')))
            }
            (Loc::Host(x, _), Loc::Host(y, _)) => x.starts_with(y),
            _ => false,
        }
    }

    /// Metadata for a copy at workspace path `rel`.
    fn copy_meta(&self, i: usize, rel: &str, kind: Kind, src: &Node, preserve: bool, existing: Option<&Node>) -> R<Entry> {
        let keep_src = preserve || !matches!(kind, Kind::File | Kind::Dir);
        if keep_src {
            if let Some(e) = &src.entry {
                let mut e = e.clone();
                e.path = rel.to_string();
                return Ok(e);
            }
        } else if let Some(Node { entry: Some(e), kind: k, .. }) = existing {
            if *k == kind {
                return Ok(e.clone());
            }
        }
        let mut e = self.wss[i].default_entry(rel, kind).map_err(e2s)?;
        e.target = src.target.clone();
        Ok(e)
    }

    fn copy_node(&mut self, src: &Loc, node: &Node, dst: &Loc, arg: &str, preserve: bool, recursive: bool) -> R<()> {
        self.writable(dst, arg)?;
        if matches!(dst, Loc::Null) {
            return Ok(());
        }
        let existing = self.stat(dst)?;
        match node.kind {
            Kind::Dir => {
                if !recursive {
                    return Err(format!("-r not specified; omitting directory '{arg}'"));
                }
                if self.inside(dst, src) {
                    return Err(format!("cannot copy a directory, '{arg}', into itself"));
                }
                if let Some(ex) = &existing {
                    if ex.kind != Kind::Dir {
                        return Err(format!("cannot overwrite non-directory with directory '{arg}'"));
                    }
                }
                let names = self.children(src)?;
                match dst {
                    Loc::Ws(i, rel) => {
                        let host = self.wss[*i].host_path(rel).map_err(e2s)?;
                        std::fs::create_dir_all(&host).map_err(|e| format!("{arg}: {e}"))?;
                        if !rel.is_empty() {
                            let e = self.copy_meta(*i, rel, Kind::Dir, node, preserve, existing.as_ref())?;
                            self.put(*i, &e)?;
                        }
                    }
                    Loc::Host(p, _) => std::fs::create_dir_all(p).map_err(|e| format!("{arg}: {e}"))?,
                    Loc::Null => {}
                }
                for n in names {
                    let s = self.join(src, &n);
                    let d = self.join(dst, &n);
                    if let Some(sn) = self.stat(&s)? {
                        self.copy_node(&s, &sn, &d, arg, preserve, recursive)?;
                    }
                }
                Ok(())
            }
            Kind::File => {
                if let Some(ex) = &existing {
                    if ex.kind == Kind::Dir {
                        return Err(format!("cannot overwrite directory with non-directory '{arg}'"));
                    }
                    if ex.kind != Kind::File {
                        self.remove(dst, arg)?;
                    }
                }
                let existing = if existing.as_ref().is_some_and(|e| e.kind == Kind::File) { existing } else { None };
                let from = node.host.clone().ok_or_else(|| format!("{arg}: no content"))?;
                let to = match dst {
                    Loc::Ws(i, rel) => self.wss[*i].host_path(rel).map_err(e2s)?,
                    Loc::Host(p, _) => p.clone(),
                    Loc::Null => return Ok(()),
                };
                tgzx_workspace::copy_private(&from, &to).map_err(|e| format!("{arg}: {e}"))?;
                if let Loc::Ws(i, rel) = dst {
                    let e = self.copy_meta(*i, rel, Kind::File, node, preserve, existing.as_ref())?;
                    self.put(*i, &e)?;
                }
                Ok(())
            }
            kind => {
                if let Some(ex) = &existing {
                    if ex.kind == Kind::Dir {
                        return Err(format!("cannot overwrite directory with non-directory '{arg}'"));
                    }
                    self.remove(dst, arg)?;
                }
                match dst {
                    Loc::Ws(i, rel) => {
                        let e = self.copy_meta(*i, rel, kind, node, preserve, None)?;
                        self.put(*i, &e)?;
                        self.wss[*i].write_placeholder(rel).map_err(e2s)
                    }
                    Loc::Host(p, _) => host_symlink(node, p, arg),
                    Loc::Null => Ok(()),
                }
            }
        }
    }

    /// Applies `f` to the entry at each operand (and below with `recursive`).
    /// An explicit symlink operand is changed only with `nofollow` (its target is on the
    /// device). Symlinks met while recursing are changed when `links_in_recursion` (chown,
    /// chcon: coreutils `-R` implies `-P`, which changes the link itself) or `nofollow`,
    /// and left alone otherwise (chmod ignores symlinks while recursing).
    fn change(
        &mut self,
        paths: &[String],
        recursive: bool,
        nofollow: bool,
        links_in_recursion: bool,
        mut f: impl FnMut(&mut Entry) -> R<()>,
        mut host: impl FnMut(&std::path::Path) -> R<()>,
    ) {
        for arg in paths {
            let r = (|| -> R<()> {
                let l = self.loc(arg)?;
                self.writable(&l, arg)?;
                match &l {
                    Loc::Ws(i, rel) => {
                        let i = *i;
                        let top = self.entry_at(i, rel)?.ok_or_else(|| format!("{arg}: No such file or directory"))?;
                        let links = nofollow || (recursive && links_in_recursion);
                        if top.kind == Kind::Symlink && !links {
                            return Err(format!("{arg}: symlink not changed (target is on the device)"));
                        }
                        let list = if recursive && top.kind == Kind::Dir { self.walk(i, rel)? } else { vec![top] };
                        for mut e in list {
                            if e.kind == Kind::Symlink && !links {
                                continue;
                            }
                            f(&mut e)?;
                            self.put(i, &e)?;
                        }
                        Ok(())
                    }
                    Loc::Host(p, _) => {
                        if !p.exists() {
                            return Err(format!("{arg}: No such file or directory"));
                        }
                        host(p)
                    }
                    Loc::Null => Ok(()),
                }
            })();
            if let Err(e) = r {
                self.errors.push(e);
            }
        }
    }

    /// Mode, owner and raw context of a reference operand.
    fn reference(&self, arg: &str) -> R<(u16, u32, u32, Option<Vec<u8>>)> {
        match self.loc(arg)? {
            Loc::Ws(i, rel) => {
                let e = self.entry_at(i, &rel)?.ok_or_else(|| format!("{arg}: No such file or directory"))?;
                Ok((e.mode, e.uid, e.gid, e.xattrs.get(SELINUX).cloned()))
            }
            Loc::Host(p, _) => {
                let m = std::fs::metadata(&p).map_err(|e| format!("{arg}: {e}"))?;
                Ok((host_mode(&m), 0, 0, None))
            }
            Loc::Null => Err(format!("{arg}: not a reference file")),
        }
    }
}

#[cfg(unix)]
fn host_mode(m: &std::fs::Metadata) -> u16 {
    use std::os::unix::fs::PermissionsExt;
    (m.permissions().mode() & 0o7777) as u16
}

#[cfg(not(unix))]
fn host_mode(m: &std::fs::Metadata) -> u16 {
    if m.is_dir() {
        0o755
    } else if m.permissions().readonly() {
        0o444
    } else {
        0o644
    }
}

#[cfg(unix)]
fn set_host_mode(p: &std::path::Path, mode: u16) -> R<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(u32::from(mode))).map_err(e2s)
}

#[cfg(not(unix))]
fn set_host_mode(_: &std::path::Path, _: u16) -> R<()> {
    Ok(())
}

#[cfg(unix)]
fn host_symlink(node: &Node, p: &std::path::Path, arg: &str) -> R<()> {
    match (&node.kind, &node.target) {
        (Kind::Symlink, Some(t)) => std::os::unix::fs::symlink(t, p).map_err(|e| format!("{arg}: {e}")),
        _ => Err(format!("{arg}: special files can only be copied inside a workspace")),
    }
}

#[cfg(not(unix))]
fn host_symlink(_: &Node, _: &std::path::Path, arg: &str) -> R<()> {
    Err(format!("{arg}: symlinks and special files can only be copied inside a workspace"))
}

// ── cp / rm / mkdir / mv / ln / touch / rsync ──────────────────────────────────

fn cp(op: &mut Op, args: &[String]) -> R<()> {
    let p = parse(args, "aRrfPpd", &["--no-dereference", "--recursive", "--force", "--archive"], &[])?;
    let preserve = p.has("-a") || p.has("-p") || p.has("--archive");
    let recursive = preserve && p.has("-a") || p.has("-r") || p.has("-R") || p.has("--recursive") || p.has("--archive");
    if p.ops.len() < 2 {
        return Err("missing file operand".into());
    }
    let (srcs, dst_arg) = p.ops.split_at(p.ops.len() - 1);
    let dst_arg = &dst_arg[0];
    let r = (|| -> R<()> {
        let dst = op.loc(dst_arg)?;
        let dst_is_dir = op.stat(&dst)?.is_some_and(|n| n.kind == Kind::Dir);
        if srcs.len() > 1 && !dst_is_dir {
            return Err(format!("target '{dst_arg}' is not a directory"));
        }
        for s in srcs {
            let one = (|| -> R<()> {
                let sl = op.loc(s)?;
                let node = op.stat(&sl)?.ok_or_else(|| format!("cannot stat '{s}': No such file or directory"))?;
                let contents = s.ends_with("/.");
                let target = if dst_is_dir && !contents { op.join(&dst, &basename(s)) } else { dst.clone() };
                op.copy_node(&sl, &node, &target, dst_arg, preserve, recursive)
            })();
            if let Err(e) = one {
                op.errors.push(e);
            }
        }
        Ok(())
    })();
    if let Err(e) = r {
        op.errors.push(e);
    }
    Ok(())
}

fn rm(op: &mut Op, args: &[String]) -> R<()> {
    let p = parse(args, "rRfd", &["--recursive", "--force"], &[])?;
    let force = p.has("-f") || p.has("--force");
    let recursive = p.has("-r") || p.has("-R") || p.has("--recursive");
    if p.ops.is_empty() && !force {
        return Err("missing operand".into());
    }
    for a in &p.ops {
        let r = (|| -> R<()> {
            let l = op.loc(a)?;
            op.writable(&l, a)?;
            match op.stat(&l)? {
                None if force => Ok(()),
                None => Err(format!("cannot remove '{a}': No such file or directory")),
                Some(n) if n.kind == Kind::Dir && !recursive => Err(format!("cannot remove '{a}': Is a directory")),
                Some(_) => op.remove(&l, a),
            }
        })();
        if let Err(e) = r {
            op.errors.push(e);
        }
    }
    Ok(())
}

fn mkdir(op: &mut Op, args: &[String]) -> R<()> {
    let p = parse(args, "p", &["--parents"], &["-m", "--mode"])?;
    let parents = p.has("-p") || p.has("--parents");
    let mode = match p.vals.get("-m").or(p.vals.get("--mode")) {
        Some(m) => Some(apply_mode(m, 0o755, true)?),
        None => None,
    };
    if p.ops.is_empty() {
        return Err("missing operand".into());
    }
    for a in &p.ops {
        let r = (|| -> R<()> {
            let l = op.loc(a)?;
            op.writable(&l, a)?;
            match &l {
                Loc::Ws(i, rel) => {
                    let i = *i;
                    let parts: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
                    for k in 0..parts.len() {
                        let cur = parts[..=k].join("/");
                        let last = k + 1 == parts.len();
                        match op.stat(&Loc::Ws(i, cur.clone()))? {
                            Some(n) if n.kind == Kind::Dir => {
                                if last && !parents {
                                    return Err(format!("cannot create directory '{a}': File exists"));
                                }
                                if n.entry.is_none() {
                                    let e = op.wss[i].default_entry(&cur, Kind::Dir).map_err(e2s)?;
                                    op.put(i, &e)?;
                                }
                            }
                            Some(_) => return Err(format!("cannot create directory '{a}': File exists")),
                            None => {
                                if !last && !parents {
                                    return Err(format!("cannot create directory '{a}': No such file or directory"));
                                }
                                std::fs::create_dir(op.wss[i].host_path(&cur).map_err(e2s)?).map_err(|e| format!("{a}: {e}"))?;
                                let mut e = op.wss[i].default_entry(&cur, Kind::Dir).map_err(e2s)?;
                                if last {
                                    if let Some(m) = mode {
                                        e.mode = m;
                                    }
                                }
                                op.put(i, &e)?;
                            }
                        }
                    }
                    Ok(())
                }
                Loc::Host(h, _) => {
                    let r = if parents { std::fs::create_dir_all(h) } else { std::fs::create_dir(h) };
                    r.map_err(|e| format!("cannot create directory '{a}': {e}"))
                }
                Loc::Null => Err(format!("cannot create directory '{a}': File exists")),
            }
        })();
        if let Err(e) = r {
            op.errors.push(e);
        }
    }
    Ok(())
}

fn mv(op: &mut Op, args: &[String]) -> R<()> {
    let p = parse(args, "f", &["--force"], &[])?;
    if p.ops.len() < 2 {
        return Err("missing file operand".into());
    }
    let (srcs, dst_arg) = p.ops.split_at(p.ops.len() - 1);
    let dst_arg = &dst_arg[0];
    let r = (|| -> R<()> {
        let dst = op.loc(dst_arg)?;
        op.writable(&dst, dst_arg)?;
        let dst_is_dir = op.stat(&dst)?.is_some_and(|n| n.kind == Kind::Dir);
        if srcs.len() > 1 && !dst_is_dir {
            return Err(format!("target '{dst_arg}' is not a directory"));
        }
        for s in srcs {
            let one = (|| -> R<()> {
                let sl = op.loc(s)?;
                op.writable(&sl, s)?;
                let node = op.stat(&sl)?.ok_or_else(|| format!("cannot stat '{s}': No such file or directory"))?;
                let target = if dst_is_dir { op.join(&dst, &basename(s)) } else { dst.clone() };
                if op.inside(&target, &sl) {
                    return Err(format!("cannot move '{s}' to a subdirectory of itself"));
                }
                if let Some(ex) = op.stat(&target)? {
                    if ex.kind == Kind::Dir && node.kind != Kind::Dir {
                        return Err(format!("cannot overwrite directory '{dst_arg}' with non-directory"));
                    }
                    if ex.kind != Kind::Dir && node.kind == Kind::Dir {
                        return Err(format!("cannot overwrite non-directory '{dst_arg}' with directory '{s}'"));
                    }
                    if ex.kind == Kind::Dir && !op.children(&target)?.is_empty() {
                        return Err(format!("cannot move '{s}' to '{dst_arg}': Directory not empty"));
                    }
                    op.remove(&target, dst_arg)?;
                }
                match (&sl, &target) {
                    (Loc::Ws(a, from), Loc::Ws(b, to)) if a == b => {
                        let w = &mut op.wss[*a];
                        let (hf, ht) = (w.host_path(from).map_err(e2s)?, w.host_path(to).map_err(e2s)?);
                        std::fs::rename(&hf, &ht).map_err(|e| format!("{s}: {e}"))?;
                        if w.get(from).map_err(e2s)?.is_some() {
                            w.rename_tree(from, to).map_err(e2s)?;
                        }
                        Ok(())
                    }
                    _ => {
                        op.copy_node(&sl, &node, &target, dst_arg, true, true)?;
                        op.remove(&sl, s)
                    }
                }
            })();
            if let Err(e) = one {
                op.errors.push(e);
            }
        }
        Ok(())
    })();
    if let Err(e) = r {
        op.errors.push(e);
    }
    Ok(())
}

fn ln(op: &mut Op, args: &[String]) -> R<()> {
    let p = parse(args, "sfnT", &["--symbolic", "--force", "--no-dereference"], &[])?;
    if !(p.has("-s") || p.has("--symbolic")) {
        return Err("hard links are not supported (use -s)".into());
    }
    let force = p.has("-f") || p.has("--force");
    let nodir = p.has("-n") || p.has("-T") || p.has("--no-dereference");
    let (targets, link_arg): (Vec<String>, String) = match p.ops.len() {
        0 => return Err("missing file operand".into()),
        1 => (p.ops.clone(), basename(&p.ops[0])),
        n => (p.ops[..n - 1].to_vec(), p.ops[n - 1].clone()),
    };
    let r = (|| -> R<()> {
        let base = op.loc(&link_arg)?;
        op.writable(&base, &link_arg)?;
        let base_is_dir = !nodir && op.stat(&base)?.is_some_and(|n| n.kind == Kind::Dir);
        if targets.len() > 1 && !base_is_dir {
            return Err(format!("target '{link_arg}' is not a directory"));
        }
        for t in &targets {
            let one = (|| -> R<()> {
                let l = if base_is_dir { op.join(&base, &basename(t)) } else { base.clone() };
                if op.stat(&l)?.is_some() {
                    if !force {
                        return Err(format!("failed to create symbolic link '{link_arg}': File exists"));
                    }
                    op.remove(&l, &link_arg)?;
                }
                let node = Node { kind: Kind::Symlink, entry: None, host: None, target: Some(t.clone()) };
                match &l {
                    Loc::Ws(i, rel) => {
                        let mut e = op.wss[*i].default_entry(rel, Kind::Symlink).map_err(e2s)?;
                        e.target = Some(t.clone());
                        op.put(*i, &e)?;
                        op.wss[*i].write_placeholder(rel).map_err(e2s)
                    }
                    Loc::Host(h, _) => host_symlink(&node, h, &link_arg),
                    Loc::Null => Ok(()),
                }
            })();
            if let Err(e) = one {
                op.errors.push(e);
            }
        }
        Ok(())
    })();
    if let Err(e) = r {
        op.errors.push(e);
    }
    Ok(())
}

/// `readlink FILE...` prints each symlink's target; `-f` prints the absolute path with
/// `.` and `..` applied (links on the way are not followed).
fn readlink(op: &mut Op, args: &[String]) -> R<()> {
    let p = parse(args, "fn", &["--canonicalize", "--no-newline"], &[])?;
    if p.ops.is_empty() {
        return Err("missing operand".into());
    }
    let full = p.has("-f") || p.has("--canonicalize");
    let nl = if p.has("-n") || p.has("--no-newline") { "" } else { "\n" };
    for a in &p.ops {
        if full {
            let abs = crate::paths::normalize(&op.cwd.join(a));
            let _ = write!(op.out, "{}{nl}", crate::paths::for_script(&abs.to_string_lossy()));
            continue;
        }
        let l = op.loc(a)?;
        match op.stat(&l)? {
            Some(Node { kind: Kind::Symlink, target: Some(t), .. }) => {
                let _ = write!(op.out, "{t}{nl}");
            }
            _ => op.errors.push(format!("{a}: not a symbolic link")),
        }
    }
    Ok(())
}

fn now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs().min(u64::from(u32::MAX)) as u32)
}

fn touch(op: &mut Op, args: &[String]) -> R<()> {
    let p = parse(args, "c", &["--no-create"], &[])?;
    let nocreate = p.has("-c") || p.has("--no-create");
    for a in &p.ops {
        let r = (|| -> R<()> {
            let l = op.loc(a)?;
            op.writable(&l, a)?;
            match &l {
                Loc::Ws(i, rel) => {
                    let i = *i;
                    match op.entry_at(i, rel)? {
                        Some(mut e) => {
                            e.mtime = now();
                            e.mtime_nsec = 0;
                            op.put(i, &e)
                        }
                        None if nocreate => Ok(()),
                        None => {
                            std::fs::write(op.wss[i].host_path(rel).map_err(e2s)?, b"").map_err(|e| format!("cannot touch '{a}': {e}"))?;
                            let e = op.wss[i].default_entry(rel, Kind::File).map_err(e2s)?;
                            op.put(i, &e)
                        }
                    }
                }
                Loc::Host(h, _) => {
                    if h.exists() {
                        std::fs::File::options()
                            .append(true)
                            .open(h)
                            .and_then(|f| f.set_modified(std::time::SystemTime::now()))
                            .map_err(|e| format!("cannot touch '{a}': {e}"))
                    } else if nocreate {
                        Ok(())
                    } else {
                        std::fs::write(h, b"").map_err(|e| format!("cannot touch '{a}': {e}"))
                    }
                }
                Loc::Null => Ok(()),
            }
        })();
        if let Err(e) = r {
            op.errors.push(e);
        }
    }
    Ok(())
}

fn rsync(op: &mut Op, args: &[String]) -> R<()> {
    let p = parse(args, "", &["--inplace", "--no-owner", "--no-group", "--no-perms"], &[])?;
    let [src_arg, dst_arg] = p.ops.as_slice() else {
        return Err("expects exactly SRC DST".into());
    };
    let r = (|| -> R<()> {
        let sl = op.loc(src_arg)?;
        let node = op.stat(&sl)?.ok_or_else(|| format!("{src_arg}: No such file or directory"))?;
        if node.kind != Kind::File {
            return Err(format!("skipping non-regular file '{src_arg}'"));
        }
        let mut dst = op.loc(dst_arg)?;
        op.writable(&dst, dst_arg)?;
        if op.stat(&dst)?.is_some_and(|n| n.kind == Kind::Dir) {
            dst = op.join(&dst, &basename(src_arg));
        }
        // Content only: the destination entry (owner, mode, context) stays as it is.
        op.copy_node(&sl, &node, &dst, dst_arg, false, false)
    })();
    if let Err(e) = r {
        op.errors.push(e);
    }
    Ok(())
}

// ── chmod / chown / chcon / setfattr / getfattr ────────────────────────────────

/// Applies an octal or symbolic (`u+x,g-w,o=r`) mode to `cur`.
fn apply_mode(spec: &str, cur: u16, is_dir: bool) -> R<u16> {
    if !spec.is_empty() && spec.len() <= 4 && spec.chars().all(|c| ('0'..='7').contains(&c)) {
        return u16::from_str_radix(spec, 8).map_err(e2s);
    }
    let mut mode = cur;
    for clause in spec.split(',') {
        let who_end = clause.find(|c: char| !"ugoa".contains(c)).unwrap_or(clause.len());
        let who = &clause[..who_end];
        let (u, g, o) = if who.is_empty() || who.contains('a') {
            (true, true, true)
        } else {
            (who.contains('u'), who.contains('g'), who.contains('o'))
        };
        let mut rest = &clause[who_end..];
        if rest.is_empty() {
            return Err(format!("invalid mode: '{spec}'"));
        }
        while !rest.is_empty() {
            let opc = rest.chars().next().unwrap();
            if !"+-=".contains(opc) {
                return Err(format!("invalid mode: '{spec}'"));
            }
            rest = &rest[1..];
            let end = rest.find(|c: char| "+-=".contains(c)).unwrap_or(rest.len());
            let perms = &rest[..end];
            rest = &rest[end..];
            let mut bits = 0u16;
            for c in perms.chars() {
                let (r, w, x, s) = match c {
                    'r' => (true, false, false, false),
                    'w' => (false, true, false, false),
                    'x' => (false, false, true, false),
                    'X' => (false, false, is_dir || cur & 0o111 != 0, false),
                    's' => (false, false, false, true),
                    't' => {
                        if o {
                            bits |= 0o1000;
                        }
                        continue;
                    }
                    _ => return Err(format!("invalid mode: '{spec}'")),
                };
                for (on, shift, sbit) in [(u, 6, 0o4000), (g, 3, 0o2000), (o, 0, 0)] {
                    if !on {
                        continue;
                    }
                    if r {
                        bits |= 4 << shift;
                    }
                    if w {
                        bits |= 2 << shift;
                    }
                    if x {
                        bits |= 1 << shift;
                    }
                    if s {
                        bits |= sbit;
                    }
                }
            }
            match opc {
                '+' => mode |= bits,
                '-' => mode &= !bits,
                _ => {
                    let mut clear = 0u16;
                    if u {
                        clear |= 0o4700;
                    }
                    if g {
                        clear |= 0o2070;
                    }
                    if o {
                        clear |= 0o1007;
                    }
                    mode = (mode & !clear) | bits;
                }
            }
        }
    }
    Ok(mode)
}

fn chmod(op: &mut Op, args: &[String]) -> R<()> {
    let p = parse(args, "R", &["--recursive"], &["--reference"])?;
    let recursive = p.has("-R") || p.has("--recursive");
    let (spec, paths): (Option<String>, &[String]) = match p.vals.get("--reference") {
        Some(_) => (None, &p.ops[..]),
        None => match p.ops.split_first() {
            Some((m, rest)) => (Some(m.clone()), rest),
            None => return Err("missing operand".into()),
        },
    };
    if paths.is_empty() {
        return Err("missing operand".into());
    }
    let fixed = match p.vals.get("--reference") {
        Some(r) => match op.reference(r) {
            Ok((m, ..)) => Some(m),
            Err(e) => {
                op.errors.push(e);
                return Ok(());
            }
        },
        None => None,
    };
    if let Some(s) = &spec {
        apply_mode(s, 0, false)?; // a bad mode is a usage error
    }
    let spec2 = spec.clone();
    op.change(
        paths,
        recursive,
        false,
        false,
        |e| {
            e.mode = match (fixed, &spec) {
                (Some(m), _) => m,
                (None, Some(s)) => apply_mode(s, e.mode, e.kind == Kind::Dir)?,
                _ => e.mode,
            };
            Ok(())
        },
        |h| {
            let cur = std::fs::metadata(h).map(|m| host_mode(&m)).unwrap_or(0o644);
            let m = match (fixed, &spec2) {
                (Some(m), _) => m,
                (None, Some(s)) => apply_mode(s, cur, h.is_dir())?,
                _ => cur,
            };
            set_host_mode(h, m)
        },
    );
    Ok(())
}

/// Android AIDs (system/core/libcutils/include/private/android_filesystem_config.h).
const AIDS: &[(&str, u32)] = &[
    ("root", 0), ("daemon", 1), ("bin", 2), ("system", 1000), ("radio", 1001), ("bluetooth", 1002),
    ("graphics", 1003), ("input", 1004), ("audio", 1005), ("camera", 1006), ("log", 1007),
    ("compass", 1008), ("mount", 1009), ("wifi", 1010), ("adb", 1011), ("install", 1012),
    ("media", 1013), ("dhcp", 1014), ("sdcard_rw", 1015), ("vpn", 1016), ("keystore", 1017),
    ("usb", 1018), ("drm", 1019), ("mdnsr", 1020), ("gps", 1021), ("media_rw", 1023), ("mtp", 1024),
    ("drmrpc", 1026), ("nfc", 1027), ("sdcard_r", 1028), ("clat", 1029), ("loop_radio", 1030),
    ("mediadrm", 1031), ("package_info", 1032), ("sdcard_pics", 1033), ("sdcard_av", 1034),
    ("sdcard_all", 1035), ("logd", 1036), ("shared_relro", 1037), ("dbus", 1038), ("tlsdate", 1039),
    ("mediaex", 1040), ("audioserver", 1041), ("metrics_coll", 1042), ("metricsd", 1043),
    ("webserv", 1044), ("debuggerd", 1045), ("mediacodec", 1046), ("cameraserver", 1047),
    ("firewall", 1048), ("trunks", 1049), ("nvram", 1050), ("dns", 1051), ("dns_tether", 1052),
    ("webview_zygote", 1053), ("vehicle_network", 1054), ("media_audio", 1055), ("media_video", 1056),
    ("media_image", 1057), ("tombstoned", 1058), ("media_obb", 1059), ("ese", 1060),
    ("ota_update", 1061), ("automotive_evs", 1062), ("lowpan", 1063), ("hsm", 1064),
    ("reserved_disk", 1065), ("statsd", 1066), ("incidentd", 1067), ("secure_element", 1068),
    ("lmkd", 1069), ("llkd", 1070), ("iorapd", 1071), ("gpu_service", 1072), ("network_stack", 1073),
    ("gsid", 1074), ("fsverity_cert", 1075), ("credstore", 1076), ("external_storage", 1077),
    ("ext_data_rw", 1078), ("ext_obb_rw", 1079), ("context_hub", 1080), ("virtualizationservice", 1081),
    ("artd", 1082), ("uwb", 1083), ("thread_network", 1084), ("diced", 1085), ("dmesgd", 1086),
    ("shell", 2000), ("cache", 2001), ("diag", 2002), ("net_bt_admin", 3001), ("net_bt", 3002),
    ("inet", 3003), ("net_raw", 3004), ("net_admin", 3005), ("net_bw_stats", 3006),
    ("net_bw_acct", 3007), ("readproc", 3009), ("wakelock", 3010), ("uhid", 3011),
    ("readtracefs", 3012), ("everybody", 9997), ("misc", 9998), ("nobody", 9999),
];

fn id(s: &str) -> R<u32> {
    if let Ok(n) = s.parse::<u32>() {
        return Ok(n);
    }
    AIDS.iter().find(|(n, _)| *n == s).map(|(_, v)| *v).ok_or_else(|| format!("invalid user or group: '{s}'"))
}

/// `U`, `U:G`, `U.G`, `:G`, `U:` (group = the user's own group, as AIDs have).
fn owner(spec: &str) -> R<(Option<u32>, Option<u32>)> {
    let (u, g) = match spec.split_once(':').or_else(|| spec.split_once('.')) {
        Some((u, g)) => (u, Some(g)),
        None => (spec, None),
    };
    let uid = if u.is_empty() { None } else { Some(id(u)?) };
    let gid = match g {
        None => None,
        Some("") => uid,
        Some(g) => Some(id(g)?),
    };
    Ok((uid, gid))
}

fn chown(op: &mut Op, args: &[String]) -> R<()> {
    let p = parse(args, "Rh", &["--recursive", "--no-dereference"], &["--reference"])?;
    let recursive = p.has("-R") || p.has("--recursive");
    let nofollow = p.has("-h") || p.has("--no-dereference");
    let (spec, paths): (Option<String>, &[String]) = match p.vals.get("--reference") {
        Some(_) => (None, &p.ops[..]),
        None => match p.ops.split_first() {
            Some((m, rest)) => (Some(m.clone()), rest),
            None => return Err("missing operand".into()),
        },
    };
    if paths.is_empty() {
        return Err("missing operand".into());
    }
    let (uid, gid) = match (p.vals.get("--reference"), &spec) {
        (Some(r), _) => match op.reference(r) {
            Ok((_, u, g, _)) => (Some(u), Some(g)),
            Err(e) => {
                op.errors.push(e);
                return Ok(());
            }
        },
        (None, Some(s)) => owner(s)?,
        _ => (None, None),
    };
    op.change(
        paths,
        recursive,
        nofollow,
        true,
        |e| {
            if let Some(u) = uid {
                e.uid = u;
            }
            if let Some(g) = gid {
                e.gid = g;
            }
            Ok(())
        },
        |_| Ok(()), // host files keep the host owner
    );
    Ok(())
}

enum CtxSpec {
    Full(String),
    Raw(Vec<u8>),
    Parts { user: Option<String>, role: Option<String>, ty: Option<String>, range: Option<String> },
}

fn has_nul(v: &[u8]) -> bool {
    v.last() == Some(&0)
}

/// New raw context value: the NUL convention of the existing value (else of the
/// nearest ancestor's, else with NUL) is kept.
fn new_ctx(spec: &CtxSpec, existing: Option<&[u8]>, inherited: Option<&[u8]>) -> R<Vec<u8>> {
    let nul = existing.or(inherited).is_none_or(has_nul);
    let text = match spec {
        CtxSpec::Raw(v) => return Ok(v.clone()),
        CtxSpec::Full(s) => s.clone(),
        CtxSpec::Parts { user, role, ty, range } => {
            let cur = existing.ok_or("no existing context to change")?;
            let cur = String::from_utf8_lossy(cur.strip_suffix(&[0]).unwrap_or(cur)).into_owned();
            let mut f: Vec<String> = cur.splitn(4, ':').map(String::from).collect();
            if f.len() < 4 {
                return Err(format!("invalid context: {cur}"));
            }
            for (k, v) in [(0, user), (1, role), (2, ty), (3, range)] {
                if let Some(v) = v {
                    f[k] = v.clone();
                }
            }
            f.join(":")
        }
    };
    let mut v = text.into_bytes();
    if nul {
        v.push(0);
    }
    Ok(v)
}

fn chcon(op: &mut Op, args: &[String]) -> R<()> {
    let p = parse(args, "Rh", &["--recursive", "--no-dereference"], &["--reference", "-u", "-r", "-t", "-l"])?;
    let recursive = p.has("-R") || p.has("--recursive");
    let nofollow = p.has("-h") || p.has("--no-dereference");
    let parts = ["-u", "-r", "-t", "-l"].iter().any(|k| p.vals.contains_key(*k));
    let (spec, paths): (CtxSpec, &[String]) = if let Some(r) = p.vals.get("--reference") {
        match op.reference(r) {
            Ok((.., Some(v))) => (CtxSpec::Raw(v), &p.ops[..]),
            Ok(_) => {
                op.errors.push(format!("{r}: no SELinux context"));
                return Ok(());
            }
            Err(e) => {
                op.errors.push(e);
                return Ok(());
            }
        }
    } else if parts {
        let g = |k: &str| p.vals.get(k).cloned();
        (CtxSpec::Parts { user: g("-u"), role: g("-r"), ty: g("-t"), range: g("-l") }, &p.ops[..])
    } else {
        match p.ops.split_first() {
            Some((c, rest)) => (CtxSpec::Full(c.clone()), rest),
            None => return Err("missing operand".into()),
        }
    };
    if paths.is_empty() {
        return Err("missing operand".into());
    }
    // Contexts inherited by entries without one, looked up before any change.
    let mut inherited: HashMap<String, Option<Vec<u8>>> = HashMap::new();
    for a in paths {
        if let Ok(Loc::Ws(i, rel)) = op.loc(a) {
            let v = parent_rel(&rel).map(|pr| op.wss[i].inherited_selinux(pr)).transpose().map_err(e2s)?.flatten();
            inherited.insert(a.clone(), v);
        }
    }
    let inh: Option<Vec<u8>> = inherited.values().flatten().next().cloned();
    op.change(
        paths,
        recursive,
        nofollow,
        true,
        |e| {
            let v = new_ctx(&spec, e.xattrs.get(SELINUX).map(Vec::as_slice), inh.as_deref())?;
            e.xattrs.insert(SELINUX.into(), v);
            Ok(())
        },
        |_| Ok(()),
    );
    Ok(())
}

/// setfattr value forms: `0x` hex, `0s` base64, `"text"`, or plain text.
fn attr_value(v: &str) -> R<Vec<u8>> {
    if let Some(h) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        if h.len() % 2 != 0 {
            return Err(format!("bad hex value: {v}"));
        }
        return (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).map_err(|_| format!("bad hex value: {v}")))
            .collect();
    }
    if v.starts_with("0s") || v.starts_with("0S") {
        return Err("base64 values are not supported".into());
    }
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        return Ok(v[1..v.len() - 1].as_bytes().to_vec());
    }
    Ok(v.as_bytes().to_vec())
}

fn setfattr(op: &mut Op, args: &[String]) -> R<()> {
    let p = parse(args, "h", &["--no-dereference"], &["-n", "-v", "-x"])?;
    let nofollow = p.has("-h") || p.has("--no-dereference");
    let (name, value) = match (p.vals.get("-n"), p.vals.get("-x")) {
        (Some(n), None) => (n.clone(), Some(attr_value(p.vals.get("-v").map_or("", String::as_str))?)),
        (None, Some(x)) => (x.clone(), None),
        _ => return Err("expects -n NAME [-v VALUE] or -x NAME".into()),
    };
    op.change(
        &p.ops,
        false,
        nofollow,
        false,
        |e| {
            match &value {
                Some(v) => {
                    e.xattrs.insert(name.clone(), v.clone());
                }
                None => {
                    e.xattrs.remove(&name);
                }
            }
            Ok(())
        },
        |_| Err("extended attributes can only be set inside a workspace".into()),
    );
    Ok(())
}

fn getfattr(op: &mut Op, args: &[String]) -> R<()> {
    let p = parse(args, "h", &["--only-values", "--no-dereference"], &["-n", "-e"])?;
    let name = p.vals.get("-n").ok_or("expects -n NAME")?.clone();
    let only = p.has("--only-values");
    for a in &p.ops {
        let r = (|| -> R<()> {
            let Loc::Ws(i, rel) = op.loc(a)? else {
                return Err(format!("{a}: {name}: No such attribute"));
            };
            let e = op.entry_at(i, &rel)?.ok_or_else(|| format!("{a}: No such file or directory"))?;
            let v = e.xattrs.get(&name).ok_or_else(|| format!("{a}: {name}: No such attribute"))?;
            if only {
                op.out.extend_from_slice(v);
            } else {
                let text = String::from_utf8_lossy(v.strip_suffix(&[0]).unwrap_or(v)).into_owned();
                let _ = write!(op.out, "# file: {a}\n{name}=\"{text}\"\n\n");
            }
            Ok(())
        })();
        if let Err(e) = r {
            op.errors.push(e);
        }
    }
    Ok(())
}

// ── registration ───────────────────────────────────────────────────────────────

/// Runs a file builtin: usage errors stop the run, other failures are warnings.
fn drive(c: &ExecutionContext<'_, Ext>, f: impl FnOnce(&mut Op) -> R<()>) -> ExecutionResult {
    let Some(here) = Here::of(c.shell).cloned() else {
        return failed(c, "not in a tgzx run");
    };
    let cwd = c.shell.working_dir().to_path_buf();
    let (res, errors, out) = {
        let mut g = here.ctx.ws.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut op = Op { wss: &mut g, roots: &here.ctx.roots, cwd, errors: Vec::new(), out: Vec::new() };
        let r = f(&mut op);
        (r, op.errors, op.out)
    };
    if !out.is_empty() {
        let _ = c.stdout().write_all(&out);
    }
    if let Err(usage) = res {
        let _ = writeln!(c.stderr(), "{}: {usage}", c.command_name);
        here.ctx.set_error(super::diag_at(c, &here, usage));
        let mut r = ExecutionResult::new(2);
        r.next_control_flow = brush_core::ExecutionControlFlow::ExitShell;
        return r;
    }
    if errors.is_empty() {
        return ExecutionResult::success();
    }
    for e in &errors {
        let _ = failed(c, e);
    }
    ExecutionResult::general_error()
}

macro_rules! file_builtin {
    ($ty:ident, $desc:literal, $f:ident) => {
        raw_builtin!($ty, $desc);
        impl builtins::Builtin<Ext> for $ty {
            type Error = brush_core::Error;

            async fn execute(self, c: ExecutionContext<'_, Ext>) -> Result<ExecutionResult, Self::Error> {
                if let Some(r) = stop_if_failed(&c) {
                    return Ok(r);
                }
                Ok(drive(&c, |op| $f(op, &self.args)))
            }
        }
    };
}

file_builtin!(Cp, "copy files (meta.db aware)", cp);
file_builtin!(Rm, "remove files (meta.db aware)", rm);
file_builtin!(Mkdir, "make directories (meta.db aware)", mkdir);
file_builtin!(Mv, "move files (meta.db aware)", mv);
file_builtin!(Ln, "make symbolic links (meta.db aware)", ln);
file_builtin!(Touch, "create files or update times (meta.db aware)", touch);
file_builtin!(Readlink, "print symbolic link targets (meta.db aware)", readlink);
file_builtin!(Rsync, "copy file content, keeping the destination's metadata", rsync);
file_builtin!(Chmod, "change mode (meta.db)", chmod);
file_builtin!(Chown, "change owner (meta.db)", chown);
file_builtin!(Chcon, "change SELinux context (meta.db)", chcon);
file_builtin!(Setfattr, "set an extended attribute (meta.db)", setfattr);
file_builtin!(Getfattr, "print an extended attribute (meta.db)", getfattr);

pub(crate) fn register(m: &mut HashMap<String, Registration<Ext>>) {
    m.insert("cp".into(), Registration::of::<Cp>());
    m.insert("rm".into(), Registration::of::<Rm>());
    m.insert("mkdir".into(), Registration::of::<Mkdir>());
    m.insert("mv".into(), Registration::of::<Mv>());
    m.insert("ln".into(), Registration::of::<Ln>());
    m.insert("touch".into(), Registration::of::<Touch>());
    m.insert("readlink".into(), Registration::of::<Readlink>());
    m.insert("rsync".into(), Registration::of::<Rsync>());
    m.insert("chmod".into(), Registration::of::<Chmod>());
    m.insert("chown".into(), Registration::of::<Chown>());
    m.insert("chcon".into(), Registration::of::<Chcon>());
    m.insert("setfattr".into(), Registration::of::<Setfattr>());
    m.insert("getfattr".into(), Registration::of::<Getfattr>());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes() {
        assert_eq!(apply_mode("0755", 0, false).unwrap(), 0o755);
        assert_eq!(apply_mode("u+x", 0o644, false).unwrap(), 0o744);
        assert_eq!(apply_mode("u-s,g-x,o=r", 0o4755, false).unwrap(), 0o744);
        assert_eq!(apply_mode("a+X", 0o644, true).unwrap(), 0o755);
        assert_eq!(apply_mode("+t", 0o755, true).unwrap(), 0o1755);
        assert!(apply_mode("z+x", 0o644, false).is_err());
    }

    #[test]
    fn owners() {
        assert_eq!(owner("0:2000").unwrap(), (Some(0), Some(2000)));
        assert_eq!(owner("system:shell").unwrap(), (Some(1000), Some(2000)));
        assert_eq!(owner("root.root").unwrap(), (Some(0), Some(0)));
        assert_eq!(owner(":1000").unwrap(), (None, Some(1000)));
        assert_eq!(owner("system:").unwrap(), (Some(1000), Some(1000)));
        assert!(owner("nosuch").is_err());
    }

    #[test]
    fn contexts() {
        let full = CtxSpec::Full("u:object_r:a:s0".into());
        assert_eq!(new_ctx(&full, Some(b"u:object_r:b:s0"), None).unwrap(), b"u:object_r:a:s0");
        assert_eq!(new_ctx(&full, Some(b"u:object_r:b:s0\0"), None).unwrap(), b"u:object_r:a:s0\0");
        assert_eq!(new_ctx(&full, None, Some(b"x")).unwrap(), b"u:object_r:a:s0");
        assert_eq!(new_ctx(&full, None, None).unwrap(), b"u:object_r:a:s0\0");
        let parts = CtxSpec::Parts { user: None, role: None, ty: Some("t".into()), range: None };
        assert_eq!(new_ctx(&parts, Some(b"u:object_r:b:s0:c1,c2\0"), None).unwrap(), b"u:object_r:t:s0:c1,c2\0");
    }

    #[test]
    fn options() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let p = parse(&a(&["-fr", "x", "--reference=r", "y"]), "fr", &[], &["--reference"]).unwrap();
        assert!(p.has("-f") && p.has("-r"));
        assert_eq!(p.vals["--reference"], "r");
        assert_eq!(p.ops, ["x", "y"]);
        assert!(parse(&a(&["-z"]), "fr", &[], &[]).unwrap_err().contains("-z"));
        assert!(parse(&a(&["--sparse=always"]), "", &[], &[]).unwrap_err().contains("--sparse"));
        let p = parse(&a(&["-m0755", "d"]), "p", &[], &["-m"]).unwrap();
        assert_eq!(p.vals["-m"], "0755");
    }
}
