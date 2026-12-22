//! Archive builtins: zip, unzip, xz (decompress), zipalign.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use brush_core::builtins::Registration;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use super::io::{broken_down, fail, glob_match, has_glob, opts, usage, Io, R};
use crate::engine::Ext;

fn ze(arg: &str, e: impl std::fmt::Display) -> super::io::E {
    fail(format!("{arg}: {e}"))
}

fn zip_time(p: &Path) -> zip::DateTime {
    let t = fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs() as i64);
    let (y, mo, d, h, mi, s, _, _) = broken_down(t);
    zip::DateTime::from_date_and_time(y.clamp(1980, 2107) as u16, mo as u8, d as u8, h as u8, mi as u8, s as u8)
        .unwrap_or_default()
}

/// A temp file next to `dst`, renamed over it on success.
fn temp_beside(dst: &Path) -> PathBuf {
    let name = dst.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    dst.with_file_name(format!(".{name}.tgzx-tmp-{}", std::process::id()))
}

/// Expands an operand the way zip does: an existing path as is, else a wildcard in the
/// last component matched against its directory.
fn expand(io: &Io, arg: &str) -> R<Vec<(String, PathBuf)>> {
    let host = io.host(arg)?.ok_or_else(|| fail(format!("{arg}: not a file")))?;
    if fs::symlink_metadata(&host).is_ok() || !has_glob(arg) {
        return Ok(vec![(arg.to_string(), host)]);
    }
    let (dir_arg, pat) = match arg.rfind('/') {
        Some(i) => (&arg[..=i], &arg[i + 1..]),
        None => ("", arg),
    };
    if has_glob(dir_arg) {
        return Err(usage(format!("{arg}: wildcards are only supported in the last path component")));
    }
    let dir = host.parent().map(Path::to_path_buf).unwrap_or_default();
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if glob_match(pat.as_bytes(), n.as_bytes(), false) && !n.starts_with('.') {
                out.push((format!("{dir_arg}{n}"), e.path()));
            }
        }
    }
    out.sort();
    Ok(out)
}

fn entry_name(arg: &str, junk: bool) -> String {
    if junk {
        return super::basename(arg, None);
    }
    let mut s = arg.trim_start_matches('/');
    while let Some(r) = s.strip_prefix("./") {
        s = r;
    }
    s.to_string()
}

fn zip(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "qj0gr9X", "", &[], false)?;
    let Some((zarg, files)) = o.ops.split_first() else { return Err(usage("missing zip file")) };
    let zpath = io.host_w(zarg)?.ok_or_else(|| fail(format!("{zarg}: not a file")))?;
    let method = if o.has('0') { CompressionMethod::Stored } else { CompressionMethod::Deflated };
    // name → host path, in operand order.
    let mut new: Vec<(String, PathBuf)> = Vec::new();
    let mut st = 0;
    for f in files {
        let found = expand(io, f)?;
        if found.is_empty() {
            st = io.soft(fail(format!("{f}: name not matched")))?;
            continue;
        }
        for (a, p) in found {
            if p.is_dir() {
                if o.has('r') {
                    let mut stack = vec![(a.trim_end_matches('/').to_string(), p)];
                    while let Some((a, p)) = stack.pop() {
                        new.push((format!("{}/", entry_name(&a, false)), p.clone()));
                        let mut kids: Vec<_> = fs::read_dir(&p).map_err(|e| ze(&a, e))?.flatten().collect();
                        kids.sort_by_key(|e| std::cmp::Reverse(e.file_name()));
                        for k in kids {
                            let ka = format!("{a}/{}", k.file_name().to_string_lossy());
                            if k.path().is_dir() {
                                stack.push((ka, k.path()));
                            } else {
                                new.push((entry_name(&ka, false), k.path()));
                            }
                        }
                    }
                } else if !o.has('j') {
                    new.push((format!("{}/", entry_name(a.trim_end_matches('/'), false)), p));
                }
            } else {
                new.push((entry_name(&a, o.has('j')), p));
            }
        }
    }
    let tmp = temp_beside(&zpath);
    let res = (|| -> R<()> {
        let out = fs::File::create(&tmp).map_err(|e| ze(zarg, e))?;
        let mut w = ZipWriter::new(out);
        let mut pending: HashMap<String, PathBuf> = new.iter().cloned().collect();
        let add = |w: &mut ZipWriter<fs::File>, name: &str, p: &Path, quiet: bool, out: &mut Vec<u8>| -> R<()> {
            let opts = SimpleFileOptions::default()
                .compression_method(method)
                .last_modified_time(zip_time(p))
                .unix_permissions(if name.ends_with('/') { 0o755 } else { 0o644 });
            if name.ends_with('/') {
                w.add_directory(name, opts).map_err(|e| ze(name, e))?;
            } else {
                w.start_file(name, opts).map_err(|e| ze(name, e))?;
                tgzx_workspace::readable(p).map_err(|e| ze(name, e))?;
                let mut f = fs::File::open(p).map_err(|e| ze(name, e))?;
                std::io::copy(&mut f, w).map_err(|e| ze(name, e))?;
            }
            if !quiet {
                out.extend_from_slice(format!("  adding: {name}\n").as_bytes());
            }
            Ok(())
        };
        let mut log = Vec::new();
        if zpath.exists() {
            tgzx_workspace::readable(&zpath).map_err(|e| ze(zarg, e))?;
            let f = fs::File::open(&zpath).map_err(|e| ze(zarg, e))?;
            let mut a = ZipArchive::new(f).map_err(|e| ze(zarg, e))?;
            for i in 0..a.len() {
                let name = a.name_for_index(i).unwrap_or_default().to_string();
                if let Some(p) = pending.remove(&name) {
                    add(&mut w, &name, &p, o.has('q'), &mut log)?;
                } else {
                    let raw = a.by_index_raw(i).map_err(|e| ze(zarg, e))?;
                    w.raw_copy_file(raw).map_err(|e| ze(zarg, e))?;
                }
            }
        }
        for (name, _) in &new {
            if let Some(p) = pending.remove(name) {
                add(&mut w, name, &p, o.has('q'), &mut log)?;
            }
        }
        w.finish().map_err(|e| ze(zarg, e))?;
        fs::rename(&tmp, &zpath).map_err(|e| ze(zarg, e))?;
        io.out.extend_from_slice(&log);
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res?;
    Ok(st)
}

fn unzip(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "oqnj", "dx", &[], false)?;
    let Some((zarg, pats)) = o.ops.split_first() else { return Err(usage("missing zip file")) };
    let excl: Vec<&str> = o.all('x').collect();
    let zpath = io.host(zarg)?.ok_or_else(|| fail(format!("{zarg}: not a file")))?;
    let dest_arg = o.val('d').unwrap_or(".");
    let dest = io.host_w(dest_arg)?.ok_or_else(|| fail(format!("{dest_arg}: not a dir")))?;
    tgzx_workspace::readable(&zpath).map_err(|e| ze(zarg, e))?;
    let f = fs::File::open(&zpath).map_err(|e| ze(zarg, e))?;
    let mut a = ZipArchive::new(f).map_err(|e| ze(zarg, e))?;
    fs::create_dir_all(&dest).map_err(|e| ze(dest_arg, e))?;
    if !o.has('q') {
        io.out.extend_from_slice(format!("Archive:  {zarg}\n").as_bytes());
    }
    let mut matched = vec![false; pats.len()];
    let mut st = 0;
    for i in 0..a.len() {
        let mut e = a.by_index(i).map_err(|e| ze(zarg, e))?;
        let name = e.name().to_string();
        let hit: Vec<usize> =
            pats.iter().enumerate().filter(|(_, p)| glob_match(p.as_bytes(), name.as_bytes(), true)).map(|x| x.0).collect();
        if !pats.is_empty() && hit.is_empty() {
            continue;
        }
        if excl.iter().any(|x| glob_match(x.as_bytes(), name.as_bytes(), true)) {
            continue;
        }
        hit.iter().for_each(|&k| matched[k] = true);
        let Some(rel) = e.enclosed_name() else {
            st = io.soft(fail(format!("{name}: skipped, path leaves the destination")))?;
            continue;
        };
        let rel = if o.has('j') { PathBuf::from(rel.file_name().unwrap_or_default()) } else { rel };
        let target = dest.join(&rel);
        if e.is_dir() {
            if !o.has('j') {
                fs::create_dir_all(&target).map_err(|x| ze(&name, x))?;
            }
            continue;
        }
        if target.exists() && o.has('n') {
            continue;
        }
        if let Some(p) = target.parent() {
            fs::create_dir_all(p).map_err(|x| ze(&name, x))?;
        }
        tgzx_workspace::release(&target).map_err(|x| ze(&name, x))?;
        let mut out = fs::File::create(&target).map_err(|x| ze(&name, x))?;
        std::io::copy(&mut e, &mut out).map_err(|x| ze(&name, x))?;
        if !o.has('q') {
            io.out.extend_from_slice(format!("  inflating: {}/{}\n", dest_arg, rel.to_string_lossy()).as_bytes());
        }
    }
    for (k, m) in matched.iter().enumerate() {
        if !m {
            io.errors.push(format!("caution: filename not matched:  {}", pats[k]));
            st = 11;
        }
    }
    Ok(st)
}

fn xz(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "dkfcqv", "T", &[], false)?;
    if !o.has('d') {
        return Err(usage("only decompression (-d) is supported"));
    }
    let mut st = 0;
    let srcs: Vec<String> = if o.ops.is_empty() { vec!["-".into()] } else { o.ops.clone() };
    for f in &srcs {
        let res = (|| -> R<()> {
            let data = io.read(f)?;
            let mut out = Vec::new();
            lzma_rust2::XzReader::new(&data[..], true).read_to_end(&mut out).map_err(|e| ze(f, e))?;
            if o.has('c') || f == "-" {
                io.out.extend_from_slice(&out);
                return Ok(());
            }
            let target = if let Some(b) = f.strip_suffix(".xz") {
                b.to_string()
            } else if let Some(b) = f.strip_suffix(".txz") {
                format!("{b}.tar")
            } else {
                return Err(fail(format!("{f}: filename has an unknown suffix, skipping")));
            };
            let tp = io.host_w(&target)?.ok_or_else(|| fail(format!("{target}: not a file")))?;
            if tp.exists() && !o.has('f') {
                return Err(fail(format!("{target}: file exists")));
            }
            tgzx_workspace::release(&tp).map_err(|e| ze(&target, e))?;
            fs::write(&tp, &out).map_err(|e| ze(&target, e))?;
            if !o.has('k') {
                let sp = io.host_w(f)?.ok_or_else(|| fail(format!("{f}: not a file")))?;
                fs::remove_file(sp).map_err(|e| ze(f, e))?;
            }
            Ok(())
        })();
        if let Err(e) = res {
            st = io.soft(e)?;
        }
    }
    Ok(st)
}

fn zipalign(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "fvpcz", "", &[], false)?;
    let need = if o.has('c') { 2 } else { 3 };
    if o.ops.len() != need {
        return Err(usage("usage: zipalign [-f] [-p] [-v] align in out | zipalign -c [-p] [-v] align in"));
    }
    let align: u16 = o.ops[0].parse().ok().filter(|&a: &u16| a > 0).ok_or_else(|| usage("invalid alignment"))?;
    let in_arg = &o.ops[1];
    let inp = io.host(in_arg)?.ok_or_else(|| fail(format!("{in_arg}: not a file")))?;
    tgzx_workspace::readable(&inp).map_err(|e| ze(in_arg, e))?;
    let f = fs::File::open(&inp).map_err(|e| ze(in_arg, e))?;
    let mut a = ZipArchive::new(f).map_err(|e| ze(in_arg, e))?;
    let want = |name: &str| if o.has('p') && name.ends_with(".so") { 4096 } else { u64::from(align) };
    if o.has('c') {
        let mut ok = true;
        for i in 0..a.len() {
            let e = a.by_index_raw(i).map_err(|e| ze(in_arg, e))?;
            if e.compression() == CompressionMethod::Stored && e.data_start() % want(e.name()) != 0 {
                ok = false;
                if o.has('v') {
                    io.out.extend_from_slice(format!("{} (BAD - {})\n", e.name(), e.data_start()).as_bytes());
                }
            }
        }
        if o.has('v') {
            io.out.extend_from_slice(if ok { b"Verification succesful\n" } else { b"Verification FAILED\n" });
        }
        return Ok(if ok { 0 } else { 1 });
    }
    let out_arg = &o.ops[2];
    let outp = io.host_w(out_arg)?.ok_or_else(|| fail(format!("{out_arg}: not a file")))?;
    if outp.exists() && !o.has('f') {
        return Err(fail(format!("output file '{out_arg}' exists")));
    }
    let tmp = temp_beside(&outp);
    let res = (|| -> R<()> {
        let mut w = ZipWriter::new(fs::File::create(&tmp).map_err(|e| ze(out_arg, e))?);
        for i in 0..a.len() {
            let stored = a.by_index_raw(i).map_err(|e| ze(in_arg, e))?.compression() == CompressionMethod::Stored;
            if !stored {
                let raw = a.by_index_raw(i).map_err(|e| ze(in_arg, e))?;
                w.raw_copy_file(raw).map_err(|e| ze(out_arg, e))?;
                continue;
            }
            let mut e = a.by_index(i).map_err(|e| ze(in_arg, e))?;
            let name = e.name().to_string();
            let al = want(&name) as u16;
            let mut opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored).with_alignment(al);
            if let Some(t) = e.last_modified() {
                opts = opts.last_modified_time(t);
            }
            if let Some(m) = e.unix_mode() {
                opts = opts.unix_permissions(m);
            }
            if e.is_dir() {
                w.add_directory(name.as_str(), opts).map_err(|x| ze(&name, x))?;
                continue;
            }
            let mut data = Vec::new();
            e.read_to_end(&mut data).map_err(|x| ze(&name, x))?;
            w.start_file(name.as_str(), opts).map_err(|x| ze(&name, x))?;
            w.write_all(&data).map_err(|x| ze(&name, x))?;
            if o.has('v') {
                io.out.extend_from_slice(format!("{name} (OK)\n").as_bytes());
            }
        }
        w.finish().map_err(|e| ze(out_arg, e))?;
        fs::rename(&tmp, &outp).map_err(|e| ze(out_arg, e))?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res?;
    if o.has('v') {
        io.out.extend_from_slice(b"Verification succesful\n");
    }
    Ok(0)
}

io_builtin!(Zip, "add files to a zip archive", zip);
io_builtin!(Unzip, "extract a zip archive", unzip);
io_builtin!(Xz, "decompress .xz files", xz);
io_builtin!(Zipalign, "align stored zip entries", zipalign);

pub(crate) fn register(m: &mut HashMap<String, Registration<Ext>>) {
    m.insert("zip".into(), Registration::of::<Zip>());
    m.insert("unzip".into(), Registration::of::<Unzip>());
    m.insert("xz".into(), Registration::of::<Xz>());
    m.insert("zipalign".into(), Registration::of::<Zipalign>());
}
