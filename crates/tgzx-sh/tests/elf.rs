//! `patchelf --add-needed` / `--print-needed`: the ELF change itself and the builtin.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use tgzx_sh::elf::{add_needed, needed};
use tgzx_sh::{run_script, supported_commands, RunOptions, RunReport};
use tgzx_workspace::{Entry, Kind, Workspace};

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_PHDR: u32 = 6;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const DT_SONAME: i64 = 14;

// ── fixture: a tiny shared object, written field by field ────────────────────

struct W {
    is64: bool,
    v: Vec<u8>,
}

impl W {
    fn u16(&mut self, x: u16) {
        self.v.extend(x.to_le_bytes());
    }
    fn u32(&mut self, x: u32) {
        self.v.extend(x.to_le_bytes());
    }
    /// An address-sized field.
    fn word(&mut self, x: u64) {
        if self.is64 {
            self.v.extend(x.to_le_bytes());
        } else {
            self.v.extend((x as u32).to_le_bytes());
        }
    }
    fn ph(&mut self, ty: u32, flags: u32, off: u64, vaddr: u64, filesz: u64, memsz: u64, align: u64) {
        self.u32(ty);
        if self.is64 {
            self.u32(flags);
        }
        for x in [off, vaddr, vaddr, filesz, memsz] {
            self.word(x);
        }
        if !self.is64 {
            self.u32(flags);
        }
        self.word(align);
    }
    fn sh(&mut self, name: u32, ty: u32, addr: u64, off: u64, size: u64, entsize: u64) {
        self.u32(name);
        self.u32(ty);
        for x in [2, addr, off, size] {
            self.word(x);
        }
        self.u32(0);
        self.u32(0);
        self.word(1);
        self.word(entsize);
    }
}

const DYNSTR: &[u8] = b"\0libc.so\0libm.so\0self.so\0";
const SHSTR: &[u8] = b"\0.dynstr\0.dynamic\0.shstrtab\0";
/// Where the second segment is loaded, relative to its place in the file.
const DATA_SHIFT: u64 = 0x1000;

/// A shared object with two segments, a dynamic section naming libc.so and libm.so, and
/// section headers. `dynamic: false` leaves the dynamic segment out (a static binary).
fn elf(is64: bool, dynamic: bool) -> Vec<u8> {
    let (ehsize, phsize, dynsize): (u64, u64, u64) = if is64 { (64, 56, 16) } else { (52, 32, 8) };
    let phnum = if dynamic { 4 } else { 3 };
    let str_off = ehsize + phsize * 4;
    let dyn_off = 0x200u64;
    let entries: Vec<(i64, u64)> = vec![
        (DT_NEEDED, 1),
        (DT_NEEDED, 9),
        (DT_SONAME, 17),
        (DT_STRTAB, str_off),
        (DT_STRSZ, DYNSTR.len() as u64),
        (21, 0),
        (0x6fff_fffb, 1),
        (0, 0),
    ];
    let dyn_len = entries.len() as u64 * dynsize;
    let shstr_off = dyn_off + dyn_len;
    let sh_off = (shstr_off + SHSTR.len() as u64 + 7) & !7;

    let mut w = W { is64, v: vec![0x7f, b'E', b'L', b'F', if is64 { 2 } else { 1 }, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0] };
    w.u16(3);
    w.u16(if is64 { 183 } else { 40 });
    w.u32(1);
    w.word(0);
    w.word(ehsize);
    w.word(sh_off);
    w.u32(0);
    w.u16(ehsize as u16);
    w.u16(phsize as u16);
    w.u16(phnum);
    w.u16(if is64 { 64 } else { 40 });
    w.u16(4);
    w.u16(3);
    assert_eq!(w.v.len() as u64, ehsize);
    w.ph(PT_PHDR, 4, ehsize, ehsize, phsize * u64::from(phnum), phsize * u64::from(phnum), 8);
    w.ph(PT_LOAD, 5, 0, 0, dyn_off, dyn_off, 0x1000);
    w.ph(PT_LOAD, 6, dyn_off, dyn_off + DATA_SHIFT, dyn_len, dyn_len + 0x100, 0x1000);
    if dynamic {
        w.ph(PT_DYNAMIC, 6, dyn_off, dyn_off + DATA_SHIFT, dyn_len, dyn_len, 8);
    }
    w.v.resize(str_off as usize, 0);
    w.v.extend(DYNSTR);
    // "code": bytes that must come through untouched
    while (w.v.len() as u64) < dyn_off {
        w.v.push((w.v.len() * 7 + 3) as u8);
    }
    for (tag, val) in &entries {
        w.word(*tag as u64);
        w.word(*val);
    }
    w.v.extend(SHSTR);
    w.v.resize(sh_off as usize, 0);
    w.sh(0, 0, 0, 0, 0, 0);
    w.sh(1, 3, str_off, str_off, DYNSTR.len() as u64, 0);
    w.sh(9, 6, dyn_off + DATA_SHIFT, dyn_off, dyn_len, dynsize);
    w.sh(18, 3, 0, shstr_off, SHSTR.len() as u64, 0);
    w.v
}

// ── an independent reader, to look at what the change produced ───────────────

#[derive(Clone, Debug, PartialEq)]
struct Ph {
    ty: u32,
    flags: u32,
    off: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

struct View {
    phoff: u64,
    shoff: u64,
    phs: Vec<Ph>,
    dynamic: Vec<(i64, u64)>,
    /// (type, address, offset, size) of every section.
    sections: Vec<(u32, u64, u64, u64)>,
    data: Vec<u8>,
}

fn rd(d: &[u8], off: u64, n: usize) -> u64 {
    let mut b = [0u8; 8];
    b[..n].copy_from_slice(&d[off as usize..off as usize + n]);
    u64::from_le_bytes(b)
}

impl View {
    fn of(d: &[u8]) -> View {
        let is64 = d[4] == 2;
        let w = if is64 { 8 } else { 4 };
        let (phoff, shoff) = if is64 { (rd(d, 32, 8), rd(d, 40, 8)) } else { (rd(d, 28, 4), rd(d, 32, 4)) };
        let (phentsize, phnum, shentsize, shnum) =
            if is64 { (rd(d, 54, 2), rd(d, 56, 2), rd(d, 58, 2), rd(d, 60, 2)) } else { (rd(d, 42, 2), rd(d, 44, 2), rd(d, 46, 2), rd(d, 48, 2)) };
        let mut phs = Vec::new();
        for i in 0..phnum {
            let p = phoff + i * phentsize;
            phs.push(if is64 {
                Ph { ty: rd(d, p, 4) as u32, flags: rd(d, p + 4, 4) as u32, off: rd(d, p + 8, 8), vaddr: rd(d, p + 16, 8), filesz: rd(d, p + 32, 8), memsz: rd(d, p + 40, 8), align: rd(d, p + 48, 8) }
            } else {
                Ph { ty: rd(d, p, 4) as u32, off: rd(d, p + 4, 4), vaddr: rd(d, p + 8, 4), filesz: rd(d, p + 16, 4), memsz: rd(d, p + 20, 4), flags: rd(d, p + 24, 4) as u32, align: rd(d, p + 28, 4) }
            });
        }
        let mut dynamic = Vec::new();
        if let Some(dy) = phs.iter().find(|p| p.ty == PT_DYNAMIC) {
            let mut o = dy.off;
            loop {
                let tag = if is64 { rd(d, o, 8) as i64 } else { i64::from(rd(d, o, 4) as u32 as i32) };
                if tag == 0 {
                    break;
                }
                dynamic.push((tag, rd(d, o + w as u64, w)));
                o += 2 * w as u64;
            }
        }
        let mut sections = Vec::new();
        for i in 0..shnum {
            let s = shoff + i * shentsize;
            sections.push(if is64 {
                (rd(d, s + 4, 4) as u32, rd(d, s + 16, 8), rd(d, s + 24, 8), rd(d, s + 32, 8))
            } else {
                (rd(d, s + 4, 4) as u32, rd(d, s + 12, 4), rd(d, s + 16, 4), rd(d, s + 20, 4))
            });
        }
        View { phoff, shoff, phs, dynamic, sections, data: d.to_vec() }
    }

    fn loads(&self) -> Vec<&Ph> {
        self.phs.iter().filter(|p| p.ty == PT_LOAD).collect()
    }

    /// File offset of a loaded address, the way a loader maps the file.
    fn at(&self, vaddr: u64) -> u64 {
        let l = self.loads().into_iter().find(|p| vaddr >= p.vaddr && vaddr < p.vaddr + p.filesz).unwrap_or_else(|| panic!("{vaddr:#x} is not in a loaded segment"));
        vaddr - l.vaddr + l.off
    }

    fn val(&self, tag: i64) -> u64 {
        self.dynamic.iter().find(|d| d.0 == tag).unwrap().1
    }

    fn string(&self, at: u64) -> String {
        assert!(at < self.val(DT_STRSZ));
        let o = (self.at(self.val(DT_STRTAB)) + at) as usize;
        let end = self.data[o..].iter().position(|&b| b == 0).unwrap();
        String::from_utf8(self.data[o..o + end].to_vec()).unwrap()
    }

    fn needed(&self) -> Vec<String> {
        self.dynamic.iter().filter(|d| d.0 == DT_NEEDED).map(|d| self.string(d.1)).collect()
    }
}

fn check_patched(orig: &[u8], out: &[u8], expect: &[&str]) {
    let (a, b) = (View::of(orig), View::of(out));
    assert_eq!(b.needed(), expect);
    assert_eq!(needed(out).unwrap(), expect);

    // every other dynamic entry is still there, in order (the string table moved)
    let rest = |v: &View, skip: usize| -> Vec<(i64, u64)> {
        v.dynamic.iter().skip(skip).map(|&(t, x)| if t == DT_STRTAB || t == DT_STRSZ { (t, 0) } else { (t, x) }).collect()
    };
    assert_eq!(rest(&b, expect.len() - 2), rest(&a, 0));
    assert_eq!(b.string(b.val(DT_SONAME)), "self.so");

    // the segments of the original are unchanged; one loaded segment was added, last
    let other = |v: &View| -> Vec<Ph> { v.phs.iter().filter(|p| p.ty != PT_PHDR && p.ty != PT_DYNAMIC).cloned().collect() };
    let (pa, pb) = (other(&a), other(&b));
    assert_eq!(pb.len(), pa.len() + 1);
    let added: Vec<&Ph> = pb.iter().filter(|p| !pa.contains(p)).collect();
    assert_eq!(added.len(), 1);
    let new = added[0];
    assert_eq!((new.ty, new.flags), (PT_LOAD, 6));
    assert_eq!(pb.iter().filter(|p| pa.contains(p)).cloned().collect::<Vec<_>>(), pa);
    let loads = b.loads();
    assert_eq!(loads.last().unwrap(), &new);
    for w in loads.windows(2) {
        assert!(w[0].vaddr + w[0].memsz <= w[1].vaddr, "segments overlap or are out of order");
        assert!(w[0].off + w[0].filesz <= w[1].off);
    }
    assert_eq!(new.vaddr % new.align, new.off % new.align);
    // the program headers are found at "load address + e_phoff" too
    assert_eq!(new.vaddr - new.off, loads[0].vaddr - loads[0].off);
    assert_eq!(new.off + new.filesz, out.len() as u64);

    let inside = |p: &Ph| p.off >= new.off && p.off + p.filesz <= new.off + new.filesz && p.vaddr - p.off == new.vaddr - new.off;
    let phdr = b.phs.iter().find(|p| p.ty == PT_PHDR).unwrap();
    assert!(inside(phdr));
    assert_eq!(phdr.off, b.phoff);
    assert_eq!(phdr.filesz, (b.phs.len() * if out[4] == 2 { 56 } else { 32 }) as u64);
    let dy = b.phs.iter().find(|p| p.ty == PT_DYNAMIC).unwrap();
    assert!(inside(dy));
    assert!(b.at(b.val(DT_STRTAB)) >= new.off);

    // nothing between the old program headers and the section headers changed
    let body = (a.phoff as usize + a.phs.len() * if orig[4] == 2 { 56 } else { 32 })..a.shoff as usize;
    assert!(out[body.clone()] == orig[body]);
    assert_eq!(b.shoff, a.shoff);
    // the section headers follow the two tables that moved
    assert_eq!(b.sections.len(), a.sections.len());
    assert_eq!(b.sections[1], (3, b.val(DT_STRTAB), b.at(b.val(DT_STRTAB)), b.val(DT_STRSZ)));
    assert_eq!(b.sections[2], (6, dy.vaddr, dy.off, dy.filesz));
    assert_eq!(b.sections[3], a.sections[3]);
}

#[test]
fn needed_lists_the_libraries_in_order() {
    for is64 in [true, false] {
        assert_eq!(needed(&elf(is64, true)).unwrap(), ["libc.so", "libm.so"]);
    }
}

#[test]
fn add_needed_puts_the_library_first_and_keeps_the_rest() {
    for is64 in [true, false] {
        let orig = elf(is64, true);
        let out = add_needed(&orig, "libshim.so").unwrap().expect("changed");
        check_patched(&orig, &out, &["libshim.so", "libc.so", "libm.so"]);
    }
}

#[test]
fn add_needed_twice_adds_nothing_and_a_second_library_goes_in_front() {
    for is64 in [true, false] {
        let one = add_needed(&elf(is64, true), "libshim.so").unwrap().unwrap();
        assert!(add_needed(&one, "libshim.so").unwrap().is_none());
        assert!(add_needed(&one, "libc.so").unwrap().is_none());
        let two = add_needed(&one, "libother.so").unwrap().unwrap();
        let v = View::of(&two);
        assert_eq!(v.needed(), ["libother.so", "libshim.so", "libc.so", "libm.so"]);
        assert_eq!(v.string(v.val(DT_SONAME)), "self.so");
        assert_eq!(v.loads().len(), 4);
    }
}

#[test]
fn files_that_cannot_be_changed_are_refused_with_the_reason() {
    let e = |d: &[u8]| add_needed(d, "libshim.so").unwrap_err();
    assert!(e(b"#!/bin/sh\necho not a binary at all, just a script that is long enough\n").contains("not an ELF"));
    assert!(e(&elf(true, false)).contains("static"), "{}", e(&elf(true, false)));
    assert!(needed(&elf(false, false)).unwrap_err().contains("static"));
    let mut big = elf(true, true);
    big[5] = 2;
    assert!(e(&big).contains("big-endian"));
    let whole = elf(true, true);
    assert!(e(&whole[..0x180]).contains("truncated"), "{}", e(&whole[..0x180]));
    let mut object = elf(false, true);
    object[16] = 1;
    assert!(e(&object).contains("not an executable"));
    assert!(add_needed(&whole, "").is_err());
}

// ── the builtin ──────────────────────────────────────────────────────────────

const VND: &[u8] = b"u:object_r:vendor_file:s0";

struct T {
    _t: tempfile::TempDir,
    root: PathBuf,
    ws: PathBuf,
}

fn setup() -> T {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().to_path_buf();
    let ws = root.join("ws0");
    Workspace::create(&ws).unwrap();
    fs::create_dir_all(root.join("res")).unwrap();
    T { _t: t, root, ws }
}

fn add(t: &T, path: &str, kind: Kind, mode: u16, content: &[u8]) -> Entry {
    let mut w = Workspace::open(&t.ws).unwrap();
    let mut xattrs = BTreeMap::new();
    xattrs.insert("security.selinux".to_string(), b"u:object_r:hal_bluetooth_default_exec:s0".to_vec());
    xattrs.insert("security.capability".to_string(), vec![1, 0, 0, 2, 0x20, 0, 0, 0]);
    let e = Entry { path: path.into(), kind, mode, uid: 0, gid: 2000, mtime: 1_234, mtime_nsec: 5, target: None, rdev: 0, xattrs, source: None };
    let host = w.host_path(path).unwrap();
    match kind {
        Kind::Dir => fs::create_dir_all(&host).unwrap(),
        _ => fs::write(&host, content).unwrap(),
    }
    w.put(&e).unwrap();
    e
}

fn run(t: &T, script: &str) -> RunReport {
    let s = t.root.join("s.sh");
    fs::write(&s, script).unwrap();
    let opts = RunOptions {
        cwd: t.root.clone(),
        workspaces: vec![t.ws.clone()],
        resources: vec![t.root.join("res")],
        scratch: t.root.join("scratch"),
        env: vec![],
        aliases: vec![],
    };
    run_script(&s, &[t.ws.join("tree").to_string_lossy().into_owned()], &opts).unwrap()
}

fn content(t: &T, path: &str) -> Vec<u8> {
    fs::read(Workspace::open(&t.ws).unwrap().host_path(path).unwrap()).unwrap()
}

#[test]
fn patchelf_is_a_command_scripts_may_use() {
    assert!(supported_commands().contains("patchelf"));
    let t = setup();
    let r = run(&t, "command -v patchelf > /dev/null || exit 7\n");
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_eq!(r.exit_code, 0);
}

#[test]
fn builtin_adds_the_library_and_keeps_the_file_metadata() {
    let t = setup();
    add(&t, "bin", Kind::Dir, 0o755, b"");
    let before = add(&t, "bin/hal", Kind::File, 0o755, &elf(true, true));
    let r = run(
        &t,
        "set -e\n\
         [ \"$(patchelf --print-needed \"$1/bin/hal\" | head -n 1)\" = libc.so ]\n\
         sudo patchelf --add-needed libshim.so \"$1/bin/hal\"\n\
         [ \"$(patchelf --print-needed \"$1/bin/hal\" | head -n 1)\" = libshim.so ]\n\
         [ \"$(patchelf --print-needed \"$1/bin/hal\" | wc -l)\" = 3 ]\n",
    );
    assert!(r.error.is_none(), "{:?}", r.error);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_eq!(r.exit_code, 0);
    let once = content(&t, "bin/hal");
    check_patched(&elf(true, true), &once, &["libshim.so", "libc.so", "libm.so"]);
    let after = Workspace::open(&t.ws).unwrap().get("bin/hal").unwrap().unwrap();
    assert_eq!((after.mode, after.uid, after.gid, &after.xattrs, after.kind), (before.mode, before.uid, before.gid, &before.xattrs, before.kind));

    // a second run changes nothing
    let r = run(&t, "patchelf --add-needed libshim.so \"$1/bin/hal\" || exit 7\n");
    assert_eq!(r.exit_code, 0);
    assert!(content(&t, "bin/hal") == once);
}

#[test]
fn builtin_reports_files_it_cannot_change() {
    let t = setup();
    add(&t, "etc", Kind::Dir, 0o755, b"");
    add(&t, "etc/a.rc", Kind::File, 0o644, b"service a /vendor/bin/a\n    class hal\n    user system\n    group system\n");
    add(&t, "etc/static", Kind::File, 0o755, &elf(false, false));
    let r = run(&t, "patchelf --add-needed libshim.so \"$1/etc/a.rc\" || echo failed > /dev/null\npatchelf --add-needed libshim.so \"$1/etc/static\" || exit 9\n");
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_eq!(r.exit_code, 9);
    let w: Vec<&str> = r.warnings.iter().map(|d| d.message.as_str()).collect();
    assert!(w.iter().any(|m| m.contains("a.rc") && m.contains("not an ELF")), "{w:?}");
    assert!(w.iter().any(|m| m.contains("static")), "{w:?}");
    assert!(content(&t, "etc/a.rc").starts_with(b"service a"));
    assert!(content(&t, "etc/static") == elf(false, false));

    // a form this command does not have stops the run, like other builtins
    let r = run(&t, "patchelf --set-rpath /x \"$1/etc/static\"\necho after\n");
    assert!(r.error.is_some());
}
