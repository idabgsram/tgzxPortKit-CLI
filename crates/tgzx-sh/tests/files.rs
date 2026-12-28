use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use tgzx_sh::{run_script, RunOptions, RunReport};
use tgzx_workspace::{Entry, Kind, Workspace};

const SYS: &[u8] = b"u:object_r:system_file:s0\0";
const VND: &[u8] = b"u:object_r:vendor_file:s0";

struct T {
    _t: tempfile::TempDir,
    root: PathBuf,
    ws: Vec<PathBuf>,
    res: PathBuf,
}

fn setup(n: usize) -> T {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().to_path_buf();
    let mut ws = Vec::new();
    for i in 0..n {
        let d = root.join(format!("ws{i}"));
        let mut w = Workspace::create(&d).unwrap();
        let mut r = w.get("").unwrap().unwrap();
        r.xattrs.insert("security.selinux".into(), if i == 0 { SYS.to_vec() } else { VND.to_vec() });
        w.put(&r).unwrap();
        ws.push(d);
    }
    let res = root.join("res");
    fs::create_dir_all(&res).unwrap();
    T { _t: t, root, ws, res }
}

fn open(t: &T, i: usize) -> Workspace {
    Workspace::open(&t.ws[i]).unwrap()
}

fn tree(t: &T, i: usize) -> String {
    t.ws[i].join("tree").to_string_lossy().into_owned()
}

fn ent(path: &str, kind: Kind, mode: u16, uid: u32, gid: u32, ctx: &[u8]) -> Entry {
    let mut xattrs = BTreeMap::new();
    xattrs.insert("security.selinux".to_string(), ctx.to_vec());
    Entry { path: path.into(), kind, mode, uid, gid, mtime: 1_234, mtime_nsec: 5, target: None, rdev: 0, xattrs, source: None }
}

/// Adds an entry plus its host object (dir, file with content, or placeholder).
fn add(t: &T, i: usize, e: Entry, content: &[u8]) {
    let mut w = open(t, i);
    let host = w.host_path(&e.path).unwrap();
    match e.kind {
        Kind::Dir => fs::create_dir_all(&host).unwrap(),
        Kind::File => fs::write(&host, content).unwrap(),
        _ => fs::write(&host, b"").unwrap(),
    }
    w.put(&e).unwrap();
}

fn link(path: &str, target: &str, mode: u16) -> Entry {
    let mut e = ent(path, Kind::Symlink, mode, 0, 0, SYS);
    e.target = Some(target.into());
    e
}

fn run(t: &T, script: &str) -> RunReport {
    let args: Vec<String> = (0..t.ws.len()).map(|i| tree(t, i)).collect();
    run_with(t, script, args, vec![])
}

fn run_with(t: &T, script: &str, mut args: Vec<String>, aliases: Vec<(PathBuf, PathBuf)>) -> RunReport {
    let s = t.root.join("s.sh");
    fs::write(&s, script).unwrap();
    args.push(t.res.to_string_lossy().into_owned());
    let opts = RunOptions {
        cwd: t.root.clone(),
        workspaces: t.ws.clone(),
        resources: vec![t.res.clone()],
        scratch: t.root.join("scratch"),
        env: vec![],
        aliases,
    };
    run_script(&s, &args, &opts).unwrap()
}

/// In every workspace dir, a `ws<j>` symlink to each other workspace's tree, as the
/// pipeline lays them out so `$dir/../ws<j>` reaches a sibling partition.
fn siblings(t: &T) -> Vec<(PathBuf, PathBuf)> {
    let mut al = Vec::new();
    for (i, w) in t.ws.iter().enumerate() {
        for (j, o) in t.ws.iter().enumerate() {
            if i != j {
                let a = w.join(format!("ws{j}"));
                #[cfg(unix)]
                std::os::unix::fs::symlink(format!("../ws{j}/tree"), &a).unwrap();
                #[cfg(windows)]
                std::os::windows::fs::symlink_dir(o.join("tree"), &a).unwrap();
                al.push((a, o.join("tree")));
            }
        }
    }
    al
}

fn ok(r: &RunReport) {
    assert!(r.error.is_none(), "{:?}", r.error);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

fn get(t: &T, i: usize, p: &str) -> Entry {
    open(t, i).get(p).unwrap().unwrap_or_else(|| panic!("{p}: no entry"))
}

fn meta(e: &Entry) -> (Kind, u16, u32, u32, &BTreeMap<String, Vec<u8>>, Option<&String>) {
    (e.kind, e.mode, e.uid, e.gid, &e.xattrs, e.target.as_ref())
}

fn host(t: &T, i: usize, p: &str) -> PathBuf {
    open(t, i).host_path(p).unwrap()
}

#[test]
fn cp_a_preserves_meta_across_workspaces() {
    let t = setup(2);
    add(&t, 0, ent("bin", Kind::Dir, 0o755, 0, 2000, SYS), b"");
    let mut tool = ent("bin/tool", Kind::File, 0o750, 0, 2000, SYS);
    tool.xattrs.insert("security.capability".into(), vec![1, 0, 0, 2, 0x20, 0, 0, 0]);
    add(&t, 0, tool.clone(), b"payload");
    add(&t, 1, ent("bin", Kind::Dir, 0o755, 0, 0, VND), b"");
    let r = run(&t, "cp -a \"$1/bin/tool\" \"$2/bin/\"\n");
    ok(&r);
    let got = get(&t, 1, "bin/tool");
    assert_eq!(meta(&got), meta(&tool));
    assert_eq!(got.mtime, tool.mtime);
    assert_eq!(fs::read(host(&t, 1, "bin/tool")).unwrap(), b"payload");
}

#[test]
fn cp_a_copies_symlinks_as_links() {
    let t = setup(2);
    add(&t, 0, ent("lib", Kind::Dir, 0o755, 0, 0, SYS), b"");
    add(&t, 0, link("lib/libfoo_oplus.so", "/system/lib/libfoo.so", 0o644), b"");
    add(&t, 0, ent("lib/libbar_oplus.so", Kind::File, 0o644, 0, 0, SYS), b"bar");
    add(&t, 0, ent("lib/other.so", Kind::File, 0o644, 0, 0, SYS), b"o");
    add(&t, 1, ent("lib", Kind::Dir, 0o755, 0, 0, VND), b"");
    // The glob must see the symlink (its placeholder) next to the real file.
    let r = run(&t, "cp -a $1/lib/*oplus*.so $2/lib/\n");
    ok(&r);
    let l = get(&t, 1, "lib/libfoo_oplus.so");
    assert_eq!(meta(&l), meta(&link("lib/libfoo_oplus.so", "/system/lib/libfoo.so", 0o644)));
    let ph = fs::symlink_metadata(host(&t, 1, "lib/libfoo_oplus.so")).unwrap();
    assert!(ph.is_file() && ph.len() == 0);
    assert_eq!(get(&t, 1, "lib/libbar_oplus.so").kind, Kind::File);
    assert!(open(&t, 1).get("lib/other.so").unwrap().is_none());
}

#[test]
fn cp_r_copies_directory_trees() {
    let t = setup(2);
    add(&t, 0, ent("etc", Kind::Dir, 0o755, 0, 0, SYS), b"");
    add(&t, 0, ent("etc/d", Kind::Dir, 0o750, 1000, 1000, SYS), b"");
    add(&t, 0, ent("etc/d/f", Kind::File, 0o600, 1000, 1000, SYS), b"f");
    add(&t, 0, link("etc/d/l", "f", 0o777), b"");
    let r = run(&t, "cp -a $1/etc/d $2/\ncp -a $1/etc/d/. $2/copy\n");
    ok(&r);
    for base in ["d", "copy"] {
        assert_eq!(get(&t, 1, base).mode, 0o750, "{base}");
        assert_eq!(get(&t, 1, &format!("{base}/f")).uid, 1000);
        assert_eq!(get(&t, 1, &format!("{base}/l")).target.as_deref(), Some("f"));
    }
}

#[test]
fn cp_from_resources_gets_default_meta() {
    let t = setup(1);
    add(&t, 0, ent("etc", Kind::Dir, 0o755, 0, 0, b"u:object_r:etc_ctx:s0"), b"");
    fs::create_dir_all(t.res.join("x/sub")).unwrap();
    fs::write(t.res.join("x/file.xml"), b"<x/>").unwrap();
    fs::write(t.res.join("x/sub/a"), b"a").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(t.res.join("x/file.xml"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let n = t.ws.len() + 1;
    let r = run(&t, &format!("cp -a ${n}/x/file.xml $1/etc/\ncp -r ${n}/x $1/etc/\n"));
    ok(&r);
    let f = get(&t, 0, "etc/file.xml");
    assert_eq!((f.kind, f.mode, f.uid, f.gid), (Kind::File, 0o644, 0, 0));
    assert_eq!(f.xattrs["security.selinux"], b"u:object_r:etc_ctx:s0");
    assert_eq!(get(&t, 0, "etc/x").mode, 0o755);
    assert_eq!(get(&t, 0, "etc/x/sub/a").mode, 0o644);
    assert_eq!(fs::read(host(&t, 0, "etc/x/sub/a")).unwrap(), b"a");
}

#[test]
fn cp_without_preserve_keeps_destination_entry() {
    let t = setup(1);
    add(&t, 0, ent("a", Kind::File, 0o600, 1000, 1000, VND), b"old");
    fs::write(t.res.join("new"), b"new").unwrap();
    let r = run(&t, "cp $2/new $1/a\n");
    ok(&r);
    let a = get(&t, 0, "a");
    assert_eq!((a.mode, a.uid), (0o600, 1000));
    assert_eq!(fs::read(host(&t, 0, "a")).unwrap(), b"new");
}

#[test]
fn chmod_chown_chcon_reference() {
    let t = setup(1);
    add(&t, 0, ent("etc", Kind::Dir, 0o755, 0, 0, SYS), b"");
    add(&t, 0, ent("etc/ref", Kind::File, 0o640, 1000, 2000, b"u:object_r:ref_file:s0"), b"");
    add(&t, 0, ent("etc/f", Kind::File, 0o644, 0, 0, SYS), b"");
    add(&t, 0, ent("etc/g", Kind::File, 0o644, 0, 0, SYS), b"");
    add(&t, 0, link("etc/l", "/system/etc/g", 0o777), b"");
    let r = run(
        &t,
        "chmod --reference=$1/etc/ref $1/etc/f\nchown -h --reference=$1/etc/ref $1/etc/f\nchcon -h --reference=$1/etc/ref $1/etc/f\n\
         chmod 4755 $1/etc/g\nchmod u-s,g-x,o=r $1/etc/g\nchown system:shell $1/etc/g\nchcon u:object_r:vendor_file:s0 $1/etc/g\n\
         chown -h 1000:1000 $1/etc/l\n",
    );
    ok(&r);
    let f = get(&t, 0, "etc/f");
    assert_eq!((f.mode, f.uid, f.gid), (0o640, 1000, 2000));
    assert_eq!(f.xattrs["security.selinux"], b"u:object_r:ref_file:s0");
    let g = get(&t, 0, "etc/g");
    assert_eq!((g.mode, g.uid, g.gid), (0o744, 1000, 2000));
    // The old value ended in NUL, so the new one does too.
    assert_eq!(g.xattrs["security.selinux"], b"u:object_r:vendor_file:s0\0");
    let l = get(&t, 0, "etc/l");
    assert_eq!((l.mode, l.uid, l.gid), (0o777, 1000, 1000));
}

#[test]
fn chcon_r_recurses() {
    let t = setup(1);
    add(&t, 0, ent("d", Kind::Dir, 0o755, 0, 0, SYS), b"");
    add(&t, 0, ent("d/sub", Kind::Dir, 0o755, 0, 0, SYS), b"");
    add(&t, 0, ent("d/sub/f", Kind::File, 0o644, 0, 0, SYS), b"");
    add(&t, 0, link("d/l", "/x", 0o777), b"");
    add(&t, 0, ent("e", Kind::File, 0o644, 0, 0, SYS), b"");
    let r = run(&t, "chcon -R u:object_r:x_file:s0 $1/d\nchown -R 0:2000 $1/d\nchmod -R 0700 $1/d\n");
    ok(&r);
    for p in ["d", "d/sub", "d/sub/f"] {
        let e = get(&t, 0, p);
        assert_eq!(e.xattrs["security.selinux"], b"u:object_r:x_file:s0\0", "{p}");
        assert_eq!((e.gid, e.mode), (2000, 0o700), "{p}");
    }
    // coreutils -R defaults to -P: chcon/chown change the link itself, chmod skips it.
    let l = get(&t, 0, "d/l");
    assert_eq!((l.xattrs["security.selinux"].as_slice(), l.gid, l.mode), (&b"u:object_r:x_file:s0\0"[..], 2000, 0o777));
    assert_eq!(get(&t, 0, "e").xattrs["security.selinux"], SYS);
}

#[test]
fn rm_rf_removes_entries_and_files() {
    let t = setup(1);
    add(&t, 0, ent("hw", Kind::Dir, 0o755, 0, 0, SYS), b"");
    add(&t, 0, ent("hw/a_hdcp_b", Kind::File, 0o644, 0, 0, SYS), b"x");
    add(&t, 0, link("hw/l_hdcp", "/x", 0o777), b"");
    add(&t, 0, ent("hw/keep", Kind::File, 0o644, 0, 0, SYS), b"k");
    add(&t, 0, ent("d", Kind::Dir, 0o755, 0, 0, SYS), b"");
    add(&t, 0, ent("d/f", Kind::File, 0o644, 0, 0, SYS), b"");
    add(&t, 0, link("d/l", "/x", 0o777), b"");
    let r = run(&t, "rm -rf $1/hw/*hdcp*\nrm -rf $1/d\nrm -f $1/missing\n");
    ok(&r);
    let w = open(&t, 0);
    for p in ["hw/a_hdcp_b", "hw/l_hdcp", "d", "d/f", "d/l"] {
        assert!(w.get(p).unwrap().is_none(), "{p}");
        assert!(fs::symlink_metadata(w.host_path(p).unwrap()).is_err(), "{p} on host");
    }
    assert!(w.get("hw/keep").unwrap().is_some());
}

#[test]
fn rm_without_f_warns_on_missing_and_root_is_refused() {
    let t = setup(1);
    let r = run(&t, "rm $1/missing\nrm -rf $1/\necho after > $1/after\n");
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_eq!(r.warnings.len(), 2, "{:?}", r.warnings);
    assert!(host(&t, 0, "after").exists());
}

#[test]
fn mv_moves_subtree() {
    let t = setup(1);
    add(&t, 0, ent("a", Kind::Dir, 0o700, 1000, 1000, VND), b"");
    add(&t, 0, ent("a/f", Kind::File, 0o600, 1000, 1000, VND), b"f");
    add(&t, 0, link("a/l", "f", 0o777), b"");
    add(&t, 0, ent("dst", Kind::Dir, 0o755, 0, 0, SYS), b"");
    let r = run(&t, "mv $1/a $1/b\nmv -f $1/b $1/dst/\n");
    ok(&r);
    let w = open(&t, 0);
    assert!(w.get("a").unwrap().is_none() && w.get("b").unwrap().is_none());
    assert_eq!(get(&t, 0, "dst/b").mode, 0o700);
    assert_eq!(get(&t, 0, "dst/b/f").uid, 1000);
    assert_eq!(get(&t, 0, "dst/b/l").target.as_deref(), Some("f"));
    assert_eq!(fs::read(host(&t, 0, "dst/b/f")).unwrap(), b"f");
}

#[test]
fn ln_s_creates_entry_only() {
    let t = setup(1);
    add(&t, 0, ent("bin", Kind::Dir, 0o755, 0, 2000, b"u:object_r:bin_ctx:s0"), b"");
    let r = run(&t, "ln -s /system/bin/toybox $1/bin/ls\nln -sf /system/bin/other $1/bin/ls\nln -s toybox $1/bin/ps\n");
    ok(&r);
    let l = get(&t, 0, "bin/ls");
    assert_eq!((l.kind, l.mode, l.uid, l.gid), (Kind::Symlink, 0o777, 0, 0));
    assert_eq!(l.target.as_deref(), Some("/system/bin/other"));
    assert_eq!(l.xattrs["security.selinux"], b"u:object_r:bin_ctx:s0");
    let ph = fs::symlink_metadata(host(&t, 0, "bin/ls")).unwrap();
    assert!(ph.is_file() && ph.len() == 0);
    assert_eq!(get(&t, 0, "bin/ps").target.as_deref(), Some("toybox"));
    let r = run(&t, "ln -s x $1/bin/ps\n");
    assert_eq!(r.warnings.len(), 1, "existing link without -f must fail");
}

#[test]
fn mkdir_p_and_touch_create_default_entries() {
    let t = setup(1);
    add(&t, 0, ent("etc", Kind::Dir, 0o755, 0, 0, VND), b"");
    let r = run(&t, "mkdir -p $1/etc/a/b\nmkdir $1/etc/c\ntouch $1/etc/c/t\nmkdir -p $1/etc/a\n");
    ok(&r);
    for p in ["etc/a", "etc/a/b", "etc/c"] {
        let e = get(&t, 0, p);
        assert_eq!((e.kind, e.mode, e.xattrs["security.selinux"].as_slice()), (Kind::Dir, 0o755, VND), "{p}");
    }
    assert_eq!(get(&t, 0, "etc/c/t").kind, Kind::File);
    let r = run(&t, "mkdir $1/etc/c\n");
    assert_eq!(r.warnings.len(), 1);
}

#[test]
fn rsync_keeps_destination_meta() {
    let t = setup(1);
    add(&t, 0, ent("app", Kind::Dir, 0o755, 0, 0, SYS), b"");
    add(&t, 0, ent("app/x.jar", Kind::File, 0o600, 1000, 1000, VND), b"old");
    fs::write(t.root.join("scratch-src.jar"), b"").unwrap();
    fs::write(t.res.join("new.jar"), b"newer").unwrap();
    let r = run(
        &t,
        "rsync --inplace --no-owner --no-group --no-perms $2/new.jar $1/app/x.jar\nrsync --inplace --no-owner --no-group --no-perms $2/new.jar $1/app/y.jar\n",
    );
    ok(&r);
    let x = get(&t, 0, "app/x.jar");
    assert_eq!((x.mode, x.uid, x.xattrs["security.selinux"].as_slice()), (0o600, 1000, VND));
    assert_eq!(fs::read(host(&t, 0, "app/x.jar")).unwrap(), b"newer");
    let y = get(&t, 0, "app/y.jar");
    assert_eq!((y.mode, y.uid, y.xattrs["security.selinux"].as_slice()), (0o644, 0, SYS));
}

#[test]
fn write_to_resource_is_error() {
    let t = setup(1);
    add(&t, 0, ent("f", Kind::File, 0o644, 0, 0, SYS), b"ws");
    fs::write(t.res.join("x"), b"res").unwrap();
    let r = run(&t, "cp $1/f $2/x\nrm -rf $2/x\nchmod 0777 $2/x\n");
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_eq!(r.warnings.len(), 3, "{:?}", r.warnings);
    assert!(r.warnings.iter().all(|w| w.message.contains("read-only")), "{:?}", r.warnings);
    assert_eq!(fs::read(t.res.join("x")).unwrap(), b"res");
}

#[test]
fn unsupported_option_stops_the_run() {
    let t = setup(1);
    add(&t, 0, ent("f", Kind::File, 0o644, 0, 0, SYS), b"");
    let r = run(&t, "cp --sparse=always $1/f $1/g\necho after > $1/after\n");
    let e = r.error.expect("error");
    assert_eq!(e.command, "cp");
    assert!(e.message.contains("--sparse"), "{}", e.message);
    assert!(!host(&t, 0, "after").exists());
}

#[test]
fn paths_outside_roots_are_refused() {
    let t = setup(1);
    // (Paths under /tmp are the script's own scratch files, so use another place.)
    let r = run(&t, "rm -f /nonexistent-tgzx/x\ncat /nonexistent-tgzx/x\ntouch ../escape\n");
    assert_eq!(r.warnings.len(), 3, "{:?}", r.warnings);
    assert!(r.warnings.iter().all(|w| w.message.contains("outside")), "{:?}", r.warnings);
    assert!(!t.root.parent().unwrap().join("escape").exists());
}

#[test]
fn reconcile_after_failed_script() {
    let t = setup(1);
    add(&t, 0, ent("a", Kind::Dir, 0o755, 0, 0, SYS), b"");
    add(&t, 0, ent("a/f", Kind::File, 0o644, 0, 0, SYS), b"");
    let r = run(&t, "rm -rf $1/a\necho x > $1/new\nmkdir $1/d\nfrobnicate\n");
    assert_eq!(r.error.expect("error").command, "frobnicate");
    let mut w = open(&t, 0);
    w.reconcile().unwrap();
    assert!(w.get("a").unwrap().is_none() && w.get("a/f").unwrap().is_none());
    let n = w.get("new").unwrap().unwrap();
    assert_eq!((n.kind, n.xattrs["security.selinux"].as_slice()), (Kind::File, SYS));
    assert_eq!(w.get("d").unwrap().unwrap().xattrs["security.selinux"], SYS);
}

#[test]
fn setfattr_and_getfattr() {
    let t = setup(1);
    add(&t, 0, ent("f", Kind::File, 0o644, 0, 0, SYS), b"");
    let r = run(&t, "setfattr -n security.selinux -v u:object_r:y:s0 $1/f\ngetfattr -n security.selinux --only-values $1/f > $1/out\n");
    ok(&r);
    assert_eq!(get(&t, 0, "f").xattrs["security.selinux"], b"u:object_r:y:s0");
    assert_eq!(fs::read(host(&t, 0, "out")).unwrap(), b"u:object_r:y:s0");
}

#[allow(dead_code)]
fn unused(_: &Path) {}

#[test]
fn cp_p_keeps_mtime_nsec_and_touch_resets_it() {
    let t = setup(1);
    add(&t, 0, ent("a", Kind::File, 0o644, 0, 0, SYS), b"x");
    let r = run(&t, "cp -p $1/a $1/b\ntouch $1/a\n");
    assert!(r.error.is_none() && r.warnings.is_empty(), "{r:?}");
    let w = open(&t, 0);
    let (a, b) = (w.get("a").unwrap().unwrap(), w.get("b").unwrap().unwrap());
    assert_eq!((b.mtime, b.mtime_nsec), (1_234, 5));
    assert_eq!(a.mtime_nsec, 0);
    assert_ne!(a.mtime, 1_234);
}

#[test]
fn cp_symlink_over_directory_is_refused() {
    let t = setup(2);
    add(&t, 0, ent("vendor", Kind::Dir, 0o755, 0, 0, SYS), b"");
    add(&t, 0, ent("vendor/etc", Kind::Dir, 0o755, 0, 0, SYS), b"");
    add(&t, 0, ent("vendor/etc/important.xml", Kind::File, 0o644, 0, 0, SYS), b"keep");
    add(&t, 1, link("vendor", "/vendor", 0o777), b"");
    let r = run(&t, "cp -rf $2/vendor $1/\n");
    assert!(r.error.is_some() || !r.warnings.is_empty(), "cp must fail");
    assert_eq!(get(&t, 0, "vendor").kind, Kind::Dir);
    assert_eq!(fs::read(host(&t, 0, "vendor/etc/important.xml")).unwrap(), b"keep");
    get(&t, 0, "vendor/etc/important.xml");
}

#[test]
fn mv_over_non_empty_directory_is_refused() {
    let t = setup(1);
    for d in ["m1", "m1/x", "m2", "m2/x"] {
        add(&t, 0, ent(d, Kind::Dir, 0o755, 0, 0, SYS), b"");
    }
    add(&t, 0, ent("m2/x/file", Kind::File, 0o644, 0, 0, SYS), b"data");
    let r = run(&t, "mv $1/m1/x $1/m2/\n");
    assert!(r.error.is_some() || !r.warnings.is_empty(), "mv must fail");
    assert_eq!(fs::read(host(&t, 0, "m2/x/file")).unwrap(), b"data");
    get(&t, 0, "m2/x/file");
    get(&t, 0, "m1/x");
}

#[test]
fn sibling_aliases_reach_other_workspaces() {
    let t = setup(2);
    add(&t, 1, ent("etc", Kind::Dir, 0o755, 0, 0, VND), b"");
    let prop = ent("etc/build.prop", Kind::File, 0o600, 0, 0, VND);
    add(&t, 1, prop.clone(), b"ro.x=1\n");
    let al = siblings(&t);
    let r = run_with(
        &t,
        "cp -a \"$1/../ws1/etc/build.prop\" \"$1/\"\necho y > \"$1/../ws1/etc/new\"\nmkdir -p \"$1/../apktool\"\necho x > \"$1/../apktool/f\"\n",
        vec![tree(&t, 0)],
        al,
    );
    ok(&r);
    assert_eq!(meta(&get(&t, 0, "build.prop")), meta(&prop));
    assert_eq!(fs::read(host(&t, 0, "build.prop")).unwrap(), b"ro.x=1\n");
    // Redirects write the host file; the workspace picks it up when it is reconciled.
    assert_eq!(fs::read_to_string(t.ws[1].join("tree/etc/new")).unwrap(), "y\n");
    assert_eq!(fs::read_to_string(t.ws[0].join("apktool/f")).unwrap(), "x\n");
}

#[test]
fn readlink_prints_link_targets() {
    let t = setup(1);
    add(&t, 0, ent("bin", Kind::Dir, 0o755, 0, 2000, VND), b"");
    add(&t, 0, link("bin/ps", "toybox", 0o777), b"");
    add(&t, 0, ent("bin/plain", Kind::File, 0o644, 0, 0, VND), b"x");
    let r = run(&t, "ln -s $(readlink $1/bin/ps) $1/bin/copy\nln -s $(readlink -f $1/bin/../bin/ps) $1/bin/abs\n");
    ok(&r);
    assert_eq!(get(&t, 0, "bin/copy").target.as_deref(), Some("toybox"));
    let abs = get(&t, 0, "bin/abs").target.unwrap();
    assert!((abs.starts_with('/') || cfg!(windows)) && !abs.contains('\\') && abs.ends_with("/bin/ps") && !abs.contains(".."), "{abs}");
    let r = run(&t, "readlink $1/bin/plain\n");
    assert_eq!(r.warnings.len(), 1, "not a symlink must fail");
}
