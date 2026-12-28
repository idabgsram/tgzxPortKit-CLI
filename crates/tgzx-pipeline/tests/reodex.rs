//! Reodex stage on small fixture ROMs: change detection, what goes stale, deodex, and the
//! errors of a reodex that cannot run.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use tgzx_pipeline::reodex::oat::fixtures::{fake_art, fake_oat};
use tgzx_pipeline::reodex::plan::{decide, discover, Changes};
use tgzx_pipeline::reodex::sysroot::Sysroot;
use tgzx_pipeline::reodex::{run, Mode, ReodexOptions};
use tgzx_pipeline::stage::Layout;
use tgzx_pipeline::{Inputs, PError, Recipe};
use tgzx_workspace::{Entry, Kind, Workspace};

fn entry(p: &str, k: Kind, target: Option<&str>) -> Entry {
    Entry {
        path: p.into(),
        kind: k,
        mode: if k == Kind::Dir { 0o755 } else { 0o644 },
        uid: 0,
        gid: 0,
        mtime: 0,
        mtime_nsec: 0,
        target: target.map(String::from),
        rdev: 0,
        xattrs: BTreeMap::from([("security.selinux".to_string(), b"u:object_r:system_file:s0\0".to_vec())]),
        source: None,
    }
}

/// A workspace with `files` (path -> content) and `links` (path -> target).
fn workspace(dir: &Path, files: &[(String, Vec<u8>)], links: &[(&str, &str)]) {
    let mut ws = Workspace::create(dir).unwrap();
    let mut dirs = std::collections::BTreeSet::new();
    let mut add_dirs = |ws: &mut Workspace, p: &str| {
        let parts: Vec<&str> = p.split('/').collect();
        for i in 1..parts.len() {
            let d = parts[..i].join("/");
            if dirs.insert(d.clone()) {
                ws.put(&entry(&d, Kind::Dir, None)).unwrap();
                std::fs::create_dir_all(ws.host_path(&d).unwrap()).unwrap();
            }
        }
    };
    for (p, data) in files {
        add_dirs(&mut ws, p);
        ws.put(&entry(p, Kind::File, None)).unwrap();
        std::fs::write(ws.host_path(p).unwrap(), data).unwrap();
    }
    for (p, t) in links {
        add_dirs(&mut ws, p);
        ws.put(&entry(p, Kind::Symlink, Some(t))).unwrap();
        ws.write_placeholder(p).unwrap();
    }
}

/// A jar/apk holding one classes.dex.
fn jar(dex: &str) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    z.start_file("classes.dex", zip::write::SimpleFileOptions::default()).unwrap();
    z.write_all(dex.as_bytes()).unwrap();
    z.start_file("AndroidManifest.xml", zip::write::SimpleFileOptions::default()).unwrap();
    z.write_all(b"<manifest/>").unwrap();
    z.finish().unwrap().into_inner()
}

fn odex16(checksums: &str, classpath: &str, filter: &str, bcp: &str) -> Vec<u8> {
    fake_oat(
        "275",
        &[7; 15],
        &[("apex-versions", "//"), ("bootclasspath", bcp), ("bootclasspath-checksums", checksums), ("classpath", classpath), ("compiler-filter", filter), ("concurrent-copying", "false")],
        40,
    )
}

const BCP16: &str = "/system/framework/core-oj.jar:/system/framework/framework.jar:/system/framework/ext2.jar";

/// An Android 16 style system-as-root tree: a two-jar primary image, a one-jar
/// extension, system server and app odex files (one of them already stale).
fn rom16(framework_dex: &str, services_dex: &str, app_dex: &str) -> Vec<(String, Vec<u8>)> {
    let f = |p: &str, d: Vec<u8>| (format!("system/{p}"), d);
    vec![
        f("build.prop", b"ro.build.version.sdk=36\ndalvik.vm.isa.arm64.variant=cortex-a55\n".to_vec()),
        f("framework/core-oj.jar", jar("core")),
        f("framework/framework.jar", jar(framework_dex)),
        f("framework/ext2.jar", jar("ext2")),
        f("framework/services.jar", jar(services_dex)),
        f("framework/oplus-services.jar", jar("oplus")),
        f("framework/arm64/boot.art", fake_art(36, 0x70000000, 2, 0x1111, 0xa1)),
        f("framework/arm64/boot.oat", fake_oat("275", &[7; 15], &[("bootclasspath", "/system/framework/core-oj.jar:/system/framework/framework.jar"), ("compiler-filter", "speed-profile"), ("concurrent-copying", "false")], 0)),
        f("framework/boot.vdex", b"vdex".to_vec()),
        f("framework/arm64/boot-framework.art", fake_art(36, 0, 0, 0, 0)),
        f("framework/arm64/boot-framework.oat", b"oat".to_vec()),
        f("framework/boot-framework.vdex", b"vdex".to_vec()),
        f("framework/arm64/boot-ext2.art", fake_art(36, 0x71000000, 1, 0x2222, 0xa2)),
        f("framework/arm64/boot-ext2.oat", fake_oat("275", &[7; 15], &[("bootclasspath-checksums", "i;2/00001111"), ("compiler-filter", "verify")], 0)),
        f("framework/arm64/boot-ext2.vdex", b"vdex".to_vec()),
        f("framework/oat/arm64/services.odex", odex16("i;2/00001111:i;1/00002222", "PCL[]", "speed-profile", BCP16)),
        f("framework/oat/arm64/services.vdex", b"vdex".to_vec()),
        f("framework/oat/arm64/services.art", b"art".to_vec()),
        f("framework/oat/arm64/oplus-services.odex", odex16("i;2/00001111:i;1/00002222", "PCL[/system/framework/services.jar*123]", "speed-profile", BCP16)),
        f("framework/oat/arm64/oplus-services.vdex", b"vdex".to_vec()),
        f("app/Foo/Foo.apk", jar(app_dex)),
        f("app/Foo/oat/arm64/Foo.odex", odex16("i;2/00001111:i;1/00002222", "PCL[]", "verify", BCP16)),
        f("app/Foo/oat/arm64/Foo.vdex", b"vdex".to_vec()),
        f("app/Old/Old.apk", jar("old")),
        f("app/Old/oat/arm64/Old.odex", odex16("i;2/0000dead:i;1/00002222", "PCL[]", "verify", BCP16)),
    ]
}

const LINKS16: &[(&str, &str)] = &[("system/framework/arm64/boot.vdex", "../boot.vdex"), ("system/framework/arm64/boot-framework.vdex", "../boot-framework.vdex")];

struct Fixture {
    _t: tempfile::TempDir,
    root: PathBuf,
    r: Recipe,
    inp: Inputs,
    l: Layout,
}

fn fixture(sdk: u32, src: &[(String, Vec<u8>)], build: &[(String, Vec<u8>)], links: &[(&str, &str)], device_cfg: &[(&str, &str)]) -> Fixture {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().to_path_buf();
    let l = Layout::new(&root.join("build"));
    workspace(&l.src("system"), src, links);
    workspace(&l.build("system"), build, links);
    let mut dcfg: BTreeMap<String, String> = device_cfg.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    dcfg.insert("DEVICE_SYSTEM_AS_ROOT".into(), "true".into());
    let r = Recipe {
        resources: root.join("res"),
        rom: "rom".into(),
        device: "dev".into(),
        build_type: "debug".into(),
        source_dir: root.join("res/sources/rom"),
        device_dir: root.join("res/base_devices/dev"),
        source_cfg: BTreeMap::from([("SOURCE_SYSTEM_AS_ROOT".to_string(), "true".to_string())]),
        device_cfg: dcfg,
        sdk,
        android: sdk.to_string(),
    };
    let inp = Inputs { copy: vec!["system".into()], ..Default::default() };
    Fixture { _t: t, root, r, inp, l }
}

fn sysroot(ws: &Path, root: &Path) -> Sysroot {
    let mut s = Sysroot::new(root).unwrap();
    s.add_workspace(ws, "/").unwrap();
    s
}

fn has(l: &Layout, p: &str) -> bool {
    let ws = Workspace::open(&l.build("system")).unwrap();
    ws.get(p).unwrap().is_some() && std::fs::symlink_metadata(ws.host_path(p).unwrap()).is_ok()
}

#[test]
fn android16_only_services_changed() {
    let fx = fixture(36, &rom16("fw", "svc", "foo"), &rom16("fw", "svc-patched", "foo"), LINKS16, &[]);
    let src = sysroot(&fx.l.src("system"), &fx.root.join("s"));
    let build = sysroot(&fx.l.build("system"), &fx.root.join("b"));
    let found = discover(&src, 36, &BTreeMap::new()).unwrap();
    assert_eq!(found.images.len(), 1);
    let chain = &found.images[0].chain;
    assert_eq!(chain.len(), 2, "primary + extension");
    assert_eq!(chain[0].names, vec!["boot", "boot-framework"]);
    assert_eq!(chain[0].jars, vec!["/system/framework/core-oj.jar", "/system/framework/framework.jar"]);
    assert_eq!(chain[1].names, vec!["boot-ext2"]);
    assert_eq!(chain[1].jars, vec!["/system/framework/ext2.jar"]);
    assert_eq!(chain[1].location(), "/system/framework/boot-ext2.art");
    let valid: Vec<&str> = found.odex.iter().filter(|o| o.valid).map(|o| o.odex.as_str()).collect();
    assert_eq!(valid.len(), 3);
    let services = found.odex.iter().find(|o| o.odex.ends_with("/services.odex")).unwrap();
    assert_eq!(services.dex, "/system/framework/services.jar");
    assert!(services.app_image);
    assert_eq!(services.images, 2);

    let mut ch = Changes::new(&src, &build, Default::default());
    let w = decide(&found, &mut ch).unwrap();
    assert!(w.images.is_empty());
    assert!(w.changed_bcp.is_empty());
    let redo: Vec<&str> = w.odex.iter().map(|&i| found.odex[i].odex.as_str()).collect();
    // services itself, and oplus-services whose class loader context holds services.jar
    assert_eq!(redo, vec!["/system/framework/oat/arm64/oplus-services.odex", "/system/framework/oat/arm64/services.odex"]);
    assert_eq!(w.stale, vec!["/system/app/Old/oat/arm64/Old.odex"]);
}

#[test]
fn android16_framework_change_rebuilds_everything_valid() {
    let fx = fixture(36, &rom16("fw", "svc", "foo"), &rom16("fw-patched", "svc", "foo"), LINKS16, &[]);
    let src = sysroot(&fx.l.src("system"), &fx.root.join("s"));
    let build = sysroot(&fx.l.build("system"), &fx.root.join("b"));
    let found = discover(&src, 36, &BTreeMap::new()).unwrap();
    let mut ch = Changes::new(&src, &build, Default::default());
    let w = decide(&found, &mut ch).unwrap();
    assert_eq!(w.images, vec![(0, 0), (0, 1)], "the primary and the extension built on it");
    assert_eq!(w.changed_bcp, vec!["/system/framework/framework.jar"]);
    assert_eq!(w.odex.len(), 3);
    assert_eq!(w.stale.len(), 1);
}

#[test]
fn deodex_removes_only_stale_files() {
    let fx = fixture(36, &rom16("fw", "svc", "foo"), &rom16("fw", "svc-patched", "foo"), LINKS16, &[("DEVICE_REODEX", "deodex")]);
    let o = ReodexOptions { mode: tgzx_pipeline::reodex::mode(&fx.r, None).unwrap(), work: fx.root.join("build/reodex"), logs: fx.root.join("logs") };
    assert_eq!(o.mode, Mode::Deodex);
    let rep = run(&fx.r, &fx.inp, &fx.l, &o, &mut |_| {}).unwrap();
    assert_eq!(rep.odex, 2);
    assert!(rep.images.is_empty());
    assert_eq!(rep.stale, 1);
    for gone in ["services.odex", "services.vdex", "services.art", "oplus-services.odex", "oplus-services.vdex"] {
        assert!(!has(&fx.l, &format!("system/framework/oat/arm64/{gone}")), "{gone} should be gone");
    }
    assert!(has(&fx.l, "system/app/Foo/oat/arm64/Foo.odex"), "unchanged app keeps its odex");
    assert!(has(&fx.l, "system/app/Old/oat/arm64/Old.odex"), "already stale in the source: left alone");
    assert!(has(&fx.l, "system/framework/arm64/boot.art"));
}

#[test]
fn deodex_of_a_boot_jar_removes_the_boot_image_and_its_links() {
    let fx = fixture(36, &rom16("fw", "svc", "foo"), &rom16("fw-patched", "svc", "foo"), LINKS16, &[]);
    let o = ReodexOptions { mode: Mode::Deodex, work: fx.root.join("build/reodex"), logs: fx.root.join("logs") };
    let rep = run(&fx.r, &fx.inp, &fx.l, &o, &mut |_| {}).unwrap();
    assert_eq!(rep.images, vec!["arm64:/system/framework/boot.art", "arm64:/system/framework/boot-ext2.art"]);
    assert_eq!(rep.odex, 3);
    for gone in ["arm64/boot.art", "arm64/boot.oat", "arm64/boot.vdex", "boot.vdex", "arm64/boot-framework.oat", "boot-framework.vdex", "arm64/boot-ext2.art", "oat/arm64/Foo.odex"] {
        let p = if gone.starts_with("oat/") { "system/app/Foo/".to_string() + gone } else { format!("system/framework/{gone}") };
        assert!(!has(&fx.l, &p), "{p} should be gone");
    }
    assert!(has(&fx.l, "system/app/Old/oat/arm64/Old.odex"));
    let ws = Workspace::open(&fx.l.build("system")).unwrap();
    assert!(ws.get("system/framework/framework.jar").unwrap().is_some());
}

#[test]
fn nothing_changed_is_a_no_op() {
    let rom = rom16("fw", "svc", "foo");
    let fx = fixture(36, &rom, &rom, LINKS16, &[]);
    let o = ReodexOptions { mode: Mode::Deodex, work: fx.root.join("build/reodex"), logs: fx.root.join("logs") };
    let rep = run(&fx.r, &fx.inp, &fx.l, &o, &mut |_| {}).unwrap();
    assert_eq!((rep.odex, rep.images.len(), rep.removed), (0, 0, 0));
    assert!(has(&fx.l, "system/framework/oat/arm64/services.odex"));
}

/// Android 9: one multi-file image whose jars come from init.environ.rc; odex files point at
/// it through the oat checksum in their header.
fn rom9(services_dex: &str) -> Vec<(String, Vec<u8>)> {
    let f = |p: &str, d: Vec<u8>| (format!("system/{p}"), d);
    let mut words = vec![1u32; 14];
    words.extend([0xa28c1350, 0x71606000]);
    let mut stale = words.clone();
    stale[14] = 0xdeadbeef;
    vec![
        ("init.environ.rc".to_string(), b"on early-init\n    export BOOTCLASSPATH /system/framework/core-oj.jar:/system/framework/framework.jar\n".to_vec()),
        f("framework/core-oj.jar", jar("core")),
        f("framework/framework.jar", jar("fw")),
        f("framework/services.jar", jar(services_dex)),
        f("framework/arm64/boot.art", fake_art(28, 0x70000000, 0, 0, 0xa28c1350)),
        f("framework/arm64/boot.oat", fake_oat("138", &words, &[("compiler-filter", "speed-profile")], 0)),
        f("framework/arm64/boot-framework.art", fake_art(28, 0x70100000, 0, 0, 0)),
        f("framework/arm64/boot-framework.art.rel", b"rel".to_vec()),
        f("framework/oat/arm64/services.odex", fake_oat("138", &words, &[("classpath", "&"), ("compiler-filter", "speed")], 0)),
        f("framework/oat/arm64/services.vdex", b"vdex".to_vec()),
        f("priv-app/Ui/Ui.apk", jar("ui")),
        f("priv-app/Ui/oat/arm64/Ui.odex", fake_oat("138", &stale, &[("classpath", "&"), ("compiler-filter", "speed")], 0)),
    ]
}

#[test]
fn android9_layout() {
    let fx = fixture(28, &rom9("svc"), &rom9("svc-patched"), &[], &[]);
    let src = sysroot(&fx.l.src("system"), &fx.root.join("s"));
    let build = sysroot(&fx.l.build("system"), &fx.root.join("b"));
    let env = tgzx_pipeline::reodex::plan::parse_environ(&std::fs::read_to_string(src.host("/init.environ.rc")).unwrap());
    let found = discover(&src, 28, &env).unwrap();
    let img = &found.images[0].chain[0];
    assert_eq!(img.names, vec!["boot", "boot-framework"]);
    assert_eq!(img.header.image_begin, 0x70000000);
    let valid: Vec<&str> = found.odex.iter().filter(|o| o.valid).map(|o| o.odex.as_str()).collect();
    assert_eq!(valid, vec!["/system/framework/oat/arm64/services.odex"]);
    let mut ch = Changes::new(&src, &build, Default::default());
    let w = decide(&found, &mut ch).unwrap();
    assert!(w.images.is_empty());
    assert_eq!(w.odex.len(), 1);
    assert_eq!(w.stale, vec!["/system/priv-app/Ui/oat/arm64/Ui.odex"]);
}

#[test]
fn reodex_without_qemu_or_with_a_failing_dex2oat() {
    // the only test touching the environment
    let mut rom = rom16("fw", "svc", "foo");
    rom.push(("system/apex/README".into(), b"".to_vec()));
    let mut fake_art_apex = rom.clone();
    fake_art_apex.push(("system/apex/com.android.art/bin/dex2oat64".into(), {
        let mut h = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0];
        h.resize(18, 0);
        h.extend_from_slice(&0xB7u16.to_le_bytes());
        h.resize(64, 0);
        h
    }));
    let mut changed = fake_art_apex.clone();
    let i = changed.iter().position(|(p, _)| p == "system/framework/services.jar").unwrap();
    changed[i].1 = jar("svc-patched");
    let fx = fixture(36, &fake_art_apex, &changed, LINKS16, &[]);
    let o = ReodexOptions { mode: Mode::Reodex, work: fx.root.join("build/reodex"), logs: fx.root.join("logs") };

    let old_path = std::env::var_os("PATH");
    std::env::set_var("PATH", fx.root.join("nothing"));
    std::env::remove_var("TGZX_QEMU");
    let e = run(&fx.r, &fx.inp, &fx.l, &o, &mut |_| {}).unwrap_err();
    assert!(matches!(e, PError::Reodex(_)), "{e}");
    if !cfg!(target_os = "linux") {
        assert!(e.to_string().contains("needs Linux") && e.to_string().contains("DEVICE_REODEX=deodex"), "{e}");
        return;
    }
    assert!(e.to_string().contains("qemu-aarch64 not found") && e.to_string().contains("qemu-user-static"), "{e}");

    // a "qemu" that fails like dex2oat would: the error names the image and its log
    let q = fx.root.join("fake-qemu");
    std::fs::write(&q, "#!/bin/sh\necho \"dex2oat: unknown argument $7\" >&2\nexit 1\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&q, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::env::set_var("TGZX_QEMU", &q);
    let e = run(&fx.r, &fx.inp, &fx.l, &o, &mut |_| {}).unwrap_err().to_string();
    std::env::remove_var("TGZX_QEMU");
    match old_path {
        Some(p) => std::env::set_var("PATH", p),
        None => std::env::remove_var("PATH"),
    }
    assert!(e.contains("dex2oat failed on 2 of 2 odex file(s)"), "{e}");
    assert!(e.contains("unknown argument"), "{e}");
    let log = std::fs::read_to_string(fx.root.join("logs/reodex/odex/system@framework@oat@arm64@services.odex.log")).unwrap();
    assert!(log.starts_with("/apex/com.android.art/bin/dex2oat64 --avoid-storing-invocation"), "{log}");
    assert!(log.contains("--class-loader-context=PCL[]") && log.contains("--boot-image=/system/framework/boot.art:/system/framework/boot-ext2.art"), "{log}");
    assert!(log.contains("--instruction-set-variant=cortex-a55"), "{log}");
}

/// Discovery on a real ROM unpacked with `tgzx utils unpack`:
/// `TGZX_REODEX_ROM="<sdk>:<system ws>[:<partition>=<ws>...]" cargo test -- --ignored real_rom`
/// (a system ws with a `system/` dir is taken as system-as-root).
#[test]
#[ignore]
fn real_rom_discovery() {
    let spec = std::env::var("TGZX_REODEX_ROM").expect("TGZX_REODEX_ROM");
    let mut it = spec.split(':');
    let sdk: u32 = it.next().unwrap().parse().unwrap();
    let sys = PathBuf::from(it.next().unwrap());
    let t = tempfile::tempdir_in(sys.parent().unwrap()).unwrap();
    let mut s = Sysroot::new(&t.path().join("root")).unwrap();
    let sar = Layout::tree(&sys).join("system/framework").is_dir();
    s.add_workspace(&sys, if sar { "/" } else { "/system" }).unwrap();
    for extra in it {
        let (p, ws) = extra.split_once('=').unwrap();
        s.add_workspace(Path::new(ws), &format!("/{p}")).unwrap();
    }
    let apexes = tgzx_pipeline::reodex::sysroot::find_apexes(&s).unwrap();
    eprintln!("apexes: {}", apexes.len());
    for name in tgzx_pipeline::reodex::args::runtime_apexes(sdk) {
        if let Some(c) = apexes.get(name) {
            tgzx_pipeline::reodex::sysroot::mount_apex(&s, name, c, &t.path().join("scratch")).unwrap();
            eprintln!("mounted {name} from {c}");
        }
    }
    let env = std::fs::read_to_string(s.host("/init.environ.rc")).map(|t| tgzx_pipeline::reodex::plan::parse_environ(&t)).unwrap_or_default();
    let found = discover(&s, sdk, &env).unwrap();
    eprintln!("boot class path: {} jars", found.bootclasspath.len());
    for ii in &found.images {
        for img in &ii.chain {
            eprintln!("{} {} jars={} files={} single={} begin={:#x} filter={:?}", ii.isa, img.location(), img.jars.len(), img.names.len(), img.single, img.header.image_begin, img.oat.as_ref().and_then(|o| o.filter()));
        }
    }
    let valid = found.odex.iter().filter(|o| o.valid).count();
    eprintln!("odex: {} found, {valid} valid, {} unknown", found.odex.len(), found.unknown.len());
    for o in found.odex.iter().filter(|o| !o.valid).take(10) {
        eprintln!("  stale: {} ({})", o.odex, o.header.get("bootclasspath-checksums").unwrap_or("-"));
    }
    for o in found.odex.iter().filter(|o| o.valid).take(5) {
        eprintln!("  valid: {} <- {} filter={:?} ctx={:?}", o.odex, o.dex, o.header.filter(), o.header.get("classpath"));
    }
    let dex2oat = tgzx_pipeline::reodex::args::dex2oat_paths(sdk).into_iter().find(|p| s.is_file(p));
    eprintln!("dex2oat: {dex2oat:?}");
    assert!(!found.images.is_empty());
    assert!(valid > 0);
    assert!(dex2oat.is_some());
}
