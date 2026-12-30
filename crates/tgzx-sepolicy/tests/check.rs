//! Verdicts that were compared with the ones of `secilc`.

use tgzx_sepolicy::{check, Report, Sdk, Source};

const PLAT: &str = include_str!("data/plat.cil");
const MAPPING: &str = include_str!("data/mapping.cil");
const VENDOR: &str = include_str!("data/vendor.cil");

fn run(plat: &str, vendor: &str) -> Report {
    let f = |name: &str, text| Source { name: name.into(), text };
    check(&[f("plat.cil", plat), f("map.cil", MAPPING), f("vendor.cil", vendor)], Sdk::NEWEST)
}

fn with(line: &str) -> Vec<String> {
    run(PLAT, &format!("{VENDOR}{line}\n")).errors.iter().map(|e| e.to_string()).collect()
}

#[test]
fn a_good_policy_has_no_errors() {
    let r = run(PLAT, VENDOR);
    assert!(r.ok(), "{:?}", r.errors);
    assert!(with("(typeattributeset hal_foo (adbd))").is_empty());
    assert!(with("(type init)").is_empty(), "types may be declared again");
}

#[test]
fn types_are_declared_once_on_android_8() {
    let f = |name: &str, text| Source { name: name.into(), text };
    let files = [f("plat.cil", PLAT), f("vendor.cil", "(type init)\n")];
    assert!(check(&files, Sdk(28, 0)).ok());
    let r = check(&files, Sdk(27, 0));
    assert_eq!((r.errors.len(), r.errors[0].file.as_str(), r.errors[0].line), (1, "vendor.cil", 1));
}

#[test]
fn bad_statements_are_found_with_their_line() {
    let line = VENDOR.lines().count() + 1;
    for (s, word) in [
        ("(allow gone init (process (fork)))", "gone"),
        ("(allow init gone (process (fork)))", "gone"),
        ("(allow init self (gone (fork)))", "gone"),
        ("(allow init self (process (gone)))", "gone"),
        ("(allow init self (process (fork)", "vendor.cil"),
        ("(typeattributeset domain (gone))", "gone"),
        ("(typeattributeset gone (init))", "gone"),
        ("(typeattributeset init (adbd))", "init"),
        ("(typetransition init adbd_exec process kernel)", "adbd"),
        ("(typetransition domain tmpfs file \"socket\" tmpfs)", "sysfs"),
        ("(typetransition init adbd_exec process domain)", "domain"),
        ("(genfscon sysfs \"/\" (u object_r tmpfs ((s0) (s0))))", "genfscon"),
        ("(genfscon sysfs \"/x\" (u object_r sysfs ((s0) (s0 (c9)))))", "c9"),
        ("(allowx init sysfs (ioctl file (0x10000)))", "0x10000"),
        ("(allowx init kernel (ioctl process (0x10)))", "ioctl"),
        ("(typealias old_adbd)", "old_adbd"),
        ("(typealiasactual old_adbd init)", "old_adbd"),
        ("(type domain)", "domain"),
        ("(nonsense init)", "nonsense"),
    ] {
        let e = with(s);
        assert!(!e.is_empty(), "{s} passes");
        assert!(e.iter().any(|e| e.contains(word)), "{s}: {e:?}");
        assert!(e.iter().any(|e| e.starts_with(&format!("vendor.cil:{line}:"))) || word == "vendor.cil", "{s}: {e:?}");
    }
}

/// `secilc` stops at the first problem; here every one is listed.
#[test]
fn all_errors_are_reported() {
    assert_eq!(with("(allow gone1 init (process (fork)))\n(allow gone2 init (process (fork)))").len(), 2);
}

/// Statements Android's own policy compiler never writes are not judged.
#[test]
fn unknown_territory_is_not_called_good() {
    let r = run(PLAT, &format!("{VENDOR}(block b (type t))\n"));
    assert!(!r.ok() && r.errors.is_empty() && r.unsupported.len() == 1, "{:?}", r.errors);
}

/// What changed between the releases; each line was compared with the compiler of every one.
#[test]
fn every_release_has_its_own_rules() {
    let all = [26, 27, 28, 29, 30, 31, 33, 34, 35, 36].map(|v| Sdk(v, 0)).into_iter().chain([Sdk(36, 1), Sdk(37, 0), Sdk(37, 1)]);
    let releases: Vec<Sdk> = all.skip(2).collect();
    let cap = |n: &str| format!("(policycap {n})");
    // statement, first release that takes it, first one that does not any more
    let end = Sdk(99, 0);
    for (s, from, to) in [
        ("(allow init self (process (gone)))".to_string(), Sdk(28, 0), Sdk(30, 0)),
        ("(optional o)(optional o)".into(), Sdk(33, 0), end),
        ("(genfscon proc \"/x\" file (u object_r sysfs ((s0) (s0))))".into(), Sdk(33, 0), end),
        ("(genfscon sysfs \"/\" (u object_r tmpfs ((s0) (s0))))".into(), Sdk(33, 0), Sdk(34, 0)),
        ("(type notself)".into(), Sdk(28, 0), Sdk(36, 0)),
        ("(allow init notself (process (fork)))".into(), Sdk(36, 0), end),
        ("(role r)".into(), Sdk(37, 1), end),
        ("(typeneveraudit init)".into(), Sdk(37, 1), end),
        (cap("network_peer_controls"), Sdk(36, 1), end),
        (cap("genfs_seclabel_symlinks"), Sdk(30, 0), end),
        (cap("ioctl_skip_cloexec"), Sdk(33, 0), end),
        (cap("netlink_xperm"), Sdk(36, 0), end),
        (cap("functionfs_seclabel"), Sdk(36, 1), end),
        (cap("memfd_class"), Sdk(37, 0), end),
        (cap("bpf_token_perms"), Sdk(37, 1), end),
        (";;* lmx 1 a.te\n;;* lme".into(), Sdk(28, 0), end),
        (";;* lmx 1 a.te".into(), end, end),
        ("(sid s1)(sidcontext s1 (u r kernel ((s0) (s0))))(sidorder (unlabeled s1))".into(), Sdk(28, 0), end),
        ("(sid s1)(sidcontext s1 (u r kernel ((s0) (s0))))(sidorder (kernel s1))".into(), end, end),
    ] {
        for r in &releases {
            let v = format!("{VENDOR}{s}\n");
            let f = |name: &str, text| Source { name: name.into(), text };
            let ok = check(&[f("plat.cil", PLAT), f("map.cil", MAPPING), f("vendor.cil", &v)], *r).ok();
            assert_eq!(ok, (from..to).contains(r), "{s} with SDK {r}");
        }
    }
}
