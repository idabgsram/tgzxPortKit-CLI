use std::fs;
use std::path::Path;
use tgzx_sh::{check_scripts, supported_commands};

fn write(p: &Path, s: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, s).unwrap();
}

#[test]
fn supported_includes_bash_builtins_ours_and_java() {
    let s = supported_commands();
    for c in ["echo", "cd", "test", "[", "sudo", "cat", "dirname", "java"] {
        assert!(s.contains(c), "{c}");
    }
    assert!(!s.contains("frobnicate"));
}

#[test]
fn reports_unsupported_with_location() {
    let t = tempfile::tempdir().unwrap();
    let f = t.path().join("r/a.sh");
    write(
        &f,
        "helper() {\n  cat \"$1\"\n}\nhelper x\nfrobnicate a\nsudo nope -f\nx=$(frobnicate b)\n$cmd arg\n\"$dir\"/sub.sh y\nsudo -E cat z\nif [ -f a ]; then frobnicate c; fi\n",
    );
    let r = check_scripts(&[t.path().to_path_buf()]);
    assert_eq!(r.files, 1);
    assert!(r.parse_errors.is_empty(), "{:?}", r.parse_errors);
    let keys: Vec<&String> = r.unsupported.keys().collect();
    assert_eq!(keys, ["frobnicate", "nope"]);
    let lines: Vec<u32> = r.unsupported["frobnicate"].iter().map(|d| d.line).collect();
    assert_eq!(lines, [5, 7, 11]);
    assert_eq!(r.unsupported["nope"][0].line, 6);
    assert!(r.unsupported["nope"][0].file.ends_with("a.sh"));
}

#[test]
fn parse_error_is_reported() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("ok.sh"), "echo hi\n");
    write(&t.path().join("bad.sh"), "if true; then\n  echo x\n");
    let r = check_scripts(&[t.path().to_path_buf()]);
    assert_eq!(r.files, 2);
    assert_eq!(r.parse_errors.len(), 1);
    assert!(r.parse_errors[0].file.ends_with("bad.sh"));
}

#[test]
fn sourced_functions_count_as_defined() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("lib/funcs.inc"), "libfn() { echo lib; }\n");
    write(&t.path().join("a.sh"), "source lib/funcs.inc\nlibfn\n. ./lib/funcs.inc\notherfn\n");
    let r = check_scripts(&[t.path().join("a.sh")]);
    assert_eq!(r.files, 1);
    let keys: Vec<&String> = r.unsupported.keys().collect();
    assert_eq!(keys, ["otherfn"]);
}

#[test]
fn device_payload_dirs_are_skipped() {
    let t = tempfile::tempdir().unwrap();
    write(&t.path().join("dev/system.sh"), "echo ok\n");
    write(&t.path().join("dev/system/bin/tune.sh"), "getprop x\n");
    write(&t.path().join("dev/vendor/oplus_display.sh"), "setprop a b\n");
    write(&t.path().join("dev/my_product/x.sh"), "setprop a b\n");
    write(&t.path().join("dev/odm_dlkm/x.sh"), "setprop a b\n");
    let r = check_scripts(&[t.path().to_path_buf()]);
    assert_eq!(r.files, 1);
    assert!(r.unsupported.is_empty(), "{:?}", r.unsupported);
    // An explicitly named payload script is still checked.
    let r = check_scripts(&[t.path().join("dev/vendor/oplus_display.sh")]);
    assert_eq!(r.unsupported.keys().collect::<Vec<_>>(), ["setprop"]);
}
