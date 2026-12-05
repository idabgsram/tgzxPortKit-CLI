//! Recipe scripts: old order, old arguments, failures stop the build.

mod common;
use common::*;
use tgzx_pipeline::scripts::run_all;
use tgzx_pipeline::stage::{prepare, Layout};
use tgzx_pipeline::{load, PError};

const LOG: &str = "echo \"${0#*resources/} $#\" >> \"$1/../../system_build/tree/order.log\"\n";

fn setup(extra: &[(&str, &str)]) -> (tempfile::TempDir, std::path::PathBuf, Result<Vec<tgzx_pipeline::scripts::ScriptRun>, PError>) {
    let t = tempfile::tempdir().unwrap();
    let res = recipe(t.path(), SRC_CFG, DEV_CFG);
    for s in [
        "common/global/system.sh",
        "common/sdk36/product.sh",
        "sources/rom/system.sh",
        "sources/rom/system.dev.sh",
        "sources/rom/vendor.sh",
        "sources/rom/vendor.dev.sh",
        "base_devices/sdk36/dev/product.sh",
        "base_devices/sdk36/dev/vendor.sh",
    ] {
        write(&res.join(s), LOG);
    }
    for (s, body) in extra {
        write(&res.join(s), body);
    }
    let work = t.path().join("work");
    let (r, i) = load(&res, "rom", "dev", "debug", &work.join("inputs")).unwrap();
    let l = Layout::new(&work);
    prepare(&r, &i, &l).unwrap();
    let tools = t.path().join("tools");
    std::fs::create_dir_all(&tools).unwrap();
    let out = run_all(&r, &i, &l, &tools, &work.join("scratch"));
    (t, work, out)
}

#[test]
fn scripts_run_in_old_order_with_old_args() {
    let args7 = "echo \"$6|$7\" > \"$1/args7\"\n";
    let (_t, work, out) = setup(&[("sources/rom/system.dev.sh", &format!("{LOG}{args7}"))]);
    out.unwrap();
    let log = std::fs::read_to_string(work.join("system_build/tree/order.log")).unwrap();
    let want = [
        "common/sdk36/product.sh 6",
        "base_devices/sdk36/dev/product.sh 6",
        "common/global/system.sh 10",
        "sources/rom/system.sh 6",
        "sources/rom/system.dev.sh 7",
        "sources/rom/vendor.sh 6",
        "base_devices/sdk36/dev/vendor.sh 6",
        "sources/rom/vendor.dev.sh 7",
    ];
    assert_eq!(log.lines().collect::<Vec<_>>(), want);
    let a = std::fs::read_to_string(work.join("system_build/tree/args7")).unwrap();
    assert!(a.trim().ends_with("base_devices/sdk36/dev|lk_patch"), "{a}");
}

#[test]
fn failing_script_stops_make() {
    let (_t, work, out) = setup(&[("sources/rom/system.sh", "frobnicate --now\n")]);
    match out {
        Err(PError::Script { script, message }) => {
            assert!(script.ends_with("sources/rom/system.sh"), "{}", script.display());
            assert!(message.contains("frobnicate"), "{message}");
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
    let log = std::fs::read_to_string(work.join("system_build/tree/order.log")).unwrap();
    assert!(!log.contains("system.dev.sh"), "nothing after the failing script runs");
}

#[test]
fn scripts_reach_sibling_partitions_through_dotdot() {
    // Old recipes read other partitions as `$sourceDir/../<p>_src` and use
    // `$projectDir/../<tool dir>` as scratch.
    let body = "cp -a \"$2/../system_src/system/build.prop\" \"$1/from_system\"\n\
                mkdir -p \"$1/../apktool\"\necho x > \"$1/../apktool/f\"\n";
    let (_t, work, out) = setup(&[("sources/rom/vendor.sh", body)]);
    out.unwrap();
    let got = std::fs::read_to_string(work.join("vendor_build/tree/from_system")).unwrap();
    assert!(got.contains("ro.build.version.sdk=36"), "{got}");
    assert_eq!(std::fs::read_to_string(work.join("vendor_build/apktool/f")).unwrap(), "x\n");
}

#[test]
fn non_zero_exit_stops_make() {
    // The old engine aborted on a script's non-zero exit status, not only on errors.
    let (_t, work, out) = setup(&[("sources/rom/system.sh", &format!("{LOG}[ -f \"$2/missing\" ] || exit 3\n"))]);
    match out {
        Err(PError::Script { script, message }) => {
            assert!(script.ends_with("sources/rom/system.sh"), "{}", script.display());
            assert!(message.contains("status 3"), "{message}");
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
    let log = std::fs::read_to_string(work.join("system_build/tree/order.log")).unwrap();
    assert!(!log.contains("system.dev.sh"), "nothing after the failing script runs");
}
