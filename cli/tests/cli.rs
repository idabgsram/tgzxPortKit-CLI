use std::process::Command;

fn tgzx() -> Command {
    Command::new(env!("CARGO_BIN_EXE_tgzx"))
}

#[test]
fn version_prints_name_and_version() {
    let out = tgzx().arg("--version").output().unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "tgzx 0.1.0");
}

#[test]
fn unknown_command_is_usage_error() {
    let out = tgzx().arg("nope").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}
