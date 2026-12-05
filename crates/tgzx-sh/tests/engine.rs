use std::fs;
use std::path::{Path, PathBuf};
use tgzx_sh::{run_script, RunOptions, RunReport};

struct Env {
    _t: tempfile::TempDir,
    root: PathBuf,
    out: PathBuf,
}

fn env() -> Env {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().to_path_buf();
    let out = root.join("out");
    fs::create_dir_all(&out).unwrap();
    fs::create_dir_all(root.join("scratch")).unwrap();
    Env { _t: t, root, out }
}

fn write(p: &Path, s: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, s).unwrap();
}

fn run(e: &Env, script: &Path, resources: Vec<PathBuf>) -> RunReport {
    let opts = RunOptions {
        cwd: e.root.clone(),
        workspaces: vec![],
        resources,
        scratch: e.root.join("scratch"),
        env: vec![],
        aliases: vec![],
    };
    run_script(script, &[e.out.to_string_lossy().into_owned()], &opts).unwrap()
}

#[test]
fn functions_heredoc_pipes_subst() {
    let e = env();
    let s = e.root.join("s.sh");
    write(
        &s,
        r#"
emit() {
    local name="$1"
    cat > "$OUT/$name" <<END
hello $name $(echo x)
END
}
OUT="$1"
for n in a b; do
    if [ "$n" = a ]; then emit "$n"; else emit "$n" && echo yes >> "$OUT/b" || echo no >> "$OUT/b"; fi
done
echo piped | cat > "$OUT/p"
"#,
    );
    let r = run(&e, &s, vec![]);
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_eq!(r.exit_code, 0);
    assert_eq!(fs::read_to_string(e.out.join("a")).unwrap(), "hello a x\n");
    assert_eq!(fs::read_to_string(e.out.join("b")).unwrap(), "hello b x\nyes\n");
    assert_eq!(fs::read_to_string(e.out.join("p")).unwrap(), "piped\n");
}

#[test]
fn sudo_is_transparent() {
    let e = env();
    let s = e.root.join("s.sh");
    write(&s, "sudo echo hi > $1/a\nsudo -E echo there > $1/b\n");
    let r = run(&e, &s, vec![]);
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_eq!(fs::read_to_string(e.out.join("a")).unwrap(), "hi\n");
    assert_eq!(fs::read_to_string(e.out.join("b")).unwrap(), "there\n");
}

#[test]
fn unknown_command_is_fatal_with_location() {
    let e = env();
    let s = e.root.join("bad.sh");
    write(&s, "echo a > $1/a; frobnicate x; echo b > $1/b\necho c > $1/c\n");
    let r = run(&e, &s, vec![]);
    let err = r.error.expect("error");
    assert_eq!(err.command, "frobnicate");
    assert_eq!(err.line, 1);
    assert!(err.file.ends_with("bad.sh"), "{}", err.file);
    assert_eq!(r.exit_code, 1);
    assert!(e.out.join("a").exists());
    assert!(!e.out.join("b").exists());
    assert!(!e.out.join("c").exists());
}

#[test]
fn unknown_command_on_later_line_reports_that_line() {
    let e = env();
    let s = e.root.join("bad.sh");
    write(&s, "echo a > $1/a\n\nif true; then\n  frobnicate x\nfi\necho c > $1/c\n");
    let r = run(&e, &s, vec![]);
    let err = r.error.expect("error");
    assert_eq!((err.command.as_str(), err.line), ("frobnicate", 4));
    assert!(!e.out.join("c").exists());
}

#[test]
fn host_programs_are_not_run() {
    let e = env();
    let s = e.root.join("s.sh");
    write(&s, "uname -a > $1/ls\necho after > $1/after\n");
    let r = run(&e, &s, vec![]);
    let err = r.error.expect("error");
    assert_eq!(err.command, "uname");
    assert_eq!(r.exit_code, 1);
    assert_eq!(fs::read(e.out.join("ls")).unwrap_or_default(), b"");
    assert!(!e.out.join("after").exists());
}

#[test]
fn absolute_host_program_is_refused() {
    let e = env();
    let s = e.root.join("s.sh");
    write(&s, "/bin/ls / > $1/ls2\necho after > $1/after\n");
    let r = run(&e, &s, vec![]);
    let err = r.error.expect("error");
    assert_eq!(err.command, "/bin/ls");
    assert_eq!(fs::read(e.out.join("ls2")).unwrap_or_default(), b"");
    assert!(!e.out.join("after").exists());
}

#[test]
fn nested_script_relative_to_dollar0() {
    let e = env();
    let res = e.root.join("resources");
    let s = res.join("x/run.sh");
    write(&s, "\"$(dirname \"$0\")/../lib/helper.sh\" arg \"$1\"\necho done > \"$1/done\"\n");
    write(&res.join("lib/helper.sh"), "echo \"$1\" > \"$2/nested\"\nexit 3\n");
    let r = run(&e, &s, vec![res.clone()]);
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_eq!(fs::read_to_string(e.out.join("nested")).unwrap(), "arg\n");
    assert_eq!(fs::read_to_string(e.out.join("done")).unwrap(), "done\n");
}

#[test]
fn nested_script_error_stops_parent() {
    let e = env();
    let res = e.root.join("resources");
    let s = res.join("x/run.sh");
    write(&s, "\"$(dirname \"$0\")/helper.sh\"\necho done > \"$1/done\"\n");
    write(&res.join("x/helper.sh"), "\n\nfrobnicate\n");
    let r = run(&e, &s, vec![res.clone()]);
    let err = r.error.expect("error");
    assert_eq!(err.command, "frobnicate");
    assert_eq!(err.line, 3);
    assert!(err.file.ends_with("helper.sh"), "{}", err.file);
    assert!(!e.out.join("done").exists());
}

#[test]
fn script_outside_roots_is_refused() {
    let e = env();
    let other = e.root.join("elsewhere/h.sh");
    write(&other, "echo bad > \"$1/bad\"\n");
    let s = e.root.join("res/run.sh");
    write(&s, &format!("{} \"$1\"\n", other.display()));
    let r = run(&e, &s, vec![e.root.join("res")]);
    assert!(r.error.is_some());
    assert!(!e.out.join("bad").exists());
}

#[test]
fn failing_builtin_is_warning() {
    let e = env();
    let s = e.root.join("s.sh");
    write(&s, "false\necho ok > $1/o\n");
    let r = run(&e, &s, vec![]);
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_eq!(r.exit_code, 0);
    assert!(e.out.join("o").exists());
}

#[test]
fn exit_code_and_positional_shift() {
    let e = env();
    let s = e.root.join("s.sh");
    write(&s, "o=$1\nshift\necho \"$#\" > $o/n\nexit 4\necho no > $o/no\n");
    let r = run(&e, &s, vec![]);
    assert!(r.error.is_none(), "{:?}", r.error);
    assert_eq!(r.exit_code, 4);
    assert_eq!(fs::read_to_string(e.out.join("n")).unwrap(), "0\n");
    assert!(!e.out.join("no").exists());
}

#[test]
fn parse_error_is_reported() {
    let e = env();
    let s = e.root.join("s.sh");
    write(&s, "echo a\nif then fi (\n");
    let r = run(&e, &s, vec![]);
    let err = r.error.expect("error");
    assert!(err.file.ends_with("s.sh"));
    assert_eq!(r.exit_code, 1);
}

#[test]
fn unknown_command_inside_function_and_loop_stops_at_once() {
    let e = env();
    let s = e.root.join("s.sh");
    write(
        &s,
        "f() {\n  frobnicate\n  echo x > \"$1/x\"\n}\nfor i in 1 2; do\n  f \"$1\"\n  echo $i >> \"$1/loop\"\ndone\n",
    );
    let r = run(&e, &s, vec![]);
    let err = r.error.expect("error");
    assert_eq!((err.command.as_str(), err.line), ("frobnicate", 2));
    assert!(!e.out.join("x").exists());
    assert!(!e.out.join("loop").exists());
}

#[test]
fn unknown_command_in_pipeline_stops() {
    let e = env();
    let s = e.root.join("s.sh");
    write(&s, "for i in 1 2; do\n  echo a | frobnicate\n  echo $i >> \"$1/loop\"\ndone\n");
    let r = run(&e, &s, vec![]);
    assert_eq!(r.error.expect("error").command, "frobnicate");
    assert!(!e.out.join("loop").exists());
}
