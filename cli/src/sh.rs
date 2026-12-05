//! `tgzx sh`: run a recipe script on the embedded shell.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Args;
use serde_json::{json, Value};
use tgzx_sh::{run_script, Diag, RunOptions};

#[derive(Args)]
pub struct ShArgs {
    /// Only parse: check the scripts (dirs are walked for *.sh) for syntax errors and
    /// commands the built-in shell does not have
    #[arg(long)]
    check: bool,
    /// Script to run (with --check: first path to check)
    script: PathBuf,
    /// Positional arguments for the script (use `--` before ones starting with `-`)
    args: Vec<String>,
    /// Workspace dir the script may change (repeatable)
    #[arg(long = "ws")]
    workspaces: Vec<PathBuf>,
    /// Read-only dir (resources, tools) nested scripts may come from (repeatable)
    #[arg(long)]
    resources: Vec<PathBuf>,
    /// Working directory for the script (default: current dir)
    #[arg(long)]
    cwd: Option<PathBuf>,
}

fn diag(d: &Diag) -> Value {
    json!({ "file": d.file, "line": d.line, "command": d.command, "message": d.message })
}

fn check(a: ShArgs, json_out: bool) -> Result<i32> {
    let mut paths = vec![a.script];
    paths.extend(a.args.into_iter().map(PathBuf::from));
    let r = tgzx_sh::check_scripts(&paths);
    if json_out {
        let unsupported: serde_json::Map<String, Value> = r
            .unsupported
            .iter()
            .map(|(k, v)| (k.clone(), Value::Array(v.iter().map(diag).collect())))
            .collect();
        let v = json!({
            "files": r.files,
            "parse_errors": r.parse_errors.iter().map(diag).collect::<Vec<_>>(),
            "unsupported": unsupported,
        });
        println!("{v}");
    } else {
        for e in &r.parse_errors {
            println!("parse error: {e}");
        }
        for (cmd, uses) in &r.unsupported {
            println!("unsupported: {cmd} ({} uses, first at {}:{})", uses.len(), uses[0].file, uses[0].line);
        }
        println!("{} files, {} parse errors, {} unsupported commands", r.files, r.parse_errors.len(), r.unsupported.len());
    }
    Ok(if r.parse_errors.is_empty() && r.unsupported.is_empty() { 0 } else { 1 })
}

/// Runs the script (or the check); returns the process exit code.
pub fn run(a: ShArgs, json_out: bool) -> Result<i32> {
    if a.check {
        return check(a, json_out);
    }
    let scratch = tempfile::Builder::new().prefix("tgzx-sh-").tempdir().context("creating the scratch dir")?;
    let cwd = match a.cwd {
        Some(c) => c,
        None => std::env::current_dir()?,
    };
    let opts = RunOptions {
        cwd,
        workspaces: a.workspaces,
        resources: a.resources,
        scratch: scratch.path().to_path_buf(),
        env: vec![],
        aliases: vec![],
    };
    let r = run_script(&a.script, &a.args, &opts)?;
    if json_out {
        let v = json!({
            "exit_code": r.exit_code,
            "warnings": r.warnings.iter().map(diag).collect::<Vec<_>>(),
            "error": r.error.as_ref().map(diag),
        });
        println!("{v}");
    } else {
        for w in &r.warnings {
            eprintln!("warning: {w}");
        }
        if let Some(e) = &r.error {
            eprintln!("error: {e}");
        }
    }
    Ok(if r.error.is_some() { 1 } else { r.exit_code })
}
