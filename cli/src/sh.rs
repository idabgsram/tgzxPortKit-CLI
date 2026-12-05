//! `tgzx sh`: run a recipe script on the embedded shell.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Args;
use serde_json::{json, Value};
use tgzx_sh::{run_script, Diag, RunOptions};

#[derive(Args)]
pub struct ShArgs {
    /// Script to run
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

/// Runs the script; returns the process exit code.
pub fn run(a: ShArgs, json_out: bool) -> Result<i32> {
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
