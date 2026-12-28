//! Embedded bash-compatible shell for running recipe scripts.
//!
//! Scripts run on [brush](https://github.com/reubeno/brush) with a fixed set of
//! builtins. Host programs are never run (apart from `java`); nested `.sh` scripts
//! from the recipe roots run in-process. An unknown command stops the run with
//! its file and line.

mod builtins;
mod check;
pub mod elf;
mod engine;
pub mod paths;

use std::path::{Path, PathBuf};

pub use check::{check_scripts, supported_commands, CheckReport};

/// What a script run may see and touch.
#[derive(Clone, Debug, Default)]
pub struct RunOptions {
    /// Working directory the script starts in.
    pub cwd: PathBuf,
    /// Workspace dirs; their `tree/` dirs are what scripts receive as paths.
    pub workspaces: Vec<PathBuf>,
    /// Read-only roots (resources, tools dir). Nested scripts may be run from here.
    pub resources: Vec<PathBuf>,
    /// Per-run temp dir; script `/tmp/...` paths map here in our builtins.
    pub scratch: PathBuf,
    /// Extra environment variables for the script.
    pub env: Vec<(String, String)>,
    /// `(alias, real)`: a host symlink scripts may go through to reach a real dir, such
    /// as `<workspace>/<other>` pointing at another workspace's tree.
    pub aliases: Vec<(PathBuf, PathBuf)>,
}

/// One problem found while running, with its location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diag {
    pub file: String,
    pub line: u32,
    pub command: String,
    pub message: String,
}

impl std::fmt::Display for Diag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.command.is_empty() {
            write!(f, "{}:{}: {}", self.file, self.line, self.message)
        } else {
            write!(f, "{}:{}: {}: {}", self.file, self.line, self.command, self.message)
        }
    }
}

/// Outcome of a script run.
#[derive(Clone, Debug, Default)]
pub struct RunReport {
    pub exit_code: i32,
    pub warnings: Vec<Diag>,
    /// Set when the run was stopped (unknown command, refused program, parse error).
    pub error: Option<Diag>,
}

#[derive(Debug, thiserror::Error)]
pub enum ShError {
    #[error("{0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error("shell setup failed: {0}")]
    Setup(String),
}

/// Runs `script` with positional `args`. Synchronous; uses its own current-thread runtime.
pub fn run_script(script: &Path, args: &[String], opts: &RunOptions) -> Result<RunReport, ShError> {
    engine::run_script(script, args, opts)
}
