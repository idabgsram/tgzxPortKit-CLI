//! The brush shell setup: extensions, process launcher, error capture, and the
//! command-by-command runner that stops at the first fatal error.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use brush_core::extensions::{
    DefaultProcessLauncher, DefaultTaskSpawner, ErrorFormatter, ProcessLauncher, ShellExtensions,
};
use brush_core::openfiles::OpenFile;
use brush_core::processes::{ChildProcess, LaunchRequest};
use brush_core::{ErrorKind, ExecutionResult, Shell, ShellFd, ShellVariable};
use brush_parser::ast::{Program, SourceLocation};

use crate::paths::Roots;
use crate::{Diag, RunOptions, RunReport, ShError};

/// Environment variable carrying the run id into launched processes.
const RUN_ID_VAR: &str = "TGZX_RUN_ID";
/// Builtin run by the ERR trap: exits the shell once the run has a fatal error.
pub(crate) const STOP_BUILTIN: &str = "__tgzx_stop";

#[derive(Clone, Default)]
pub struct Ext;

impl ShellExtensions for Ext {
    type ErrorFormatter = Fmt;
    type ProcessLauncher = Launcher;
    type TaskSpawner = DefaultTaskSpawner;
}

pub type Sh = Shell<Ext>;

/// State shared by every shell of one run (top-level, subshells, nested scripts).
pub(crate) struct RunCtx {
    pub roots: Roots,
    /// The run's workspaces, in `RunOptions::workspaces` order (index = `Resolved::Ws::ws_index`).
    pub ws: Mutex<Vec<tgzx_workspace::Workspace>>,
    /// Dirs nested scripts may come from: resources plus the top script's dir.
    script_roots: Vec<PathBuf>,
    bin_dir: PathBuf,
    host_java: Option<PathBuf>,
    sink: Mutex<Sink>,
}

#[derive(Default)]
struct Sink {
    warnings: Vec<Diag>,
    error: Option<Diag>,
    /// A fatal error seen by the error formatter (e.g. in a pipeline stage), not yet located.
    pending: Option<(String, String, Option<u32>)>,
}

impl RunCtx {
    pub fn failed(&self) -> bool {
        let s = self.sink.lock().unwrap();
        s.error.is_some() || s.pending.is_some()
    }

    pub fn warn(&self, d: Diag) {
        self.sink.lock().unwrap().warnings.push(d);
    }

    pub fn set_error(&self, d: Diag) {
        let mut s = self.sink.lock().unwrap();
        if s.error.is_none() {
            s.error = Some(d);
        }
    }
}

/// Per-shell handle, stored as builtin state: the run plus where we are.
#[derive(Clone)]
pub(crate) struct Here {
    pub ctx: Arc<RunCtx>,
    pub file: Arc<str>,
    pub line: u32,
}

impl Here {
    pub fn of(shell: &Sh) -> Option<&Here> {
        shell.builtin_state::<Here>()
    }

    pub fn diag(&self, command: &str, message: impl Into<String>) -> Diag {
        Diag { file: self.file.to_string(), line: self.line, command: command.to_string(), message: message.into() }
    }
}

static RUNS: LazyLock<Mutex<HashMap<u64, Arc<RunCtx>>>> = LazyLock::new(Default::default);
static NEXT_RUN: AtomicU64 = AtomicU64::new(1);

fn fatal_kind(err: &brush_core::Error) -> Option<(String, String)> {
    match err.kind() {
        ErrorKind::CommandNotFound(name) => Some((name.clone(), "command not found".into())),
        ErrorKind::FailedToExecuteCommand(name, e) => Some((name.clone(), e.to_string())),
        _ => None,
    }
}

#[derive(Clone, Default)]
pub struct Fmt;

impl ErrorFormatter for Fmt {
    fn format_error(&self, error: &brush_core::Error, shell: &Shell<impl ShellExtensions>) -> String {
        // Errors that reach the formatter come from places the runner does not see
        // directly (pipeline stages, command substitutions). Record fatal ones.
        if let Some(here) = shell.builtin_state::<Here>() {
            if let Some(f) = fatal_kind(error) {
                let mut s = here.ctx.sink.lock().unwrap();
                if s.error.is_none() && s.pending.is_none() {
                    // Inside a function its frame is still on the stack and knows the line.
                    let line = shell.call_stack().current_frame().and_then(|f| f.current_line()).map(|l| l as u32);
                    s.pending = Some((f.0, f.1, line));
                }
            }
        }
        format!("tgzx sh: {error:#}\n")
    }
}

#[derive(Clone, Default)]
pub struct Launcher;

fn refuse(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, msg.to_string())
}

impl ProcessLauncher for Launcher {
    fn spawn(&self, mut req: LaunchRequest) -> Result<ChildProcess, std::io::Error> {
        let ctx = req
            .env
            .iter()
            .find(|(k, _)| k == RUN_ID_VAR)
            .and_then(|(_, v)| v.parse::<u64>().ok())
            .and_then(|id| RUNS.lock().unwrap().get(&id).cloned())
            .ok_or_else(|| refuse("not started by tgzx sh"))?;
        let program = crate::paths::normalize(&req.working_dir.join(&req.program));

        if program.parent() == Some(ctx.bin_dir.as_path()) {
            if let Some(java) = &ctx.host_java {
                for a in &req.args {
                    let p = req.working_dir.join(a);
                    if p.is_dir() {
                        // java reads whatever is below a directory it is given
                        let _ = tgzx_workspace::materialize_tree(&p);
                    } else {
                        let _ = tgzx_workspace::unshare(&p);
                    }
                }
                req.program = java.clone();
                return DefaultProcessLauncher.spawn(req);
            }
        }
        if program.extension().is_some_and(|e| e == "sh") {
            let real = program.canonicalize().map_err(|e| std::io::Error::new(e.kind(), e.to_string()))?;
            if !ctx.script_roots.iter().any(|r| real.starts_with(r)) {
                return Err(refuse("script outside the recipe and resource dirs"));
            }
            let fds: HashMap<ShellFd, OpenFile> = req.open_files.iter_fds().map(|(fd, f)| (fd, f.clone())).collect();
            let fut = run_file(ctx, program, req.args, req.working_dir, req.env, Some(fds));
            return Ok(ChildProcess::from_future(async move {
                let code = fut.await;
                Ok(ExecutionResult::new(u8::try_from(code.clamp(0, 255)).unwrap_or(1)))
            }));
        }
        Err(refuse("host programs are not run by tgzx sh"))
    }
}

fn find_on_path(path: Option<std::ffi::OsString>, names: &[&str]) -> Option<PathBuf> {
    let path = path?;
    std::env::split_paths(&path)
        .flat_map(|d| names.iter().map(move |n| d.join(n)))
        .find(|p| p.is_file())
}

pub fn run_script(script: &Path, args: &[String], opts: &RunOptions) -> Result<RunReport, ShError> {
    let script = std::path::absolute(script).map_err(|e| ShError::Io(script.to_path_buf(), e))?;
    let script_dir = script.parent().map(Path::to_path_buf).unwrap_or_default();
    std::fs::create_dir_all(&opts.scratch).map_err(|e| ShError::Io(opts.scratch.clone(), e))?;
    let bin_dir = std::path::absolute(opts.scratch.join(".tgzx-bin")).map_err(|e| ShError::Io(opts.scratch.clone(), e))?;
    let bin_dir = crate::paths::normalize(&bin_dir);
    std::fs::create_dir_all(&bin_dir).map_err(|e| ShError::Io(bin_dir.clone(), e))?;
    let host_java = find_on_path(std::env::var_os("PATH"), &["java", "java.exe"]);
    if host_java.is_some() {
        let marker = bin_dir.join(if cfg!(windows) { "java.exe" } else { "java" });
        std::fs::write(&marker, b"").map_err(|e| ShError::Io(marker.clone(), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| ShError::Io(marker.clone(), e))?;
        }
    }
    let mut script_roots: Vec<PathBuf> = opts.resources.iter().filter_map(|r| r.canonicalize().ok()).collect();
    if let Ok(d) = script_dir.canonicalize() {
        script_roots.push(d);
    }
    let mut wss = Vec::new();
    for w in &opts.workspaces {
        wss.push(tgzx_workspace::Workspace::open(w).map_err(|e| ShError::Setup(format!("{}: {e}", w.display())))?);
    }
    let ctx = Arc::new(RunCtx {
        roots: Roots::new(&opts.workspaces, &opts.resources, &opts.scratch, &opts.aliases),
        ws: Mutex::new(wss),
        script_roots,
        bin_dir: bin_dir.clone(),
        host_java,
        sink: Mutex::new(Sink::default()),
    });
    let id = NEXT_RUN.fetch_add(1, Ordering::Relaxed);
    RUNS.lock().unwrap().insert(id, ctx.clone());

    let mut env: Vec<(String, String)> = opts.env.clone();
    env.push(("PATH".into(), bin_dir.to_string_lossy().into_owned()));
    env.push((RUN_ID_VAR.into(), id.to_string()));

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build();
    let result = rt
        .map_err(|e| ShError::Setup(e.to_string()))
        .map(|rt| rt.block_on(run_file(ctx.clone(), script, args.to_vec(), opts.cwd.clone(), env, None)));
    RUNS.lock().unwrap().remove(&id);
    let code = result?;

    let mut sink = std::mem::take(&mut *ctx.sink.lock().unwrap());
    Ok(RunReport {
        exit_code: if sink.error.is_some() { 1 } else { code },
        warnings: std::mem::take(&mut sink.warnings),
        error: sink.error,
    })
}

/// First line in `lo..=hi` of `src` where `word` appears as a whole word.
fn locate(src: &str, lo: u32, hi: u32, word: &str) -> u32 {
    if word.is_empty() {
        return lo;
    }
    for (i, l) in src.lines().enumerate() {
        let n = i as u32 + 1;
        if n < lo || n > hi {
            continue;
        }
        let mut from = 0;
        while let Some(pos) = l[from..].find(word) {
            let s = from + pos;
            let e = s + word.len();
            let ok_before = l[..s].chars().next_back().is_none_or(|c| !(c.is_alphanumeric() || c == '_' || c == '-' || c == '/' || c == '.'));
            let ok_after = l[e..].chars().next().is_none_or(|c| !(c.is_alphanumeric() || c == '_' || c == '-'));
            if ok_before && ok_after {
                return n;
            }
            from = e;
        }
    }
    lo
}

type BoxFut = Pin<Box<dyn Future<Output = i32> + Send>>;

/// Runs one script file in a fresh shell; returns its exit status. Fatal errors go to the
/// run's sink with this file's name and line.
pub(crate) fn run_file(
    ctx: Arc<RunCtx>,
    path: PathBuf,
    args: Vec<String>,
    cwd: PathBuf,
    env: Vec<(String, String)>,
    fds: Option<HashMap<ShellFd, OpenFile>>,
) -> BoxFut {
    Box::pin(async move {
        let file: Arc<str> = path.to_string_lossy().into();
        let here = |line: u32| Here { ctx: ctx.clone(), file: file.clone(), line };
        let fail = |line: u32, command: &str, message: String| {
            ctx.set_error(here(line).diag(command, message));
            1
        };
        let src = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => return fail(0, "", e.to_string()),
        };

        let mut b = Shell::builder_with_extensions::<Ext>()
            .do_not_inherit_env(true)
            .profile(brush_core::ProfileLoadBehavior::Skip)
            .rc(brush_core::RcLoadBehavior::Skip)
            .builtins(crate::builtins::table())
            .working_dir(cwd)
            .shell_name(crate::paths::for_script(&file))
            .shell_args(args.iter().map(|a| crate::paths::for_script(a)).collect::<Vec<_>>())
            .maybe_fds(fds);
        for (k, v) in &env {
            let mut var = ShellVariable::new(v.as_str());
            var.export();
            b = b.var(k.clone(), var);
        }
        let mut sh: Sh = match b.build().await {
            Ok(s) => s,
            Err(e) => return fail(0, "", format!("shell setup failed: {e}")),
        };

        // Errors inside lists, loops and functions become status 127 in brush; the ERR trap
        // (inherited into functions with -E) is where a fatal one can stop the shell.
        sh.set_builtin_state(here(0));
        let setup = sh.parse_string(format!("set -E; trap {STOP_BUILTIN} ERR"));
        let setup_ok = match setup {
            Ok(p) => {
                let params = sh.default_exec_params();
                sh.run_program(p, &params).await.is_ok_and(|r| r.is_success())
            }
            Err(_) => false,
        };
        if !setup_ok {
            return fail(0, "", "shell setup failed: ERR trap".into());
        }

        let program = match sh.parse_string(src.as_str()) {
            Ok(p) => p,
            Err(e) => {
                let line = match &e {
                    brush_parser::ParseError::ParsingNear(p) => p.line as u32,
                    brush_parser::ParseError::Tokenizing { position: Some(p), .. } => p.line as u32,
                    _ => src.lines().count() as u32,
                };
                return fail(line, "", format!("syntax error: {e}"));
            }
        };

        let mut status = 0u8;
        for cmd in program.complete_commands {
            let (lo, hi) = cmd
                .location()
                .map(|s| (s.start.line as u32, s.end.line as u32))
                .unwrap_or((1, u32::MAX));
            sh.set_builtin_state(here(lo));
            if ctx.failed() {
                break;
            }
            let params = sh.default_exec_params();
            let res = sh.run_program(Program { complete_commands: vec![cmd] }, &params).await;
            let pending = ctx.sink.lock().unwrap().pending.take();
            if let Some((name, msg, at)) = pending {
                let line = at.unwrap_or_else(|| locate(&src, lo, hi, &name));
                return fail(line, &name, msg);
            }
            if ctx.sink.lock().unwrap().error.is_some() {
                return 1;
            }
            match res {
                Ok(r) => {
                    status = r.exit_code.into();
                    sh.set_last_exit_status(status);
                    if r.is_return_or_exit() {
                        break;
                    }
                }
                Err(err) => {
                    if let Some((name, msg)) = fatal_kind(&err) {
                        let line = locate(&src, lo, hi, &name);
                        return fail(line, &name, msg);
                    }
                    let mut stderr = params.stderr(&sh);
                    let _ = sh.display_error(&mut stderr, &err);
                    ctx.warn(here(lo).diag("", format!("{err:#}")));
                    status = brush_core::ExecutionExitCode::from(&err).into();
                    sh.set_last_exit_status(status);
                    if err.is_fatal() {
                        break;
                    }
                }
            }
        }
        i32::from(status)
    })
}
