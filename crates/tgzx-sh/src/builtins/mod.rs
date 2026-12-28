//! tgzx builtins on top of brush's bash builtins.

use std::collections::HashMap;
use std::io::{Read, Write};

use brush_core::builtins::{self, Registration};
use brush_core::{commands, ExecutionContext, ExecutionResult};

use crate::engine::{Ext, Here};
use crate::paths::Resolved;

/// Defines a builtin type that takes its arguments raw (no option parsing by brush).
macro_rules! raw_builtin {
    ($ty:ident, $desc:expr) => {
        #[allow(dead_code)]
        pub(crate) struct $ty {
            args: Vec<String>,
        }
        impl brush_core::builtins::ParseArgs for $ty {
            fn content(
                name: &str,
                content_type: brush_core::builtins::ContentType,
                _options: &brush_core::builtins::ContentOptions,
            ) -> Result<String, brush_core::Error> {
                Ok(match content_type {
                    brush_core::builtins::ContentType::ShortUsage => format!("{name}: {name} [args...]\n"),
                    _ => format!("{name} - {}\n", $desc),
                })
            }
            fn parse(inv: brush_core::builtins::Invocation<'_>) -> Result<Self, brush_core::builtins::UsageError> {
                Ok(Self { args: inv.into_args().into_iter().map(String::from).collect() })
            }
        }
    };
}

#[macro_use]
mod io;
mod archive;
mod elf;
mod files;
mod grep;
mod re;
mod sed;
mod text;

io_builtin!(Sed, "stream editor", sed::sed);
io_builtin!(Patchelf, "add or list the libraries an ELF file needs", elf::patchelf);

/// The builtin table: brush's bash set plus ours (ours win on name clashes).
pub(crate) fn table() -> HashMap<String, Registration<Ext>> {
    let mut m = brush_builtins::default_builtins::<Ext>(brush_builtins::BuiltinSet::BashMode);
    m.insert(crate::engine::STOP_BUILTIN.into(), Registration::of::<Stop>());
    m.insert("sudo".into(), Registration::of::<Sudo>());
    m.insert("cat".into(), Registration::of::<Cat>());
    m.insert("dirname".into(), Registration::of::<Dirname>());
    files::register(&mut m);
    text::register(&mut m);
    archive::register(&mut m);
    m.insert("sed".into(), Registration::of::<Sed>());
    m.insert("patchelf".into(), Registration::of::<Patchelf>());
    m.insert("basename".into(), Registration::of::<Basename>());
    m
}

/// A diagnostic for the running builtin; the line comes from the call stack when
/// inside a function, else from the top-level command being run.
pub(crate) fn diag_at(ctx: &ExecutionContext<'_, Ext>, h: &Here, msg: impl Into<String>) -> crate::Diag {
    let mut d = h.diag(&ctx.command_name, msg);
    if let Some(l) = ctx.shell.call_stack().current_frame().and_then(|f| f.current_line()) {
        d.line = l as u32;
    }
    d
}

/// Ends a builtin that failed: message to stderr, a warning for the report, status 1.
pub(crate) fn failed(ctx: &ExecutionContext<'_, Ext>, msg: &str) -> ExecutionResult {
    let _ = writeln!(ctx.stderr(), "{}: {msg}", ctx.command_name);
    if let Some(h) = Here::of(ctx.shell) {
        h.ctx.warn(diag_at(ctx, h, msg));
    }
    ExecutionResult::general_error()
}

/// Resolves a script path for reading/writing through the run's roots.
pub(crate) fn resolve(ctx: &ExecutionContext<'_, Ext>, p: &str) -> Result<Resolved, String> {
    let h = Here::of(ctx.shell).ok_or("not in a tgzx run")?;
    h.ctx.roots.resolve(ctx.shell.working_dir(), p)
}

/// Result that leaves the shell with status 1 once the run has failed.
pub(crate) fn stop_if_failed(ctx: &ExecutionContext<'_, Ext>) -> Option<ExecutionResult> {
    let h = Here::of(ctx.shell)?;
    h.ctx.failed().then(|| {
        let mut r = ExecutionResult::general_error();
        r.next_control_flow = brush_core::ExecutionControlFlow::ExitShell;
        r
    })
}

raw_builtin!(Stop, "internal: stop after a fatal error");

impl builtins::Builtin<Ext> for Stop {
    type Error = brush_core::Error;

    async fn execute(self, context: ExecutionContext<'_, Ext>) -> Result<ExecutionResult, Self::Error> {
        Ok(stop_if_failed(&context).unwrap_or_else(ExecutionResult::success))
    }
}

raw_builtin!(Sudo, "run a command (privileges are not needed inside tgzx)");

impl builtins::Builtin<Ext> for Sudo {
    type Error = brush_core::Error;

    async fn execute(self, context: ExecutionContext<'_, Ext>) -> Result<ExecutionResult, Self::Error> {
        if let Some(r) = stop_if_failed(&context) {
            return Ok(r);
        }
        let mut it = self.args.into_iter().peekable();
        while let Some(a) = it.peek() {
            match a.as_str() {
                "--" => {
                    it.next();
                    break;
                }
                "-u" | "-g" | "-C" | "-h" | "-p" | "-U" => {
                    it.next();
                    it.next();
                }
                s if s.starts_with('-') && s.len() > 1 => {
                    it.next();
                }
                _ => break,
            }
        }
        let rest: Vec<String> = it.collect();
        let Some(name) = rest.first().cloned() else {
            return Ok(ExecutionResult::success());
        };
        let cmd = commands::SimpleCommand::new(
            commands::ShellForCommand::ParentShell(context.shell),
            context.params,
            name,
            rest.into_iter().map(brush_core::CommandArg::from),
        );
        let spawned = cmd.execute().await?;
        Ok(spawned.wait().await?.into())
    }
}

raw_builtin!(Cat, "concatenate files to standard output");

impl builtins::Builtin<Ext> for Cat {
    type Error = brush_core::Error;

    async fn execute(self, context: ExecutionContext<'_, Ext>) -> Result<ExecutionResult, Self::Error> {
        if let Some(r) = stop_if_failed(&context) {
            return Ok(r);
        }
        let files: Vec<&String> = self.args.iter().filter(|a| a.as_str() != "--").collect();
        if let Some(bad) = files.iter().find(|a| a.starts_with('-') && a.len() > 1) {
            return Ok(failed(&context, &format!("unsupported option {bad}")));
        }
        let mut out = context.stdout();
        if files.is_empty() || files.iter().all(|f| f.as_str() == "-") {
            let mut buf = Vec::new();
            context.stdin().read_to_end(&mut buf)?;
            out.write_all(&buf)?;
            return Ok(ExecutionResult::success());
        }
        let mut result = ExecutionResult::success();
        for f in files {
            if f.as_str() == "-" {
                let mut buf = Vec::new();
                context.stdin().read_to_end(&mut buf)?;
                out.write_all(&buf)?;
                continue;
            }
            let host = match resolve(&context, f) {
                Ok(r) => match r.host(&Here::of(context.shell).unwrap().ctx.roots) {
                    Some(h) => h,
                    None => continue,
                },
                Err(e) => {
                    result = failed(&context, &e);
                    continue;
                }
            };
            match tgzx_workspace::readable(&host).and_then(|()| std::fs::File::open(&host)) {
                Ok(mut fh) => {
                    std::io::copy(&mut fh, &mut out)?;
                }
                Err(e) => result = failed(&context, &format!("{f}: {e}")),
            }
        }
        Ok(result)
    }
}

/// POSIX `dirname`.
pub(crate) fn dirname(s: &str) -> String {
    let t = s.trim_end_matches('/');
    if t.is_empty() {
        return if s.starts_with('/') { "/".into() } else { ".".into() };
    }
    match t.rfind('/') {
        None => ".".into(),
        Some(i) => {
            let d = t[..i].trim_end_matches('/');
            if d.is_empty() { "/".into() } else { d.into() }
        }
    }
}

/// POSIX `basename`, with optional suffix removal.
pub(crate) fn basename(s: &str, suffix: Option<&str>) -> String {
    let t = s.trim_end_matches('/');
    if t.is_empty() {
        return if s.starts_with('/') { "/".into() } else { String::new() };
    }
    let b = &t[t.rfind('/').map_or(0, |i| i + 1)..];
    match suffix {
        Some(x) if !x.is_empty() && b.len() > x.len() && b.ends_with(x) => b[..b.len() - x.len()].into(),
        _ => b.into(),
    }
}

raw_builtin!(Dirname, "strip the last component from a path");

impl builtins::Builtin<Ext> for Dirname {
    type Error = brush_core::Error;

    async fn execute(self, context: ExecutionContext<'_, Ext>) -> Result<ExecutionResult, Self::Error> {
        if let Some(r) = stop_if_failed(&context) {
            return Ok(r);
        }
        if self.args.is_empty() {
            return Ok(failed(&context, "missing operand"));
        }
        let mut out = context.stdout();
        for a in &self.args {
            writeln!(out, "{}", dirname(a))?;
        }
        Ok(ExecutionResult::success())
    }
}

raw_builtin!(Basename, "strip directory and suffix from a path");

impl builtins::Builtin<Ext> for Basename {
    type Error = brush_core::Error;

    async fn execute(self, context: ExecutionContext<'_, Ext>) -> Result<ExecutionResult, Self::Error> {
        if let Some(r) = stop_if_failed(&context) {
            return Ok(r);
        }
        let mut out = context.stdout();
        match self.args.as_slice() {
            [] => Ok(failed(&context, "missing operand")),
            [p] => {
                writeln!(out, "{}", basename(p, None))?;
                Ok(ExecutionResult::success())
            }
            [p, sfx] => {
                writeln!(out, "{}", basename(p, Some(sfx)))?;
                Ok(ExecutionResult::success())
            }
            _ => Ok(failed(&context, "extra operand")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirname_basename_posix() {
        assert_eq!(dirname("/a/b/c"), "/a/b");
        assert_eq!(dirname("a"), ".");
        assert_eq!(dirname("/a"), "/");
        assert_eq!(dirname("a/b/"), "a");
        assert_eq!(basename("/a/b.sh", Some(".sh")), "b");
        assert_eq!(basename("a/b/", None), "b");
        assert_eq!(basename("/", None), "/");
    }
}
