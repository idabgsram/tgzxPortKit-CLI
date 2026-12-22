//! Shared plumbing for text and archive builtins: input/output through the run's
//! roots, and the usage-error-is-fatal rule.

use std::io::{Read, Write};
use std::path::PathBuf;

use brush_core::{ExecutionContext, ExecutionResult};

use super::{failed, stop_if_failed};
use crate::engine::{Ext, Here};
use crate::paths::Resolved;

/// Why a builtin stopped early.
pub(crate) enum E {
    /// A form we do not implement, or a malformed command: stops the run.
    Usage(String),
    /// A runtime failure (missing file, ...): a warning, status `.1`.
    Fail(String, i32),
}

pub(crate) type R<T> = Result<T, E>;

pub(crate) fn usage(s: impl Into<String>) -> E {
    E::Usage(s.into())
}

pub(crate) fn fail(s: impl Into<String>) -> E {
    E::Fail(s.into(), 1)
}

/// Input/output for one builtin invocation.
pub(crate) struct Io<'a, 'b> {
    pub c: &'a ExecutionContext<'b, Ext>,
    pub out: Vec<u8>,
    /// Failures that do not stop the builtin; reported as warnings.
    pub errors: Vec<String>,
}

impl Io<'_, '_> {
    fn here(&self) -> R<&Here> {
        Here::of(self.c.shell).ok_or_else(|| fail("not in a tgzx run"))
    }

    pub fn resolve(&self, arg: &str) -> R<Resolved> {
        let h = self.here()?;
        h.ctx.roots.resolve(self.c.shell.working_dir(), arg).map_err(fail)
    }

    /// Host path of `arg`, `None` for `/dev/null`.
    pub fn host(&self, arg: &str) -> R<Option<PathBuf>> {
        let r = self.resolve(arg)?;
        Ok(r.host(&self.here()?.ctx.roots))
    }

    /// Host path of `arg` for writing (`None` = `/dev/null`).
    pub fn host_w(&self, arg: &str) -> R<Option<PathBuf>> {
        let r = self.resolve(arg)?;
        if let Resolved::ReadOnly(_) = r {
            return Err(fail(format!("{arg}: read-only path")));
        }
        Ok(r.host(&self.here()?.ctx.roots))
    }

    pub fn stdin(&self) -> R<Vec<u8>> {
        let mut v = Vec::new();
        self.c.stdin().read_to_end(&mut v).map_err(|e| fail(format!("stdin: {e}")))?;
        Ok(v)
    }

    /// Reads `arg` (`-` = stdin).
    pub fn read(&self, arg: &str) -> R<Vec<u8>> {
        if arg == "-" {
            return self.stdin();
        }
        match self.host(arg)? {
            None => Ok(Vec::new()),
            Some(p) => {
                tgzx_workspace::readable(&p).map_err(|e| fail(format!("{arg}: {e}")))?;
                std::fs::read(&p).map_err(|e| fail(format!("{arg}: {}", e.kind())))
            }
        }
    }

    pub fn write(&self, arg: &str, data: &[u8], append: bool) -> R<()> {
        let Some(p) = self.host_w(arg)? else { return Ok(()) };
        // a file shared with another workspace gets content of its own first
        let guard = if append { tgzx_workspace::unshare(&p) } else { tgzx_workspace::release(&p) };
        guard.map_err(|e| fail(format!("{arg}: {}", e.kind())))?;
        let r = if append {
            std::fs::OpenOptions::new().create(true).append(true).open(&p).and_then(|mut f| f.write_all(data))
        } else {
            std::fs::write(&p, data)
        };
        r.map_err(|e| fail(format!("{arg}: {}", e.kind())))
    }

    /// Records a non-fatal failure and returns `status`.
    pub fn soft(&mut self, e: E) -> R<i32> {
        match e {
            E::Fail(m, st) => {
                self.errors.push(m);
                Ok(st)
            }
            u => Err(u),
        }
    }
}

/// Runs a builtin body: usage errors stop the run, other failures are warnings.
pub(crate) fn drive(c: &ExecutionContext<'_, Ext>, f: impl FnOnce(&mut Io) -> R<i32>) -> ExecutionResult {
    if let Some(r) = stop_if_failed(c) {
        return r;
    }
    let mut io = Io { c, out: Vec::new(), errors: Vec::new() };
    let res = f(&mut io);
    let (out, errors) = (std::mem::take(&mut io.out), std::mem::take(&mut io.errors));
    if !out.is_empty() {
        let _ = c.stdout().write_all(&out);
        let _ = c.stdout().flush();
    }
    for e in &errors {
        let _ = failed(c, e);
    }
    match res {
        Ok(st) => ExecutionResult::new(st as u8),
        Err(E::Fail(m, st)) => {
            let _ = failed(c, &m);
            ExecutionResult::new(st as u8)
        }
        Err(E::Usage(m)) => {
            let _ = writeln!(c.stderr(), "{}: {m}", c.command_name);
            if let Some(h) = Here::of(c.shell) {
                h.ctx.set_error(super::diag_at(c, h, m));
            }
            let mut r = ExecutionResult::new(2);
            r.next_control_flow = brush_core::ExecutionControlFlow::ExitShell;
            r
        }
    }
}

/// Defines a builtin whose body is `fn(&mut Io, &[String]) -> R<i32>`.
macro_rules! io_builtin {
    ($ty:ident, $desc:literal, $f:path) => {
        raw_builtin!($ty, $desc);
        impl brush_core::builtins::Builtin<crate::engine::Ext> for $ty {
            type Error = brush_core::Error;

            async fn execute(
                self,
                c: brush_core::ExecutionContext<'_, crate::engine::Ext>,
            ) -> Result<brush_core::ExecutionResult, Self::Error> {
                Ok(crate::builtins::io::drive(&c, |io| $f(io, &self.args)))
            }
        }
    };
}

/// Short-option scanner: `-abc`, `-nVALUE`, `-n VALUE`; stops at `--`; operands kept in order.
/// `valued` options take a value. Long options must be listed in `longs` (with `=` for valued).
pub(crate) struct Opts {
    pub flags: Vec<char>,
    pub vals: Vec<(char, String)>,
    pub longs: Vec<String>,
    pub ops: Vec<String>,
}

impl Opts {
    pub fn has(&self, c: char) -> bool {
        self.flags.contains(&c)
    }
    pub fn val(&self, c: char) -> Option<&str> {
        self.vals.iter().rev().find(|v| v.0 == c).map(|v| v.1.as_str())
    }
    pub fn all(&self, c: char) -> impl Iterator<Item = &str> {
        self.vals.iter().filter(move |v| v.0 == c).map(|v| v.1.as_str())
    }
}

pub(crate) fn opts(args: &[String], flags: &str, valued: &str, longs: &[&str], digits: bool) -> R<Opts> {
    let mut o = Opts { flags: vec![], vals: vec![], longs: vec![], ops: vec![] };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            o.ops.extend(it.cloned());
            break;
        }
        if let Some(l) = a.strip_prefix("--") {
            let name = l.split('=').next().unwrap_or("");
            if longs.iter().any(|x| x.trim_end_matches('=') == name) {
                o.longs.push(l.to_string());
                continue;
            }
            return Err(usage(format!("unsupported option --{l}")));
        }
        if a.len() < 2 || !a.starts_with('-') {
            o.ops.push(a.clone());
            continue;
        }
        let s = &a[1..];
        if digits && s.bytes().all(|b| b.is_ascii_digit()) {
            o.vals.push(('#', s.to_string()));
            continue;
        }
        for (i, ch) in s.char_indices() {
            if valued.contains(ch) {
                let rest = &s[i + ch.len_utf8()..];
                let v = if rest.is_empty() {
                    it.next().cloned().ok_or_else(|| usage(format!("option -{ch} needs a value")))?
                } else {
                    rest.to_string()
                };
                o.vals.push((ch, v));
                break;
            }
            if !flags.contains(ch) {
                return Err(usage(format!("unsupported option -{ch}")));
            }
            o.flags.push(ch);
        }
    }
    Ok(o)
}

/// Splits into lines (without `\n`); the bool says whether the data ended with a newline.
pub(crate) fn lines(data: &[u8]) -> (Vec<&[u8]>, bool) {
    if data.is_empty() {
        return (vec![], true);
    }
    let nl = data.ends_with(b"\n");
    let body = if nl { &data[..data.len() - 1] } else { data };
    (body.split(|&b| b == b'\n').collect(), nl)
}

/// `*`, `?` and `[...]` matching. `slash` = whether wildcards match `/`.
pub(crate) fn glob_match(pat: &[u8], s: &[u8], slash: bool) -> bool {
    let (mut p, mut i) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while i < s.len() {
        if p < pat.len() {
            match pat[p] {
                b'*' => {
                    star = Some(p);
                    mark = i;
                    p += 1;
                    continue;
                }
                b'?' if slash || s[i] != b'/' => {
                    p += 1;
                    i += 1;
                    continue;
                }
                b'[' => {
                    if let Some((ok, len)) = class(&pat[p..], s[i]) {
                        if ok && (slash || s[i] != b'/') {
                            p += len;
                            i += 1;
                            continue;
                        }
                    } else if s[i] == b'[' {
                        p += 1;
                        i += 1;
                        continue;
                    }
                }
                b'\\' if p + 1 < pat.len() && pat[p + 1] == s[i] => {
                    p += 2;
                    i += 1;
                    continue;
                }
                c if c == s[i] => {
                    p += 1;
                    i += 1;
                    continue;
                }
                _ => {}
            }
        }
        match star {
            Some(sp) if slash || s[mark] != b'/' => {
                p = sp + 1;
                mark += 1;
                i = mark;
            }
            _ => return false,
        }
    }
    pat[p..].iter().all(|&c| c == b'*')
}

/// Matches `c` against the bracket expression at the start of `pat`; returns (matched, length).
fn class(pat: &[u8], c: u8) -> Option<(bool, usize)> {
    let mut i = 1;
    let neg = matches!(pat.get(i), Some(b'!' | b'^'));
    if neg {
        i += 1;
    }
    let mut ok = false;
    let mut first = true;
    while i < pat.len() {
        if pat[i] == b']' && !first {
            return Some((ok != neg, i + 1));
        }
        first = false;
        if i + 2 < pat.len() && pat[i + 1] == b'-' && pat[i + 2] != b']' {
            ok |= pat[i] <= c && c <= pat[i + 2];
            i += 3;
        } else {
            ok |= pat[i] == c;
            i += 1;
        }
    }
    None
}

pub(crate) fn has_glob(s: &str) -> bool {
    s.contains(['*', '?', '['])
}

/// Days since 1970-01-01 → (year, month, day).
pub(crate) fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Seconds since the epoch → (y, mo, d, h, mi, s, weekday 0=Sun, yday 0-based).
pub(crate) fn broken_down(t: i64) -> (i64, u32, u32, u32, u32, u32, u32, u32) {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let (y, mo, d) = civil(days);
    let jan1 = days_from_civil(y, 1, 1);
    let wd = (days + 4).rem_euclid(7) as u32;
    (y, mo, d, (secs / 3600) as u32, (secs / 60 % 60) as u32, (secs % 60) as u32, wd, (days - jan1) as u32)
}

pub(crate) fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob_match(b"classes*.dex", b"classes2.dex", false));
        assert!(!glob_match(b"*.dex", b"a/b.dex", false));
        assert!(glob_match(b"*.dex", b"a/b.dex", true));
        assert!(glob_match(b"a[0-9]?", b"a1x", false));
        assert!(!glob_match(b"a[!0-9]", b"a1", false));
    }

    #[test]
    fn dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(days_from_civil(2026, 12, 5), 20_792);
        assert_eq!(civil(20_792), (2026, 12, 5));
        let b = broken_down(20_792 * 86_400 + 3661);
        assert_eq!((b.3, b.4, b.5, b.6), (1, 1, 1, 6));
    }
}
