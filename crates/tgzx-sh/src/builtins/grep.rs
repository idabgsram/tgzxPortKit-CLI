//! grep: -E -F -P -i -v -x -w -o -q -c -l -n -h -H -s -a -m N -A N -B N -C N -e PAT -f FILE.

use super::io::{fail, lines, opts, usage, Io, E, R};
use super::re::translate;

enum Matcher {
    Re(regex::bytes::Regex),
    Fancy(fancy_regex::Regex),
    Nothing,
}

impl Matcher {
    /// Match spans in `l`.
    fn find(&self, l: &[u8]) -> R<Vec<(usize, usize)>> {
        match self {
            Matcher::Nothing => Ok(vec![]),
            Matcher::Re(r) => Ok(r.find_iter(l).map(|m| (m.start(), m.end())).collect()),
            Matcher::Fancy(r) => {
                let s = String::from_utf8_lossy(l);
                let mut v = Vec::new();
                for m in r.find_iter(&s) {
                    let m = m.map_err(|e| fail(format!("regex: {e}")))?;
                    v.push((m.start(), m.end()));
                }
                Ok(v)
            }
        }
    }
    fn is_match(&self, l: &[u8]) -> R<bool> {
        match self {
            Matcher::Nothing => Ok(false),
            Matcher::Re(r) => Ok(r.is_match(l)),
            Matcher::Fancy(r) => r.is_match(&String::from_utf8_lossy(l)).map_err(|e| fail(format!("regex: {e}"))),
        }
    }
}

fn num(o: &super::io::Opts, c: char) -> R<Option<usize>> {
    o.val(c).map(|v| v.parse().map_err(|_| usage(format!("invalid -{c} value '{v}'")))).transpose()
}

pub(crate) fn grep(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "EFPivxwoqclnhHsaGI", "mABCef", &["color", "colour", "color=", "colour="], false)?;
    let mut pats: Vec<String> = o.all('e').map(str::to_string).collect();
    let mut ops = o.ops.clone();
    let from_files: Vec<String> = o.all('f').map(str::to_string).collect();
    for f in &from_files {
        let d = io.read(f)?;
        pats.extend(lines(&d).0.iter().map(|l| String::from_utf8_lossy(l).into_owned()));
    }
    if pats.is_empty() && from_files.is_empty() {
        if ops.is_empty() {
            return Err(usage("no pattern"));
        }
        pats.extend(ops.remove(0).split('\n').map(str::to_string));
    }
    let (fixed, perl, ere) = (o.has('F'), o.has('P'), o.has('E'));
    let icase = o.has('i');
    let matcher = if pats.is_empty() {
        Matcher::Nothing
    } else {
        let parts: Vec<String> = pats
            .iter()
            .map(|p| {
                if fixed {
                    Ok(regex::escape(p))
                } else if perl {
                    Ok(p.clone())
                } else {
                    translate(p, ere).map_err(|e| usage(format!("{p}: {e}")))
                }
            })
            .collect::<R<_>>()?;
        let mut body = parts.iter().map(|p| format!("(?:{p})")).collect::<Vec<_>>().join("|");
        if o.has('w') {
            body = format!(r"\b(?:{body})\b");
        }
        if o.has('x') {
            body = format!("^(?:{body})$");
        }
        if icase {
            body = format!("(?i){body}");
        }
        if perl {
            Matcher::Fancy(fancy_regex::Regex::new(&body).map_err(|e| usage(format!("{body}: {e}")))?)
        } else {
            Matcher::Re(regex::bytes::Regex::new(&body).map_err(|e| usage(format!("{body}: {e}")))?)
        }
    };
    let max = num(&o, 'm')?;
    let ctx = num(&o, 'C')?.unwrap_or(0);
    let after = num(&o, 'A')?.unwrap_or(ctx);
    let before = num(&o, 'B')?.unwrap_or(ctx);
    let srcs: Vec<String> = if ops.is_empty() { vec!["-".into()] } else { ops };
    let prefix = (srcs.len() > 1 || o.has('H')) && !o.has('h');
    let mut any = false;
    let mut error = false;
    let mut sep_needed = false;
    'files: for src in &srcs {
        let data = match io.read(src) {
            Ok(d) => d,
            Err(E::Fail(m, _)) => {
                if !o.has('s') {
                    io.errors.push(m);
                }
                error = true;
                continue;
            }
            Err(e) => return Err(e),
        };
        let name = if src == "-" { "(standard input)" } else { src.as_str() };
        let (ls, _) = lines(&data);
        let mut count = 0usize;
        let mut last_printed: Option<usize> = None;
        let mut after_left = 0usize;
        for (k, l) in ls.iter().enumerate() {
            let room = max.is_none_or(|m| count < m);
            if !room && after_left == 0 {
                break;
            }
            let selected = room && matcher.is_match(l)? != o.has('v');
            if !selected {
                if after_left > 0 {
                    after_left -= 1;
                    if !(o.has('q') || o.has('c') || o.has('l') || o.has('o')) {
                        line_out(io, &o, prefix, name, k, l, '-');
                        last_printed = Some(k);
                    }
                }
                continue;
            }
            count += 1;
            any = true;
            if o.has('q') {
                break 'files;
            }
            if o.has('l') {
                io.out.extend_from_slice(name.as_bytes());
                io.out.push(b'\n');
                continue 'files;
            }
            if o.has('c') {
                continue;
            }
            if before > 0 || after > 0 {
                let start = k.saturating_sub(before).max(last_printed.map_or(0, |p| p + 1));
                if sep_needed && last_printed.is_none_or(|p| start > p + 1) {
                    io.out.extend_from_slice(b"--\n");
                }
                for (j, bl) in ls.iter().enumerate().take(k).skip(start) {
                    line_out(io, &o, prefix, name, j, bl, '-');
                }
                sep_needed = true;
            }
            if o.has('o') {
                if !o.has('v') {
                    for (a, b) in matcher.find(l)? {
                        if b > a {
                            prefix_out(io, &o, prefix, name, k, ':');
                            io.out.extend_from_slice(&l[a..b]);
                            io.out.push(b'\n');
                        }
                    }
                }
            } else {
                line_out(io, &o, prefix, name, k, l, ':');
            }
            last_printed = Some(k);
            after_left = after;
        }
        if o.has('c') {
            if prefix {
                io.out.extend_from_slice(format!("{name}:").as_bytes());
            }
            io.out.extend_from_slice(format!("{count}\n").as_bytes());
        }
    }
    if o.has('q') {
        io.out.clear();
        if any {
            return Ok(0);
        }
    }
    Ok(if error && !(o.has('q') && any) { 2 } else if any { 0 } else { 1 })
}

fn prefix_out(io: &mut Io, o: &super::io::Opts, prefix: bool, name: &str, k: usize, sep: char) {
    if prefix {
        io.out.extend_from_slice(format!("{name}{sep}").as_bytes());
    }
    if o.has('n') {
        io.out.extend_from_slice(format!("{}{sep}", k + 1).as_bytes());
    }
}

fn line_out(io: &mut Io, o: &super::io::Opts, prefix: bool, name: &str, k: usize, l: &[u8], sep: char) {
    prefix_out(io, o, prefix, name, k, sep);
    io.out.extend_from_slice(l);
    io.out.push(b'\n');
}
