//! Text builtins: the forms recipes use of tee, head, tail, wc, cut, tr, uniq, date,
//! whoami, hostname, lsb_release, ls, awk and grep.

use std::collections::HashMap;

use brush_core::builtins::Registration;

use super::io::{broken_down, lines, opts, usage, Io, R};
use crate::engine::Ext;

/// Single input: the one file operand, or stdin.
fn input(io: &Io, ops: &[String]) -> R<Vec<u8>> {
    match ops {
        [] => io.stdin(),
        [f] => io.read(f),
        _ => Err(usage("more than one file operand")),
    }
}

fn emit(out: &mut Vec<u8>, ls: &[&[u8]], last_nl: bool, total: usize, from: usize) {
    for (k, l) in ls.iter().enumerate() {
        out.extend_from_slice(l);
        if from + k + 1 < total || last_nl {
            out.push(b'\n');
        }
    }
}

fn count(s: &str) -> R<usize> {
    s.parse().map_err(|_| usage(format!("invalid number '{s}'")))
}

fn tee(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "a", "", &[], false)?;
    let data = io.stdin()?;
    let mut st = 0;
    for f in &o.ops {
        if let Err(e) = io.write(f, &data, o.has('a')) {
            st = io.soft(e)?;
        }
    }
    io.out.extend_from_slice(&data);
    Ok(st)
}

fn head(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "", "n", &[], true)?;
    let n = count(o.val('n').or(o.val('#')).unwrap_or("10"))?;
    let data = input(io, &o.ops)?;
    let (ls, nl) = lines(&data);
    let take = n.min(ls.len());
    emit(&mut io.out, &ls[..take], nl, ls.len(), 0);
    Ok(0)
}

fn tail(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "", "n", &[], true)?;
    let spec = o.val('n').or(o.val('#')).unwrap_or("10");
    let data = input(io, &o.ops)?;
    let (ls, nl) = lines(&data);
    let from = match spec.strip_prefix('+') {
        Some(k) => count(k)?.saturating_sub(1).min(ls.len()),
        None => ls.len().saturating_sub(count(spec.trim_start_matches('-'))?),
    };
    emit(&mut io.out, &ls[from..], nl, ls.len(), from);
    Ok(0)
}

/// `sha256sum [FILE...]`: GNU output (`<hex>  <name>`); stdin is named `-`.
fn sha256sum(io: &mut Io, args: &[String]) -> R<i32> {
    use sha2::{Digest, Sha256};
    let o = opts(args, "", "", &[], false)?;
    let line = |io: &mut Io, data: &[u8], name: &str| {
        let hex: String = Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect();
        io.out.extend_from_slice(format!("{hex}  {name}\n").as_bytes());
    };
    if o.ops.is_empty() {
        let d = io.stdin()?;
        line(io, &d, "-");
        return Ok(0);
    }
    let mut st = 0;
    for f in &o.ops {
        match io.read(f) {
            Ok(d) => line(io, &d, f),
            Err(e) => st = io.soft(e)?,
        }
    }
    Ok(st)
}

fn wc(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "lc", "", &[], false)?;
    if o.flags.is_empty() {
        return Err(usage("only -l and -c are supported"));
    }
    let show = |io: &mut Io, data: &[u8], name: Option<&str>| {
        let mut v = vec![];
        if o.has('l') {
            v.push(data.iter().filter(|&&b| b == b'\n').count().to_string());
        }
        if o.has('c') {
            v.push(data.len().to_string());
        }
        if let Some(n) = name {
            v.push(n.to_string());
        }
        io.out.extend_from_slice(v.join(" ").as_bytes());
        io.out.push(b'\n');
    };
    if o.ops.is_empty() {
        let d = io.stdin()?;
        show(io, &d, None);
        return Ok(0);
    }
    let mut st = 0;
    for f in &o.ops {
        match io.read(f) {
            Ok(d) => show(io, &d, Some(f)),
            Err(e) => st = io.soft(e)?,
        }
    }
    Ok(st)
}

/// A cut/awk field list: `N`, `N-M`, `N-`, `-M`, comma separated (1-based).
fn field_list(s: &str) -> R<Vec<(usize, usize)>> {
    s.split(',')
        .map(|p| {
            let bad = || usage(format!("invalid field list '{s}'"));
            let num = |x: &str| x.parse::<usize>().ok().filter(|&n| n > 0).ok_or_else(bad);
            Ok(match p.split_once('-') {
                None => (num(p)?, num(p)?),
                Some(("", b)) => (1, num(b)?),
                Some((a, "")) => (num(a)?, usize::MAX),
                Some((a, b)) => (num(a)?, num(b)?),
            })
        })
        .collect()
}

fn cut(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "s", "df", &[], false)?;
    let d = o.val('d').unwrap_or("\t");
    let &[delim] = d.as_bytes() else { return Err(usage("the delimiter must be a single character")) };
    let f = o.val('f').ok_or_else(|| usage("only -f field lists are supported"))?;
    let list = field_list(f)?;
    let mut st = 0;
    let srcs: Vec<String> = if o.ops.is_empty() { vec!["-".into()] } else { o.ops.clone() };
    for s in &srcs {
        let data = match io.read(s) {
            Ok(d) => d,
            Err(e) => {
                st = io.soft(e)?;
                continue;
            }
        };
        let (ls, _) = lines(&data);
        for l in ls {
            if !l.contains(&delim) {
                if !o.has('s') {
                    io.out.extend_from_slice(l);
                    io.out.push(b'\n');
                }
                continue;
            }
            let fields: Vec<&[u8]> = l.split(|&b| b == delim).collect();
            let picked: Vec<&[u8]> = fields
                .iter()
                .enumerate()
                .filter(|(i, _)| list.iter().any(|&(a, b)| a <= i + 1 && *i < b))
                .map(|(_, f)| *f)
                .collect();
            io.out.extend_from_slice(&picked.join(&delim));
            io.out.push(b'\n');
        }
    }
    Ok(st)
}

/// Expands a tr set: ranges, `\n`-style escapes, `[:class:]`.
fn tr_set(s: &str) -> R<Vec<u8>> {
    let b = s.as_bytes();
    let mut raw = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'[' && b.get(i + 1) == Some(&b':') {
            if let Some(end) = s[i..].find(":]") {
                let name = &s[i + 2..i + end];
                let f: fn(&u8) -> bool = match name {
                    "upper" => u8::is_ascii_uppercase,
                    "lower" => u8::is_ascii_lowercase,
                    "digit" => u8::is_ascii_digit,
                    "space" => u8::is_ascii_whitespace,
                    "alpha" => u8::is_ascii_alphabetic,
                    "alnum" => u8::is_ascii_alphanumeric,
                    _ => return Err(usage(format!("unsupported class [:{name}:]"))),
                };
                raw.extend((0u8..=127).filter(f).map(|c| (c, false)));
                i += end + 2;
                continue;
            }
        }
        if b[i] == b'\\' && i + 1 < b.len() {
            let c = match b[i + 1] {
                b'n' => b'\n',
                b't' => b'\t',
                b'r' => b'\r',
                c => c,
            };
            raw.push((c, true));
            i += 2;
        } else {
            raw.push((b[i], false));
            i += 1;
        }
    }
    let mut out = Vec::new();
    let mut k = 0;
    while k < raw.len() {
        if k + 2 < raw.len() && raw[k + 1] == (b'-', false) {
            let (a, z) = (raw[k].0, raw[k + 2].0);
            if a > z {
                return Err(usage(format!("invalid range in '{s}'")));
            }
            out.extend(a..=z);
            k += 3;
        } else {
            out.push(raw[k].0);
            k += 1;
        }
    }
    Ok(out)
}

fn tr(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "d", "", &[], false)?;
    let data = io.stdin()?;
    let out: Vec<u8> = if o.has('d') {
        let [s1] = o.ops.as_slice() else { return Err(usage("tr -d takes one set")) };
        let del = tr_set(s1)?;
        data.into_iter().filter(|c| !del.contains(c)).collect()
    } else {
        let [s1, s2] = o.ops.as_slice() else { return Err(usage("tr takes two sets")) };
        let (a, b) = (tr_set(s1)?, tr_set(s2)?);
        let Some(&last) = b.last() else { return Err(usage("empty second set")) };
        let mut map: [u8; 256] = std::array::from_fn(|i| i as u8);
        for (k, &c) in a.iter().enumerate() {
            map[c as usize] = *b.get(k).unwrap_or(&last);
        }
        data.into_iter().map(|c| map[c as usize]).collect()
    };
    io.out.extend_from_slice(&out);
    Ok(0)
}

fn uniq(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "c", "", &[], false)?;
    let data = input(io, &o.ops)?;
    let (ls, _) = lines(&data);
    let mut k = 0;
    while k < ls.len() {
        let mut j = k + 1;
        while j < ls.len() && ls[j] == ls[k] {
            j += 1;
        }
        if o.has('c') {
            io.out.extend_from_slice(format!("{:7} ", j - k).as_bytes());
        }
        io.out.extend_from_slice(ls[k]);
        io.out.push(b'\n');
        k = j;
    }
    Ok(0)
}

const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// strftime subset, UTC.
pub(crate) fn strftime(fmt: &str, t: i64) -> R<String> {
    let (y, mo, d, h, mi, s, wd, yd) = broken_down(t);
    let mut out = String::new();
    let mut it = fmt.chars();
    while let Some(c) = it.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let Some(k) = it.next() else {
            out.push('%');
            break;
        };
        let piece = match k {
            'Y' => y.to_string(),
            'y' => format!("{:02}", y.rem_euclid(100)),
            'm' => format!("{mo:02}"),
            'd' => format!("{d:02}"),
            'e' => format!("{d:2}"),
            'H' => format!("{h:02}"),
            'M' => format!("{mi:02}"),
            'S' => format!("{s:02}"),
            'j' => format!("{:03}", yd + 1),
            's' => t.to_string(),
            'a' => DAYS[wd as usize].into(),
            'b' | 'h' => MONTHS[mo as usize - 1].into(),
            'Z' => "UTC".into(),
            'z' => "+0000".into(),
            'F' => format!("{y}-{mo:02}-{d:02}"),
            'T' => format!("{h:02}:{mi:02}:{s:02}"),
            'n' => "\n".into(),
            't' => "\t".into(),
            '%' => "%".into(),
            other => return Err(usage(format!("unsupported date format %{other}"))),
        };
        out.push_str(&piece);
    }
    Ok(out)
}

fn date(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "uR", "", &["utc"], false)?;
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let fmt = match o.ops.as_slice() {
        [] if o.has('R') => "%a, %d %b %Y %T +0000".to_string(),
        [] => "%a %b %e %T %Z %Y".to_string(),
        [f] if f.starts_with('+') => f[1..].to_string(),
        _ => return Err(usage("only date [+FORMAT] is supported")),
    };
    io.out.extend_from_slice(strftime(&fmt, t)?.as_bytes());
    io.out.push(b'\n');
    Ok(0)
}

fn whoami(io: &mut Io, args: &[String]) -> R<i32> {
    if !args.is_empty() {
        return Err(usage("whoami takes no arguments"));
    }
    // Recipes run as root on the original host (sudo); file ownership comes from meta.db.
    io.out.extend_from_slice(b"root\n");
    Ok(0)
}

fn host_name() -> String {
    let from_file = std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string());
    from_file
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "localhost".into())
}

fn hostname(io: &mut Io, args: &[String]) -> R<i32> {
    if !args.is_empty() {
        return Err(usage("hostname takes no arguments"));
    }
    io.out.extend_from_slice(host_name().as_bytes());
    io.out.push(b'\n');
    Ok(0)
}

fn os_release() -> HashMap<String, String> {
    let text = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    text.lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().trim_matches('"').to_string()))
        .collect()
}

fn lsb_release(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "idrcsa", "", &[], false)?;
    if !o.ops.is_empty() {
        return Err(usage("lsb_release takes no operands"));
    }
    let os = os_release();
    let get = |k: &str, d: &str| os.get(k).cloned().unwrap_or_else(|| d.to_string());
    let all = o.has('a');
    let rows = [
        ('i', "Distributor ID", get("NAME", "Unknown")),
        ('d', "Description", get("PRETTY_NAME", "Unknown")),
        ('r', "Release", get("VERSION_ID", "n/a")),
        ('c', "Codename", get("VERSION_CODENAME", "n/a")),
    ];
    for (f, label, v) in rows {
        if all || o.has(f) {
            let line = if o.has('s') { format!("{v}\n") } else { format!("{label}:\t{v}\n") };
            io.out.extend_from_slice(line.as_bytes());
        }
    }
    Ok(0)
}

/// GNU `ls` output for a pipe: one name per line, byte order, files before dirs.
fn ls(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "1aA", "", &[], false)?;
    let ops: Vec<String> = if o.ops.is_empty() { vec![".".into()] } else { o.ops.clone() };
    let mut st = 0;
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    for a in &ops {
        match io.host(a) {
            Ok(Some(p)) if p.is_dir() => dirs.push((a.clone(), p)),
            Ok(Some(p)) if std::fs::symlink_metadata(&p).is_ok() => files.push(a.clone()),
            Ok(_) | Err(_) => {
                io.errors.push(format!("cannot access '{a}': No such file or directory"));
                st = 2;
            }
        }
    }
    files.sort();
    dirs.sort();
    for f in &files {
        io.out.extend_from_slice(f.as_bytes());
        io.out.push(b'\n');
    }
    let headers = ops.len() > 1;
    for (k, (a, p)) in dirs.iter().enumerate() {
        if headers {
            if k > 0 || !files.is_empty() {
                io.out.push(b'\n');
            }
            io.out.extend_from_slice(format!("{a}:\n").as_bytes());
        }
        let mut names: Vec<String> = match std::fs::read_dir(p) {
            Ok(rd) => rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect(),
            Err(e) => {
                io.errors.push(format!("{a}: {}", e.kind()));
                st = 2;
                continue;
            }
        };
        if o.has('a') {
            names.extend([".".to_string(), "..".to_string()]);
        }
        names.retain(|n| o.has('a') || o.has('A') || !n.starts_with('.'));
        names.sort();
        for n in names {
            io.out.extend_from_slice(n.as_bytes());
            io.out.push(b'\n');
        }
    }
    Ok(st)
}

/// awk: only `{print $N[, $M ...]}` (with `-F SEP`).
fn awk(io: &mut Io, args: &[String]) -> R<i32> {
    let o = opts(args, "", "F", &[], false)?;
    let Some((prog, files)) = o.ops.split_first() else { return Err(usage("missing program")) };
    let body = prog
        .trim()
        .strip_prefix('{')
        .and_then(|p| p.strip_suffix('}'))
        .map(|p| p.trim().trim_end_matches(';').trim())
        .and_then(|p| p.strip_prefix("print"))
        .filter(|p| p.is_empty() || p.starts_with(char::is_whitespace))
        .ok_or_else(|| usage(format!("unsupported program '{prog}' (only {{print $N, ...}})")))?;
    #[derive(Clone, Copy)]
    enum F {
        N(usize),
        Last,
    }
    let mut items: Vec<(F, bool)> = Vec::new();
    for (k, piece) in body.split(',').enumerate() {
        for (j, tok) in piece.split_whitespace().enumerate() {
            let f = match tok {
                "$NF" => F::Last,
                t => F::N(t.strip_prefix('$').and_then(|n| n.parse().ok()).ok_or_else(|| {
                    usage(format!("unsupported program '{prog}' (only {{print $N, ...}})"))
                })?),
            };
            items.push((f, k > 0 && j == 0));
        }
    }
    if items.is_empty() {
        items.push((F::N(0), false));
    }
    let fs = o.val('F').map(str::to_string);
    let split_re = match fs.as_deref() {
        None | Some(" ") => None,
        Some(s) if s.chars().count() == 1 => None,
        Some(s) => Some(regex::bytes::Regex::new(s).map_err(|e| usage(format!("bad -F: {e}")))?),
    };
    let srcs: Vec<String> = if files.is_empty() { vec!["-".into()] } else { files.to_vec() };
    let mut st = 0;
    for s in &srcs {
        let data = match io.read(s) {
            Ok(d) => d,
            Err(e) => {
                st = io.soft(e)?;
                continue;
            }
        };
        for l in lines(&data).0 {
            let fields: Vec<&[u8]> = match (&fs, &split_re) {
                (_, Some(re)) => re.split(l).collect(),
                (Some(s), None) if s != " " => l.split(|&b| b == s.as_bytes()[0]).collect(),
                _ => l.split(|b| b.is_ascii_whitespace()).filter(|f| !f.is_empty()).collect(),
            };
            for (f, comma) in &items {
                if *comma {
                    io.out.push(b' ');
                }
                let v: &[u8] = match *f {
                    F::N(0) => l,
                    F::N(n) => fields.get(n - 1).copied().unwrap_or(b""),
                    F::Last => fields.last().copied().unwrap_or(b""),
                };
                io.out.extend_from_slice(v);
            }
            io.out.push(b'\n');
        }
    }
    Ok(st)
}

io_builtin!(Tee, "copy stdin to files and stdout", tee);
io_builtin!(Head, "first lines", head);
io_builtin!(Tail, "last lines", tail);
io_builtin!(Wc, "count lines", wc);
io_builtin!(Sha256sum, "SHA-256 checksums", sha256sum);
io_builtin!(Cut, "select fields", cut);
io_builtin!(Tr, "translate or delete characters", tr);
io_builtin!(Uniq, "drop adjacent duplicate lines", uniq);
io_builtin!(Date, "print the date (UTC)", date);
io_builtin!(Whoami, "print the user name (root)", whoami);
io_builtin!(Hostname, "print the host name", hostname);
io_builtin!(LsbRelease, "print host OS information", lsb_release);
io_builtin!(Ls, "list directory contents", ls);
io_builtin!(Awk, "print fields ({print $N} only)", awk);
io_builtin!(Grep, "search lines", super::grep::grep);

pub(crate) fn register(m: &mut HashMap<String, Registration<Ext>>) {
    m.insert("tee".into(), Registration::of::<Tee>());
    m.insert("head".into(), Registration::of::<Head>());
    m.insert("tail".into(), Registration::of::<Tail>());
    m.insert("wc".into(), Registration::of::<Wc>());
    m.insert("sha256sum".into(), Registration::of::<Sha256sum>());
    m.insert("cut".into(), Registration::of::<Cut>());
    m.insert("tr".into(), Registration::of::<Tr>());
    m.insert("uniq".into(), Registration::of::<Uniq>());
    m.insert("date".into(), Registration::of::<Date>());
    m.insert("whoami".into(), Registration::of::<Whoami>());
    m.insert("hostname".into(), Registration::of::<Hostname>());
    m.insert("lsb_release".into(), Registration::of::<LsbRelease>());
    m.insert("ls".into(), Registration::of::<Ls>());
    m.insert("awk".into(), Registration::of::<Awk>());
    m.insert("grep".into(), Registration::of::<Grep>());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        let t = 20_792 * 86_400 + 13 * 3600 + 5 * 60 + 9;
        assert_eq!(strftime("%Y%m%d-%H%M%S", t).ok().unwrap(), "20261205-130509");
        assert_eq!(strftime("%a %b %e %T %Z %Y", t).ok().unwrap(), "Sat Dec  5 13:05:09 UTC 2026");
        assert_eq!(field_list("2,4-").ok().unwrap(), vec![(2, 2), (4, usize::MAX)]);
        assert_eq!(tr_set("a-c\\n").ok().unwrap(), b"abc\n");
    }
}
