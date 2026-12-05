//! sed: the GNU forms recipes use. Commands s y d D p P n N a i c b t T : q = h H g G x
//! and `{ }`; addresses N, $, /RE/ (I), `\cREc`, ranges and `!`; -i -n -E/-r -e -s.

use regex::bytes::{Regex, RegexBuilder};

use super::io::{lines, usage, Io, R};
use super::re::translate;

#[derive(Clone)]
enum Addr {
    Line(usize),
    Last,
    Re(Regex),
}

enum Rep {
    Lit(Vec<u8>),
    Group(usize),
}

enum Op {
    S { re: Regex, rep: Vec<Rep>, global: bool, nth: usize, print: bool },
    Y(Box<[u8; 256]>),
    D,
    BigD,
    P,
    BigP,
    N,
    BigN,
    A(Vec<u8>),
    I(Vec<u8>),
    C(Vec<u8>),
    /// Branch; `None` = end of script. The kind: b, t or T.
    B(char, Option<String>),
    Label,
    Q,
    Eq,
    H,
    BigH,
    G,
    BigG,
    X,
    /// `{`: index of the matching `}`.
    Open(usize),
    Close,
}

struct Cmd {
    a1: Option<Addr>,
    a2: Option<Addr>,
    neg: bool,
    op: Op,
    label: Option<String>,
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    ere: bool,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.i += 1;
        }
    }
    fn err<T>(&self, m: &str) -> R<T> {
        Err(usage(format!("-e expression char {}: {m}", self.i + 1)))
    }

    /// Reads up to an unescaped `delim` (bracket-aware when `re`); `\delim` becomes `delim`.
    fn delimited(&mut self, delim: u8, re: bool) -> R<Vec<u8>> {
        let mut out = Vec::new();
        let mut in_br = false;
        while let Some(c) = self.peek() {
            self.i += 1;
            if c == b'\\' {
                let Some(d) = self.peek() else { break };
                self.i += 1;
                if d == delim && !in_br {
                    out.push(d);
                } else if d == b'\n' {
                    out.push(b'\n');
                } else {
                    out.extend_from_slice(&[b'\\', d]);
                }
                continue;
            }
            if re && !in_br && c == b'[' {
                in_br = true;
                out.push(c);
                if self.peek() == Some(b'^') {
                    out.push(b'^');
                    self.i += 1;
                }
                if self.peek() == Some(b']') {
                    out.push(b']');
                    self.i += 1;
                }
                continue;
            }
            if in_br {
                if c == b'[' && matches!(self.peek(), Some(b':' | b'=' | b'.')) {
                    let close = [self.peek().unwrap(), b']'];
                    out.push(c);
                    while let Some(x) = self.peek() {
                        out.push(x);
                        self.i += 1;
                        if out.ends_with(&close) && out.len() > 2 {
                            break;
                        }
                    }
                    continue;
                }
                if c == b']' {
                    in_br = false;
                }
                out.push(c);
                continue;
            }
            if c == delim {
                return Ok(out);
            }
            out.push(c);
        }
        self.err(&format!("unterminated `{}'", delim as char))
    }

    fn regex(&mut self, raw: &[u8], icase: bool) -> R<Regex> {
        if raw.is_empty() {
            return self.err("an empty regex (reuse of the last one) is not supported");
        }
        let src = String::from_utf8(raw.to_vec()).or_else(|_| self.err("regex is not UTF-8"))?;
        let t = translate(&src, self.ere).map_err(|e| usage(format!("{src}: {e}")))?;
        RegexBuilder::new(&t)
            .dot_matches_new_line(true)
            .case_insensitive(icase)
            .build()
            .map_err(|e| usage(format!("{src}: {e}")))
    }

    fn addr(&mut self) -> R<Option<Addr>> {
        match self.peek() {
            Some(c) if c.is_ascii_digit() => {
                let st = self.i;
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.i += 1;
                }
                let n = std::str::from_utf8(&self.s[st..self.i]).unwrap().parse().unwrap_or(0);
                Ok(Some(Addr::Line(n)))
            }
            Some(b'$') => {
                self.i += 1;
                Ok(Some(Addr::Last))
            }
            Some(b'/') | Some(b'\\') => {
                let delim = if self.peek() == Some(b'\\') {
                    self.i += 1;
                    let d = self.peek().ok_or_else(|| usage("unexpected end of script"))?;
                    self.i += 1;
                    d
                } else {
                    self.i += 1;
                    b'/'
                };
                let raw = self.delimited(delim, true)?;
                let icase = self.peek() == Some(b'I');
                if icase {
                    self.i += 1;
                }
                Ok(Some(Addr::Re(self.regex(&raw, icase)?)))
            }
            _ => Ok(None),
        }
    }

    /// Text of a/i/c: one-liner `a text`, `a\text`, or `a\` + newline + lines ending in `\`.
    fn text(&mut self) -> R<Vec<u8>> {
        self.ws();
        if self.peek() == Some(b'\\') {
            self.i += 1;
            if self.peek() == Some(b'\n') {
                self.i += 1;
            } else {
                self.ws();
            }
        }
        let mut out = Vec::new();
        while let Some(c) = self.peek() {
            self.i += 1;
            match c {
                b'\\' => match self.peek() {
                    Some(d) => {
                        self.i += 1;
                        out.push(d);
                    }
                    None => break,
                },
                b'\n' => break,
                c => out.push(c),
            }
        }
        out.push(b'\n');
        Ok(out)
    }

    fn label(&mut self) -> Option<String> {
        self.ws();
        let st = self.i;
        while self.peek().is_some_and(|c| !matches!(c, b';' | b'\n' | b'}')) {
            self.i += 1;
        }
        let l = String::from_utf8_lossy(&self.s[st..self.i]).trim().to_string();
        (!l.is_empty()).then_some(l)
    }

    fn replacement(&self, raw: &[u8]) -> R<Vec<Rep>> {
        let mut out: Vec<Rep> = Vec::new();
        let mut buf = Vec::new();
        let flush = |buf: &mut Vec<u8>, out: &mut Vec<Rep>| {
            if !buf.is_empty() {
                out.push(Rep::Lit(std::mem::take(buf)));
            }
        };
        let mut i = 0;
        while i < raw.len() {
            match raw[i] {
                b'&' => {
                    flush(&mut buf, &mut out);
                    out.push(Rep::Group(0));
                }
                b'\\' if i + 1 < raw.len() => {
                    i += 1;
                    match raw[i] {
                        d @ b'0'..=b'9' => {
                            flush(&mut buf, &mut out);
                            out.push(Rep::Group((d - b'0') as usize));
                        }
                        b'n' => buf.push(b'\n'),
                        b't' => buf.push(b'\t'),
                        b'U' | b'L' | b'u' | b'l' | b'E' => {
                            return Err(usage(format!("case conversion \\{} is not supported", raw[i] as char)))
                        }
                        c => buf.push(c),
                    }
                }
                c => buf.push(c),
            }
            i += 1;
        }
        flush(&mut buf, &mut out);
        Ok(out)
    }

    fn end_of_cmd(&mut self) -> R<()> {
        self.ws();
        match self.peek() {
            None | Some(b';' | b'\n' | b'}' | b'#') => Ok(()),
            Some(c) => self.err(&format!("extra characters after command ('{}')", c as char)),
        }
    }

    fn parse(&mut self) -> R<Vec<Cmd>> {
        let mut cmds: Vec<Cmd> = Vec::new();
        let mut open: Vec<usize> = Vec::new();
        loop {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b';')) {
                self.i += 1;
            }
            let Some(_) = self.peek() else { break };
            if self.peek() == Some(b'#') {
                while self.peek().is_some_and(|c| c != b'\n') {
                    self.i += 1;
                }
                continue;
            }
            let a1 = self.addr()?;
            let mut a2 = None;
            if a1.is_some() {
                self.ws();
                if self.peek() == Some(b',') {
                    self.i += 1;
                    self.ws();
                    a2 = Some(self.addr()?.ok_or_else(|| usage("unexpected `,'"))?);
                }
            }
            self.ws();
            let mut neg = false;
            while self.peek() == Some(b'!') {
                neg = true;
                self.i += 1;
                self.ws();
            }
            let Some(c) = self.peek() else { return self.err("missing command") };
            self.i += 1;
            let mut label = None;
            let op = match c {
                b's' => {
                    let delim = self.peek().filter(|&d| d != b'\n' && d != b'\\');
                    let Some(delim) = delim else { return self.err("unterminated `s' command") };
                    self.i += 1;
                    let pat = self.delimited(delim, true)?;
                    let rep = self.delimited(delim, false)?;
                    let (mut global, mut nth, mut print, mut icase) = (false, 1usize, false, false);
                    let mut num = String::new();
                    while let Some(f) = self.peek() {
                        match f {
                            b'g' => global = true,
                            b'p' => print = true,
                            b'i' | b'I' => icase = true,
                            b'0'..=b'9' => num.push(f as char),
                            b';' | b'\n' | b'}' | b' ' | b'\t' | b'#' => break,
                            other => return self.err(&format!("unsupported `s' flag '{}'", other as char)),
                        }
                        self.i += 1;
                    }
                    if !num.is_empty() {
                        nth = num.parse().ok().filter(|&n| n > 0).ok_or_else(|| usage("bad `s' number"))?;
                    }
                    let rep = self.replacement(&rep)?;
                    Op::S { re: self.regex(&pat, icase)?, rep, global, nth, print }
                }
                b'y' => {
                    let delim = self.peek().ok_or_else(|| usage("unterminated `y' command"))?;
                    self.i += 1;
                    let a = self.delimited(delim, false)?;
                    let b = self.delimited(delim, false)?;
                    let unesc = |v: Vec<u8>| -> Vec<u8> {
                        let mut o = Vec::new();
                        let mut k = 0;
                        while k < v.len() {
                            if v[k] == b'\\' && k + 1 < v.len() {
                                o.push(match v[k + 1] {
                                    b'n' => b'\n',
                                    b't' => b'\t',
                                    c => c,
                                });
                                k += 2;
                            } else {
                                o.push(v[k]);
                                k += 1;
                            }
                        }
                        o
                    };
                    let (a, b) = (unesc(a), unesc(b));
                    if a.len() != b.len() {
                        return self.err("strings for `y' command are different lengths");
                    }
                    let mut m: [u8; 256] = std::array::from_fn(|i| i as u8);
                    for (x, y) in a.iter().zip(&b) {
                        m[*x as usize] = *y;
                    }
                    Op::Y(Box::new(m))
                }
                b'd' => Op::D,
                b'D' => Op::BigD,
                b'p' => Op::P,
                b'P' => Op::BigP,
                b'n' => Op::N,
                b'N' => Op::BigN,
                b'q' => Op::Q,
                b'=' => Op::Eq,
                b'h' => Op::H,
                b'H' => Op::BigH,
                b'g' => Op::G,
                b'G' => Op::BigG,
                b'x' => Op::X,
                b'a' => Op::A(self.text()?),
                b'i' => Op::I(self.text()?),
                b'c' => Op::C(self.text()?),
                b'b' | b't' | b'T' => Op::B(c as char, self.label()),
                b':' => {
                    if a1.is_some() {
                        return self.err(": doesn't want any addresses");
                    }
                    label = Some(self.label().ok_or_else(|| usage("\":\" lacks a label"))?);
                    Op::Label
                }
                b'{' => {
                    open.push(cmds.len());
                    Op::Open(0)
                }
                b'}' => {
                    let o = open.pop().ok_or_else(|| usage("unexpected `}'"))?;
                    let here = cmds.len();
                    if let Op::Open(t) = &mut cmds[o].op {
                        *t = here;
                    }
                    Op::Close
                }
                other => return self.err(&format!("unsupported command '{}'", other as char)),
            };
            let text_cmd = matches!(op, Op::A(_) | Op::I(_) | Op::C(_));
            let brace = matches!(op, Op::Open(_));
            cmds.push(Cmd { a1, a2, neg, op, label });
            if !text_cmd && !brace {
                self.end_of_cmd()?;
            }
        }
        if !open.is_empty() {
            return self.err("unmatched `{'");
        }
        for c in &cmds {
            if let Op::B(_, Some(l)) = &c.op {
                if !cmds.iter().any(|x| x.label.as_deref() == Some(l)) {
                    return Err(usage(format!("can't find label for jump to `{l}'")));
                }
            }
        }
        Ok(cmds)
    }
}

/// The input stream: lines of all files (or one file at a time with -i/-s).
struct Input<'a> {
    lines: Vec<&'a [u8]>,
    last_nl: bool,
    pos: usize,
}

impl<'a> Input<'a> {
    fn next(&mut self) -> Option<(&'a [u8], bool)> {
        let l = *self.lines.get(self.pos)?;
        self.pos += 1;
        let missing = self.pos == self.lines.len() && !self.last_nl;
        Some((l, missing))
    }
    fn is_last(&self) -> bool {
        self.pos >= self.lines.len()
    }
}

#[derive(Default)]
struct Out {
    buf: Vec<u8>,
    pending_nl: bool,
}

impl Out {
    fn put(&mut self, data: &[u8], nl: bool) {
        if self.pending_nl {
            self.buf.push(b'\n');
            self.pending_nl = false;
        }
        self.buf.extend_from_slice(data);
        if nl {
            self.buf.push(b'\n');
        } else {
            self.pending_nl = true;
        }
    }
    fn text(&mut self, t: &[u8]) {
        if t.is_empty() {
            return;
        }
        if self.pending_nl {
            self.buf.push(b'\n');
            self.pending_nl = false;
        }
        self.buf.extend_from_slice(t);
    }
}

fn subst(ps: &[u8], re: &Regex, rep: &[Rep], global: bool, nth: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut last = 0;
    let mut n = 0;
    let mut did = false;
    for caps in re.captures_iter(ps) {
        let m = caps.get(0).unwrap();
        n += 1;
        if n < nth {
            continue;
        }
        out.extend_from_slice(&ps[last..m.start()]);
        for r in rep {
            match r {
                Rep::Lit(b) => out.extend_from_slice(b),
                Rep::Group(g) => {
                    if let Some(x) = caps.get(*g) {
                        out.extend_from_slice(x.as_bytes());
                    }
                }
            }
        }
        last = m.end();
        did = true;
        if !global {
            break;
        }
    }
    if !did {
        return None;
    }
    out.extend_from_slice(&ps[last..]);
    Some(out)
}

struct Exec<'a> {
    cmds: &'a [Cmd],
    quiet: bool,
    active: Vec<bool>,
}

impl Exec<'_> {
    fn addr_match(a: &Addr, line: usize, last: bool, ps: &[u8]) -> bool {
        match a {
            Addr::Line(n) => *n == line,
            Addr::Last => last,
            Addr::Re(r) => r.is_match(ps),
        }
    }

    /// Whether command `k` applies; also reports whether a range just ended (for `c`).
    fn selected(&mut self, k: usize, line: usize, last: bool, ps: &[u8]) -> (bool, bool) {
        let c = &self.cmds[k];
        let (hit, range_end) = match (&c.a1, &c.a2) {
            (None, _) => (true, true),
            (Some(a), None) => (Self::addr_match(a, line, last, ps), true),
            (Some(a1), Some(a2)) => {
                if !self.active[k] {
                    if Self::addr_match(a1, line, last, ps) {
                        let one_line = match a2 {
                            Addr::Line(n) => *n <= line,
                            Addr::Last => last,
                            Addr::Re(_) => false,
                        };
                        self.active[k] = !one_line;
                        (true, one_line)
                    } else {
                        (false, false)
                    }
                } else {
                    let end = match a2 {
                        Addr::Line(n) => line >= *n,
                        a => Self::addr_match(a, line, last, ps),
                    };
                    if end {
                        self.active[k] = false;
                    }
                    (true, end)
                }
            }
        };
        (hit != c.neg, range_end)
    }

    fn run(&mut self, input: &mut Input, out: &mut Out, line: &mut usize) {
        let mut hold: Vec<u8> = Vec::new();
        let mut ps: Vec<u8> = Vec::new();
        let mut missing = false;
        let mut reuse = false;
        'cycle: loop {
            if !reuse {
                let Some((l, m)) = input.next() else { break };
                *line += 1;
                ps = l.to_vec();
                missing = m;
            }
            reuse = false;
            let mut appended: Vec<u8> = Vec::new();
            let mut tflag = false;
            let mut pc = 0;
            let mut autoprint = !self.quiet;
            let mut quit = false;
            while pc < self.cmds.len() {
                let (sel, range_end) = self.selected(pc, *line, input.is_last(), &ps);
                if !sel {
                    if let Op::Open(close) = self.cmds[pc].op {
                        pc = close + 1;
                    } else {
                        pc += 1;
                    }
                    continue;
                }
                match &self.cmds[pc].op {
                    Op::S { re, rep, global, nth, print } => {
                        if let Some(n) = subst(&ps, re, rep, *global, *nth) {
                            ps = n;
                            tflag = true;
                            if *print {
                                out.put(&ps, !missing);
                            }
                        }
                    }
                    Op::Y(m) => ps.iter_mut().for_each(|c| *c = m[*c as usize]),
                    Op::D => {
                        out.text(&appended);
                        continue 'cycle;
                    }
                    Op::BigD => match ps.iter().position(|&c| c == b'\n') {
                        Some(i) => {
                            ps.drain(..=i);
                            out.text(&appended);
                            reuse = true;
                            continue 'cycle;
                        }
                        None => {
                            out.text(&appended);
                            continue 'cycle;
                        }
                    },
                    Op::P => out.put(&ps, !missing),
                    Op::BigP => {
                        let end = ps.iter().position(|&c| c == b'\n').unwrap_or(ps.len());
                        out.put(&ps[..end], true);
                    }
                    Op::N => {
                        if !self.quiet {
                            out.put(&ps, !missing);
                        }
                        out.text(&std::mem::take(&mut appended));
                        match input.next() {
                            Some((l, m)) => {
                                *line += 1;
                                ps = l.to_vec();
                                missing = m;
                            }
                            None => {
                                autoprint = false;
                                quit = true;
                                break;
                            }
                        }
                    }
                    Op::BigN => match input.next() {
                        Some((l, m)) => {
                            *line += 1;
                            ps.push(b'\n');
                            ps.extend_from_slice(l);
                            missing = m;
                        }
                        None => {
                            quit = true;
                            break;
                        }
                    },
                    Op::A(t) => appended.extend_from_slice(t),
                    Op::I(t) => out.text(t),
                    Op::C(t) => {
                        if range_end {
                            out.text(t);
                        }
                        out.text(&appended);
                        continue 'cycle;
                    }
                    Op::B(kind, label) => {
                        let jump = match kind {
                            't' => std::mem::replace(&mut tflag, false),
                            'T' => !std::mem::replace(&mut tflag, false),
                            _ => true,
                        };
                        if jump {
                            pc = match label {
                                None => self.cmds.len(),
                                Some(l) => self.cmds.iter().position(|c| c.label.as_deref() == Some(l)).unwrap(),
                            };
                            continue;
                        }
                    }
                    Op::Label | Op::Open(_) | Op::Close => {}
                    Op::Q => {
                        quit = true;
                        break;
                    }
                    Op::Eq => out.text(format!("{line}\n").as_bytes()),
                    Op::H => hold = ps.clone(),
                    Op::BigH => {
                        hold.push(b'\n');
                        hold.extend_from_slice(&ps);
                    }
                    Op::G => ps = hold.clone(),
                    Op::BigG => {
                        ps.push(b'\n');
                        ps.extend_from_slice(&hold);
                    }
                    Op::X => std::mem::swap(&mut ps, &mut hold),
                }
                pc += 1;
            }
            if autoprint {
                out.put(&ps, !missing);
            }
            out.text(&appended);
            if quit {
                break;
            }
        }
    }
}

pub(crate) fn sed(io: &mut Io, args: &[String]) -> R<i32> {
    let (mut in_place, mut quiet, mut ere, mut separate) = (false, false, false, false);
    let mut scripts: Vec<String> = Vec::new();
    let mut ops: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--" => {
                ops.extend(it.by_ref().cloned());
                break;
            }
            "--in-place" => in_place = true,
            "--quiet" | "--silent" => quiet = true,
            "--regexp-extended" => ere = true,
            "--separate" => separate = true,
            s if s.starts_with("--expression=") => scripts.push(s["--expression=".len()..].to_string()),
            s if s.starts_with("--") => return Err(usage(format!("unsupported option {s}"))),
            s if s.starts_with('-') && s.len() > 1 => {
                let b: Vec<char> = s[1..].chars().collect();
                for (k, ch) in b.iter().enumerate() {
                    match ch {
                        'i' if k + 1 == b.len() => in_place = true,
                        'i' => return Err(usage("-i with a backup suffix is not supported")),
                        'n' => quiet = true,
                        'E' | 'r' => ere = true,
                        's' => separate = true,
                        'e' => {
                            let rest: String = b[k + 1..].iter().collect();
                            let v = if rest.is_empty() {
                                it.next().cloned().ok_or_else(|| usage("option -e needs a value"))?
                            } else {
                                rest
                            };
                            scripts.push(v);
                            break;
                        }
                        c => return Err(usage(format!("unsupported option -{c}"))),
                    }
                }
            }
            _ => ops.push(a.clone()),
        }
    }
    if scripts.is_empty() {
        if ops.is_empty() {
            return Err(usage("no script"));
        }
        scripts.push(ops.remove(0));
    }
    let script = scripts.join("\n");
    let cmds = Parser { s: script.as_bytes(), i: 0, ere }.parse()?;
    let mut ex = Exec { cmds: &cmds, quiet, active: vec![false; cmds.len()] };
    if in_place {
        if ops.is_empty() {
            return Err(usage("no input files"));
        }
        let mut st = 0;
        for f in &ops {
            let data = match io.read(f) {
                Ok(d) => d,
                Err(e) => {
                    st = io.soft(e)?;
                    continue;
                }
            };
            let (ls, nl) = lines(&data);
            let mut input = Input { lines: ls, last_nl: nl, pos: 0 };
            let mut out = Out::default();
            ex.active.iter_mut().for_each(|a| *a = false);
            ex.run(&mut input, &mut out, &mut 0);
            if let Err(e) = io.write(f, &out.buf, false) {
                st = io.soft(e)?;
            }
        }
        return Ok(st);
    }
    let srcs: Vec<String> = if ops.is_empty() { vec!["-".into()] } else { ops };
    let mut datas = Vec::new();
    let mut st = 0;
    for f in &srcs {
        match io.read(f) {
            Ok(d) => datas.push(d),
            Err(e) => st = io.soft(e)?,
        }
    }
    let mut out = Out::default();
    if separate {
        let mut line = 0;
        for d in &datas {
            let (ls, nl) = lines(d);
            ex.run(&mut Input { lines: ls, last_nl: nl, pos: 0 }, &mut out, &mut line);
        }
    } else {
        let mut all: Vec<u8> = Vec::new();
        for d in &datas {
            if !all.is_empty() && !all.ends_with(b"\n") {
                all.push(b'\n');
            }
            all.extend_from_slice(d);
        }
        let (ls, nl) = lines(&all);
        ex.run(&mut Input { lines: ls, last_nl: nl, pos: 0 }, &mut out, &mut 0);
    }
    io.out.extend_from_slice(&out.buf);
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(script: &str, input: &str, quiet: bool) -> String {
        let cmds = Parser { s: script.as_bytes(), i: 0, ere: false }.parse().ok().expect("parse");
        let mut ex = Exec { cmds: &cmds, quiet, active: vec![false; cmds.len()] };
        let (ls, nl) = lines(input.as_bytes());
        let mut out = Out::default();
        ex.run(&mut Input { lines: ls, last_nl: nl, pos: 0 }, &mut out, &mut 0);
        String::from_utf8(out.buf).unwrap()
    }

    #[test]
    fn scripts() {
        assert_eq!(run("s/a/b/2", "aaa\n", false), "aba\n");
        assert_eq!(run("2,3d", "1\n2\n3\n4\n", false), "1\n4\n");
        assert_eq!(run("/b/,/c/c\\\nX", "a\nb\nq\nc\nd\n", false), "a\nX\nd\n");
        assert_eq!(run("$!d", "1\n2\n", false), "2\n");
        assert_eq!(run("/x/{s/x/y/;p}", "x\nz\n", true), "y\n");
        assert_eq!(run("y/ab/AB/", "abc\n", false), "ABc\n");
        assert_eq!(run("1i\\\nhead", "a\n", false), "head\na\n");
        assert_eq!(run("s|[^/]*/||", "a/b/c\n", false), "b/c\n");
        assert_eq!(run("N;P;D", "1\n2\n3\n", false), "1\n2\n3\n");
        assert_eq!(run("$a x", "a", false), "a\nx\n");
        assert_eq!(run("s/b/c/", "a\nb", false), "a\nc");
    }
}
