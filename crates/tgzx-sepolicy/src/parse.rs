//! Reader for CIL text: nested lists of symbols. A quoted string is a symbol too.

/// One element of a CIL file.
#[derive(Debug, Clone, PartialEq)]
pub enum Node<'a> {
    Sym(&'a str),
    List(List<'a>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct List<'a> {
    /// First line, from 1.
    pub line: u32,
    pub items: Vec<Node<'a>>,
}

impl<'a> Node<'a> {
    pub fn sym(&self) -> Option<&'a str> {
        match self {
            Node::Sym(s) => Some(s),
            _ => None,
        }
    }

    pub fn list(&self) -> Option<&List<'a>> {
        match self {
            Node::List(l) => Some(l),
            _ => None,
        }
    }
}

impl std::fmt::Display for Node<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Node::Sym(s) => f.write_str(s),
            Node::List(l) => l.fmt(f),
        }
    }
}

impl std::fmt::Display for List<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("(")?;
        for (i, n) in self.items.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            n.fmt(f)?;
        }
        f.write_str(")")
    }
}

/// Deepest nesting that is read; real policies stay below 20.
const MAX_DEPTH: usize = 512;

/// The statements of a CIL file, or the line and text of a syntax error.
pub fn parse(text: &str) -> Result<Vec<List<'_>>, (u32, String)> {
    let b = text.as_bytes();
    let mut line = 1u32;
    let mut i = 0;
    let mut out = Vec::new();
    let mut stack: Vec<List> = Vec::new();
    // open line marks
    let mut marks: Vec<u32> = Vec::new();
    while i < b.len() {
        match b[i] {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b' ' | b'\t' | b'\r' => i += 1,
            b';' => {
                let end = b[i..].iter().position(|c| matches!(c, b'\n' | b'\r')).map_or(b.len(), |n| i + n);
                if text[i..end].starts_with(";;*") && (i == 0 || b[i - 1] == b'\n') {
                    if end == b.len() || !mark(&text[i + 3..end], line, &mut marks) {
                        return Err((line, format!("bad line mark {}", &text[i..end])));
                    }
                }
                i = end;
            }
            b'(' => {
                if stack.len() == MAX_DEPTH {
                    return Err((line, "lists nested too deep".into()));
                }
                stack.push(List { line, items: Vec::new() });
                i += 1;
            }
            b')' => {
                let Some(l) = stack.pop() else { return Err((line, "closing parenthesis without an opening one".into())) };
                match stack.last_mut() {
                    Some(up) => up.items.push(Node::List(l)),
                    None => out.push(l),
                }
                i += 1;
            }
            b'"' => {
                let end = b[i + 1..].iter().position(|c| *c == b'"' || *c == b'\n').map(|n| i + 1 + n);
                match end {
                    Some(e) if b[e] == b'"' => {
                        push(&mut stack, Node::Sym(&text[i + 1..e]), line)?;
                        i = e + 1;
                    }
                    _ => return Err((line, "quoted string without an end".into())),
                }
            }
            _ => {
                let start = i;
                while i < b.len() && symbol(b[i]) {
                    i += 1;
                }
                if i == start {
                    return Err((line, format!("unexpected character {:?}", text[i..].chars().next().unwrap_or('?'))));
                }
                push(&mut stack, Node::Sym(&text[start..i]), line)?;
            }
        }
    }
    match (stack.first(), marks.last()) {
        (Some(l), _) => Err((l.line, "list without a closing parenthesis".into())),
        (_, Some(line)) => Err((*line, "line mark without its end (;;* lme)".into())),
        _ => Ok(out),
    }
}

fn symbol(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"[].@=/*-_$%+!|&^:~`#{}'<>?,".contains(&c)
}

/// `;;* lmx 12 file.te` and its end `;;* lme`: where the lines between them come from. The
/// compiler wants them in pairs.
fn mark(t: &str, line: u32, open: &mut Vec<u32>) -> bool {
    let blank = [' ', '\t'];
    let t = t.trim_matches(blank);
    let (kind, t) = t.split_once(blank).unwrap_or((t, ""));
    if kind == "lme" {
        return t.trim_matches(blank).is_empty() && open.pop().is_some();
    }
    let (number, file) = t.trim_start_matches(blank).split_once(blank).unwrap_or((t, ""));
    let file = file.trim_start_matches(blank);
    let good = match file.strip_prefix('"') {
        Some(f) => f.strip_suffix('"').is_some_and(|f| !f.contains('"')),
        None => !file.is_empty() && file.bytes().all(symbol),
    };
    open.push(line);
    matches!(kind, "lms" | "lmx") && number.parse::<u32>().is_ok() && good
}

fn push<'a>(stack: &mut [List<'a>], n: Node<'a>, line: u32) -> Result<(), (u32, String)> {
    match stack.last_mut() {
        Some(l) => {
            l.items.push(n);
            Ok(())
        }
        None => Err((line, format!("{n} outside of a statement"))),
    }
}
