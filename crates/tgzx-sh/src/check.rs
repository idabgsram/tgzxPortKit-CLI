//! Parse-only check of recipe scripts: syntax errors and commands tgzx-sh cannot run.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use brush_parser::ast::{self, Command, CompoundCommand, CompoundList, IoFileRedirectTarget, IoRedirect};
use brush_parser::word::WordPiece;
use brush_parser::ParserOptions;

use crate::Diag;

/// Result of [`check_scripts`].
#[derive(Clone, Debug, Default)]
pub struct CheckReport {
    pub files: u64,
    pub parse_errors: Vec<Diag>,
    /// Command name → every use of it, in file then line order.
    pub unsupported: BTreeMap<String, Vec<Diag>>,
}

static SUPPORTED: LazyLock<Vec<String>> = LazyLock::new(|| {
    let mut v: Vec<String> = crate::builtins::table().into_keys().collect();
    v.push("java".into());
    v.retain(|n| !n.starts_with("__tgzx"));
    v.sort();
    v
});

/// Commands a script may call: brush's bash builtins, the tgzx builtins, and `java`.
pub fn supported_commands() -> BTreeSet<&'static str> {
    SUPPORTED.iter().map(String::as_str).collect()
}

/// Checks every `*.sh` under `paths` (dirs are walked; files are taken as given).
pub fn check_scripts(paths: &[PathBuf]) -> CheckReport {
    let mut files = Vec::new();
    for p in paths {
        if p.is_dir() {
            walk(p, &mut files);
        } else {
            files.push(p.clone());
        }
    }
    files.sort();
    let supported = supported_commands();
    let mut rep = CheckReport::default();
    for f in &files {
        rep.files += 1;
        check_file(f, &supported, &mut rep);
    }
    rep
}

/// Dirs named after a partition hold files copied into the image (device-side
/// scripts), not recipes run on the host.
fn is_partition_dir(name: &str) -> bool {
    const NAMES: [&str; 13] = [
        "system", "vendor", "product", "odm", "system_ext", "oem", "cust", "mi_ext", "prism", "optics",
        "system_dlkm", "vendor_dlkm", "odm_dlkm",
    ];
    NAMES.contains(&name) || name.starts_with("my_")
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        match e.file_type() {
            Ok(t) if t.is_dir() && is_partition_dir(&e.file_name().to_string_lossy()) => {}
            Ok(t) if t.is_dir() => walk(&p, out),
            Ok(t) if t.is_file() && p.extension().is_some_and(|x| x == "sh") => out.push(p),
            _ => {}
        }
    }
}

fn parse(src: &str) -> Result<ast::Program, brush_parser::ParseError> {
    let mut parser = brush_parser::Parser::new(std::io::Cursor::new(src.as_bytes()), &ParserOptions::default());
    parser.parse_program()
}

fn parse_error_line(e: &brush_parser::ParseError, src: &str) -> u32 {
    match e {
        brush_parser::ParseError::ParsingNear(p) => p.line as u32,
        brush_parser::ParseError::Tokenizing { position: Some(p), .. } => p.line as u32,
        _ => src.lines().count().max(1) as u32,
    }
}

/// A use of a command name found in the AST.
struct Use {
    name: String,
    line: u32,
}

fn check_file(file: &Path, supported: &BTreeSet<&str>, rep: &mut CheckReport) {
    let fname = file.to_string_lossy().into_owned();
    let src = match std::fs::read(file) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) => {
            rep.parse_errors.push(Diag { file: fname, line: 0, command: String::new(), message: e.to_string() });
            return;
        }
    };
    let prog = match parse(&src) {
        Ok(p) => p,
        Err(e) => {
            rep.parse_errors.push(Diag {
                file: fname,
                line: parse_error_line(&e, &src),
                command: String::new(),
                message: e.to_string(),
            });
            return;
        }
    };
    let mut w = Walker::default();
    w.program(&prog, 0);

    // Functions from literally sourced files (recursively) count as defined.
    let mut defined = w.functions.clone();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut queue: Vec<(PathBuf, String)> = w.sources.iter().map(|s| (file.to_path_buf(), s.clone())).collect();
    while let Some((from, s)) = queue.pop() {
        let base = from.parent().unwrap_or(Path::new("."));
        let target = if Path::new(&s).is_absolute() { PathBuf::from(&s) } else { base.join(&s) };
        if !seen.insert(target.clone()) {
            continue;
        }
        let Ok(b) = std::fs::read(&target) else { continue };
        let Ok(p) = parse(&String::from_utf8_lossy(&b)) else { continue };
        let mut sw = Walker::default();
        sw.program(&p, 0);
        defined.extend(sw.functions);
        queue.extend(sw.sources.into_iter().map(|x| (target.clone(), x)));
    }

    for u in w.uses {
        let ok = supported.contains(u.name.as_str())
            || defined.contains(&u.name)
            || (u.name.contains('/') && u.name.ends_with(".sh"));
        if !ok {
            rep.unsupported.entry(u.name.clone()).or_default().push(Diag {
                file: fname.clone(),
                line: u.line,
                command: u.name,
                message: "not supported by tgzx sh".into(),
            });
        }
    }
}

#[derive(Default)]
struct Walker {
    functions: HashSet<String>,
    /// Literal paths given to `source` / `.`.
    sources: Vec<String>,
    uses: Vec<Use>,
}

/// The literal value of a word with quotes removed, or `None` when it needs expansion.
fn literal(w: &str) -> Option<String> {
    if w.contains('$') || w.contains('`') {
        return None;
    }
    let pieces = brush_parser::word::parse(w, &ParserOptions::default()).ok()?;
    let mut out = String::new();
    for p in pieces {
        match p.piece {
            WordPiece::Text(t) | WordPiece::SingleQuotedText(t) => out.push_str(&t),
            WordPiece::EscapeSequence(t) => out.push_str(t.trim_start_matches('\\')),
            WordPiece::DoubleQuotedSequence(inner) => {
                for q in inner {
                    match q.piece {
                        WordPiece::Text(t) => out.push_str(&t),
                        WordPiece::EscapeSequence(t) => out.push_str(t.trim_start_matches('\\')),
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

fn word_line(w: &ast::Word, offset: u32) -> u32 {
    w.loc.as_ref().map_or(1, |l| l.start.line as u32) + offset
}

impl Walker {
    fn program(&mut self, p: &ast::Program, off: u32) {
        for c in &p.complete_commands {
            self.list(c, off);
        }
    }

    fn list(&mut self, l: &CompoundList, off: u32) {
        for item in &l.0 {
            let ao = &item.0;
            self.pipeline(&ao.first, off);
            for a in &ao.additional {
                match a {
                    ast::AndOr::And(p) | ast::AndOr::Or(p) => self.pipeline(p, off),
                }
            }
        }
    }

    fn pipeline(&mut self, p: &ast::Pipeline, off: u32) {
        for c in &p.seq {
            self.command(c, off);
        }
    }

    fn command(&mut self, c: &Command, off: u32) {
        match c {
            Command::Simple(s) => self.simple(s, off),
            Command::Compound(cc, redirs) => {
                self.compound(cc, off);
                if let Some(r) = redirs {
                    for x in &r.0 {
                        self.redirect(x, off);
                    }
                }
            }
            Command::Function(f) => {
                self.functions.insert(f.fname.value.clone());
                self.compound(&f.body.0, off);
            }
        }
    }

    fn compound(&mut self, c: &CompoundCommand, off: u32) {
        match c {
            CompoundCommand::BraceGroup(b) => self.list(&b.list, off),
            CompoundCommand::Subshell(s) => self.list(&s.list, off),
            CompoundCommand::ForClause(f) => {
                for w in f.values.iter().flatten() {
                    self.word(w, off);
                }
                self.list(&f.body.list, off);
            }
            CompoundCommand::ArithmeticForClause(f) => self.list(&f.body.list, off),
            CompoundCommand::CaseClause(cc) => {
                self.word(&cc.value, off);
                for it in &cc.cases {
                    if let Some(l) = &it.cmd {
                        self.list(l, off);
                    }
                }
            }
            CompoundCommand::IfClause(i) => {
                self.list(&i.condition, off);
                self.list(&i.then, off);
                for e in i.elses.iter().flatten() {
                    if let Some(c) = &e.condition {
                        self.list(c, off);
                    }
                    self.list(&e.body, off);
                }
            }
            CompoundCommand::WhileClause(w) | CompoundCommand::UntilClause(w) => {
                self.list(&w.0, off);
                self.list(&w.1.list, off);
            }
            CompoundCommand::Coprocess(cp) => self.command(&cp.body, off),
            CompoundCommand::Arithmetic(_) | CompoundCommand::ExtendedTest(_) => {}
        }
    }

    fn redirect(&mut self, r: &IoRedirect, off: u32) {
        match r {
            IoRedirect::File(_, _, t) => match t {
                IoFileRedirectTarget::Filename(w) | IoFileRedirectTarget::Duplicate(w) => self.word(w, off),
                IoFileRedirectTarget::ProcessSubstitution(_, s) => self.list(&s.list, off),
                IoFileRedirectTarget::Fd(_) => {}
            },
            IoRedirect::HereDocument(_, h) => {
                if h.requires_expansion {
                    self.word(&h.doc, off);
                }
            }
            IoRedirect::HereString(_, w) | IoRedirect::OutputAndError(w, _) => self.word(w, off),
        }
    }

    /// Commands inside `$(...)` / backquotes of a word.
    fn word(&mut self, w: &ast::Word, off: u32) {
        self.text(&w.value, word_line(w, off));
    }

    /// Commands inside `$(...)` / backquotes of word text that starts on `line`.
    fn text(&mut self, value: &str, line: u32) {
        if !value.contains("$(") && !value.contains('`') {
            return;
        }
        let Ok(pieces) = brush_parser::word::parse(value, &ParserOptions::default()) else { return };
        self.pieces(&pieces, value, line.saturating_sub(1));
    }

    fn pieces(&mut self, pieces: &[brush_parser::word::WordPieceWithSource], text: &str, base: u32) {
        for p in pieces {
            match &p.piece {
                WordPiece::CommandSubstitution(s) | WordPiece::BackquotedCommandSubstitution(s) => {
                    // Lines inside the substitution count from the line it starts on.
                    let start = base + text[..p.start_index.min(text.len())].matches('\n').count() as u32;
                    if let Ok(prog) = parse(s) {
                        self.program(&prog, start);
                    }
                }
                WordPiece::DoubleQuotedSequence(inner) | WordPiece::GettextDoubleQuotedSequence(inner) => {
                    self.pieces(inner, text, base);
                }
                _ => {}
            }
        }
    }

    fn simple(&mut self, s: &ast::SimpleCommand, off: u32) {
        let mut words: Vec<&ast::Word> = Vec::new();
        for item in s.prefix.iter().flat_map(|p| p.0.iter()).chain(s.suffix.iter().flat_map(|p| p.0.iter())) {
            match item {
                ast::CommandPrefixOrSuffixItem::IoRedirect(r) => self.redirect(r, off),
                ast::CommandPrefixOrSuffixItem::Word(w) => {
                    self.word(w, off);
                }
                ast::CommandPrefixOrSuffixItem::AssignmentWord(a, _) => {
                    // The value words carry no location; the assignment does.
                    let line = a.loc.start.line as u32 + off;
                    match &a.value {
                        ast::AssignmentValue::Scalar(w) => self.text(&w.value, line),
                        ast::AssignmentValue::Array(v) => {
                            for (k, w) in v {
                                if let Some(k) = k {
                                    self.text(&k.value, line);
                                }
                                self.text(&w.value, line);
                            }
                        }
                    }
                }
                ast::CommandPrefixOrSuffixItem::ProcessSubstitution(_, sub) => self.list(&sub.list, off),
            }
        }
        let Some(name) = &s.word_or_name else { return };
        self.word(name, off);
        words.push(name);
        for item in s.suffix.iter().flat_map(|p| p.0.iter()) {
            if let ast::CommandPrefixOrSuffixItem::Word(w) = item {
                words.push(w);
            }
        }
        self.call(&words, off);
    }

    /// Records the command a word list runs (looking through `sudo`).
    fn call(&mut self, words: &[&ast::Word], off: u32) {
        let Some(first) = words.first() else { return };
        let Some(name) = literal(&first.value) else { return };
        let line = word_line(first, off);
        match name.as_str() {
            "sudo" => {
                let mut i = 1;
                while i < words.len() {
                    match literal(&words[i].value).as_deref() {
                        Some("--") => {
                            i += 1;
                            break;
                        }
                        Some("-u" | "-g" | "-C" | "-h" | "-p" | "-U") => i += 2,
                        Some(f) if f.starts_with('-') && f.len() > 1 => i += 1,
                        _ => break,
                    }
                }
                self.uses.push(Use { name, line });
                if i < words.len() {
                    self.call(&words[i..], off);
                }
            }
            "source" | "." => {
                if let Some(p) = words.get(1).and_then(|w| literal(&w.value)) {
                    self.sources.push(p);
                }
                self.uses.push(Use { name, line });
            }
            _ => self.uses.push(Use { name, line }),
        }
    }
}
