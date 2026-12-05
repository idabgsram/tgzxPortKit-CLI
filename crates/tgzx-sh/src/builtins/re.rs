//! POSIX (GNU flavoured) BRE/ERE → `regex` crate syntax.

fn lit(out: &mut String, c: char) {
    out.push_str(&regex::escape(&c.to_string()));
}

/// Copies the bracket expression starting at `cs[i] == '['`; returns the index after it.
fn bracket(cs: &[char], mut i: usize, out: &mut String) -> Result<usize, String> {
    out.push('[');
    i += 1;
    if cs.get(i) == Some(&'^') {
        out.push('^');
        i += 1;
    }
    if cs.get(i) == Some(&']') {
        out.push_str("\\]");
        i += 1;
    }
    while i < cs.len() {
        match cs[i] {
            ']' => {
                out.push(']');
                return Ok(i + 1);
            }
            '[' if cs.get(i + 1) == Some(&':') => {
                let rest: String = cs[i..].iter().collect();
                let end = rest.find(":]").ok_or("unterminated character class")?;
                out.push_str(&rest[..end + 2]);
                i += rest[..end + 2].chars().count();
            }
            '[' if matches!(cs.get(i + 1), Some('=' | '.')) => {
                return Err("[= =] and [. .] are not supported".into());
            }
            c @ ('[' | '\\' | '&' | '~') => {
                out.push('\\');
                out.push(c);
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Err("unterminated [".into())
}

/// Translates a POSIX regex (`ere` = extended) to `regex` syntax.
pub(crate) fn translate(p: &str, ere: bool) -> Result<String, String> {
    let cs: Vec<char> = p.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    let mut at_start = true;
    while i < cs.len() {
        let c = cs[i];
        if c == '\\' && i + 1 < cs.len() {
            let d = cs[i + 1];
            i += 2;
            match d {
                '(' | '|' if !ere => {
                    out.push(d);
                    at_start = true;
                    continue;
                }
                ')' | '{' | '}' | '+' | '?' if !ere => out.push(d),
                'n' => out.push_str("\\n"),
                't' => out.push_str("\\t"),
                'w' | 'W' | 's' | 'S' | 'b' | 'B' => {
                    out.push('\\');
                    out.push(d);
                }
                '<' | '>' => out.push_str("\\b"),
                '`' => out.push_str("\\A"),
                '\'' => out.push_str("\\z"),
                '1'..='9' => return Err("back-references in a regex are not supported".into()),
                _ => lit(&mut out, d),
            }
            at_start = false;
            continue;
        }
        match c {
            '[' => {
                i = bracket(&cs, i, &mut out)?;
                at_start = false;
                continue;
            }
            '*' if at_start => lit(&mut out, c),
            '^' if at_start || ere => {
                out.push('^');
                i += 1;
                continue;
            }
            '^' => lit(&mut out, c),
            '$' if ere => out.push('$'),
            '$' => {
                let rest: String = cs[i + 1..].iter().collect();
                if rest.is_empty() || rest.starts_with("\\)") || rest.starts_with("\\|") {
                    out.push('$');
                } else {
                    lit(&mut out, c);
                }
            }
            '(' | ')' | '{' | '}' | '+' | '?' | '|' if !ere => lit(&mut out, c),
            '(' | '|' => {
                out.push(c);
                i += 1;
                at_start = true;
                continue;
            }
            '{' => {
                let rest: String = cs[i + 1..].iter().collect();
                let interval = rest
                    .find('}')
                    .map(|e| &rest[..e])
                    .is_some_and(|b| !b.is_empty() && b.chars().all(|x| x.is_ascii_digit() || x == ','));
                if interval {
                    out.push('{');
                } else {
                    lit(&mut out, c);
                }
            }
            '.' | ')' | '}' | '+' | '?' | '*' => out.push(c),
            _ => lit(&mut out, c),
        }
        at_start = false;
        i += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::translate;

    fn t(p: &str) -> String {
        translate(p, false).unwrap()
    }

    #[test]
    fn bre() {
        assert_eq!(t(r"\(a\)b"), "(a)b");
        assert_eq!(t("(typeattributeset x ("), r"\(typeattributeset x \(");
        assert_eq!(t("^(genfscon fuseblk / "), r"^\(genfscon fuseblk / ");
        assert_eq!(t("a+b?{1}|"), r"a\+b\?\{1\}\|");
        assert_eq!(t(r"a\+\{2\}"), "a+{2}");
        assert_eq!(t("*a^b$c$"), r"\*a\^b\$c$");
        assert_eq!(t(r#"[^"]*"#), r#"[^"]*"#);
        assert_eq!(t(r"[[:space:]]*:"), r"[[:space:]]*:");
        assert_eq!(t(r"<v>1.0<\/v>\n"), r"<v>1.0</v>\n");
        assert_eq!(t(r"[]a\]"), r"[\]a\\]");
    }

    #[test]
    fn ere() {
        assert_eq!(translate(r"build\.(id|x)", true).unwrap(), r"build\.(id|x)");
        assert_eq!(translate("a{2}b{x", true).unwrap(), r"a{2}b\{x");
    }
}
