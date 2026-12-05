//! Recipe `config` files and build.prop: `KEY=VALUE` lines.

use std::collections::BTreeMap;
use std::path::Path;

use crate::{io, PResult};

/// Parses `KEY=VALUE` text: `#` comments and blank lines are skipped, keys and values are
/// trimmed, the value is everything after the first `=`.
pub fn parse_config(text: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            m.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    m
}

pub fn read_config(path: &Path) -> PResult<BTreeMap<String, String>> {
    let text = io(path, std::fs::read(path))?;
    Ok(parse_config(&String::from_utf8_lossy(&text)))
}

/// Comma-separated list value; empty items dropped.
pub fn list(cfg: &BTreeMap<String, String>, key: &str) -> Vec<String> {
    cfg.get(key)
        .map(|v| v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default()
}

/// Case-insensitive `true` check, like the old engine.
pub fn is_true(cfg: &BTreeMap<String, String>, key: &str) -> bool {
    cfg.get(key).is_some_and(|v| v.eq_ignore_ascii_case("true"))
}
