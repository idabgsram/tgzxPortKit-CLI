//! Texts a flashable zip shows in recovery that a recipe may replace.
//!
//! Each text is a plain file in a `release/updater_text/` folder of the recipes:
//! `header.txt` (the logo), `notice.txt` (the lines under it) and `footer.txt` (the last
//! lines, after "Flash done!"). A text without a file keeps its default; an empty file
//! leaves the text out.

use std::path::PathBuf;

use crate::{PError, PResult, Recipe};

const HEADER: &str = r"
  _________________  _  __
 /_  __/ ____/__  / | |/ /
  / / / / __   / /  |   / 
 / / / /_/ /  / /__/   |  
/_/ /_____/  /____/_/|_|  
                          
";
const NOTICE: &str = "WARNING: THIS ROM IS FREE\nNOT FOR SALE\nASK REFUND IF YOU BUY THIS";
const FOOTER: &str = "Take a time to visit t.me/tgzxupdates later :D";
const RULE: &str = "================================";

/// The replaceable texts, one entry per line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdaterText {
    pub header: Vec<String>,
    pub notice: Vec<String>,
    pub footer: Vec<String>,
}

impl Default for UpdaterText {
    fn default() -> Self {
        let v = |s: &str| s.split('\n').map(String::from).collect();
        UpdaterText { header: v(HEADER), notice: v(NOTICE), footer: v(FOOTER) }
    }
}

/// Lines of a text file: tabs become spaces, other control characters are dropped, blank
/// lines at the end too.
fn lines(s: &str) -> Vec<String> {
    let mut v: Vec<String> = s
        .trim_start_matches('\u{feff}')
        .lines()
        .map(|l| l.replace('\t', "    ").chars().filter(|c| !c.is_control()).collect())
        .collect();
    while v.last().is_some_and(|l: &String| l.trim().is_empty()) {
        v.pop();
    }
    v
}

impl UpdaterText {
    /// Reads the texts of a recipe. For each one the first file found counts: this ROM on
    /// this device, the ROM, the device, then every build.
    pub fn load(r: &Recipe) -> PResult<Self> {
        let rel = r.source_dir.join("release");
        let dirs = [
            rel.join(&r.device).join("updater_text"),
            rel.join("updater_text"),
            r.device_dir.join("release/updater_text"),
            r.resources.join("common/global/release/updater_text"),
        ];
        let read = |name: &str, default: Vec<String>| -> PResult<Vec<String>> {
            let Some(p) = dirs.iter().map(|d: &PathBuf| d.join(name)).find(|p| p.is_file()) else { return Ok(default) };
            let s = std::fs::read_to_string(&p).map_err(|e| PError::Config(format!("{}: {e} (the file must be UTF-8 text)", p.display())))?;
            Ok(lines(&s))
        };
        let d = Self::default();
        Ok(UpdaterText { header: read("header.txt", d.header)?, notice: read("notice.txt", d.notice)?, footer: read("footer.txt", d.footer)? })
    }

    /// Everything shown before the model check, as plain lines.
    pub(crate) fn banner(&self) -> Vec<String> {
        let mut v = vec![RULE.to_string()];
        for part in [&self.header, &self.notice] {
            if !part.is_empty() {
                v.extend(part.iter().cloned());
                v.push(RULE.into());
            }
        }
        v.push("Checking Device Model...".into());
        v
    }
}

/// An edify `ui_print` of one plain line.
pub(crate) fn ui_print(line: &str) -> String {
    format!("ui_print(\"{}\");", line.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_banner_is_unchanged() {
        let want = [
            "================================",
            "",
            "  _________________  _  __",
            " /_  __/ ____/__  / | |/ /",
            "  / / / / __   / /  |   / ",
            " / / / /_/ /  / /__/   |  ",
            "/_/ /_____/  /____/_/|_|  ",
            "                          ",
            "",
            "================================",
            "WARNING: THIS ROM IS FREE",
            "NOT FOR SALE",
            "ASK REFUND IF YOU BUY THIS",
            "================================",
            "Checking Device Model...",
        ];
        assert_eq!(UpdaterText::default().banner(), want);
    }

    #[test]
    fn empty_text_leaves_no_gap() {
        let t = UpdaterText { header: vec![], notice: lines("Hi\r\n\n"), footer: vec![] };
        assert_eq!(t.banner(), [RULE, "Hi", RULE, "Checking Device Model..."]);
    }

    #[test]
    fn edify_text_is_escaped() {
        assert_eq!(ui_print(r#"a\b "c");"#), r#"ui_print("a\\b \"c\");");"#);
        assert_eq!(lines("\u{feff}a\tb\x07\r\n c\n"), ["a    b", " c"]);
    }
}
