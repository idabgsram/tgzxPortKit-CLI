//! Maps the paths scripts use onto what a builtin may touch.

use std::path::{Component, Path, PathBuf, Prefix};

/// Where a script path lands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolved {
    /// Inside workspace `ws_index`'s tree; `rel` uses `/` and has no leading slash ("" = root).
    Ws { ws_index: usize, rel: String },
    /// Inside a read-only root.
    ReadOnly(PathBuf),
    /// Inside the run's scratch dir (also where `/tmp/...` lands).
    Scratch(PathBuf),
    /// `/dev/null`.
    DevNull,
}

impl Resolved {
    /// The host path behind it (`None` for `/dev/null`).
    pub fn host(&self, roots: &Roots) -> Option<PathBuf> {
        match self {
            Resolved::Ws { ws_index, rel } => {
                let mut p = roots.trees[*ws_index].clone();
                if !rel.is_empty() {
                    p.extend(rel.split('/'));
                }
                Some(p)
            }
            Resolved::ReadOnly(p) | Resolved::Scratch(p) => Some(p.clone()),
            Resolved::DevNull => None,
        }
    }
}

/// The roots of one run.
#[derive(Clone, Debug, Default)]
pub struct Roots {
    /// Workspace `tree/` dirs, in workspace order.
    pub trees: Vec<PathBuf>,
    pub readonly: Vec<PathBuf>,
    pub scratch: PathBuf,
    /// `(alias, real)` dirs: a path under `alias` stands for the same path under `real`.
    pub aliases: Vec<(PathBuf, PathBuf)>,
}

impl Roots {
    pub fn new(workspaces: &[PathBuf], readonly: &[PathBuf], scratch: &Path, aliases: &[(PathBuf, PathBuf)]) -> Self {
        Roots {
            trees: workspaces.iter().map(|w| absolute(&w.join("tree"))).collect(),
            readonly: readonly.iter().map(|r| absolute(r)).collect(),
            scratch: absolute(scratch),
            aliases: aliases.iter().map(|(a, r)| (absolute(a), absolute(r))).collect(),
        }
    }

    /// Resolves `p` (relative to `cwd`) or explains why it is out of reach.
    pub fn resolve(&self, cwd: &Path, p: &str) -> Result<Resolved, String> {
        if p == "/dev/null" {
            return Ok(Resolved::DevNull);
        }
        let mut full = normalize(&cwd.join(p));
        if let Some((rest, r)) = self.aliases.iter().find_map(|(a, r)| full.strip_prefix(a).ok().map(|x| (x.to_path_buf(), r))) {
            full = r.join(rest);
        }
        for (i, t) in self.trees.iter().enumerate() {
            if let Ok(rest) = full.strip_prefix(t) {
                let rel: Vec<String> = rest.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
                return Ok(Resolved::Ws { ws_index: i, rel: rel.join("/") });
            }
        }
        // A workspace dir's other children (tool output such as `$dir/../apktool`) are
        // scratch space; the dir itself and its meta.db stay out of reach.
        for t in &self.trees {
            let Some(ws) = t.parent() else { continue };
            if let Ok(rest) = full.strip_prefix(ws) {
                let first = rest.components().next().map(|c| c.as_os_str().to_string_lossy().into_owned());
                return match first {
                    None => Err(format!("{p}: is a workspace dir")),
                    Some(f) if f.starts_with("meta.db") => Err(format!("{p}: workspace metadata")),
                    Some(_) => Ok(Resolved::Scratch(full)),
                };
            }
        }
        if full.starts_with(&self.scratch) {
            return Ok(Resolved::Scratch(full));
        }
        if self.readonly.iter().any(|r| full.starts_with(r)) {
            return Ok(Resolved::ReadOnly(full));
        }
        // Scripts' own /tmp files land in the run's scratch dir (roots under the host's
        // /tmp were matched above).
        if p == "/tmp" || p.starts_with("/tmp/") {
            return Ok(Resolved::Scratch(normalize(&self.scratch.join(p[4..].trim_start_matches('/')))));
        }
        Err(format!("{p}: outside the workspaces and resources"))
    }
}

fn absolute(p: &Path) -> PathBuf {
    let p = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    normalize(&p)
}

/// `std::fs::canonicalize` without the `\\?\` prefix it adds on Windows: behind that prefix
/// `/` is no separator, so a script's `$1/etc` would not be found.
pub fn canonicalize(p: &Path) -> std::io::Result<PathBuf> {
    std::fs::canonicalize(p).map(|c| normalize(&c))
}

/// A path as scripts see it. On Windows, absolute paths get `/` separators, because scripts
/// cut paths at `/` (`dirname "$0"`, `${1##*/}`).
pub fn for_script(p: &str) -> String {
    if cfg!(windows) && Path::new(p).is_absolute() {
        let p = match p.strip_prefix(r"\\?\UNC\") {
            Some(share) => format!(r"\\{share}"),
            None => p.strip_prefix(r"\\?\").unwrap_or(p).to_string(),
        };
        p.replace('\\', "/")
    } else {
        p.to_string()
    }
}

/// Lexical normalization: drops `.`, applies `..` (never above the root) and turns Windows'
/// `\\?\C:\` into `C:\`.
pub fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(out.components().next_back(), Some(Component::RootDir | Component::Prefix(_)) | None) {
                    out.pop();
                }
            }
            Component::Prefix(x) => match x.kind() {
                Prefix::VerbatimDisk(d) => out.push(format!("{}:", d as char)),
                Prefix::VerbatimUNC(host, share) => out.push(format!(r"\\{}\{}", host.to_string_lossy(), share.to_string_lossy())),
                _ => out.push(x.as_os_str()),
            },
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn windows_paths() {
        assert_eq!(normalize(Path::new(r"\\?\C:\a\.\b\..\c")), PathBuf::from(r"C:\a\c"));
        assert_eq!(normalize(Path::new("C:/a/../b")), PathBuf::from(r"C:\b"));
        assert_eq!(for_script(r"\\?\C:\a\b"), "C:/a/b");
        assert_eq!(for_script(r"\\host\share\a"), "//host/share/a");
        assert_eq!(for_script(r"s/\./x/"), r"s/\./x/");
        let t = tempfile::tempdir().unwrap();
        assert!(!canonicalize(t.path()).unwrap().to_string_lossy().starts_with(r"\\?\"));
    }
}
