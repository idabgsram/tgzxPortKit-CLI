//! `tgzx tools`: the external programs recipe scripts run (jars, Android Image Kitchen,
//! java). `check` shows what is there; `fetch` downloads the pinned versions from
//! `cli/tools.json` into the user cache dir, laid out like the tools dir recipes expect
//! (`$toolsDirectory/apkeditor/APKEditor.jar`, ...).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, bail, Context, Result};
use clap::Subcommand;
use md5::Md5;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const MANIFEST: &str = include_str!("../tools.json");
const USER_AGENT: &str = concat!("tgzx/", env!("CARGO_PKG_VERSION"));
const STAMP: &str = ".tgzx-tools.json";

#[derive(Subcommand)]
pub enum ToolsCommand {
    /// Show each tool: found or missing, version, and what needs it
    Check {
        /// Tools dir to check (default: the cache dir `tgzx tools fetch` writes to)
        #[arg(long)]
        tools: Option<PathBuf>,
        /// Resources dir whose scripts are scanned (default: $TGZX_RESOURCES, else ./resources)
        #[arg(long)]
        resources: Option<PathBuf>,
        /// Tool manifest to use instead of the built-in one
        #[arg(long, hide = true)]
        manifest: Option<PathBuf>,
    },
    /// Download tools (default: all that can be downloaded) into the cache dir
    Fetch {
        /// Tool names (see `tgzx tools check`)
        names: Vec<String>,
        /// Install from an archive you downloaded yourself (one tool only)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Download again even if the pinned version is already there
        #[arg(long)]
        force: bool,
        /// Tool manifest to use instead of the built-in one
        #[arg(long, hide = true)]
        manifest: Option<PathBuf>,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub tools: Vec<Tool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    pub title: String,
    #[serde(default)]
    pub homepage: Option<String>,
    /// Pinned version of a downloaded tool.
    #[serde(default)]
    pub version: Option<String>,
    pub needed_by: String,
    /// Run with `java -jar`.
    #[serde(default)]
    pub java: bool,
    /// Paths below the tools dir that must exist (and that recipe scripts refer to).
    #[serde(default)]
    pub files: Vec<String>,
    /// Arguments that make the first file print its version (`java -jar <file> ...`).
    #[serde(default)]
    pub version_args: Vec<String>,
    #[serde(default)]
    pub executable: Vec<String>,
    #[serde(default)]
    pub downloads: Vec<Download>,
    /// Host program: only looked up on PATH, never downloaded.
    #[serde(default)]
    pub detect: Option<Detect>,
    #[serde(default)]
    pub hint: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Download {
    pub url: String,
    #[serde(default)]
    pub sha256: Option<String>,
    /// Only for archives whose publisher gives no sha256 (and only with `manual`).
    #[serde(default)]
    pub md5: Option<String>,
    #[serde(default)]
    pub unpack: Unpack,
    /// Single top-level dir of the archive becomes `dest`.
    #[serde(default)]
    pub strip_top_dir: bool,
    pub dest: String,
    /// The site does not allow automatic downloads: the user downloads `file_name` and runs
    /// `tgzx tools fetch <name> --file <it>`.
    #[serde(default)]
    pub manual: bool,
    #[serde(default)]
    pub file_name: Option<String>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Deserialize)]
pub enum Unpack {
    #[default]
    #[serde(rename = "file")]
    File,
    #[serde(rename = "tar.gz")]
    TarGz,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Detect {
    pub programs: Vec<String>,
    #[serde(default)]
    pub version_args: Vec<String>,
    #[serde(default)]
    pub min_major: Option<u32>,
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A relative path with only normal components (no `..`, no root).
fn safe_rel(p: &str) -> bool {
    let p = Path::new(p);
    !p.as_os_str().is_empty() && p.components().all(|c| matches!(c, Component::Normal(_)))
}

impl Manifest {
    pub fn parse(s: &str) -> Result<Manifest> {
        let m: Manifest = serde_json::from_str(s).context("tool manifest")?;
        let mut names = BTreeSet::new();
        for t in &m.tools {
            for n in std::iter::once(&t.name).chain(&t.aliases) {
                if !names.insert(n.to_lowercase()) {
                    bail!("tool manifest: name {n} used twice");
                }
            }
            if t.detect.is_some() != t.files.is_empty() {
                bail!("tool manifest: {} needs either files or detect", t.name);
            }
            for f in t.files.iter().chain(&t.executable) {
                if !safe_rel(f) {
                    bail!("tool manifest: {}: bad path {f}", t.name);
                }
            }
            if !t.files.is_empty() && (t.downloads.is_empty() || t.version.is_none()) {
                bail!("tool manifest: {} needs a version and downloads", t.name);
            }
            for d in &t.downloads {
                if !safe_rel(&d.dest) {
                    bail!("tool manifest: {}: bad dest {}", t.name, d.dest);
                }
                match (&d.sha256, &d.md5) {
                    (Some(h), _) if is_hex(h, 64) => {}
                    (None, Some(h)) if d.manual && is_hex(h, 32) => {}
                    _ => bail!("tool manifest: {}: {} needs a sha256", t.name, d.url),
                }
                if d.manual && d.file_name.is_none() {
                    bail!("tool manifest: {}: manual download needs file_name", t.name);
                }
            }
        }
        Ok(m)
    }

    pub fn builtin() -> Manifest {
        Manifest::parse(MANIFEST).expect("built-in tool manifest")
    }

    pub fn load(p: Option<&Path>) -> Result<Manifest> {
        match p {
            Some(p) => Manifest::parse(
                &std::fs::read_to_string(p).with_context(|| p.display().to_string())?,
            ),
            None => Ok(Manifest::builtin()),
        }
    }

    pub fn find(&self, name: &str) -> Option<&Tool> {
        let n = name.to_lowercase();
        self.tools
            .iter()
            .find(|t| t.name.to_lowercase() == n || t.aliases.iter().any(|a| a.to_lowercase() == n))
    }
}

/// `~/.cache/tgzx/tools` ($XDG_CACHE_HOME on Unix), or the OS cache dir.
pub fn cache_dir() -> Option<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
    } else if let Some(x) =
        std::env::var_os("XDG_CACHE_HOME").filter(|x| Path::new(x).is_absolute())
    {
        Some(PathBuf::from(x))
    } else {
        let home = std::env::var_os("HOME").map(PathBuf::from)?;
        Some(if cfg!(target_os = "macos") {
            home.join("Library/Caches")
        } else {
            home.join(".cache")
        })
    };
    base.map(|b| b.join("tgzx").join("tools"))
}

pub fn default_tools_dir() -> Result<PathBuf> {
    cache_dir().ok_or_else(|| anyhow!("no cache dir (HOME not set); pass --tools"))
}

pub fn default_resources(p: Option<PathBuf>) -> PathBuf {
    let r = p
        .or_else(|| std::env::var_os("TGZX_RESOURCES").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("resources"));
    std::fs::canonicalize(&r).unwrap_or(r)
}

// ---------------------------------------------------------------- recipe scanning

/// Lines that are not comments.
fn code_lines(src: &str) -> impl Iterator<Item = &str> {
    src.lines().filter(|l| !l.trim_start().starts_with('#'))
}

fn sh_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut ents: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    ents.sort();
    for p in ents {
        let Ok(md) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if md.is_dir() {
            sh_files(&p, out);
        } else if md.is_file() && p.extension().is_some_and(|e| e == "sh") {
            out.push(p);
        }
    }
}

/// `common/....sh` paths a script refers to.
fn common_refs(src: &str) -> Vec<String> {
    let ok = |c: char| c.is_ascii_alphanumeric() || "_.-/".contains(c);
    let mut v = Vec::new();
    for l in code_lines(src) {
        let mut rest = l;
        while let Some(i) = rest.find("common/") {
            let tail = &rest[i..];
            let end = tail.find(|c: char| !ok(c)).unwrap_or(tail.len());
            let p = &tail[..end];
            if p.ends_with(".sh") && safe_rel(p) {
                v.push(p.to_string());
            }
            rest = &tail[end.max(1)..];
        }
    }
    v
}

/// Tools (by name) the given scripts refer to, with the scripts that do.
pub fn tools_used(m: &Manifest, scripts: &[PathBuf]) -> BTreeMap<String, Vec<PathBuf>> {
    let mut used: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for s in scripts {
        let Ok(src) = std::fs::read_to_string(s) else {
            continue;
        };
        for t in m.tools.iter().filter(|t| !t.files.is_empty()) {
            let hit = |l: &str| t.files.iter().any(|f| l.contains(f.as_str()));
            if code_lines(&src).any(hit) {
                used.entry(t.name.clone()).or_default().push(s.clone());
            }
        }
    }
    used
}

/// Scripts `tgzx make <rom> <device>` may run: the source and device recipes, the common
/// global/sdk scripts, and every `common/...sh` they (transitively) name.
pub fn build_scripts(resources: &Path, rom: &str, device: &str) -> Vec<PathBuf> {
    let mut seed = Vec::new();
    sh_files(&resources.join("sources").join(rom), &mut seed);
    if let Ok(rd) = std::fs::read_dir(resources.join("base_devices")) {
        for e in rd.flatten() {
            sh_files(&e.path().join(device), &mut seed);
        }
    }
    sh_files(&resources.join("common/global"), &mut seed);
    if let Ok(rd) = std::fs::read_dir(resources.join("common")) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with("sdk") {
                sh_files(&e.path(), &mut seed);
            }
        }
    }
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut queue = seed;
    while let Some(p) = queue.pop() {
        if !seen.insert(p.clone()) {
            continue;
        }
        if let Ok(src) = std::fs::read_to_string(&p) {
            for r in common_refs(&src) {
                let f = resources.join(&r);
                if f.is_file() && !seen.contains(&f) {
                    queue.push(f);
                }
            }
        }
    }
    seen.into_iter().collect()
}

/// Every recipe script below `resources` (for `check`).
fn all_scripts(resources: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    for d in ["sources", "base_devices", "common"] {
        sh_files(&resources.join(d), &mut v);
    }
    v
}

/// `sources/<rom>`, `base_devices/sdkN/<device>`, `common/<kind>/<name>`: the recipe a
/// script belongs to.
fn recipe_unit(resources: &Path, s: &Path) -> String {
    let rel = s.strip_prefix(resources).unwrap_or(s);
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    let n = match parts.first().map(String::as_str) {
        Some("sources") => 2,
        _ => 3,
    };
    parts[..n.min(parts.len().saturating_sub(1)).max(1)].join("/")
}

// ---------------------------------------------------------------- detection

#[derive(Debug, Clone)]
pub struct Status {
    pub found: bool,
    /// Where: the tools dir or the PATH entry.
    pub path: Option<PathBuf>,
    pub version: Option<String>,
    /// Found but unusable (e.g. Java too old).
    pub problem: Option<String>,
}

fn find_on_path(names: &[String]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for d in std::env::split_paths(&path) {
        for n in names {
            for ext in if cfg!(windows) {
                &["", ".exe", ".bat", ".cmd"][..]
            } else {
                &[""][..]
            } {
                let p = d.join(format!("{n}{ext}"));
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// First `1.2.3`-like token in `s`.
fn version_token(s: &str) -> Option<String> {
    for w in s.split(|c: char| c.is_whitespace() || c == '"' || c == ',' || c == '(' || c == ')') {
        let w = w.trim_start_matches(['v', 'V']);
        if w.contains('.') && w.starts_with(|c: char| c.is_ascii_digit()) {
            let t: String = w
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || "._-+".contains(*c))
                .collect();
            return Some(t.trim_end_matches(['.', '-']).to_string());
        }
    }
    None
}

fn run_version(prog: &Path, args: &[String]) -> Option<String> {
    let out = Command::new(prog)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    text.lines().take(5).find_map(version_token)
}

/// Java major version from `java -version` text (`1.8.0_x` is 8).
pub fn java_major(v: &str) -> Option<u32> {
    let mut it = v.split(['.', '_', '-', '+']);
    let first: u32 = it.next()?.parse().ok()?;
    if first == 1 {
        it.next()?.parse().ok()
    } else {
        Some(first)
    }
}

type Stamps = BTreeMap<String, Value>;

fn read_stamps(dir: &Path) -> Stamps {
    std::fs::read(dir.join(STAMP))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn write_stamp(dir: &Path, name: &str, v: Value) -> Result<()> {
    let mut s = read_stamps(dir);
    s.insert(name.to_string(), v);
    let mut f = tempfile::Builder::new()
        .prefix(".stamp-")
        .tempfile_in(dir)?;
    f.write_all(serde_json::to_string_pretty(&s)?.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(f.path(), std::fs::Permissions::from_mode(0o644))?;
    }
    f.persist(dir.join(STAMP)).map_err(|e| e.error)?;
    Ok(())
}

pub fn status(t: &Tool, tools_dir: &Path, java: Option<&Path>) -> Status {
    if let Some(d) = &t.detect {
        let Some(p) = find_on_path(&d.programs) else {
            return Status {
                found: false,
                path: None,
                version: None,
                problem: None,
            };
        };
        let version = run_version(&p, &d.version_args);
        let problem = match (d.min_major, &version) {
            (Some(min), Some(v)) if java_major(v).is_some_and(|m| m < min) => {
                Some(format!("version {v} is older than {min}"))
            }
            (Some(min), None) => Some(format!("could not read its version (needs {min} or newer)")),
            _ => None,
        };
        return Status {
            found: true,
            path: Some(p),
            version,
            problem,
        };
    }
    let missing: Vec<&String> = t
        .files
        .iter()
        .filter(|f| !tools_dir.join(f).is_file())
        .collect();
    if !missing.is_empty() {
        return Status {
            found: false,
            path: None,
            version: None,
            problem: None,
        };
    }
    let stamped = read_stamps(tools_dir)
        .get(&t.name)
        .and_then(|v| v["version"].as_str().map(String::from));
    let version = stamped.or_else(|| match (t.java, java) {
        (true, Some(j)) if !t.version_args.is_empty() => {
            let mut args = vec![
                "-jar".to_string(),
                tools_dir.join(&t.files[0]).to_string_lossy().into_owned(),
            ];
            args.extend(t.version_args.iter().cloned());
            run_version(j, &args)
        }
        _ => None,
    });
    Status {
        found: true,
        path: Some(tools_dir.to_path_buf()),
        version,
        problem: None,
    }
}

pub fn fetch_hint(t: &Tool) -> String {
    match t.downloads.iter().find(|d| d.manual) {
        Some(d) => format!(
            "download {} by hand from {} (open it in a browser), then run `tgzx tools fetch {} --file <path to {}>`",
            d.file_name.as_deref().unwrap_or("the archive"),
            t.homepage.as_deref().unwrap_or(&d.url),
            t.name,
            d.file_name.as_deref().unwrap_or("it"),
        ),
        None if t.detect.is_some() => t.hint.clone().unwrap_or_default(),
        None => format!("run `tgzx tools fetch {}`", t.name),
    }
}

// ---------------------------------------------------------------- make's early check

/// Fails with what to run when a tool the build's scripts refer to is missing from
/// `tools_dir` (or Java is missing/too old while a jar is needed).
pub fn ensure_for_build(resources: &Path, rom: &str, device: &str, tools_dir: &Path) -> Result<()> {
    let m = Manifest::builtin();
    let scripts = build_scripts(resources, rom, device);
    let used = tools_used(&m, &scripts);
    let mut problems = Vec::new();
    let mut fetch = Vec::new();
    let mut need_java = false;
    for (name, by) in &used {
        let t = m.find(name).expect("tool from manifest");
        need_java |= t.java;
        if status(t, tools_dir, None).found {
            continue;
        }
        let rel = |p: &PathBuf| p.strip_prefix(resources).unwrap_or(p).display().to_string();
        let more = if by.len() > 1 {
            format!(" and {} more", by.len() - 1)
        } else {
            String::new()
        };
        problems.push(format!(
            "  {name}: missing {} (used by {}{more})",
            t.files.join(", "),
            rel(&by[0])
        ));
        if t.downloads.iter().any(|d| d.manual) {
            problems.push(format!("    {}", fetch_hint(t)));
        } else {
            fetch.push(name.clone());
        }
    }
    if need_java {
        if let Some(j) = m.find("java") {
            let s = status(j, tools_dir, None);
            if !s.found || s.problem.is_some() {
                let why = s.problem.unwrap_or_else(|| "not found on PATH".into());
                problems.push(format!(
                    "  java: {why}; {}",
                    j.hint.as_deref().unwrap_or("")
                ));
            }
        }
    }
    if problems.is_empty() {
        return Ok(());
    }
    let mut msg = format!(
        "tools needed by this build are missing (tools dir: {}):\n{}",
        tools_dir.display(),
        problems.join("\n")
    );
    if !fetch.is_empty() {
        msg.push_str(&format!("\nrun: tgzx tools fetch {}", fetch.join(" ")));
    }
    Err(anyhow!(msg))
}

// ---------------------------------------------------------------- downloading

enum Source {
    Url(String),
    File(PathBuf),
}

fn open(src: &Source) -> Result<(Box<dyn Read>, Option<u64>)> {
    match src {
        Source::File(p) => {
            let f = std::fs::File::open(p).with_context(|| p.display().to_string())?;
            let n = f.metadata().ok().map(|m| m.len());
            Ok((Box::new(f), n))
        }
        Source::Url(u) => {
            if let Some(p) = u.strip_prefix("file://") {
                return open(&Source::File(PathBuf::from(p)));
            }
            let loopback = ["http://127.0.0.1:", "http://localhost:", "http://[::1]:"]
                .iter()
                .any(|x| u.starts_with(x));
            if !u.starts_with("https://") && !loopback {
                bail!("{u}: only https downloads are allowed");
            }
            let agent = ureq::AgentBuilder::new()
                .user_agent(USER_AGENT)
                .redirects(8)
                .build();
            let r = agent.get(u).call().map_err(|e| anyhow!("{u}: {e}"))?;
            let n = r.header("Content-Length").and_then(|v| v.parse().ok());
            Ok((Box::new(r.into_reader()), n))
        }
    }
}

fn mib(n: u64) -> String {
    format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64)
}

/// Copies `src` into a temp file in `dir`, checking the hash; the temp file is gone on any
/// error (it is deleted when dropped).
fn download(
    src: &Source,
    d: &Download,
    dir: &Path,
    label: &str,
) -> Result<tempfile::NamedTempFile> {
    let (mut r, total) = open(src)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".download-")
        .tempfile_in(dir)?;
    let mut sha = Sha256::new();
    let mut md5 = Md5::new();
    let mut buf = vec![0u8; 1 << 16];
    let (mut done, mut shown) = (0u64, 0u64);
    match total {
        Some(t) => eprintln!("{label}: downloading {}", mib(t)),
        None => eprintln!("{label}: downloading"),
    }
    loop {
        let n = r
            .read(&mut buf)
            .with_context(|| format!("{label}: reading"))?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        md5.update(&buf[..n]);
        tmp.write_all(&buf[..n])?;
        done += n as u64;
        let step = total.map(|t| (t / 4).max(1)).unwrap_or(4 << 20);
        if done - shown >= step {
            shown = done;
            match total {
                Some(t) => eprintln!(
                    "{label}: {} of {} ({}%)",
                    mib(done),
                    mib(t),
                    done * 100 / t.max(1)
                ),
                None => eprintln!("{label}: {}", mib(done)),
            }
        }
    }
    tmp.flush()?;
    let got_sha = format!("{:x}", sha.finalize());
    let got_md5 = format!("{:x}", md5.finalize());
    if let Some(want) = &d.sha256 {
        if !want.eq_ignore_ascii_case(&got_sha) {
            bail!("{label}: sha256 mismatch: expected {want}, got {got_sha}; file rejected");
        }
    } else if let Some(want) = &d.md5 {
        if !want.eq_ignore_ascii_case(&got_md5) {
            bail!("{label}: md5 mismatch: expected {want}, got {got_md5}; file rejected");
        }
        eprintln!("{label}: md5 ok; its sha256 is {got_sha}");
    }
    eprintln!("{label}: {} verified", mib(done));
    Ok(tmp)
}

fn unpack_tar_gz(file: &Path, into: &Path) -> Result<()> {
    let gz = flate2::read::GzDecoder::new(std::fs::File::open(file)?);
    let mut ar = tar::Archive::new(gz);
    ar.set_preserve_permissions(true);
    for e in ar.entries()? {
        let mut e = e?;
        let p = e.path()?.into_owned();
        let kind = e.header().entry_type();
        if !p
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        {
            bail!("archive entry {} leaves the target dir", p.display());
        }
        if kind.is_symlink() || kind.is_hard_link() {
            bail!("archive entry {} is a link; refused", p.display());
        }
        if !(kind.is_file() || kind.is_dir()) {
            continue;
        }
        e.unpack_in(into)?;
    }
    Ok(())
}

#[cfg(unix)]
fn make_executable(p: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let md = std::fs::symlink_metadata(p)?;
    if md.is_dir() {
        for e in std::fs::read_dir(p)? {
            make_executable(&e?.path())?;
        }
    } else if md.is_file() {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn make_executable(_: &Path) -> Result<()> {
    Ok(())
}

/// Puts a verified download in place below `dir`.
fn install(d: &Download, tmp: tempfile::NamedTempFile, dir: &Path) -> Result<()> {
    let dest = dir.join(&d.dest);
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match d.unpack {
        Unpack::File => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o644))?;
            }
            tmp.persist(&dest).map_err(|e| e.error)?;
        }
        Unpack::TarGz => {
            let stage = tempfile::Builder::new()
                .prefix(".unpack-")
                .tempdir_in(dir)?;
            unpack_tar_gz(tmp.path(), stage.path())?;
            let root = if d.strip_top_dir {
                let tops: Vec<PathBuf> = std::fs::read_dir(stage.path())?
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .collect();
                match tops.as_slice() {
                    [one] if one.is_dir() => one.clone(),
                    _ => bail!("{}: expected one top-level dir in the archive", d.dest),
                }
            } else {
                stage.path().to_path_buf()
            };
            if dest.exists() {
                std::fs::remove_dir_all(&dest).with_context(|| dest.display().to_string())?;
            }
            std::fs::rename(&root, &dest).with_context(|| dest.display().to_string())?;
        }
    }
    Ok(())
}

fn fetch_tool(t: &Tool, dir: &Path, file: Option<&Path>, force: bool) -> Result<String> {
    let version = t.version.clone().unwrap_or_default();
    let stamped = read_stamps(dir)
        .get(&t.name)
        .and_then(|v| v["version"].as_str().map(String::from));
    if !force
        && file.is_none()
        && stamped.as_deref() == Some(&version)
        && t.files.iter().all(|f| dir.join(f).is_file())
    {
        return Ok(format!("{}: {version} already there", t.name));
    }
    if file.is_some() && t.downloads.len() != 1 {
        bail!("{}: --file works only for tools with one download", t.name);
    }
    let mut hashes = Vec::new();
    for d in &t.downloads {
        let src = match file {
            Some(f) => Source::File(f.to_path_buf()),
            None if d.manual => bail!("{}: {}", t.name, fetch_hint(t)),
            None => Source::Url(d.url.clone()),
        };
        let label = format!("{} {}", t.name, d.dest);
        let tmp = download(&src, d, dir, &label)?;
        install(d, tmp, dir)?;
        hashes.push(json!({ "dest": d.dest, "sha256": d.sha256, "md5": d.md5 }));
    }
    for x in &t.executable {
        let p = dir.join(x);
        if p.exists() {
            make_executable(&p)?;
        }
    }
    let missing: Vec<&String> = t.files.iter().filter(|f| !dir.join(f).is_file()).collect();
    if !missing.is_empty() {
        bail!(
            "{}: installed, but {} not found; is it the right archive?",
            t.name,
            missing
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    write_stamp(dir, &t.name, json!({ "version": version, "files": hashes }))?;
    Ok(format!("{}: {version} installed", t.name))
}

// ---------------------------------------------------------------- commands

pub fn run(c: ToolsCommand, json_out: bool) -> Result<()> {
    match c {
        ToolsCommand::Check {
            tools,
            resources,
            manifest,
        } => check(tools, resources, manifest, json_out),
        ToolsCommand::Fetch {
            names,
            file,
            force,
            manifest,
        } => fetch(names, file, force, manifest, json_out),
    }
}

fn check(
    tools: Option<PathBuf>,
    resources: Option<PathBuf>,
    manifest: Option<PathBuf>,
    json_out: bool,
) -> Result<()> {
    let m = Manifest::load(manifest.as_deref())?;
    let dir = match tools {
        Some(t) => t,
        None => default_tools_dir()?,
    };
    let res = default_resources(resources);
    let scanned = res.is_dir();
    let used = if scanned {
        tools_used(&m, &all_scripts(&res))
    } else {
        BTreeMap::new()
    };
    let java = m
        .find("java")
        .and_then(|j| j.detect.as_ref())
        .and_then(|d| find_on_path(&d.programs));
    let mut rows = Vec::new();
    for t in &m.tools {
        let s = status(t, &dir, java.as_deref());
        let scripts = used.get(&t.name).cloned().unwrap_or_default();
        let units: BTreeSet<String> = scripts.iter().map(|p| recipe_unit(&res, p)).collect();
        rows.push((t, s, scripts, units));
    }
    if json_out {
        let v: Vec<Value> = rows
            .iter()
            .map(|(t, s, scripts, units)| {
                json!({
                    "name": t.name,
                    "title": t.title,
                    "managed": t.detect.is_none(),
                    "found": s.found,
                    "ok": s.found && s.problem.is_none(),
                    "path": s.path.as_ref().map(|p| if t.detect.is_some() { p.clone() } else { dir.join(&t.files[0]) }),
                    "version": s.version,
                    "pinned_version": t.version,
                    "problem": s.problem,
                    "needed_by": t.needed_by,
                    "recipes": units,
                    "scripts": scripts.iter().map(|p| p.strip_prefix(&res).unwrap_or(p).to_path_buf()).collect::<Vec<_>>(),
                    "hint": if s.found && s.problem.is_none() { None } else { Some(fetch_hint(t)) },
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({ "tools_dir": dir, "resources": scanned.then_some(&res), "tools": v })
            )?
        );
        return Ok(());
    }
    println!("tools dir: {}", dir.display());
    if scanned {
        println!("recipes:   {}", res.display());
    } else {
        println!(
            "recipes:   {} not found (use --resources to see which recipes need what)",
            res.display()
        );
    }
    println!();
    for (t, s, scripts, units) in &rows {
        let state = match (s.found, &s.problem) {
            (false, _) => "MISSING",
            (true, Some(_)) => "PROBLEM",
            (true, None) => "ok",
        };
        let ver = s.version.clone().unwrap_or_else(|| {
            if s.found {
                "(version unknown)".into()
            } else {
                "-".into()
            }
        });
        let pinned = match &t.version {
            Some(p) if s.found && s.version.as_deref() != Some(p.as_str()) => {
                format!(" (pinned {p})")
            }
            _ => String::new(),
        };
        println!("{:<10} {:<8} {ver}{pinned}", t.name, state);
        if let (Some(p), true) = (&s.path, t.detect.is_some()) {
            println!("           at {}", p.display());
        }
        println!("           needed by: {}", t.needed_by);
        if !units.is_empty() {
            let list: Vec<&str> = units.iter().map(String::as_str).take(6).collect();
            let more = if units.len() > 6 {
                format!(", +{} more", units.len() - 6)
            } else {
                String::new()
            };
            println!(
                "           used in {} scripts: {}{more}",
                scripts.len(),
                list.join(", ")
            );
        }
        if let Some(p) = &s.problem {
            println!("           problem: {p}");
        }
        if !s.found || s.problem.is_some() {
            println!("           fix: {}", fetch_hint(t));
        }
    }
    Ok(())
}

fn fetch(
    names: Vec<String>,
    file: Option<PathBuf>,
    force: bool,
    manifest: Option<PathBuf>,
    json_out: bool,
) -> Result<()> {
    let m = Manifest::load(manifest.as_deref())?;
    let dir = default_tools_dir()?;
    let mut picked: Vec<&Tool> = Vec::new();
    for n in &names {
        let t = m.find(n).ok_or_else(|| {
            let all: Vec<&str> = m.tools.iter().map(|t| t.name.as_str()).collect();
            anyhow!("unknown tool {n}; known: {}", all.join(", "))
        })?;
        if t.detect.is_some() {
            bail!(
                "{} is not downloaded by tgzx: {}",
                t.name,
                t.hint.as_deref().unwrap_or("")
            );
        }
        if !picked.iter().any(|p| p.name == t.name) {
            picked.push(t);
        }
    }
    if file.is_some() && picked.len() != 1 {
        bail!("--file needs exactly one tool name");
    }
    let auto = names.is_empty();
    if auto {
        picked = m.tools.iter().filter(|t| t.detect.is_none()).collect();
    }
    std::fs::create_dir_all(&dir).with_context(|| dir.display().to_string())?;
    let mut results = Vec::new();
    let mut failed = 0;
    for t in picked {
        let manual = t.downloads.iter().any(|d| d.manual);
        if auto && manual {
            if !status(t, &dir, None).found {
                eprintln!(
                    "{}: not downloaded automatically; {}",
                    t.name,
                    fetch_hint(t)
                );
                results.push(json!({ "name": t.name, "ok": false, "message": fetch_hint(t) }));
            }
            continue;
        }
        match fetch_tool(t, &dir, file.as_deref(), force) {
            Ok(msg) => {
                if !json_out {
                    println!("{msg}");
                }
                results.push(json!({ "name": t.name, "ok": true, "message": msg }));
            }
            Err(e) => {
                failed += 1;
                eprintln!("error: {e:#}");
                results.push(json!({ "name": t.name, "ok": false, "message": format!("{e:#}") }));
            }
        }
    }
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "tools_dir": dir, "results": results }))?
        );
    } else {
        println!("tools dir: {}", dir.display());
    }
    if failed > 0 {
        bail!("{failed} tool(s) failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_manifest_parses() {
        let m = Manifest::builtin();
        for n in [
            "apkeditor",
            "apktool",
            "smali",
            "baksmali",
            "aik",
            "AIK-Linux",
            "java",
            "zipalign",
            "apksigner",
            "7z",
        ] {
            assert!(m.find(n).is_some(), "{n}");
        }
        assert_eq!(m.find("baksmali").unwrap().name, "smali");
        assert_eq!(
            m.find("apkeditor").unwrap().files,
            vec!["apkeditor/APKEditor.jar"]
        );
        for t in m.tools.iter().filter(|t| t.detect.is_none()) {
            for d in t.downloads.iter().filter(|d| !d.manual) {
                assert!(d.url.starts_with("https://"), "{}", d.url);
                assert!(d.sha256.is_some(), "{}", d.url);
            }
        }
    }

    #[test]
    fn manifest_rejects_bad_entries() {
        let base = |dl: &str| {
            format!(
                r#"{{"tools":[{{"name":"x","title":"X","version":"1","needed_by":"n","files":["x/x.jar"],"downloads":[{dl}]}}]}}"#
            )
        };
        assert!(Manifest::parse(&base(
            r#"{"url":"https://a/b","sha256":"00","dest":"x/x.jar"}"#
        ))
        .is_err());
        assert!(Manifest::parse(&base(&format!(
            r#"{{"url":"https://a/b","sha256":"{}","dest":"../x.jar"}}"#,
            "0".repeat(64)
        )))
        .is_err());
        assert!(Manifest::parse(&base(&format!(
            r#"{{"url":"https://a/b","md5":"{}","dest":"x/x.jar"}}"#,
            "0".repeat(32)
        )))
        .is_err());
        assert!(Manifest::parse(&base(&format!(
            r#"{{"url":"https://a/b","sha256":"{}","dest":"x/x.jar"}}"#,
            "0".repeat(64)
        )))
        .is_ok());
        assert!(Manifest::parse(r#"{"tools":[],"extra":1}"#).is_err());
    }

    #[test]
    fn versions() {
        assert_eq!(
            version_token("APKEditor version 1.4.9, ARSCLib version 1.3.9").as_deref(),
            Some("1.4.9")
        );
        assert_eq!(
            version_token("smali 2.5.2 (http://smali.org)").as_deref(),
            Some("2.5.2")
        );
        assert_eq!(
            version_token("openjdk version \"21.0.9\" 2025-10-21").as_deref(),
            Some("21.0.9")
        );
        assert_eq!(
            version_token("7-Zip 23.01 (x64) : Copyright").as_deref(),
            Some("23.01")
        );
        assert_eq!(java_major("21.0.9"), Some(21));
        assert_eq!(java_major("1.8.0_392"), Some(8));
        assert_eq!(java_major("17"), Some(17));
    }

    #[test]
    fn finds_common_script_refs() {
        let src = "x=$deviceSourceDir/../../common/patches/a-b/patch.sh\n# common/patches/no/patch.sh\n$d/common/global/y.sh arg";
        assert_eq!(
            common_refs(src),
            vec!["common/patches/a-b/patch.sh", "common/global/y.sh"]
        );
    }
}
