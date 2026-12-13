//! What a reodex has to do: the boot images and odex files of the source ROM, which of them
//! were valid there, and which the recipe changes made stale.
//!
//! Everything is read from two [`Sysroot`]s: `src` (the source partitions as extracted)
//! and `build` (after the recipe scripts).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use super::oat::{format_image_checksums, read_art, read_oat, ArtHeader, OatHeader};
use super::sysroot::Sysroot;
use crate::{PError, PResult};

/// Instruction sets boot images and odex files are made for.
pub const ISAS: &[&str] = &["arm64", "arm", "x86_64", "x86", "riscv64"];

/// `/a/b/services.jar` -> `services`.
pub fn stem(path: &str) -> String {
    let b = path.rsplit('/').next().unwrap_or(path);
    b.rsplit_once('.').map_or(b, |(s, _)| s).to_string()
}

/// Component (file) names of a boot image: the first component of a primary image is
/// `boot`, every other one `boot-<jar>`; a single-file image only has its first name.
pub fn component_names(jars: &[String], primary: bool, single: bool) -> Vec<String> {
    let mut v: Vec<String> = jars.iter().enumerate().map(|(i, j)| if i == 0 && primary { "boot".to_string() } else { format!("boot-{}", stem(j)) }).collect();
    if single {
        v.truncate(1);
    }
    v
}

/// `export KEY VALUE` lines of an init.environ.rc.
pub fn parse_environ(text: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for l in text.lines() {
        let mut it = l.split_whitespace();
        if it.next() == Some("export") {
            if let (Some(k), Some(v)) = (it.next(), it.next()) {
                m.insert(k.to_string(), v.to_string());
            }
        }
    }
    m
}

/// One boot image (primary or extension) of one ISA.
#[derive(Debug, Clone)]
pub struct Image {
    pub isa: String,
    /// Device dir without the ISA (`/system/framework`, `/apex/com.android.art/javalib`).
    pub dir: String,
    /// Component names (`boot`, `boot-core-libart`, ...): files `<dir>/<isa>/<name>.{art,oat,vdex}`.
    pub names: Vec<String>,
    /// Device paths of the jars compiled into it.
    pub jars: Vec<String>,
    pub single: bool,
    pub header: ArtHeader,
    pub oat: Option<OatHeader>,
}

impl Image {
    pub fn primary(&self) -> bool {
        self.names.first().is_some_and(|n| n == "boot")
    }
    /// Device path of a component file.
    pub fn file(&self, name: &str, ext: &str) -> String {
        format!("{}/{}/{name}.{ext}", self.dir, self.isa)
    }
    /// What `--boot-image` takes: the first file without the ISA dir.
    pub fn location(&self) -> String {
        format!("{}/{}.art", self.dir, self.names[0])
    }
    /// Images inside an APEX cannot be rebuilt (the APEX is signed).
    pub fn on_system(&self) -> bool {
        !self.dir.starts_with("/apex/")
    }
}

/// The boot image chain of one ISA, primary first.
#[derive(Debug, Clone)]
pub struct IsaImages {
    pub isa: String,
    pub chain: Vec<Image>,
}

impl IsaImages {
    /// `i;N/checksum` of the first `k` images, as odex files record it.
    pub fn checksums(&self, k: usize) -> Vec<(u32, u32)> {
        self.chain.iter().take(k).map(|i| (i.header.component_count, i.header.image_checksum)).collect()
    }
    /// Every jar of the first `k` images.
    pub fn jars(&self, k: usize) -> Vec<String> {
        self.chain.iter().take(k).flat_map(|i| i.jars.clone()).collect()
    }
}

fn list_dir(s: &Sysroot, dev: &str) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(s.host(dev)) else { return Vec::new() };
    let mut v: Vec<String> = rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}

/// ISAs with a boot image under /system/framework.
pub fn isas(s: &Sysroot) -> Vec<String> {
    ISAS.iter().filter(|i| list_dir(s, &format!("/system/framework/{i}")).iter().any(|f| f.starts_with("boot") && f.ends_with(".art"))).map(|i| i.to_string()).collect()
}

/// Android 8.1 / 9: the one multi-file image in /system/framework/<isa>. Its jars come from
/// `DEX2OATBOOTCLASSPATH` / `BOOTCLASSPATH`, else from the file names the boot oat records.
fn images_legacy(s: &Sysroot, sdk: u32, isa: &str, env: &BTreeMap<String, String>) -> PResult<Vec<Image>> {
    let dir = "/system/framework";
    let start = format!("{dir}/{isa}/boot.art");
    if !s.is_file(&start) {
        return Ok(Vec::new());
    }
    let header = read_art(&s.host(&start), sdk)?;
    let oat = read_oat(&s.host(&format!("{dir}/{isa}/boot.oat"))).ok();
    let exists = |names: &[String]| names.iter().all(|n| s.is_file(&format!("{dir}/{isa}/{n}.art")));
    let mut cands: Vec<Vec<String>> = Vec::new();
    for k in ["DEX2OATBOOTCLASSPATH", "BOOTCLASSPATH"] {
        if let Some(v) = env.get(k) {
            cands.push(super::oat::split_path(v));
        }
    }
    if let Some(o) = &oat {
        // 9 records the build-time .art paths: boot.art, boot-core-libart.art, ...
        let from_files: Vec<String> = o
            .bootclasspath()
            .iter()
            .map(|p| stem(p))
            .map(|n| if n == "boot" { "/system/framework/core-oj.jar".to_string() } else { format!("/system/framework/{}.jar", n.trim_start_matches("boot-")) })
            .collect();
        if !from_files.is_empty() {
            cands.push(from_files);
        }
    }
    for jars in cands {
        let names = component_names(&jars, true, false);
        // every jar has its file, and no other boot-*.art is left out
        let art_files = list_dir(s, &format!("{dir}/{isa}")).into_iter().filter(|f| f.starts_with("boot") && f.ends_with(".art")).count();
        if !jars.is_empty() && exists(&names) && art_files == names.len() {
            return Ok(vec![Image { isa: isa.into(), dir: dir.into(), names, jars, single: false, header, oat }]);
        }
    }
    Err(PError::Reodex(format!("cannot tell which jars make up {start}: no BOOTCLASSPATH matching its files (init.environ.rc not found?)")))
}

struct Start {
    dir: String,
    name: String,
    header: ArtHeader,
    oat: Option<OatHeader>,
}

/// Android 10+: image files that start an image (component count > 0), chained primary
/// first: each extension's oat records the checksums of the images below it.
fn images_modern(s: &Sysroot, sdk: u32, isa: &str, bcp: &[String], odex_first: &BTreeSet<u32>) -> PResult<Vec<Image>> {
    let mut starts = Vec::new();
    let mut dirs = vec!["/system/framework".to_string(), "/system_ext/framework".to_string()];
    dirs.push("/apex/com.android.art/javalib".into());
    for dir in &dirs {
        for f in list_dir(s, &format!("{dir}/{isa}")) {
            let Some(name) = f.strip_suffix(".art") else { continue };
            if !name.starts_with("boot") {
                continue;
            }
            let p = s.host(&format!("{dir}/{isa}/{f}"));
            let Ok(header) = read_art(&p, sdk) else { continue };
            if header.component_count == 0 {
                continue;
            }
            let oat = read_oat(&s.host(&format!("{dir}/{isa}/{name}.oat"))).ok();
            starts.push(Start { dir: dir.clone(), name: name.to_string(), header, oat });
        }
    }
    let base_of = |st: &Start| st.oat.as_ref().map(|o| o.image_checksums()).unwrap_or_default();
    // the primary: no base images; the one odex files were built against, else the one on /system
    let mut prim: Vec<usize> = (0..starts.len()).filter(|&i| base_of(&starts[i]).is_empty()).collect();
    prim.sort_by_key(|&i| (!odex_first.contains(&starts[i].header.image_checksum), starts[i].dir.starts_with("/apex/"), starts[i].name != "boot"));
    let Some(&p) = prim.first() else { return Ok(Vec::new()) };
    let mut order = vec![p];
    loop {
        let have: Vec<(u32, u32)> = order.iter().map(|&i| (starts[i].header.component_count, starts[i].header.image_checksum)).collect();
        let next = (0..starts.len()).filter(|i| !order.contains(i)).find(|&i| base_of(&starts[i]) == have);
        match next {
            Some(n) => order.push(n),
            None => break,
        }
    }
    let mut out = Vec::new();
    let mut off = 0usize;
    for (k, &i) in order.iter().enumerate() {
        let st = &starts[i];
        let n = st.header.component_count as usize;
        let jars: Vec<String> = match &st.oat {
            Some(o) if k == 0 && o.bootclasspath().len() == n => o.bootclasspath(),
            _ if bcp.len() >= off + n => bcp[off..off + n].to_vec(),
            _ => {
                return Err(PError::Reodex(format!(
                    "{}/{isa}/{}.art holds {n} jars but the boot class path is not known (no odex or init.environ.rc to read it from)",
                    st.dir, st.name
                )))
            }
        };
        let multi = component_names(&jars, k == 0, false);
        let single = n > 1 && !s.is_file(&format!("{}/{isa}/{}.art", st.dir, multi[1]));
        let mut names = component_names(&jars, k == 0, single);
        if names[0] != st.name {
            if !single && n > 1 {
                return Err(PError::Reodex(format!("{}/{isa}/{}.art does not match its jars (expected {}.art)", st.dir, st.name, names[0])));
            }
            names = vec![st.name.clone()];
        }
        out.push(Image { isa: isa.into(), dir: st.dir.clone(), names, jars, single: single || n == 1, header: st.header, oat: st.oat.clone() });
        off += n;
    }
    Ok(out)
}

/// One odex file (with its vdex, maybe an app image) of the source ROM.
#[derive(Debug, Clone)]
pub struct Odex {
    pub isa: String,
    /// Device path of the `.odex`.
    pub odex: String,
    /// Device path of the jar/apk it was compiled from.
    pub dex: String,
    pub header: OatHeader,
    /// An app image (`.art`) sits next to it.
    pub app_image: bool,
    /// Built against the first `images` boot images of its ISA and valid against them.
    pub images: usize,
    pub valid: bool,
}

impl Odex {
    pub fn sibling(&self, ext: &str) -> String {
        format!("{}.{ext}", self.odex.trim_end_matches(".odex"))
    }
    /// Jars of its class loader context.
    pub fn context_jars(&self) -> Vec<String> {
        self.header.get("classpath").map(super::ctx::jars).unwrap_or_default()
    }
}

/// Device paths of every `oat/<isa>/*.odex` under the sysroot (APEX mounts skipped).
pub fn find_odex(s: &Sysroot) -> Vec<String> {
    fn walk(dir: &Path, dev: &str, out: &mut Vec<String>) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        let mut items: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        items.sort_by_key(|e| e.file_name());
        for e in items {
            let name = e.file_name().to_string_lossy().into_owned();
            let d = if dev == "/" { format!("/{name}") } else { format!("{dev}/{name}") };
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                if d == "/apex" || d == "/proc" || d == "/dev" || d == "/sys" {
                    continue;
                }
                walk(&e.path(), &d, out);
            } else if ft.is_file() && name.ends_with(".odex") {
                let parts: Vec<&str> = d.rsplit('/').collect();
                if parts.len() >= 3 && ISAS.contains(&parts[1]) && parts[2] == "oat" {
                    out.push(d);
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(&s.root, "/", &mut out);
    out
}

/// The jar/apk an odex belongs to: `<dir>/oat/<isa>/<name>.odex` -> `<dir>/<name>.{apk,jar}`;
/// `<dir>/oat/<isa>/apex@com.x@javalib@y.jar@classes.odex` -> `/apex/com.x/javalib/y.jar`.
pub fn dex_for_odex(s: &Sysroot, odex: &str) -> Option<String> {
    let (dir, file) = odex.rsplit_once('/')?;
    let name = file.strip_suffix(".odex")?;
    if let Some(p) = name.strip_suffix("@classes") {
        return Some(format!("/{}", p.replace('@', "/")));
    }
    let base = dir.rsplit_once('/')?.0.strip_suffix("/oat")?;
    for ext in ["apk", "jar"] {
        let d = format!("{base}/{name}.{ext}");
        if s.is_file(&d) {
            return Some(d);
        }
    }
    None
}

/// Dex checksums of a jar/apk: (entry, crc32, size) of every top-level `classes*.dex`.
pub fn dex_fingerprint(p: &Path) -> Option<Vec<(String, u32, u64)>> {
    let f = std::fs::File::open(p).ok()?;
    let mut z = zip::ZipArchive::new(f).ok()?;
    let mut v = Vec::new();
    for i in 0..z.len() {
        let e = z.by_index_raw(i).ok()?;
        let n = e.name().to_string();
        let is_dex = n.strip_prefix("classes").and_then(|r| r.strip_suffix(".dex")).is_some_and(|mid| mid.chars().all(|c| c.is_ascii_digit()));
        if is_dex {
            v.push((n, e.crc32(), e.size()));
        }
    }
    v.sort();
    Some(v)
}

/// Compares jars/apks of the source with the build.
pub struct Changes<'a> {
    pub src: &'a Sysroot,
    pub build: &'a Sysroot,
    /// APEXes whose container differs.
    pub apexes: BTreeSet<String>,
    cache: HashMap<String, bool>,
}

impl<'a> Changes<'a> {
    pub fn new(src: &'a Sysroot, build: &'a Sysroot, apexes: BTreeSet<String>) -> Self {
        Changes { src, build, apexes, cache: HashMap::new() }
    }
    /// Whether the dex code at device path `dev` differs (missing on one side counts).
    pub fn changed(&mut self, dev: &str) -> bool {
        if let Some(&c) = self.cache.get(dev) {
            return c;
        }
        let c = if let Some(rest) = dev.strip_prefix("/apex/") {
            self.apexes.contains(rest.split('/').next().unwrap_or(""))
        } else {
            dex_fingerprint(&self.src.host(dev)) != dex_fingerprint(&self.build.host(dev))
        };
        self.cache.insert(dev.to_string(), c);
        c
    }
    pub fn missing_in_build(&self, dev: &str) -> bool {
        !dev.starts_with("/apex/") && !self.build.is_file(dev)
    }
}

/// Everything found in the source ROM.
#[derive(Debug, Clone)]
pub struct Found {
    pub sdk: u32,
    /// Runtime boot class path.
    pub bootclasspath: Vec<String>,
    pub images: Vec<IsaImages>,
    pub odex: Vec<Odex>,
    /// Odex files whose dex file could not be identified.
    pub unknown: Vec<String>,
}

/// Reads the source ROM: boot images per ISA, every odex and whether it was valid.
pub fn discover(s: &Sysroot, sdk: u32, env: &BTreeMap<String, String>) -> PResult<Found> {
    let paths = find_odex(s);
    let mut headers = Vec::new();
    let mut unknown = Vec::new();
    for p in &paths {
        match read_oat(&s.host(p)) {
            Ok(h) => headers.push((p.clone(), h)),
            Err(_) => unknown.push(p.clone()),
        }
    }
    let mut bootclasspath: Vec<String> = headers.iter().map(|(_, h)| h.bootclasspath()).max_by_key(|v| v.len()).unwrap_or_default();
    if bootclasspath.is_empty() {
        bootclasspath = env.get("BOOTCLASSPATH").map(|v| super::oat::split_path(v)).unwrap_or_default();
    }
    let mut images = Vec::new();
    for isa in isas(s) {
        let chain = if sdk <= 28 {
            images_legacy(s, sdk, &isa, env)?
        } else {
            let first: BTreeSet<u32> = headers.iter().filter(|(p, _)| p.contains(&format!("/oat/{isa}/"))).filter_map(|(_, h)| h.image_checksums().first().map(|c| c.1)).collect();
            images_modern(s, sdk, &isa, &bootclasspath, &first)?
        };
        if !chain.is_empty() {
            images.push(IsaImages { isa, chain });
        }
    }
    let mut odex = Vec::new();
    for (p, header) in headers {
        let isa = p.rsplit('/').nth(1).unwrap_or("").to_string();
        let Some(dex) = dex_for_odex(s, &p) else {
            unknown.push(p);
            continue;
        };
        let (images_n, valid) = match images.iter().find(|i| i.isa == isa) {
            None => (0, false),
            Some(ii) if sdk <= 28 => (1, header.image_oat_checksum() == Some(ii.chain[0].header.oat_checksum)),
            Some(ii) => {
                let rec = header.image_checksums();
                let k = rec.len();
                (k, k > 0 && k <= ii.chain.len() && rec == ii.checksums(k))
            }
        };
        let app_image = s.is_file(&format!("{}.art", p.trim_end_matches(".odex")));
        odex.push(Odex { isa, odex: p, dex, header, app_image, images: images_n, valid });
    }
    Ok(Found { sdk, bootclasspath, images, odex, unknown })
}

/// What has to be rebuilt (or removed).
#[derive(Debug, Clone, Default)]
pub struct Work {
    /// (ISA index, image index) of boot images to rebuild, in chain order.
    pub images: Vec<(usize, usize)>,
    /// Indexes of odex files to recompile.
    pub odex: Vec<usize>,
    /// Indexes of odex files whose jar/apk is gone from the build: only removed.
    pub remove: Vec<usize>,
    /// Odex files already stale in the source ROM (left alone).
    pub stale: Vec<String>,
    /// Jars of the boot class path that changed.
    pub changed_bcp: Vec<String>,
}

impl Work {
    pub fn is_empty(&self) -> bool {
        self.images.is_empty() && self.odex.is_empty() && self.remove.is_empty()
    }
}

/// Decides what is stale: a boot image when one of its jars changed or an image below it is
/// rebuilt; every valid odex when anything on the boot class path changed; otherwise an
/// odex whose own jar/apk or a jar of its class loader context changed.
pub fn decide(f: &Found, ch: &mut Changes) -> PResult<Work> {
    let mut w = Work::default();
    let mut bcp: Vec<String> = f.bootclasspath.clone();
    for ii in &f.images {
        for j in ii.jars(ii.chain.len()) {
            if !bcp.contains(&j) {
                bcp.push(j);
            }
        }
    }
    w.changed_bcp = bcp.iter().filter(|j| ch.changed(j)).cloned().collect();
    for (a, ii) in f.images.iter().enumerate() {
        let mut below = false;
        for (k, img) in ii.chain.iter().enumerate() {
            let mine = img.jars.iter().any(|j| ch.changed(j));
            if mine || below {
                if !img.on_system() {
                    return Err(PError::Reodex(format!("{} needs rebuilding but lives in an APEX ({})", img.location(), img.dir)));
                }
                w.images.push((a, k));
                below = true;
            }
        }
    }
    let boot_changed = !w.changed_bcp.is_empty() || !w.images.is_empty();
    for (i, o) in f.odex.iter().enumerate() {
        if !o.valid {
            w.stale.push(o.odex.clone());
            continue;
        }
        if ch.missing_in_build(&o.dex) {
            w.remove.push(i);
            continue;
        }
        if boot_changed || ch.changed(&o.dex) || o.context_jars().iter().any(|j| ch.changed(j)) {
            w.odex.push(i);
        }
    }
    Ok(w)
}

/// `i;..` string of the first `k` images, for messages.
pub fn chain_string(ii: &IsaImages, k: usize) -> String {
    format_image_checksums(&ii.checksums(k))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let jars: Vec<String> = ["/apex/com.android.art/javalib/core-oj.jar", "/apex/com.android.art/javalib/core-libart.jar", "/system/framework/framework.jar"].iter().map(|s| s.to_string()).collect();
        assert_eq!(component_names(&jars, true, false), vec!["boot", "boot-core-libart", "boot-framework"]);
        assert_eq!(component_names(&jars[2..], false, false), vec!["boot-framework"]);
        assert_eq!(component_names(&jars[1..], false, true), vec!["boot-core-libart"]);
        assert_eq!(stem("/a/b/android.hidl.base-V1.0-java.jar"), "android.hidl.base-V1.0-java");
    }

    #[test]
    fn environ() {
        let m = parse_environ("on early-init\n    export ANDROID_ROOT /system\n    export BOOTCLASSPATH /system/framework/core-oj.jar:/system/framework/framework.jar\n");
        assert_eq!(m.get("ANDROID_ROOT").map(String::as_str), Some("/system"));
        assert_eq!(super::super::oat::split_path(&m["BOOTCLASSPATH"]).len(), 2);
    }
}
