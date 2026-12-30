//! Release stage, run after the images are built (old engine order):
//! post-build scripts, then the release package the device recipe asks for in
//! `DEVICE_BUILD_OUTPUT` (`dynamic_zip`: block OTA zip with updater script,
//! `super_zip`: the out dir zipped with `release/super_zip/` extras).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use tgzx_sign::signers::ota::{self, OtaKey};

use crate::config::{list, read_config};
use crate::images::SUPER_RESERVE;
use crate::scripts::{ordered, run_post_build};
use crate::updater_text::{ui_print, UpdaterText};
use crate::{io, PError, PResult, Recipe};

/// Group every partition of a dynamic zip goes into.
pub const DYNAMIC_GROUP: &str = "tgzx_dynamic_partitions";
/// Block size of transfer lists.
pub const BLOCK: usize = 4096;
/// Most blocks one `new` command writes (recovery shows progress per command).
pub const NEW_CHUNK: usize = 1024;
/// Magic of a `.tbp` new-data file: `TBP1`, version byte, 12-byte nonce, then the
/// brotli stream XORed with ChaCha20 (IETF, block counter from 0).
pub const TBP_MAGIC: &[u8; 4] = b"TBP1";
pub const TBP_VERSION: u8 = 1;
/// Header bytes of version 1 before the encrypted brotli stream (also the part of the
/// version 2 header before the chunk size). New files are version 2: [`crate::tbp`].
pub const TBP_HEADER: usize = 17;
/// Key slot of our updater (the updater reads the same layout): this magic,
/// mask A (32), mask B (32), flags (u32 LE, 1 = key present). The key is
/// `A ^ B ^ KEY_SLOT_CONST`. The template ships with an empty slot; every zip gets a copy
/// with the builder's key written into it.
pub const KEY_SLOT_MAGIC: &[u8; 16] = b"TGZX_TBP_KSLOT01";
/// Constant compiled into the updater's key slot code.
pub const KEY_SLOT_CONST: &[u8; 32] = b"tgzxPortKit/tbp-key-mask/v1-2026";
/// Bytes of the slot after the magic.
const SLOT_BODY: usize = 32 + 32 + 4;

/// Where `tgzx key init` puts the key: `$TGZX_TBP_KEY`, else `~/.config/tgzx/tbp.key`.
pub fn default_tbp_key_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("TGZX_TBP_KEY") {
        return Some(PathBuf::from(p));
    }
    Some(std::env::home_dir()?.join(".config/tgzx/tbp.key"))
}

/// Creates a random key at `path` (dir 0700, file 0600). Refuses to replace an existing
/// key unless `force`. Returns the fingerprint.
pub fn init_tbp_key(path: &Path, force: bool) -> PResult<String> {
    if path.exists() && !force {
        return Err(PError::Config(format!("{}: a tbp key exists; --force replaces it", path.display())));
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    io(dir, std::fs::create_dir_all(dir))?;
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key).map_err(|e| PError::Io { path: path.to_path_buf(), err: std::io::Error::other(e) })?;
    let tmp = path.with_extension("key.part");
    {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            o.mode(0o600);
            io(dir, std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)))?;
        }
        let mut f = io(&tmp, o.open(&tmp))?;
        io(&tmp, f.write_all(&key))?;
        io(&tmp, f.sync_all())?;
    }
    io(path, std::fs::rename(&tmp, path))?;
    Ok(key_fingerprint(&key))
}

fn slot_offset(bin: &[u8]) -> PResult<usize> {
    let hits: Vec<usize> = bin.windows(KEY_SLOT_MAGIC.len()).enumerate().filter(|(_, w)| w == KEY_SLOT_MAGIC).map(|(i, _)| i).collect();
    match hits.as_slice() {
        [i] if bin.len() >= i + KEY_SLOT_MAGIC.len() + SLOT_BODY => Ok(i + KEY_SLOT_MAGIC.len()),
        [] => Err(PError::Config("update-binary has no tbp key slot (not our updater?)".into())),
        [_] => Err(PError::Config("update-binary: tbp key slot is truncated".into())),
        _ => Err(PError::Config(format!("update-binary: tbp key slot magic found {} times", hits.len()))),
    }
}

/// Writes `key` into the empty key slot of an updater image: random mask A,
/// `B = key ^ A ^ KEY_SLOT_CONST`, flags 1. Refuses a slot that already holds a key.
pub fn inject_tbp_key(bin: &mut [u8], key: &[u8; 32]) -> PResult<()> {
    let o = slot_offset(bin)?;
    if bin[o..o + SLOT_BODY].iter().any(|&b| b != 0) {
        return Err(PError::Config("update-binary: tbp key slot is not empty".into()));
    }
    let mut a = [0u8; 32];
    getrandom::getrandom(&mut a).map_err(|e| PError::Config(format!("random: {e}")))?;
    for i in 0..32 {
        bin[o + i] = a[i];
        bin[o + 32 + i] = key[i] ^ a[i] ^ KEY_SLOT_CONST[i];
    }
    bin[o + 64..o + 68].copy_from_slice(&1u32.to_le_bytes());
    Ok(())
}

/// The key in an updater's slot, `None` when the slot is empty.
pub fn extract_tbp_key(bin: &[u8]) -> PResult<Option<[u8; 32]>> {
    let o = slot_offset(bin)?;
    if u32::from_le_bytes(bin[o + 64..o + 68].try_into().unwrap()) != 1 {
        return Ok(None);
    }
    let mut k = [0u8; 32];
    for i in 0..32 {
        k[i] = bin[o + i] ^ bin[o + 32 + i] ^ KEY_SLOT_CONST[i];
    }
    Ok(Some(k))
}

/// How the `new` blocks of a partition are stored in a dynamic zip
/// (`DEVICE_RELEASE_NEW_DATA_FORMAT`).
#[derive(Clone)]
pub enum NewData {
    /// `<p>.new.dat.br`: plain brotli, read by any AOSP updater.
    Br,
    /// `<p>.tbp`: version 2, independent brotli frames of 16 MiB raw data compressed in
    /// parallel, encrypted with ChaCha20 ([`crate::tbp`]); read only by our updater.
    Tbp { key: [u8; 32] },
}

impl NewData {
    /// Zip entry name of a partition's new data.
    pub fn file_name(&self, part: &str) -> String {
        match self {
            NewData::Br => format!("{part}.new.dat.br"),
            NewData::Tbp { .. } => format!("{part}.tbp"),
        }
    }
}

/// Reads a raw 32-byte key file.
pub fn read_tbp_key(path: &Path) -> PResult<[u8; 32]> {
    let b = std::fs::read(path).map_err(|e| {
        PError::Config(format!("{}: cannot read the tbp key ({e}); run `tgzx key init` or set TGZX_TBP_KEY", path.display()))
    })?;
    b.as_slice()
        .try_into()
        .map_err(|_| PError::Config(format!("{}: tbp key must be 32 raw bytes, found {}", path.display(), b.len())))
}

/// First 8 hex digits of sha256(key): names a key without showing it.
pub fn key_fingerprint(key: &[u8; 32]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(key).iter().take(4).map(|b| format!("{b:02x}")).collect()
}

fn chacha(key: &[u8; 32], nonce: &[u8; 12]) -> chacha20::ChaCha20 {
    use chacha20::cipher::KeyIvInit;
    chacha20::ChaCha20::new(key.into(), nonce.into())
}

/// Writes a version 1 `.tbp` header, then encrypts everything written through it (one
/// brotli stream; new files use the chunked version 2, [`crate::tbp::TbpV2Writer`]).
pub struct TbpWriter<W: Write> {
    inner: W,
    cipher: chacha20::ChaCha20,
    buf: Vec<u8>,
}

impl<W: Write> TbpWriter<W> {
    pub fn new(mut inner: W, key: &[u8; 32], nonce: [u8; 12]) -> std::io::Result<Self> {
        inner.write_all(TBP_MAGIC)?;
        inner.write_all(&[TBP_VERSION])?;
        inner.write_all(&nonce)?;
        Ok(Self { inner, cipher: chacha(key, &nonce), buf: Vec::new() })
    }

    /// Header with a random nonce.
    pub fn with_random_nonce(inner: W, key: &[u8; 32]) -> std::io::Result<Self> {
        let mut nonce = [0u8; 12];
        getrandom::getrandom(&mut nonce).map_err(std::io::Error::other)?;
        Self::new(inner, key, nonce)
    }

    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for TbpWriter<W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        use chacha20::cipher::StreamCipher;
        self.buf.clear();
        self.buf.extend_from_slice(data);
        self.cipher.apply_keystream(&mut self.buf);
        self.inner.write_all(&self.buf)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Checks the `.tbp` header, then decrypts what is read through it.
pub struct TbpReader<R: Read> {
    inner: R,
    cipher: chacha20::ChaCha20,
}

impl<R: Read> TbpReader<R> {
    pub fn new(mut inner: R, key: &[u8; 32]) -> PResult<Self> {
        let mut h = [0u8; TBP_HEADER];
        inner.read_exact(&mut h).map_err(|e| PError::Input(format!("tbp header: {e}")))?;
        if &h[..4] != TBP_MAGIC || h[4] != TBP_VERSION {
            return Err(PError::Input(format!(
                "not a TBP1 version {TBP_VERSION} new-data file (magic {:02x?}, version {})",
                &h[..4],
                h[4]
            )));
        }
        let nonce: [u8; 12] = h[5..].try_into().unwrap();
        Ok(Self { inner, cipher: chacha(key, &nonce) })
    }
}

impl<R: Read> Read for TbpReader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        use chacha20::cipher::StreamCipher;
        let n = self.inner.read(out)?;
        self.cipher.apply_keystream(&mut out[..n]);
        Ok(n)
    }
}

/// Slot a zip writes. `Auto` writes names without slot suffix and lets our updater pick the
/// running slot (A/B) or no slot (non-A/B); `A`/`B` write explicit `_a`/`_b` names, which
/// the updater uses as they are on any slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TargetSlot {
    #[default]
    Auto,
    A,
    B,
}

impl TargetSlot {
    /// `auto` (also `none` and empty), `a`/`_a`, `b`/`_b`, any case.
    pub fn parse(v: &str) -> PResult<Self> {
        match v.trim().to_lowercase().as_str() {
            "" | "auto" | "none" => Ok(Self::Auto),
            "a" | "_a" => Ok(Self::A),
            "b" | "_b" => Ok(Self::B),
            other => Err(PError::Config(format!("target slot {other:?}: expected auto, a or b"))),
        }
    }

    /// `""` for auto, else `_a`/`_b`.
    pub fn suffix(self) -> &'static str {
        match self {
            Self::Auto => "",
            Self::A => "_a",
            Self::B => "_b",
        }
    }

    /// `name` as the zip writes it: unchanged in auto, else with the explicit suffix
    /// (also when `name` itself already ends in `_a`/`_b`: that is part of the base name).
    pub fn name(self, name: &str) -> String {
        format!("{name}{}", self.suffix())
    }
}

/// True when `name` ends in `_a`/`_b` (longer than 2 characters), the updater's rule for
/// an explicit slot name.
pub fn has_slot_suffix(name: &str) -> bool {
    name.len() > 2 && (name.ends_with("_a") || name.ends_with("_b"))
}

/// In auto mode a base name that ends in `_a`/`_b` would be taken as an explicit slot by the
/// updater; such zips must name the slot.
pub fn check_auto_names<'a>(slot: TargetSlot, names: impl IntoIterator<Item = &'a String>) -> PResult<()> {
    if slot != TargetSlot::Auto {
        return Ok(());
    }
    let bad: Vec<&String> = names.into_iter().filter(|n| has_slot_suffix(n)).collect();
    if bad.is_empty() {
        return Ok(());
    }
    Err(PError::Config(format!(
        "partition name(s) {bad:?} end in _a/_b, which the updater reads as an explicit slot; set the target slot (a or b)"
    )))
}

/// `DEVICE_RELEASE_TARGET_SLOT` (`auto` when unset).
pub fn target_slot(r: &Recipe) -> PResult<TargetSlot> {
    TargetSlot::parse(r.device_cfg.get("DEVICE_RELEASE_TARGET_SLOT").map(String::as_str).unwrap_or(""))
        .map_err(|e| PError::Config(format!("DEVICE_RELEASE_TARGET_SLOT: {e}")))
}

/// A partition of a dynamic zip: name without slot suffix, image size.
#[derive(Debug, Clone)]
pub struct OtaPart {
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
pub struct FinishOptions {
    /// Tools directory passed to post-build scripts.
    pub tools: PathBuf,
    /// Build date for the updater script, `dd/mm/yyyy`.
    pub date: String,
    /// Package name: `<project>.zip` / `<project>_ota.zip`.
    pub project: String,
    /// Raw 32-byte key for `tbp` new data, written into the zip's copy of the updater.
    /// Only read when a dynamic zip uses `tbp`.
    pub tbp_key: Option<PathBuf>,
    /// Signed vbmeta images (name, file) that belong to the partition images.
    pub vbmeta: Vec<(String, PathBuf)>,
    /// Signs the finished zips.
    pub ota_key: Option<OtaKey>,
}

#[derive(Debug, Default)]
pub struct FinishReport {
    /// Zips written, in the out dir.
    pub packages: Vec<PathBuf>,
    /// Post-build scripts that ran.
    pub scripts: usize,
    pub warnings: Vec<String>,
    /// New-data format of the dynamic zip: `br` or `tbp (key <fingerprint>)`.
    pub new_data: Option<String>,
}

/// `DEVICE_BUILD_OUTPUT` entries (`super_zip`, `dynamic_zip`, ...).
pub fn output_packages(r: &Recipe) -> BTreeSet<String> {
    list(&r.device_cfg, "DEVICE_BUILD_OUTPUT").into_iter().collect()
}

/// False when the build ships partitions as a dynamic zip instead of a super image
/// (release builds with `dynamic_zip` and no `super_zip`).
pub fn wants_super(r: &Recipe) -> bool {
    let o = output_packages(r);
    !(r.is_release() && o.contains("dynamic_zip") && !o.contains("super_zip"))
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Today as `dd/mm/yyyy` (UTC).
pub fn today() -> String {
    civil(now_secs())
}

/// Now as `yyyy-mm-dd_HH-MM-SS` (UTC), the old engine's project-name stamp.
pub fn stamp() -> String {
    let secs = now_secs();
    let d = civil(secs);
    let (dd, mm, yy) = (&d[0..2], &d[3..5], &d[6..]);
    let t = secs % 86_400;
    format!("{yy}-{mm}-{dd}_{:02}-{:02}-{:02}", t / 3600, t / 60 % 60, t % 60)
}

/// `dd/mm/yyyy` of a Unix time (UTC).
fn civil(secs: u64) -> String {
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{d:02}/{m:02}/{y}")
}

fn range_str(r: &[(usize, usize)]) -> String {
    let mut s = (r.len() * 2).to_string();
    for (a, b) in r {
        s.push_str(&format!(",{a},{b}"));
    }
    s
}

/// Full-image block OTA data (transfer list version 4): writes the image's non-zero
/// blocks to `new_dat` and returns the transfer list (`new` for those blocks, `zero`
/// for the rest; no stash, no patches). The image must be raw and 4096-byte aligned.
pub fn img2sdat(img: &Path, new_dat: &mut dyn Write) -> PResult<String> {
    let len = io(img, std::fs::metadata(img))?.len();
    if len % BLOCK as u64 != 0 {
        return Err(PError::Input(format!("{}: size {len} is not a multiple of {BLOCK}", img.display())));
    }
    let blocks = (len / BLOCK as u64) as usize;
    let mut f = BufReader::with_capacity(1 << 20, io(img, File::open(img))?);
    let mut magic = [0u8; 4];
    let mut buf = vec![0u8; BLOCK];
    let mut new_cmds: Vec<Vec<(usize, usize)>> = Vec::new();
    let mut cur: Vec<(usize, usize)> = Vec::new();
    let mut cur_n = 0;
    let mut zeros: Vec<(usize, usize)> = Vec::new();
    for b in 0..blocks {
        io(img, f.read_exact(&mut buf))?;
        if b == 0 {
            magic.copy_from_slice(&buf[..4]);
            if u32::from_le_bytes(magic) == tgzx_fs::sparse::SPARSE_MAGIC {
                return Err(PError::Input(format!("{}: sparse image, expected raw", img.display())));
            }
        }
        if buf.iter().all(|&x| x == 0) {
            match zeros.last_mut() {
                Some(r) if r.1 == b => r.1 += 1,
                _ => zeros.push((b, b + 1)),
            }
            continue;
        }
        io(img, new_dat.write_all(&buf))?;
        match cur.last_mut() {
            Some(r) if r.1 == b => r.1 += 1,
            _ => cur.push((b, b + 1)),
        }
        cur_n += 1;
        if cur_n == NEW_CHUNK {
            new_cmds.push(std::mem::take(&mut cur));
            cur_n = 0;
        }
    }
    if !cur.is_empty() {
        new_cmds.push(cur);
    }
    let mut out = format!("4\n{blocks}\n0\n0\n");
    for c in &new_cmds {
        out.push_str(&format!("new {}\n", range_str(c)));
    }
    if !zeros.is_empty() {
        out.push_str(&format!("zero {}\n", range_str(&zeros)));
    }
    Ok(out)
}

/// [`write_block_ota`] for several `(name, image)` pairs at once, one thread per partition
/// (the `.tbp` frames of all of them share one compression pool). Returns the new-data file
/// names in input order.
pub fn write_block_otas(parts: &[(String, PathBuf)], dir: &Path, fmt: &NewData) -> PResult<Vec<String>> {
    std::thread::scope(|s| {
        let hs: Vec<_> = parts.iter().map(|(p, img)| s.spawn(move || write_block_ota(img, dir, p, fmt))).collect();
        hs.into_iter().map(|h| h.join().unwrap_or_else(|_| Err(PError::Config("packaging thread panicked".into())))).collect()
    })
}

/// `<dir>/<name>.transfer.list`, the new data (brotli quality 6, `<name>.new.dat.br`
/// as one stream, or `<name>.tbp` version 2 compressed in parallel) and an empty
/// `<name>.patch.dat` for one raw image. Returns the new-data file name.
pub fn write_block_ota(img: &Path, dir: &Path, name: &str, fmt: &NewData) -> PResult<String> {
    let file_name = fmt.file_name(name);
    let nd = dir.join(&file_name);
    let file = BufWriter::with_capacity(1 << 20, io(&nd, File::create(&nd))?);
    let list = match fmt {
        NewData::Br => {
            let mut enc = brotli::CompressorWriter::new(file, 1 << 16, crate::tbp::BROTLI_QUALITY, crate::tbp::BROTLI_LGWIN);
            let list = img2sdat(img, &mut enc)?;
            io(&nd, enc.flush())?;
            io(&nd, enc.into_inner().flush())?;
            list
        }
        NewData::Tbp { key } => {
            let mut w = crate::tbp::TbpV2Writer::with_random_nonce(file, key)?;
            let list = img2sdat(img, &mut w)?;
            io(&nd, io(&nd, w.finish())?.flush())?;
            list
        }
    };
    let tl = dir.join(format!("{name}.transfer.list"));
    io(&tl, std::fs::write(&tl, list))?;
    let pd = dir.join(format!("{name}.patch.dat"));
    io(&pd, std::fs::write(&pd, b""))?;
    Ok(file_name)
}

/// sdat2img for a dynamic zip: rebuilds partition `part` from `<part>.transfer.list` and
/// its new data (`<part>.tbp` version 1 or 2 with `key`, `<part>.new.dat.br`, `<part>.image.7z` or a
/// plain `<part>.new.dat`) into `out`. Fails when the data does not decode or does not
/// match the list exactly.
pub fn rebuild_from_ota(zip: &Path, part: &str, key: Option<&[u8; 32]>, out: &Path) -> PResult<()> {
    let zerr = |e: zip::result::ZipError| PError::Io { path: zip.to_path_buf(), err: std::io::Error::other(e) };
    let mut a = zip::ZipArchive::new(io(zip, File::open(zip))?).map_err(zerr)?;
    let mut list = String::new();
    io(zip, a.by_name(&format!("{part}.transfer.list")).map_err(zerr)?.read_to_string(&mut list))?;
    let names: Vec<String> = a.file_names().map(String::from).collect();
    let pick = [format!("{part}.tbp"), format!("{part}.new.dat.br"), format!("{part}.image.7z"), format!("{part}.new.dat")]
        .into_iter()
        .find(|n| names.contains(n))
        .ok_or_else(|| PError::Input(format!("{}: no new data for {part}", zip.display())))?;
    let entry = a.by_name(&pick).map_err(zerr)?;
    let mut data: Box<dyn Read> = if pick.ends_with(".tbp") {
        let key = key.ok_or_else(|| PError::Config(format!("{pick}: a tbp key is needed")))?;
        crate::tbp::tbp_new_data_reader(entry, key)?
    } else if pick.ends_with(".new.dat") {
        Box::new(entry)
    } else {
        Box::new(brotli::Decompressor::new(entry, 1 << 16))
    };
    let bad = |m: String| PError::Input(format!("{}: {part}: {m}", zip.display()));
    let mut lines = list.lines();
    let version = lines.next().unwrap_or("");
    if !matches!(version, "1" | "2" | "3" | "4") {
        return Err(bad(format!("transfer list version {version:?}")));
    }
    let total: u64 = lines.next().and_then(|v| v.parse().ok()).ok_or_else(|| bad("transfer list block count".into()))?;
    if version != "1" {
        lines.next();
        lines.next();
    }
    // `total` counts the blocks written, not the image size: a vendor full OTA leaves
    // holes and writes or zeroes blocks past it. The image covers every range.
    let mut cmds = Vec::new();
    let mut end = total;
    for l in lines {
        let (cmd, arg) = l.split_once(' ').ok_or_else(|| bad(format!("bad line {l:?}")))?;
        let v: Vec<u64> = arg.split(',').map(|x| x.parse()).collect::<Result<_, _>>().map_err(|_| bad(format!("bad ranges {l:?}")))?;
        if v.is_empty() || v[0] as usize != v.len() - 1 || v[0] % 2 != 0 {
            return Err(bad(format!("bad ranges {l:?}")));
        }
        if !matches!(cmd, "new" | "zero" | "erase") {
            return Err(bad(format!("command {cmd} is not a full-image command")));
        }
        for c in v[1..].chunks(2) {
            if c[0] > c[1] {
                return Err(bad(format!("bad range {}-{}", c[0], c[1])));
            }
            end = end.max(c[1]);
        }
        cmds.push((cmd, v));
    }
    let f = io(out, File::create(out))?;
    io(out, f.set_len(end * BLOCK as u64))?;
    let mut w = BufWriter::with_capacity(1 << 20, f);
    let mut buf = vec![0u8; BLOCK];
    let zero = vec![0u8; BLOCK];
    for (cmd, v) in cmds {
        for c in v[1..].chunks(2) {
            let (s, e) = (c[0], c[1]);
            use std::io::{Seek, SeekFrom};
            io(out, w.seek(SeekFrom::Start(s * BLOCK as u64)))?;
            for _ in s..e {
                if cmd == "new" {
                    data.read_exact(&mut buf).map_err(|e| bad(format!("new data: {e}")))?;
                    io(out, w.write_all(&buf))?;
                } else {
                    io(out, w.write_all(&zero))?;
                }
            }
        }
    }
    let mut rest = [0u8; 1];
    if data.read(&mut rest).map_err(|e| bad(format!("new data: {e}")))? != 0 {
        return Err(bad("new data is longer than the transfer list".into()));
    }
    io(out, w.flush())?;
    drop(w);
    grow_to_ext4_size(out)
}

/// Extends a rebuilt image to the size its ext4 superblock records (a block OTA need not
/// write the zeroed tail of the filesystem). Other images are left as they are.
fn grow_to_ext4_size(img: &Path) -> PResult<()> {
    use std::io::{Seek, SeekFrom};
    let mut f = io(img, std::fs::OpenOptions::new().read(true).write(true).open(img))?;
    let mut sb = [0u8; 1024];
    if f.seek(SeekFrom::Start(1024)).is_err() || f.read_exact(&mut sb).is_err() || sb[56..58] != [0x53, 0xef] {
        return Ok(());
    }
    let le = |o: usize| u32::from_le_bytes(sb[o..o + 4].try_into().unwrap()) as u64;
    let block = 1024u64 << le(24).min(6);
    let hi = if le(0x60) & 0x80 != 0 { le(0x150) } else { 0 };
    let size = (le(4) | (hi << 32)) * block;
    let len = io(img, f.metadata())?.len();
    if size > len {
        io(img, f.set_len(size))?;
    }
    Ok(())
}

/// `dynamic_partitions_op_list`: drop all groups of the slot, one group of `super_size`,
/// every partition added and grown to its image size. In auto mode names carry no slot
/// suffix: our updater adds the running one and `remove_all_groups` then removes only that
/// slot's groups and partitions (on A/B); with an explicit slot the names carry it and
/// `remove_all_groups _a|_b` names the slot.
pub fn op_list(parts: &[OtaPart], super_size: u64, slot: TargetSlot) -> String {
    let group = slot.name(DYNAMIC_GROUP);
    let mut v = match slot {
        TargetSlot::Auto => vec![
            "# Remove the dynamic partitions and groups of the slot being flashed (the updater picks it)".to_string(),
            "remove_all_groups".into(),
        ],
        _ => vec![
            format!("# Remove the dynamic partitions and groups of slot {}", slot.suffix()),
            format!("remove_all_groups {}", slot.suffix()),
        ],
    };
    v.push(format!("# Add group {group} with maximum size {super_size}"));
    v.push(format!("add_group {group} {super_size}"));
    for p in parts {
        let name = slot.name(&p.name);
        v.push(format!("# Add partition {name} to group {group}"));
        v.push(format!("add {name} {group}"));
        v.push(format!("# Grow partition {name} from 0 to {}", p.size));
        v.push(format!("resize {name} {}", p.size));
    }
    v.join("\n")
}

/// The old engine's updater script: banner, model check, dynamic partition update, one
/// block_image_update per partition, then `extras` (`(file, partition)`) written raw to the
/// partition's by-name device (`block_by_name()`).
/// `new_data_suffix` names each partition's new data `<p>.<suffix>`.
/// `slot`: in auto mode the updater flashes the running slot (no slot check; names without
/// suffix); with an explicit slot the names carry it and the script checks that the device
/// is A/B. Extras that already end in `_a`/`_b` are written as named.
#[allow(clippy::too_many_arguments)]
pub fn updater_script(
    models: &[String],
    rom: &str,
    device: &str,
    date: &str,
    parts: &[String],
    new_data_suffix: &str,
    extras: &[(String, String)],
    slot: TargetSlot,
    text: &UpdaterText,
) -> String {
    let conds: Vec<String> = models.iter().map(|m| format!("getprop(\"ro.product.model\") == \"{m}\"")).collect();
    let assert_line = format!(
        "({}) || abort(\"E3004: This package is for \\\"{}\\\" model; this is a \\\"\" + getprop(\"ro.product.model\") + \"\\\".\");",
        conds.join(" || "),
        models.join(",")
    );
    let mut v: Vec<String> = text.banner().iter().map(|l| ui_print(l)).collect();
    v.push(assert_line);
    if slot != TargetSlot::Auto {
        let sfx = slot.suffix();
        v.push(format!("ui_print(\"Target slot: {sfx} (set by this package)\");"));
        v.push(format!(
            "(get_slot_suffix() != \"\") || abort(\"E3004: This package writes slot {sfx} of an A/B device; this device has no slots.\");"
        ));
    }
    v.push(format!("ui_print(\"Flashing {rom} for {device}\");"));
    v.push("ui_print(\"This Port made using Guzram's tgzxPortKit tool\");".into());
    v.push(format!("ui_print(\"Build {date}\");"));
    v.push("ui_print(\"================================\");".into());
    v.push("run_program(\"/sbin/mkdir\", \"-p\", \"/tmp/tgzxguzram\");".into());
    v.push("# --- Start patching dynamic partitions ---".into());
    v.extend(["".into(), "".into(), "".into()]);
    v.push("# Update dynamic partition metadata".into());
    v.push("".into());
    v.push("assert(update_dynamic_partitions(package_extract_file(\"dynamic_partitions_op_list\")));".into());
    for p in parts {
        v.push("".into());
        v.push(format!("# Patch partition {p}"));
        v.push("".into());
        v.push(format!("ui_print(\"Patching {p} image unconditionally...\");"));
        v.push("show_progress(0.100000, 0);".into());
        v.push(format!(
            "block_image_update(map_partition(\"{}\"), package_extract_file(\"{p}.transfer.list\"), \"{p}.{new_data_suffix}\", \"{p}.patch.dat\") ||",
            slot.name(p)
        ));
        v.push(format!("  abort(\"E1001: Failed to update {p} image.\");"));
    }
    v.extend(["".into(), "# Additional Files".into(), "".into()]);
    for (file, part) in extras {
        let target = if has_slot_suffix(part) { part.clone() } else { slot.name(part) };
        v.push(format!("ui_print(\"Patching {target} image unconditionally...\");"));
        v.push(format!("package_extract_file(\"{file}\", block_by_name(\"{target}\"));"));
    }
    v.push("ui_print(\"================================\");".into());
    v.push("ui_print(\"Flash done! Enjooy\");".into());
    v.push("set_progress(1.000000);".into());
    v.extend(text.footer.iter().map(|l| ui_print(l)));
    v.join("\n")
}

/// Default directory of a flat device's by-name block links (recoveries of SDK 27-29
/// devices often lack `/dev/block/by-name`).
pub const FLAT_BLOCK_DIR: &str = "/dev/block/bootdevice/by-name";

/// What a `flat_zip` writes and where.
#[derive(Debug, Clone, Default)]
pub struct FlatScript {
    /// `ro.product.device` / `ro.build.product` values the zip accepts (empty: no check).
    pub devices: Vec<String>,
    /// `ro.product.model` values the zip accepts (empty: no check).
    pub models: Vec<String>,
    pub rom: String,
    pub device: String,
    pub date: String,
    /// By-name directory of the block devices.
    pub block_dir: String,
    /// `(image name, target partition)`: block OTA data `<image>.transfer.list` etc.
    pub parts: Vec<(String, String)>,
    pub new_data_suffix: String,
    /// `(file, target partition)` written raw (boot.img and recipe extras).
    pub raw: Vec<(String, String)>,
    pub text: UpdaterText,
}

/// `DEVICE_FLAT_PARTITION_MAP` (`system:system2,boot:boot2`): the partition each image
/// goes to; images not listed go to the partition of their own name.
pub fn flat_partition_map(r: &Recipe) -> PResult<BTreeMap<String, String>> {
    let mut m = BTreeMap::new();
    for item in list(&r.device_cfg, "DEVICE_FLAT_PARTITION_MAP") {
        let (from, to) = item
            .split_once(':')
            .map(|(a, b)| (a.trim(), b.trim()))
            .filter(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('/'))
            .ok_or_else(|| PError::Config(format!("DEVICE_FLAT_PARTITION_MAP: bad item {item:?}, expected image:partition")))?;
        m.insert(from.to_string(), to.to_string());
    }
    Ok(m)
}

/// Updater script of a `flat_zip`: banner, device/model checks, every target unmounted,
/// one block_image_update per partition image on `<block_dir>/<target>`, then the raw
/// files. No dynamic partition metadata is touched.
pub fn flat_updater_script(f: &FlatScript) -> String {
    let mut v: Vec<String> = f.text.banner().iter().map(|l| ui_print(l)).collect();
    let q = |x: &str| x.replace('\\', "\\\\").replace('"', "\\\"");
    if !f.devices.is_empty() {
        let conds: Vec<String> = f
            .devices
            .iter()
            .map(|d| format!("getprop(\"ro.product.device\") == \"{0}\" || getprop(\"ro.build.product\") == \"{0}\"", q(d)))
            .collect();
        v.push(format!(
            "({}) || abort(\"E3004: This package is for \\\"{}\\\" devices; this is a \\\"\" + getprop(\"ro.product.device\") + \"\\\".\");",
            conds.join(" || "),
            q(&f.devices.join(","))
        ));
    }
    if !f.models.is_empty() {
        let conds: Vec<String> = f.models.iter().map(|m| format!("getprop(\"ro.product.model\") == \"{}\"", q(m))).collect();
        v.push(format!(
            "({}) || abort(\"E3004: This package is for \\\"{}\\\" model; this is a \\\"\" + getprop(\"ro.product.model\") + \"\\\".\");",
            conds.join(" || "),
            q(&f.models.join(","))
        ));
    }
    v.push(format!("ui_print(\"Flashing {} for {}\");", q(&f.rom), q(&f.device)));
    v.push("ui_print(\"This Port made using Guzram's tgzxPortKit tool\");".into());
    v.push(format!("ui_print(\"Build {}\");", q(&f.date)));
    v.push("ui_print(\"================================\");".into());
    for (_, target) in &f.parts {
        v.push(format!("ifelse(is_mounted(\"/{target}\"), unmount(\"/{target}\"));"));
    }
    for (img, target) in &f.parts {
        v.push("".into());
        v.push(format!("# Patch partition {target}"));
        v.push(format!("ui_print(\"Patching {target} image unconditionally...\");"));
        v.push("show_progress(0.100000, 0);".into());
        v.push(format!(
            "block_image_update(\"{}/{target}\", package_extract_file(\"{img}.transfer.list\"), \"{img}.{}\", \"{img}.patch.dat\") ||",
            f.block_dir, f.new_data_suffix
        ));
        v.push(format!("  abort(\"E1001: Failed to update {target} image.\");"));
    }
    v.extend(["".into(), "# Additional Files".into(), "".into()]);
    for (file, target) in &f.raw {
        v.push(format!("ui_print(\"Patching {target} image unconditionally...\");"));
        v.push(format!("package_extract_file(\"{file}\", \"{}/{target}\");", f.block_dir));
    }
    v.push("ui_print(\"================================\");".into());
    v.push("ui_print(\"Flash done! Enjooy\");".into());
    v.push("set_progress(1.000000);".into());
    v.extend(f.text.footer.iter().map(|l| ui_print(l)));
    v.join("\n")
}

/// A zip that rewrites only some logical partitions of one slot (e.g. `vendor_b`) and
/// leaves the super metadata alone.
#[derive(Clone)]
pub struct PartialOptions {
    /// `ro.product.model` values the zip accepts.
    pub models: Vec<String>,
    /// Banner text: what is flashed for which device.
    pub label: String,
    /// Build date, `dd/mm/yyyy`.
    pub date: String,
    /// Slot suffix of the target partitions: `_a`, `_b`, or empty for auto (the updater
    /// writes the running slot's partitions, or the only ones on non-A/B).
    pub slot: String,
    /// Partition name (no suffix) and its raw image.
    pub parts: Vec<(String, PathBuf)>,
    pub fmt: NewData,
    /// update-binary template (our updater; the tbp key goes into the zip's copy).
    pub updater: PathBuf,
    /// Signs the finished zip.
    pub ota_key: Option<OtaKey>,
}

/// Updater script of a partial zip: banner and model check, then per partition a size
/// check of the existing logical partition `<p><slot>` and a block_image_update into it.
/// With a slot the full name is mapped, so the running slot does not matter; without one
/// the updater maps the running slot's partition. No dynamic partition update, no slot
/// check, no raw by-name writes.
pub fn partial_updater_script(o: &PartialOptions, sizes: &[u64]) -> String {
    let conds: Vec<String> = o.models.iter().map(|m| format!("getprop(\"ro.product.model\") == \"{m}\"")).collect();
    let mut v = vec![
        "ui_print(\"================================\");".to_string(),
        format!("ui_print(\"tgzx partial update: {}\");", o.label),
        format!("ui_print(\"Build {}\");", o.date),
        "ui_print(\"================================\");".into(),
        "ui_print(\"Checking Device Model...\");".into(),
        format!(
            "({}) || abort(\"E3004: This package is for \\\"{}\\\" model; this is a \\\"\" + getprop(\"ro.product.model\") + \"\\\".\");",
            conds.join(" || "),
            o.models.join(",")
        ),
    ];
    for ((p, _), size) in o.parts.iter().zip(sizes) {
        let full = format!("{p}{}", o.slot);
        let nd = o.fmt.file_name(p);
        v.push(String::new());
        if o.slot.is_empty() {
            v.push(format!("ui_print(\"Checking {p} of the current slot (\" + get_slot_suffix() + \")...\");"));
        } else {
            v.push(format!("ui_print(\"Checking {full}...\");"));
        }
        v.push(format!(
            "!less_than_int(block_device_size(map_logical_partition(\"{full}\")), \"{size}\") || abort(\"E3005: {full} is smaller than the {size}-byte image\");"
        ));
        v.push(format!("ui_print(\"Patching {full} image unconditionally...\");"));
        v.push("show_progress(0.900000, 0);".into());
        v.push(format!(
            "block_image_update(map_logical_partition(\"{full}\"), package_extract_file(\"{p}.transfer.list\"), \"{nd}\", \"{p}.patch.dat\") ||"
        ));
        v.push(format!("  abort(\"E1001: Failed to update {full} image.\");"));
    }
    v.push("set_progress(1.000000);".into());
    v.push("ui_print(\"Done.\");".into());
    v.join("\n")
}

/// Writes a partial zip (see [`PartialOptions`]) to `zip`, staging in `stage`.
pub fn partial_zip(o: &PartialOptions, zip: &Path, stage: &Path) -> PResult<()> {
    if o.parts.is_empty() {
        return Err(PError::Config("a partial zip needs at least one partition".into()));
    }
    if stage.exists() {
        io(stage, std::fs::remove_dir_all(stage))?;
    }
    io(stage, std::fs::create_dir_all(stage))?;
    let mut sizes = Vec::new();
    for (_, img) in &o.parts {
        sizes.push(io(img, std::fs::metadata(img))?.len());
    }
    write_block_otas(&o.parts, stage, &o.fmt)?;
    let ub = stage.join("META-INF/com/google/android/update-binary");
    io(&ub, std::fs::create_dir_all(ub.parent().unwrap()))?;
    let mut bin = io(&o.updater, std::fs::read(&o.updater))?;
    if let NewData::Tbp { key } = &o.fmt {
        inject_tbp_key(&mut bin, key).map_err(|e| PError::Config(format!("{}: {e}", o.updater.display())))?;
    }
    io(&ub, std::fs::write(&ub, bin))?;
    let us = stage.join("META-INF/com/google/android/updater-script");
    io(&us, std::fs::write(&us, partial_updater_script(o, &sizes)))?;
    zip_dir(stage, zip, o.ota_key.as_ref())?;
    io(stage, std::fs::remove_dir_all(stage))?;
    Ok(())
}

/// Copies the contents of `src` into `dst` (merging, overwriting files).
pub fn copy_contents(src: &Path, dst: &Path) -> PResult<()> {
    io(dst, std::fs::create_dir_all(dst))?;
    for e in io(src, std::fs::read_dir(src))? {
        let e = io(src, e)?;
        let (from, to) = (e.path(), dst.join(e.file_name()));
        if io(&from, std::fs::metadata(&from))?.is_dir() {
            copy_contents(&from, &to)?;
        } else {
            io(&to, std::fs::copy(&from, &to))?;
        }
    }
    Ok(())
}

/// File names whose data is compressed already; [`zip_dir`] stores them instead of
/// deflating them again.
pub fn is_precompressed(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [".tbp", ".br", ".7z", ".zip", ".gz", ".xz", ".lz4", ".zst", ".bz2", ".apk"].iter().any(|e| n.ends_with(e))
}

/// Zips the contents of `dir` (not `dir` itself) into `zip`, skipping `zip` when it is
/// inside `dir`. Directories get their own entries; files are deflated, except those that
/// are compressed already ([`is_precompressed`]), which are stored. ZIP64 fields are only
/// written for files of 4 GiB and more: older recoveries (SDK 27-29) refuse ZIP64 entries.
/// With `key` the zip gets a whole-file signature that recoveries can check.
pub fn zip_dir(dir: &Path, zip: &Path, key: Option<&OtaKey>) -> PResult<()> {
    let tmp = zip.with_extension("zip.part");
    let f = BufWriter::new(io(&tmp, File::create(&tmp))?);
    let mut w = zip::ZipWriter::new(f);
    let opt = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let stored = opt.compression_method(zip::CompressionMethod::Stored);
    let zerr = |e: zip::result::ZipError| PError::Io { path: zip.to_path_buf(), err: std::io::Error::other(e) };
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let mut ents: Vec<PathBuf> = io(&d, std::fs::read_dir(&d))?.filter_map(|e| e.ok().map(|e| e.path())).collect();
        ents.sort();
        for p in ents.into_iter().rev() {
            if p == zip || p == tmp {
                continue;
            }
            let rel = p.strip_prefix(dir).unwrap().to_string_lossy().replace('\\', "/");
            if key.is_some() && rel == ota::OTACERT {
                continue;
            }
            if io(&p, std::fs::metadata(&p))?.is_dir() {
                w.add_directory(format!("{rel}/"), opt).map_err(zerr)?;
                stack.push(p);
            } else {
                let o = if is_precompressed(&rel) { stored } else { opt };
                let len = io(&p, std::fs::metadata(&p))?.len();
                w.start_file(rel, o.large_file(len >= u32::MAX as u64)).map_err(zerr)?;
                let mut r = io(&p, File::open(&p))?;
                io(&p, std::io::copy(&mut r, &mut w))?;
            }
        }
    }
    // a certificate from the recipe's files stays only when nothing is signed here
    if let Some(k) = key {
        w.start_file(ota::OTACERT, opt).map_err(zerr)?;
        io(&tmp, w.write_all(k.cert_pem().as_bytes()))?;
    }
    w.finish().map_err(zerr)?.flush().map_err(|err| PError::Io { path: tmp.clone(), err })?;
    if let Some(k) = key {
        ota::sign(&tmp, k).map_err(|e| PError::Config(format!("signing {}: {e}", zip.display())))?;
    }
    io(zip, std::fs::rename(&tmp, zip))?;
    Ok(())
}

/// `release/dynamic_zip/{images,config}` of a recipe dir: copies the images into `stage`
/// and returns `(file, partition)` pairs from the config.
fn dynamic_zip_extras(dir: &Path, stage: &Path) -> PResult<Vec<(String, String)>> {
    zip_extras(dir, "dynamic_zip", stage)
}

/// `release/<package>/{images,config}` of a recipe dir (see [`dynamic_zip_extras`]).
fn zip_extras(dir: &Path, package: &str, stage: &Path) -> PResult<Vec<(String, String)>> {
    let images = dir.join("release").join(package).join("images");
    if !images.is_dir() {
        return Ok(vec![]);
    }
    copy_contents(&images, stage)?;
    let cfg = read_config(&dir.join("release").join(package).join("config"))?;
    Ok(cfg.into_iter().collect())
}

/// Adds the signed vbmeta images to the raw files of a zip, in place of vbmeta images the
/// recipe ships. The other raw files must be the ones the vbmeta images were made for.
fn add_vbmeta(raw: &mut Vec<(String, String)>, stage: &Path, vbmeta: &[(String, PathBuf)]) -> PResult<()> {
    if vbmeta.is_empty() {
        return Ok(());
    }
    let base = |p: &str| if has_slot_suffix(p) { p[..p.len() - 2].to_string() } else { p.to_string() };
    raw.retain(|(_, part)| !vbmeta.iter().any(|(n, _)| *n == base(part)));
    let files = raw.iter().map(|(f, part)| (base(part), stage.join(f))).filter(|(_, f)| f.is_file()).collect();
    crate::avb::verify(vbmeta, &files).map_err(|e| PError::Avb(format!("{e} (an image of the zip that is not the phone's own belongs in DEVICE_AVB_IMAGES)")))?;
    for (n, f) in vbmeta {
        let name = format!("{n}.img");
        io(f, std::fs::copy(f, stage.join(&name)))?;
        raw.push((name, n.clone()));
    }
    Ok(())
}

/// `DEVICE_RELEASE_NEW_DATA_FORMAT` (`tbp` when unset) with its key.
pub fn new_data_format(r: &Recipe, key: Option<&Path>) -> PResult<NewData> {
    parse_new_data_format(r.device_cfg.get("DEVICE_RELEASE_NEW_DATA_FORMAT").map(String::as_str), key)
}

/// `tbp` (default when `value` is `None`) or `br`; `tbp` reads the key at `key`.
pub fn parse_new_data_format(value: Option<&str>, key: Option<&Path>) -> PResult<NewData> {
    let v = value.map(|v| v.to_lowercase());
    match v.as_deref().unwrap_or("tbp") {
        "br" => Ok(NewData::Br),
        "tbp" => {
            let hint = "DEVICE_RELEASE_NEW_DATA_FORMAT=tbp needs your key: run `tgzx key init` (or set TGZX_TBP_KEY)";
            let path = key.ok_or_else(|| PError::Config(hint.into()))?;
            if !path.is_file() {
                return Err(PError::Config(format!("{}: no tbp key. {hint}", path.display())));
            }
            Ok(NewData::Tbp { key: read_tbp_key(path)? })
        }
        other => Err(PError::Config(format!("DEVICE_RELEASE_NEW_DATA_FORMAT={other}: expected tbp or br"))),
    }
}

fn dynamic_zip(r: &Recipe, images: &BTreeMap<String, PathBuf>, out: &Path, o: &FinishOptions) -> PResult<(PathBuf, String)> {
    let fmt = new_data_format(r, o.tbp_key.as_deref())?;
    let slot = target_slot(r)?;
    check_auto_names(slot, images.keys())?;
    let super_size: u64 = r
        .device_cfg
        .get("DEVICE_SUPER_SIZE")
        .and_then(|v| v.parse().ok())
        .filter(|&v| v > 0)
        .ok_or_else(|| PError::Config("DEVICE_SUPER_SIZE must be > 0".into()))?;
    let names = ordered(&images.keys().cloned().collect::<Vec<_>>());
    let mut parts = Vec::new();
    let mut total = SUPER_RESERVE;
    for p in &names {
        let size = io(&images[p], std::fs::metadata(&images[p]))?.len();
        total += size;
        parts.push(OtaPart { name: p.clone(), size });
    }
    if total > super_size {
        return Err(PError::Config(format!(
            "partitions need {total} bytes of super (with {SUPER_RESERVE} reserve), more than DEVICE_SUPER_SIZE {super_size}"
        )));
    }
    let stage = out.join("ota");
    if stage.exists() {
        io(&stage, std::fs::remove_dir_all(&stage))?;
    }
    io(&stage, std::fs::create_dir_all(&stage))?;
    let jobs: Vec<(String, PathBuf)> = names.iter().map(|p| (p.clone(), images[p].clone())).collect();
    write_block_otas(&jobs, &stage, &fmt)?;
    // only the zip's copy gets the key; the template stays clean
    updater_template(r, &stage, &fmt)?;
    let mut extras = dynamic_zip_extras(&r.device_dir, &stage)?;
    // the source recipe keeps its extras for this device in release/<device>/dynamic_zip
    extras.extend(dynamic_zip_extras(&r.source_dir.join("release").join(&r.device), &stage)?);
    add_vbmeta(&mut extras, &stage, &o.vbmeta)?;
    let models: Vec<String> = r
        .device_cfg
        .get("DEVICE_ASSERT_MODEL")
        .map(|m| m.split(',').map(|x| x.trim().to_string()).collect())
        .unwrap_or_else(|| vec![String::new()]);
    let suffix = fmt.file_name("").trim_start_matches('.').to_string();
    let script = updater_script(&models, &r.rom, &r.device, &o.date, &names, &suffix, &extras, slot, &UpdaterText::load(r)?);
    let us = stage.join("META-INF/com/google/android/updater-script");
    io(&us, std::fs::create_dir_all(us.parent().unwrap()))?;
    io(&us, std::fs::write(&us, script))?;
    let ol = stage.join("dynamic_partitions_op_list");
    io(&ol, std::fs::write(&ol, op_list(&parts, super_size, slot)))?;
    let zip = out.join(format!("{}_ota.zip", o.project));
    zip_dir(&stage, &zip, o.ota_key.as_ref())?;
    io(&stage, std::fs::remove_dir_all(&stage))?;
    let desc = match &fmt {
        NewData::Br => "br".to_string(),
        NewData::Tbp { key } => format!("tbp (key {})", key_fingerprint(key)),
    };
    Ok((zip, desc))
}

fn csv(r: &Recipe, key: &str) -> Vec<String> {
    list(&r.device_cfg, key)
}

/// Copies the updater template into `stage`, with the tbp key in the zip's copy.
fn updater_template(r: &Recipe, stage: &Path, fmt: &NewData) -> PResult<()> {
    let template = r.resources.join("common/global/release/dynamic_zip");
    if !template.is_dir() {
        return Err(PError::Config(format!("{}: release template missing", template.display())));
    }
    copy_contents(&template, stage)?;
    if let NewData::Tbp { key } = fmt {
        let ub = stage.join("META-INF/com/google/android/update-binary");
        let mut bin = io(&ub, std::fs::read(&ub))?;
        inject_tbp_key(&mut bin, key).map_err(|e| PError::Config(format!("{}: {e}", template.display())))?;
        io(&ub, std::fs::write(&ub, bin))?;
    }
    Ok(())
}

/// Block OTA zip for a device with flat (non-dynamic) partitions: every partition image
/// as block OTA data, `boot.img` (when built) written raw, extras from
/// `release/flat_zip`. Targets follow `DEVICE_FLAT_PARTITION_MAP`.
fn flat_zip(r: &Recipe, images: &BTreeMap<String, PathBuf>, out: &Path, o: &FinishOptions) -> PResult<(PathBuf, String)> {
    let fmt = new_data_format(r, o.tbp_key.as_deref())?;
    let map = flat_partition_map(r)?;
    let target = |p: &str| map.get(p).cloned().unwrap_or_else(|| p.to_string());
    let stage = out.join("flat");
    if stage.exists() {
        io(&stage, std::fs::remove_dir_all(&stage))?;
    }
    io(&stage, std::fs::create_dir_all(&stage))?;
    let names: Vec<String> = ordered(&images.keys().filter(|p| p.as_str() != "boot").cloned().collect::<Vec<_>>());
    let jobs: Vec<(String, PathBuf)> = names.iter().map(|p| (p.clone(), images[p].clone())).collect();
    write_block_otas(&jobs, &stage, &fmt)?;
    updater_template(r, &stage, &fmt)?;
    let mut raw = Vec::new();
    if let Some(boot) = images.get("boot") {
        io(boot, std::fs::copy(boot, stage.join("boot.img")))?;
        raw.push(("boot.img".to_string(), target("boot")));
    }
    raw.extend(zip_extras(&r.device_dir, "flat_zip", &stage)?);
    raw.extend(zip_extras(&r.source_dir.join("release").join(&r.device), "flat_zip", &stage)?);
    add_vbmeta(&mut raw, &stage, &o.vbmeta)?;
    let f = FlatScript {
        devices: csv(r, "DEVICE_ASSERT_DEVICE"),
        models: csv(r, "DEVICE_ASSERT_MODEL"),
        rom: r.rom.clone(),
        device: r.device.clone(),
        date: o.date.clone(),
        block_dir: r.device_cfg.get("DEVICE_BLOCK_DIR").cloned().unwrap_or_else(|| FLAT_BLOCK_DIR.into()),
        parts: names.iter().map(|p| (p.clone(), target(p))).collect(),
        new_data_suffix: fmt.file_name("").trim_start_matches('.').to_string(),
        raw,
        text: UpdaterText::load(r)?,
    };
    if f.devices.is_empty() && f.models.is_empty() {
        return Err(PError::Config("flat_zip needs DEVICE_ASSERT_DEVICE or DEVICE_ASSERT_MODEL".into()));
    }
    let us = stage.join("META-INF/com/google/android/updater-script");
    io(&us, std::fs::create_dir_all(us.parent().unwrap()))?;
    io(&us, std::fs::write(&us, flat_updater_script(&f)))?;
    let zip = out.join(format!("{}_flat.zip", o.project));
    zip_dir(&stage, &zip, o.ota_key.as_ref())?;
    io(&stage, std::fs::remove_dir_all(&stage))?;
    let desc = match &fmt {
        NewData::Br => "br".to_string(),
        NewData::Tbp { key } => format!("tbp (key {})", key_fingerprint(key)),
    };
    Ok((zip, desc))
}

fn super_zip(r: &Recipe, out: &Path, o: &FinishOptions) -> PResult<PathBuf> {
    let extra = r.device_dir.join("release/super_zip");
    if extra.is_dir() {
        copy_contents(&extra, out)?;
    }
    let zip = out.join(format!("{}.zip", o.project));
    zip_dir(out, &zip, o.ota_key.as_ref())?;
    Ok(zip)
}

/// Everything the old engine did after building the images: post-build scripts
/// (source `post-build.<device>.sh`, then device `post-build.sh`), then for release
/// builds the `super_zip` or else `dynamic_zip` package, for `debug_public` the
/// `super_zip`; `flat_zip` and `shell_zip` for every build type. `images` are the raw partition images of `out` (by partition name).
pub fn finish(r: &Recipe, images: &BTreeMap<String, PathBuf>, out: &Path, o: &FinishOptions) -> PResult<FinishReport> {
    let mut rep = FinishReport::default();
    let runs = run_post_build(r, out, &o.tools)?;
    rep.scripts = runs.len();
    for s in &runs {
        rep.warnings.extend(s.warnings.iter().map(|w| format!("{}: {w}", s.script.display())));
    }
    let pk = output_packages(r);
    let bt = r.build_type.to_lowercase();
    if pk.contains("flat_zip") {
        // flat devices: the zip is how every build type gets onto the device
        let (zip, desc) = flat_zip(r, images, out, o)?;
        rep.packages.push(zip);
        rep.new_data = Some(desc);
    }
    if pk.contains("shell_zip") {
        // old recoveries (shell update-binary, raw block nodes): every build type
        rep.packages.push(crate::shellzip::shell_zip(r, images, out, o)?);
    }
    if bt.starts_with("release") {
        if pk.contains("super_zip") {
            rep.packages.push(super_zip(r, out, o)?);
        } else if pk.contains("dynamic_zip") {
            let (zip, desc) = dynamic_zip(r, images, out, o)?;
            rep.packages.push(zip);
            rep.new_data = Some(desc);
        }
    } else if bt == "debug_public" && pk.contains("super_zip") {
        rep.packages.push(super_zip(r, out, o)?);
    }
    Ok(rep)
}
