//! Just enough of ART's file formats to plan and check a reodex: the OAT header (its
//! key/value store and the fields that tie an odex to a boot image) and the boot image
//! (`.art`) header.
//!
//! The OAT header moved fields around between releases, but every release ends it with
//! `key_value_store_size` followed by the store itself: `key\0value\0` pairs, keys made of
//! `[a-z0-9-]`, values sometimes padded with NULs (Android 14+ reserves room in some
//! values). The parser finds the store by that shape instead of by a per-release offset.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use crate::{io, PError, PResult};

/// How much of a file is read to find the headers: the OAT header sits at the start of the
/// `.rodata` section, a few KiB in; the store is small (the longest value is the boot class
/// path, a few KiB).
pub const HEAD_BYTES: u64 = 1 << 20;

/// The OAT header of an `.oat` / `.odex` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OatHeader {
    /// `oat\nNNN\0` version, e.g. 138 (Android 9) or 275 (Android 16).
    pub version: u32,
    /// The u32 fields between the version and `key_value_store_size`.
    pub words: Vec<u32>,
    pub kv: BTreeMap<String, String>,
}

impl OatHeader {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.kv.get(k).map(String::as_str)
    }

    /// `compiler-filter` from the store.
    pub fn filter(&self) -> Option<&str> {
        self.get("compiler-filter")
    }

    /// Android 8.1 and 9: the oat checksum of the primary boot image the file was compiled
    /// against (`image_file_location_oat_checksum`, two words before the store size).
    pub fn image_oat_checksum(&self) -> Option<u32> {
        let n = self.words.len();
        (n >= 3).then(|| self.words[n - 2])
    }

    /// Android 10+: the `i;<components>/<checksum>` parts of `bootclasspath-checksums`
    /// (dex checksums `d/...` of jars outside the boot image are left out).
    pub fn image_checksums(&self) -> Vec<(u32, u32)> {
        parse_image_checksums(self.get("bootclasspath-checksums").unwrap_or(""))
    }

    /// `bootclasspath` as a list (empty when absent).
    pub fn bootclasspath(&self) -> Vec<String> {
        self.get("bootclasspath").map(split_path).unwrap_or_default()
    }
}

/// `a:b:c` without empty items.
pub fn split_path(v: &str) -> Vec<String> {
    v.split(':').filter(|s| !s.is_empty()).map(String::from).collect()
}

/// `i;22/80cb339e:i;29/89a21c65:d/1234` -> `[(22, 0x80cb339e), (29, 0x89a21c65)]`.
pub fn parse_image_checksums(v: &str) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    for part in v.split(':') {
        let Some(rest) = part.strip_prefix("i;") else { continue };
        let Some((n, c)) = rest.split_once('/') else { continue };
        if let (Ok(n), Ok(c)) = (n.parse(), u32::from_str_radix(c, 16)) {
            out.push((n, c));
        }
    }
    out
}

/// `i;N/xxxxxxxx` entries joined like ART writes them.
pub fn format_image_checksums(v: &[(u32, u32)]) -> String {
    v.iter().map(|(n, c)| format!("i;{n}/{c:08x}")).collect::<Vec<_>>().join(":")
}

/// Offset of the `oat\nNNN\0` magic.
fn find_oat_magic(d: &[u8]) -> Option<usize> {
    let mut from = 0;
    while let Some(i) = d[from..].windows(4).position(|w| w == b"oat\n").map(|i| i + from) {
        if d.len() >= i + 8 && d[i + 4..i + 7].iter().all(u8::is_ascii_digit) && d[i + 7] == 0 {
            return Some(i);
        }
        from = i + 1;
    }
    None
}

fn key_ok(k: &[u8]) -> bool {
    !k.is_empty() && k.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Parses a key/value store; `None` unless it is well formed and ends with only NULs.
pub fn parse_store(blob: &[u8]) -> Option<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i < blob.len() {
        if blob[i] == 0 {
            // padding after a value, or the zero tail of the store
            i += 1;
            continue;
        }
        let ke = blob[i..].iter().position(|&b| b == 0)? + i;
        let k = &blob[i..ke];
        if !key_ok(k) {
            return None;
        }
        let vs = ke + 1;
        let ve = blob.get(vs..)?.iter().position(|&b| b == 0)? + vs;
        out.insert(String::from_utf8_lossy(k).into_owned(), String::from_utf8_lossy(&blob[vs..ve]).into_owned());
        i = ve + 1;
    }
    (!out.is_empty()).then_some(out)
}

/// Parses the OAT header found in the first bytes of an oat/odex file.
pub fn parse_oat(d: &[u8]) -> Option<OatHeader> {
    let m = find_oat_magic(d)?;
    let version: u32 = std::str::from_utf8(&d[m + 4..m + 7]).ok()?.parse().ok()?;
    let word = |o: usize| d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    // every release has between 10 and 24 fields before the store size
    for n in 10..=24usize {
        let at = m + 8 + 4 * n;
        let Some(size) = word(at) else { break };
        let size = size as usize;
        if size == 0 || size > (1 << 20) {
            continue;
        }
        let Some(blob) = d.get(at + 4..at + 4 + size) else { continue };
        if let Some(kv) = parse_store(blob) {
            if kv.contains_key("compiler-filter") {
                let words = (0..n).map(|i| word(m + 8 + 4 * i).unwrap_or(0)).collect();
                return Some(OatHeader { version, words, kv });
            }
        }
    }
    None
}

/// The first `max` bytes of a file.
pub fn read_head(path: &Path, max: u64) -> PResult<Vec<u8>> {
    let f = io(path, std::fs::File::open(path))?;
    let mut v = Vec::new();
    io(path, f.take(max).read_to_end(&mut v))?;
    Ok(v)
}

pub fn read_oat(path: &Path) -> PResult<OatHeader> {
    parse_oat(&read_head(path, HEAD_BYTES)?).ok_or_else(|| PError::Input(format!("{}: no OAT header found", path.display())))
}

/// The header of a boot image file (`.art`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtHeader {
    /// `art\nNNN\0` version.
    pub version: u32,
    pub image_begin: u32,
    /// Android 10+: components of the image this file starts (0 in the other files of a
    /// multi-file image); always 0 before Android 10.
    pub component_count: u32,
    /// Android 10+: what odex files record in `bootclasspath-checksums`.
    pub image_checksum: u32,
    pub oat_checksum: u32,
}

/// Parses an image header; `sdk` picks the layout (Android 10 added the reservation size,
/// component count and image checksum in front of the old fields).
pub fn parse_art(d: &[u8], sdk: u32) -> Option<ArtHeader> {
    if d.len() < 40 || &d[..4] != b"art\n" || d[7] != 0 {
        return None;
    }
    let version: u32 = std::str::from_utf8(&d[4..7]).ok()?.parse().ok()?;
    let w = |o: usize| u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]);
    Some(if sdk >= 29 {
        ArtHeader { version, component_count: w(12), image_begin: w(16), image_checksum: w(24), oat_checksum: w(28) }
    } else {
        ArtHeader { version, component_count: 0, image_begin: w(8), image_checksum: 0, oat_checksum: w(16) }
    })
}

pub fn read_art(path: &Path, sdk: u32) -> PResult<ArtHeader> {
    parse_art(&read_head(path, 64)?, sdk).ok_or_else(|| PError::Input(format!("{}: not a boot image file", path.display())))
}

/// Fake OAT and image files for tests (here and in the integration tests).
#[doc(hidden)]
pub mod fixtures {
    /// A fake oat file: ELF-ish padding, the magic, `n` header words, then the store.
    pub fn fake_oat(version: &str, words: &[u32], kv: &[(&str, &str)], pad_first: usize) -> Vec<u8> {
        let mut store = Vec::new();
        for (i, (k, v)) in kv.iter().enumerate() {
            store.extend_from_slice(k.as_bytes());
            store.push(0);
            store.extend_from_slice(v.as_bytes());
            store.push(0);
            if i == 0 {
                store.extend(std::iter::repeat_n(0u8, pad_first));
            }
        }
        store.extend_from_slice(&[0; 16]);
        let mut d = vec![0x7f, b'E', b'L', b'F'];
        d.resize(0x1000, 0);
        d.extend_from_slice(b"oat\n");
        d.extend_from_slice(version.as_bytes());
        d.push(0);
        for w in words {
            d.extend_from_slice(&w.to_le_bytes());
        }
        d.extend_from_slice(&(store.len() as u32).to_le_bytes());
        d.extend_from_slice(&store);
        d.resize(d.len() + 64, 0xAA);
        d
    }

    /// A fake image header (Android 10+ layout when `sdk >= 29`).
    pub fn fake_art(sdk: u32, begin: u32, components: u32, image_checksum: u32, oat_checksum: u32) -> Vec<u8> {
        let mut d = b"art\n119\0".to_vec();
        let words: Vec<u32> = if sdk >= 29 {
            vec![0x100000, components, begin, 0x1000, image_checksum, oat_checksum]
        } else {
            vec![begin, 0x1000, oat_checksum, begin + 0x1000, begin + 0x2000]
        };
        for w in words {
            d.extend_from_slice(&w.to_le_bytes());
        }
        d.resize(256, 0);
        d
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{fake_art, fake_oat};
    use super::*;

    #[test]
    fn android9_header() {
        // 16 words like oat version 138: ..., image_patch_delta, image oat checksum, data begin
        let mut words = vec![0xab633c03, 2, 1, 2, 0xdd6e1c, 0xdd7000, 0, 0, 0, 0, 0, 0, 0, 0];
        words.extend([0xa28c1350, 0x71606000]);
        let d = fake_oat("138", &words, &[("classpath", "&"), ("compiler-filter", "speed"), ("dex2oat-cmdline", "")], 0);
        let h = parse_oat(&d).unwrap();
        assert_eq!(h.version, 138);
        assert_eq!(h.words.len(), 16);
        assert_eq!(h.image_oat_checksum(), Some(0xa28c1350));
        assert_eq!(h.get("classpath"), Some("&"));
        assert_eq!(h.get("dex2oat-cmdline"), Some(""));
        assert_eq!(h.filter(), Some("speed"));
    }

    #[test]
    fn android16_padded_store() {
        // Android 14+ pads `apex-versions` with NULs; 15 words before the size
        let d = fake_oat(
            "275",
            &[1; 15],
            &[
                ("apex-versions", "//////"),
                ("bootclasspath", "/apex/com.android.art/javalib/core-oj.jar:/system/framework/framework.jar"),
                ("bootclasspath-checksums", "i;22/80cb339e:i;29/89a21c65:d/1234"),
                ("classpath", "PCL[/system/framework/a.jar*1570284764]"),
                ("compiler-filter", "speed-profile"),
                ("concurrent-copying", "false"),
            ],
            300,
        );
        let h = parse_oat(&d).unwrap();
        assert_eq!(h.words.len(), 15);
        assert_eq!(h.image_checksums(), vec![(22, 0x80cb339e), (29, 0x89a21c65)]);
        assert_eq!(h.bootclasspath().len(), 2);
        assert_eq!(h.get("apex-versions"), Some("//////"));
        assert_eq!(h.get("concurrent-copying"), Some("false"));
    }

    #[test]
    fn no_header() {
        assert!(parse_oat(b"nothing here").is_none());
        assert!(parse_oat(&fake_oat("275", &[1; 15], &[("classpath", "&")], 0)).is_none(), "no compiler-filter");
    }

    #[test]
    fn checksum_strings_round_trip() {
        let v = parse_image_checksums("i;5/0000abcd:i;17/ffffffff");
        assert_eq!(v, vec![(5, 0xabcd), (17, 0xffffffff)]);
        assert_eq!(format_image_checksums(&v), "i;5/0000abcd:i;17/ffffffff");
        assert!(parse_image_checksums("").is_empty());
    }

    #[test]
    fn art_headers() {
        let h = parse_art(&fake_art(36, 0xa8000000, 22, 0x80cb339e, 0xf0d53823), 36).unwrap();
        assert_eq!((h.component_count, h.image_begin, h.image_checksum, h.oat_checksum), (22, 0xa8000000, 0x80cb339e, 0xf0d53823));
        let h = parse_art(&fake_art(28, 0x70000000, 0, 0, 0xa28c1350), 28).unwrap();
        assert_eq!((h.image_begin, h.oat_checksum, h.component_count), (0x70000000, 0xa28c1350, 0));
        assert!(parse_art(b"oat\n123\0", 30).is_none());
    }
}
