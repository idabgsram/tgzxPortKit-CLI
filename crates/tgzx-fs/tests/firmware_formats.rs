//! Vendor firmware containers: Sony `.sin`, LG KDZ / DZ and A/B payloads whose manifest
//! carries vendor fields. Every fixture is generated here.

mod common;

use std::path::{Path, PathBuf};

use common::fw::*;
use tgzx_fs::kdz::{read_kdz, DzFile};
use tgzx_fs::payload::PayloadReader;
use tgzx_fs::sin;

fn put(dir: &Path, name: &str, data: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, data).unwrap();
    p
}

fn err_of<T>(r: Result<T, impl std::fmt::Display>) -> String {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => e.to_string(),
    }
}

// ── Sony sin ────────────────────────────────────────────────────────────────

/// Two sparse parts of a 16-block image and the image they give.
fn split_image() -> (Vec<Vec<u8>>, Vec<u8>) {
    let a = pattern(2 * BLK, 1);
    let b = pattern(3 * BLK, 2);
    let c = pattern(2 * BLK, 3);
    let part0 = sparse(16, &[Chunk::Raw(a.clone()), Chunk::Lz4(b.clone()), Chunk::Fill([1, 2, 3, 4], 1), Chunk::Skip(10)]);
    let part1 = sparse(16, &[Chunk::Skip(8), Chunk::Lz4(c.clone()), Chunk::Fill([0; 4], 1), Chunk::Crc, Chunk::Skip(5)]);
    let mut want = vec![0u8; 16 * BLK];
    want[..2 * BLK].copy_from_slice(&a);
    want[2 * BLK..5 * BLK].copy_from_slice(&b);
    for q in want[5 * BLK..6 * BLK].chunks_mut(4) {
        q.copy_from_slice(&[1, 2, 3, 4]);
    }
    want[8 * BLK..10 * BLK].copy_from_slice(&c);
    (vec![part0, part1], want)
}

#[test]
fn sin_split_sparse_parts_with_lz4_chunks() {
    let t = tempfile::tempdir().unwrap();
    let (parts, want) = split_image();
    let f = put(t.path(), "super_X.sin", &sin("super", &parts));
    assert!(sin::is_sin(&f));

    let i = sin::info(&f).unwrap();
    assert_eq!(i.name, "super");
    assert!(!i.gzip && i.signed);
    assert_eq!(i.image_size, 16 * BLK as u64);
    assert_eq!(i.block_size, Some(BLK as u32));
    assert_eq!(i.parts.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["super.000", "super.001"]);
    assert_eq!(i.parts[1].size, parts[1].len() as u64);
    assert!(i.parts.iter().all(|p| p.sparse && p.sha256.is_some()));

    let out = t.path().join("super.img");
    sin::extract(&f, &out).unwrap();
    assert!(std::fs::read(&out).unwrap() == want);
}

#[test]
fn sin_raw_part_and_gzip_container() {
    let t = tempfile::tempdir().unwrap();
    let boot = pattern(5000, 9);
    let plain = sin("boot", &[boot.clone()]);
    for (name, bytes, gz) in [("boot.sin", plain.clone(), false), ("bootloader.sin", gzip(&plain), true)] {
        let f = put(t.path(), name, &bytes);
        assert!(sin::is_sin(&f), "{name}");
        let i = sin::info(&f).unwrap();
        assert_eq!((i.gzip, i.image_size, i.parts[0].sparse), (gz, 5000, false), "{name}");
        let out = t.path().join("o.img");
        sin::extract(&f, &out).unwrap();
        assert!(std::fs::read(&out).unwrap() == boot, "{name}");
    }
    // a part shorter than a sparse header is raw too
    let f = put(t.path(), "cdt.sin", &sin("cdt", &[b"CDT\0tiny".to_vec()]));
    let out = t.path().join("cdt.img");
    sin::extract(&f, &out).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), b"CDT\0tiny");
}

#[test]
fn sin_large_lz4_chunk_is_streamed() {
    let t = tempfile::tempdir().unwrap();
    // 6 MiB: more than the decoder keeps in memory; repeats near and far
    let mut data = Vec::new();
    while data.len() < 6 << 20 {
        let n = data.len();
        data.extend(pattern(3000, n));
        data.extend(std::iter::repeat((n % 200) as u8).take(90_000));
    }
    data.truncate(6 << 20);
    let blocks = (data.len() / BLK) as u32;
    let f = put(t.path(), "oem.sin", &sin("oem", &[sparse(blocks + 4, &[Chunk::Skip(4), Chunk::Lz4(data.clone())])]));
    let out = t.path().join("oem.img");
    sin::extract(&f, &out).unwrap();
    let got = std::fs::read(&out).unwrap();
    assert!(got[..4 * BLK].iter().all(|&b| b == 0));
    assert!(got[4 * BLK..] == data[..]);
}

#[cfg(unix)]
#[test]
fn sin_undefined_ranges_stay_holes() {
    use std::os::unix::fs::MetadataExt;
    let t = tempfile::tempdir().unwrap();
    let blocks = (256 << 20) / BLK as u32; // 256 MiB image, 2 blocks of data
    let part = sparse(blocks, &[Chunk::Skip(1000), Chunk::Raw(pattern(2 * BLK, 4)), Chunk::Fill([0; 4], 5000), Chunk::Skip(blocks - 6002)]);
    let f = put(t.path(), "userdata.sin", &sin("userdata", &[part]));
    let out = t.path().join("userdata.img");
    sin::extract(&f, &out).unwrap();
    let m = std::fs::metadata(&out).unwrap();
    assert_eq!(m.len(), 256 << 20);
    assert!(m.blocks() * 512 < 1 << 20, "{} bytes allocated", m.blocks() * 512);
}

#[test]
fn sin_bad_hash_is_refused_and_leaves_no_image() {
    let t = tempfile::tempdir().unwrap();
    let (parts, _) = split_image();
    let mut bytes = sin("super", &parts);
    // flip one byte inside the raw chunk of part 0 (past the cms member and the headers)
    let at = bytes.windows(8).position(|w| w == &parts[0][..8]).unwrap() + 28 + 12 + 100;
    bytes[at] ^= 0x40;
    let f = put(t.path(), "super.sin", &bytes);
    let out = t.path().join("super.img");
    let e = err_of(sin::extract(&f, &out));
    assert!(e.contains("super.000") && e.contains("SHA-256"), "{e}");
    assert!(!out.exists());
}

#[test]
fn sin_truncated_file_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (parts, _) = split_image();
    let bytes = sin("super", &parts);
    let second = bytes.windows(9).position(|w| w == b"super.001").unwrap();
    for (name, cut) in [("in_part", second + 512 + 40), ("in_header", second + 100), ("part_missing", second)] {
        let f = put(t.path(), &format!("{name}.sin"), &bytes[..cut]);
        let e = err_of(sin::extract(&f, &t.path().join("o.img")));
        assert!(e.contains("truncated") || e.contains("incomplete"), "{name}: {e}");
        let e = err_of(sin::info(&f));
        assert!(e.contains("truncated") || e.contains("incomplete"), "{name} info: {e}");
    }
}

#[test]
fn sin_unknown_chunk_type_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let f = put(t.path(), "x.sin", &sin("x", &[sparse(4, &[Chunk::Unknown(0xCAC9), Chunk::Skip(3)])]));
    let e = err_of(sin::extract(&f, &t.path().join("o.img")));
    assert!(e.contains("0xcac9"), "{e}");
}

#[test]
fn sin_is_told_from_other_files() {
    let t = tempfile::tempdir().unwrap();
    let other = put(t.path(), "ap.tar", &tar(&[("super.img".into(), vec![1; 600])]));
    assert!(!sin::is_sin(&other));
    assert!(!sin::is_sin(&put(t.path(), "noise.bin", &pattern(4096, 5))));
    assert!(!sin::is_sin(&put(t.path(), "empty", &[])));
    let e = err_of(sin::info(&put(t.path(), "mixed.sin", &tar(&[("a.000".into(), vec![1; 10]), ("b.000".into(), vec![2; 10])]))));
    assert!(e.contains("two images"), "{e}");
}

#[test]
fn sin_without_signature_file_extracts_unverified() {
    let t = tempfile::tempdir().unwrap();
    let f = put(t.path(), "boot.sin", &tar(&[("boot.000".into(), pattern(700, 1))]));
    let i = sin::extract(&f, &t.path().join("o.img")).unwrap();
    assert!(!i.signed && i.parts[0].sha256.is_none());
}

// ── LG DZ / KDZ ─────────────────────────────────────────────────────────────

const B: usize = 4096;

/// A two-LUN device: boot_a (blocks 6..=9) and super (10..=41) on LUN 0, xbl_a on LUN 1.
fn lg_chunks() -> Vec<DzChunk> {
    let c = |slice, name, dev, addr, data, part_start| DzChunk { slice, name, dev, addr, data, part_start };
    vec![
        c("PrimaryGPT", "gpt_main0.bin_0", 0, 0, gpt(B, &[("boot_a", 6, 9), ("super", 10, 41), ("grow", 42, 45)], 6 * B), 0),
        c("boot_a", "boot.img_6", 0, 6, pattern(2 * B, 1), 6),
        c("super", "super_1.img_11", 0, 11, pattern(B, 2), 10),
        c("super", "super_10.img_20", 0, 20, pattern(4 * B, 3), 10),
        c("super", "super_10.img_24", 0, 24, vec![0u8; 2 * B], 10),
        c("BackupGPT", "gpt_backup0.bin_50", 0, 50, pattern(B, 4), 50),
        c("PrimaryGPT", "gpt_main1.bin_0", 1, 0, gpt(B, &[("xbl_a", 6, 13)], 6 * B), 0),
        c("xbl_a", "xbl.elf_6", 1, 6, pattern(3 * B, 5), 6),
    ]
}

fn want_super() -> Vec<u8> {
    let mut v = vec![0u8; 32 * B];
    v[B..2 * B].copy_from_slice(&pattern(B, 2));
    v[10 * B..14 * B].copy_from_slice(&pattern(4 * B, 3));
    v
}

#[test]
fn dz_lists_partitions_from_the_gpt_of_each_lun() {
    let t = tempfile::tempdir().unwrap();
    let f = put(t.path(), "fw.dz", &dz(&lg_chunks(), B));
    let d = DzFile::open(&f).unwrap();
    assert_eq!((d.major, d.minor), (2, 1));
    assert_eq!((d.device.as_str(), d.version.as_str(), d.build_type.as_str(), d.android_version.as_str()), ("LM-TEST", "TEST10a", "user", "13"));
    assert_eq!(d.block_size, 4096);
    assert_eq!(d.chunks.len(), 8);
    assert!(d.kdz.is_none());
    let list: Vec<(&str, u32, u64, usize)> = d.partitions.iter().map(|p| (p.name.as_str(), p.lun, p.size, p.chunks.len())).collect();
    assert_eq!(
        list,
        [
            ("PrimaryGPT_lun0", 0, 6 * B as u64, 1),
            ("boot_a", 0, 4 * B as u64, 1),
            ("super", 0, 32 * B as u64, 3),
            ("BackupGPT", 0, B as u64, 1),
            ("PrimaryGPT_lun1", 1, 6 * B as u64, 1),
            ("xbl_a", 1, 8 * B as u64, 1),
        ]
    );
    let sup = d.partition("super").unwrap();
    assert_eq!((sup.start, sup.data_size, sup.in_gpt), (10 * B as u64, 7 * B as u64, true));
    assert_eq!(sup.gpt_name.as_deref(), Some("super"));
    assert!(!d.partition("BackupGPT").unwrap().in_gpt);
    assert!(d.partition("grow").is_none(), "a partition without data is not listed");
}

#[test]
fn dz_extracts_partitions_with_gaps_and_padding() {
    let t = tempfile::tempdir().unwrap();
    let f = put(t.path(), "fw.dz", &dz(&lg_chunks(), B));
    let d = DzFile::open(&f).unwrap();
    let out = t.path().join("super.img");
    d.extract_partition("super", &out).unwrap();
    assert!(std::fs::read(&out).unwrap() == want_super());
    // data shorter than the partition: zero up to the partition size
    let out = t.path().join("boot_a.img");
    d.extract_partition("boot_a", &out).unwrap();
    let got = std::fs::read(&out).unwrap();
    assert_eq!(got.len(), 4 * B);
    assert!(got[..2 * B] == pattern(2 * B, 1)[..] && got[2 * B..].iter().all(|&b| b == 0));
    // the other LUN is addressed with its own table
    let out = t.path().join("xbl_a.img");
    d.extract_partition("xbl_a", &out).unwrap();
    assert!(std::fs::read(&out).unwrap()[..3 * B] == pattern(3 * B, 5)[..]);
    let e = err_of(d.extract_partition("grow", &t.path().join("g.img")));
    assert!(e.contains("grow"), "{e}");
}

#[test]
fn kdz_holds_the_dz_at_an_offset() {
    let t = tempfile::tempdir().unwrap();
    let f = put(t.path(), "fw.kdz", &kdz(&dz(&lg_chunks(), B)));
    let k = read_kdz(&f).unwrap();
    assert_eq!((k.header_size, k.magic), (1320, 0x2522_3824));
    assert_eq!(k.entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["TEST10a_00.dz", "LGUP_c.dll", "LGUP_c.dylib"]);
    assert_eq!(k.entries[1].size, 9);
    let d = DzFile::open(&f).unwrap();
    assert_eq!(d.kdz.as_ref().unwrap().entries.len(), 3);
    assert_eq!(d.partitions.len(), 6);
    let out = t.path().join("super.img");
    d.extract_partition("super", &out).unwrap();
    assert!(std::fs::read(&out).unwrap() == want_super());
}

#[test]
fn kdz_unknown_header_and_missing_dz_are_refused() {
    let t = tempfile::tempdir().unwrap();
    let good = kdz(&dz(&lg_chunks(), B));
    // an older header layout
    let mut old = good.clone();
    old[0..8].copy_from_slice(&[0x18, 0x05, 0x00, 0x00, 0x32, 0x79, 0x44, 0x50]);
    let e = err_of(DzFile::open(&put(t.path(), "old.kdz", &old)));
    assert!(e.contains("KDZ") && e.contains("0x50447932"), "{e}");
    // the dz record points past the end of the file
    let e = err_of(DzFile::open(&put(t.path(), "cut.kdz", &good[..good.len() - 100])));
    assert!(e.contains("truncated") || e.contains("past the end"), "{e}");
    // no .dz record
    let mut nodz = good.clone();
    nodz[8 + 11..8 + 13].copy_from_slice(b"xx");
    let e = err_of(DzFile::open(&put(t.path(), "nodz.kdz", &nodz)));
    assert!(e.contains(".dz"), "{e}");
}

#[test]
fn dz_damage_is_detected() {
    let t = tempfile::tempdir().unwrap();
    let good = dz(&lg_chunks(), B);
    let open = |name: &str, bytes: &[u8]| DzFile::open(&put(t.path(), name, bytes));

    let mut v = good.clone();
    v[0] ^= 1;
    assert!(err_of(open("magic.dz", &v)).contains("DZ"));

    let mut v = good.clone();
    v[4] = 3; // format 3.x
    let e = err_of(open("ver.dz", &v));
    assert!(e.contains("3.1"), "{e}");

    let mut v = good.clone();
    v[512 + 5] ^= 1; // a chunk header changed: the header MD5 no longer matches
    let e = err_of(open("hdr.dz", &v));
    assert!(e.contains("MD5") && e.contains("header"), "{e}");

    let mut v = good.clone();
    v[0xC0] += 1; // chunk count
    let e = err_of(open("count.dz", &v));
    assert!(e.contains("chunk"), "{e}");

    let e = err_of(open("cut.dz", &good[..good.len() - 10]));
    assert!(e.contains("truncated") || e.contains("past the end"), "{e}");

    // data damaged: the file opens, the partition does not extract
    let chunks = lg_chunks();
    let mut built: Vec<Vec<u8>> = chunks.iter().map(|c| dz_chunk(c, B)).collect();
    let stored = zlib(&pattern(4 * B, 99)); // valid zlib, other content
    built[3].truncate(512);
    built[3][104..108].copy_from_slice(&(stored.len() as u32).to_le_bytes());
    built[3].extend(stored);
    let d = open("data.dz", &dz_of(&built)).unwrap();
    let out = t.path().join("super.img");
    let e = err_of(d.extract_partition("super", &out));
    assert!(e.contains("MD5") && e.contains("super_10.img_20"), "{e}");
    assert!(!out.exists());
    d.extract_partition("boot_a", &t.path().join("boot.img")).unwrap();
}

#[test]
fn dz_zstd_chunks_are_reported_as_unsupported() {
    let t = tempfile::tempdir().unwrap();
    let mut built: Vec<Vec<u8>> = lg_chunks().iter().map(|c| dz_chunk(c, B)).collect();
    built[1][512..516].copy_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
    let d = DzFile::open(&put(t.path(), "z.dz", &dz_of(&built))).unwrap();
    let e = err_of(d.extract_partition("boot_a", &t.path().join("b.img")));
    assert!(e.contains("zstd"), "{e}");
}

#[test]
fn dz_512_byte_sectors_and_no_gpt() {
    let t = tempfile::tempdir().unwrap();
    let c = |slice, name, dev, addr, data, part_start| DzChunk { slice, name, dev, addr, data, part_start };
    // eMMC style: 512-byte sectors, partition "boot" at sectors 64..=127
    let chunks = vec![
        c("PrimaryGPT", "PrimaryGPT_0.bin", 0, 0, gpt(512, &[("boot", 64, 127)], 34 * 512), 0),
        c("boot", "boot_70.bin", 0, 70, pattern(1024, 7), 0),
    ];
    let d = DzFile::open(&put(t.path(), "emmc.dz", &dz(&chunks, 512))).unwrap();
    assert_eq!(d.block_size, 512);
    let p = d.partition("boot").unwrap();
    assert_eq!((p.start, p.size), (64 * 512, 64 * 512));
    let out = t.path().join("boot.img");
    d.extract_partition("boot", &out).unwrap();
    let got = std::fs::read(&out).unwrap();
    assert!(got.len() == 64 * 512 && got[6 * 512..8 * 512] == pattern(1024, 7)[..]);

    // no partition table at all: a partition spans what its chunks cover
    let chunks = vec![c("boot", "boot_70.bin", 0, 70, pattern(1024, 7), 0), c("boot", "boot_80.bin", 0, 80, pattern(512, 8), 0)];
    let d = DzFile::open(&put(t.path(), "nogpt.dz", &dz(&chunks, 512))).unwrap();
    let p = d.partition("boot").unwrap();
    assert_eq!((d.block_size, p.start, p.size, p.in_gpt), (512, 70 * 512, 11 * 512, false));
}

#[test]
fn dz_chunk_outside_its_partition_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let mut chunks = lg_chunks();
    chunks[1].data = pattern(5 * B, 1); // boot_a has 4 blocks
    let e = err_of(DzFile::open(&put(t.path(), "over.dz", &dz(&chunks, B))));
    assert!(e.contains("boot.img_6") && e.contains("partition"), "{e}");
}

// ── payload manifests with vendor fields ────────────────────────────────────

fn varint(mut v: u64) -> Vec<u8> {
    let mut o = Vec::new();
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            o.push(b);
            return o;
        }
        o.push(b | 0x80);
    }
}

fn len_field(num: u32, data: &[u8]) -> Vec<u8> {
    [varint((num as u64) << 3 | 2), varint(data.len() as u64), data.to_vec()].concat()
}

fn varint_field(num: u32, v: u64) -> Vec<u8> {
    [varint((num as u64) << 3), varint(v)].concat()
}

/// A full payload of one partition (`system`), and that partition's image.
fn payload(dir: &Path) -> (Vec<u8>, Vec<u8>) {
    let img = pattern(64 * 1024, 3);
    let ip = put(dir, "system.src", &img);
    let out = dir.join("plain.bin");
    let inputs = vec![tgzx_fs::payload::writer::PartitionInput { name: "system".into(), image_path: &ip, filesystem_type: None }];
    tgzx_fs::payload::writer::PayloadWriter::new(inputs).write_to_path(&out).unwrap();
    (std::fs::read(&out).unwrap(), img)
}

/// `payload` with `extra` appended to its manifest.
fn with_manifest_fields(payload: &[u8], extra: &[u8]) -> Vec<u8> {
    let msize = u64::from_be_bytes(payload[12..20].try_into().unwrap()) as usize;
    let mut v = payload[..12].to_vec();
    v.extend(((msize + extra.len()) as u64).to_be_bytes());
    v.extend(&payload[20..24 + msize]);
    v.extend(extra);
    v.extend(&payload[24 + msize..]);
    v
}

/// What one vendor writes where AOSP defines `partial_update` (16, bool), `apex_info` (17),
/// `security_patch_level` (18), plus numbers AOSP does not use.
fn vendor_fields() -> Vec<u8> {
    [
        len_field(16, b"ACME"),
        len_field(17, &[len_field(1, b"ACJ"), len_field(2, b"ACME")].concat()),
        len_field(18, b""),
        len_field(19, b"acme/phone/phone:16/BUILD/1:user/release-keys"),
        len_field(26, &[len_field(1, b"com.android.adbd"), varint_field(2, 361_000_000)].concat()),
        len_field(27, b"2026-11-01"),
    ]
    .concat()
}

#[test]
fn payload_with_vendor_manifest_fields_opens_and_extracts() {
    let t = tempfile::tempdir().unwrap();
    let (plain, img) = payload(t.path());
    let f = put(t.path(), "payload.bin", &with_manifest_fields(&plain, &vendor_fields()));
    let mut r = PayloadReader::open(&f).map_err(|e| e.to_string()).unwrap();
    assert_eq!(r.partition_names(), ["system"]);
    assert_eq!(r.partition_size("system"), Some(img.len() as u64));
    assert_eq!(r.skipped_fields, [16, 17], "the fields whose content is not what AOSP defines");
    let out = t.path().join("system.img");
    r.extract_partition("system", &out, None, |_| {}).unwrap();
    assert!(std::fs::read(&out).unwrap() == img);
}

#[test]
fn payload_fields_the_kit_reads_stay_strict() {
    let t = tempfile::tempdir().unwrap();
    let (plain, _) = payload(t.path());
    // a well-formed AOSP manifest keeps every field
    let ok = with_manifest_fields(&plain, &[varint_field(16, 1), len_field(18, b"2026-11-01")].concat());
    let r = PayloadReader::open(&put(t.path(), "ok.bin", &ok)).map_err(|e| e.to_string()).unwrap();
    assert!(r.skipped_fields.is_empty());
    assert_eq!(r.manifest.partial_update, Some(true));
    assert_eq!(r.manifest.security_patch_level.as_deref(), Some("2026-11-01"));

    for (name, extra) in [
        ("partitions_as_varint", varint_field(13, 7)),
        ("partition_garbage", len_field(13, &[0xff, 0xff, 0xff])),
        ("block_size_as_bytes", len_field(3, b"4096")),
        ("truncated_field", [varint((19 << 3) | 2), vec![50, b'x']].concat()),
        ("group_wire_type", varint((30 << 3) | 3)),
    ] {
        let f = put(t.path(), &format!("{name}.bin"), &with_manifest_fields(&plain, &extra));
        assert!(PayloadReader::open(&f).is_err(), "{name}");
    }
}

#[test]
fn payload_inside_another_file_is_read_at_its_offset() {
    let t = tempfile::tempdir().unwrap();
    let (plain, img) = payload(t.path());
    let mut bytes = pattern(777, 1);
    bytes.extend(with_manifest_fields(&plain, &vendor_fields()));
    bytes.extend(pattern(100, 2));
    let f = put(t.path(), "ota.zip", &bytes);
    let mut r = PayloadReader::open_at(&f, 777).map_err(|e| e.to_string()).unwrap();
    let out = t.path().join("system.img");
    r.extract_partition("system", &out, None, |_| {}).unwrap();
    assert!(std::fs::read(&out).unwrap() == img);
}

/// A bzip2 block of data that does not compress is longer than the 900 000 bytes it holds.
/// OTA payloads have such blocks (already compressed files inside a 2 MiB operation).
#[test]
fn payload_bz2_block_larger_than_its_content_is_decoded() {
    use std::io::Write;
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let data: Vec<u8> = (0..2 * 1024 * 1024)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        })
        .collect();
    let mut e = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
    e.write_all(&data).unwrap();
    let body = e.finish().unwrap();
    assert!(body.len() > data.len(), "the fixture must not compress");
    let out = tgzx_fs::payload::ops::decompress_op_body(tgzx_fs::payload::proto::OpType::ReplaceBz, &body, data.len() as u64).map_err(|e| e.to_string()).unwrap();
    assert!(out == data);
}
