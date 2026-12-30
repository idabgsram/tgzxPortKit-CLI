//! Release stage: block OTA data, updater script, packages and post-build scripts.

mod common;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use common::*;
use tgzx_pipeline::updater_text::UpdaterText;
use tgzx_pipeline::recipe::load;
use tgzx_pipeline::release::{
    extract_tbp_key, finish, img2sdat, init_tbp_key, inject_tbp_key, key_fingerprint, op_list, read_tbp_key,
    partial_zip, rebuild_from_ota, updater_script, check_auto_names, FinishOptions, NewData, OtaPart, PartialOptions,
    TargetSlot, TbpReader, TbpWriter, KEY_SLOT_MAGIC,
};
use tgzx_pipeline::tbp::{tbp_new_data_reader, Compressor, TbpV2Writer, TBP_CHUNK, TBP_HEADER_V2};
use tgzx_pipeline::PError;

const BS: usize = 4096;

/// 3000 blocks: data in 0..10, 100..1500 and 2999, zeros elsewhere.
fn sample_image(p: &Path) -> Vec<u8> {
    let mut b = vec![0u8; BS * 3000];
    for i in (0..10).chain(100..1500).chain([2999]) {
        b[i * BS..i * BS + 8].copy_from_slice(format!("blk{i:05}").as_bytes());
    }
    std::fs::write(p, &b).unwrap();
    b
}

/// "2k,a0,b0,..." -> [(a0,b0), ...]
fn ranges(s: &str) -> Vec<(usize, usize)> {
    let v: Vec<usize> = s.split(',').map(|x| x.parse().unwrap()).collect();
    assert_eq!(v[0], v.len() - 1, "range count in {s}");
    v[1..].chunks(2).map(|c| (c[0], c[1])).collect()
}

/// What a recovery's block_image_update writes for a full (new/zero only) transfer list.
fn apply(list: &str, new_dat: &[u8], blocks: usize) -> Vec<u8> {
    let mut img = vec![0xAAu8; blocks * BS];
    let mut lines = list.lines();
    assert_eq!(lines.next(), Some("4"));
    let total: usize = lines.next().unwrap().parse().unwrap();
    assert_eq!((lines.next(), lines.next()), (Some("0"), Some("0")));
    let (mut pos, mut written) = (0, 0);
    for l in lines {
        let (cmd, arg) = l.split_once(' ').unwrap();
        for (a, b) in ranges(arg) {
            for blk in a..b {
                let dst = &mut img[blk * BS..(blk + 1) * BS];
                match cmd {
                    "new" => {
                        dst.copy_from_slice(&new_dat[pos..pos + BS]);
                        pos += BS;
                    }
                    "zero" => dst.fill(0),
                    _ => panic!("unexpected command {cmd}"),
                }
                written += 1;
            }
        }
    }
    assert_eq!(pos, new_dat.len(), "all of new.dat is used");
    assert_eq!(written, total, "header block count");
    img
}

#[test]
fn img2sdat_rebuilds_the_image() {
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("t.img");
    let want = sample_image(&img);
    let mut new_dat = Vec::new();
    let list = img2sdat(&img, &mut new_dat).unwrap();
    assert_eq!(new_dat.len(), 1411 * BS, "only blocks holding data go to new.dat");
    assert_eq!(apply(&list, &new_dat, 3000), want);
    for l in list.lines().skip(4) {
        let (cmd, arg) = l.split_once(' ').unwrap();
        if cmd == "new" {
            let n: usize = ranges(arg).iter().map(|(a, b)| b - a).sum();
            assert!(n <= 1024, "new commands are split for progress: {l}");
        }
    }
}

#[test]
fn img2sdat_refuses_a_partial_block() {
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("odd.img");
    std::fs::write(&img, vec![1u8; BS + 1]).unwrap();
    assert!(img2sdat(&img, &mut Vec::new()).is_err());
}

#[test]
fn op_list_adds_every_partition_to_one_group() {
    let parts = [OtaPart { name: "product".into(), size: 4096 }, OtaPart { name: "system".into(), size: 8192 }];
    assert_eq!(
        op_list(&parts, 1 << 30, TargetSlot::Auto),
        "# Remove the dynamic partitions and groups of the slot being flashed (the updater picks it)\n\
         remove_all_groups\n\
         # Add group tgzx_dynamic_partitions with maximum size 1073741824\n\
         add_group tgzx_dynamic_partitions 1073741824\n\
         # Add partition product to group tgzx_dynamic_partitions\n\
         add product tgzx_dynamic_partitions\n\
         # Grow partition product from 0 to 4096\n\
         resize product 4096\n\
         # Add partition system to group tgzx_dynamic_partitions\n\
         add system tgzx_dynamic_partitions\n\
         # Grow partition system from 0 to 8192\n\
         resize system 8192"
    );
}

#[test]
fn op_list_with_an_explicit_slot_names_it() {
    let parts = [OtaPart { name: "system".into(), size: 8192 }];
    assert_eq!(
        op_list(&parts, 1 << 30, TargetSlot::B),
        "# Remove the dynamic partitions and groups of slot _b\n\
         remove_all_groups _b\n\
         # Add group tgzx_dynamic_partitions_b with maximum size 1073741824\n\
         add_group tgzx_dynamic_partitions_b 1073741824\n\
         # Add partition system_b to group tgzx_dynamic_partitions_b\n\
         add system_b tgzx_dynamic_partitions_b\n\
         # Grow partition system_b from 0 to 8192\n\
         resize system_b 8192"
    );
    let a = op_list(&parts, 1 << 30, TargetSlot::A);
    assert!(a.contains("remove_all_groups _a\n") && a.contains("add system_a tgzx_dynamic_partitions_a"), "{a}");
}

#[test]
fn target_slot_values() {
    for (v, want) in [("", TargetSlot::Auto), ("auto", TargetSlot::Auto), ("none", TargetSlot::Auto), ("A", TargetSlot::A), ("_b", TargetSlot::B), ("b", TargetSlot::B)] {
        assert_eq!(TargetSlot::parse(v).unwrap(), want, "{v}");
    }
    assert!(TargetSlot::parse("c").is_err());
    assert_eq!(TargetSlot::B.name("vendor"), "vendor_b");
    assert_eq!(TargetSlot::Auto.name("vendor"), "vendor");
    // a base name ending in _a/_b would read as an explicit slot: auto refuses it
    assert!(check_auto_names(TargetSlot::Auto, &["system".to_string(), "oem_b".to_string()]).is_err());
    assert!(check_auto_names(TargetSlot::Auto, &["system".to_string()]).is_ok());
    assert!(check_auto_names(TargetSlot::B, &["oem_b".to_string()]).is_ok());
}

fn script(slot: TargetSlot) -> String {
    updater_script(
        &["A75".into(), "A75 Elegance".into()],
        "rom",
        "dev",
        "05/12/2026",
        &["product".into(), "system".into()],
        "new.dat.br",
        &[("boot.img".into(), "boot".into()), ("lk.img".into(), "lk_a".into())],
        slot,
        &UpdaterText::default(),
    )
}

#[test]
fn updater_script_auto_slot_checks_model_then_patches() {
    let s = script(TargetSlot::Auto);
    assert!(s.contains(
        "(getprop(\"ro.product.model\") == \"A75\" || getprop(\"ro.product.model\") == \"A75 Elegance\") || \
         abort(\"E3004: This package is for \\\"A75,A75 Elegance\\\" model; this is a \\\"\" + getprop(\"ro.product.model\") + \"\\\".\");"
    ), "{s}");
    // no "must be on slot _a" check: the updater flashes the running slot
    assert!(!s.contains("ro.boot.slot_suffix") && !s.contains("Switch to slot"), "{s}");
    assert!(!s.contains("get_slot_suffix") && !s.contains("Target slot"), "{s}");
    assert!(s.contains("ui_print(\"Flashing rom for dev\");"));
    assert!(s.contains("ui_print(\"Build 05/12/2026\");"));
    let upd = s.find("assert(update_dynamic_partitions(package_extract_file(\"dynamic_partitions_op_list\")));").unwrap();
    let p = s.find("block_image_update(map_partition(\"product\"), package_extract_file(\"product.transfer.list\"), \"product.new.dat.br\", \"product.patch.dat\") ||").unwrap();
    let y = s.find("block_image_update(map_partition(\"system\")").unwrap();
    let extra = s.find("package_extract_file(\"boot.img\", block_by_name(\"boot\"));").unwrap();
    assert!(upd < p && p < y && y < extra, "order");
    assert!(s.contains("package_extract_file(\"lk.img\", block_by_name(\"lk_a\"));"), "{s}");
    assert!(!s.contains("/dev/block/by-name"), "{s}");
    assert!(s.ends_with("ui_print(\"Take a time to visit t.me/tgzxupdates later :D\");"));
}

#[test]
fn updater_script_explicit_slot_names_it() {
    let s = script(TargetSlot::B);
    assert!(s.contains("getprop(\"ro.product.model\") == \"A75\""), "model check kept");
    assert!(s.contains("ui_print(\"Target slot: _b (set by this package)\");"), "{s}");
    assert!(s.contains("(get_slot_suffix() != \"\") || abort(\"E3004: This package writes slot _b of an A/B device"), "{s}");
    assert!(!s.contains("ro.boot.slot_suffix"), "{s}");
    assert!(s.contains("block_image_update(map_partition(\"product_b\"), package_extract_file(\"product.transfer.list\"), \"product.new.dat.br\""), "{s}");
    assert!(s.contains("block_image_update(map_partition(\"system_b\")"), "{s}");
    assert!(s.contains("package_extract_file(\"boot.img\", block_by_name(\"boot_b\"));"), "{s}");
    assert!(s.contains("package_extract_file(\"lk.img\", block_by_name(\"lk_a\"));"), "explicit extra kept: {s}");
}

const REL_DEV: &str = "DEVICE_BUILD_OUTPUT=dynamic_zip\nDEVICE_ASSERT_MODEL=A75\nDEVICE_SUPER_SIZE=268435456\n";

/// Recipe fixture with the release template and built images of 2 partitions.
fn release_fixture(t: &Path, device_extra: &str, build_type: &str) -> (tgzx_pipeline::Recipe, BTreeMap<String, PathBuf>, PathBuf) {
    let res = recipe(t, SRC_CFG, &format!("{DEV_CFG}{device_extra}"));
    let ub = res.join("common/global/release/dynamic_zip/META-INF/com/google/android/update-binary");
    write(&ub, "");
    std::fs::write(&ub, updater_template()).unwrap();
    let (r, _) = load(&res, "rom", "dev", build_type, &t.join("work/inputs")).unwrap();
    let out = t.join("work/out/rom_dev_out");
    let mut imgs = BTreeMap::new();
    for (p, n) in [("system", 6), ("product", 2)] {
        let f = out.join(format!("images/{p}.img"));
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        let mut b = vec![0u8; BS * n];
        b[..4].copy_from_slice(&p.as_bytes()[..4]);
        std::fs::write(&f, b).unwrap();
        imgs.insert(p.to_string(), f);
    }
    (r, imgs, out)
}

const KEY: [u8; 32] = *b"0123456789abcdef0123456789ABCDEF";

/// A stand-in updater with an empty key slot.
fn updater_template() -> Vec<u8> {
    let mut b = b"\x7fELF code before".to_vec();
    b.extend_from_slice(KEY_SLOT_MAGIC);
    b.extend_from_slice(&[0u8; 68]);
    b.extend_from_slice(b"code after");
    b
}

/// `<t>/keys/tbp.key` holding the test key.
fn key_dir(t: &Path) -> PathBuf {
    let k = t.join("keys/tbp.key");
    std::fs::create_dir_all(k.parent().unwrap()).unwrap();
    std::fs::write(&k, KEY).unwrap();
    k
}

fn opts(t: &Path) -> FinishOptions {
    FinishOptions {
        tools: t.join("tools"),
        date: "05/12/2026".into(),
        project: "rom_dev_release".into(),
        tbp_key: Some(key_dir(t)),
        vbmeta: vec![],
        ota_key: None,
    }
}

/// brotli stream -> bytes
fn unbrotli(r: impl Read) -> std::io::Result<Vec<u8>> {
    let mut dat = Vec::new();
    brotli::Decompressor::new(r, 4096).read_to_end(&mut dat)?;
    Ok(dat)
}

#[test]
fn tbp_round_trip_and_wrong_key() {
    let mut data = Vec::new();
    for i in 0..20_000u32 {
        data.extend_from_slice(format!("line {i} of new.dat\n").as_bytes());
    }
    let mut br = Vec::new();
    {
        let mut w = brotli::CompressorWriter::new(&mut br, 4096, 6, 22);
        std::io::Write::write_all(&mut w, &data).unwrap();
    }
    let mut enc = Vec::new();
    {
        let mut w = TbpWriter::new(&mut enc, &KEY, [7u8; 12]).unwrap();
        // odd chunk sizes: the keystream must continue across writes
        for c in br.chunks(1000) {
            std::io::Write::write_all(&mut w, c).unwrap();
        }
    }
    assert_eq!(&enc[..4], b"TBP1");
    assert_eq!(enc[4], 1);
    assert_eq!(&enc[5..17], &[7u8; 12]);
    assert_eq!(enc.len(), br.len() + 17);
    assert_ne!(&enc[17..], &br[..], "payload is encrypted");
    assert!(unbrotli(&enc[17..]).map(|d| d != data).unwrap_or(true), "ciphertext is not brotli");
    let dec = unbrotli(TbpReader::new(&enc[..], &KEY).unwrap()).unwrap();
    assert_eq!(dec, data);
    let mut wrong = KEY;
    wrong[0] ^= 1;
    let bad = unbrotli(TbpReader::new(&enc[..], &wrong).unwrap());
    assert!(bad.map(|d| d != data).unwrap_or(true), "a wrong key must not give the data back");
}

/// A version 2 file of `data` with `chunk`-byte frames, written by `jobs` threads.
fn tbp_v2(data: &[u8], chunk: usize, jobs: usize, key: &[u8; 32]) -> Vec<u8> {
    let comp = std::sync::Arc::new(Compressor::new(jobs).unwrap());
    let mut w = TbpV2Writer::new(Vec::new(), key, [9u8; 12], chunk, comp.clone()).unwrap();
    // odd write sizes: frames are cut by the writer, not by the caller
    for piece in data.chunks(5000) {
        std::io::Write::write_all(&mut w, piece).unwrap();
    }
    w.finish().unwrap()
}

fn read_all(enc: &[u8], key: &[u8; 32]) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    tbp_new_data_reader(enc, key).map_err(std::io::Error::other)?.read_to_end(&mut out)?;
    Ok(out)
}

/// `n` 4096-byte blocks of compressible but distinct data.
fn blocks(n: usize) -> Vec<u8> {
    let mut d = Vec::with_capacity(n * BS);
    for i in 0..n * BS / 16 {
        d.extend_from_slice(format!("{:015}\n", i * 7919 % 100_003).as_bytes());
    }
    d
}

#[test]
fn tbp_v2_round_trip_frames_and_wrong_key() {
    let data = blocks(37);
    for (chunk, jobs) in [(8192, 1), (16384, 4), (65536, 3), (TBP_CHUNK, 2)] {
        let enc = tbp_v2(&data, chunk, jobs, &KEY);
        assert_eq!(&enc[..5], b"TBP1\x02");
        assert_eq!(u32::from_le_bytes(enc[17..21].try_into().unwrap()) as usize, chunk);
        assert_eq!(read_all(&enc, &KEY).unwrap(), data, "chunk {chunk}");
        // ciphertext: no plain frame header after the file header
        let first = u32::from_le_bytes(enc[TBP_HEADER_V2 + 4..TBP_HEADER_V2 + 8].try_into().unwrap()) as usize;
        assert_ne!(first, chunk.min(data.len()), "frame header is encrypted");
        let mut wrong = KEY;
        wrong[0] ^= 1;
        assert!(read_all(&enc, &wrong).is_err(), "wrong key, chunk {chunk}");
    }
    // the same frames whatever the thread count
    assert_eq!(tbp_v2(&data, 16384, 1, &KEY), tbp_v2(&data, 16384, 8, &KEY));
    // empty data: just the end marker
    let empty = tbp_v2(&[], 8192, 2, &KEY);
    assert_eq!(empty.len(), TBP_HEADER_V2 + 8);
    assert_eq!(read_all(&empty, &KEY).unwrap(), Vec::<u8>::new());
}

#[test]
fn tbp_v2_refuses_truncated_trailing_and_bad_headers() {
    let data = blocks(9);
    let enc = tbp_v2(&data, 8192, 2, &KEY);
    assert!(read_all(&enc[..enc.len() - 8], &KEY).is_err(), "no end marker");
    assert!(read_all(&enc[..enc.len() - 100], &KEY).is_err(), "cut inside a frame");
    let mut more = enc.clone();
    more.push(0);
    assert!(read_all(&more, &KEY).is_err(), "data after the end marker");
    let mut flip = enc.clone();
    flip[TBP_HEADER_V2 + 20] ^= 0x40;
    // brotli has no checksum: a flipped bit fails or at least never yields the data
    assert!(read_all(&flip, &KEY).map(|d| d != data).unwrap_or(true), "corrupt frame");
    let mut chunk = enc.clone();
    chunk[17..21].copy_from_slice(&12288u32.to_le_bytes());
    assert!(tbp_new_data_reader(&chunk[..], &KEY).is_err(), "chunk size not a power of two");
    let mut v3 = enc;
    v3[4] = 3;
    assert!(tbp_new_data_reader(&v3[..], &KEY).is_err());
}

#[test]
fn tbp_v2_frames_cross_transfer_list_commands() {
    // img2sdat cuts `new` commands at data ranges; 4-block frames do not line up with them
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("p.img");
    let want = sample_image(&img);
    let comp = std::sync::Arc::new(Compressor::new(3).unwrap());
    let mut w = TbpV2Writer::new(Vec::new(), &KEY, [3u8; 12], 16384, comp).unwrap();
    let list = img2sdat(&img, &mut w).unwrap();
    let enc = w.finish().unwrap();
    let dat = read_all(&enc, &KEY).unwrap();
    assert_eq!(dat.len(), 1411 * BS);
    assert_ne!(dat.len() % 16384, 0, "the last frame is partial");
    assert_eq!(apply(&list, &dat, 3000), want);
}

#[test]
fn tbp_v1_files_still_decode() {
    let data = blocks(5);
    let mut br = Vec::new();
    {
        let mut w = brotli::CompressorWriter::new(&mut br, 4096, 6, 22);
        std::io::Write::write_all(&mut w, &data).unwrap();
    }
    let mut enc = Vec::new();
    {
        let mut w = TbpWriter::new(&mut enc, &KEY, [5u8; 12]).unwrap();
        std::io::Write::write_all(&mut w, &br).unwrap();
    }
    assert_eq!(read_all(&enc, &KEY).unwrap(), data);
}

#[test]
fn tbp_reader_refuses_bad_magic_and_version() {
    let mut enc = Vec::new();
    TbpWriter::new(&mut enc, &KEY, [1u8; 12]).unwrap();
    let mut bad = enc.clone();
    bad[0] = b'X';
    assert!(TbpReader::new(&bad[..], &KEY).is_err());
    bad = enc.clone();
    bad[4] = 2;
    assert!(TbpReader::new(&bad[..], &KEY).is_err());
    assert!(TbpReader::new(&enc[..10], &KEY).is_err(), "short header");
}

#[test]
fn tbp_key_file_must_be_32_bytes() {
    let t = tempfile::tempdir().unwrap();
    let k = key_dir(t.path());
    assert_eq!(read_tbp_key(&k).unwrap(), KEY);
    assert_eq!(key_fingerprint(&KEY).len(), 8);
    std::fs::write(&k, b"short").unwrap();
    assert!(read_tbp_key(&k).is_err());
    assert!(read_tbp_key(&t.path().join("none")).is_err());
}

fn zip_names(z: &Path) -> Vec<String> {
    let a = zip::ZipArchive::new(std::fs::File::open(z).unwrap()).unwrap();
    let mut v: Vec<String> = a.file_names().map(String::from).collect();
    v.sort();
    v
}

fn zip_read(z: &Path, name: &str) -> Vec<u8> {
    let mut a = zip::ZipArchive::new(std::fs::File::open(z).unwrap()).unwrap();
    let mut b = Vec::new();
    a.by_name(name).unwrap().read_to_end(&mut b).unwrap();
    b
}

#[test]
fn release_updater_text_comes_from_the_recipe() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), REL_DEV, "release");
    // most specific first: ROM + device, ROM, device, every build
    write(&r.resources.join("common/global/release/updater_text/header.txt"), "global");
    write(&r.resources.join("common/global/release/updater_text/footer.txt"), "Visit \"example.org\"\nBye\n");
    write(&r.device_dir.join("release/updater_text/header.txt"), "device");
    write(&r.source_dir.join("release/updater_text/header.txt"), "MY \\ ROM\n");
    write(&r.source_dir.join("release").join(&r.device).join("updater_text/notice.txt"), "");
    finish(&r, &imgs, &out, &opts(t.path())).unwrap();
    let s = String::from_utf8(zip_read(&out.join("rom_dev_release_ota.zip"), "META-INF/com/google/android/updater-script")).unwrap();
    let rule = "ui_print(\"================================\");";
    let head = format!("{rule}\nui_print(\"MY \\\\ ROM\");\n{rule}\nui_print(\"Checking Device Model...\");\n");
    assert!(s.starts_with(&head), "{s}");
    assert!(s.ends_with("ui_print(\"Visit \\\"example.org\\\"\");\nui_print(\"Bye\");"), "{s}");
    assert!(!s.contains("NOT FOR SALE") && !s.contains("tgzxupdates"), "{s}");
}

#[test]
fn release_dynamic_zip_package() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), REL_DEV, "release");
    let dz = r.device_dir.join("release/dynamic_zip");
    write(&dz.join("images/boot.img"), "boot");
    write(&dz.join("config"), "# image file = partition name\nboot.img=boot\n");
    let rep = finish(&r, &imgs, &out, &opts(t.path())).unwrap();
    let z = out.join("rom_dev_release_ota.zip");
    assert_eq!(rep.packages, vec![z.clone()]);
    let names = zip_names(&z);
    for n in [
        "META-INF/com/google/android/update-binary",
        "META-INF/com/google/android/updater-script",
        "dynamic_partitions_op_list",
        "boot.img",
        "system.transfer.list",
        "system.tbp",
        "system.patch.dat",
        "product.transfer.list",
        "product.tbp",
    ] {
        assert!(names.iter().any(|x| x == n), "{n} missing from {names:?}");
    }
    assert!(!names.iter().any(|x| x.ends_with(".new.dat") || x.ends_with(".br") || x.ends_with(".7z")), "{names:?}");
    assert_eq!(rep.new_data.as_deref(), Some(format!("tbp (key {})", key_fingerprint(&KEY)).as_str()));
    // the zip's updater carries the key; the template stays empty
    let ub = zip_read(&z, "META-INF/com/google/android/update-binary");
    assert_eq!(ub.len(), updater_template().len());
    assert_eq!(extract_tbp_key(&ub).unwrap(), Some(KEY));
    let tpl = r.resources.join("common/global/release/dynamic_zip/META-INF/com/google/android/update-binary");
    assert_eq!(std::fs::read(tpl).unwrap(), updater_template());
    // the encrypted brotli stream holds the data blocks of system.img
    let enc = zip_read(&z, "system.tbp");
    assert_eq!(&enc[..5], b"TBP1\x02", "new files are version 2");
    assert_eq!(u32::from_le_bytes(enc[17..21].try_into().unwrap()) as usize, TBP_CHUNK);
    let mut dat = Vec::new();
    tbp_new_data_reader(&enc[..], &KEY).unwrap().read_to_end(&mut dat).unwrap();
    let list = String::from_utf8(zip_read(&z, "system.transfer.list")).unwrap();
    assert_eq!(apply(&list, &dat, 6), std::fs::read(&imgs["system"]).unwrap());
    // the host verifier rebuilds every partition from the zip
    for p in ["system", "product"] {
        let back = t.path().join(format!("{p}.back"));
        rebuild_from_ota(&z, p, Some(&KEY), &back).unwrap();
        assert_eq!(std::fs::read(&back).unwrap(), std::fs::read(&imgs[p]).unwrap(), "{p}");
    }
    let mut wrong = KEY;
    wrong[5] ^= 0x80;
    assert!(rebuild_from_ota(&z, "system", Some(&wrong), &t.path().join("bad")).is_err());
    let ops = String::from_utf8(zip_read(&z, "dynamic_partitions_op_list")).unwrap();
    assert!(ops.find("add product ").unwrap() < ops.find("add system ").unwrap(), "super order");
    assert!(ops.contains(&format!("resize system {}", 6 * BS)));
    assert!(ops.contains("remove_all_groups\n") && ops.contains("add system tgzx_dynamic_partitions\n"), "auto: {ops}");
    // compressed new data is stored, the rest deflated
    let mut a = zip::ZipArchive::new(std::fs::File::open(&z).unwrap()).unwrap();
    assert_eq!(a.by_name("system.tbp").unwrap().compression(), zip::CompressionMethod::Stored);
    assert_eq!(a.by_name("system.transfer.list").unwrap().compression(), zip::CompressionMethod::Deflated);
    let us = String::from_utf8(zip_read(&z, "META-INF/com/google/android/updater-script")).unwrap();
    assert!(us.contains("package_extract_file(\"boot.img\", block_by_name(\"boot\"));"));
    assert!(!us.contains("ro.boot.slot_suffix"), "{us}");
    assert!(!out.join("rom_dev_out").exists() && !out.join("ota").exists(), "staging dir removed");
}

#[test]
fn release_super_zip_package() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), "DEVICE_BUILD_OUTPUT=super_zip\n", "release");
    write(&r.device_dir.join("release/super_zip/Readme.txt"), "flash me");
    write(&out.join("super.img"), "super");
    let rep = finish(&r, &imgs, &out, &opts(t.path())).unwrap();
    let z = out.join("rom_dev_release.zip");
    assert_eq!(rep.packages, vec![z.clone()]);
    let names = zip_names(&z);
    for n in ["Readme.txt", "super.img", "images/system.img"] {
        assert!(names.iter().any(|x| x == n), "{n} missing from {names:?}");
    }
    assert!(!names.iter().any(|x| x.ends_with(".zip")), "{names:?}");
}

#[test]
fn debug_build_makes_no_package() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), REL_DEV, "debug");
    let rep = finish(&r, &imgs, &out, &opts(t.path())).unwrap();
    assert!(rep.packages.is_empty());
}

#[test]
fn debug_public_build_makes_the_super_zip() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), "DEVICE_BUILD_OUTPUT=super_zip\n", "debug_public");
    let rep = finish(&r, &imgs, &out, &opts(t.path())).unwrap();
    assert_eq!(rep.packages, vec![out.join("rom_dev_release.zip")]);
}

#[test]
fn post_build_scripts_run_with_old_arguments() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), "", "debug");
    write(
        &r.source_dir.join("post-build.dev.sh"),
        "echo \"$4 $3\" > $1/$2/src.txt\n",
    );
    write(&r.device_dir.join("post-build.sh"), "cp $1/$2/src.txt $1/$2/dev.txt\necho $4 >> $1/$2/dev.txt\n");
    let rep = finish(&r, &imgs, &out, &opts(t.path())).unwrap();
    assert_eq!(rep.scripts, 2);
    let src = std::fs::read_to_string(out.join("src.txt")).unwrap();
    assert_eq!(src.trim(), format!("debug {}", tgzx_sh::paths::for_script(&r.source_dir.to_string_lossy())));
    let dev = std::fs::read_to_string(out.join("dev.txt")).unwrap();
    assert_eq!(dev.lines().collect::<Vec<_>>(), vec![src.trim(), "debug"], "source script runs first");
}

#[test]
fn failing_post_build_script_stops_the_release() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), REL_DEV, "release");
    write(&r.device_dir.join("post-build.sh"), "exit 4\n");
    match finish(&r, &imgs, &out, &opts(t.path())) {
        Err(PError::Script { message, .. }) => assert!(message.contains("status 4"), "{message}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert!(!out.join("rom_dev_release_ota.zip").exists());
}

#[test]
fn dynamic_zip_too_big_for_super_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (mut r, imgs, out) = release_fixture(t.path(), REL_DEV, "release");
    r.device_cfg.insert("DEVICE_SUPER_SIZE".into(), "4096".into());
    match finish(&r, &imgs, &out, &opts(t.path())) {
        Err(PError::Config(m)) => assert!(m.contains("DEVICE_SUPER_SIZE"), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn release_br_format_keeps_plain_brotli_and_the_template_updater() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), &format!("{REL_DEV}DEVICE_RELEASE_NEW_DATA_FORMAT=br\n"), "release");
    let mut o = opts(t.path());
    o.tbp_key = None; // br needs no key
    let rep = finish(&r, &imgs, &out, &o).unwrap();
    let z = &rep.packages[0];
    assert_eq!(rep.new_data.as_deref(), Some("br"));
    let names = zip_names(z);
    assert!(names.iter().any(|x| x == "system.new.dat.br"), "{names:?}");
    assert!(!names.iter().any(|x| x.ends_with(".tbp")), "{names:?}");
    assert_eq!(zip_read(z, "META-INF/com/google/android/update-binary"), updater_template());
    let us = String::from_utf8(zip_read(z, "META-INF/com/google/android/updater-script")).unwrap();
    assert!(us.contains("\"system.new.dat.br\", \"system.patch.dat\")"), "{us}");
    let dat = unbrotli(&zip_read(z, "system.new.dat.br")[..]).unwrap();
    let list = String::from_utf8(zip_read(z, "system.transfer.list")).unwrap();
    assert_eq!(apply(&list, &dat, 6), std::fs::read(&imgs["system"]).unwrap());
    let back = t.path().join("system.back");
    rebuild_from_ota(z, "system", None, &back).unwrap();
    assert_eq!(std::fs::read(&back).unwrap(), std::fs::read(&imgs["system"]).unwrap());
}

#[test]
fn release_tbp_script_names_the_tbp_file() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), REL_DEV, "release");
    let rep = finish(&r, &imgs, &out, &opts(t.path())).unwrap();
    let us = String::from_utf8(zip_read(&rep.packages[0], "META-INF/com/google/android/updater-script")).unwrap();
    assert!(us.contains(
        "block_image_update(map_partition(\"system\"), package_extract_file(\"system.transfer.list\"), \"system.tbp\", \"system.patch.dat\") ||"
    ), "{us}");
}

#[test]
fn release_tbp_without_key_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), REL_DEV, "release");
    let mut o = opts(t.path());
    o.tbp_key = Some(t.path().join("nokey/tbp.key"));
    match finish(&r, &imgs, &out, &o) {
        Err(PError::Config(m)) => assert!(m.contains("tgzx key init") && m.contains("tbp"), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
    o.tbp_key = None;
    assert!(matches!(finish(&r, &imgs, &out, &o), Err(PError::Config(_))));
}

#[test]
fn release_tbp_needs_a_template_with_one_key_slot() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), REL_DEV, "release");
    let ub = r.resources.join("common/global/release/dynamic_zip/META-INF/com/google/android/update-binary");
    std::fs::write(&ub, "prebuilt without a slot").unwrap();
    match finish(&r, &imgs, &out, &opts(t.path())) {
        Err(PError::Config(m)) => assert!(m.contains("key slot"), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn key_slot_inject_then_extract() {
    let mut bin = updater_template();
    assert_eq!(extract_tbp_key(&bin).unwrap(), None, "empty slot");
    inject_tbp_key(&mut bin, &KEY).unwrap();
    assert_eq!(extract_tbp_key(&bin).unwrap(), Some(KEY));
    let o = bin.windows(16).position(|w| w == KEY_SLOT_MAGIC).unwrap() + 16;
    assert!(bin.windows(32).all(|w| w != KEY), "the key is not stored in plain");
    assert_eq!(&bin[o + 64..o + 68], &1u32.to_le_bytes());
    assert!(inject_tbp_key(&mut bin, &KEY).is_err(), "a filled slot is refused");
    let mut two = updater_template();
    two.extend_from_slice(&updater_template());
    assert!(inject_tbp_key(&mut two, &KEY).is_err(), "two slots are refused");
    assert!(inject_tbp_key(&mut b"no slot".to_vec(), &KEY).is_err());
    let mut cut = updater_template();
    cut.truncate(cut.len() - 20);
    assert!(inject_tbp_key(&mut cut, &KEY).is_err(), "truncated slot");
}

#[test]
fn each_user_key_gives_its_own_updater() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), REL_DEV, "release");
    let z1 = finish(&r, &imgs, &out, &opts(t.path())).unwrap().packages.remove(0);
    let z1 = { let k = t.path().join("k1.zip"); std::fs::rename(&z1, &k).unwrap(); k };
    let mut o2 = opts(t.path());
    let k2_path = t.path().join("user2/tbp.key");
    init_tbp_key(&k2_path, false).unwrap();
    let k2 = read_tbp_key(&k2_path).unwrap();
    assert_ne!(k2, KEY);
    o2.tbp_key = Some(k2_path);
    let z2 = finish(&r, &imgs, &out, &o2).unwrap().packages.remove(0);
    let b1 = zip_read(&z1, "META-INF/com/google/android/update-binary");
    let b2 = zip_read(&z2, "META-INF/com/google/android/update-binary");
    assert_ne!(b1, b2);
    assert_eq!(extract_tbp_key(&b1).unwrap(), Some(KEY));
    assert_eq!(extract_tbp_key(&b2).unwrap(), Some(k2));
    let back = t.path().join("sys.back");
    rebuild_from_ota(&z1, "system", Some(&KEY), &back).unwrap();
    assert!(rebuild_from_ota(&z1, "system", Some(&k2), &back).is_err(), "K2 does not decode K's data");
    rebuild_from_ota(&z2, "system", Some(&k2), &back).unwrap();
    assert_eq!(std::fs::read(&back).unwrap(), std::fs::read(&imgs["system"]).unwrap());
}

#[test]
fn key_init_refuses_to_overwrite_without_force() {
    let t = tempfile::tempdir().unwrap();
    let k = t.path().join("cfg/tgzx/tbp.key");
    let fp = init_tbp_key(&k, false).unwrap();
    assert_eq!(fp, key_fingerprint(&read_tbp_key(&k).unwrap()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&k).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(k.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    }
    assert!(init_tbp_key(&k, false).is_err());
    let fp2 = init_tbp_key(&k, true).unwrap();
    assert_ne!(fp, fp2);
}

#[test]
fn unknown_new_data_format_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), &format!("{REL_DEV}DEVICE_RELEASE_NEW_DATA_FORMAT=zst\n"), "release");
    match finish(&r, &imgs, &out, &opts(t.path())) {
        Err(PError::Config(m)) => assert!(m.contains("DEVICE_RELEASE_NEW_DATA_FORMAT"), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

fn partial_opts(t: &Path, fmt: NewData) -> (PartialOptions, PathBuf) {
    let img = t.join("vendor.img");
    let mut b = vec![0u8; BS * 5];
    b[BS..BS + 6].copy_from_slice(b"vendor");
    std::fs::write(&img, &b).unwrap();
    let tpl = t.join("update-binary");
    std::fs::write(&tpl, updater_template()).unwrap();
    let o = PartialOptions {
        models: vec!["A75".into(), "A750".into()],
        label: "vendor for inoia75".into(),
        date: "06/12/2026".into(),
        slot: "_b".into(),
        parts: vec![("vendor".into(), img.clone())],
        fmt,
        updater: tpl,
        ota_key: None,
    };
    (o, img)
}

#[test]
fn partial_zip_writes_one_partition_of_a_slot() {
    let t = tempfile::tempdir().unwrap();
    let (o, img) = partial_opts(t.path(), NewData::Tbp { key: KEY });
    let z = t.path().join("vendor_b.zip");
    partial_zip(&o, &z, &t.path().join("stage")).unwrap();
    assert!(!t.path().join("stage").exists(), "staging removed");
    let names: Vec<String> = zip_names(&z).into_iter().filter(|n| !n.ends_with('/')).collect();
    assert_eq!(
        names,
        vec![
            "META-INF/com/google/android/update-binary",
            "META-INF/com/google/android/updater-script",
            "vendor.patch.dat",
            "vendor.tbp",
            "vendor.transfer.list",
        ]
    );
    let us = String::from_utf8(zip_read(&z, "META-INF/com/google/android/updater-script")).unwrap();
    assert!(!us.contains("update_dynamic_partitions") && !us.contains("op_list"), "{us}");
    assert!(!us.contains("slot_suffix"), "no slot assert: {us}");
    assert!(!us.contains("/dev/block/by-name"), "no raw writes: {us}");
    assert!(us.contains("getprop(\"ro.product.model\") == \"A75\""), "{us}");
    assert!(us.contains(&format!(
        "!less_than_int(block_device_size(map_logical_partition(\"vendor_b\")), \"{}\") || abort(", 5 * BS
    )), "{us}");
    let size_check = us.find("block_device_size").unwrap();
    let write = us.find(
        "block_image_update(map_logical_partition(\"vendor_b\"), package_extract_file(\"vendor.transfer.list\"), \"vendor.tbp\", \"vendor.patch.dat\") ||"
    ).expect(&us);
    assert!(size_check < write);
    let ub = zip_read(&z, "META-INF/com/google/android/update-binary");
    assert_eq!(extract_tbp_key(&ub).unwrap(), Some(KEY), "same key injection as the full zip");
    assert_eq!(std::fs::read(&o.updater).unwrap(), updater_template(), "template untouched");
    let back = t.path().join("back.img");
    rebuild_from_ota(&z, "vendor", Some(&KEY), &back).unwrap();
    assert_eq!(std::fs::read(back).unwrap(), std::fs::read(img).unwrap());
}

#[test]
fn release_target_slot_b_writes_explicit_names() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), &format!("{REL_DEV}DEVICE_RELEASE_TARGET_SLOT=b\n"), "release");
    finish(&r, &imgs, &out, &opts(t.path())).unwrap();
    let z = out.join("rom_dev_release_ota.zip");
    let ops = String::from_utf8(zip_read(&z, "dynamic_partitions_op_list")).unwrap();
    assert!(ops.contains("remove_all_groups _b\n") && ops.contains("add system_b tgzx_dynamic_partitions_b\n"), "{ops}");
    let us = String::from_utf8(zip_read(&z, "META-INF/com/google/android/updater-script")).unwrap();
    assert!(us.contains("map_partition(\"system_b\")") && us.contains("Target slot: _b"), "{us}");
}

#[test]
fn release_target_slot_bad_value_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let (r, imgs, out) = release_fixture(t.path(), &format!("{REL_DEV}DEVICE_RELEASE_TARGET_SLOT=c\n"), "release");
    match finish(&r, &imgs, &out, &opts(t.path())) {
        Err(PError::Config(m)) => assert!(m.contains("DEVICE_RELEASE_TARGET_SLOT"), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn partial_zip_br_and_no_slot() {
    let t = tempfile::tempdir().unwrap();
    let (mut o, _) = partial_opts(t.path(), NewData::Br);
    o.slot = String::new();
    let z = t.path().join("vendor.zip");
    partial_zip(&o, &z, &t.path().join("stage")).unwrap();
    let us = String::from_utf8(zip_read(&z, "META-INF/com/google/android/updater-script")).unwrap();
    assert!(us.contains("map_logical_partition(\"vendor\")") && us.contains("\"vendor.new.dat.br\""), "{us}");
    assert!(us.contains("ui_print(\"Checking vendor of the current slot (\" + get_slot_suffix() + \")...\");"), "{us}");
    assert!(!us.contains("vendor_b") && !us.contains("slot_suffix\")"), "{us}");
    assert_eq!(zip_read(&z, "META-INF/com/google/android/update-binary"), updater_template());
}

#[test]
fn a_zip_is_signed_and_carries_the_certificate() {
    use tgzx_sign::signers::ota::{verify, OtaKey, OTACERT};
    let t = tempfile::tempdir().unwrap();
    let (mut o, _) = partial_opts(t.path(), NewData::Tbp { key: KEY });
    o.ota_key = Some(OtaKey::testkey());
    let z = t.path().join("vendor_b.zip");
    partial_zip(&o, &z, &t.path().join("stage")).unwrap();
    assert!(verify(&z, None).unwrap().testkey);
    assert_eq!(zip_read(&z, OTACERT), OtaKey::testkey().cert_pem().as_bytes());
    // a certificate that is in the files already does not end up in the zip twice
    let d = t.path().join("files");
    std::fs::create_dir_all(d.join("META-INF/com/android")).unwrap();
    std::fs::write(d.join(OTACERT), "old").unwrap();
    tgzx_pipeline::release::zip_dir(&d, &z, o.ota_key.as_ref()).unwrap();
    assert_eq!(zip_names(&z).iter().filter(|n| *n == OTACERT).count(), 1);
    assert_ne!(zip_read(&z, OTACERT), b"old");
}

#[test]
fn the_key_for_zips_is_chosen() {
    use tgzx_pipeline::zipsign::{cert_path, init_ota_key, ota_key};
    let t = tempfile::tempdir().unwrap();
    let own = t.path().join("cfg/ota.pem");
    assert!(ota_key(None, Some(&own)).unwrap().unwrap().is_testkey());
    let name = init_ota_key(&own, false).unwrap();
    assert!(init_ota_key(&own, false).unwrap_err().to_string().contains("exists"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&own).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert_eq!(ota_key(None, Some(&own)).unwrap().unwrap().name(), name);
    assert_eq!(ota_key(Some(own.to_str().unwrap()), None).unwrap().unwrap().name(), name);
    assert!(ota_key(Some("testkey"), Some(&own)).unwrap().unwrap().is_testkey());
    assert!(ota_key(Some("none"), Some(&own)).unwrap().is_none());
    // an own key that is not complete is an error, not a silent change to the test key
    std::fs::remove_file(cert_path(&own)).unwrap();
    assert!(ota_key(None, Some(&own)).is_err());
}
