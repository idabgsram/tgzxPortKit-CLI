use tgzx_fs::cpio::{read_ramdisk, write_ramdisk, CpioEntry, Compression, S_IFDIR, S_IFLNK, S_IFREG};
use tgzx_workspace::{ramdisk_to_workspace, workspace_to_cpio, Kind, Workspace};

fn e(path: &str, mode: u32, data: &[u8]) -> CpioEntry {
    CpioEntry { path: path.into(), mode, uid: 0, gid: 2000, mtime: 77, rdev_major: 0, rdev_minor: 0, data: data.to_vec() }
}

fn sorted(mut v: Vec<CpioEntry>) -> Vec<CpioEntry> {
    v.sort_by(|a, b| a.path.cmp(&b.path));
    v
}

#[test]
fn cpio_workspace_round_trip() {
    let t = tempfile::tempdir().unwrap();
    let mut ws = Workspace::create(&t.path().join("rd")).unwrap();
    let ents = vec![
        e("init", S_IFREG | 0o750, b"ELF"),
        e("sbin", S_IFDIR | 0o750, b""),
        e("sbin/charger", S_IFLNK | 0o777, b"/init"),
        CpioEntry { rdev_major: 5, rdev_minor: 1, ..e("dev/console", 0o020600, b"") },
        e("dev", S_IFDIR | 0o755, b""),
        e("fstab.qcom", S_IFREG | 0o640, b"/dev/block/x /vendor ext4 ro wait\n"),
    ];
    assert_eq!(ramdisk_to_workspace(&ents, &mut ws, "ramdisk").unwrap(), 6);
    assert_eq!(ws.get("sbin/charger").unwrap().unwrap().kind, Kind::Symlink);
    assert_eq!(std::fs::read(ws.host_path("fstab.qcom").unwrap()).unwrap(), ents[5].data);
    let back = workspace_to_cpio(&ws).unwrap();
    assert_eq!(sorted(back), sorted(ents));
}

#[test]
fn implied_parents_and_host_edits() {
    let t = tempfile::tempdir().unwrap();
    let mut ws = Workspace::create(&t.path().join("rd")).unwrap();
    ramdisk_to_workspace(&[e("a/b/c.rc", S_IFREG | 0o644, b"x")], &mut ws, "rd").unwrap();
    let a = ws.get("a").unwrap().unwrap();
    assert_eq!((a.kind, a.mode), (Kind::Dir, 0o755));
    // a script adds a file on the host
    std::fs::write(ws.host_path("a/new.rc").unwrap(), b"on boot\n").unwrap();
    ws.reconcile().unwrap();
    let back = workspace_to_cpio(&ws).unwrap();
    let paths: Vec<&str> = back.iter().map(|x| x.path.as_str()).collect();
    assert_eq!(paths, ["a", "a/b", "a/b/c.rc", "a/new.rc"]);
}

/// The MIUI Pie whyred boot.img ramdisk: cpio -> workspace -> cpio keeps every entry.
/// `TGZX_TEST_BOOT_IMG` names the file.
#[test]
#[ignore]
fn miui_whyred_ramdisk_round_trip() {
    let img = std::fs::read(std::env::var("TGZX_TEST_BOOT_IMG").expect("TGZX_TEST_BOOT_IMG")).unwrap();
    let b = tgzx_fs::bootimg::BootImage::parse(&img).unwrap();
    let (ents, c) = read_ramdisk(b.ramdisk()).unwrap();
    assert_eq!(c, Compression::Gzip);
    let t = tempfile::tempdir().unwrap();
    let mut ws = Workspace::create(&t.path().join("rd")).unwrap();
    ramdisk_to_workspace(&ents, &mut ws, "ramdisk").unwrap();
    let back = workspace_to_cpio(&ws).unwrap();
    assert_eq!(sorted(back.clone()), sorted(ents.clone()));
    let again = write_ramdisk(&back, Compression::Gzip).unwrap();
    let (ents2, _) = read_ramdisk(&again).unwrap();
    assert_eq!(sorted(ents2), sorted(ents.clone()));
    eprintln!("{} entries, ramdisk {} -> {} bytes", ents.len(), b.ramdisk().len(), again.len());
}
