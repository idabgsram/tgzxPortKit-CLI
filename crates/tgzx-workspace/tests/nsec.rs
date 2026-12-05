//! Sub-second mtimes survive image -> workspace -> image (ext4 and EROFS).

use tgzx_fs::erofs::ErofsImage;
use tgzx_fs::ext4::creator::Ext4Creator;
use tgzx_fs::ext4::Ext4Image;
use tgzx_fs::FileNode;
use tgzx_workspace::{build_erofs, build_ext4, extract_image, Workspace};

const ROOT: u32 = 2;

fn find<'a>(n: &'a FileNode, path: &[&str]) -> &'a FileNode {
    match path.split_first() {
        None => n,
        Some((h, rest)) => find(n.children.iter().find(|c| c.name == *h).expect(h), rest),
    }
}

#[test]
fn mtime_nsec_round_trips() {
    let t = tempfile::tempdir().unwrap();
    let img = t.path().join("a.ext4");
    let mut c = Ext4Creator::new_for_file_count(8 << 20, 10).unwrap();
    let d = c.create_dir(ROOT, "d", 0o755, 0, 0, 1_000, None).unwrap();
    let f = c.add_file(d, "f", b"x", 0o644, 0, 0, 2_000, None).unwrap();
    let l = c.add_symlink_with_mode(d, "l", "f", 0o777, 0, 0, 3_000, None).unwrap();
    c.set_mtime_nsec(d, 111_111_111).unwrap();
    c.set_mtime_nsec(f, 222_222_222).unwrap();
    c.set_mtime_nsec(l, 333_333_333).unwrap();
    std::fs::write(&img, c.finish()).unwrap();

    let src = Ext4Image::open(&img).unwrap().build_tree().unwrap();
    assert_eq!(find(&src, &["d", "f"]).mtime_nsec, 222_222_222);

    let mut ws = Workspace::create(&t.path().join("ws")).unwrap();
    extract_image(&img, &mut ws, "a").unwrap();
    for (p, ns) in [("d", 111_111_111), ("d/f", 222_222_222), ("d/l", 333_333_333)] {
        assert_eq!(ws.get(p).unwrap().unwrap().mtime_nsec, ns, "{p}");
    }

    let e4 = t.path().join("b.ext4");
    build_ext4(&mut ws, &e4, None).unwrap();
    let back = Ext4Image::open(&e4).unwrap().build_tree().unwrap();
    let er = t.path().join("b.erofs");
    build_erofs(&mut ws, &er, false).unwrap();
    let back2 = ErofsImage::open(&er).unwrap().build_tree().unwrap();
    for tree in [&back, &back2] {
        assert_eq!(find(tree, &["d"]).mtime_nsec, 111_111_111);
        assert_eq!(find(tree, &["d", "f"]).mtime_nsec, 222_222_222);
        assert_eq!(find(tree, &["d", "l"]).mtime_nsec, 333_333_333);
    }
}

#[test]
fn schema_v1_workspace_opens_with_zero_nsec() {
    let t = tempfile::tempdir().unwrap();
    let dir = t.path().join("ws");
    std::fs::create_dir_all(dir.join("tree")).unwrap();
    let c = rusqlite::Connection::open(dir.join("meta.db")).unwrap();
    c.execute_batch(
        "CREATE TABLE entries(path TEXT PRIMARY KEY, kind INTEGER NOT NULL, mode INTEGER NOT NULL,
             uid INTEGER NOT NULL, gid INTEGER NOT NULL, mtime INTEGER NOT NULL,
             target TEXT, rdev INTEGER NOT NULL, source TEXT);
         CREATE TABLE xattrs(path TEXT NOT NULL, name TEXT NOT NULL, value BLOB NOT NULL,
             PRIMARY KEY(path, name));
         INSERT INTO entries VALUES ('', 2, 493, 0, 0, 5, NULL, 0, NULL);
         PRAGMA user_version = 1;",
    )
    .unwrap();
    drop(c);
    let ws = Workspace::open(&dir).unwrap();
    let root = ws.get("").unwrap().unwrap();
    assert_eq!((root.mtime, root.mtime_nsec), (5, 0));
}
