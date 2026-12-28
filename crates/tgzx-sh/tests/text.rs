use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;

use tgzx_sh::{run_script, RunOptions, RunReport};
use tgzx_workspace::Workspace;

struct T {
    _t: tempfile::TempDir,
    root: PathBuf,
    ws: PathBuf,
}

fn setup() -> T {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().to_path_buf();
    let ws = root.join("ws");
    Workspace::create(&ws).unwrap();
    fs::create_dir_all(root.join("res")).unwrap();
    T { _t: t, root, ws }
}

impl T {
    fn tree(&self) -> PathBuf {
        self.ws.join("tree")
    }
    fn put(&self, rel: &str, s: &[u8]) {
        let p = self.tree().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, s).unwrap();
    }
    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.tree().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
    }
    fn run(&self, script: &str) -> RunReport {
        let s = self.root.join("s.sh");
        fs::write(&s, script).unwrap();
        let opts = RunOptions {
            cwd: self.tree(),
            workspaces: vec![self.ws.clone()],
            resources: vec![self.root.join("res")],
            scratch: self.root.join("scratch"),
            env: vec![],
            aliases: vec![],
        };
        let args = [self.tree().to_string_lossy().into_owned(), self.root.join("res").to_string_lossy().into_owned()];
        run_script(&s, &args, &opts).unwrap()
    }
    /// Runs and expects no error and no warning.
    fn ok(&self, script: &str) {
        let r = self.run(script);
        assert!(r.error.is_none(), "{:?}", r.error);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    }
}

#[test]
fn tee_append_and_devnull() {
    let t = setup();
    t.ok("echo a | tee $1/f > /dev/null\necho b | tee -a $1/f /dev/null > $1/out\n");
    assert_eq!(t.read("f"), "a\nb\n");
    assert_eq!(t.read("out"), "b\n");
}

#[test]
fn head_tail_wc_cut_tr() {
    let t = setup();
    t.put("f", b"k=1\nv=\"x\" y\nl3\nl4\nl5\n");
    t.ok(concat!(
        "head -n2 $1/f > $1/h2\nhead -n1 $1/f > $1/h1\nn=2; head -n$n $1/f > $1/hn\n",
        "tail -1 $1/f > $1/t1\ntail -n1 $1/f > $1/tn1\ntail -n 2 $1/f > $1/t2\ntail -n +4 $1/f > $1/tp\n",
        "wc -l < $1/f > $1/w\n",
        "head -n1 $1/f | cut -d= -f2 > $1/c1\nsed -n 2p $1/f | cut -d\\\" -f2 > $1/c2\necho a:b:c:d | cut -d : -f 2,4 > $1/c3\necho a/b/c | cut -d/ -f2- > $1/c4\n",
        "echo hello | tr a-z A-Z > $1/tr1\necho hexllxo | tr -d x > $1/tr2\n",
        "printf 'b\\nb\\na\\nb\\n' | uniq > $1/u\n",
    ));
    for (f, want) in [
        ("h2", "k=1\nv=\"x\" y\n"),
        ("h1", "k=1\n"),
        ("hn", "k=1\nv=\"x\" y\n"),
        ("t1", "l5\n"),
        ("tn1", "l5\n"),
        ("t2", "l4\nl5\n"),
        ("tp", "l4\nl5\n"),
        ("w", "5\n"),
        ("c1", "1\n"),
        ("c2", "x\n"),
        ("c3", "b:d\n"),
        ("c4", "b/c\n"),
        ("tr1", "HELLO\n"),
        ("tr2", "hello\n"),
        ("u", "b\na\nb\n"),
    ] {
        assert_eq!(t.read(f), want, "{f}");
    }
}

#[test]
fn date_whoami_hostname_lsb_release() {
    let t = setup();
    t.ok("date +%Y%m%d > $1/d\ndate > $1/plain\nwhoami > $1/w\nhostname > $1/h\nlsb_release -d | grep Description | cut -d: -f1 > $1/l\n");
    let d = t.read("d");
    assert_eq!(d.trim().len(), 8, "{d}");
    assert!(d.starts_with("20"), "{d}");
    assert!(!t.read("plain").trim().is_empty());
    assert_eq!(t.read("w"), "root\n");
    assert!(!t.read("h").trim().is_empty());
    assert_eq!(t.read("l"), "Description\n");
}

#[test]
fn sed_bre_groups() {
    let t = setup();
    t.put("f", b"ab x\nzz\n");
    t.ok("sed -i 's/\\(a\\)b/\\1c/' $1/f\n");
    assert_eq!(t.read("f"), "ac x\nzz\n");
}

#[test]
fn sed_substitutions() {
    let t = setup();
    t.put("p", b"ro.config.ringtone=a\nro.x=1 ro.x=1\n(typeattributeset t (a b))\nro.apex.updatable=false\npath=/a/b\n");
    t.ok(concat!(
        "sed -i \"s/ro.config.ringtone/#ro.config.ringtone/\" $1/p\n",
        "sed -i 's/ro.x=1/ro.x=2/g' $1/p\n",
        "sed -i \"s/(typeattributeset t (/(typeattributeset t (n /\" $1/p\n",
        "sed -i -e 's|path=/a|path=/c|' -e 's/updatable=false/updatable=true/' $1/p\n",
    ));
    assert_eq!(
        t.read("p"),
        "#ro.config.ringtone=a\nro.x=2 ro.x=2\n(typeattributeset t (n a b))\nro.apex.updatable=true\npath=/c/b\n"
    );
}

#[test]
fn sed_delete_by_regex() {
    let t = setup();
    t.put("p", b"a=1\nro.build.fingerprint=x\n(genfscon fuseblk / x)\nb=2\nneverallow x nlmsg y\n");
    t.ok("sed -i '/ro.build.fingerprint/d' $1/p\nsed -i '/^(genfscon fuseblk \\/ /d' $1/p\nsed -i '/neverallow.*nlmsg/d' $1/p\nsed -i 1d $1/p\n");
    assert_eq!(t.read("p"), "b=2\n");
}

#[test]
fn sed_append_after_match() {
    let t = setup();
    t.put("x", b"<a>\n<sepolicy>\n</a>\n");
    t.ok("sed -i '/<sepolicy>/a NEW' $1/x\nsed -i '$a last line' $1/x\n");
    assert_eq!(t.read("x"), "<a>\n<sepolicy>\nNEW\n</a>\nlast line\n");
}

#[test]
fn sed_insert_multiline_text() {
    let t = setup();
    t.put("x", b"<a>\n<sepolicy>\n</a>\n");
    t.ok("sed -i '/<sepolicy>/i\\\n    <one/>\\\n    <two/>' $1/x\n");
    assert_eq!(t.read("x"), "<a>\n    <one/>\n    <two/>\n<sepolicy>\n</a>\n");
}

#[test]
fn sed_n_p_and_stdin() {
    let t = setup();
    t.put("j", b"{\n  \"FINGERPRINT\" : \"g/x:14\",\n}\n");
    t.ok(concat!(
        "sed -n 's/.*\"FINGERPRINT\"[[:space:]]*:[[:space:]]*\"\\([^\"]*\\)\".*/\\1/p' $1/j > $1/fp\n",
        "echo pixel_beta | sed 's/_beta//' > $1/b\n",
        "echo ro.v.inc=42 | sed 's|ro.v.inc=||' > $1/c\n",
        "echo aaa | sed -E 's/a+/b/' > $1/e\n",
    ));
    assert_eq!(t.read("fp"), "g/x:14\n");
    assert_eq!(t.read("b"), "pixel\n");
    assert_eq!(t.read("c"), "42\n");
    assert_eq!(t.read("e"), "b\n");
}

#[test]
fn sed_slurp_idiom_replaces_across_lines() {
    let t = setup();
    t.put("m", b"<v>1.0</v>\n  <n>IPower</n>\nend\n");
    t.ok("sed -i ':a;N;$!ba;s/<v>1.0<\\/v>\\n  <n>IPower<\\/n>/<v>2<\\/v>/' $1/m\n");
    assert_eq!(t.read("m"), "<v>2</v>\nend\n");
}

#[test]
fn sed_without_trailing_newline_keeps_it_missing() {
    let t = setup();
    t.put("f", b"a\nb");
    t.ok("sed -i 's/b/c/' $1/f\n");
    assert_eq!(t.read("f"), "a\nc");
}

#[test]
fn sed_unsupported_command_stops_run() {
    let t = setup();
    t.put("f", b"a\n");
    let r = t.run("sed -i 's/a/\\U&/' $1/f\necho after > $1/after\n");
    assert_eq!(r.error.expect("error").command, "sed");
    assert!(!t.tree().join("after").exists());
}

#[test]
fn grep_p_lookahead() {
    let t = setup();
    t.put("p", b"ro.a=1\nro.build.id=XYZ\nRO.CASE=1\n");
    t.ok(concat!(
        "v=ro.build.id; grep -oP \"(?<=^$v=).*\" $1/p > $1/g1\n",
        "grep -oP 'ro\\.(?=build)' $1/p > $1/g2\n",
        "grep -i 'ro.case=' $1/p > $1/g3\n",
        "grep -m1 -oE 'ro\\.[a-z]+' $1/p > $1/g4\n",
        "grep -A1 'ro.a=' $1/p > $1/g5\n",
        "if grep -qE 'build\\.(id|x)' $1/p; then echo yes > $1/g6; fi\n",
        "if grep -q nothing $1/p; then echo yes > $1/g7; else echo no > $1/g7; fi\n",
        "printf 'ro.a=1\\nzz\\n' > $1/pats; grep -xFf $1/pats $1/p > $1/g8\n",
        "grep -c ro $1/p > $1/g9\n",
        "grep -v ro $1/p > $1/g10\n",
    ));
    for (f, want) in [
        ("g1", "XYZ\n"),
        ("g2", "ro.\n"),
        ("g3", "RO.CASE=1\n"),
        ("g4", "ro.a\n"),
        ("g5", "ro.a=1\nro.build.id=XYZ\n"),
        ("g6", "yes\n"),
        ("g7", "no\n"),
        ("g8", "ro.a=1\n"),
        ("g9", "2\n"),
        ("g10", "RO.CASE=1\n"),
    ] {
        assert_eq!(t.read(f), want, "{f}");
    }
}

#[test]
fn awk_print_field_with_f() {
    let t = setup();
    t.ok("echo 12.5.x | awk -F '.' '{print $1}' > $1/a\necho 'a b  c' | awk '{print $2, $3}' > $1/b\necho a:b | awk -F: '{print $2}' > $1/c\n");
    assert_eq!(t.read("a"), "12\n");
    assert_eq!(t.read("b"), "b c\n");
    assert_eq!(t.read("c"), "b\n");
    let r = t.run("echo a | awk '!seen[$0]++'\n");
    assert_eq!(r.error.expect("error").command, "awk");
}

#[test]
fn ls_lists_like_gnu() {
    let t = setup();
    t.put("d/smali/a", b"");
    t.put("d/smali_classes2/b", b"");
    t.put("d/smali_classes2/c", b"");
    t.ok("ls \"$1/d/smali\"* > $1/out\nls $1/d/smali > $1/one\n");
    let tree = t.tree();
    let d = tree.join("d");
    assert_eq!(
        t.read("out"),
        format!("{0}/smali:\na\n\n{0}/smali_classes2:\nb\nc\n", tgzx_sh::paths::for_script(&d.to_string_lossy()))
    );
    assert_eq!(t.read("one"), "a\n");
}

fn make_zip(p: &std::path::Path, entries: &[(&str, &[u8], bool)]) {
    let f = fs::File::create(p).unwrap();
    let mut z = zip::ZipWriter::new(f);
    for (name, data, stored) in entries {
        let o = zip::write::SimpleFileOptions::default().compression_method(if *stored {
            zip::CompressionMethod::Stored
        } else {
            zip::CompressionMethod::Deflated
        });
        z.start_file(*name, o).unwrap();
        z.write_all(data).unwrap();
    }
    z.finish().unwrap();
}

fn zip_entries(p: &std::path::Path) -> Vec<(String, Vec<u8>, zip::CompressionMethod)> {
    let mut a = zip::ZipArchive::new(fs::File::open(p).unwrap()).unwrap();
    let mut out = Vec::new();
    for i in 0..a.len() {
        let mut f = a.by_index(i).unwrap();
        let mut v = Vec::new();
        f.read_to_end(&mut v).unwrap();
        out.push((f.name().to_string(), v, f.compression()));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[test]
fn zip_add_store_junk_paths_keeps_other_entries() {
    let t = setup();
    make_zip(&t.tree().join("a.jar"), &[("META-INF/x", b"meta", false), ("classes.dex", b"old", true)]);
    t.put("dec/classes.dex", b"new1");
    t.put("dec/classes2.dex", b"new2");
    t.put("dec/other.txt", b"o");
    t.ok("zip -qj0 $1/a.jar \"$1/dec/classes*\"\n");
    let e = zip_entries(&t.tree().join("a.jar"));
    let names: Vec<&str> = e.iter().map(|x| x.0.as_str()).collect();
    assert_eq!(names, ["META-INF/x", "classes.dex", "classes2.dex"]);
    assert_eq!(e[0].1, b"meta");
    assert_eq!(e[1].1, b"new1");
    assert_eq!(e[2].1, b"new2");
    assert_eq!(e[1].2, zip::CompressionMethod::Stored);
    t.ok("zip -gjq $1/a.jar $1/dec/other.txt\n");
    assert_eq!(zip_entries(&t.tree().join("a.jar")).len(), 4);
}

#[test]
fn unzip_extracts_matching_entries() {
    let t = setup();
    make_zip(&t.tree().join("p.apk"), &[("classes.dex", b"c1", false), ("classes2.dex", b"c2", true), ("res/x.xml", b"x", false)]);
    t.ok("unzip \"$1/p.apk\" 'classes*.dex' -d \"$1/out\" > /dev/null 2>&1\nunzip -o -q $1/p.apk -d $1/all\n");
    assert_eq!(t.read("out/classes.dex"), "c1");
    assert_eq!(t.read("out/classes2.dex"), "c2");
    assert!(!t.tree().join("out/res").exists());
    assert_eq!(t.read("all/res/x.xml"), "x");
}

#[test]
fn zipalign_aligns_stored_entries() {
    let t = setup();
    make_zip(&t.tree().join("in.jar"), &[("a", b"123", true), ("bb", b"4567", true), ("c.dex", b"deflate me", false), ("ddd", b"x", true)]);
    t.ok("zipalign -v 4 $1/in.jar $1/out.jar > /dev/null\n");
    let mut a = zip::ZipArchive::new(fs::File::open(t.tree().join("out.jar")).unwrap()).unwrap();
    for i in 0..a.len() {
        let f = a.by_index(i).unwrap();
        if f.compression() == zip::CompressionMethod::Stored {
            assert_eq!(f.data_start() % 4, 0, "{}", f.name());
        }
    }
    assert_eq!(zip_entries(&t.tree().join("out.jar")), zip_entries(&t.tree().join("in.jar")));
}

#[test]
fn xz_dk_keeps_input() {
    let t = setup();
    let mut w = lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::default()).unwrap();
    w.write_all(b"apk bytes").unwrap();
    let data = w.finish().unwrap();
    t.put("app/N.apk.xz", &data);
    t.ok("cd $1/app\nxz -dk N.apk.xz\n");
    assert_eq!(t.read("app/N.apk"), "apk bytes");
    assert!(t.tree().join("app/N.apk.xz").exists());
}

#[test]
fn workspace_dir_outside_tree_is_scratch() {
    let t = setup();
    t.ok("w=$1/../apktool\nmkdir -p $w/x\necho a > $w/x/f\ncp $w/x/f $1/f\nrm -rf $w\n");
    assert_eq!(t.read("f"), "a\n");
    assert!(!t.ws.join("apktool").exists());
    let r = t.run("rm -f $1/../meta.db\n");
    assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
    assert!(t.ws.join("meta.db").exists());
}

#[test]
fn sed_deletes_one_hal_block_of_a_vintf_manifest() {
    let t = setup();
    let hal = |n: &str| format!("    <hal format=\"hidl\">\n        <name>{n}</name>\n        <version>1.2</version>\n    </hal>\n");
    t.put("m.xml", format!("<manifest>\n{}{}{}</manifest>\n", hal("a.b"), hal("android.hardware.nfc"), hal("c.d")).as_bytes());
    t.ok("sed -i '/<hal format=\"hidl\">/{N;/<name>android\\.hardware\\.nfc<\\/name>/{:a;N;/<\\/hal>/!ba;d}}' $1/m.xml\n");
    assert_eq!(t.read("m.xml"), format!("<manifest>\n{}{}</manifest>\n", hal("a.b"), hal("c.d")));
}

#[test]
fn sha256sum_of_files_and_stdin() {
    let t = setup();
    t.put("f", b"abc");
    t.put("g", b"");
    t.ok("sha256sum $1/f > $1/s1\nsha256sum < $1/f > $1/s2\nsha256sum $1/f | cut -d\" \" -f1 > $1/s3\ncd $1 && sha256sum f g > $1/s4\n");
    let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    assert!(t.read("s1").starts_with(&format!("{abc}  ")), "{}", t.read("s1"));
    assert!(t.read("s1").ends_with("/f\n"));
    assert_eq!(t.read("s2"), format!("{abc}  -\n"));
    assert_eq!(t.read("s3"), format!("{abc}\n"));
    assert_eq!(t.read("s4"), format!("{abc}  f\n{empty}  g\n"));
}

#[cfg(unix)]
#[test]
fn writes_to_a_shared_file_leave_the_other_workspace_alone() {
    use std::os::unix::fs::PermissionsExt;
    let t = setup();
    let big = vec![0u8; 70_000];
    let out = tempfile::tempdir().unwrap();
    for f in ["a", "b", "c"] {
        t.put(f, &big);
        let h = t.tree().join(f);
        std::fs::hard_link(&h, out.path().join(f)).unwrap();
        std::fs::set_permissions(&h, std::fs::Permissions::from_mode(0o444)).unwrap();
    }
    t.put("new", b"new");
    t.ok("cp $1/new $1/a\nprintf x | tee -a $1/b > /dev/null\ncp $1/c $1/d\nprintf y >> $1/d\n");
    assert_eq!(t.read("a"), "new");
    assert_eq!(std::fs::read(t.tree().join("b")).unwrap().len(), big.len() + 1);
    assert_eq!(std::fs::read(t.tree().join("d")).unwrap().len(), big.len() + 1);
    for f in ["a", "b", "c"] {
        assert_eq!(std::fs::read(out.path().join(f)).unwrap(), big, "{f} outside changed");
    }
}
