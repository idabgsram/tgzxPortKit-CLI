//! `tgzx tools` and make's early tool check, against file:// URLs and a local HTTP server.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use md5::Md5;
use sha2::{Digest, Sha256};

fn tgzx(cache: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_tgzx"));
    c.env("XDG_CACHE_HOME", cache).env("LOCALAPPDATA", cache).env_remove("TGZX_RESOURCES");
    c
}

fn sha256(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}

fn md5(b: &[u8]) -> String {
    format!("{:x}", Md5::digest(b))
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn file_url(p: &Path) -> String {
    let p = tgzx_sh::paths::for_script(&p.to_string_lossy());
    format!("file://{}{p}", if p.starts_with('/') { "" } else { "/" })
}

fn tools_dir(cache: &Path) -> PathBuf {
    cache.join("tgzx").join("tools")
}

/// Files left behind in the tools dir by a failed download.
fn leftovers(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with(".download-") || n.starts_with(".unpack-"))
                .collect()
        })
        .unwrap_or_default()
}

fn manifest(dir: &Path, tools: &str) -> PathBuf {
    let p = dir.join("manifest.json");
    std::fs::write(&p, format!(r#"{{"tools":[{tools}]}}"#)).unwrap();
    p
}

fn jar_tool(url: &str, sha: &str) -> String {
    format!(
        r#"{{"name":"fakejar","title":"Fake","version":"9.9","needed_by":"tests","java":true,
            "files":["fake/fake.jar"],"downloads":[{{"url":"{url}","sha256":"{sha}","dest":"fake/fake.jar"}}]}}"#
    )
}

#[test]
fn fetch_from_file_url_then_check_reports_it() {
    let t = tempfile::tempdir().unwrap();
    let cache = t.path().join("cache");
    let payload = b"not really a jar".to_vec();
    let src = t.path().join("fake.jar");
    std::fs::write(&src, &payload).unwrap();
    let m = manifest(
        t.path(),
        &jar_tool(&file_url(&src), &sha256(&payload)),
    );

    let o = tgzx(&cache)
        .args(["tools", "fetch", "fakejar", "--manifest"])
        .arg(&m)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("fakejar: 9.9 installed"), "{}", text(&o));
    assert_eq!(
        std::fs::read(tools_dir(&cache).join("fake/fake.jar")).unwrap(),
        payload
    );

    // second run: nothing to do
    let o = tgzx(&cache)
        .args(["tools", "fetch", "--manifest"])
        .arg(&m)
        .output()
        .unwrap();
    assert!(text(&o).contains("already there"), "{}", text(&o));

    let o = tgzx(&cache)
        .args(["--json", "tools", "check", "--manifest"])
        .arg(&m)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", text(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let tool = &v["tools"][0];
    assert_eq!(tool["name"], "fakejar");
    assert_eq!(tool["found"], true);
    assert_eq!(tool["version"], "9.9");
}

#[test]
fn sha256_mismatch_rejects_and_leaves_nothing() {
    let t = tempfile::tempdir().unwrap();
    let cache = t.path().join("cache");
    let src = t.path().join("fake.jar");
    std::fs::write(&src, b"tampered").unwrap();
    let m = manifest(
        t.path(),
        &jar_tool(&file_url(&src), &sha256(b"original")),
    );

    let o = tgzx(&cache)
        .args(["tools", "fetch", "fakejar", "--manifest"])
        .arg(&m)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(text(&o).contains("sha256 mismatch"), "{}", text(&o));
    let dir = tools_dir(&cache);
    assert!(!dir.join("fake/fake.jar").exists());
    assert!(!dir.join("fake").exists());
    assert!(leftovers(&dir).is_empty(), "{:?}", leftovers(&dir));

    let o = tgzx(&cache)
        .args(["--json", "tools", "check", "--manifest"])
        .arg(&m)
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["tools"][0]["found"], false);
    assert_eq!(v["tools"][0]["hint"], "run `tgzx tools fetch fakejar`");
}

fn tar_gz(top: &str, files: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::fast(),
    ));
    for (name, data, mode) in files {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(*mode);
        h.set_cksum();
        b.append_data(&mut h, format!("{top}/{name}"), *data)
            .unwrap();
    }
    b.into_inner().unwrap().finish().unwrap()
}

/// Serves `body` once per connection for `n` connections; returns the URL.
fn serve(body: Vec<u8>, n: usize) -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().take(n) {
            let mut s = s.unwrap();
            let mut req = [0u8; 4096];
            let _ = s.read(&mut req);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            s.write_all(head.as_bytes()).unwrap();
            s.write_all(&body).unwrap();
        }
    });
    format!("http://127.0.0.1:{port}/kit.tar.gz")
}

#[test]
fn fetch_archive_over_http_unpacks_and_sets_exec_bits() {
    let t = tempfile::tempdir().unwrap();
    let cache = t.path().join("cache");
    let body = tar_gz(
        "Kit-v1",
        &[
            ("run.sh", b"#!/bin/sh\necho hi\n", 0o644),
            ("bin/linux/x86_64/tool", b"\x7fELF", 0o644),
            ("readme.txt", b"hi", 0o644),
        ],
    );
    let url = serve(body.clone(), 1);
    let m = manifest(
        t.path(),
        &format!(
            r#"{{"name":"kit","title":"Kit","version":"1","needed_by":"tests","files":["Kit/run.sh"],
                "executable":["Kit/run.sh","Kit/bin/linux"],
                "downloads":[{{"url":"{url}","sha256":"{}","unpack":"tar.gz","strip_top_dir":true,"dest":"Kit"}}]}}"#,
            sha256(&body)
        ),
    );
    let o = tgzx(&cache)
        .args(["tools", "fetch", "kit", "--manifest"])
        .arg(&m)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", text(&o));
    let dir = tools_dir(&cache);
    assert_eq!(std::fs::read(dir.join("Kit/readme.txt")).unwrap(), b"hi");
    assert!(leftovers(&dir).is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &str| std::fs::metadata(dir.join(p)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode("Kit/run.sh"), 0o755);
        assert_eq!(mode("Kit/bin/linux/x86_64/tool"), 0o755);
        assert_eq!(mode("Kit/readme.txt"), 0o644);
    }
}

#[test]
fn manual_tool_needs_file_and_checks_md5() {
    let t = tempfile::tempdir().unwrap();
    let cache = t.path().join("cache");
    let body = tar_gz("Kit", &[("run.sh", b"#!/bin/sh\n", 0o755)]);
    let m = manifest(
        t.path(),
        &format!(
            r#"{{"name":"kit","title":"Kit","version":"3.8","needed_by":"tests","homepage":"https://example.org/kit","files":["Kit/run.sh"],
                "downloads":[{{"url":"https://example.org/kit.tar.gz","file_name":"kit.tar.gz","md5":"{}","unpack":"tar.gz","strip_top_dir":true,"dest":"Kit","manual":true}}]}}"#,
            md5(&body)
        ),
    );
    let o = tgzx(&cache)
        .args(["tools", "fetch", "kit", "--manifest"])
        .arg(&m)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(
        text(&o).contains("tgzx tools fetch kit --file"),
        "{}",
        text(&o)
    );

    let bad = t.path().join("bad.tar.gz");
    std::fs::write(&bad, tar_gz("Kit", &[("run.sh", b"other", 0o755)])).unwrap();
    let o = tgzx(&cache)
        .args(["tools", "fetch", "kit", "--file"])
        .arg(&bad)
        .arg("--manifest")
        .arg(&m)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(text(&o).contains("md5 mismatch"), "{}", text(&o));
    assert!(!tools_dir(&cache).join("Kit").exists());

    let good = t.path().join("kit.tar.gz");
    std::fs::write(&good, &body).unwrap();
    let o = tgzx(&cache)
        .args(["tools", "fetch", "kit", "--file"])
        .arg(&good)
        .arg("--manifest")
        .arg(&m)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", text(&o));
    assert!(tools_dir(&cache).join("Kit/run.sh").is_file());
}

#[test]
fn archive_entries_outside_the_dir_are_refused() {
    let t = tempfile::tempdir().unwrap();
    let cache = t.path().join("cache");
    let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::fast(),
    ));
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(tar::EntryType::Symlink);
    h.set_size(0);
    h.set_mode(0o777);
    b.append_link(&mut h, "Kit/evil", "/etc").unwrap();
    let body = b.into_inner().unwrap().finish().unwrap();
    let src = t.path().join("kit.tar.gz");
    std::fs::write(&src, &body).unwrap();
    let m = manifest(
        t.path(),
        &format!(
            r#"{{"name":"kit","title":"Kit","version":"1","needed_by":"tests","files":["Kit/run.sh"],
                "downloads":[{{"url":"{}","sha256":"{}","unpack":"tar.gz","strip_top_dir":true,"dest":"Kit"}}]}}"#,
            file_url(&src),
            sha256(&body)
        ),
    );
    let o = tgzx(&cache)
        .args(["tools", "fetch", "kit", "--manifest"])
        .arg(&m)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(text(&o).contains("refused"), "{}", text(&o));
    assert!(!tools_dir(&cache).join("Kit").exists());
    assert!(leftovers(&tools_dir(&cache)).is_empty());
}

#[test]
fn plain_http_to_other_hosts_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let cache = t.path().join("cache");
    let m = manifest(
        t.path(),
        &jar_tool("http://example.org/x.jar", &"0".repeat(64)),
    );
    let o = tgzx(&cache)
        .args(["tools", "fetch", "fakejar", "--manifest"])
        .arg(&m)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(text(&o).contains("only https"), "{}", text(&o));
}

#[test]
fn detect_only_tools_are_not_fetched() {
    let t = tempfile::tempdir().unwrap();
    let o = tgzx(t.path())
        .args(["tools", "fetch", "java"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(text(&o).contains("not downloaded by tgzx"), "{}", text(&o));
}

/// A recipe that patches with APKEditor and an empty cache: make stops before any work and
/// says what to fetch.
#[test]
fn make_fails_early_when_a_referenced_tool_is_missing() {
    let t = tempfile::tempdir().unwrap();
    let res = t.path().join("resources");
    let src = res.join("sources/rom1");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("system.sh"),
        "$4/../../common/patches/p1/patch.sh $1 x $4\n",
    )
    .unwrap();
    let patch = res.join("common/patches/p1");
    std::fs::create_dir_all(&patch).unwrap();
    std::fs::write(patch.join("patch.sh"), "toolsDir=$3\njava -jar $toolsDir/apkeditor/APKEditor.jar d -i a -o b\n# java -jar $toolsDir/apktool/apktool.jar\n").unwrap();
    std::fs::create_dir_all(res.join("base_devices/sdk36/dev1")).unwrap();
    let work = t.path().join("work");

    let o = tgzx(&t.path().join("cache"))
        .args(["make", "rom1", "dev1", "debug", "--resources"])
        .arg(&res)
        .arg("--work")
        .arg(&work)
        .output()
        .unwrap();
    assert!(!o.status.success());
    let s = text(&o);
    assert!(
        s.contains("run: tgzx tools fetch apkeditor\n")
            || s.trim_end().ends_with("run: tgzx tools fetch apkeditor"),
        "{s}"
    );
    assert!(s.contains("common/patches/p1/patch.sh"), "{s}");
    assert!(
        s.contains("or pass `--tools <dir that contains apkeditor/APKEditor.jar>`"),
        "{s}"
    );
    assert!(!s.contains("apktool"), "commented line must not count: {s}");
    assert!(!work.exists(), "no work may start");
}

/// Resources whose patch script uses APKEditor and AIK.
fn recipe_using_apkeditor_and_aik(res: &Path) {
    let src = res.join("sources/rom1");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("system.sh"),
        "java -jar $3/apkeditor/APKEditor.jar d -i a -o b\n$3/AIK-Linux/unpackimg.sh boot.img\n",
    )
    .unwrap();
    std::fs::create_dir_all(res.join("base_devices/sdk36/dev1")).unwrap();
}

fn put(dir: &Path, files: &[&str]) {
    for f in files {
        let p = dir.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"x").unwrap();
    }
}

const AIK: [&str; 3] = [
    "AIK-Linux/unpackimg.sh",
    "AIK-Linux/repackimg.sh",
    "AIK-Linux/cleanup.sh",
];

#[test]
fn make_missing_aik_hint_mentions_tools_dir() {
    let t = tempfile::tempdir().unwrap();
    let res = t.path().join("resources");
    recipe_using_apkeditor_and_aik(&res);
    let cache = t.path().join("cache");
    put(&tools_dir(&cache), &["apkeditor/APKEditor.jar"]);
    let o = tgzx(&cache)
        .args(["make", "rom1", "dev1", "--resources"])
        .arg(&res)
        .arg("--work")
        .arg(t.path().join("work"))
        .output()
        .unwrap();
    assert!(!o.status.success());
    let s = text(&o);
    assert!(s.contains("aik: missing AIK-Linux/unpackimg.sh"), "{s}");
    assert!(s.contains("has no automatic download"), "{s}");
    assert!(s.contains("--tools <dir that contains AIK-Linux/unpackimg.sh>"), "{s}");
    assert!(!s.contains("tgzx tools fetch apkeditor"), "apkeditor is in the cache: {s}");
}

/// AIK from a `--tools` dir, APKEditor from the cache: the early check passes and the
/// scripts' tools dir links each tool to where it was found.
#[test]
fn make_merges_tools_dirs_and_cache() {
    let t = tempfile::tempdir().unwrap();
    let res = t.path().join("resources");
    recipe_using_apkeditor_and_aik(&res);
    let cache = t.path().join("cache");
    put(&tools_dir(&cache), &["apkeditor/APKEditor.jar"]);
    let mine = t.path().join("mine");
    put(&mine, &AIK);
    let empty = t.path().join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let work = t.path().join("work");
    let o = tgzx(&cache)
        .args(["make", "rom1", "dev1", "debug", "--resources"])
        .arg(&res)
        .arg("--work")
        .arg(&work)
        .arg("--tools")
        .arg(std::env::join_paths([&empty, &mine]).unwrap())
        .output()
        .unwrap();
    let s = text(&o);
    // no firmware in this recipe, so the build itself stops later; the tool check passed
    assert!(!s.contains("tools needed by this build are missing"), "{s}");
    let view = work.join("tools/rom1_dev1_debug");
    let mine = tgzx_sh::paths::canonicalize(&mine).unwrap();
    let real = |p: PathBuf| std::fs::canonicalize(p).unwrap();
    assert_eq!(real(view.join("AIK-Linux")), real(mine.join("AIK-Linux")));
    assert_eq!(real(view.join("apkeditor")), real(tools_dir(&cache).join("apkeditor")));
}

#[test]
fn check_shows_where_each_tool_was_found() {
    let t = tempfile::tempdir().unwrap();
    let cache = t.path().join("cache");
    put(&tools_dir(&cache), &["apkeditor/APKEditor.jar", "smali/smali.jar", "smali/baksmali.jar"]);
    let mine = t.path().join("mine");
    put(&mine, &AIK);
    put(&mine, &["smali/smali.jar", "smali/baksmali.jar"]);
    let o = tgzx(&cache)
        .args(["--json", "tools", "check", "--tools"])
        .arg(&mine)
        .arg("--resources")
        .arg(t.path().join("none"))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", text(&o));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let mine = tgzx_sh::paths::canonicalize(&mine).unwrap();
    let cache_tools = tools_dir(&cache);
    assert_eq!(v["tools_dirs"], serde_json::json!([mine, cache_tools]));
    let tool = |n: &str| {
        v["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == n)
            .unwrap()
            .clone()
    };
    assert_eq!(tool("aik")["found_in"], serde_json::json!(mine));
    assert_eq!(tool("smali")["found_in"], serde_json::json!(mine));
    assert_eq!(tool("apkeditor")["found_in"], serde_json::json!(cache_tools));
    assert_eq!(tool("apktool")["found"], false);

    let o = tgzx(&cache)
        .args(["tools", "check", "--tools"])
        .arg(&mine)
        .arg("--resources")
        .arg(t.path().join("none"))
        .output()
        .unwrap();
    let s = text(&o);
    assert!(s.contains(&format!("  {} (--tools)", mine.display())), "{s}");
    assert!(s.contains(&format!("at {}", mine.display())), "{s}");
    assert!(s.contains("or pass `--tools <dir that contains apktool/apktool.jar>`"), "{s}");
}
