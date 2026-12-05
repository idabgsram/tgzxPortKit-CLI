//! Real-firmware run (ignored by default):
//!
//!   TGZX_REAL_SYSTEM=.../system.img TGZX_REAL_RESOURCES=.../resources \
//!   [TGZX_REAL_RECIPE=sources/oneui_a16_a155f] [TGZX_REAL_TOOLS=.../tools] [TGZX_REAL_WORK=dir] \
//!   cargo test -p tgzx-sh --test real -- --ignored --nocapture

use std::path::PathBuf;
use std::process::Command;

use tgzx_sh::{run_script, RunOptions};
use tgzx_workspace::{build_erofs, extract_image, Workspace};

fn env(k: &str) -> Option<PathBuf> {
    std::env::var_os(k).map(PathBuf::from)
}

#[test]
#[ignore]
fn real_recipe_run() {
    let system = env("TGZX_REAL_SYSTEM").expect("TGZX_REAL_SYSTEM");
    let res = env("TGZX_REAL_RESOURCES").expect("TGZX_REAL_RESOURCES");
    let recipe = res.join(std::env::var("TGZX_REAL_RECIPE").unwrap_or("sources/oneui_a16_a155f".into()));
    let tools = env("TGZX_REAL_TOOLS").unwrap_or_else(|| res.join("../tools"));
    let tmp;
    let work = match env("TGZX_REAL_WORK") {
        Some(w) => {
            let _ = std::fs::remove_dir_all(&w);
            std::fs::create_dir_all(&w).unwrap();
            w
        }
        None => {
            tmp = tempfile::tempdir_in(system.parent().unwrap()).unwrap();
            tmp.path().to_path_buf()
        }
    };
    let (build, src) = (work.join("build"), work.join("src"));
    for d in [&build, &src] {
        let mut ws = Workspace::create(d).unwrap();
        let st = extract_image(&system, &mut ws, "system").unwrap();
        eprintln!("unpacked {}: {st:?}", d.display());
    }

    let script = recipe.join("system.sh");
    let opts = RunOptions {
        cwd: work.clone(),
        workspaces: vec![build.clone(), src.clone()],
        resources: vec![res.clone(), tools.clone()],
        scratch: work.join("scratch"),
        env: vec![],
        aliases: vec![],
    };
    let args: Vec<String> = [build.join("tree"), src.join("tree"), recipe.clone()]
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .chain(["debug".to_string(), tools.to_string_lossy().into_owned()])
        .collect();
    let rep = run_script(&script, &args, &opts).unwrap();
    eprintln!("exit {} warnings {}", rep.exit_code, rep.warnings.len());
    for w in &rep.warnings {
        eprintln!("  warning: {w}");
    }
    assert!(rep.error.is_none(), "{:?}", rep.error);

    let out = work.join("system.erofs.img");
    let mut ws = Workspace::open(&build).unwrap();
    build_erofs(&mut ws, &out, true).unwrap();
    let fsck = Command::new("fsck.erofs").arg(&out).status().expect("fsck.erofs");
    assert!(fsck.success(), "fsck.erofs failed");
}
