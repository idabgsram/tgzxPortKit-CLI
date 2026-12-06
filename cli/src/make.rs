//! `tgzx make`: build a source ROM for a target device.

use std::path::PathBuf;

use anyhow::Result;
use clap::Args;
use serde_json::json;
use tgzx_pipeline::make::{make, MakeOptions};

#[derive(Args)]
pub struct MakeArgs {
    /// Source ROM recipe (resources/sources/<rom>)
    rom: String,
    /// Target device recipe (resources/base_devices/sdk<N>/<device>)
    device: String,
    /// Build type: debug, debug_*, release, ...
    #[arg(default_value = "debug")]
    build_type: String,
    /// Resources dir (default: $TGZX_RESOURCES, else ./resources)
    #[arg(long)]
    resources: Option<PathBuf>,
    /// Work dir for inputs, workspaces, output and logs
    #[arg(long, default_value = "work")]
    work: PathBuf,
    /// Tools dir passed to recipe scripts (default: <resources>/../tools/<os>/<arch>)
    #[arg(long)]
    tools: Option<PathBuf>,
    /// Keep the partition workspaces after the build
    #[arg(long)]
    keep_work: bool,
    /// Key for tbp release new data (default: $TGZX_TBP_KEY, else ~/.config/tgzx/tbp.key;
    /// create it with `tgzx key init`)
    #[arg(long)]
    tbp_key: Option<PathBuf>,
}

fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    }
}

pub fn run(a: MakeArgs, json_out: bool) -> Result<()> {
    let resources = a
        .resources
        .or_else(|| std::env::var_os("TGZX_RESOURCES").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("resources"));
    let resources = std::fs::canonicalize(&resources).unwrap_or(resources);
    let tools = a.tools.unwrap_or_else(|| resources.join("..").join("tools").join(std::env::consts::OS).join(go_arch()));
    std::fs::create_dir_all(&a.work)?;
    let work = std::fs::canonicalize(&a.work)?;
    let tbp_key = a.tbp_key.or_else(tgzx_pipeline::release::default_tbp_key_path);
    let o = MakeOptions {
        resources,
        rom: a.rom,
        device: a.device,
        build_type: a.build_type.to_lowercase(),
        work,
        tools,
        keep_work: a.keep_work,
        tbp_key,
    };
    let t0 = std::time::Instant::now();
    let rep = make(&o, &mut |s| eprintln!("[{:>5}s] {s}", t0.elapsed().as_secs()))?;
    if json_out {
        let v = json!({
            "sdk": rep.sdk,
            "out_dir": rep.out_dir,
            "images": rep.images,
            "super": rep.super_img,
            "scripts": rep.scripts,
            "post_build_scripts": rep.post_scripts,
            "packages": rep.packages,
            "new_data": rep.new_data,
            "warnings": rep.warnings,
            "seconds": t0.elapsed().as_secs(),
        });
        println!("{}", serde_json::to_string_pretty(&v)?);
    } else {
        for w in &rep.warnings {
            eprintln!("warning: {w}");
        }
        for (p, img) in &rep.images {
            println!("{p}: {}", img.display());
        }
        if let Some(s) = &rep.super_img {
            println!("super: {}", s.display());
        }
        for z in &rep.packages {
            println!("package: {}", z.display());
        }
        if let Some(n) = &rep.new_data {
            println!("new data: {n}");
        }
        println!("done in {}s ({} scripts, {} warnings)", t0.elapsed().as_secs(), rep.scripts, rep.warnings.len());
    }
    Ok(())
}
