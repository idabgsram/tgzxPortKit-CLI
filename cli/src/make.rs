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
    /// Extra tools dir, searched before the cache dir of `tgzx tools fetch` (repeatable, or a
    /// `:`-separated list). Each tool comes from the first dir that has it; recipe scripts get
    /// a merged view of them at <work>/tools/<rom>_<device>_<build type>
    #[arg(long, value_name = "DIR")]
    tools: Vec<PathBuf>,
    /// Keep the partition workspaces after the build
    #[arg(long)]
    keep_work: bool,
    /// Key for tbp release new data (default: $TGZX_TBP_KEY, else ~/.config/tgzx/tbp.key;
    /// create it with `tgzx key init`)
    #[arg(long)]
    tbp_key: Option<PathBuf>,
    /// RSA key (PEM) that signs the vbmeta images of a device with DEVICE_AVB=true (default:
    /// $TGZX_AVB_KEY, else ~/.config/tgzx/avb.pem; create it with `tgzx key avb-init`)
    #[arg(long)]
    avb_key: Option<PathBuf>,
    /// Key that signs the zip for the recovery's signature check: an RSA key (PEM or .pk8, with
    /// NAME.x509.pem next to it), `testkey` (Android's public one) or `none` (default:
    /// $TGZX_OTA_KEY, else ~/.config/tgzx/ota.pem when it exists, else testkey; create your
    /// own with `tgzx key ota-init`)
    #[arg(long, value_name = "KEY")]
    ota_key: Option<String>,
    /// adb public key put in the boot ramdisk of debug builds, so adb is authorized from the
    /// first boot (default: $TGZX_ADB_KEYS, else ~/.android/adbkey.pub when it exists)
    #[arg(long)]
    adb_keys: Option<PathBuf>,
    /// Regenerate the boot image and odex files the recipes made stale, with the ROM's own
    /// dex2oat (needs qemu-user). `--reodex=deodex` removes them instead (ART compiles on
    /// the phone); `--reodex=false` turns it off. Default: DEVICE_REODEX / SOURCE_REODEX
    #[arg(long, value_name = "MODE", num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    reodex: Option<String>,
}

pub fn run(a: MakeArgs, json_out: bool) -> Result<()> {
    let resources = crate::tools::default_resources(a.resources);
    let dirs = crate::tools::search_dirs(&a.tools)?;
    // before any work: a missing jar would otherwise only show up as a patch that did nothing
    crate::tools::ensure_for_build(&resources, &a.rom, &a.device, &dirs)?;
    std::fs::create_dir_all(&a.work)?;
    let work = tgzx_sh::paths::canonicalize(&a.work)?;
    let build_type = a.build_type.to_lowercase();
    // recipe scripts take one $toolsDirectory: symlinks to each tool's first source dir
    let tools = work
        .join("tools")
        .join(format!("{}_{}_{build_type}", a.rom, a.device));
    crate::tools::merge_view(&crate::tools::Manifest::builtin(), &dirs, &tools)?;
    let tbp_key = a.tbp_key.or_else(tgzx_pipeline::release::default_tbp_key_path);
    let adb_keys = a.adb_keys.or_else(|| {
        std::env::var_os("TGZX_ADB_KEYS")
            .map(PathBuf::from)
            .or_else(|| std::env::home_dir().map(|h| h.join(".android/adbkey.pub")).filter(|p| p.is_file()))
    });
    let reodex = a.reodex.as_deref().map(tgzx_pipeline::reodex::Mode::parse).transpose()?;
    let o = MakeOptions {
        resources,
        rom: a.rom,
        device: a.device,
        build_type,
        work,
        tools: tools.clone(),
        keep_work: a.keep_work,
        tbp_key,
        avb_key: a.avb_key.or_else(tgzx_pipeline::avb::default_avb_key_path),
        ota_key: crate::key::ota_key(a.ota_key)?,
        adb_keys,
        reodex,
    };
    let t0 = std::time::Instant::now();
    let rep = make(&o, &mut |s| eprintln!("[{:>5}s] {s}", t0.elapsed().as_secs()))?;
    if !o.keep_work {
        let _ = std::fs::remove_dir_all(&tools);
    }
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
            "vbmeta": rep.vbmeta.iter().cloned().collect::<std::collections::BTreeMap<_, _>>(),
            "avb_key": rep.avb_key,
            "ota_key": rep.ota_key,
            "warnings": rep.warnings,
            "reodex": rep.reodex.as_ref().map(|x| json!({
                "mode": x.mode.name(),
                "boot_images": x.images,
                "odex": x.odex,
                "removed": x.removed,
                "stale_in_source": x.stale,
                "changed_boot_jars": x.changed_bcp,
            })),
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
        for (n, f) in &rep.vbmeta {
            println!("{n}: {}", f.display());
        }
        if let Some(k) = &rep.avb_key {
            println!("vbmeta signed with key {k}");
        }
        if let Some(s) = &rep.super_img {
            println!("super: {}", s.display());
        }
        for z in &rep.packages {
            println!("package: {}", z.display());
        }
        if let Some(k) = &rep.ota_key {
            println!("zip signed with key {k}");
        }
        if let Some(x) = &rep.reodex {
            println!("{}", x.summary());
        }
        if let Some(n) = &rep.new_data {
            println!("new data: {n}");
        }
        println!("done in {}s ({} scripts, {} warnings)", t0.elapsed().as_secs(), rep.scripts, rep.warnings.len());
    }
    Ok(())
}
