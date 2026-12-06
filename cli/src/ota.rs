//! `tgzx ota-zip`: a zip that rewrites only some logical partitions of one slot.

use std::path::PathBuf;

use anyhow::{anyhow, bail, Result};
use clap::Args;
use tgzx_pipeline::config::read_config;
use tgzx_pipeline::release::{
    default_tbp_key_path, key_fingerprint, parse_new_data_format, partial_zip, today, NewData, PartialOptions,
};

#[derive(Args)]
pub struct OtaZipArgs {
    /// Target device recipe (resources/base_devices/sdk<N>/<device>): model check and
    /// DEVICE_RELEASE_NEW_DATA_FORMAT
    device: String,
    /// Partition to write and its raw image, NAME=IMAGE (repeatable), e.g. vendor=vendor.img
    #[arg(long = "only", required = true, value_name = "NAME=IMAGE")]
    only: Vec<String>,
    /// Slot of the existing logical partitions to write: a, b, or none (non-A/B)
    #[arg(long)]
    slot: String,
    /// Output zip
    #[arg(short, long)]
    out: PathBuf,
    /// New-data format: tbp or br (default: the device recipe's, else tbp)
    #[arg(long)]
    format: Option<String>,
    /// Resources dir (default: $TGZX_RESOURCES, else ./resources)
    #[arg(long)]
    resources: Option<PathBuf>,
    /// Key for tbp (default: $TGZX_TBP_KEY, else ~/.config/tgzx/tbp.key)
    #[arg(long)]
    tbp_key: Option<PathBuf>,
}

pub fn run(a: OtaZipArgs, json_out: bool) -> Result<()> {
    let resources = a
        .resources
        .or_else(|| std::env::var_os("TGZX_RESOURCES").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("resources"));
    let mut cfgs: Vec<PathBuf> = std::fs::read_dir(resources.join("base_devices"))
        .map_err(|e| anyhow!("{}: {e}", resources.join("base_devices").display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.path().join(&a.device).join("config"))
        .filter(|p| p.is_file())
        .collect();
    cfgs.sort();
    let cfg_path = cfgs.pop().ok_or_else(|| anyhow!("device recipe {} not found under {}", a.device, resources.display()))?;
    let cfg = read_config(&cfg_path)?;
    let models: Vec<String> = cfg
        .get("DEVICE_ASSERT_MODEL")
        .map(|m| m.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    if models.is_empty() {
        bail!("{}: DEVICE_ASSERT_MODEL is empty", cfg_path.display());
    }
    let slot = match a.slot.to_lowercase().as_str() {
        "a" | "_a" => "_a".to_string(),
        "b" | "_b" => "_b".to_string(),
        "none" | "" => String::new(),
        s => bail!("--slot {s}: expected a, b or none"),
    };
    let mut parts = Vec::new();
    for o in &a.only {
        let (n, img) = o.split_once('=').ok_or_else(|| anyhow!("--only {o}: expected NAME=IMAGE"))?;
        if n.is_empty() || n.contains('/') || n.ends_with("_a") || n.ends_with("_b") {
            bail!("--only {o}: give the partition name without slot suffix");
        }
        parts.push((n.to_string(), PathBuf::from(img)));
    }
    let key = a.tbp_key.or_else(default_tbp_key_path);
    let format = a.format.as_deref().or(cfg.get("DEVICE_RELEASE_NEW_DATA_FORMAT").map(String::as_str));
    let fmt = parse_new_data_format(format, key.as_deref())?;
    let updater = resources.join("common/global/release/dynamic_zip/META-INF/com/google/android/update-binary");
    let names: Vec<String> = parts.iter().map(|(p, _)| format!("{p}{slot}")).collect();
    let o = PartialOptions {
        models,
        label: format!("{} for {}", names.join(", "), a.device),
        date: today(),
        slot,
        parts,
        fmt: fmt.clone(),
        updater,
    };
    let stage = a.out.with_extension("stage");
    partial_zip(&o, &a.out, &stage)?;
    let nd = match &fmt {
        NewData::Br => "br".to_string(),
        NewData::Tbp { key } => format!("tbp (key {})", key_fingerprint(key)),
    };
    let size = std::fs::metadata(&a.out)?.len();
    if json_out {
        println!("{}", serde_json::json!({ "zip": a.out, "bytes": size, "partitions": names, "new_data": nd }));
    } else {
        println!("{}: {} bytes, writes {} ({nd})", a.out.display(), size, names.join(", "));
    }
    Ok(())
}
