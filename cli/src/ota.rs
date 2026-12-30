//! `tgzx ota-zip`: a zip that rewrites only some logical partitions of one slot (by default
//! the slot the device runs when it is flashed; our updater detects it).

use std::path::PathBuf;

use anyhow::{anyhow, bail, Result};
use clap::Args;
use tgzx_pipeline::config::read_config;
use tgzx_pipeline::release::{
    default_tbp_key_path, has_slot_suffix, key_fingerprint, parse_new_data_format, partial_zip, today, NewData,
    PartialOptions, TargetSlot,
};

#[derive(Args)]
pub struct OtaZipArgs {
    /// Target device recipe (resources/base_devices/sdk<N>/<device>): model check and
    /// DEVICE_RELEASE_NEW_DATA_FORMAT
    device: String,
    /// Partition to write and its raw image, NAME=IMAGE (repeatable), e.g. vendor=vendor.img
    #[arg(long = "only", required = true, value_name = "NAME=IMAGE")]
    only: Vec<String>,
    /// Slot of the existing logical partitions to write: auto (default: the slot running when
    /// the zip is flashed, or no slot on non-A/B; the updater decides), a or b (explicit
    /// names, any running slot). `none` means auto.
    #[arg(long, default_value = "auto")]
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
    /// Key that signs the zip for the recovery's signature check: an RSA key (PEM or .pk8, with
    /// NAME.x509.pem next to it), `testkey` (Android's public one) or `none` (default:
    /// $TGZX_OTA_KEY, else ~/.config/tgzx/ota.pem when it exists, else testkey; create your
    /// own with `tgzx key ota-init`)
    #[arg(long, value_name = "KEY")]
    ota_key: Option<String>,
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
    let slot = TargetSlot::parse(&a.slot).map_err(|_| anyhow!("--slot {}: expected auto, a or b", a.slot))?;
    let mut parts = Vec::new();
    for o in &a.only {
        let (n, img) = o.split_once('=').ok_or_else(|| anyhow!("--only {o}: expected NAME=IMAGE"))?;
        if n.is_empty() || n.contains('/') || has_slot_suffix(n) {
            bail!("--only {o}: give the partition name without slot suffix");
        }
        parts.push((n.to_string(), PathBuf::from(img)));
    }
    let ota_key = crate::key::ota_key(a.ota_key)?;
    let signed = ota_key.as_ref().map(|k| k.name());
    let key = a.tbp_key.or_else(default_tbp_key_path);
    let format = a.format.as_deref().or(cfg.get("DEVICE_RELEASE_NEW_DATA_FORMAT").map(String::as_str));
    let fmt = parse_new_data_format(format, key.as_deref())?;
    let updater = resources.join("common/global/release/dynamic_zip/META-INF/com/google/android/update-binary");
    let names: Vec<String> = parts.iter().map(|(p, _)| slot.name(p)).collect();
    let target = if slot == TargetSlot::Auto { " (current slot)" } else { "" };
    let o = PartialOptions {
        models,
        label: format!("{}{target} for {}", names.join(", "), a.device),
        date: today(),
        slot: slot.suffix().to_string(),
        parts,
        fmt: fmt.clone(),
        updater,
        ota_key,
    };
    let stage = a.out.with_extension("stage");
    partial_zip(&o, &a.out, &stage)?;
    let nd = match &fmt {
        NewData::Br => "br".to_string(),
        NewData::Tbp { key } => format!("tbp (key {})", key_fingerprint(key)),
    };
    let size = std::fs::metadata(&a.out)?.len();
    if json_out {
        let slot_json = if slot == TargetSlot::Auto { "auto" } else { slot.suffix() };
        println!(
            "{}",
            serde_json::json!({ "zip": a.out, "bytes": size, "partitions": names, "slot": slot_json, "new_data": nd, "ota_key": signed })
        );
    } else {
        println!("{}: {} bytes, writes {}{target} ({nd})", a.out.display(), size, names.join(", "));
        if let Some(k) = signed {
            println!("signed with key {k}");
        }
    }
    Ok(())
}
