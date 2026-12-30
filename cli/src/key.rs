//! `tgzx key`: the per-user keys for `tbp` release data, for verified boot and for signed zips.

use std::path::PathBuf;

use anyhow::{anyhow, Result};
use clap::Subcommand;
use tgzx_pipeline::release::{default_tbp_key_path, init_tbp_key, key_fingerprint, read_tbp_key};

#[derive(Subcommand)]
pub enum KeyCommand {
    /// Create your key ($TGZX_TBP_KEY, else ~/.config/tgzx/tbp.key)
    Init {
        /// Replace an existing key
        #[arg(long)]
        force: bool,
    },
    /// Print the key's fingerprint (first 8 hex of its sha256), never the key
    Show,
    /// Create your RSA key for verified boot ($TGZX_AVB_KEY, else ~/.config/tgzx/avb.pem) and
    /// its public part (avb.avbpubkey)
    AvbInit {
        /// 2048 or 4096; not every bootloader reads 4096
        #[arg(long, default_value_t = 2048)]
        bits: usize,
        /// Replace an existing key
        #[arg(long)]
        force: bool,
    },
    /// Print the fingerprint of your verified boot key, never the key
    AvbShow,
    /// Create your own key for signing flashable zips (~/.config/tgzx/ota.pem) and its
    /// certificate (ota.x509.pem), which a recovery needs to trust your zips
    OtaInit {
        /// Replace an existing key
        #[arg(long)]
        force: bool,
    },
    /// Print which key signs your zips
    OtaShow,
}

/// The key that signs zips: the option, else $TGZX_OTA_KEY, else your own key or the test key.
pub fn ota_key(option: Option<String>) -> Result<Option<tgzx_sign::signers::ota::OtaKey>> {
    let choice = option.or_else(|| std::env::var("TGZX_OTA_KEY").ok());
    Ok(tgzx_pipeline::zipsign::ota_key(choice.as_deref(), tgzx_pipeline::zipsign::default_ota_key_path().as_deref())?)
}

fn ota(c: &KeyCommand, json_out: bool) -> Result<()> {
    if let KeyCommand::OtaInit { force } = c {
        let p = tgzx_pipeline::zipsign::default_ota_key_path().ok_or_else(|| anyhow!("no HOME"))?;
        let name = tgzx_pipeline::zipsign::init_ota_key(&p, *force)?;
        let cert = tgzx_pipeline::zipsign::cert_path(&p);
        if json_out {
            println!("{}", serde_json::json!({ "path": p, "certificate": cert, "fingerprint": name }));
        } else {
            println!("{}: fingerprint {name}\ncertificate for the recovery: {}", p.display(), cert.display());
        }
        return Ok(());
    }
    let name = ota_key(None)?.map(|k| k.name());
    if json_out {
        println!("{}", serde_json::json!({ "ota_key": name }));
    } else {
        println!("{}", name.map_or("zips are not signed".to_string(), |n| format!("zips are signed with key {n}")));
    }
    Ok(())
}

fn path() -> Result<PathBuf> {
    default_tbp_key_path().ok_or_else(|| anyhow!("no HOME; set TGZX_TBP_KEY"))
}

pub fn run(c: KeyCommand, json_out: bool) -> Result<()> {
    if matches!(c, KeyCommand::OtaInit { .. } | KeyCommand::OtaShow) {
        return ota(&c, json_out);
    }
    let avb = || tgzx_pipeline::avb::default_avb_key_path().ok_or_else(|| anyhow!("no HOME; set TGZX_AVB_KEY"));
    let p = match c {
        KeyCommand::AvbInit { .. } | KeyCommand::AvbShow => avb()?,
        _ => path()?,
    };
    let fp = match c {
        KeyCommand::AvbInit { bits, force } => {
            if !matches!(bits, 2048 | 4096) {
                return Err(anyhow!("--bits {bits}: 2048 or 4096"));
            }
            tgzx_pipeline::avb::init_avb_key(&p, bits, force)?
        }
        KeyCommand::AvbShow => {
            let k = tgzx_pipeline::avb::read_avb_key(Some(&p))?;
            tgzx_pipeline::avb::fingerprint(&k.public().map_err(|e| anyhow!(e))?)
        }
        KeyCommand::Init { force } => {
            let existed = p.exists();
            let fp = init_tbp_key(&p, force)?;
            if existed {
                eprintln!(
                    "warning: key replaced; zips built with the old key need the updater that came with them (old updater)"
                );
            }
            fp
        }
        KeyCommand::OtaInit { .. } | KeyCommand::OtaShow => unreachable!("handled above"),
        KeyCommand::Show => {
            if !p.is_file() {
                return Err(anyhow!("{}: no tbp key; run `tgzx key init`", p.display()));
            }
            key_fingerprint(&read_tbp_key(&p)?)
        }
    };
    if json_out {
        println!("{}", serde_json::json!({ "path": p, "fingerprint": fp }));
    } else {
        println!("{}: fingerprint {fp}", p.display());
    }
    Ok(())
}
