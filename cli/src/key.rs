//! `tgzx key`: the per-user key for `tbp` release data.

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
}

fn path() -> Result<PathBuf> {
    default_tbp_key_path().ok_or_else(|| anyhow!("no HOME; set TGZX_TBP_KEY"))
}

pub fn run(c: KeyCommand, json_out: bool) -> Result<()> {
    let p = path()?;
    let fp = match c {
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
