//! Host check of a dynamic zip: rebuilds every partition from `<p>.transfer.list` and its
//! new data (`<p>.tbp` version 1 or 2 decrypted with the key, or brotli) like sdat2img, and compares the
//! sha256 with the source image `<images>/<p>.img`.
//!
//! cargo run --release -p tgzx-pipeline --example ota_verify -- ZIP IMAGES_DIR SCRATCH_DIR [KEY]
//! KEY defaults to $TGZX_TBP_KEY. Exit status 1 when any partition differs.

use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tgzx_pipeline::release::{read_tbp_key, rebuild_from_ota};

fn sha256(p: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        eprintln!("usage: ota_verify ZIP IMAGES_DIR SCRATCH_DIR [KEY]");
        std::process::exit(2);
    }
    let (zip, images, scratch) = (PathBuf::from(&args[0]), PathBuf::from(&args[1]), PathBuf::from(&args[2]));
    let key_path = args.get(3).map(PathBuf::from).or_else(|| std::env::var_os("TGZX_TBP_KEY").map(PathBuf::from));
    let key = key_path.as_deref().filter(|p| p.is_file()).map(|p| read_tbp_key(p).expect("tbp key"));
    std::fs::create_dir_all(&scratch).expect("scratch dir");
    let a = zip::ZipArchive::new(std::fs::File::open(&zip).expect("zip")).expect("zip");
    let mut parts: Vec<String> =
        a.file_names().filter_map(|n| n.strip_suffix(".transfer.list")).map(String::from).collect();
    parts.sort();
    let mut bad = 0;
    for p in &parts {
        let t0 = std::time::Instant::now();
        let back = scratch.join(format!("{p}.rebuilt.img"));
        let res = rebuild_from_ota(&zip, p, key.as_ref(), &back).map_err(|e| e.to_string()).and_then(|_| {
            let got = sha256(&back).map_err(|e| e.to_string())?;
            let want = sha256(&images.join(format!("{p}.img"))).map_err(|e| e.to_string())?;
            Ok((got, want))
        });
        let _ = std::fs::remove_file(&back);
        match res {
            Ok((got, want)) if got == want => println!("{p}: OK sha256 {got} ({}s)", t0.elapsed().as_secs()),
            Ok((got, want)) => {
                bad += 1;
                println!("{p}: MISMATCH rebuilt {got} source {want}");
            }
            Err(e) => {
                bad += 1;
                println!("{p}: FAILED {e}");
            }
        }
    }
    println!("{} partitions, {bad} bad", parts.len());
    std::process::exit(i32::from(bad > 0));
}
