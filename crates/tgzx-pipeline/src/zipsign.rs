//! The key that signs flashable zips, so that recoveries accept them with "zip signature
//! verification" switched on.

use std::io::Write;
use std::path::{Path, PathBuf};

use tgzx_sign::keys::{generate_keypair, GenerateArgs};
use tgzx_sign::signers::ota::OtaKey;

use crate::{io, PError, PResult};

/// Where `tgzx key ota-init` puts your key.
pub fn default_ota_key_path() -> Option<PathBuf> {
    Some(std::env::home_dir()?.join(".config/tgzx/ota.pem"))
}

/// The certificate that belongs to a key file: `ota.pem` -> `ota.x509.pem`,
/// `testkey.pk8` -> `testkey.x509.pem`.
pub fn cert_path(key: &Path) -> PathBuf {
    key.with_extension("x509.pem")
}

/// Reads a key and the certificate next to it.
pub fn read_ota_key(key: &Path) -> PResult<OtaKey> {
    let cert = cert_path(key);
    for (p, what) in [(key, "zip signing key"), (&cert, "certificate")] {
        if !p.is_file() {
            return Err(PError::Config(format!("{}: no {what}; create your own with `tgzx key ota-init`", p.display())));
        }
    }
    let (k, c) = (io(key, std::fs::read(key))?, io(&cert, std::fs::read(&cert))?);
    OtaKey::new(&k, &String::from_utf8_lossy(&c)).map_err(|e| PError::Config(format!("{}: {e}", key.display())))
}

/// The key a zip gets. `choice` is a key file, `testkey` or `none`. Without it: your own key
/// at `own` when it is there, else Android's public test key.
pub fn ota_key(choice: Option<&str>, own: Option<&Path>) -> PResult<Option<OtaKey>> {
    match choice {
        Some("none") => Ok(None),
        Some("testkey") => Ok(Some(OtaKey::testkey())),
        Some(p) if !p.is_empty() => read_ota_key(Path::new(p)).map(Some),
        _ => match own.filter(|p| p.exists()) {
            Some(p) => read_ota_key(p).map(Some),
            None => Ok(Some(OtaKey::testkey())),
        },
    }
}

/// Creates a key at `path` (file 0600) and its certificate. Refuses to replace a key unless
/// `force`. Returns the name of the key: the fingerprint of the certificate.
pub fn init_ota_key(path: &Path, force: bool) -> PResult<String> {
    if path.exists() && !force {
        return Err(PError::Config(format!("{}: a zip signing key exists; --force replaces it", path.display())));
    }
    let k = generate_keypair(&GenerateArgs {
        name: String::new(),
        key_type: "rsa".into(),
        common_name: "ROM release key".into(),
        organisation: String::new(),
        country: String::new(),
        // recoveries do not look at the dates, other tools do
        validity_days: 10950,
    })
    .map_err(PError::Config)?;
    let name = OtaKey::new(k.private_pem.as_bytes(), &k.cert_pem).map_err(PError::Config)?.name();
    let dir = path.parent().unwrap_or(Path::new("."));
    io(dir, std::fs::create_dir_all(dir))?;
    let tmp = path.with_extension("pem.part");
    {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = io(&tmp, o.open(&tmp))?;
        io(&tmp, f.write_all(k.private_pem.as_bytes()))?;
        io(&tmp, f.sync_all())?;
    }
    io(path, std::fs::rename(&tmp, path))?;
    let cert = cert_path(path);
    io(&cert, std::fs::write(&cert, &k.cert_pem))?;
    Ok(name)
}
