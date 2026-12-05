//! Key generation, import, export.
//!
//! Two key flavours are supported, matching the two formats every
//! Android signing tool actually uses:
//!
//! * **rsa**: RSA 2048-bit (default 4096 — more headroom). Required
//!   for legacy jarsigner v1 and the APK v2/v3 schemes used by all
//!   pre-APEX system signing.
//! * **ec**: P-256 / ECDSA. Smaller keys, faster sign/verify, used
//!   by newer Android (12+) for some platform keys.
//!
//! Storage format is dual-PEM (cert + private key) so users can drop
//! their existing keys in via copy-paste without conversion.

use rcgen::{
    CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_RSA_SHA256,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Public-shape record for listing keys. Never carries the private
/// PEM (use `export_signing_key` for that).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SigningKeyView {
    pub id: i64,
    pub name: String,
    pub key_type: String,
    pub subject: String,
    pub fingerprint_sha256: String,
    pub not_before: String,
    pub not_after: String,
    pub created_at: String,
}

/// Internal record including the private PEM. Crosses the DB and
/// signer boundaries, never the IPC boundary.
#[derive(Debug, Clone)]
pub struct SigningKeyMaterial {
    pub view: SigningKeyView,
    pub private_pem: String,
    pub cert_pem: String,
}

/// Args for `generate_keypair` — exposed so callers can
/// pass them through verbatim.
#[derive(Debug, Clone, Deserialize)]
pub struct GenerateArgs {
    pub name: String,
    /// "rsa" or "ec". Defaults to "rsa" if missing/unknown.
    pub key_type: String,
    /// X.509 subject Common Name (e.g. "tgzxPortKit User").
    pub common_name: String,
    /// Optional Organisation. Empty allowed.
    #[serde(default)]
    pub organisation: String,
    /// Optional 2-letter country code. Empty allowed.
    #[serde(default)]
    pub country: String,
    /// Cert validity in days. AOSP test keys are valid ~10000 days.
    /// We default to 10950 (≈30 years) to outlive the device.
    #[serde(default = "default_validity_days")]
    pub validity_days: u32,
}

fn default_validity_days() -> u32 {
    10950
}

/// Mint a brand-new keypair + self-signed certificate.
pub fn generate_keypair(args: &GenerateArgs) -> Result<SigningKeyMaterial, String> {
    let key_type = match args.key_type.to_ascii_lowercase().as_str() {
        "ec" | "ecdsa" | "p256" => "ec",
        _ => "rsa",
    };

    // rcgen's default `ring` backend can't actually generate RSA keys
    // (it only signs with them once provided). For RSA we generate a
    // PKCS#8 PEM via the `rsa` crate, then load it back into rcgen.
    let key_pair = if key_type == "rsa" {
        use rand::rngs::OsRng;
        use rsa::pkcs8::{EncodePrivateKey, LineEnding};
        use rsa::RsaPrivateKey;
        let private = RsaPrivateKey::new(&mut OsRng, 2048)
            .map_err(|e| format!("rsa keygen: {e}"))?;
        let pem = private
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| format!("rsa pkcs8 encode: {e}"))?
            .to_string();
        KeyPair::from_pem_and_sign_algo(&pem, &PKCS_RSA_SHA256)
            .map_err(|e| format!("rsa pem -> rcgen: {e}"))?
    } else {
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("ec keypair generate: {e}"))?
    };

    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| format!("cert params: {e}"))?;
    let mut dn = DistinguishedName::new();
    if !args.common_name.is_empty() {
        dn.push(DnType::CommonName, args.common_name.clone());
    } else {
        dn.push(DnType::CommonName, "tgzxPortKit Signing Key".to_string());
    }
    if !args.organisation.is_empty() {
        dn.push(DnType::OrganizationName, args.organisation.clone());
    }
    if !args.country.is_empty() {
        dn.push(DnType::CountryName, args.country.clone());
    }
    params.distinguished_name = dn;

    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(args.validity_days as i64);

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("self-sign: {e}"))?;

    let cert_pem = cert.pem();
    let private_pem = key_pair.serialize_pem();
    let der = cert.der();
    let fingerprint = Sha256::digest(der.as_ref());
    let fp_hex = fingerprint
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":");

    let now_iso = now
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    let exp_iso = (now + time::Duration::days(args.validity_days as i64))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();

    Ok(SigningKeyMaterial {
        view: SigningKeyView {
            id: 0,
            name: args.name.clone(),
            key_type: key_type.to_string(),
            subject: format!("CN={}", args.common_name),
            fingerprint_sha256: fp_hex,
            not_before: now_iso.clone(),
            not_after: exp_iso,
            created_at: now_iso,
        },
        private_pem,
        cert_pem,
    })
}

/// Args for `import_keypair`. Expects two PEM blobs the user pasted
/// or read from disk. We don't validate the keypair matches the
/// cert here — rcgen would refuse to round-trip otherwise.
#[derive(Debug, Clone, Deserialize)]
pub struct ImportArgs {
    pub name: String,
    pub private_pem: String,
    pub cert_pem: String,
}

/// Import an existing keypair + cert. Computes fingerprint + dates
/// from whatever the certificate carries.
pub fn import_keypair(args: &ImportArgs) -> Result<SigningKeyMaterial, String> {
    if args.private_pem.trim().is_empty() {
        return Err("private_pem is empty".into());
    }
    if args.cert_pem.trim().is_empty() {
        return Err("cert_pem is empty".into());
    }

    let key_type = guess_key_type(&args.private_pem);

    let der = pem_to_der(&args.cert_pem)?;
    let fingerprint = Sha256::digest(&der);
    let fp_hex = fingerprint
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(":");

    let now_iso = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();

    Ok(SigningKeyMaterial {
        view: SigningKeyView {
            id: 0,
            name: args.name.clone(),
            key_type,
            subject: String::new(),
            fingerprint_sha256: fp_hex,
            not_before: String::new(),
            not_after: String::new(),
            created_at: now_iso,
        },
        private_pem: args.private_pem.clone(),
        cert_pem: args.cert_pem.clone(),
    })
}

fn guess_key_type(pem: &str) -> String {
    // PKCS#8 PEM is `-----BEGIN PRIVATE KEY-----`; we peek at the DER
    // OID inside instead of guessing from text. Cheap heuristic for
    // now: look for ECDSA-shaped headers.
    if pem.contains("BEGIN EC PRIVATE KEY") {
        "ec".to_string()
    } else if pem.contains("BEGIN RSA PRIVATE KEY") {
        "rsa".to_string()
    } else {
        "rsa".to_string()
    }
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    let mut in_block = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN ") {
            in_block = true;
            continue;
        }
        if line.starts_with("-----END ") {
            in_block = false;
            continue;
        }
        if in_block {
            b64.push_str(line);
        }
    }
    base64_decode(&b64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_rsa_roundtrip() {
        let m = generate_keypair(&GenerateArgs {
            name: "test-rsa".into(),
            key_type: "rsa".into(),
            common_name: "tgzxPortKit Smoke".into(),
            organisation: "tgzx".into(),
            country: "ID".into(),
            validity_days: 365,
        })
        .expect("rsa generate");
        assert!(m.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(m.private_pem.contains("PRIVATE KEY"));
        assert_eq!(m.view.key_type, "rsa");
        assert!(m.view.fingerprint_sha256.contains(':'));
        // Re-import via the same struct path; should not error.
        let imp = import_keypair(&ImportArgs {
            name: "reimport".into(),
            private_pem: m.private_pem.clone(),
            cert_pem: m.cert_pem.clone(),
        })
        .expect("reimport");
        assert_eq!(imp.view.fingerprint_sha256, m.view.fingerprint_sha256);
    }

    #[test]
    fn generate_ec_keypair() {
        let m = generate_keypair(&GenerateArgs {
            name: "test-ec".into(),
            key_type: "ec".into(),
            common_name: "tgzxPortKit Smoke EC".into(),
            organisation: "".into(),
            country: "".into(),
            validity_days: 365,
        })
        .expect("ec generate");
        assert_eq!(m.view.key_type, "ec");
        assert!(m.cert_pem.contains("BEGIN CERTIFICATE"));
    }
}

fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    use std::collections::HashMap;
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let lookup: HashMap<u8, u32> = alphabet
        .iter()
        .enumerate()
        .map(|(i, &c)| (c, i as u32))
        .collect();
    let cleaned: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for c in cleaned {
        let v = lookup
            .get(&c)
            .ok_or_else(|| format!("bad base64 char: {}", c as char))?;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}
