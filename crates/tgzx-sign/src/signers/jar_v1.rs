//! JAR v1 signing — the META-INF/MANIFEST.MF + CERT.SF + CERT.RSA
//! scheme that Android recovery + Java's `jarsigner` understand.
//!
//! Flow per `sign_zip_in_place`:
//!   1. Read every entry from the existing zip (skipping any pre-
//!      existing META-INF entries — we re-mint them).
//!   2. Compute SHA-256 of each entry's content; build MANIFEST.MF.
//!   3. Compute SHA-256 of each MANIFEST entry block; build CERT.SF.
//!   4. Sign the SF bytes with RSA-SHA256, wrap in PKCS#7 SignedData
//!      via the `cms` crate; emit DER bytes as CERT.RSA.
//!   5. Write a brand-new zip containing every original entry plus
//!      the three META-INF/* files. The CERT.RSA entry has STORED
//!      compression so signature blocks aren't reshuffled.
//!
//! Limits:
//!   * RSA only (no ECDSA yet — easy to add: pick a different
//!     `SigningKey<Sha256>` and a different cert filename .EC).
//!   * Modern signedAttributes-style PKCS#7 (matches what jarsigner
//!     produces today). Old AOSP recovery (Android <8) wants the
//!     legacy "no signedAttrs" form — adding that is a flag on
//!     SignerInfoBuilder once we hit that requirement.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use cms::builder::{SignedDataBuilder, SignerInfoBuilder};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::signed_data::{EncapsulatedContentInfo, SignerIdentifier};
use const_oid::db::rfc5911::ID_DATA;
use const_oid::db::rfc5912::ID_SHA_256;
use der::{Decode, Encode};
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::RsaPrivateKey;
use sha2::{Digest, Sha256};
use spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;
use zip::{write::SimpleFileOptions, ZipArchive, ZipWriter};

use crate::keys::SigningKeyMaterial;

const MANIFEST_VERSION: &str = "1.0";
const CREATED_BY: &str = "tgzxPortKit (jar_v1 native)";

/// Sign a zip file in place. The file at `zip_path` is rewritten
/// with three new META-INF/* entries: MANIFEST.MF, CERT.SF, CERT.RSA.
/// Any pre-existing META-INF/* entries are dropped first so a re-sign
/// produces the same byte layout (idempotent modulo timestamps).
pub fn sign_zip_in_place(
    zip_path: &Path,
    key: &SigningKeyMaterial,
) -> Result<(), String> {
    if key.view.key_type != "rsa" {
        return Err(format!(
            "JAR v1 signer currently supports RSA keys only (got {})",
            key.view.key_type
        ));
    }

    // ── 1. Read existing zip into memory (entries + raw content). ──
    let bytes = std::fs::read(zip_path).map_err(|e| format!("read zip: {e}"))?;
    let mut archive = ZipArchive::new(std::io::Cursor::new(bytes))
        .map_err(|e| format!("open zip: {e}"))?;

    let mut entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("read entry {i}: {e}"))?;
        let name = entry.name().to_string();
        // Skip pre-existing signature files; we always re-mint them.
        if name.starts_with("META-INF/") {
            let upper = name.to_ascii_uppercase();
            if upper.ends_with("/MANIFEST.MF")
                || upper.ends_with(".SF")
                || upper.ends_with(".RSA")
                || upper.ends_with(".DSA")
                || upper.ends_with(".EC")
            {
                continue;
            }
        }
        if entry.is_dir() {
            // JAR signing only catalogues files, not dir markers.
            continue;
        }
        let mut buf = Vec::with_capacity(entry.size() as usize);
        entry
            .read_to_end(&mut buf)
            .map_err(|e| format!("read entry {name}: {e}"))?;
        entries.push((name, buf));
    }

    // Stable ordering — jarsigner expects file order in MANIFEST.MF
    // to match the order the verifier walks the zip in. Sorting by
    // name guarantees byte-stable output across rebuilds.
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    // ── 2. Build MANIFEST.MF. ──
    let manifest = build_manifest(&entries);
    // ── 3. Build CERT.SF. ──
    let sf = build_signature_file(&manifest, &entries);

    // ── 4. PKCS#7-sign the SF bytes. ──
    let cert_rsa = sign_sf_to_pkcs7(sf.as_bytes(), key)?;

    // ── 5. Write a fresh zip. ──
    let tmp_path = zip_path.with_extension("signing.tmp");
    {
        let f = File::create(&tmp_path).map_err(|e| format!("create tmp: {e}"))?;
        let mut zw = ZipWriter::new(f);
        let deflated = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        let stored = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);

        // META-INF/MANIFEST.MF + CERT.SF first — this matches what
        // signapk.jar produces and what recovery's verifier reads.
        zw.start_file("META-INF/MANIFEST.MF", deflated)
            .map_err(|e| format!("zip start MANIFEST.MF: {e}"))?;
        zw.write_all(manifest.as_bytes())
            .map_err(|e| format!("zip write MANIFEST.MF: {e}"))?;

        zw.start_file("META-INF/CERT.SF", deflated)
            .map_err(|e| format!("zip start CERT.SF: {e}"))?;
        zw.write_all(sf.as_bytes())
            .map_err(|e| format!("zip write CERT.SF: {e}"))?;

        zw.start_file("META-INF/CERT.RSA", stored)
            .map_err(|e| format!("zip start CERT.RSA: {e}"))?;
        zw.write_all(&cert_rsa)
            .map_err(|e| format!("zip write CERT.RSA: {e}"))?;

        for (name, data) in &entries {
            zw.start_file(name, deflated)
                .map_err(|e| format!("zip start {name}: {e}"))?;
            zw.write_all(data)
                .map_err(|e| format!("zip write {name}: {e}"))?;
        }
        zw.finish().map_err(|e| format!("zip finish: {e}"))?;
    }
    std::fs::rename(&tmp_path, zip_path).map_err(|e| format!("rename signed zip: {e}"))?;
    Ok(())
}

// ─── MANIFEST.MF / CERT.SF text builders ──────────────────────────

fn build_manifest(entries: &[(String, Vec<u8>)]) -> String {
    let mut out = String::new();
    out.push_str(&format!("Manifest-Version: {MANIFEST_VERSION}\r\n"));
    out.push_str(&format!("Created-By: {CREATED_BY}\r\n"));
    out.push_str("\r\n");
    for (name, data) in entries {
        let digest = base64_encode(Sha256::digest(data).as_slice());
        out.push_str(&format!("Name: {name}\r\n"));
        out.push_str(&format!("SHA-256-Digest: {digest}\r\n"));
        out.push_str("\r\n");
    }
    out
}

fn build_signature_file(manifest: &str, entries: &[(String, Vec<u8>)]) -> String {
    let mut out = String::new();
    out.push_str(&format!("Signature-Version: {MANIFEST_VERSION}\r\n"));
    let manifest_digest = base64_encode(Sha256::digest(manifest.as_bytes()).as_slice());
    out.push_str(&format!(
        "SHA-256-Digest-Manifest: {manifest_digest}\r\n"
    ));
    out.push_str(&format!("Created-By: {CREATED_BY}\r\n"));
    out.push_str("\r\n");

    // Per-entry: SHA-256 of the *MANIFEST entry block* (including the
    // trailing blank-line CRLF) — NOT of the file content.
    let blocks = split_manifest_blocks(manifest);
    for (name, _) in entries {
        let block = blocks.get(name.as_str()).cloned().unwrap_or_default();
        let block_digest = base64_encode(Sha256::digest(block.as_bytes()).as_slice());
        out.push_str(&format!("Name: {name}\r\n"));
        out.push_str(&format!("SHA-256-Digest: {block_digest}\r\n"));
        out.push_str("\r\n");
    }
    out
}

/// Split the MANIFEST.MF body into "Name: X\r\n...\r\n" sub-blocks
/// keyed by file name, in the same form the SF digest is computed
/// against.
fn split_manifest_blocks(manifest: &str) -> std::collections::HashMap<&str, String> {
    let mut map = std::collections::HashMap::new();
    let mut cursor = 0usize;
    let bytes = manifest.as_bytes();
    while cursor < bytes.len() {
        // Find the next "Name: " block start.
        let rest = &manifest[cursor..];
        let Some(name_pos) = rest.find("Name:") else { break };
        let abs_start = cursor + name_pos;
        // Find the end of this block: the next "\r\n\r\n" after the
        // start (or EOF).
        let after = &manifest[abs_start..];
        let block_len = match after.find("\r\n\r\n") {
            Some(p) => p + 4,
            None => after.len(),
        };
        let block = &manifest[abs_start..abs_start + block_len];
        // Pull the file name out of the first line.
        if let Some(first_line) = block.lines().next() {
            if let Some(name) = first_line.strip_prefix("Name: ") {
                map.insert(name, block.to_string());
            }
        }
        cursor = abs_start + block_len;
    }
    map
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

// ─── PKCS#7 SignedData (CERT.RSA) ─────────────────────────────────

fn sign_sf_to_pkcs7(
    sf: &[u8],
    key: &SigningKeyMaterial,
) -> Result<Vec<u8>, String> {
    // Parse cert + key.
    let cert = parse_cert_pem(&key.cert_pem)?;
    let private = RsaPrivateKey::from_pkcs8_pem(&key.private_pem)
        .map_err(|e| format!("rsa key parse: {e}"))?;
    let signer: SigningKey<Sha256> = SigningKey::new(private);

    // Detached signature: encapContentInfo carries no eContent; the
    // SF bytes are pre-hashed and provided as `external_message_digest`.
    let digest = Sha256::digest(sf);
    let encap = EncapsulatedContentInfo {
        econtent_type: ID_DATA,
        econtent: None,
    };
    let digest_algo = AlgorithmIdentifierOwned {
        oid: ID_SHA_256,
        // Per pitfall note: don't emit explicit NULL parameters.
        parameters: None,
    };

    let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: cert.tbs_certificate.issuer.clone(),
        serial_number: cert.tbs_certificate.serial_number.clone(),
    });
    let signer_info_builder = SignerInfoBuilder::new(
        &signer,
        sid,
        digest_algo.clone(),
        &encap,
        Some(&digest),
    )
    .map_err(|e| format!("signer info builder: {e}"))?;

    let mut builder = SignedDataBuilder::new(&encap);
    builder
        .add_digest_algorithm(digest_algo)
        .map_err(|e| format!("add digest algo: {e}"))?
        .add_certificate(CertificateChoices::Certificate(cert))
        .map_err(|e| format!("add certificate: {e}"))?
        .add_signer_info::<SigningKey<Sha256>, rsa::pkcs1v15::Signature>(
            signer_info_builder,
        )
        .map_err(|e| format!("add signer info: {e}"))?;

    let content_info = builder.build().map_err(|e| format!("build cms: {e}"))?;
    content_info.to_der().map_err(|e| format!("encode cms: {e}"))
}

fn parse_cert_pem(pem: &str) -> Result<Certificate, String> {
    // Find the first BEGIN/END CERTIFICATE block, base64-decode,
    // parse as DER. Avoids dragging in a separate PEM crate.
    let mut in_block = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        if line.trim_start().starts_with("-----BEGIN CERTIFICATE") {
            in_block = true;
            continue;
        }
        if line.trim_start().starts_with("-----END CERTIFICATE") {
            break;
        }
        if in_block {
            b64.push_str(line.trim());
        }
    }
    if b64.is_empty() {
        return Err("no CERTIFICATE block in PEM".into());
    }
    use base64::Engine;
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("base64 decode cert: {e}"))?;
    Certificate::from_der(&der).map_err(|e| format!("DER cert parse: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{generate_keypair, GenerateArgs};
    use std::io::Write;

    /// End-to-end: generate key → write a 3-entry zip → sign in
    /// place → re-open the signed zip and verify the SF / RSA
    /// entries are present and parseable as CMS.
    #[test]
    fn sign_minimal_zip() {
        let key = generate_keypair(&GenerateArgs {
            name: "jar-v1-test".into(),
            key_type: "rsa".into(),
            common_name: "tgzx jar-v1 test".into(),
            organisation: "tgzx".into(),
            country: "ID".into(),
            validity_days: 365,
        })
        .expect("keygen");

        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("payload.zip");

        {
            let f = std::fs::File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            for (name, body) in &[
                ("file_a.txt", "alpha\n"),
                ("dir/file_b.txt", "beta\n"),
                ("file_c.bin", "binary-ish content"),
            ] {
                zw.start_file(*name, SimpleFileOptions::default()).unwrap();
                zw.write_all(body.as_bytes()).unwrap();
            }
            zw.finish().unwrap();
        }

        sign_zip_in_place(&zip_path, &key).expect("sign zip");

        // Re-open and check META-INF entries.
        let f = std::fs::File::open(&zip_path).unwrap();
        let mut archive = ZipArchive::new(f).unwrap();
        let names: Vec<String> = (0..archive.len())
            .map(|i| archive.by_index(i).unwrap().name().to_string())
            .collect();
        assert!(names.iter().any(|n| n == "META-INF/MANIFEST.MF"));
        assert!(names.iter().any(|n| n == "META-INF/CERT.SF"));
        assert!(names.iter().any(|n| n == "META-INF/CERT.RSA"));
        // Original entries preserved.
        assert!(names.iter().any(|n| n == "file_a.txt"));
        assert!(names.iter().any(|n| n == "dir/file_b.txt"));

        // CERT.RSA must be valid CMS DER.
        let mut rsa_entry = archive.by_name("META-INF/CERT.RSA").unwrap();
        let mut rsa_bytes = Vec::new();
        rsa_entry.read_to_end(&mut rsa_bytes).unwrap();
        cms::content_info::ContentInfo::from_der(&rsa_bytes)
            .expect("CERT.RSA must parse as CMS ContentInfo");
    }

    /// Re-signing an already-signed zip should overwrite the prior
    /// META-INF/* without leaving stale .SF / .RSA entries.
    #[test]
    fn sign_then_resign_is_idempotent() {
        let key = generate_keypair(&GenerateArgs {
            name: "resign".into(),
            key_type: "rsa".into(),
            common_name: "resign test".into(),
            organisation: "".into(),
            country: "".into(),
            validity_days: 365,
        })
        .unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("a.zip");
        {
            let f = std::fs::File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("only.txt", SimpleFileOptions::default()).unwrap();
            zw.write_all(b"x").unwrap();
            zw.finish().unwrap();
        }
        sign_zip_in_place(&zip_path, &key).unwrap();
        sign_zip_in_place(&zip_path, &key).unwrap();
        let f = std::fs::File::open(&zip_path).unwrap();
        let archive = ZipArchive::new(f).unwrap();
        let cert_rsa_count = archive
            .file_names()
            .filter(|n| n.eq_ignore_ascii_case("META-INF/CERT.RSA"))
            .count();
        assert_eq!(
            cert_rsa_count, 1,
            "re-sign must not leave duplicate CERT.RSA entries"
        );
    }
}
