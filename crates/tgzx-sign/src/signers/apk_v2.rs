//! APK Signature Scheme v2 signer.
//!
//! Spec: <https://source.android.com/docs/security/features/apksigning/v2>.
//! Unlike JAR v1 (which stores the signature as files *inside* the zip),
//! v2 inserts an "APK Signing Block" BEFORE the central directory —
//! the signature covers the contents of every entry's data plus the
//! central directory plus the EOCD, bytewise, so any post-sign zip
//! tampering invalidates it.
//!
//! Wire layout we produce:
//!
//! ```text
//!   [ zip local file entries (unchanged) ]
//!   [ APK Signing Block v2                ]
//!       uint64_le  size_of_block (excludes these 8 + trailing 16 bytes)
//!       repeat:
//!           uint64_le  pair_len (excludes this u64)
//!           uint32_le  id            — 0x7109871a for v2
//!           bytes      value         — the SignerBlock
//!       uint64_le  size_of_block       (repeated for trailing search)
//!       bytes[16]  "APK Sig Block 42"  (magic)
//!   [ zip central directory (unchanged) ]
//!   [ zip EOCD — cd_offset shifted by block size ]
//! ```
//!
//! The SignerBlock shape (for a single signer):
//!
//! ```text
//!   length-prefixed( signers[] ): list of one
//!     length-prefixed( signer ):
//!       length-prefixed( signed_data ):
//!         length-prefixed( digests[] ):
//!           length-prefixed( { algo_id: u32, digest: length-prefixed bytes } )
//!         length-prefixed( certificates[] ):
//!           length-prefixed( cert_der )
//!         length-prefixed( additional_attributes[] ):  (empty — we skip)
//!       length-prefixed( signatures[] ):
//!         length-prefixed( { algo_id: u32, signature: length-prefixed bytes } )
//!       length-prefixed( public_key DER )
//! ```
//!
//! The digest itself is defined as:
//!   - split "to-be-signed" content into 1 MiB chunks
//!   - for each chunk: SHA256(0xa5 || uint32_le(chunk_len) || chunk)
//!   - final: SHA256(0x5a || uint32_le(num_chunks) || concat of chunk digests)
//!
//! The "to-be-signed content" is the concatenation of
//!   (entries section, central directory section, eocd-with-patched-cd-offset).
//! Each section feeds the same chunked SHA256 pipeline — but logically
//! they're three independent digests spliced with the above trailer.

use std::fs::File;
use std::io::Write;
use std::path::Path;

use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::pkcs8::EncodePublicKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::RsaPrivateKey;
use sha2::{Digest, Sha256};

use crate::keys::SigningKeyMaterial;

const BLOCK_ID_V2: u32 = 0x7109_871a;
const V2_MAGIC: &[u8; 16] = b"APK Sig Block 42";
/// Algorithm ID 0x0103 = RSASSA-PKCS1-v1_5 with SHA-256.
/// Spec table: <https://source.android.com/docs/security/features/apksigning/v2#signature-algorithm-ids>
const ALGO_RSA_PKCS1V15_SHA256: u32 = 0x0103;
const CHUNK_SIZE: usize = 1024 * 1024;

// ── Public API ─────────────────────────────────────────────────────────

/// Sign `zip_path` in place using APK Signature Scheme v2.
///
/// The input zip must already be finalised and aligned as needed —
/// we don't re-align here. For APEX the caller should run
/// `zipalign` first or use stored compression for the payload. The
/// signing block is inserted between the last local file and the
/// central directory; EOCD is patched so `cd_offset` points at the
/// new position of the central directory.
///
/// Supports RSA keys only for now (algo 0x0103). The key material
/// must be PKCS#8 PEM, matching what the keystore produces.
pub fn sign_apk_v2_in_place(
    zip_path: &Path,
    key: &SigningKeyMaterial,
) -> Result<(), String> {
    if key.view.key_type != "rsa" {
        return Err(format!(
            "APK v2 signer currently supports RSA keys only (got {})",
            key.view.key_type
        ));
    }

    // Read the existing APK.
    let bytes = std::fs::read(zip_path).map_err(|e| format!("read zip: {e}"))?;
    let eocd_offset = find_eocd(&bytes)?;
    let eocd = &bytes[eocd_offset..];
    if eocd.len() < 22 {
        return Err("EOCD too short".into());
    }

    let cd_size = u32::from_le_bytes(eocd[12..16].try_into().unwrap()) as usize;
    let cd_offset =
        u32::from_le_bytes(eocd[16..20].try_into().unwrap()) as usize;

    if cd_offset + cd_size != eocd_offset {
        return Err(format!(
            "unexpected zip layout: cd_offset({cd_offset}) + cd_size({cd_size}) != eocd_offset({eocd_offset})",
        ));
    }

    // Section 1: local file entries  (bytes[..cd_offset])
    // Section 2: central directory    (bytes[cd_offset..eocd_offset])
    // Section 3: EOCD with patched cd_offset
    //
    // First we must know the *new* cd_offset (current + signing-block size)
    // to patch EOCD, but the signing block size depends on the signature,
    // which depends on the digest, which is computed over the patched
    // EOCD. Classic chicken/egg → we build a SignerBlock of known size
    // by knowing ahead of time the length of every field (signatures +
    // cert + pubkey + digest are all fixed-length for a given key).
    //
    // Easier: build signing block with placeholder EOCD (current cd_offset),
    // compute digest, sign, but the trick: the digest covers the EOCD
    // AS IT WILL APPEAR IN THE FINAL FILE — i.e. with the cd_offset
    // already shifted. So we pre-compute the block size, derive the
    // new cd_offset, patch the EOCD in-memory, THEN digest.

    let (pubkey_der, cert_der, _priv_key) = parse_key(&key)?;
    let dummy_sig_len = test_sign_len(&key)?;
    let block_size = compute_block_size(dummy_sig_len, cert_der.len(), pubkey_der.len());
    let new_cd_offset = cd_offset + block_size;

    // Digest input — per the spec, `cd_offset` in the EOCD presented
    // to the hash function must point to the START OF THE SIGNING
    // BLOCK (== the original cd_offset before insertion), NOT the
    // shifted value we'll actually write to the file. This is how
    // the verifier recomputes the same digest without the signing
    // block being part of the hashed content.
    let eocd_for_digest: &[u8] = &bytes[eocd_offset..];
    let digest = apk_digest_v2(
        &bytes[..cd_offset],
        &bytes[cd_offset..eocd_offset],
        eocd_for_digest,
    );

    // Separately, we need the EOCD that gets written TO the file,
    // which has cd_offset shifted past the signing block so readers
    // can still locate the central directory.
    let mut eocd_for_file: Vec<u8> = bytes[eocd_offset..].to_vec();
    eocd_for_file[16..20].copy_from_slice(&(new_cd_offset as u32).to_le_bytes());

    // ── Build signed_data ──
    let signed_data = build_signed_data(&digest, &cert_der);

    // ── Sign signed_data with RSA-SHA256 PKCS#1 v1.5 ──
    let priv_key = RsaPrivateKey::from_pkcs8_pem(&key.private_pem)
        .map_err(|e| format!("rsa key parse: {e}"))?;
    let signer: SigningKey<Sha256> = SigningKey::<Sha256>::new(priv_key);
    let sig = signer.sign(&signed_data);
    let sig_bytes = sig.to_bytes().to_vec();

    // ── Build signer block ──
    let signer_block = build_signer_block(&signed_data, &sig_bytes, &pubkey_der);

    // ── Build the full APK Signing Block ──
    let signing_block = build_signing_block(BLOCK_ID_V2, &signer_block);
    if signing_block.len() != block_size {
        return Err(format!(
            "signing block size mismatch: predicted {block_size}, actual {}",
            signing_block.len(),
        ));
    }

    // ── Emit the final APK: entries + signing block + CD + patched EOCD ──
    let tmp_path = zip_path.with_extension("signing.tmp");
    {
        let mut out = File::create(&tmp_path).map_err(|e| format!("create tmp: {e}"))?;
        out.write_all(&bytes[..cd_offset])
            .map_err(|e| format!("write entries: {e}"))?;
        out.write_all(&signing_block)
            .map_err(|e| format!("write signing block: {e}"))?;
        out.write_all(&bytes[cd_offset..eocd_offset])
            .map_err(|e| format!("write CD: {e}"))?;
        out.write_all(&eocd_for_file)
            .map_err(|e| format!("write EOCD: {e}"))?;
        out.flush().map_err(|e| format!("flush: {e}"))?;
    }
    std::fs::rename(&tmp_path, zip_path)
        .map_err(|e| format!("rename signed apk: {e}"))?;
    Ok(())
}

// ── Helpers ────────────────────────────────────────────────────────────

/// Parse the key material into (public_key_der, cert_der).
fn parse_key(
    key: &SigningKeyMaterial,
) -> Result<(Vec<u8>, Vec<u8>, RsaPrivateKey), String> {
    let priv_key = RsaPrivateKey::from_pkcs8_pem(&key.private_pem)
        .map_err(|e| format!("rsa key parse: {e}"))?;
    // SubjectPublicKeyInfo DER — what the spec wants in the
    // signer block's trailing `public_key` slot.
    let spki_pem = rsa::RsaPublicKey::from(&priv_key)
        .to_public_key_der()
        .map_err(|e| format!("rsa pubkey DER: {e}"))?;
    let pubkey_der = spki_pem.as_bytes().to_vec();

    let cert_der = pem_first_block_der(&key.cert_pem, "CERTIFICATE")?;
    Ok((pubkey_der, cert_der, priv_key))
}

fn pem_first_block_der(pem: &str, label: &str) -> Result<Vec<u8>, String> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut in_block = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let l = line.trim();
        if l.starts_with(&begin) {
            in_block = true;
            continue;
        }
        if l.starts_with(&end) {
            break;
        }
        if in_block {
            b64.push_str(l);
        }
    }
    if b64.is_empty() {
        return Err(format!("no {label} block in PEM"));
    }
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("base64 decode {label}: {e}"))
}

/// Sign an empty buffer once just to learn the signature's byte length
/// for the key. PKCS#1 v1.5 sig size = modulus-size-in-bytes → 256 for
/// RSA-2048. We measure rather than hard-code so RSA-3072/4096 keys
/// don't break the block-size math.
fn test_sign_len(key: &SigningKeyMaterial) -> Result<usize, String> {
    let priv_key = RsaPrivateKey::from_pkcs8_pem(&key.private_pem)
        .map_err(|e| format!("rsa key parse: {e}"))?;
    let signer: SigningKey<Sha256> = SigningKey::<Sha256>::new(priv_key);
    let sig = signer.sign(b"probe");
    Ok(sig.to_bytes().len())
}

/// APK v2 digest: chunked SHA-256 over each section, wrapped with the
/// top-level "5a || num_chunks || concat chunks" digest.
fn apk_digest_v2(entries: &[u8], cd: &[u8], eocd: &[u8]) -> Vec<u8> {
    let mut all_chunks: Vec<[u8; 32]> = Vec::new();

    for section in [entries, cd, eocd] {
        let mut off = 0usize;
        while off < section.len() {
            let end = (off + CHUNK_SIZE).min(section.len());
            let chunk = &section[off..end];
            let mut h = Sha256::new();
            h.update([0xa5]);
            h.update((chunk.len() as u32).to_le_bytes());
            h.update(chunk);
            let out: [u8; 32] = h.finalize().into();
            all_chunks.push(out);
            off = end;
        }
    }

    let mut top = Sha256::new();
    top.update([0x5a]);
    top.update((all_chunks.len() as u32).to_le_bytes());
    for c in &all_chunks {
        top.update(c);
    }
    top.finalize().to_vec()
}

// ── Length-prefixed builders ───────────────────────────────────────

/// Produce `uint32_le(len(buf)) || buf`.
fn lp_u32(buf: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + buf.len());
    out.extend_from_slice(&(buf.len() as u32).to_le_bytes());
    out.extend_from_slice(buf);
    out
}

/// `signed_data` contents — spec § "Signed data".
fn build_signed_data(digest: &[u8], cert_der: &[u8]) -> Vec<u8> {
    // digests[]: list of one digest entry.
    //   entry = uint32_le(algo_id) || lp_u32(digest_bytes)
    let mut digest_entry = Vec::new();
    digest_entry.extend_from_slice(&ALGO_RSA_PKCS1V15_SHA256.to_le_bytes());
    digest_entry.extend_from_slice(&lp_u32(digest));
    let digests = lp_u32(&digest_entry); // length-prefixed single entry
    let digests_seq = lp_u32(&digests); // length-prefixed sequence of entries

    // certificates[]: list of one cert.
    let certs_inner = lp_u32(cert_der);
    let certs_seq = lp_u32(&certs_inner);

    // additional_attributes[]: empty list.
    let attrs_seq = lp_u32(&[]);

    let mut sd = Vec::new();
    sd.extend_from_slice(&digests_seq);
    sd.extend_from_slice(&certs_seq);
    sd.extend_from_slice(&attrs_seq);
    sd
}

/// A single signer's block.
fn build_signer_block(signed_data: &[u8], signature: &[u8], pubkey_der: &[u8]) -> Vec<u8> {
    let mut signer = Vec::new();
    signer.extend_from_slice(&lp_u32(signed_data));

    // signatures[]: list of one (algo_id, signature).
    let mut sig_entry = Vec::new();
    sig_entry.extend_from_slice(&ALGO_RSA_PKCS1V15_SHA256.to_le_bytes());
    sig_entry.extend_from_slice(&lp_u32(signature));
    let sigs_inner = lp_u32(&sig_entry);
    let sigs_seq = lp_u32(&sigs_inner);
    signer.extend_from_slice(&sigs_seq);

    // public_key
    signer.extend_from_slice(&lp_u32(pubkey_der));

    // Wrap: signers sequence is a single length-prefixed signer.
    let single_signer_lp = lp_u32(&signer);
    lp_u32(&single_signer_lp)
}

/// Wrap `block_value` in the APK Signing Block envelope and return
/// the bytes that go between the last local file entry and the
/// central directory.
fn build_signing_block(block_id: u32, block_value: &[u8]) -> Vec<u8> {
    // Inner pair: uint64_le(pair_len) || uint32_le(id) || value
    // where pair_len counts (4 bytes id + value bytes).
    let pair_len = (4 + block_value.len()) as u64;

    // Outer framing:
    //   uint64_le size_of_block  (count of bytes after this u64,
    //                             excluding the trailing magic's 16
    //                             bytes but INCLUDING the second size
    //                             u64 itself).
    //   pairs...
    //   uint64_le size_of_block  (repeat)
    //   bytes[16] magic
    //
    // Per spec the first and last size_of_block fields MUST match,
    // and they count the bytes between them inclusive of the second
    // u64 but exclusive of the first u64 and the 16-byte magic.
    //
    //   size_of_block = len(pairs) + 8 (trailing u64) + 16 (magic)
    //
    // Clarification from the AOSP impl (ApkSigningBlockUtils.java):
    //   outer_size_field = len(pairs) + 8 + 16
    //   then total_written = 8 + outer_size_field
    //
    // We encode that here.
    let pairs_bytes = {
        let mut v = Vec::with_capacity(8 + pair_len as usize);
        v.extend_from_slice(&pair_len.to_le_bytes());
        v.extend_from_slice(&block_id.to_le_bytes());
        v.extend_from_slice(block_value);
        v
    };

    let size_of_block = (pairs_bytes.len() + 8 + 16) as u64;

    let mut out = Vec::with_capacity(8 + size_of_block as usize);
    out.extend_from_slice(&size_of_block.to_le_bytes());
    out.extend_from_slice(&pairs_bytes);
    out.extend_from_slice(&size_of_block.to_le_bytes());
    out.extend_from_slice(V2_MAGIC);
    out
}

fn compute_block_size(sig_len: usize, cert_der_len: usize, pubkey_der_len: usize) -> usize {
    // Mirror the builders above — count bytes without actually
    // building (we need this BEFORE we know the EOCD patch, so we
    // can't call build_signed_data with a real digest yet).
    // digest is 32 bytes for SHA-256.
    let digest_len = 32;
    // digest_entry = 4 (algo) + 4 (lp) + digest_len
    let digest_entry = 4 + 4 + digest_len;
    // digests = 4 + digest_entry
    let digests = 4 + digest_entry;
    // digests_seq = 4 + digests
    let digests_seq = 4 + digests;
    // certs_inner = 4 + cert_der
    let certs_inner = 4 + cert_der_len;
    let certs_seq = 4 + certs_inner;
    let attrs_seq = 4; // 4 bytes for zero length.
    let signed_data_len = digests_seq + certs_seq + attrs_seq;
    // signer = lp(signed_data) + sigs_seq + lp(pubkey)
    let sig_entry = 4 + 4 + sig_len;
    let sigs_inner = 4 + sig_entry;
    let sigs_seq = 4 + sigs_inner;
    let signer_len = (4 + signed_data_len) + sigs_seq + (4 + pubkey_der_len);
    let single_signer_lp = 4 + signer_len;
    let signers_lp = 4 + single_signer_lp;
    // block_value = signers_lp
    let pair_len = 4 /* id */ + signers_lp;
    // pairs_bytes = 8 (pair_len u64) + pair_len
    let pairs_bytes = 8 + pair_len;
    // size_of_block = pairs_bytes + 8 (trailing u64) + 16 (magic)
    // total = 8 (leading u64) + size_of_block
    8 + (pairs_bytes + 8 + 16)
}

/// Scan backwards for the EOCD marker `PK\05\06`. Assumes no ZIP
/// comment — which is true for everything our pipeline emits.
fn find_eocd(bytes: &[u8]) -> Result<usize, String> {
    const SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
    // EOCD is at least 22 bytes; scan up to the last 66k to tolerate
    // trailing comments just in case.
    let search_start = bytes.len().saturating_sub(22 + 0xffff);
    for i in (search_start..=bytes.len().saturating_sub(22)).rev() {
        if bytes[i..i + 4] == SIG {
            return Ok(i);
        }
    }
    Err("EOCD signature not found".into())
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{generate_keypair, GenerateArgs};
    use zip::write::SimpleFileOptions;

    /// Smoke test: generate a keypair, build a tiny zip, sign via
    /// APK v2, then verify the envelope parses back (signing block
    /// size field == actual size, magic present). Full apksigner
    /// verification is done manually via the sign-apk-v2 CLI.
    #[test]
    fn v2_envelope_roundtrip() {
        let key = generate_keypair(&GenerateArgs {
            name: "v2-test".into(),
            key_type: "rsa".into(),
            common_name: "v2 test".into(),
            organisation: "".into(),
            country: "".into(),
            validity_days: 365,
        })
        .unwrap();

        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("a.apk");
        {
            let f = std::fs::File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("AndroidManifest.xml", SimpleFileOptions::default()).unwrap();
            zw.write_all(b"<?xml version=\"1.0\"?><manifest/>").unwrap();
            zw.start_file("resources.arsc", SimpleFileOptions::default()).unwrap();
            zw.write_all(&[0u8; 32]).unwrap();
            zw.finish().unwrap();
        }

        sign_apk_v2_in_place(&zip_path, &key).expect("sign v2");

        // The signed APK must still have a valid EOCD.
        let signed = std::fs::read(&zip_path).unwrap();
        let eocd_off = find_eocd(&signed).expect("EOCD present");

        // The 16 bytes right before the eocd's CD must be the magic.
        let cd_offset = u32::from_le_bytes(
            signed[eocd_off + 16..eocd_off + 20].try_into().unwrap(),
        ) as usize;
        let magic_start = cd_offset - 16;
        assert_eq!(
            &signed[magic_start..magic_start + 16],
            V2_MAGIC,
            "APK Sig Block 42 magic must precede the central directory",
        );

        // The uint64 right before the magic is size_of_block; it must
        // match the uint64 written at the beginning of the block.
        let trailing_size = u64::from_le_bytes(
            signed[magic_start - 8..magic_start].try_into().unwrap(),
        );
        let block_start = cd_offset - (trailing_size as usize + 8);
        let leading_size = u64::from_le_bytes(
            signed[block_start..block_start + 8].try_into().unwrap(),
        );
        assert_eq!(
            trailing_size, leading_size,
            "leading and trailing size_of_block must match",
        );
    }
}

