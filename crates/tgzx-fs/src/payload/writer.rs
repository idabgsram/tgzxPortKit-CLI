//! Minimal payload.bin **full-OTA** writer.
//!
//! Builds a Chromium-style A/B OTA payload from a set of partition
//! images and serialises it byte-for-byte compatible with what
//! `update_engine` expects. Only full operations are emitted —
//! REPLACE_XZ when compression helps, REPLACE otherwise; ZERO for
//! all-zero chunks. Delta op generation (SOURCE_BSDIFF / PUFFDIFF /
//! ZUCCHINI) is out of scope for this writer; see
//!
//! ```text
//!   header (24 B) | manifest (proto) | metadata_sig (omitted) | data blob
//! ```
//!
//! The manifest is built first (with `data_offset`/`data_length`
//! populated to point into the in-memory blob), then header sizes
//! are computed and the file is written sequentially.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use prost::Message;
use sha2::{Digest, Sha256};

use super::header::PAYLOAD_MAGIC;
use super::proto::{
    install_operation::Type as OpType, signatures::Signature as SignatureMsg,
    DeltaArchiveManifest, Extent, InstallOperation, PartitionInfo,
    PartitionUpdate, Signatures,
};
use super::{PayloadError, PayloadResult};
use tgzx_sign::keys::SigningKeyMaterial;

/// Block size used for partition extents — matches AOSP default.
pub const DEFAULT_BLOCK_SIZE: u32 = 4096;
/// Default per-op chunk size (2 MiB) — same as AOSP `delta_generator
/// --max_chunk_size`. Bigger chunks compress slightly better; smaller
/// chunks make the OTA streamable in finer increments.
pub const DEFAULT_CHUNK_SIZE: u64 = 2 * 1024 * 1024;
/// XZ preset used for REPLACE_XZ ops. Preset 6 mirrors `xz -6` (the
/// AOSP default). Higher presets take longer with marginal wins.
pub const DEFAULT_XZ_PRESET: u32 = 6;

/// Spec for one partition included in the OTA.
pub struct PartitionInput<'a> {
    pub name: String,
    pub image_path: &'a Path,
    /// Optional partition_type / filesystem hint (e.g. "ext4", "erofs").
    pub filesystem_type: Option<String>,
}

/// Top-level builder. Stream the OTA out by calling `write_to_path`.
pub struct PayloadWriter<'a> {
    pub partitions: Vec<PartitionInput<'a>>,
    pub block_size: u32,
    pub minor_version: u32,
    pub max_chunk_size: u64,
    pub xz_preset: u32,
    /// Optional RSA key — when set, the writer appends a Signatures
    /// proto at the end of the data blob and fills the
    /// `signatures_offset` / `signatures_size` manifest fields. The
    /// signature covers `header + manifest + data_blob[..sig_offset]`
    /// using PKCS#1 v1.5 over SHA-256, matching what Chromium's
    /// `delta_generator --payload_signature_file` emits.
    pub signing_key: Option<&'a SigningKeyMaterial>,
    /// Optional progress callback: `(global_fraction, current_partition)`.
    pub on_progress: Option<Box<dyn FnMut(f32, &str) + 'a>>,
}

impl<'a> PayloadWriter<'a> {
    pub fn new(partitions: Vec<PartitionInput<'a>>) -> Self {
        Self {
            partitions,
            block_size: DEFAULT_BLOCK_SIZE,
            // Full payloads use minor_version 0 — delta-only fields
            // (source_copy etc.) are not present.
            minor_version: 0,
            max_chunk_size: DEFAULT_CHUNK_SIZE,
            xz_preset: DEFAULT_XZ_PRESET,
            signing_key: None,
            on_progress: None,
        }
    }

    /// Attach an RSA signing key; the produced payload will carry a
    /// valid `Signatures` proto the on-device `update_engine` can
    /// verify. Without this the payload is unsigned (still fine for
    /// sideload OTAs where the enclosing zip's JAR-v1 signature
    /// provides trust).
    pub fn with_signing_key(mut self, key: &'a SigningKeyMaterial) -> Self {
        self.signing_key = Some(key);
        self
    }

    /// Build the manifest + data blob in memory, then write everything
    /// out to `out_path` in one pass.
    pub fn write_to_path(mut self, out_path: &Path) -> PayloadResult<()> {
        let block_size = self.block_size;
        let chunk_size = self.max_chunk_size;
        let xz_preset = self.xz_preset;
        let total_partitions = self.partitions.len() as f32;

        let mut data_blob: Vec<u8> = Vec::new();
        let mut manifest = DeltaArchiveManifest {
            block_size: Some(block_size),
            minor_version: Some(self.minor_version),
            partitions: Vec::with_capacity(self.partitions.len()),
            ..Default::default()
        };

        for (idx, p) in self.partitions.iter().enumerate() {
            if let Some(cb) = self.on_progress.as_mut() {
                cb(idx as f32 / total_partitions, &p.name);
            }
            let pu = build_partition_update(
                p,
                block_size,
                chunk_size,
                xz_preset,
                &mut data_blob,
                |sub| {
                    if let Some(cb) = self.on_progress.as_mut() {
                        cb((idx as f32 + sub) / total_partitions, &p.name);
                    }
                },
            )?;
            manifest.partitions.push(pu);
        }

        // ── Optional payload-level signing ──
        // The signature is appended at the END of the data blob.
        // We compute `signatures_size` upfront by trial-encoding the
        // Signatures proto with a zero-filled signature of the correct
        // RSA size, then set the manifest fields + hash + real sign.
        let signed_sig_bytes: Option<Vec<u8>> = if let Some(key) = self.signing_key {
            let (sig_bytes_len, sig_offset) =
                plan_signature_slot(key, data_blob.len() as u64)?;
            manifest.signatures_offset = Some(sig_offset);
            manifest.signatures_size = Some(sig_bytes_len as u64);

            let manifest_bytes = manifest.encode_to_vec();
            let manifest_size = manifest_bytes.len() as u64;

            // Compute the SHA-256 that update_engine will check.
            let mut h = Sha256::new();
            h.update(PAYLOAD_MAGIC);
            h.update(2u64.to_be_bytes()); // major
            h.update(manifest_size.to_be_bytes());
            h.update(0u32.to_be_bytes()); // metadata_signature_size (unused)
            h.update(&manifest_bytes);
            h.update(&data_blob);
            let digest = h.finalize();

            let sig_bytes = sign_payload_digest(key, digest.as_slice(), sig_bytes_len)?;
            assert_eq!(sig_bytes.len(), sig_bytes_len);
            // Write now using the cached manifest_bytes.
            let mut out = File::create(out_path)?;
            out.write_all(&PAYLOAD_MAGIC)?;
            out.write_all(&2u64.to_be_bytes())?;
            out.write_all(&manifest_size.to_be_bytes())?;
            out.write_all(&0u32.to_be_bytes())?;
            out.write_all(&manifest_bytes)?;
            out.write_all(&data_blob)?;
            out.write_all(&sig_bytes)?;
            out.flush()?;

            if let Some(cb) = self.on_progress.as_mut() {
                cb(1.0, "done");
            }
            return Ok(Some(sig_bytes)).map(|_| ());
        } else {
            None
        };
        let _ = signed_sig_bytes;

        // ── Unsigned fast path ──
        let manifest_bytes = manifest.encode_to_vec();
        let manifest_size = manifest_bytes.len() as u64;
        let metadata_signature_size: u32 = 0;

        let mut out = File::create(out_path)?;
        // Header: CrAU magic + major u64 + manifest_size u64 + sig_size u32.
        out.write_all(&PAYLOAD_MAGIC)?;
        out.write_all(&2u64.to_be_bytes())?;
        out.write_all(&manifest_size.to_be_bytes())?;
        out.write_all(&metadata_signature_size.to_be_bytes())?;
        out.write_all(&manifest_bytes)?;
        out.write_all(&data_blob)?;
        out.flush()?;

        if let Some(cb) = self.on_progress.as_mut() {
            cb(1.0, "done");
        }
        Ok(())
    }
}

/// Work out the exact `signatures_size` we'll need before we have
/// the final signature bytes. The Signatures proto is deterministic
/// in size for a given RSA key width because:
///   * `signatures[0].data` is always `key_bits / 8` bytes
///   * the remaining fields are small fixed integers
/// We build a trial proto with an all-zero signature and measure
/// its encoded length — that's what goes into `signatures_size`.
fn plan_signature_slot(
    key: &SigningKeyMaterial,
    data_blob_len: u64,
) -> PayloadResult<(usize, u64)> {
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    let priv_key = RsaPrivateKey::from_pkcs8_pem(&key.private_pem)
        .map_err(|e| PayloadError::Unsupported(format!("parse signing key: {e}")))?;
    let key_bytes = rsa::traits::PublicKeyParts::n(&priv_key).bits() / 8;
    if !(key_bytes == 256 || key_bytes == 512) {
        return Err(PayloadError::Unsupported(format!(
            "payload signing: RSA key must be 2048 or 4096 bits, got {}",
            key_bytes * 8
        )));
    }
    let dummy = Signatures {
        signatures: vec![SignatureMsg {
            version: None,
            data: Some(vec![0u8; key_bytes]),
            unpadded_signature_size: Some(key_bytes as u32),
        }],
    };
    let encoded_len = dummy.encoded_len();
    Ok((encoded_len, data_blob_len))
}

/// Sign the payload digest and pack the raw signature into a
/// Signatures proto. Returns the encoded bytes, which must be
/// exactly `expected_len` — the trial encoding in
/// `plan_signature_slot` is by construction the same size.
fn sign_payload_digest(
    key: &SigningKeyMaterial,
    digest: &[u8],
    expected_len: usize,
) -> PayloadResult<Vec<u8>> {
    use rsa::{Pkcs1v15Sign, RsaPrivateKey};
    use rsa::pkcs8::DecodePrivateKey;
    let priv_key = RsaPrivateKey::from_pkcs8_pem(&key.private_pem)
        .map_err(|e| PayloadError::Unsupported(format!("parse signing key: {e}")))?;
    let sig = priv_key
        .sign(Pkcs1v15Sign::new::<sha2::Sha256>(), digest)
        .map_err(|e| PayloadError::Unsupported(format!("payload sign: {e}")))?;
    let msg = Signatures {
        signatures: vec![SignatureMsg {
            version: None,
            data: Some(sig.clone()),
            unpadded_signature_size: Some(sig.len() as u32),
        }],
    };
    let bytes = msg.encode_to_vec();
    if bytes.len() != expected_len {
        return Err(PayloadError::Unsupported(format!(
            "payload sign: encoded Signatures size {} != planned slot {}",
            bytes.len(),
            expected_len
        )));
    }
    Ok(bytes)
}

fn build_partition_update<F: FnMut(f32)>(
    p: &PartitionInput<'_>,
    block_size: u32,
    chunk_size: u64,
    xz_preset: u32,
    data_blob: &mut Vec<u8>,
    mut on_progress: F,
) -> PayloadResult<PartitionUpdate> {
    let mut file = File::open(p.image_path)?;
    let total_size = file.metadata()?.len();
    if total_size % block_size as u64 != 0 {
        return Err(PayloadError::SizeMismatch {
            partition: p.name.clone(),
            expected: ((total_size + block_size as u64 - 1)
                / block_size as u64)
                * block_size as u64,
            got: total_size,
        });
    }
    let total_blocks = total_size / block_size as u64;

    // Whole-partition sha256 + size for new_partition_info.
    let mut full_hash = Sha256::new();
    let mut buf = vec![0u8; chunk_size as usize];
    let mut block_cursor: u64 = 0;
    let mut ops: Vec<InstallOperation> = Vec::new();

    while block_cursor < total_blocks {
        let chunk_blocks = ((total_blocks - block_cursor) * block_size as u64
            / block_size as u64)
            .min(chunk_size / block_size as u64);
        let chunk_bytes = (chunk_blocks * block_size as u64) as usize;
        buf.resize(chunk_bytes, 0);
        file.read_exact(&mut buf)?;
        full_hash.update(&buf);

        let op = build_op(
            &buf,
            block_cursor,
            chunk_blocks,
            block_size,
            xz_preset,
            data_blob,
        )?;
        ops.push(op);

        block_cursor += chunk_blocks;
        on_progress(block_cursor as f32 / total_blocks as f32);
    }

    let info = PartitionInfo {
        size: Some(total_size),
        hash: Some(full_hash.finalize().to_vec()),
    };

    Ok(PartitionUpdate {
        partition_name: p.name.clone(),
        filesystem_type: p.filesystem_type.clone(),
        operations: ops,
        new_partition_info: Some(info),
        ..Default::default()
    })
}

/// Pick the smallest representation (ZERO / REPLACE / REPLACE_XZ) for
/// one chunk of partition data and emit it as an `InstallOperation`,
/// appending the body bytes (if any) to `data_blob`.
fn build_op(
    chunk: &[u8],
    start_block: u64,
    num_blocks: u64,
    block_size: u32,
    xz_preset: u32,
    data_blob: &mut Vec<u8>,
) -> PayloadResult<InstallOperation> {
    let dst_extents = vec![Extent {
        start_block: Some(start_block),
        num_blocks: Some(num_blocks),
    }];
    let dst_length = (num_blocks * block_size as u64) as u64;

    if chunk.iter().all(|&b| b == 0) {
        return Ok(InstallOperation {
            r#type: OpType::Zero as i32,
            dst_extents,
            dst_length: Some(dst_length),
            ..Default::default()
        });
    }

    let xz_body = xz_compress(chunk, xz_preset)?;
    // Pick whichever encoding is smaller. Bias slightly toward REPLACE
    // since XZ headers add fixed overhead and the decoder is more
    // expensive on-device.
    let (op_type, body) = if xz_body.len() + 32 < chunk.len() {
        (OpType::ReplaceXz, xz_body)
    } else {
        (OpType::Replace, chunk.to_vec())
    };

    let body_hash = Sha256::digest(&body).to_vec();
    let data_offset = data_blob.len() as u64;
    let data_length = body.len() as u64;
    data_blob.extend_from_slice(&body);

    Ok(InstallOperation {
        r#type: op_type as i32,
        dst_extents,
        dst_length: Some(dst_length),
        data_offset: Some(data_offset),
        data_length: Some(data_length),
        data_sha256_hash: Some(body_hash),
        ..Default::default()
    })
}

fn xz_compress(input: &[u8], preset: u32) -> PayloadResult<Vec<u8>> {
    use lzma_rust2::{CheckType, XzOptions, XzWriter};
    let mut opts = XzOptions::with_preset(preset);
    // AOSP's on-device decoder is xz-embedded which only handles
    // CRC32 (and NONE). CRC64 / SHA256 trigger XZ_OPTIONS_ERROR.
    opts.set_check_sum_type(CheckType::Crc32);
    let mut out: Vec<u8> = Vec::with_capacity(input.len() / 2);
    let mut w = XzWriter::new(&mut out, opts).map_err(|e| {
        PayloadError::Unsupported(format!("XZ writer init: {e}"))
    })?;
    w.write_all(input).map_err(|e| {
        PayloadError::Unsupported(format!("XZ write: {e}"))
    })?;
    // `finish` writes the XZ stream footer + index — without it the
    // resulting buffer is a truncated stream that the decoder
    // (rightly) refuses.
    w.finish().map_err(|e| {
        PayloadError::Unsupported(format!("XZ finish: {e}"))
    })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use tempfile::TempDir;

    /// Round-trip: write a tiny full-OTA, parse it back via the reader,
    /// extract the partition, compare against the original bytes.
    #[test]
    fn full_payload_roundtrip() {
        let tmp = TempDir::new().unwrap();
        // Two block-aligned partitions: one all zeros (-> ZERO op),
        // one with random-ish bytes (-> REPLACE / REPLACE_XZ).
        let p_zero = tmp.path().join("zero.img");
        let p_data = tmp.path().join("data.img");
        let zero_bytes = vec![0u8; 16 * 1024];
        let data_bytes: Vec<u8> = (0..16 * 1024u32)
            .map(|i| ((i ^ (i >> 5)) as u8))
            .collect();
        std::fs::write(&p_zero, &zero_bytes).unwrap();
        std::fs::write(&p_data, &data_bytes).unwrap();

        let parts = vec![
            PartitionInput {
                name: "zero".into(),
                image_path: &p_zero,
                filesystem_type: None,
            },
            PartitionInput {
                name: "data".into(),
                image_path: &p_data,
                filesystem_type: Some("ext4".into()),
            },
        ];
        let out_path = tmp.path().join("payload.bin");
        PayloadWriter::new(parts).write_to_path(&out_path).unwrap();

        // Read back via the existing reader.
        let mut reader = super::super::PayloadReader::open(&out_path).unwrap();
        assert!(!reader.is_delta());
        let mut zero_out = tmp.path().join("zero_out.img");
        reader
            .extract_partition("zero", &zero_out, None, |_| {})
            .unwrap();
        let mut data_out = tmp.path().join("data_out.img");
        reader
            .extract_partition("data", &data_out, None, |_| {})
            .unwrap();
        assert_eq!(std::fs::read(&zero_out).unwrap(), zero_bytes);
        assert_eq!(std::fs::read(&data_out).unwrap(), data_bytes);
        let _ = (zero_out, data_out);
    }

    /// Sign a minimal payload with a fresh RSA-2048 key and verify:
    ///   1. The manifest carries `signatures_offset` + `signatures_size`.
    ///   2. The trailing bytes round-trip as a valid `Signatures` proto.
    ///   3. RSA-PKCS1v15-SHA256 over `header + manifest + data_blob`
    ///      produces a digest that verifies against the public key.
    ///   4. Extract-partition still works post-signing (the signature
    ///      sits past the declared payload body).
    #[test]
    fn signed_payload_verifies() {
        use tgzx_sign::keys::{generate_keypair, GenerateArgs};
        use rsa::pkcs8::DecodePrivateKey;
        use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};

        let tmp = TempDir::new().unwrap();
        let img_path = tmp.path().join("mini.img");
        let img_bytes: Vec<u8> = (0..8 * 1024u32)
            .map(|i| ((i ^ (i >> 3)) as u8))
            .collect();
        std::fs::write(&img_path, &img_bytes).unwrap();

        let key = generate_keypair(&GenerateArgs {
            name: "test-payload-signer".into(),
            key_type: "rsa".into(),
            common_name: "payload-test".into(),
            organisation: String::new(),
            country: String::new(),
            validity_days: 365,
        })
        .unwrap();

        let parts = vec![PartitionInput {
            name: "mini".into(),
            image_path: &img_path,
            filesystem_type: None,
        }];
        let out_path = tmp.path().join("signed_payload.bin");
        PayloadWriter::new(parts)
            .with_signing_key(&key)
            .write_to_path(&out_path)
            .unwrap();

        // Parse the payload by hand to reach the manifest + sig.
        let full = std::fs::read(&out_path).unwrap();
        assert_eq!(&full[..4], &PAYLOAD_MAGIC);
        let manifest_size =
            u64::from_be_bytes(full[12..20].try_into().unwrap()) as usize;
        let metadata_sig_size =
            u32::from_be_bytes(full[20..24].try_into().unwrap()) as usize;
        assert_eq!(metadata_sig_size, 0);
        let header_end = 24;
        let manifest_end = header_end + manifest_size;
        let manifest =
            DeltaArchiveManifest::decode(&full[header_end..manifest_end]).unwrap();
        let sig_off = manifest.signatures_offset.unwrap();
        let sig_len = manifest.signatures_size.unwrap();
        let data_blob_start = manifest_end + metadata_sig_size;
        let sig_start = data_blob_start + sig_off as usize;
        let sig_end = sig_start + sig_len as usize;
        assert_eq!(sig_end, full.len(), "signature sits at end of file");

        let sigs = Signatures::decode(&full[sig_start..sig_end]).unwrap();
        assert_eq!(sigs.signatures.len(), 1);
        let raw_sig = sigs.signatures[0].data.as_ref().unwrap();

        // Re-compute the digest the writer signed.
        let mut h = Sha256::new();
        h.update(&full[..sig_start]);
        let digest = h.finalize();

        let priv_key = RsaPrivateKey::from_pkcs8_pem(&key.private_pem).unwrap();
        let pub_key = RsaPublicKey::from(&priv_key);
        pub_key
            .verify(Pkcs1v15Sign::new::<sha2::Sha256>(), digest.as_slice(), raw_sig)
            .expect("signature should verify");

        // Reader path still works.
        let mut reader = super::super::PayloadReader::open(&out_path).unwrap();
        let out_img = tmp.path().join("mini_out.img");
        reader.extract_partition("mini", &out_img, None, |_| {}).unwrap();
        assert_eq!(std::fs::read(&out_img).unwrap(), img_bytes);
    }
}
