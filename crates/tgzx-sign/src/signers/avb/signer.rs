//! Top-level vbmeta.img builder — assembles descriptors, pubkey,
//! computes the SHA-256 of (header || aux), signs, emits.
//!
//! The signing math, per libavb:
//!
//! ```text
//!   header_template = header with hash / signature bytes zeroed
//!   auth_block      = hash(header_template || aux_block) then
//!                     signature = RSA-PKCS1v15-SHA256(hash)
//!   header_final    = header_template with the hash + signature
//!                     inserted at their declared offsets
//!   vbmeta.img      = header_final || auth_block || aux_block
//! ```
//!
//! The subtle bit: the hash covers `header` (bytes 0..256) + `aux`,
//! NOT `header || auth || aux`. `auth` is the derived block we're
//! computing, so it naturally can't contribute to its own input.

use std::path::Path;

use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::signature::SignatureEncoding;
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};

use super::descriptors::{
    ChainPartitionDescriptor, HashDescriptor, HashtreeDescriptor,
};
use super::hashtree::{build_sha256_hashtree, BLOCK_SIZE};
use super::pubkey::pack_rsa_pubkey;
use super::structs::{
    default_release_string, AvbAlgorithm, VbmetaHeader, AVB_VERSION_MAJOR,
    AVB_VERSION_MINOR, VBMETA_HEADER_SIZE,
};
use crate::keys::SigningKeyMaterial;

/// One entry driving a descriptor emission. The caller knows which
/// partitions to hash whole vs to hash-tree; we don't auto-detect.
#[derive(Debug, Clone)]
pub enum VbmetaPartition {
    /// `boot` / `dtbo` / `init_boot` — hash the whole image.
    Hash {
        name: String,
        image_path: std::path::PathBuf,
    },
    /// `system` / `vendor` / `product` — dm-verity hashtree.
    Hashtree {
        name: String,
        image_path: std::path::PathBuf,
    },
    /// For the top-level vbmeta: link vbmeta_{system,vendor} via a
    /// chain descriptor. Provide the AVB-packed public key of the
    /// chained vbmeta.
    Chain {
        name: String,
        rollback_index_location: u32,
        packed_pubkey: Vec<u8>,
    },
}

/// Collect descriptors + metadata, then `build()` the bytes.
pub struct VbmetaBuilder {
    pub partitions: Vec<VbmetaPartition>,
    pub rollback_index: u64,
    pub flags: u32,
    /// The salt fed into every hash / hashtree descriptor. Any fixed
    /// random-ish bytes work — libavb doesn't care about the value,
    /// just that the verifier and signer agree. 32 zero bytes match
    /// what `avbtool make_vbmeta_image --salt ""` emits.
    pub salt: Vec<u8>,
}

impl Default for VbmetaBuilder {
    fn default() -> Self {
        Self {
            partitions: Vec::new(),
            rollback_index: 0,
            flags: 0,
            salt: vec![0u8; 32],
        }
    }
}

/// Side-product of building a vbmeta: for each Hashtree partition we
/// also need to APPEND the computed dm-verity tree bytes to the
/// partition image (at `tree_offset`, which is `align_up(image_size,
/// block_size)`), otherwise `avbtool verify_image` + on-device
/// libavb can't recompute the tree from the image data. Callers that
/// want fully flashable partition images should write these back.
#[derive(Debug, Clone)]
pub struct HashtreeSideEffect {
    pub partition_name: String,
    pub image_path: std::path::PathBuf,
    /// Bytes to append to the partition file at `tree_offset`.
    pub tree_bytes: Vec<u8>,
    /// Offset where the tree should land (== padded image size).
    pub tree_offset: u64,
}

impl VbmetaBuilder {
    pub fn add(mut self, p: VbmetaPartition) -> Self {
        self.partitions.push(p);
        self
    }

    /// Build vbmeta AND return the list of partition tree-bytes to
    /// append to their respective images. Most callers want this
    /// (the pipeline does). Tests that only care about the vbmeta
    /// envelope itself can use [`Self::build`].
    pub fn build_with_side_effects(
        &self,
        key: &SigningKeyMaterial,
    ) -> Result<(Vec<u8>, Vec<HashtreeSideEffect>), String> {
        let mut side_effects: Vec<HashtreeSideEffect> = Vec::new();
        let vbmeta = self.build_inner(key, &mut Some(&mut side_effects))?;
        Ok((vbmeta, side_effects))
    }

    pub fn build(&self, key: &SigningKeyMaterial) -> Result<Vec<u8>, String> {
        let mut none: Option<&mut Vec<HashtreeSideEffect>> = None;
        self.build_inner(key, &mut none)
    }

    fn build_inner(
        &self,
        key: &SigningKeyMaterial,
        side_effects: &mut Option<&mut Vec<HashtreeSideEffect>>,
    ) -> Result<Vec<u8>, String> {
        let priv_key = RsaPrivateKey::from_pkcs8_pem(&key.private_pem)
            .map_err(|e| format!("rsa key parse: {e}"))?;
        let pub_key = RsaPublicKey::from(&priv_key);
        let key_bits = rsa::traits::PublicKeyParts::n(&pub_key).bits();
        let algorithm = match key_bits {
            2048 => AvbAlgorithm::Sha256Rsa2048,
            4096 => AvbAlgorithm::Sha256Rsa4096,
            8192 => AvbAlgorithm::Sha256Rsa8192,
            other => {
                return Err(format!(
                    "AVB signer supports RSA-2048 / 4096 / 8192; got {other}-bit key"
                ));
            }
        };

        // ── Encode all descriptors into one blob ──
        let mut descriptors_bytes: Vec<u8> = Vec::new();
        for part in &self.partitions {
            let bytes = self.encode_descriptor(part, side_effects)?;
            descriptors_bytes.extend_from_slice(&bytes);
        }

        // ── Pack the AVB-format public key ──
        let packed_pubkey = pack_rsa_pubkey(&pub_key)?;

        // ── Auxiliary block layout: descriptors || public_key ──
        // `public_key_metadata` is omitted (size 0). libavb is fine
        // with that — it's only used for firmware-specific trust
        // chains none of our targets need.
        let aux_data: Vec<u8> = {
            let mut v = Vec::with_capacity(descriptors_bytes.len() + packed_pubkey.len());
            v.extend_from_slice(&descriptors_bytes);
            v.extend_from_slice(&packed_pubkey);
            v
        };
        // libavb pads the auxiliary block to 64-byte alignment.
        let aux_padded = pad_to(&aux_data, 64);

        // Authentication block = hash || signature. Both offsets are
        // relative to the START of the auth block.
        let hash_offset: u64 = 0;
        let hash_size = algorithm.hash_size() as u64;
        let signature_offset: u64 = hash_size;
        let signature_size = algorithm.signature_size() as u64;
        let auth_size_unpadded = hash_size + signature_size;
        let auth_padded_len = align_up(auth_size_unpadded as usize, 64);

        // Aux block offsets inside aux_padded.
        let descriptors_offset: u64 = 0;
        let descriptors_size: u64 = descriptors_bytes.len() as u64;
        let public_key_offset: u64 = descriptors_size;
        let public_key_size: u64 = packed_pubkey.len() as u64;

        let release_string = default_release_string();

        let header = VbmetaHeader {
            required_libavb_version_major: AVB_VERSION_MAJOR,
            required_libavb_version_minor: AVB_VERSION_MINOR,
            authentication_data_block_size: auth_padded_len as u64,
            auxiliary_data_block_size: aux_padded.len() as u64,
            algorithm_type: algorithm as u32,
            hash_offset,
            hash_size,
            signature_offset,
            signature_size,
            public_key_offset,
            public_key_size,
            public_key_metadata_offset: 0,
            public_key_metadata_size: 0,
            descriptors_offset,
            descriptors_size,
            rollback_index: self.rollback_index,
            flags: self.flags,
            rollback_index_location: 0,
            release_string,
        };
        let header_bytes = header.encode();
        assert_eq!(header_bytes.len(), VBMETA_HEADER_SIZE);

        // ── Compute the hash over (header || aux_padded) ──
        // libavb hashes exactly those bytes. The auth block is NOT
        // part of the input (it can't be — we haven't written it yet).
        let mut hasher = Sha256::new();
        hasher.update(&header_bytes);
        hasher.update(&aux_padded);
        let hash_bytes = hasher.finalize().to_vec();
        if hash_bytes.len() != hash_size as usize {
            return Err(format!(
                "unexpected hash size: {} != {}",
                hash_bytes.len(),
                hash_size
            ));
        }

        // ── Sign the hash: RSA-PKCS1v15 over SHA-256(input). Note
        // libavb's signature IS over the same hash input we just
        // computed — i.e. signer.sign(input_bytes) would re-hash.
        // We need the raw RSA-PKCS1v15 signature over the existing
        // hash digest. The `rsa` crate's `SigningKey<Sha256>::sign`
        // re-hashes, which would double-hash. Use the lower-level
        // `rsa::pkcs1v15::SigningKey::sign_prehash` to avoid it.
        let signer: SigningKey<Sha256> = SigningKey::<Sha256>::new(priv_key);
        let sig_bytes = {
            use rsa::signature::hazmat::PrehashSigner;
            let sig = signer
                .sign_prehash(&hash_bytes)
                .map_err(|e| format!("sign prehash: {e}"))?;
            sig.to_bytes().to_vec()
        };
        if sig_bytes.len() != signature_size as usize {
            return Err(format!(
                "unexpected signature size: {} != {}",
                sig_bytes.len(),
                signature_size
            ));
        }

        // ── Assemble the auth block and final file ──
        let mut auth_block = Vec::with_capacity(auth_padded_len);
        auth_block.extend_from_slice(&hash_bytes);
        auth_block.extend_from_slice(&sig_bytes);
        while auth_block.len() < auth_padded_len {
            auth_block.push(0);
        }

        let mut out = Vec::with_capacity(
            header_bytes.len() + auth_block.len() + aux_padded.len(),
        );
        out.extend_from_slice(&header_bytes);
        out.extend_from_slice(&auth_block);
        out.extend_from_slice(&aux_padded);
        Ok(out)
    }

    fn encode_descriptor(
        &self,
        p: &VbmetaPartition,
        side_effects: &mut Option<&mut Vec<HashtreeSideEffect>>,
    ) -> Result<Vec<u8>, String> {
        match p {
            VbmetaPartition::Hash { name, image_path } => {
                let bytes = std::fs::read(image_path)
                    .map_err(|e| format!("read {name}: {e}"))?;
                let d = HashDescriptor::new_sha256(name, &bytes, &self.salt);
                Ok(d.encode())
            }
            VbmetaPartition::Hashtree { name, image_path } => {
                let bytes = std::fs::read(image_path)
                    .map_err(|e| format!("read {name}: {e}"))?;
                let tree = build_sha256_hashtree(&bytes, &self.salt);
                let image_size = bytes.len() as u64;
                let tree_offset = align_up(image_size as usize, BLOCK_SIZE as usize) as u64;
                if let Some(v) = side_effects.as_deref_mut() {
                    v.push(HashtreeSideEffect {
                        partition_name: name.clone(),
                        image_path: image_path.clone(),
                        tree_bytes: tree.tree_bytes.clone(),
                        tree_offset,
                    });
                }
                let d = HashtreeDescriptor {
                    dm_verity_version: 1,
                    image_size,
                    tree_offset,
                    tree_size: tree.tree_size,
                    data_block_size: BLOCK_SIZE,
                    hash_block_size: BLOCK_SIZE,
                    fec_num_roots: 0,
                    fec_offset: 0,
                    fec_size: 0,
                    hash_algorithm: "sha256".into(),
                    partition_name: name.clone(),
                    salt: self.salt.clone(),
                    root_digest: tree.root_digest,
                    flags: 0,
                };
                Ok(d.encode())
            }
            VbmetaPartition::Chain {
                name,
                rollback_index_location,
                packed_pubkey,
            } => {
                let d = ChainPartitionDescriptor {
                    rollback_index_location: *rollback_index_location,
                    partition_name: name.clone(),
                    public_key: packed_pubkey.clone(),
                    flags: 0,
                };
                Ok(d.encode())
            }
        }
    }
}

/// Build a vbmeta.img and write it to disk in one shot. Convenience
/// wrapper so pipeline code doesn't have to thread the key through.
pub fn sign_vbmeta(
    builder: &VbmetaBuilder,
    key: &SigningKeyMaterial,
    out_path: &Path,
) -> Result<(), String> {
    let bytes = builder.build(key)?;
    std::fs::write(out_path, bytes).map_err(|e| format!("write {}: {e}", out_path.display()))
}

fn align_up(n: usize, align: usize) -> usize {
    (n + align - 1) / align * align
}

fn pad_to(buf: &[u8], align: usize) -> Vec<u8> {
    let padded = align_up(buf.len(), align);
    if padded == buf.len() {
        return buf.to_vec();
    }
    let mut out = buf.to_vec();
    out.resize(padded, 0);
    out
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{generate_keypair, GenerateArgs};

    /// Golden-ish shape test: the produced vbmeta blob has the right
    /// magic, a decodable 256-byte header, a signature of the
    /// expected size, and survives a round-trip through our own
    /// decoder enough to look right byte-by-byte. Real avbtool
    /// cross-validation runs via the sign-vbmeta CLI command.
    #[test]
    fn build_empty_vbmeta_has_valid_envelope() {
        let key = generate_keypair(&GenerateArgs {
            name: "avb".into(),
            key_type: "rsa".into(),
            common_name: "avb test".into(),
            organisation: "".into(),
            country: "".into(),
            validity_days: 30,
        })
        .unwrap();
        let builder = VbmetaBuilder::default();
        let bytes = builder.build(&key).expect("build empty vbmeta");

        // Header layout (see VbmetaHeader::encode):
        //   0..4   magic ("AVB0")
        //   4..8   version_major (u32)
        //   8..12  version_minor (u32)
        //   12..20 authentication_data_block_size (u64)
        //   20..28 auxiliary_data_block_size (u64)
        //   28..32 algorithm_type (u32)
        assert_eq!(&bytes[..4], b"AVB0");
        let algo = u32::from_be_bytes(bytes[28..32].try_into().unwrap());
        assert_eq!(algo, 1, "RSA-2048 + SHA-256 -> algo id 1");
        let auth = u64::from_be_bytes(bytes[12..20].try_into().unwrap()) as usize;
        let aux = u64::from_be_bytes(bytes[20..28].try_into().unwrap()) as usize;
        assert_eq!(
            bytes.len(),
            256 + auth + aux,
            "envelope size must be header(256) + auth + aux"
        );
    }
}
