//! AVB descriptor encoders.
//!
//! Every descriptor starts with a common 16-byte header:
//!
//! ```text
//!   tag (u64 BE)
//!   num_bytes_following (u64 BE)
//! ```
//!
//! where `num_bytes_following` is the byte count AFTER the
//! `num_bytes_following` field itself, rounded up to 8-byte
//! alignment (libavb iterates via this length, so getting it
//! wrong desyncs the whole vbmeta).

use sha2::{Digest, Sha256};

pub const TAG_HASHTREE: u64 = 1;
pub const TAG_HASH: u64 = 2;
pub const TAG_CHAIN_PARTITION: u64 = 4;

/// Round `n` up to the next 8-byte boundary.
fn align_up_8(n: usize) -> usize {
    (n + 7) & !7
}

/// Prepend the common header + trailing zero-pad to 8 bytes.
fn wrap(tag: u64, body: &[u8]) -> Vec<u8> {
    let body_len = body.len();
    let padded_len = align_up_8(body_len);
    // `num_bytes_following` = length of the body part only (everything
    // after this field). The 16-byte header (tag + length) is NOT
    // included. libavb advances past each descriptor by
    // `16 + num_bytes_following`.
    let mut out = Vec::with_capacity(16 + padded_len);
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&(padded_len as u64).to_be_bytes());
    out.extend_from_slice(body);
    while out.len() < 16 + padded_len {
        out.push(0);
    }
    out
}

// ── HashDescriptor (whole-image SHA-256) ───────────────────────────

/// Whole-image hash: fits boot.img / dtbo.img / init_boot.img —
/// partitions small enough that scanning the whole thing for a
/// single digest is cheap. For larger partitions use the hashtree
/// variant.
pub struct HashDescriptor {
    pub image_size: u64,
    pub hash_algorithm: String, // "sha256"
    pub partition_name: String,
    pub salt: Vec<u8>,
    pub digest: Vec<u8>, // SHA-256 over salt || image_bytes
    pub flags: u32,
}

impl HashDescriptor {
    /// Hash `image_bytes` with `salt` using SHA-256 and return the
    /// descriptor populated.
    pub fn new_sha256(
        partition_name: &str,
        image_bytes: &[u8],
        salt: &[u8],
    ) -> Self {
        let mut h = Sha256::new();
        h.update(salt);
        h.update(image_bytes);
        let digest = h.finalize().to_vec();
        Self {
            image_size: image_bytes.len() as u64,
            hash_algorithm: "sha256".into(),
            partition_name: partition_name.into(),
            salt: salt.to_vec(),
            digest,
            flags: 0,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        // Layout per libavb avb_hash_descriptor.h:
        //   image_size                 u64 BE
        //   hash_algorithm             [u8; 32]
        //   partition_name_len         u32 BE
        //   salt_len                   u32 BE
        //   digest_len                 u32 BE
        //   flags                      u32 BE
        //   reserved                   [u8; 60]
        //   partition_name             variable
        //   salt                       variable
        //   digest                     variable
        let mut body = Vec::new();
        body.extend_from_slice(&self.image_size.to_be_bytes());
        let mut alg = [0u8; 32];
        let alg_bytes = self.hash_algorithm.as_bytes();
        alg[..alg_bytes.len().min(32)]
            .copy_from_slice(&alg_bytes[..alg_bytes.len().min(32)]);
        body.extend_from_slice(&alg);
        body.extend_from_slice(&(self.partition_name.len() as u32).to_be_bytes());
        body.extend_from_slice(&(self.salt.len() as u32).to_be_bytes());
        body.extend_from_slice(&(self.digest.len() as u32).to_be_bytes());
        body.extend_from_slice(&self.flags.to_be_bytes());
        body.extend_from_slice(&[0u8; 60]); // reserved
        body.extend_from_slice(self.partition_name.as_bytes());
        body.extend_from_slice(&self.salt);
        body.extend_from_slice(&self.digest);
        wrap(TAG_HASH, &body)
    }
}

// ── HashtreeDescriptor (dm-verity) ─────────────────────────────────

/// Hash-tree (dm-verity) descriptor. Covers ext4 / erofs partitions
/// where the boot flow verifies ranges on-demand rather than
/// streaming the whole image.
pub struct HashtreeDescriptor {
    pub dm_verity_version: u32,
    pub image_size: u64,
    pub tree_offset: u64,
    pub tree_size: u64,
    pub data_block_size: u32,
    pub hash_block_size: u32,
    pub fec_num_roots: u32,
    pub fec_offset: u64,
    pub fec_size: u64,
    pub hash_algorithm: String, // "sha256"
    pub partition_name: String,
    pub salt: Vec<u8>,
    pub root_digest: Vec<u8>,
    pub flags: u32,
}

impl HashtreeDescriptor {
    pub fn encode(&self) -> Vec<u8> {
        // Layout per libavb avb_hashtree_descriptor.h:
        //   dm_verity_version          u32 BE
        //   image_size                 u64 BE
        //   tree_offset                u64 BE
        //   tree_size                  u64 BE
        //   data_block_size            u32 BE
        //   hash_block_size            u32 BE
        //   fec_num_roots              u32 BE
        //   fec_offset                 u64 BE
        //   fec_size                   u64 BE
        //   hash_algorithm             [u8; 32]
        //   partition_name_len         u32 BE
        //   salt_len                   u32 BE
        //   root_digest_len            u32 BE
        //   flags                      u32 BE
        //   reserved                   [u8; 60]
        //   partition_name             variable
        //   salt                       variable
        //   root_digest                variable
        let mut body = Vec::new();
        body.extend_from_slice(&self.dm_verity_version.to_be_bytes());
        body.extend_from_slice(&self.image_size.to_be_bytes());
        body.extend_from_slice(&self.tree_offset.to_be_bytes());
        body.extend_from_slice(&self.tree_size.to_be_bytes());
        body.extend_from_slice(&self.data_block_size.to_be_bytes());
        body.extend_from_slice(&self.hash_block_size.to_be_bytes());
        body.extend_from_slice(&self.fec_num_roots.to_be_bytes());
        body.extend_from_slice(&self.fec_offset.to_be_bytes());
        body.extend_from_slice(&self.fec_size.to_be_bytes());
        let mut alg = [0u8; 32];
        let alg_bytes = self.hash_algorithm.as_bytes();
        alg[..alg_bytes.len().min(32)]
            .copy_from_slice(&alg_bytes[..alg_bytes.len().min(32)]);
        body.extend_from_slice(&alg);
        body.extend_from_slice(&(self.partition_name.len() as u32).to_be_bytes());
        body.extend_from_slice(&(self.salt.len() as u32).to_be_bytes());
        body.extend_from_slice(&(self.root_digest.len() as u32).to_be_bytes());
        body.extend_from_slice(&self.flags.to_be_bytes());
        body.extend_from_slice(&[0u8; 60]); // reserved
        body.extend_from_slice(self.partition_name.as_bytes());
        body.extend_from_slice(&self.salt);
        body.extend_from_slice(&self.root_digest);
        wrap(TAG_HASHTREE, &body)
    }
}

// ── ChainPartitionDescriptor (vbmeta → vbmeta_system/vendor) ──────

pub struct ChainPartitionDescriptor {
    pub rollback_index_location: u32,
    pub partition_name: String,
    pub public_key: Vec<u8>, // AVB-format pubkey of the chained vbmeta
    pub flags: u32,
}

impl ChainPartitionDescriptor {
    pub fn encode(&self) -> Vec<u8> {
        // Layout per libavb avb_chain_partition_descriptor.h:
        //   rollback_index_location    u32 BE
        //   partition_name_len         u32 BE
        //   public_key_len             u32 BE
        //   flags                      u32 BE
        //   reserved                   [u8; 64]
        //   partition_name             variable
        //   public_key                 variable
        let mut body = Vec::new();
        body.extend_from_slice(&self.rollback_index_location.to_be_bytes());
        body.extend_from_slice(&(self.partition_name.len() as u32).to_be_bytes());
        body.extend_from_slice(&(self.public_key.len() as u32).to_be_bytes());
        body.extend_from_slice(&self.flags.to_be_bytes());
        body.extend_from_slice(&[0u8; 64]); // reserved
        body.extend_from_slice(self.partition_name.as_bytes());
        body.extend_from_slice(&self.public_key);
        wrap(TAG_CHAIN_PARTITION, &body)
    }
}
