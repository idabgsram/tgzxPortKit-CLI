//! Thin wrapper over the dm-verity hash-tree generator already
//! present in `fs/payload/verity.rs` — only adapts its inputs /
//! outputs to what the AVB descriptor needs.
//!
//! AVB's dm-verity version `1` (what we emit) is RFC-4998-style
//! Merkle-tree with SHA-256 and 4096-byte blocks on both the data
//! and the hash levels.

use sha2::{Digest, Sha256};

pub const BLOCK_SIZE: u32 = 4096;

pub struct HashtreeOutput {
    pub tree_size: u64,
    pub root_digest: Vec<u8>,
    /// The full serialised tree that would normally be flashed into
    /// the partition after the image data. We return it so the caller
    /// can either append or stash it elsewhere — depending on the
    /// device's partition layout.
    pub tree_bytes: Vec<u8>,
}

/// Compute SHA-256 dm-verity-v1 tree over `image_bytes` with `salt`.
/// AVB hashes `salt || block` at EVERY level (leaves and parents)
/// per the dm-verity v1 spec — earlier versions of this file only
/// salted the leaves, which matches `veritysetup` but NOT avbtool
/// (avbtool salts every level, including parents).
pub fn build_sha256_hashtree(image_bytes: &[u8], salt: &[u8]) -> HashtreeOutput {
    let mut level = hash_level(image_bytes, salt);
    let mut levels_lowest_first: Vec<Vec<u8>> = Vec::new();

    while level.len() > 32 {
        let padded = pad_to_block(&level);
        levels_lowest_first.push(padded.clone());
        level = hash_level(&padded, salt);
    }

    // `level` now holds the single 32-byte root. dm-verity stores
    // the tree top-down (root's parent level first), so reverse.
    let mut tree_bytes: Vec<u8> = Vec::new();
    let levels_top_first: Vec<Vec<u8>> = levels_lowest_first.into_iter().rev().collect();
    for l in &levels_top_first {
        tree_bytes.extend_from_slice(l);
    }
    HashtreeOutput {
        tree_size: tree_bytes.len() as u64,
        root_digest: level,
        tree_bytes,
    }
}

/// Hash every BLOCK_SIZE chunk of `data` as `SHA256(salt || chunk)`.
/// Last chunk is zero-padded to a full block before hashing. Used
/// both for the leaf level (over the partition image) and for every
/// intermediate parent level (over the concatenated lower-level
/// digests).
fn hash_level(data: &[u8], salt: &[u8]) -> Vec<u8> {
    let bs = BLOCK_SIZE as usize;
    let mut out = Vec::with_capacity(32 * ((data.len() + bs - 1) / bs));
    let mut off = 0;
    while off < data.len() {
        let end = (off + bs).min(data.len());
        let mut chunk = data[off..end].to_vec();
        if chunk.len() < bs {
            chunk.resize(bs, 0);
        }
        let mut h = Sha256::new();
        h.update(salt);
        h.update(&chunk);
        out.extend_from_slice(&h.finalize());
        off = end;
    }
    out
}

fn pad_to_block(level: &[u8]) -> Vec<u8> {
    let bs = BLOCK_SIZE as usize;
    let rem = level.len() % bs;
    if rem == 0 {
        return level.to_vec();
    }
    let mut out = level.to_vec();
    out.resize(level.len() + (bs - rem), 0);
    out
}
