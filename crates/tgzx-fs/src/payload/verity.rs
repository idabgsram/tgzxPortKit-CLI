//! dm-verity hash tree generator used to finalise partition images
//! extracted from a payload.bin.
//!
//! Every `PartitionUpdate` in the manifest can declare
//! `hash_tree_data_extent` (the data range whose integrity the tree
//! covers), `hash_tree_extent` (where the computed tree is written),
//! `hash_tree_algorithm` (always `"sha256"` in practice), and
//! `hash_tree_salt` (32-byte salt pre-pended to every hash input).
//!
//! The tree layout matches AOSP's `verity_writer_android.cc`:
//!
//! * Each data block is hashed with `sha256(salt ‖ block_bytes)`.
//! * Hashes are concatenated in block order and padded out to the next
//!   whole 4 KiB boundary (zero-filled). That's "level 0".
//! * If level 0 spans more than one block, the same algorithm is run
//!   over level 0 blocks to produce level 1, and so on until the top
//!   level fits in a single 4 KiB block (the "root block").
//! * The levels are written into `hash_tree_extent` starting with the
//!   root (closest to the start of the extent), then each lower level
//!   beneath it. AOSP pads each level with zeros so every level sits
//!   on a 4 KiB boundary.
//!
//! `fec_extent` generation is intentionally out of scope for now —
//! recovery isn't strictly needed to flash a ported image.

use sha2::{Digest, Sha256};

use super::proto::{Extent, PartitionUpdate};
use super::{PayloadError, PayloadResult};

const BLOCK_SIZE: usize = 4096;
const HASH_LEN: usize = 32; // sha256
const HASHES_PER_BLOCK: usize = BLOCK_SIZE / HASH_LEN; // 128

/// Compute + write the dm-verity hash tree into `image` for the
/// partition described by `partition`. No-op when the partition
/// declares no hash tree.
pub fn write_hash_tree(
    image: &mut [u8],
    partition: &PartitionUpdate,
) -> PayloadResult<()> {
    let data_extent = match &partition.hash_tree_data_extent {
        Some(e) => e,
        None => return Ok(()),
    };
    let tree_extent = match &partition.hash_tree_extent {
        Some(e) => e,
        None => return Ok(()),
    };

    // sha256 is the only algorithm we support; AOSP has never emitted
    // anything else for Android 10+ and the proto leaves it optional.
    let alg = partition
        .hash_tree_algorithm
        .clone()
        .unwrap_or_else(|| "sha256".to_string());
    if alg.eq_ignore_ascii_case("sha256") == false {
        return Err(PayloadError::Unsupported(format!(
            "hash tree algorithm {alg} not supported (sha256 only)"
        )));
    }

    let salt: Vec<u8> = partition
        .hash_tree_salt
        .clone()
        .unwrap_or_default();

    // Collect the data bytes the tree hashes over. The extent is
    // always contiguous in practice (single Extent entry), but the
    // proto models it as a plain Extent so treat it uniformly.
    let data = read_extent_bytes(image, data_extent)?;
    if data.len() % BLOCK_SIZE != 0 {
        return Err(PayloadError::Unsupported(format!(
            "hash tree data not block-aligned ({} bytes)",
            data.len()
        )));
    }

    // Build every level bottom-up: levels[0] is the leaves.
    let mut levels: Vec<Vec<u8>> = Vec::new();
    levels.push(hash_level(&data, &salt));
    while levels.last().unwrap().len() > BLOCK_SIZE {
        let upper = hash_level(levels.last().unwrap(), &salt);
        levels.push(upper);
    }
    // `levels.last()` now fits in a single block — that's the root.

    // Lay levels into the extent starting with the root. AOSP writes
    // root first, then each child level directly underneath.
    let mut out = Vec::new();
    for lvl in levels.iter().rev() {
        out.extend_from_slice(lvl);
    }

    // Sanity-check size vs extent capacity.
    let extent_bytes = tree_extent
        .num_blocks
        .unwrap_or_default() as usize
        * BLOCK_SIZE;
    if out.len() > extent_bytes {
        return Err(PayloadError::Unsupported(format!(
            "hash tree ({} B) larger than extent ({} B)",
            out.len(),
            extent_bytes
        )));
    }
    if out.len() < extent_bytes {
        out.resize(extent_bytes, 0);
    }

    write_extent_bytes(image, tree_extent, &out)
}

/// Hash every `BLOCK_SIZE` slice of `data` with `sha256(salt ‖ block)`
/// and pack the 32-byte digests into 4 KiB blocks, zero-padding the
/// last block if needed. Output length is always a multiple of
/// `BLOCK_SIZE`.
fn hash_level(data: &[u8], salt: &[u8]) -> Vec<u8> {
    let block_count = data.len() / BLOCK_SIZE;
    let out_blocks = block_count.div_ceil(HASHES_PER_BLOCK);
    let mut out = vec![0u8; out_blocks * BLOCK_SIZE];

    for (idx, block) in data.chunks_exact(BLOCK_SIZE).enumerate() {
        let mut h = Sha256::new();
        h.update(salt);
        h.update(block);
        let digest = h.finalize();
        let offset = idx * HASH_LEN;
        out[offset..offset + HASH_LEN].copy_from_slice(&digest);
    }
    out
}

fn read_extent_bytes(image: &[u8], extent: &Extent) -> PayloadResult<Vec<u8>> {
    let start = extent.start_block.unwrap_or_default() as usize * BLOCK_SIZE;
    let len = extent.num_blocks.unwrap_or_default() as usize * BLOCK_SIZE;
    if start + len > image.len() {
        return Err(PayloadError::Unsupported(format!(
            "verity data extent out of bounds: [{}..{}) vs image={}",
            start,
            start + len,
            image.len()
        )));
    }
    Ok(image[start..start + len].to_vec())
}

fn write_extent_bytes(image: &mut [u8], extent: &Extent, data: &[u8]) -> PayloadResult<()> {
    let start = extent.start_block.unwrap_or_default() as usize * BLOCK_SIZE;
    let len = extent.num_blocks.unwrap_or_default() as usize * BLOCK_SIZE;
    if start + len > image.len() {
        return Err(PayloadError::Unsupported(format!(
            "verity tree extent out of bounds: [{}..{}) vs image={}",
            start,
            start + len,
            image.len()
        )));
    }
    if data.len() != len {
        return Err(PayloadError::Unsupported(format!(
            "hash tree bytes ({}) != extent bytes ({})",
            data.len(),
            len
        )));
    }
    image[start..start + len].copy_from_slice(data);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_level_one_block() {
        let data = vec![0xAAu8; BLOCK_SIZE];
        let salt = vec![0x55u8; 32];
        let level = hash_level(&data, &salt);
        assert_eq!(level.len(), BLOCK_SIZE, "single hash padded to 4 KiB");

        let mut expected_h = Sha256::new();
        expected_h.update(&salt);
        expected_h.update(&data);
        assert_eq!(&level[..HASH_LEN], expected_h.finalize().as_slice());
        assert!(level[HASH_LEN..].iter().all(|&b| b == 0));
    }

    #[test]
    fn hash_level_rolls_over_block() {
        // 129 data blocks → 129 hashes → 2 level-0 blocks.
        let data = vec![0u8; BLOCK_SIZE * 129];
        let salt = vec![0u8; 32];
        let level = hash_level(&data, &salt);
        assert_eq!(level.len(), BLOCK_SIZE * 2);
    }
}
