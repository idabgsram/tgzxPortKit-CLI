//! Shared primitives used while executing InstallOperations on a target
//! partition image.
//!
//! An operation's output always targets one or more **extents** —
//! contiguous block ranges in the destination. Every op boils down to
//! "produce N bytes of output, write to these extents, optionally verify
//! the SHA-256 matches what the manifest promised".
//!
//! This module gives the reader three primitives:
//!   1. [`iter_extents_mut`]   — iterate destination slices for an op
//!   2. decompression helpers — raw / bz2 / xz / brotli → bytes
//!   3. [`verify_sha256`]      — check `data_sha256_hash` against the blob

use std::io::Read;

use sha2::{Digest, Sha256};

use super::proto::Extent;
use super::{PayloadError, PayloadResult};

/// Number of bytes in one filesystem block on A/B OTAs. Always 4 KiB
/// upstream; we still read `block_size` from the manifest so a future
/// ROM bumping this doesn't surprise us.
pub const DEFAULT_BLOCK_SIZE: u32 = 4096;

/// Walk every (start_byte, length) slot defined by `extents`. Panics on
/// arithmetic overflow because block counts should always fit in u64 for
/// realistic partitions (< 16 EiB).
pub fn extent_slots(extents: &[Extent], block_size: u32) -> Vec<(u64, u64)> {
    extents
        .iter()
        .map(|e| {
            let start = e.start_block.unwrap_or_default() * block_size as u64;
            let len = e.num_blocks.unwrap_or_default() * block_size as u64;
            (start, len)
        })
        .collect()
}

/// Total length (in bytes) spanned by a set of extents.
pub fn extents_byte_length(extents: &[Extent], block_size: u32) -> u64 {
    extents
        .iter()
        .map(|e| e.num_blocks.unwrap_or_default() * block_size as u64)
        .sum()
}

/// Write `data` into a destination buffer by distributing the stream
/// across `dst_extents` in order. The caller keeps `dst` pre-sized to
/// the full partition image length; we just poke bytes into the right
/// offsets.
pub fn scatter_to_extents(
    dst: &mut [u8],
    data: &[u8],
    dst_extents: &[Extent],
    block_size: u32,
) -> PayloadResult<()> {
    let slots = extent_slots(dst_extents, block_size);
    let total_len: u64 = slots.iter().map(|(_, l)| *l).sum();

    // Full-image ops may specify one extent that covers the entire
    // destination; in that case src data == full length. Delta ops may
    // write *less* than the extent total because the op body is the
    // literal bytes to write at the head of the extent.
    let copy_len = data.len().min(total_len as usize);
    let mut consumed = 0usize;

    for (start, len) in slots {
        if consumed >= copy_len {
            break;
        }
        let take = (copy_len - consumed).min(len as usize);
        let dst_len = dst.len();
        let end = start as usize + take;
        let dst_slice = dst.get_mut(start as usize..end).ok_or_else(|| {
            PayloadError::Unsupported(format!(
                "extent out of bounds: start={start} len={take} dst_len={dst_len}"
            ))
        })?;
        dst_slice.copy_from_slice(&data[consumed..consumed + take]);
        consumed += take;
    }
    Ok(())
}

/// Decompress `body` according to the install-op type. Returns the raw
/// target bytes ready to hand to [`scatter_to_extents`]. `expected_len`
/// is used purely as an upper bound for allocation when we know the
/// final size in advance (from dst_length).
pub fn decompress_op_body(
    op_type: super::proto::OpType,
    body: &[u8],
    expected_len: u64,
) -> PayloadResult<Vec<u8>> {
    use super::proto::OpType;

    match op_type {
        OpType::Replace => Ok(body.to_vec()),
        OpType::Zero | OpType::Discard => Ok(vec![0u8; expected_len as usize]),
        OpType::ReplaceBz => {
            let mut out = Vec::with_capacity(expected_len as usize);
            let mut reader = bzip2_rs::DecoderReader::new(body);
            reader
                .read_to_end(&mut out)
                .map_err(|e| PayloadError::Unsupported(format!("BZ2 decode: {e}")))?;
            Ok(out)
        }
        OpType::ReplaceXz => {
            // lzma-rust2 handles the full XZ container including filter
            // chains like BCJ-ARM + LZMA2, which AOSP's update_engine
            // uses to squeeze ARM binary partitions.
            let mut out = Vec::with_capacity(expected_len as usize);
            let mut reader = lzma_rust2::XzReader::new(std::io::Cursor::new(body), true);
            std::io::Read::read_to_end(&mut reader, &mut out)
                .map_err(|e| PayloadError::Unsupported(format!("XZ decode: {e}")))?;
            Ok(out)
        }
        // Delta operations need the source partition to resolve. The
        // reader handles them itself in `apply_delta_op`; this helper
        // is only called for full-payload ops.
        OpType::SourceCopy
        | OpType::SourceBsdiff
        | OpType::BrotliBsdiff
        | OpType::Puffdiff
        | OpType::Zucchini
        | OpType::Lz4diffBsdiff
        | OpType::Lz4diffPuffdiff => Err(PayloadError::Unsupported(format!(
            "delta op {op_type:?} requires source image — use apply_delta_op instead"
        ))),
        OpType::Move | OpType::Bsdiff => Err(PayloadError::Unsupported(format!(
            "deprecated op {op_type:?} not supported"
        ))),
    }
}

/// SHA-256 check for `data_sha256_hash`. Empty expected → skip (the
/// manifest may omit hashes on old payloads).
pub fn verify_sha256(
    data: &[u8],
    expected: &[u8],
    partition: &str,
    op_index: usize,
) -> PayloadResult<()> {
    if expected.is_empty() {
        return Ok(());
    }
    let got = Sha256::digest(data);
    if got.as_slice() != expected {
        return Err(PayloadError::HashMismatch {
            partition: partition.to_string(),
            op_index,
            expected: hex_lower(expected),
            got: hex_lower(&got),
        });
    }
    Ok(())
}

fn hex_lower(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        s.push_str(&format!("{byte:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::proto::Extent;

    fn ext(start: u64, len: u64) -> Extent {
        Extent {
            start_block: Some(start),
            num_blocks: Some(len),
        }
    }

    #[test]
    fn scatters_single_extent() {
        let mut dst = vec![0u8; 4096 * 4];
        let data = vec![0x5A; 4096 * 2];
        scatter_to_extents(&mut dst, &data, &[ext(1, 2)], 4096).unwrap();
        assert!(dst[0..4096].iter().all(|&b| b == 0));
        assert!(dst[4096..4096 * 3].iter().all(|&b| b == 0x5A));
        assert!(dst[4096 * 3..].iter().all(|&b| b == 0));
    }

    #[test]
    fn scatters_split_extents() {
        let mut dst = vec![0u8; 4096 * 4];
        let data = vec![0xCC; 4096 * 2];
        scatter_to_extents(&mut dst, &data, &[ext(0, 1), ext(2, 1)], 4096).unwrap();
        assert!(dst[0..4096].iter().all(|&b| b == 0xCC));
        assert!(dst[4096..8192].iter().all(|&b| b == 0));
        assert!(dst[8192..12288].iter().all(|&b| b == 0xCC));
    }

    #[test]
    fn verify_sha256_catches_corruption() {
        let data = b"hello world";
        let bad = vec![0u8; 32];
        let err = verify_sha256(data, &bad, "system", 3).unwrap_err();
        assert!(matches!(err, PayloadError::HashMismatch { .. }));
    }
}
