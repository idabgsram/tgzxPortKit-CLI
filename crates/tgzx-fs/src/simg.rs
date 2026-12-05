/// Android sparse image creation (img2simg).
///
/// The `android-sparse` crate provides only a reader/decoder (simg2img).  This
/// module implements the writer side: raw image → sparse image.
///
/// ## Sparse file format
///
/// ### File header (28 bytes)
/// ```text
/// magic          u32  0xED26FF3A
/// major_version  u16  1
/// minor_version  u16  0
/// file_hdr_sz    u16  28
/// chunk_hdr_sz   u16  12
/// blk_sz         u32  block size in bytes (typically 4096)
/// total_blks     u32  total output blocks
/// total_chunks   u32  number of chunk records
/// image_checksum u32  0 (ignored)
/// ```
///
/// ### Chunk header (12 bytes)
/// ```text
/// chunk_type  u16  RAW=0xCAC1, FILL=0xCAC2, DONT_CARE=0xCAC3, CRC32=0xCAC4
/// reserved    u16  0
/// chunk_sz    u32  output blocks this chunk covers
/// total_sz    u32  chunk header size + data size
/// ```
///
/// ### Chunk data
/// - RAW:       chunk_sz * blk_sz bytes of literal data
/// - FILL:      4 bytes — the fill value (32-bit little-endian)
/// - DONT_CARE: no data
/// - CRC32:     4 bytes
///
/// ## Strategy
/// Scan the input in `block_size` chunks.  Group runs of blocks into:
/// - All-zero blocks  → DONT_CARE chunk
/// - Same 4-byte value → FILL chunk  (if block size is a multiple of 4 and all
///   4-byte words in the block are identical)
/// - Everything else  → accumulated into a RAW chunk
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use crate::error::{FsError, FsResult};

/// Sparse image magic (little-endian in the file)
/// Convert a raw image file to an Android sparse image.
///
/// `block_size` must be a multiple of 4 and is typically 4096.
pub fn img2simg(raw_input: &Path, sparse_output: &Path, block_size: u32) -> FsResult<()> {
    if block_size == 0 || block_size % 4 != 0 {
        return Err(FsError::InvalidFormat(format!(
            "block_size must be a non-zero multiple of 4, got {}",
            block_size
        )));
    }

    let mut src = std::fs::File::open(raw_input).map_err(FsError::Io)?;
    let file_size = src.seek(SeekFrom::End(0)).map_err(FsError::Io)?;
    src.seek(SeekFrom::Start(0)).map_err(FsError::Io)?;

    let bs = block_size as usize;
    let total_blocks = file_size.div_ceil(block_size as u64);
    if total_blocks > u32::MAX as u64 {
        return Err(FsError::InvalidFormat("image too large for a sparse file".into()));
    }
    let out = std::io::BufWriter::with_capacity(4 << 20, std::fs::File::create(sparse_output)?);
    let mut sp = crate::sparse::SparseWriter::new(out, block_size, total_blocks as u32)?;

    // Stream 4 MiB at a time; zero blocks become DONT_CARE, uniform blocks FILL.
    let mut buf = vec![0u8; (4 << 20) / bs * bs];
    let mut left = file_size;
    while left > 0 {
        let n = (left as usize).min(buf.len());
        src.read_exact(&mut buf[..n]).map_err(FsError::Io)?;
        let padded = n.div_ceil(bs) * bs;
        buf[n..padded].fill(0);
        for b in buf[..padded].chunks(bs) {
            sp.block(b, true)?;
        }
        left -= n as u64;
    }
    sp.finish(total_blocks as u32)
}

// ─── Tests ──────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sparse::unsparse;

    /// Build a raw test image with a mix of zero, fill, and raw blocks.
    fn make_mixed_raw_image(block_size: usize) -> Vec<u8> {
        let num_blocks = 8;
        let mut img = vec![0u8; block_size * num_blocks];

        // Block 0: all zeros → DONT_CARE
        // Block 1: fill 0xAB → FILL
        img[block_size..2 * block_size].fill(0xAB);
        // Block 2: all zeros → DONT_CARE
        // Block 3: fill 0xCD
        img[3 * block_size..4 * block_size].fill(0xCD);
        // Block 4: random-ish data → RAW
        for i in 0..block_size {
            img[4 * block_size + i] = (i * 7 + 13) as u8;
        }
        // Block 5: another random RAW block (different from block 4 → new chunk)
        for i in 0..block_size {
            img[5 * block_size + i] = (i * 3 + 7) as u8;
        }
        // Block 6: zeros → DONT_CARE
        // Block 7: fill 0xFF
        img[7 * block_size..8 * block_size].fill(0xFF);

        img
    }

    #[test]
    fn test_img2simg_roundtrip() {
        let tmp = std::env::temp_dir();
        let raw_path = tmp.join("simg_test_raw.img");
        let sparse_path = tmp.join("simg_test_sparse.img");
        let recovered_path = tmp.join("simg_test_recovered.img");

        let block_size: usize = 4096;
        let original = make_mixed_raw_image(block_size);
        std::fs::write(&raw_path, &original).unwrap();

        // img2simg
        img2simg(&raw_path, &sparse_path, block_size as u32).expect("img2simg should succeed");

        // Verify sparse magic
        let sparse_bytes = std::fs::read(&sparse_path).unwrap();
        assert!(sparse_bytes.len() >= 4);
        let magic = u32::from_le_bytes(sparse_bytes[0..4].try_into().unwrap());
        assert_eq!(magic, crate::sparse::SPARSE_MAGIC, "sparse file should have correct magic");

        // simg2img (unsparse) using existing crate
        unsparse(&sparse_path, &recovered_path).expect("unsparse should succeed");

        let recovered = std::fs::read(&recovered_path).unwrap();
        let min_len = original.len().min(recovered.len());
        assert_eq!(
            &original[..min_len],
            &recovered[..min_len],
            "recovered image should match original"
        );
        if recovered.len() > original.len() {
            assert!(
                recovered[original.len()..].iter().all(|&b| b == 0),
                "extra bytes must be zero"
            );
        }

        let _ = std::fs::remove_file(&raw_path);
        let _ = std::fs::remove_file(&sparse_path);
        let _ = std::fs::remove_file(&recovered_path);
    }

    #[test]
    fn test_sparse_is_smaller_than_raw_for_zero_heavy_image() {
        let tmp = std::env::temp_dir();
        let raw_path = tmp.join("simg_zero_heavy_raw.img");
        let sparse_path = tmp.join("simg_zero_heavy_sparse.img");

        // 16 blocks of zeros — sparse should be much smaller
        let raw: Vec<u8> = vec![0u8; 4096 * 16];
        std::fs::write(&raw_path, &raw).unwrap();

        img2simg(&raw_path, &sparse_path, 4096).unwrap();

        let sparse_len = std::fs::metadata(&sparse_path).unwrap().len();
        let raw_len = raw.len() as u64;
        assert!(
            sparse_len < raw_len,
            "sparse image ({}) should be smaller than raw ({})",
            sparse_len,
            raw_len
        );

        let _ = std::fs::remove_file(&raw_path);
        let _ = std::fs::remove_file(&sparse_path);
    }

    #[test]
    fn test_invalid_block_size_rejected() {
        let tmp = std::env::temp_dir();
        let raw_path = tmp.join("simg_invalid_bs.img");
        let sparse_path = tmp.join("simg_invalid_bs_out.img");
        std::fs::write(&raw_path, b"data").unwrap();

        assert!(img2simg(&raw_path, &sparse_path, 0).is_err(), "block_size=0 should error");
        assert!(img2simg(&raw_path, &sparse_path, 3).is_err(), "block_size=3 (not mult of 4) should error");

        let _ = std::fs::remove_file(&raw_path);
    }
}
