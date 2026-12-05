use std::path::Path;
use crate::error::{FsError, FsResult};

/// Android sparse image magic number (little-endian)
pub const SPARSE_MAGIC: u32 = 0xED26FF3A;

/// Check if a byte slice starts with the Android sparse image magic
pub fn is_sparse_image(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    magic == SPARSE_MAGIC
}

/// Convert an Android sparse image file to a raw image file.
///
/// Reads the sparse image at `input_path` and writes the decoded raw image
/// to `output_path`. Uses the `android-sparse` crate's `Reader` + `Decoder`.
pub fn unsparse(input_path: &Path, output_path: &Path) -> FsResult<()> {
    unsparse_with_progress(input_path, output_path, |_, _| {})
}

/// Same as [`unsparse`] but reports incremental progress.
///
/// `on_progress(bytes_done, total_bytes)` is invoked roughly once per
/// 4 MiB of decoded output. `total_bytes` is the raw output size
/// derived from the sparse header (`total_blocks * block_size`); for
/// some malformed inputs this may be 0, in which case progress
/// reporting is skipped.
pub fn unsparse_with_progress(
    input_path: &Path,
    output_path: &Path,
    mut on_progress: impl FnMut(u64, u64),
) -> FsResult<()> {
    use android_sparse::{Block, Reader, Decoder};

    // Reader doesn't expose header fields, so probe them manually
    // before handing the file off. Sparse header layout (28 bytes,
    // little-endian): magic(4) | major(2) | minor(2) | file_hdr(2)
    // | chunk_hdr(2) | block_size(4) | total_blocks(4) | …
    let (block_size, total_blocks) = {
        use std::io::Read as _;
        let mut hdr = [0u8; 28];
        let mut probe = std::fs::File::open(input_path).map_err(FsError::Io)?;
        let n = probe.read(&mut hdr).map_err(FsError::Io)?;
        if n < 28 {
            (0u64, 0u64)
        } else {
            let bs = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as u64;
            let tb = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as u64;
            (bs, tb)
        }
    };
    let total_bytes = block_size.saturating_mul(total_blocks);

    let input = std::fs::File::open(input_path).map_err(FsError::Io)?;
    let output = std::fs::File::create(output_path).map_err(FsError::Io)?;

    let reader = Reader::new(input).map_err(|e| {
        FsError::InvalidFormat(format!("Failed to parse sparse image: {}", e))
    })?;

    let mut decoder = Decoder::new(output).map_err(|e| {
        FsError::InvalidFormat(format!("Failed to create raw image decoder: {}", e))
    })?;

    let mut bytes_done: u64 = 0;
    // Report at most ~once per 4 MiB so progress callbacks stay cheap
    // on multi-GiB super images.
    const TICK_BYTES: u64 = 4 * 1024 * 1024;
    let mut last_tick: u64 = 0;
    on_progress(0, total_bytes);

    for block_result in reader {
        let block = block_result.map_err(|e| {
            FsError::InvalidFormat(format!("Error reading sparse block: {}", e))
        })?;
        let block_blocks: u64 = match &block {
            Block::Raw(_) => 1,
            Block::Fill(_) => 1,
            Block::Skip => 1,
            Block::Crc32(_) => 0,
        };
        decoder.write_block(&block).map_err(|e| {
            FsError::InvalidFormat(format!("Error writing raw block: {}", e))
        })?;
        bytes_done = bytes_done.saturating_add(block_blocks * block_size);
        if total_bytes > 0 && bytes_done.saturating_sub(last_tick) >= TICK_BYTES {
            last_tick = bytes_done;
            on_progress(bytes_done.min(total_bytes), total_bytes);
        }
    }

    decoder.close().map_err(|e| {
        FsError::InvalidFormat(format!("Failed to finalize raw image: {}", e))
    })?;
    on_progress(total_bytes, total_bytes);

    Ok(())
}

/// Merge multiple Android-sparse "chunk" files (e.g.
/// `super.img_sparsechunk.0`, `.1`, …) into a single raw image at
/// `output_path`. Each chunk is itself a valid sparse image whose
/// `total_blocks` field describes the FULL output (super.img),
/// using DONT_CARE blocks to skip the regions another chunk
/// covers — this is the MediaTek / Motorola / Realme split-super
/// distribution format. Reading order matters: pass chunks in
/// `0..N` order.
///
/// Output file is created/truncated, sized to `total_blocks *
/// block_size` from the first chunk's header, then each chunk's
/// non-DONT_CARE blocks are written at their absolute offsets.
pub fn merge_sparse_chunks(
    chunks: &[std::path::PathBuf],
    output_path: &Path,
    mut on_progress: impl FnMut(usize, usize),
) -> FsResult<()> {
    use android_sparse::{Block, Reader};
    use std::fs::OpenOptions;
    use std::io::{Read, Seek, SeekFrom, Write};

    if chunks.is_empty() {
        return Err(FsError::InvalidFormat(
            "merge_sparse_chunks: no chunks supplied".into(),
        ));
    }

    // Peek the first chunk's file header to learn total_blocks +
    // block_size. We trust every chunk in the set to share these
    // values — that's the invariant the splitting tool maintains.
    let (block_size, total_blocks) = {
        let mut f = std::fs::File::open(&chunks[0]).map_err(FsError::Io)?;
        let mut hdr = [0u8; 28];
        f.read_exact(&mut hdr).map_err(FsError::Io)?;
        let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        if magic != SPARSE_MAGIC {
            return Err(FsError::InvalidFormat(format!(
                "first chunk {} is not a sparse image",
                chunks[0].display()
            )));
        }
        let blk_sz = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as u64;
        let total = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as u64;
        (blk_sz, total)
    };
    let total_bytes = total_blocks
        .checked_mul(block_size)
        .ok_or_else(|| FsError::InvalidFormat("super size overflow".into()))?;

    let mut out = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(output_path)
        .map_err(FsError::Io)?;
    out.set_len(total_bytes).map_err(FsError::Io)?;

    let total_chunks = chunks.len();
    on_progress(0, total_chunks);
    for (idx, chunk_path) in chunks.iter().enumerate() {
        let f = std::fs::File::open(chunk_path).map_err(FsError::Io)?;
        let reader = Reader::new(f).map_err(|e| {
            FsError::InvalidFormat(format!(
                "parse {}: {}",
                chunk_path.display(),
                e
            ))
        })?;
        let mut block_idx: u64 = 0;
        for block_result in reader {
            let block = block_result.map_err(|e| {
                FsError::InvalidFormat(format!(
                    "read block ({}): {}",
                    chunk_path.display(),
                    e
                ))
            })?;
            match block {
                Block::Raw(buf) => {
                    let off = block_idx * block_size;
                    out.seek(SeekFrom::Start(off)).map_err(FsError::Io)?;
                    out.write_all(&*buf).map_err(FsError::Io)?;
                    block_idx += 1;
                }
                Block::Fill(value) => {
                    let off = block_idx * block_size;
                    out.seek(SeekFrom::Start(off)).map_err(FsError::Io)?;
                    let count = (block_size as usize) / 4;
                    for _ in 0..count {
                        out.write_all(&value).map_err(FsError::Io)?;
                    }
                    block_idx += 1;
                }
                Block::Skip => {
                    // DONT_CARE — another chunk owns this region.
                    block_idx += 1;
                }
                Block::Crc32(_) => {
                    // Doesn't represent a data block, don't advance.
                }
            }
        }
        on_progress(idx + 1, total_chunks);
    }
    out.flush().map_err(FsError::Io)?;
    Ok(())
}

/// Convert an in-memory Android sparse image to raw bytes.
///
/// Accepts the complete sparse image bytes and returns the decoded raw image.
/// Uses a temporary file because the `android-sparse` Decoder requires `Write + Seek`.
pub fn unsparse_to_vec(sparse_data: &[u8]) -> FsResult<Vec<u8>> {
    let base = std::env::temp_dir();
    let tmp = base.join(format!(
        "unsparse_tmp_{}.img",
        std::process::id()
    ));
    let sparse_tmp = base.join(format!(
        "unsparse_src_{}.img",
        std::process::id()
    ));
    std::fs::write(&sparse_tmp, sparse_data).map_err(FsError::Io)?;
    unsparse(&sparse_tmp, &tmp)?;
    let result = std::fs::read(&tmp).map_err(FsError::Io)?;
    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_file(&sparse_tmp);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sparse_magic_detected() {
        let data = [0x3A, 0xFF, 0x26, 0xED, 0x00, 0x00]; // sparse magic LE
        assert!(is_sparse_image(&data));
    }

    #[test]
    fn test_ext4_not_sparse() {
        // ext4 superblock starts at offset 1024, first bytes are typically zeros
        let data = [0x00; 1028];
        assert!(!is_sparse_image(&data));
    }

    #[test]
    fn test_too_short() {
        assert!(!is_sparse_image(&[0x3A, 0xFF]));
        assert!(!is_sparse_image(&[]));
    }

    /// Build a minimal valid Android sparse image in memory:
    ///   - File header (28 bytes)
    ///   - One RAW chunk containing one block of 4096 bytes
    /// Returns (sparse_bytes, expected_raw_bytes).
    fn make_minimal_sparse_image() -> (Vec<u8>, Vec<u8>) {
        const BLOCK_SIZE: u32 = 4096;
        const TOTAL_BLOCKS: u32 = 1;
        const TOTAL_CHUNKS: u32 = 1;

        // Raw payload: 4096 bytes of 0xAB
        let raw_block: Vec<u8> = vec![0xABu8; BLOCK_SIZE as usize];

        let mut sparse = Vec::new();

        // File header (28 bytes)
        sparse.extend_from_slice(&SPARSE_MAGIC.to_le_bytes());    // magic
        sparse.extend_from_slice(&1u16.to_le_bytes());             // major_version=1
        sparse.extend_from_slice(&0u16.to_le_bytes());             // minor_version=0
        sparse.extend_from_slice(&28u16.to_le_bytes());            // file_hdr_sz=28
        sparse.extend_from_slice(&12u16.to_le_bytes());            // chunk_hdr_sz=12
        sparse.extend_from_slice(&BLOCK_SIZE.to_le_bytes());       // blk_sz=4096
        sparse.extend_from_slice(&TOTAL_BLOCKS.to_le_bytes());     // total_blks
        sparse.extend_from_slice(&TOTAL_CHUNKS.to_le_bytes());     // total_chunks
        sparse.extend_from_slice(&0u32.to_le_bytes());             // image_checksum=0

        // Chunk header for RAW chunk (12 bytes)
        // type=0xCAC1, reserved=0, chunk_sz=1 block, total_sz=12+4096=4108
        sparse.extend_from_slice(&0xCAC1u16.to_le_bytes());        // chunk_type=RAW
        sparse.extend_from_slice(&0u16.to_le_bytes());             // reserved
        sparse.extend_from_slice(&1u32.to_le_bytes());             // chunk_sz=1 block
        sparse.extend_from_slice(&(12u32 + BLOCK_SIZE).to_le_bytes()); // total_sz

        // Raw data
        sparse.extend_from_slice(&raw_block);

        (sparse, raw_block)
    }

    #[test]
    fn test_unsparse_roundtrip() {
        let (sparse_bytes, expected_raw) = make_minimal_sparse_image();

        let tmp_dir = std::env::temp_dir();
        let sparse_path = tmp_dir.join("test_sparse_input.img");
        let raw_path = tmp_dir.join("test_sparse_output.img");

        std::fs::write(&sparse_path, &sparse_bytes).expect("write sparse input");

        unsparse(&sparse_path, &raw_path).expect("unsparse should succeed");

        let raw_bytes = std::fs::read(&raw_path).expect("read raw output");

        // Clean up
        let _ = std::fs::remove_file(&sparse_path);
        let _ = std::fs::remove_file(&raw_path);

        assert_eq!(raw_bytes, expected_raw, "raw output should match expected data");
    }
}
pub use crate::simg::img2simg;
