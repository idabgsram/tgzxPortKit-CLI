use crate::error::FsResult;
use super::types::*;

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub nid: u64,
    pub name: String,
    pub file_type: u8,
}

/// Parse EROFS directory entries from raw directory data.
///
/// EROFS directories are stored in 4096-byte (block_size) chunks. Each chunk has:
/// - Packed dirent headers (12 bytes each) at the front
/// - Names concatenated after all headers
/// - The first dirent's `nameoff` tells you how many headers there are:
///   `num_dirents = nameoff / EROFS_DIRENT_SIZE`
/// - Name for dirent[i] is from `dirents[i].nameoff` to `dirents[i+1].nameoff`
///   (or to end-of-valid-data for the last entry in a block)
///
/// For multi-block directories, each block is processed independently.
/// The tail block may be smaller (size % block_size bytes).
pub fn parse_dir_entries(data: &[u8], block_size: u32, file_size: u64) -> FsResult<Vec<DirEntry>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }

    let mut entries = Vec::new();
    let block_size = block_size as usize;
    let total_size = data.len().min(file_size as usize);

    let mut block_start = 0;
    while block_start < total_size {
        let block_end = (block_start + block_size).min(total_size);
        let block = &data[block_start..block_end];

        parse_block(block, &mut entries)?;
        block_start += block_size;
    }

    Ok(entries)
}

fn parse_block(block: &[u8], entries: &mut Vec<DirEntry>) -> FsResult<()> {
    if block.len() < EROFS_DIRENT_SIZE {
        return Ok(());
    }

    // First dirent's nameoff tells us where names begin = how many headers.
    // Dirent layout: nid(8 bytes) + nameoff(2 bytes) + file_type(1 byte) + reserved(1 byte) = 12 bytes
    // nameoff is at byte offset 8 within each dirent header.
    let first_nameoff = le_u16(block, 8) as usize;

    if first_nameoff == 0 || first_nameoff % EROFS_DIRENT_SIZE != 0 {
        // Corrupted or empty block
        return Ok(());
    }

    let num_dirents = first_nameoff / EROFS_DIRENT_SIZE;
    if num_dirents * EROFS_DIRENT_SIZE > block.len() {
        return Ok(());
    }

    // Collect all dirent headers
    let mut headers: Vec<(u64, u16, u8)> = Vec::with_capacity(num_dirents);
    for i in 0..num_dirents {
        let base = i * EROFS_DIRENT_SIZE;
        if base + EROFS_DIRENT_SIZE > block.len() {
            break;
        }
        let nid = le_u64(block, base);       // nid at offset 0
        let nameoff = le_u16(block, base + 8); // nameoff at offset 8
        let file_type = block[base + 10];       // file_type at offset 10
        headers.push((nid, nameoff, file_type));
    }

    // Parse names
    for (i, &(nid, nameoff, file_type)) in headers.iter().enumerate() {
        let name_start = nameoff as usize;
        let name_end = if i + 1 < headers.len() {
            headers[i + 1].1 as usize
        } else {
            // Last entry: name goes to end of block (trim nulls)
            block.len()
        };

        if name_start >= block.len() || name_end > block.len() || name_start > name_end {
            continue;
        }

        let name_bytes = &block[name_start..name_end];
        // Trim trailing nulls and whitespace
        let name_len = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_bytes.len());
        if name_len == 0 {
            continue;
        }
        let name = String::from_utf8_lossy(&name_bytes[..name_len]).into_owned();

        // Skip . and ..
        if name == "." || name == ".." {
            continue;
        }

        entries.push(DirEntry { nid, name, file_type });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal EROFS directory block with given entries
    fn build_dir_block(entries: &[(&str, u64, u8)]) -> Vec<u8> {
        let num = entries.len();
        let headers_size = num * EROFS_DIRENT_SIZE;

        // Calculate nameoff for each entry
        let mut nameoffs: Vec<u16> = Vec::new();
        let mut cur = headers_size as u16;
        for (name, _, _) in entries {
            nameoffs.push(cur);
            cur += name.len() as u16;
        }

        let total = cur as usize;
        let mut block = vec![0u8; total];

        // Write headers
        for (i, ((_name, nid, ft), nameoff)) in entries.iter().zip(&nameoffs).enumerate() {
            let base = i * EROFS_DIRENT_SIZE;
            block[base..base+8].copy_from_slice(&nid.to_le_bytes());
            block[base+8..base+10].copy_from_slice(&nameoff.to_le_bytes());
            block[base+10] = *ft;
        }

        // Write names
        let mut off = headers_size;
        for (name, _, _) in entries {
            let b = name.as_bytes();
            block[off..off+b.len()].copy_from_slice(b);
            off += b.len();
        }

        block
    }

    #[test]
    fn test_parse_basic_dir() {
        let entries_data = [
            (".", 49u64, EROFS_FT_DIR),
            ("..", 49u64, EROFS_FT_DIR),
            ("bin", 100u64, EROFS_FT_DIR),
            ("etc", 200u64, EROFS_FT_DIR),
            ("build.prop", 300u64, EROFS_FT_REG_FILE),
        ];
        let block = build_dir_block(&entries_data);
        let size = block.len() as u64;
        let entries = parse_dir_entries(&block, 4096, size).unwrap();

        // . and .. filtered
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].name, "bin");
        assert_eq!(entries[0].nid, 100);
        assert_eq!(entries[0].file_type, EROFS_FT_DIR);
        assert_eq!(entries[1].name, "etc");
        assert_eq!(entries[2].name, "build.prop");
        assert_eq!(entries[2].file_type, EROFS_FT_REG_FILE);
    }

    #[test]
    fn test_empty_block() {
        let result = parse_dir_entries(&[], 4096, 0).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_multiblock_dir() {
        let block1_entries = [
            (".", 49u64, EROFS_FT_DIR),
            ("bin", 100u64, EROFS_FT_DIR),
        ];
        let block2_entries = [
            ("etc", 200u64, EROFS_FT_DIR),
            ("lib", 300u64, EROFS_FT_DIR),
        ];

        let mut block1 = build_dir_block(&block1_entries);
        let block2 = build_dir_block(&block2_entries);

        // Pad block1 to block_size
        block1.resize(4096, 0);
        let mut data = block1;
        data.extend_from_slice(&block2);
        let size = data.len() as u64;

        let entries = parse_dir_entries(&data, 4096, size).unwrap();
        // Should have bin (from block1, "." filtered) + etc + lib from block2
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"bin"));
        assert!(names.contains(&"etc"));
        assert!(names.contains(&"lib"));
    }
}
