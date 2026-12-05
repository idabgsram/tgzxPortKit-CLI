use crate::error::FsResult;
use super::types::*;

#[derive(Debug, Clone)]
pub struct DirEntry {
    pub inode: u32,
    pub name: String,
    pub file_type: u8,
}

/// Parse directory entries from raw directory data blocks
pub fn parse_dir_entries(data: &[u8], block_size: u32) -> FsResult<Vec<DirEntry>> {
    let mut entries = Vec::new();
    let total_len = data.len();
    let mut offset = 0;

    while offset < total_len {
        if offset + 8 > total_len {
            break;
        }

        let inode = le_u32(data, offset);
        let rec_len = le_u16(data, offset + 4) as usize;
        let name_len = data[offset + 6] as usize;
        let file_type = data[offset + 7];

        // rec_len of 0 = infinite loop protection
        if rec_len == 0 {
            break;
        }

        // Bounds check
        if offset + rec_len > total_len || offset + 8 + name_len > total_len {
            break;
        }

        // Skip deleted entries (inode == 0) and self/parent refs
        if inode != 0 && name_len > 0 {
            let name = String::from_utf8_lossy(&data[offset + 8..offset + 8 + name_len]).into_owned();
            if name != "." && name != ".." {
                entries.push(DirEntry { inode, name, file_type });
            }
        }

        // Advance by rec_len (which includes padding)
        offset += rec_len;

        // If we've crossed a block boundary, align to next block
        // (htree directories can have fake entries spanning blocks)
        let _ = block_size; // used for potential alignment, not needed for linear dirs
    }

    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_dir_entry(inode: u32, name: &str, file_type: u8, rec_len: u16) -> Vec<u8> {
        let name_bytes = name.as_bytes();
        let mut entry = vec![0u8; rec_len as usize];
        entry[0..4].copy_from_slice(&inode.to_le_bytes());
        entry[4..6].copy_from_slice(&rec_len.to_le_bytes());
        entry[6] = name_bytes.len() as u8;
        entry[7] = file_type;
        entry[8..8 + name_bytes.len()].copy_from_slice(name_bytes);
        entry
    }

    #[test]
    fn test_parse_dir_entries() {
        let mut data = Vec::new();
        data.extend(make_dir_entry(2, ".", FT_DIR, 12));
        data.extend(make_dir_entry(2, "..", FT_DIR, 12));
        data.extend(make_dir_entry(11, "bin", FT_DIR, 12));
        data.extend(make_dir_entry(12, "etc", FT_DIR, 12));
        data.extend(make_dir_entry(13, "build.prop", FT_REG_FILE, 24));

        let entries = parse_dir_entries(&data, 4096).unwrap();
        // . and .. should be filtered out
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].name, "bin");
        assert_eq!(entries[0].file_type, FT_DIR);
        assert_eq!(entries[1].name, "etc");
        assert_eq!(entries[2].name, "build.prop");
        assert_eq!(entries[2].file_type, FT_REG_FILE);
    }

    #[test]
    fn test_skip_deleted() {
        let mut data = Vec::new();
        data.extend(make_dir_entry(0, "deleted", FT_REG_FILE, 20)); // inode=0 = deleted
        data.extend(make_dir_entry(11, "alive", FT_REG_FILE, 20));

        let entries = parse_dir_entries(&data, 4096).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "alive");
    }

    #[test]
    fn test_zero_rec_len_stops() {
        let mut data = make_dir_entry(11, "test", FT_REG_FILE, 12);
        // Append a zero rec_len entry
        data.extend(vec![0u8; 12]);
        let entries = parse_dir_entries(&data, 4096).unwrap();
        assert_eq!(entries.len(), 1);
    }
}
