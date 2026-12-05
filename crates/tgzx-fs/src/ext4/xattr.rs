use super::types::*;
use super::superblock::Superblock;
use super::inode::Inode;
use std::collections::HashMap;

/// Fully qualified xattr name → value
pub type XattrMap = HashMap<String, Vec<u8>>;

/// Name index → namespace prefix
fn index_prefix(idx: u8) -> &'static str {
    match idx {
        XATTR_INDEX_USER => "user.",
        XATTR_INDEX_SYSTEM => "system.",
        XATTR_INDEX_TRUSTED => "trusted.",
        XATTR_INDEX_SECURITY => "security.",
        _ => "",
    }
}

/// Parse xattr entries from a data slice (entries followed by values at end)
fn parse_entries(data: &[u8], value_base: &[u8]) -> XattrMap {
    let mut map = XattrMap::new();
    let mut offset = 0;

    loop {
        if offset + 16 > data.len() {
            break;
        }

        let name_len = data[offset] as usize;
        let name_index = data[offset + 1];
        let value_offs = le_u16(&data[offset..], 2) as usize;
        let value_size = le_u32(&data[offset..], 8) as usize;

        // End marker: all zeros
        if name_len == 0 && name_index == 0 && value_offs == 0 && value_size == 0 {
            break;
        }

        if offset + 16 + name_len > data.len() {
            break;
        }

        let name_raw = &data[offset + 16..offset + 16 + name_len];
        let full_name = format!("{}{}", index_prefix(name_index), String::from_utf8_lossy(name_raw));

        // Read value
        if value_size > 0 && value_offs + value_size <= value_base.len() {
            let value = value_base[value_offs..value_offs + value_size].to_vec();
            map.insert(full_name, value);
        } else if value_size == 0 {
            map.insert(full_name, Vec::new());
        }

        // Next entry: 16 + name_len, rounded up to 4-byte boundary
        let entry_size = (16 + name_len + 3) & !3;
        offset += entry_size;
    }

    map
}

/// Read xattrs for an inode (inline + external block)
pub fn read_xattrs(image: &[u8], inode: &Inode, sb: &Superblock, inode_offset: usize) -> XattrMap {
    let mut map = XattrMap::new();

    // 1. Read inline xattrs (in inode body after extra fields)
    if sb.inode_size > 128 && inode.extra_isize > 0 {
        let inline_start = inode_offset + 128 + inode.extra_isize as usize;
        let inline_end = inode_offset + sb.inode_size as usize;

        if inline_start + 4 <= inline_end && inline_start + 4 <= image.len() {
            let header_magic = le_u32(image, inline_start);
            if header_magic == XATTR_MAGIC {
                let entries_start = inline_start + 4;
                let entries_data = &image[entries_start..inline_end.min(image.len())];
                // For inline xattrs, values are relative to the first entry
                let inline_map = parse_entries(entries_data, entries_data);
                map.extend(inline_map);
            }
        }
    }

    // 2. Read external xattr block
    if inode.file_acl > 0 {
        let block_offset = inode.file_acl as usize * sb.block_size as usize;
        let block_end = block_offset + sb.block_size as usize;

        if block_offset + 32 <= image.len() && block_end <= image.len() {
            let header_magic = le_u32(image, block_offset);
            if header_magic == XATTR_MAGIC {
                let entries_start = block_offset + 32;
                let block_data = &image[block_offset..block_end];
                let entries_data = &image[entries_start..block_end];
                // For external blocks, value offsets are relative to block start
                let ext_map = parse_entries(entries_data, block_data);
                map.extend(ext_map);
            }
        }
    }

    map
}

/// Get SELinux context string from xattr map
pub fn get_selinux_context(xattrs: &XattrMap) -> Option<String> {
    xattrs.get("security.selinux").map(|v| {
        // Remove trailing null byte if present
        let end = v.iter().position(|&b| b == 0).unwrap_or(v.len());
        String::from_utf8_lossy(&v[..end]).into_owned()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_security_selinux_entry() {
        // Build a fake inline xattr block
        let context = b"u:object_r:system_file:s0\0";
        let mut data = Vec::new();

        // Entry: name_index=6 (security), name="selinux", value at offset within entries area
        let _entry_size = 16 + 7; // 23, padded to 24
        let padded_entry = 24;
        let value_offset = padded_entry; // value starts right after entry

        data.resize(padded_entry + context.len(), 0);
        data[0] = 7; // name_len = 7
        data[1] = XATTR_INDEX_SECURITY; // name_index = 6
        data[2..4].copy_from_slice(&(value_offset as u16).to_le_bytes()); // value_offs
        data[8..12].copy_from_slice(&(context.len() as u32).to_le_bytes()); // value_size
        data[16..23].copy_from_slice(b"selinux");
        data[padded_entry..padded_entry + context.len()].copy_from_slice(context);

        let xattrs = parse_entries(&data, &data);
        let ctx = get_selinux_context(&xattrs);
        assert_eq!(ctx, Some("u:object_r:system_file:s0".to_string()));
    }

    #[test]
    fn test_empty_xattrs() {
        let data = [0u8; 16]; // all zeros = end marker
        let xattrs = parse_entries(&data, &data);
        assert!(xattrs.is_empty());
    }
}
