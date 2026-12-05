use std::collections::HashMap;
use super::types::*;
use super::inode::Inode;
use super::superblock::Superblock;

/// Fully qualified xattr name → value
pub type XattrMap = HashMap<String, Vec<u8>>;

/// Map xattr name index to namespace prefix (same as ext4)
fn index_prefix(idx: u8) -> &'static str {
    match idx {
        XATTR_INDEX_USER => "user.",
        XATTR_INDEX_SYSTEM => "system.",
        XATTR_INDEX_TRUSTED => "trusted.",
        XATTR_INDEX_SECURITY => "security.",
        _ => "",
    }
}

/// Parse one xattr entry at the start of `data`.
///
/// Returns the 4-byte-aligned byte count consumed on success.
/// Returns `None` if the data is insufficient or the entry is an end marker.
fn parse_one_entry(data: &[u8], map: &mut XattrMap) -> Option<usize> {
    if data.len() < 4 {
        return None;
    }

    let e_name_len = data[0] as usize;
    let e_name_index = data[1];
    let e_value_size = le_u16(data, 2) as usize;

    // End marker: all-zero header
    if e_name_len == 0 && e_name_index == 0 && e_value_size == 0 {
        return None;
    }

    let entry_data_start = 4;
    let entry_data_end = entry_data_start + e_name_len + e_value_size;

    if entry_data_end > data.len() {
        return None;
    }

    let name_raw = &data[entry_data_start..entry_data_start + e_name_len];
    let value = data[entry_data_start + e_name_len..entry_data_end].to_vec();
    let full_name = format!(
        "{}{}",
        index_prefix(e_name_index),
        String::from_utf8_lossy(name_raw)
    );

    map.insert(full_name, value);

    // Advance past this entry, padded to 4-byte alignment
    let raw_size = 4 + e_name_len + e_value_size;
    let padded = (raw_size + 3) & !3;
    Some(padded)
}

/// Parse inline xattr entries from the ibody region following the inode on disk.
///
/// Structure after inode:
///   [erofs_xattr_ibody_header: 12 bytes]
///     h_reserved: u32
///     h_shared_count: u8
///     h_reserved2: [u8; 7]
///   [shared xattr IDs: h_shared_count * 4 bytes]
///   [inline xattr entries ...]
///
/// Each inline xattr entry:
///   e_name_len: u8
///   e_name_index: u8
///   e_value_size: u16 (le)
///   name[e_name_len]
///   value[e_value_size]
///   (each entry padded to 4-byte boundary)
pub fn read_xattrs(image: &[u8], inode: &Inode, sb: &Superblock) -> XattrMap {
    let mut map = XattrMap::new();

    if inode.i_xattr_icount == 0 {
        return map;
    }

    let inode_end = sb.inode_offset(inode.nid) + inode.inode_size();
    let ibody_size = inode.xattr_ibody_size();

    if ibody_size < EROFS_XATTR_IBODY_HEADER_SIZE {
        return map;
    }

    let ibody_start = inode_end;
    let ibody_end = ibody_start + ibody_size;

    if ibody_end > image.len() {
        return map;
    }

    let ibody = &image[ibody_start..ibody_end];

    // h_shared_count is at offset 4 within the ibody header
    let h_shared_count = ibody[4] as usize;

    // Inline entries start after header (12 bytes) + shared IDs (h_shared_count * 4 bytes)
    let inline_start = EROFS_XATTR_IBODY_HEADER_SIZE + h_shared_count * 4;

    if inline_start <= ibody.len() {
        let entries_data = &ibody[inline_start..];
        parse_inline_entries(entries_data, &mut map);
    }

    // Resolve shared xattr IDs
    // Each shared_id is an index into the shared xattr area.
    // If xattr_blkaddr != 0: shared area at xattr_blkaddr * block_size, indexed by shared_id * 4
    // If xattr_blkaddr == 0: shared xattrs stored in metadata area, indexed by shared_id * 4
    if h_shared_count > 0 {
        let shared_area_start = if sb.xattr_blkaddr != 0 {
            sb.xattr_blkaddr as usize * sb.block_size as usize
        } else {
            sb.meta_blkaddr as usize * sb.block_size as usize
        };

        for i in 0..h_shared_count {
            let id_offset = EROFS_XATTR_IBODY_HEADER_SIZE + i * 4;
            if id_offset + 4 > ibody.len() {
                break;
            }
            let shared_id = le_u32(ibody, id_offset) as usize;
            let entry_offset = shared_area_start + shared_id * 4;

            if entry_offset >= image.len() {
                continue;
            }
            parse_one_entry(&image[entry_offset..], &mut map);
        }
    }

    map
}

fn parse_inline_entries(data: &[u8], map: &mut XattrMap) {
    let mut offset = 0;
    while offset < data.len() {
        match parse_one_entry(&data[offset..], map) {
            Some(consumed) => offset += consumed,
            None => break,
        }
    }
}

/// Get SELinux context string from an xattr map
pub fn get_selinux_context(xattrs: &XattrMap) -> Option<String> {
    xattrs.get("security.selinux").map(|v| {
        let end = v.iter().position(|&b| b == 0).unwrap_or(v.len());
        String::from_utf8_lossy(&v[..end]).into_owned()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::types::{EROFS_SUPER_MAGIC, EROFS_SUPER_OFFSET, EROFS_INODE_COMPACT_SIZE,
                               EROFS_XATTR_IBODY_HEADER_SIZE, S_IFREG,
                               EROFS_I_DATALAYOUT_MASK, EROFS_I_DATALAYOUT_SHIFT,
                               EROFS_INODE_FLAT_PLAIN};
    use super::super::superblock::Superblock;
    use super::super::inode::Inode;

    fn make_image_with_inode_xattrs(context: &[u8]) -> Vec<u8> {
        // Image: superblock at 1024, inode at nid=26 (offset 832), xattrs after
        let mut image = vec![0u8; 65536];

        // Superblock
        let sb_off = EROFS_SUPER_OFFSET;
        image[sb_off..sb_off+4].copy_from_slice(&EROFS_SUPER_MAGIC.to_le_bytes());
        image[sb_off+12] = 12; // blkszbits=12
        image[sb_off+14..sb_off+16].copy_from_slice(&26u16.to_le_bytes()); // root_nid=26

        // Inode at offset 26*32=832 (meta_blkaddr=0)
        let ino_off = 26 * 32;
        // i_format: compact + FLAT_PLAIN
        let fmt: u16 = (EROFS_INODE_FLAT_PLAIN << EROFS_I_DATALAYOUT_SHIFT) & EROFS_I_DATALAYOUT_MASK;
        image[ino_off..ino_off+2].copy_from_slice(&fmt.to_le_bytes());
        // i_xattr_icount = 11 → ibody = 12 + 10*4 = 52 bytes
        // This leaves 52 - 12 - 0(shared) = 40 bytes for inline entries.
        // The selinux entry is 4+7+26=37 bytes, padded to 40 — exactly fits.
        image[ino_off+2..ino_off+4].copy_from_slice(&11u16.to_le_bytes());
        // i_mode = S_IFREG | 0o644
        image[ino_off+4..ino_off+6].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
        // i_nlink = 1
        image[ino_off+6..ino_off+8].copy_from_slice(&1u16.to_le_bytes());
        // i_size = 100
        image[ino_off+8..ino_off+12].copy_from_slice(&100u32.to_le_bytes());

        // Xattr ibody at ino_off + 32
        let xbody_off = ino_off + EROFS_INODE_COMPACT_SIZE;
        // ibody header: h_reserved(4) + h_shared_count(1) + h_reserved2(7) = 12 bytes
        // h_shared_count=0 (no shared xattrs)
        // header is all zeros

        // Inline xattr entry starts at xbody_off + 12
        let entry_off = xbody_off + EROFS_XATTR_IBODY_HEADER_SIZE;
        // e_name_len = 7 ("selinux")
        image[entry_off] = 7;
        // e_name_index = 6 (security)
        image[entry_off + 1] = XATTR_INDEX_SECURITY;
        // e_value_size
        let val_size = context.len() as u16;
        image[entry_off+2..entry_off+4].copy_from_slice(&val_size.to_le_bytes());
        // name
        image[entry_off+4..entry_off+11].copy_from_slice(b"selinux");
        // value
        let val_start = entry_off + 11;
        image[val_start..val_start + context.len()].copy_from_slice(context);

        image
    }

    #[test]
    fn test_read_selinux_xattr() {
        let context = b"u:object_r:vendor_file:s0\0";
        let image = make_image_with_inode_xattrs(context);

        let sb = Superblock::parse(&image).unwrap();
        let inode = Inode::parse(&image, 26, &sb).unwrap();
        assert_eq!(inode.i_xattr_icount, 11);
        assert_eq!(inode.xattr_ibody_size(), 52); // 12 + (11-1)*4

        let xattrs = read_xattrs(&image, &inode, &sb);
        let ctx = get_selinux_context(&xattrs);
        assert_eq!(ctx, Some("u:object_r:vendor_file:s0".into()));
    }

    #[test]
    fn test_no_xattrs() {
        let mut image = make_image_with_inode_xattrs(b"");
        // Set i_xattr_icount=0
        let ino_off = 26 * 32;
        image[ino_off+2..ino_off+4].copy_from_slice(&0u16.to_le_bytes());
        let sb = Superblock::parse(&image).unwrap();
        let inode = Inode::parse(&image, 26, &sb).unwrap();
        let xattrs = read_xattrs(&image, &inode, &sb);
        assert!(xattrs.is_empty());
    }

    /// Build an image where the SELinux context is stored as a shared xattr.
    ///
    /// Layout:
    ///   - Superblock at 1024 with xattr_blkaddr=2 (block_size=4096 → shared area at 8192)
    ///   - Inode at NID=26 (offset 832), i_xattr_icount=2
    ///     → ibody_size = 12 + (2-1)*4 = 16
    ///     → ibody header (12) + 1 shared ID (4) + 0 inline bytes
    ///   - shared ID = 0  → entry at shared_area_start + 0*4 = 8192
    ///   - Shared xattr entry at offset 8192: selinux context
    fn make_image_with_shared_xattr(context: &[u8]) -> Vec<u8> {
        // Image needs to be large enough for shared xattr area (block 2 = offset 8192)
        let mut image = vec![0u8; 65536];

        // Superblock at 1024, blkszbits=12 (block_size=4096), xattr_blkaddr=2
        let sb_off = EROFS_SUPER_OFFSET;
        image[sb_off..sb_off+4].copy_from_slice(&EROFS_SUPER_MAGIC.to_le_bytes());
        image[sb_off+12] = 12; // blkszbits=12 → block_size=4096
        image[sb_off+14..sb_off+16].copy_from_slice(&26u16.to_le_bytes()); // root_nid=26
        // xattr_blkaddr at offset 44 in superblock (superblock struct offset = 1024+44)
        image[sb_off+44..sb_off+48].copy_from_slice(&2u32.to_le_bytes()); // xattr_blkaddr=2

        // Inode at NID=26 → offset = meta_blkaddr*block_size + nid*32 = 0 + 26*32 = 832
        let ino_off = 26 * 32;
        // i_format: compact + FLAT_PLAIN
        let fmt: u16 = (EROFS_INODE_FLAT_PLAIN << EROFS_I_DATALAYOUT_SHIFT) & EROFS_I_DATALAYOUT_MASK;
        image[ino_off..ino_off+2].copy_from_slice(&fmt.to_le_bytes());
        // i_xattr_icount=2 → ibody_size = 12 + (2-1)*4 = 16
        // ibody = header(12) + 1 shared_id(4) = 16, no inline entries
        image[ino_off+2..ino_off+4].copy_from_slice(&2u16.to_le_bytes());
        image[ino_off+4..ino_off+6].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
        image[ino_off+6..ino_off+8].copy_from_slice(&1u16.to_le_bytes()); // nlink
        image[ino_off+8..ino_off+12].copy_from_slice(&100u32.to_le_bytes()); // size

        // ibody at ino_off + 32
        let xbody_off = ino_off + EROFS_INODE_COMPACT_SIZE;
        // h_shared_count = 1 at offset 4 of ibody header
        image[xbody_off + 4] = 1u8;
        // shared ID = 0 at offset 12 of ibody
        image[xbody_off+12..xbody_off+16].copy_from_slice(&0u32.to_le_bytes());

        // Shared xattr entry at block 2 offset 0 = image offset 8192
        // shared_id=0 → offset = 2*4096 + 0*4 = 8192
        let shared_entry_off = 2 * 4096 + 0 * 4; // = 8192
        // e_name_len=7, e_name_index=6 (security), e_value_size=context.len()
        image[shared_entry_off] = 7;
        image[shared_entry_off + 1] = XATTR_INDEX_SECURITY;
        let val_size = context.len() as u16;
        image[shared_entry_off+2..shared_entry_off+4].copy_from_slice(&val_size.to_le_bytes());
        image[shared_entry_off+4..shared_entry_off+11].copy_from_slice(b"selinux");
        let val_start = shared_entry_off + 11;
        image[val_start..val_start + context.len()].copy_from_slice(context);

        image
    }

    #[test]
    fn test_read_shared_selinux_xattr() {
        let context = b"u:object_r:system_file:s0\0";
        let image = make_image_with_shared_xattr(context);

        let sb = Superblock::parse(&image).unwrap();
        assert_eq!(sb.xattr_blkaddr, 2);
        assert_eq!(sb.block_size, 4096);

        let inode = Inode::parse(&image, 26, &sb).unwrap();
        assert_eq!(inode.i_xattr_icount, 2);
        assert_eq!(inode.xattr_ibody_size(), 16); // 12 + (2-1)*4

        let xattrs = read_xattrs(&image, &inode, &sb);
        let ctx = get_selinux_context(&xattrs);
        assert_eq!(ctx, Some("u:object_r:system_file:s0".into()));
    }

    #[test]
    fn test_shared_xattr_falls_back_to_meta_blkaddr() {
        // When xattr_blkaddr=0, shared xattrs are resolved using meta_blkaddr instead.
        // Here meta_blkaddr=0 and shared_id=0 points to offset 0 (all zeros = end marker),
        // so no xattr entry is found — verifying the fallback path doesn't crash.
        let context = b"u:object_r:system_file:s0\0";
        let mut image = make_image_with_shared_xattr(context);
        // Zero out xattr_blkaddr in the superblock (offset 1024+44)
        let sb_off = EROFS_SUPER_OFFSET;
        image[sb_off+44..sb_off+48].copy_from_slice(&0u32.to_le_bytes());

        let sb = Superblock::parse(&image).unwrap();
        assert_eq!(sb.xattr_blkaddr, 0);

        let inode = Inode::parse(&image, 26, &sb).unwrap();
        let xattrs = read_xattrs(&image, &inode, &sb);
        // shared_id=0 at meta_blkaddr=0 resolves to offset 0 which is all zeros (end marker)
        assert!(get_selinux_context(&xattrs).is_none());
    }
}
