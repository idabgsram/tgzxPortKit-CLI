use crate::error::{FsError, FsResult};
use super::types::*;
use super::superblock::Superblock;
use super::group::BlockGroupDesc;

/// Write a u16 value in little-endian at offset
#[inline]
fn write_le_u16(data: &mut [u8], offset: usize, val: u16) {
    data[offset..offset + 2].copy_from_slice(&val.to_le_bytes());
}

/// Write a u32 value in little-endian at offset
#[inline]
fn write_le_u32(data: &mut [u8], offset: usize, val: u32) {
    data[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
}

/// Calculate the byte offset of an inode in the image
fn inode_offset(ino: u32, sb: &Superblock, groups: &[BlockGroupDesc]) -> FsResult<usize> {
    if ino == 0 {
        return Err(FsError::InodeNotFound(0));
    }
    let group_idx = ((ino - 1) / sb.inodes_per_group) as usize;
    let index_in_group = ((ino - 1) % sb.inodes_per_group) as usize;
    if group_idx >= groups.len() {
        return Err(FsError::InodeNotFound(ino));
    }
    let inode_table_block = groups[group_idx].inode_table;
    Ok(inode_table_block as usize * sb.block_size as usize
        + index_in_group * sb.inode_size as usize)
}

/// Set file permissions (lower 12 bits of i_mode, preserving file type)
pub fn set_permissions(data: &mut [u8], ino: u32, perm: u16, sb: &Superblock, groups: &[BlockGroupDesc]) -> FsResult<()> {
    let offset = inode_offset(ino, sb, groups)?;
    let current_mode = le_u16(data, offset);
    let file_type = current_mode & S_IFMT;
    let new_mode = file_type | (perm & 0o7777);
    write_le_u16(data, offset, new_mode);
    Ok(())
}

/// Set owner UID
pub fn set_uid(data: &mut [u8], ino: u32, uid: u32, sb: &Superblock, groups: &[BlockGroupDesc]) -> FsResult<()> {
    let offset = inode_offset(ino, sb, groups)?;
    write_le_u16(data, offset + 0x02, uid as u16);          // i_uid (lower)
    if sb.inode_size as usize > 0x7A {
        write_le_u16(data, offset + 0x78, (uid >> 16) as u16); // l_i_uid_high
    }
    Ok(())
}

/// Set group GID
pub fn set_gid(data: &mut [u8], ino: u32, gid: u32, sb: &Superblock, groups: &[BlockGroupDesc]) -> FsResult<()> {
    let offset = inode_offset(ino, sb, groups)?;
    write_le_u16(data, offset + 0x18, gid as u16);          // i_gid (lower)
    if sb.inode_size as usize > 0x7C {
        write_le_u16(data, offset + 0x7A, (gid >> 16) as u16); // l_i_gid_high
    }
    Ok(())
}

/// Set SELinux context by writing the security.selinux xattr
/// This handles inline xattrs only (most common for Android images)
pub fn set_selinux_context(data: &mut [u8], ino: u32, context: &str, sb: &Superblock, groups: &[BlockGroupDesc]) -> FsResult<()> {
    let inode_off = inode_offset(ino, sb, groups)?;
    let extra_isize = le_u16(data, inode_off + 0x80) as usize;

    if extra_isize == 0 || sb.inode_size <= 128 {
        return Err(FsError::UnsupportedFeature("No inline xattr space".into()));
    }

    let xattr_start = inode_off + 128 + extra_isize;
    let inode_end = inode_off + sb.inode_size as usize;
    let available = inode_end - xattr_start;

    if available < 4 {
        return Err(FsError::UnsupportedFeature("No space for inline xattr".into()));
    }

    // Write xattr ibody header magic
    write_le_u32(data, xattr_start, XATTR_MAGIC);

    let entry_start = xattr_start + 4;

    // Context value with null terminator
    let value_bytes = format!("{context}\0");
    let value_len = value_bytes.len();

    // Entry header: name_len=7, name_index=6(security), name="selinux"
    let name = b"selinux";
    let name_len = name.len(); // 7
    let entry_header_size = 16 + name_len; // 23
    let padded_entry_size = (entry_header_size + 3) & !3; // 24

    // Value goes at END of available space (grows downward, like ext4 spec)
    let entries_space = available - 4; // space after magic
    let padded_value_len = (value_len + 3) & !3;
    let total_needed = 4 + padded_entry_size + padded_value_len;
    if total_needed > available {
        return Err(FsError::InvalidFormat(format!(
            "SELinux context too long: need {total_needed} bytes, have {available}"
        )));
    }

    let value_offs = entries_space - padded_value_len; // offset from first entry

    // Clear the xattr area first
    for b in &mut data[entry_start..inode_end] {
        *b = 0;
    }

    // Write entry
    data[entry_start] = name_len as u8;
    data[entry_start + 1] = XATTR_INDEX_SECURITY;
    write_le_u16(data, entry_start + 2, value_offs as u16);
    write_le_u32(data, entry_start + 8, value_len as u32);
    data[entry_start + 16..entry_start + 16 + name_len].copy_from_slice(name);

    // Write value at end of xattr space
    let value_start = entry_start + value_offs;
    data[value_start..value_start + value_len].copy_from_slice(value_bytes.as_bytes());

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext4::superblock::Superblock;

    // Helper: create a minimal image with one block group and one inode
    fn make_test_image() -> (Vec<u8>, Superblock, Vec<BlockGroupDesc>) {
        // 2 blocks: block 0 has superblock, block 1 has inode table
        let block_size = 4096usize;
        let mut data = vec![0u8; block_size * 4];

        // Write superblock at offset 1024
        let sb_off = 1024;
        // magic
        data[sb_off + 0x38] = 0x53;
        data[sb_off + 0x39] = 0xEF;
        // inodes_count = 10
        data[sb_off..sb_off + 4].copy_from_slice(&10u32.to_le_bytes());
        // blocks_count_lo = 4
        data[sb_off + 4..sb_off + 8].copy_from_slice(&4u32.to_le_bytes());
        // log_block_size = 2 (4096)
        data[sb_off + 0x18..sb_off + 0x1C].copy_from_slice(&2u32.to_le_bytes());
        // blocks_per_group = 32768
        data[sb_off + 0x20..sb_off + 0x24].copy_from_slice(&32768u32.to_le_bytes());
        // inodes_per_group = 10
        data[sb_off + 0x28..sb_off + 0x2C].copy_from_slice(&10u32.to_le_bytes());
        // inode_size = 256
        data[sb_off + 0x58..sb_off + 0x5A].copy_from_slice(&256u16.to_le_bytes());
        // first_ino = 11
        data[sb_off + 0x54..sb_off + 0x58].copy_from_slice(&11u32.to_le_bytes());
        // feature_incompat = EXTENTS | FILETYPE
        data[sb_off + 0x60..sb_off + 0x64].copy_from_slice(&(INCOMPAT_EXTENTS | INCOMPAT_FILETYPE).to_le_bytes());
        // feature_compat = EXT_ATTR
        data[sb_off + 0x5C..sb_off + 0x60].copy_from_slice(&COMPAT_EXT_ATTR.to_le_bytes());

        let sb = Superblock::parse(&data).unwrap();

        // Block group descriptor at block 1 (offset 4096)
        // inode_table at block 2 (offset 8192)
        let gd_off = block_size;
        data[gd_off + 0x08..gd_off + 0x0C].copy_from_slice(&2u32.to_le_bytes()); // inode_table = block 2

        let groups = vec![BlockGroupDesc {
            block_bitmap: 0,
            inode_bitmap: 0,
            inode_table: 2,
            free_blocks_count: 0,
            free_inodes_count: 0,
            used_dirs_count: 0,
            flags: 0,
        }];

        // Write inode 2 (root) at block 2, index 1 (inode 2 = (2-1) % 10 = index 1)
        let inode_off = 2 * block_size + 1 * 256; // inode 2
        // mode = S_IFDIR | 0o755
        data[inode_off..inode_off + 2].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
        // uid = 0
        // gid = 0
        // links_count = 2
        data[inode_off + 0x1A..inode_off + 0x1C].copy_from_slice(&2u16.to_le_bytes());
        // extra_isize = 32
        data[inode_off + 0x80..inode_off + 0x82].copy_from_slice(&32u16.to_le_bytes());

        (data, sb, groups)
    }

    #[test]
    fn test_set_permissions() {
        let (mut data, sb, groups) = make_test_image();

        // Initially 0o755
        let offset = inode_offset(2, &sb, &groups).unwrap();
        let mode = le_u16(&data, offset);
        assert_eq!(mode & 0o7777, 0o755);

        // Set to 0o644
        set_permissions(&mut data, 2, 0o644, &sb, &groups).unwrap();
        let mode = le_u16(&data, offset);
        assert_eq!(mode & 0o7777, 0o644);
        assert_eq!(mode & S_IFMT, S_IFDIR); // file type preserved
    }

    #[test]
    fn test_set_uid_gid() {
        let (mut data, sb, groups) = make_test_image();

        set_uid(&mut data, 2, 1000, &sb, &groups).unwrap();
        set_gid(&mut data, 2, 2000, &sb, &groups).unwrap();

        let offset = inode_offset(2, &sb, &groups).unwrap();
        assert_eq!(le_u16(&data, offset + 0x02), 1000); // uid_lo
        assert_eq!(le_u16(&data, offset + 0x18), 2000); // gid_lo
    }

    #[test]
    fn test_set_selinux_context() {
        let (mut data, sb, groups) = make_test_image();

        set_selinux_context(&mut data, 2, "u:object_r:system_file:s0", &sb, &groups).unwrap();

        // Verify by reading back
        let inode_off = inode_offset(2, &sb, &groups).unwrap();
        let extra_isize = le_u16(&data, inode_off + 0x80) as usize;
        let xattr_start = inode_off + 128 + extra_isize;

        // Check magic
        assert_eq!(le_u32(&data, xattr_start), XATTR_MAGIC);

        // Check entry
        let entry = xattr_start + 4;
        assert_eq!(data[entry], 7); // name_len
        assert_eq!(data[entry + 1], XATTR_INDEX_SECURITY);
        assert_eq!(&data[entry + 16..entry + 23], b"selinux");

        // Check value
        let value_offs = le_u16(&data, entry + 2) as usize;
        let value_size = le_u32(&data, entry + 8) as usize;
        let value = &data[entry + value_offs..entry + value_offs + value_size];
        assert_eq!(std::str::from_utf8(&value[..value.len()-1]).unwrap(), "u:object_r:system_file:s0");
    }
}
