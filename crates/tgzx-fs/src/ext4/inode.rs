use serde::Serialize;
use crate::error::{FsError, FsResult};
use super::types::*;
use super::superblock::Superblock;
use super::group::BlockGroupDesc;

#[derive(Debug, Clone, Serialize)]
pub struct Inode {
    pub ino: u32,              // inode number
    pub mode: u16,             // file type + permissions
    pub uid: u32,              // owner (combined lo + hi)
    pub gid: u32,              // group (combined lo + hi)
    pub size: u64,             // file size (combined lo + hi)
    pub atime: u32,
    pub ctime: u32,
    pub mtime: u32,
    pub dtime: u32,
    pub links_count: u16,
    pub blocks: u64,           // block count (combined, in 512-byte units or fs blocks)
    pub flags: u32,
    pub file_acl: u64,         // xattr block (combined lo + hi)
    #[serde(skip)]
    pub block_data: [u8; 60],  // raw i_block field (extent tree root or inline data)
    pub extra_isize: u16,
    // Nano-second precision from extra fields
    pub mtime_nsec: u32,
    pub ctime_nsec: u32,
    pub atime_nsec: u32,
    pub crtime: u32,
    pub crtime_nsec: u32,
}

impl Inode {
    /// Parse an inode from raw bytes at a given offset in the image
    pub fn parse(data: &[u8], ino: u32, sb: &Superblock, groups: &[BlockGroupDesc]) -> FsResult<Self> {
        if ino == 0 {
            return Err(FsError::InodeNotFound(0));
        }

        let group_idx = ((ino - 1) / sb.inodes_per_group) as usize;
        let index_in_group = ((ino - 1) % sb.inodes_per_group) as usize;

        if group_idx >= groups.len() {
            return Err(FsError::InodeNotFound(ino));
        }

        let inode_table_block = groups[group_idx].inode_table;
        let offset = inode_table_block as usize * sb.block_size as usize
            + index_in_group * sb.inode_size as usize;

        if offset + sb.inode_size as usize > data.len() {
            return Err(FsError::OutOfBounds {
                offset: offset as u64,
                size: data.len() as u64,
            });
        }

        let raw = &data[offset..offset + sb.inode_size as usize];
        Self::parse_raw(raw, ino)
    }

    /// Parse an inode from raw inode bytes (starting at the inode, not image start)
    pub fn parse_raw(raw: &[u8], ino: u32) -> FsResult<Self> {
        if raw.len() < 128 {
            return Err(FsError::InvalidFormat("Inode data too small".into()));
        }

        let mode = le_u16(raw, 0x00);
        let uid_lo = le_u16(raw, 0x02) as u32;
        let gid_lo = le_u16(raw, 0x18) as u32;
        let size_lo = le_u32(raw, 0x04) as u64;
        let size_hi = le_u32(raw, 0x6C) as u64;
        let flags = le_u32(raw, 0x20);

        // UID/GID high bits (Linux-specific osd2 fields)
        let uid_hi = if raw.len() >= 0x7A { le_u16(raw, 0x78) as u32 } else { 0 };
        let gid_hi = if raw.len() >= 0x7C { le_u16(raw, 0x7A) as u32 } else { 0 };
        let blocks_hi = if raw.len() >= 0x76 { le_u16(raw, 0x74) as u64 } else { 0 };
        let file_acl_hi = if raw.len() >= 0x78 { le_u16(raw, 0x76) as u64 } else { 0 };

        let mut block_data = [0u8; 60];
        block_data.copy_from_slice(&raw[0x28..0x64]);

        // Extra inode fields (if inode > 128 bytes)
        let (extra_isize, mtime_nsec, ctime_nsec, atime_nsec, crtime, crtime_nsec) =
            if raw.len() >= 0x9C {
                let extra = le_u16(raw, 0x80);
                let ct_extra = le_u32(raw, 0x84);
                let mt_extra = le_u32(raw, 0x88);
                let at_extra = le_u32(raw, 0x8C);
                let crt = le_u32(raw, 0x90);
                let crt_extra = le_u32(raw, 0x94);
                (extra, mt_extra >> 2, ct_extra >> 2, at_extra >> 2, crt, crt_extra >> 2)
            } else {
                (0, 0, 0, 0, 0, 0)
            };

        Ok(Inode {
            ino,
            mode,
            uid: (uid_hi << 16) | uid_lo,
            gid: (gid_hi << 16) | gid_lo,
            size: (size_hi << 32) | size_lo,
            atime: le_u32(raw, 0x08),
            ctime: le_u32(raw, 0x0C),
            mtime: le_u32(raw, 0x10),
            dtime: le_u32(raw, 0x14),
            links_count: le_u16(raw, 0x1A),
            blocks: (blocks_hi << 32) | le_u32(raw, 0x1C) as u64,
            flags,
            file_acl: (file_acl_hi << 32) | le_u32(raw, 0x68) as u64,
            block_data,
            extra_isize,
            mtime_nsec,
            ctime_nsec,
            atime_nsec,
            crtime,
            crtime_nsec,
        })
    }

    /// File type from mode
    pub fn file_type(&self) -> u16 {
        self.mode & S_IFMT
    }

    pub fn is_dir(&self) -> bool { self.file_type() == S_IFDIR }
    pub fn is_regular(&self) -> bool { self.file_type() == S_IFREG }
    pub fn is_symlink(&self) -> bool { self.file_type() == S_IFLNK }

    /// Whether this inode uses extent tree (vs legacy block map)
    pub fn uses_extents(&self) -> bool {
        self.flags & EXT4_EXTENTS_FL != 0
    }

    /// Whether this inode has inline data
    pub fn has_inline_data(&self) -> bool {
        self.flags & EXT4_INLINE_DATA_FL != 0
    }

    /// Read inline symlink target (stored in i_block when target < 60 bytes)
    pub fn inline_symlink_target(&self) -> Option<String> {
        if !self.is_symlink() || self.size > 60 || self.size == 0 || self.uses_extents() {
            return None;
        }
        let len = self.size as usize;
        // Target may or may not be null-terminated
        let end = self.block_data[..len].iter()
            .position(|&b| b == 0)
            .unwrap_or(len);
        Some(String::from_utf8_lossy(&self.block_data[..end]).into_owned())
    }

    /// Permission bits as octal string (e.g. "0755")
    pub fn perm_octal(&self) -> String {
        format!("0{:o}", self.mode & 0o7777)
    }

    /// Raw inode bytes offset within the image (for xattr reading)
    pub fn raw_offset(ino: u32, sb: &Superblock, groups: &[BlockGroupDesc]) -> FsResult<usize> {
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_raw_inode(mode: u16, size: u32, flags: u32) -> Vec<u8> {
        let mut raw = vec![0u8; 256];
        raw[0x00..0x02].copy_from_slice(&mode.to_le_bytes());
        raw[0x04..0x08].copy_from_slice(&size.to_le_bytes());
        raw[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
        raw[0x1A..0x1C].copy_from_slice(&1u16.to_le_bytes()); // links_count
        raw[0x80..0x82].copy_from_slice(&28u16.to_le_bytes()); // extra_isize
        raw
    }

    #[test]
    fn test_parse_regular_file() {
        let raw = make_raw_inode(S_IFREG | 0o644, 4096, EXT4_EXTENTS_FL);
        let inode = Inode::parse_raw(&raw, 11).unwrap();
        assert!(inode.is_regular());
        assert!(!inode.is_dir());
        assert!(inode.uses_extents());
        assert_eq!(inode.size, 4096);
        assert_eq!(inode.perm_octal(), "0644");
    }

    #[test]
    fn test_parse_directory() {
        let raw = make_raw_inode(S_IFDIR | 0o755, 4096, EXT4_EXTENTS_FL);
        let inode = Inode::parse_raw(&raw, 2).unwrap();
        assert!(inode.is_dir());
        assert_eq!(inode.perm_octal(), "0755");
    }

    #[test]
    fn test_inline_symlink() {
        let mut raw = make_raw_inode(S_IFLNK | 0o777, 6, 0);
        // Write "toybox" into i_block
        raw[0x28..0x2E].copy_from_slice(b"toybox");
        let inode = Inode::parse_raw(&raw, 15).unwrap();
        assert!(inode.is_symlink());
        assert_eq!(inode.inline_symlink_target(), Some("toybox".into()));
    }

    #[test]
    fn test_uid_gid_combined() {
        let mut raw = make_raw_inode(S_IFREG | 0o644, 0, 0);
        raw[0x02..0x04].copy_from_slice(&1000u16.to_le_bytes()); // uid_lo
        raw[0x78..0x7A].copy_from_slice(&1u16.to_le_bytes());    // uid_hi
        raw[0x18..0x1A].copy_from_slice(&2000u16.to_le_bytes()); // gid_lo
        let inode = Inode::parse_raw(&raw, 11).unwrap();
        assert_eq!(inode.uid, (1 << 16) | 1000);
        assert_eq!(inode.gid, 2000);
    }
}
