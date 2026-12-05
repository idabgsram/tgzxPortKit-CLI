use crate::error::{FsError, FsResult};
use super::types::*;
use super::superblock::Superblock;

/// Parsed EROFS inode (covers both compact and extended)
#[derive(Debug, Clone)]
pub struct Inode {
    pub nid: u64,
    pub i_format: u16,
    pub i_xattr_icount: u16,
    pub mode: u16,
    pub size: u64,
    pub i_u: u32,        // raw block address (flat) or compressed info
    pub ino: u32,        // original inode number
    pub uid: u32,
    pub gid: u32,
    pub mtime: u64,
    pub mtime_nsec: u32,
    pub nlink: u32,
    /// True if this is an extended (64-byte) inode; false = compact (32-byte)
    pub is_extended: bool,
}

impl Inode {
    /// Parse inode from image data at the given NID
    pub fn parse(data: &[u8], nid: u64, sb: &Superblock) -> FsResult<Self> {
        let offset = sb.inode_offset(nid);
        Self::parse_at(data, nid, offset)
    }

    /// Parse inode from image data at an explicit byte offset
    pub fn parse_at(data: &[u8], nid: u64, offset: usize) -> FsResult<Self> {
        if offset + EROFS_INODE_COMPACT_SIZE > data.len() {
            return Err(FsError::OutOfBounds {
                offset: offset as u64,
                size: data.len() as u64,
            });
        }

        let i_format = le_u16(data, offset);
        let is_extended = (i_format & EROFS_I_VERSION_MASK) == 1;

        let required = if is_extended { EROFS_INODE_EXTENDED_SIZE } else { EROFS_INODE_COMPACT_SIZE };
        if offset + required > data.len() {
            return Err(FsError::OutOfBounds {
                offset: (offset + required) as u64,
                size: data.len() as u64,
            });
        }

        let raw = &data[offset..offset + required];
        let i_xattr_icount = le_u16(raw, 2);
        let mode = le_u16(raw, 4);

        if is_extended {
            // Extended inode (64 bytes)
            let size = le_u64(raw, 8);
            let i_u = le_u32(raw, 16);
            let ino = le_u32(raw, 20);
            let uid = le_u32(raw, 24);
            let gid = le_u32(raw, 28);
            let mtime = le_u64(raw, 32);
            let mtime_nsec = le_u32(raw, 40);
            let nlink = le_u32(raw, 44);

            Ok(Inode {
                nid,
                i_format,
                i_xattr_icount,
                mode,
                size,
                i_u,
                ino,
                uid,
                gid,
                mtime,
                mtime_nsec,
                nlink,
                is_extended: true,
            })
        } else {
            // Compact inode (32 bytes)
            let size = le_u32(raw, 8) as u64;
            let i_u = le_u32(raw, 16);
            let ino = le_u32(raw, 20);
            let uid = le_u16(raw, 24) as u32;
            let gid = le_u16(raw, 26) as u32;
            let nlink = le_u16(raw, 6) as u32;

            Ok(Inode {
                nid,
                i_format,
                i_xattr_icount,
                mode,
                size,
                i_u,
                ino,
                uid,
                gid,
                mtime: 0,
                mtime_nsec: 0,
                nlink,
                is_extended: false,
            })
        }
    }

    /// Data layout from i_format bits 1-3
    pub fn data_layout(&self) -> u16 {
        (self.i_format & EROFS_I_DATALAYOUT_MASK) >> EROFS_I_DATALAYOUT_SHIFT
    }

    /// File type bits from mode
    pub fn file_type(&self) -> u16 {
        self.mode & S_IFMT
    }

    pub fn is_dir(&self) -> bool { self.file_type() == S_IFDIR }
    pub fn is_regular(&self) -> bool { self.file_type() == S_IFREG }
    pub fn is_symlink(&self) -> bool { self.file_type() == S_IFLNK }

    /// Inode on-disk size (32 for compact, 64 for extended)
    pub fn inode_size(&self) -> usize {
        if self.is_extended { EROFS_INODE_EXTENDED_SIZE } else { EROFS_INODE_COMPACT_SIZE }
    }

    /// Size of the inline xattr ibody that follows the inode on disk.
    ///
    /// Formula: if i_xattr_icount > 0:
    ///   12 (header) + (i_xattr_icount - 1) * 4 (shared xattr indices)
    pub fn xattr_ibody_size(&self) -> usize {
        if self.i_xattr_icount == 0 {
            0
        } else {
            EROFS_XATTR_IBODY_HEADER_SIZE + (self.i_xattr_icount as usize - 1) * 4
        }
    }

    /// Byte offset within the image where inline data starts (for FLAT_INLINE).
    /// This is right after the inode + xattr ibody.
    pub fn inline_data_offset(&self, sb: &Superblock) -> usize {
        sb.inode_offset(self.nid) + self.inode_size() + self.xattr_ibody_size()
    }

    /// Permission bits as octal string
    pub fn perm_octal(&self) -> String {
        format!("0{:o}", self.mode & 0o7777)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::superblock::Superblock;

    fn make_superblock_data() -> Vec<u8> {
        let mut data = vec![0u8; 8192];
        let sb = &mut data[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 128];
        sb[0..4].copy_from_slice(&EROFS_SUPER_MAGIC.to_le_bytes());
        sb[12] = 12; // blkszbits=12 => block_size=4096
        sb[14..16].copy_from_slice(&26u16.to_le_bytes()); // root_nid=26
        data
    }

    fn make_compact_inode(mode: u16, size: u32, nlink: u16, xattr_icount: u16) -> Vec<u8> {
        let mut raw = vec![0u8; EROFS_INODE_COMPACT_SIZE];
        // i_format: bit0=0 (compact), bits1-3=2 (FLAT_INLINE)
        let fmt: u16 = (EROFS_INODE_FLAT_INLINE << EROFS_I_DATALAYOUT_SHIFT) & EROFS_I_DATALAYOUT_MASK;
        raw[0..2].copy_from_slice(&fmt.to_le_bytes());
        raw[2..4].copy_from_slice(&xattr_icount.to_le_bytes());
        raw[4..6].copy_from_slice(&mode.to_le_bytes());
        raw[6..8].copy_from_slice(&nlink.to_le_bytes());
        raw[8..12].copy_from_slice(&size.to_le_bytes());
        raw
    }

    fn make_extended_inode(mode: u16, size: u64, nlink: u32) -> Vec<u8> {
        let mut raw = vec![0u8; EROFS_INODE_EXTENDED_SIZE];
        // i_format: bit0=1 (extended), bits1-3=0 (FLAT_PLAIN)
        let fmt: u16 = EROFS_I_VERSION_MASK;
        raw[0..2].copy_from_slice(&fmt.to_le_bytes());
        raw[4..6].copy_from_slice(&mode.to_le_bytes());
        raw[8..16].copy_from_slice(&size.to_le_bytes());
        raw[44..48].copy_from_slice(&nlink.to_le_bytes());
        raw
    }

    #[test]
    fn test_parse_compact_dir_inode() {
        let mut image = make_superblock_data();
        // Place inode at NID=26 offset = 0*4096 + 26*32 = 832
        let raw = make_compact_inode(S_IFDIR | 0o755, 372, 17, 2);
        image[832..832 + 32].copy_from_slice(&raw);

        let sb = Superblock::parse(&image).unwrap();
        let inode = Inode::parse(&image, 26, &sb).unwrap();
        assert!(inode.is_dir());
        assert!(!inode.is_extended);
        assert_eq!(inode.size, 372);
        assert_eq!(inode.nlink, 17);
        assert_eq!(inode.data_layout(), EROFS_INODE_FLAT_INLINE);
        assert_eq!(inode.xattr_ibody_size(), 16); // 12 + (2-1)*4
        assert_eq!(inode.perm_octal(), "0755");
    }

    #[test]
    fn test_parse_extended_file_inode() {
        let mut image = make_superblock_data();
        // Extend image to hold inode
        image.resize(8192, 0);
        let raw = make_extended_inode(S_IFREG | 0o644, 1_000_000, 1);
        image[832..832 + 64].copy_from_slice(&raw);

        let sb = Superblock::parse(&image).unwrap();
        let inode = Inode::parse(&image, 26, &sb).unwrap();
        assert!(inode.is_regular());
        assert!(inode.is_extended);
        assert_eq!(inode.size, 1_000_000);
        assert_eq!(inode.nlink, 1);
        assert_eq!(inode.data_layout(), EROFS_INODE_FLAT_PLAIN);
        assert_eq!(inode.xattr_ibody_size(), 0);
    }

    #[test]
    fn test_xattr_ibody_size() {
        let mut image = make_superblock_data();
        // icount=0 → ibody_size=0
        let raw = make_compact_inode(S_IFREG | 0o644, 100, 1, 0);
        image[832..832 + 32].copy_from_slice(&raw);
        let sb = Superblock::parse(&image).unwrap();
        let inode = Inode::parse(&image, 26, &sb).unwrap();
        assert_eq!(inode.xattr_ibody_size(), 0);

        // icount=1 → ibody_size=12
        let raw = make_compact_inode(S_IFREG | 0o644, 100, 1, 1);
        image[832..832 + 32].copy_from_slice(&raw);
        let inode = Inode::parse(&image, 26, &sb).unwrap();
        assert_eq!(inode.xattr_ibody_size(), 12);

        // icount=3 → ibody_size=12+(3-1)*4=20
        let raw = make_compact_inode(S_IFREG | 0o644, 100, 1, 3);
        image[832..832 + 32].copy_from_slice(&raw);
        let inode = Inode::parse(&image, 26, &sb).unwrap();
        assert_eq!(inode.xattr_ibody_size(), 20);
    }
}
