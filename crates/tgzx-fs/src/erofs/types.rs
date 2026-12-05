// EROFS magic number (little-endian)
pub const EROFS_SUPER_MAGIC: u32 = 0xE0F5E1E2;

// Superblock offset
pub const EROFS_SUPER_OFFSET: usize = 1024;
// EROFS inode slot size (NID unit)
pub const EROFS_INODE_SLOT_BITS: u32 = 5;
pub const EROFS_INODE_SLOT_SIZE: usize = 32; // 1 << 5

// Compact inode size
pub const EROFS_INODE_COMPACT_SIZE: usize = 32;
// Extended inode size
pub const EROFS_INODE_EXTENDED_SIZE: usize = 64;

// i_format bit fields
pub const EROFS_I_VERSION_MASK: u16 = 0x0001;   // bit 0: 0=compact, 1=extended
pub const EROFS_I_DATALAYOUT_MASK: u16 = 0x000E; // bits 1-3: data layout
pub const EROFS_I_DATALAYOUT_SHIFT: u16 = 1;

// Data layout values (bits 1-3 of i_format)
pub const EROFS_INODE_FLAT_PLAIN: u16 = 0;         // plain flat
pub const EROFS_INODE_COMPRESSED_FULL: u16 = 1;    // LZ4 compressed (full)
pub const EROFS_INODE_FLAT_INLINE: u16 = 2;        // flat with inline tail
pub const EROFS_INODE_COMPRESSED_COMPACT: u16 = 3; // LZ4 compressed (compact)
pub const EROFS_INODE_CHUNK_BASED: u16 = 4;        // chunk-based

// File types in dirent
pub const EROFS_FT_UNKNOWN: u8 = 0;
pub const EROFS_FT_REG_FILE: u8 = 1;
pub const EROFS_FT_DIR: u8 = 2;
pub const EROFS_FT_CHRDEV: u8 = 3;
pub const EROFS_FT_BLKDEV: u8 = 4;
pub const EROFS_FT_FIFO: u8 = 5;
pub const EROFS_FT_SOCK: u8 = 6;
pub const EROFS_FT_SYMLINK: u8 = 7;

// File type in i_mode (same as Linux/ext4)
pub const S_IFMT: u16 = 0xF000;
pub const S_IFSOCK: u16 = 0xC000;
pub const S_IFLNK: u16 = 0xA000;
pub const S_IFREG: u16 = 0x8000;
pub const S_IFBLK: u16 = 0x6000;
pub const S_IFDIR: u16 = 0x4000;
pub const S_IFCHR: u16 = 0x2000;
pub const S_IFIFO: u16 = 0x1000;

// Feature flags
pub const EROFS_FEATURE_INCOMPAT_ZERO_PADDING: u32 = 0x0001;
/// Compression configs follow the superblock; same bit as BIG_PCLUSTER.
pub const EROFS_FEATURE_INCOMPAT_COMPR_CFGS: u32 = 0x0002;
pub const EROFS_FEATURE_COMPAT_SB_CHKSUM: u32 = 0x0001;
pub const EROFS_FEATURE_COMPAT_MTIME: u32 = 0x0002;

// Compression
pub const Z_EROFS_COMPRESSION_LZ4: u8 = 0;
pub const Z_EROFS_LCLUSTER_TYPE_PLAIN: u16 = 0;
pub const Z_EROFS_LCLUSTER_TYPE_HEAD1: u16 = 1;
pub const Z_EROFS_LCLUSTER_TYPE_NONHEAD: u16 = 2;
pub const Z_EROFS_LCLUSTER_TYPE_HEAD2: u16 = 3;
pub const Z_EROFS_LI_D0_CBLKCNT: u16 = 1 << 11;

// Compact index advise flags
pub const Z_EROFS_ADVISE_COMPACTED_2B: u16 = 0x0001;
pub const Z_EROFS_ADVISE_BIG_PCLUSTER_1: u16 = 0x0002;
pub const Z_EROFS_ADVISE_BIG_PCLUSTER_2: u16 = 0x0004;
pub const Z_EROFS_ADVISE_INLINE_PCLUSTER: u16 = 0x0008;
pub const Z_EROFS_ADVISE_INTERLACED_PCLUSTER: u16 = 0x0010;
pub const Z_EROFS_ADVISE_FRAGMENT_PCLUSTER: u16 = 0x0020;

// Xattr name indices (same as ext4)
pub const XATTR_INDEX_USER: u8 = 1;
pub const XATTR_INDEX_SYSTEM: u8 = 2;
pub const XATTR_INDEX_TRUSTED: u8 = 4;
pub const XATTR_INDEX_SECURITY: u8 = 6;

// Dirent header size
pub const EROFS_DIRENT_SIZE: usize = 12;

// Xattr ibody header size
pub const EROFS_XATTR_IBODY_HEADER_SIZE: usize = 12;

/// Helper: read a little-endian u16 from a byte slice at an offset
#[inline]
pub fn le_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

/// Helper: read a little-endian u32 from a byte slice at an offset
#[inline]
pub fn le_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset], data[offset + 1], data[offset + 2], data[offset + 3],
    ])
}

/// Helper: read a little-endian u64 from a byte slice at an offset
#[inline]
pub fn le_u64(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        data[offset], data[offset + 1], data[offset + 2], data[offset + 3],
        data[offset + 4], data[offset + 5], data[offset + 6], data[offset + 7],
    ])
}
