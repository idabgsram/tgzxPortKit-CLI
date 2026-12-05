use serde::Serialize;
use crate::error::{FsError, FsResult};
use super::types::*;

#[derive(Debug, Clone, Serialize)]
pub struct Superblock {
    pub magic: u32,
    pub checksum: u32,
    pub feature_compat: u32,
    pub blkszbits: u8,
    pub root_nid: u16,
    pub inos: u64,
    pub build_time: u64,
    pub build_time_nsec: u32,
    pub blocks: u32,
    pub meta_blkaddr: u32,
    pub xattr_blkaddr: u32,
    pub uuid: [u8; 16],
    pub volume_name: String,
    pub feature_incompat: u32,
    pub extra_devices: u16,
    pub devt_slotoff: u16,
    // Computed
    pub block_size: u32,
}

impl Superblock {
    /// Parse EROFS superblock at offset 1024
    pub fn parse(data: &[u8]) -> FsResult<Self> {
        if data.len() < EROFS_SUPER_OFFSET + 128 {
            return Err(FsError::InvalidFormat("Image too small for EROFS superblock".into()));
        }

        let sb = &data[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 128];

        // Verify magic at offset 0
        let magic = le_u32(sb, 0);
        if magic != EROFS_SUPER_MAGIC {
            return Err(FsError::InvalidMagic {
                expected: EROFS_SUPER_MAGIC,
                found: magic,
            });
        }

        let blkszbits = sb[12];
        if blkszbits < 9 || blkszbits > 15 {
            return Err(FsError::InvalidFormat(
                format!("Invalid blkszbits: {blkszbits} (expected 9-15)")
            ));
        }
        let block_size = 1u32 << blkszbits;

        // Volume name at offset 64, 16 bytes
        let volume_name = {
            let raw = &sb[64..80];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(16);
            String::from_utf8_lossy(&raw[..end]).into_owned()
        };

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&sb[48..64]);

        Ok(Superblock {
            magic,
            checksum: le_u32(sb, 4),
            feature_compat: le_u32(sb, 8),
            blkszbits,
            root_nid: le_u16(sb, 14),
            inos: le_u64(sb, 16),
            build_time: le_u64(sb, 24),
            build_time_nsec: le_u32(sb, 32),
            blocks: le_u32(sb, 36),
            meta_blkaddr: le_u32(sb, 40),
            xattr_blkaddr: le_u32(sb, 44),
            uuid,
            volume_name,
            feature_incompat: le_u32(sb, 80),
            extra_devices: le_u16(sb, 86),
            devt_slotoff: le_u16(sb, 88),
            block_size,
        })
    }

    /// Compute byte offset of an inode given its NID
    pub fn inode_offset(&self, nid: u64) -> usize {
        self.meta_blkaddr as usize * self.block_size as usize
            + nid as usize * EROFS_INODE_SLOT_SIZE
    }

    /// Whether this image uses LZ4 zero-padding (compressed data is right-aligned
    /// within blocks, with leading zero bytes that must be skipped before decompression).
    pub fn has_lz4_0padding(&self) -> bool {
        (self.feature_incompat & EROFS_FEATURE_INCOMPAT_ZERO_PADDING) != 0
    }

    /// UUID as a formatted string
    pub fn uuid_string(&self) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.uuid[0], self.uuid[1], self.uuid[2], self.uuid[3],
            self.uuid[4], self.uuid[5],
            self.uuid[6], self.uuid[7],
            self.uuid[8], self.uuid[9],
            self.uuid[10], self.uuid[11], self.uuid[12],
            self.uuid[13], self.uuid[14], self.uuid[15],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_minimal_superblock() -> Vec<u8> {
        let mut data = vec![0u8; 8192];
        let sb = &mut data[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 128];

        // magic
        sb[0..4].copy_from_slice(&EROFS_SUPER_MAGIC.to_le_bytes());
        // blkszbits = 12 (4096)
        sb[12] = 12;
        // root_nid = 26
        sb[14..16].copy_from_slice(&26u16.to_le_bytes());
        // inos = 1000
        sb[16..24].copy_from_slice(&1000u64.to_le_bytes());
        // blocks = 500
        sb[36..40].copy_from_slice(&500u32.to_le_bytes());
        // meta_blkaddr = 0
        sb[40..44].copy_from_slice(&0u32.to_le_bytes());
        // volume_name
        sb[64..70].copy_from_slice(b"vendor");

        data
    }

    #[test]
    fn test_parse_superblock() {
        let data = make_minimal_superblock();
        let sb = Superblock::parse(&data).unwrap();
        assert_eq!(sb.magic, EROFS_SUPER_MAGIC);
        assert_eq!(sb.block_size, 4096);
        assert_eq!(sb.root_nid, 26);
        assert_eq!(sb.blocks, 500);
        assert_eq!(sb.volume_name, "vendor");
    }

    #[test]
    fn test_invalid_magic() {
        let mut data = make_minimal_superblock();
        data[EROFS_SUPER_OFFSET] = 0x00; // corrupt magic
        assert!(Superblock::parse(&data).is_err());
    }

    #[test]
    fn test_too_small() {
        let data = vec![0u8; 1024];
        assert!(Superblock::parse(&data).is_err());
    }

    #[test]
    fn test_inode_offset() {
        let data = make_minimal_superblock();
        let sb = Superblock::parse(&data).unwrap();
        // meta_blkaddr=0, block_size=4096
        assert_eq!(sb.inode_offset(49), 49 * 32);
        // meta_blkaddr=2, block_size=4096
        let mut sb2 = sb.clone();
        sb2.meta_blkaddr = 2;
        assert_eq!(sb2.inode_offset(0), 2 * 4096);
    }
}
