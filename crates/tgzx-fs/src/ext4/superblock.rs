use serde::Serialize;
use crate::error::{FsError, FsResult};
use super::types::*;

#[derive(Debug, Clone, Serialize)]
pub struct Superblock {
    pub inodes_count: u32,
    pub blocks_count: u64,       // combined lo + hi
    pub free_blocks_count: u64,
    pub free_inodes_count: u32,
    pub first_data_block: u32,
    pub block_size: u32,         // computed: 1024 << log_block_size
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub inode_size: u16,
    pub desc_size: u16,          // group descriptor size (32 or 64)
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
    pub uuid: [u8; 16],
    pub volume_name: String,
    pub last_mounted: String,
    pub first_ino: u32,
    pub log_groups_per_flex: u8,
    pub creator_os: u32,
    pub rev_level: u32,
    pub mkfs_time: u32,
    pub mtime: u32,
    pub wtime: u32,
}

impl Superblock {
    /// Parse superblock from raw image data
    pub fn parse(data: &[u8]) -> FsResult<Self> {
        if data.len() < SUPERBLOCK_OFFSET as usize + SUPERBLOCK_SIZE {
            return Err(FsError::InvalidFormat("Image too small for superblock".into()));
        }

        let sb = &data[SUPERBLOCK_OFFSET as usize..][..SUPERBLOCK_SIZE];

        // Verify magic
        let magic = le_u16(sb, 0x38);
        if magic != EXT4_SUPER_MAGIC {
            return Err(FsError::InvalidMagic {
                expected: EXT4_SUPER_MAGIC as u32,
                found: magic as u32,
            });
        }

        let log_block_size = le_u32(sb, 0x18);
        let block_size = 1024u32 << log_block_size;

        let blocks_count_lo = le_u32(sb, 0x04) as u64;
        let blocks_count_hi = le_u32(sb, 0x150) as u64;
        let blocks_count = (blocks_count_hi << 32) | blocks_count_lo;

        let free_blocks_lo = le_u32(sb, 0x0C) as u64;
        let free_blocks_hi = le_u32(sb, 0x158) as u64;
        let free_blocks_count = (free_blocks_hi << 32) | free_blocks_lo;

        let feature_incompat = le_u32(sb, 0x60);
        if feature_incompat & 0x8000 != 0 {
            return Err(FsError::UnsupportedFeature("ext4 inline_data".into()));
        }
        if le_u32(sb, 0x64) & 0x0200 != 0 {
            return Err(FsError::UnsupportedFeature("ext4 bigalloc".into()));
        }
        let desc_size = if feature_incompat & INCOMPAT_64BIT != 0 {
            let ds = le_u16(sb, 0xFE);
            if ds >= 64 { ds } else { 64 }
        } else {
            32
        };

        // Volume name (null-terminated, 16 bytes max)
        let volume_name = {
            let raw = &sb[0x78..0x88];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(16);
            String::from_utf8_lossy(&raw[..end]).into_owned()
        };

        // Last mounted path (null-terminated, 64 bytes max)
        let last_mounted = {
            let raw = &sb[0x88..0xC8];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(64);
            String::from_utf8_lossy(&raw[..end]).into_owned()
        };

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&sb[0x68..0x78]);

        Ok(Superblock {
            inodes_count: le_u32(sb, 0x00),
            blocks_count,
            free_blocks_count,
            free_inodes_count: le_u32(sb, 0x10),
            first_data_block: le_u32(sb, 0x14),
            block_size,
            blocks_per_group: le_u32(sb, 0x20),
            inodes_per_group: le_u32(sb, 0x28),
            inode_size: le_u16(sb, 0x58),
            desc_size,
            feature_compat: le_u32(sb, 0x5C),
            feature_incompat,
            feature_ro_compat: le_u32(sb, 0x64),
            uuid,
            volume_name,
            last_mounted,
            first_ino: le_u32(sb, 0x54),
            log_groups_per_flex: sb[0x174],
            creator_os: le_u32(sb, 0x48),
            rev_level: le_u32(sb, 0x4C),
            mkfs_time: le_u32(sb, 0x108),
            mtime: le_u32(sb, 0x2C),
            wtime: le_u32(sb, 0x30),
        })
    }

    /// Number of block groups in this filesystem
    pub fn num_groups(&self) -> u32 {
        ((self.blocks_count + self.blocks_per_group as u64 - 1) / self.blocks_per_group as u64) as u32
    }

    /// Whether the filesystem has a specific compat feature
    pub fn has_compat(&self, flag: u32) -> bool {
        self.feature_compat & flag != 0
    }

    /// Whether the filesystem has a specific incompat feature
    pub fn has_incompat(&self, flag: u32) -> bool {
        self.feature_incompat & flag != 0
    }

    /// Whether the filesystem has a specific ro_compat feature
    pub fn has_ro_compat(&self, flag: u32) -> bool {
        self.feature_ro_compat & flag != 0
    }

    /// Whether this is a read-only filesystem
    pub fn is_read_only(&self) -> bool {
        self.has_ro_compat(RO_COMPAT_READONLY)
    }

    /// Whether the filesystem uses 64-bit block numbers
    pub fn is_64bit(&self) -> bool {
        self.has_incompat(INCOMPAT_64BIT)
    }

    /// UUID as a formatted string
    pub fn uuid_string(&self) -> String {
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.uuid[0], self.uuid[1], self.uuid[2], self.uuid[3],
            self.uuid[4], self.uuid[5], self.uuid[6], self.uuid[7],
            self.uuid[8], self.uuid[9], self.uuid[10], self.uuid[11],
            self.uuid[12], self.uuid[13], self.uuid[14], self.uuid[15],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_minimal_superblock() -> Vec<u8> {
        let mut data = vec![0u8; 4096]; // minimum 1 block
        let sb = &mut data[1024..2048];

        // magic
        sb[0x38] = 0x53;
        sb[0x39] = 0xEF;

        // inodes_count = 100
        sb[0x00..0x04].copy_from_slice(&100u32.to_le_bytes());

        // blocks_count_lo = 1000
        sb[0x04..0x08].copy_from_slice(&1000u32.to_le_bytes());

        // log_block_size = 2 (4096 bytes)
        sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes());

        // blocks_per_group = 32768
        sb[0x20..0x24].copy_from_slice(&32768u32.to_le_bytes());

        // inodes_per_group = 100
        sb[0x28..0x2C].copy_from_slice(&100u32.to_le_bytes());

        // inode_size = 256
        sb[0x58..0x5A].copy_from_slice(&256u16.to_le_bytes());

        // first_ino = 11
        sb[0x54..0x58].copy_from_slice(&11u32.to_le_bytes());

        // feature_incompat = EXTENTS | FILETYPE
        sb[0x60..0x64].copy_from_slice(&(INCOMPAT_EXTENTS | INCOMPAT_FILETYPE).to_le_bytes());

        // volume_name = "system"
        sb[0x78..0x7E].copy_from_slice(b"system");

        data
    }

    #[test]
    fn test_parse_superblock() {
        let data = make_minimal_superblock();
        let sb = Superblock::parse(&data).unwrap();
        assert_eq!(sb.inodes_count, 100);
        assert_eq!(sb.block_size, 4096);
        assert_eq!(sb.blocks_per_group, 32768);
        assert_eq!(sb.inode_size, 256);
        assert_eq!(sb.volume_name, "system");
        assert_eq!(sb.first_ino, 11);
        assert_eq!(sb.desc_size, 32); // no 64bit flag
    }

    #[test]
    fn test_invalid_magic() {
        let mut data = make_minimal_superblock();
        data[1024 + 0x38] = 0x00; // corrupt magic
        assert!(Superblock::parse(&data).is_err());
    }

    #[test]
    fn test_too_small() {
        let data = vec![0u8; 1024]; // too small
        assert!(Superblock::parse(&data).is_err());
    }

    #[test]
    fn test_64bit_mode() {
        let mut data = make_minimal_superblock();
        let sb = &mut data[1024..2048];
        // Set INCOMPAT_64BIT
        sb[0x60..0x64].copy_from_slice(&(INCOMPAT_EXTENTS | INCOMPAT_FILETYPE | INCOMPAT_64BIT).to_le_bytes());
        // desc_size = 64
        sb[0xFE..0x100].copy_from_slice(&64u16.to_le_bytes());

        let parsed = Superblock::parse(&data).unwrap();
        assert!(parsed.is_64bit());
        assert_eq!(parsed.desc_size, 64);
    }

    #[test]
    fn test_num_groups() {
        let data = make_minimal_superblock();
        let sb = Superblock::parse(&data).unwrap();
        assert_eq!(sb.num_groups(), 1); // 1000 blocks / 32768 per group = 1
    }
}
