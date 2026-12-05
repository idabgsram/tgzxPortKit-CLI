use crate::error::{FsError, FsResult};
use super::types::*;
use super::superblock::Superblock;

#[derive(Debug, Clone)]
pub struct BlockGroupDesc {
    pub block_bitmap: u64,
    pub inode_bitmap: u64,
    pub inode_table: u64,
    pub free_blocks_count: u32,
    pub free_inodes_count: u32,
    pub used_dirs_count: u32,
    pub flags: u16,
}

impl BlockGroupDesc {
    /// Parse a single block group descriptor from raw bytes
    pub fn parse(data: &[u8], is_64bit: bool) -> FsResult<Self> {
        let min_size = if is_64bit { 64 } else { 32 };
        if data.len() < min_size {
            return Err(FsError::InvalidFormat("Block group descriptor too small".into()));
        }

        let block_bitmap_lo = le_u32(data, 0x00) as u64;
        let inode_bitmap_lo = le_u32(data, 0x04) as u64;
        let inode_table_lo = le_u32(data, 0x08) as u64;
        let free_blocks_lo = le_u16(data, 0x0C) as u32;
        let free_inodes_lo = le_u16(data, 0x0E) as u32;
        let used_dirs_lo = le_u16(data, 0x10) as u32;
        let flags = le_u16(data, 0x12);

        if is_64bit {
            let block_bitmap = (le_u32(data, 0x20) as u64) << 32 | block_bitmap_lo;
            let inode_bitmap = (le_u32(data, 0x24) as u64) << 32 | inode_bitmap_lo;
            let inode_table = (le_u32(data, 0x28) as u64) << 32 | inode_table_lo;
            let free_blocks = (le_u16(data, 0x2C) as u32) << 16 | free_blocks_lo;
            let free_inodes = (le_u16(data, 0x2E) as u32) << 16 | free_inodes_lo;
            let used_dirs = (le_u16(data, 0x30) as u32) << 16 | used_dirs_lo;

            Ok(Self {
                block_bitmap, inode_bitmap, inode_table,
                free_blocks_count: free_blocks, free_inodes_count: free_inodes,
                used_dirs_count: used_dirs, flags,
            })
        } else {
            Ok(Self {
                block_bitmap: block_bitmap_lo, inode_bitmap: inode_bitmap_lo,
                inode_table: inode_table_lo,
                free_blocks_count: free_blocks_lo, free_inodes_count: free_inodes_lo,
                used_dirs_count: used_dirs_lo, flags,
            })
        }
    }
}

/// Read all block group descriptors from image data
pub fn read_group_descs(data: &[u8], sb: &Superblock) -> FsResult<Vec<BlockGroupDesc>> {
    let num_groups = sb.num_groups() as usize;
    let desc_size = sb.desc_size as usize;
    let is_64bit = sb.is_64bit();

    // Block group descriptor table starts at the block after the superblock
    let gdt_start = (sb.first_data_block as u64 + 1) * sb.block_size as u64;

    let mut groups = Vec::with_capacity(num_groups);
    for i in 0..num_groups {
        let offset = gdt_start as usize + i * desc_size;
        if offset + desc_size > data.len() {
            return Err(FsError::OutOfBounds {
                offset: offset as u64,
                size: data.len() as u64,
            });
        }
        let desc = BlockGroupDesc::parse(&data[offset..offset + desc_size], is_64bit)?;
        groups.push(desc);
    }

    Ok(groups)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_32bit_descriptor() {
        let mut data = vec![0u8; 32];
        // block_bitmap = 5
        data[0x00..0x04].copy_from_slice(&5u32.to_le_bytes());
        // inode_bitmap = 6
        data[0x04..0x08].copy_from_slice(&6u32.to_le_bytes());
        // inode_table = 7
        data[0x08..0x0C].copy_from_slice(&7u32.to_le_bytes());
        // free_blocks = 100
        data[0x0C..0x0E].copy_from_slice(&100u16.to_le_bytes());
        // free_inodes = 50
        data[0x0E..0x10].copy_from_slice(&50u16.to_le_bytes());

        let desc = BlockGroupDesc::parse(&data, false).unwrap();
        assert_eq!(desc.block_bitmap, 5);
        assert_eq!(desc.inode_bitmap, 6);
        assert_eq!(desc.inode_table, 7);
        assert_eq!(desc.free_blocks_count, 100);
        assert_eq!(desc.free_inodes_count, 50);
    }

    #[test]
    fn test_parse_64bit_descriptor() {
        let mut data = vec![0u8; 64];
        data[0x00..0x04].copy_from_slice(&5u32.to_le_bytes());
        data[0x20..0x24].copy_from_slice(&1u32.to_le_bytes()); // hi = 1
        // block_bitmap = (1 << 32) | 5

        let desc = BlockGroupDesc::parse(&data, true).unwrap();
        assert_eq!(desc.block_bitmap, (1u64 << 32) | 5);
    }
}
