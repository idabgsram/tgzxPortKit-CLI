use crate::error::{FsError, FsResult};
use super::types::*;
use super::inode::Inode;

#[derive(Debug, Clone)]
pub struct Extent {
    pub logical_block: u32,  // first logical block
    pub len: u16,            // number of blocks
    pub physical_block: u64, // first physical block
}

/// Parse extent header from 12 bytes
fn parse_header(data: &[u8]) -> FsResult<(u16, u16, u16)> {
    let magic = le_u16(data, 0);
    if magic != EXTENT_MAGIC {
        return Err(FsError::InvalidMagic {
            expected: EXTENT_MAGIC as u32,
            found: magic as u32,
        });
    }
    let entries = le_u16(data, 2);
    let depth = le_u16(data, 6);
    Ok((entries, le_u16(data, 4), depth))
}

/// Read all extents from an inode's extent tree
pub fn read_extents(image: &[u8], inode: &Inode, block_size: u32) -> FsResult<Vec<Extent>> {
    if !inode.uses_extents() {
        return Err(FsError::UnsupportedFeature("Legacy block maps not supported".into()));
    }

    let mut extents = Vec::new();
    read_extent_node(&inode.block_data, image, block_size, &mut extents)?;
    Ok(extents)
}

fn read_extent_node(
    node_data: &[u8],
    image: &[u8],
    block_size: u32,
    extents: &mut Vec<Extent>,
) -> FsResult<()> {
    if node_data.len() < 12 {
        return Err(FsError::InvalidFormat("Extent node too small".into()));
    }

    let (entries, _max, depth) = parse_header(node_data)?;

    if depth == 0 {
        // Leaf node — parse extents
        for i in 0..entries as usize {
            let off = 12 + i * 12;
            if off + 12 > node_data.len() { break; }
            let ee = &node_data[off..off + 12];
            let logical = le_u32(ee, 0);
            let len = le_u16(ee, 4);
            let start_hi = le_u16(ee, 6) as u64;
            let start_lo = le_u32(ee, 8) as u64;
            let physical = (start_hi << 32) | start_lo;

            // If bit 15 is set, it's uninitialized — real length is len - 32768
            let actual_len = if len > 32768 { len - 32768 } else { len };

            extents.push(Extent {
                logical_block: logical,
                len: actual_len,
                physical_block: physical,
            });
        }
    } else {
        // Internal node — follow index entries
        for i in 0..entries as usize {
            let off = 12 + i * 12;
            if off + 12 > node_data.len() { break; }
            let idx = &node_data[off..off + 12];
            let leaf_lo = le_u32(idx, 4) as u64;
            let leaf_hi = le_u16(idx, 8) as u64;
            let child_block = (leaf_hi << 32) | leaf_lo;

            let child_offset = child_block as usize * block_size as usize;
            if child_offset + block_size as usize > image.len() {
                return Err(FsError::OutOfBounds {
                    offset: child_offset as u64,
                    size: image.len() as u64,
                });
            }

            let child_data = &image[child_offset..child_offset + block_size as usize];
            read_extent_node(child_data, image, block_size, extents)?;
        }
    }

    Ok(())
}

/// Read all data blocks of a file, returned as contiguous bytes
pub fn read_file_data(image: &[u8], inode: &Inode, block_size: u32) -> FsResult<Vec<u8>> {
    let mut out = Vec::with_capacity(inode.size as usize);
    read_file_data_to(image, inode, block_size, &mut out)?;
    Ok(out)
}

/// Stream a file's data into `out` straight from the image; holes are written as zeros.
/// Returns the number of bytes written (the file size).
pub fn read_file_data_to(
    image: &[u8],
    inode: &Inode,
    block_size: u32,
    out: &mut dyn std::io::Write,
) -> FsResult<u64> {
    let file_size = inode.size;
    if file_size == 0 {
        return Ok(0);
    }

    // Inline symlinks: data is in i_block (only if NOT using extents)
    if inode.is_symlink() && file_size <= 60 && !inode.uses_extents() {
        out.write_all(&inode.block_data[..file_size as usize])?;
        return Ok(file_size);
    }

    let mut extents = read_extents(image, inode, block_size)?;
    extents.sort_by_key(|e| e.logical_block);
    let bs = block_size as u64;
    let mut written: u64 = 0;

    for extent in &extents {
        if written >= file_size {
            break;
        }
        // Hole before this extent
        let start = extent.logical_block as u64 * bs;
        if start > written {
            let gap = start.min(file_size) - written;
            write_zeros(out, gap)?;
            written += gap;
        }
        if written >= file_size {
            break;
        }

        let phys_offset = extent.physical_block * bs;
        let extent_bytes = extent.len as u64 * bs;
        if phys_offset + extent_bytes > image.len() as u64 {
            return Err(FsError::OutOfBounds { offset: phys_offset, size: image.len() as u64 });
        }
        let to_copy = (file_size - written).min(extent_bytes);
        let p = phys_offset as usize;
        out.write_all(&image[p..p + to_copy as usize])?;
        written += to_copy;
    }

    // Trailing hole
    if written < file_size {
        write_zeros(out, file_size - written)?;
        written = file_size;
    }
    Ok(written)
}

fn write_zeros(out: &mut dyn std::io::Write, mut n: u64) -> FsResult<()> {
    const Z: [u8; 65536] = [0u8; 65536];
    while n > 0 {
        let k = n.min(Z.len() as u64) as usize;
        out.write_all(&Z[..k])?;
        n -= k as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_extent_leaf(entries: &[(u32, u16, u64)]) -> Vec<u8> {
        let mut data = vec![0u8; 12 + entries.len() * 12];
        // Header
        data[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
        data[2..4].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        data[4..6].copy_from_slice(&4u16.to_le_bytes()); // max
        data[6..8].copy_from_slice(&0u16.to_le_bytes()); // depth = 0

        for (i, (logical, len, physical)) in entries.iter().enumerate() {
            let off = 12 + i * 12;
            data[off..off+4].copy_from_slice(&logical.to_le_bytes());
            data[off+4..off+6].copy_from_slice(&len.to_le_bytes());
            data[off+6..off+8].copy_from_slice(&((*physical >> 32) as u16).to_le_bytes());
            data[off+8..off+12].copy_from_slice(&(*physical as u32).to_le_bytes());
        }
        data
    }

    #[test]
    fn test_parse_single_extent() {
        let node = make_extent_leaf(&[(0, 5, 100)]);
        let mut extents = Vec::new();
        read_extent_node(&node, &[], 4096, &mut extents).unwrap();
        assert_eq!(extents.len(), 1);
        assert_eq!(extents[0].logical_block, 0);
        assert_eq!(extents[0].len, 5);
        assert_eq!(extents[0].physical_block, 100);
    }

    #[test]
    fn test_parse_multiple_extents() {
        let node = make_extent_leaf(&[(0, 10, 100), (10, 5, 200)]);
        let mut extents = Vec::new();
        read_extent_node(&node, &[], 4096, &mut extents).unwrap();
        assert_eq!(extents.len(), 2);
        assert_eq!(extents[1].logical_block, 10);
        assert_eq!(extents[1].physical_block, 200);
    }

    #[test]
    fn test_invalid_magic() {
        let mut node = make_extent_leaf(&[(0, 1, 100)]);
        node[0] = 0x00; // corrupt magic
        let mut extents = Vec::new();
        assert!(read_extent_node(&node, &[], 4096, &mut extents).is_err());
    }
}
