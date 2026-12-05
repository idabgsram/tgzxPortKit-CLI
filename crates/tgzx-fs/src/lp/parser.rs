use std::path::Path;
use crate::error::{FsError, FsResult};
use super::types::*;

/// Parse LP metadata from a **raw** (non-sparse) super image buffer.
///
/// Reads the primary geometry copy; falls back to the backup copy on failure.
/// Then reads primary metadata slot 0; falls back to backup slot 0 on failure.
pub fn parse_metadata(data: &[u8]) -> FsResult<LpMetadata> {
    // ── Geometry ─────────────────────────────────────────────────────────────
    let geometry = read_geometry(data)?;

    // ── Header + tables ───────────────────────────────────────────────────────
    let meta = read_slot(&geometry, data, 0)?;
    Ok(meta)
}

/// Read and validate the geometry block from a raw image buffer.
fn read_geometry(data: &[u8]) -> FsResult<LpMetadataGeometry> {
    let primary = try_read_geometry(data, LP_GEOMETRY_OFFSET);
    if primary.is_ok() {
        return primary;
    }
    // Fall back to backup copy
    let backup = try_read_geometry(data, LP_GEOMETRY_BACKUP_OFFSET);
    if backup.is_ok() {
        return backup;
    }
    // Return primary error
    primary
}

fn try_read_geometry(data: &[u8], offset: u64) -> FsResult<LpMetadataGeometry> {
    let off = offset as usize;
    if data.len() < off + LpMetadataGeometry::DISK_SIZE {
        return Err(FsError::OutOfBounds {
            offset: (off + LpMetadataGeometry::DISK_SIZE) as u64,
            size: data.len() as u64,
        });
    }
    let geom = LpMetadataGeometry::parse(&data[off..off + LpMetadataGeometry::DISK_SIZE])?;

    // Verify SHA-256 checksum
    let expected = geom.compute_checksum();
    if expected != geom.checksum {
        return Err(FsError::InvalidFormat(format!(
            "Geometry checksum mismatch at offset {offset:#x}"
        )));
    }
    Ok(geom)
}

/// Read one metadata slot (header + tables) from a raw image buffer.
fn read_slot(geometry: &LpMetadataGeometry, data: &[u8], slot: u32) -> FsResult<LpMetadata> {
    let primary = try_read_slot(geometry, data, slot, false);
    if primary.is_ok() {
        return primary.map(|h| with_geometry(geometry.clone(), h));
    }
    let backup = try_read_slot(geometry, data, slot, true);
    if backup.is_ok() {
        return backup.map(|h| with_geometry(geometry.clone(), h));
    }
    primary.map(|h| with_geometry(geometry.clone(), h))
}

fn with_geometry(
    geometry: LpMetadataGeometry,
    (header, partitions, extents, groups, block_devices): ParsedTables,
) -> LpMetadata {
    LpMetadata { geometry, header, partitions, extents, groups, block_devices }
}

type ParsedTables = (
    LpMetadataHeader,
    Vec<LpMetadataPartition>,
    Vec<LpMetadataExtent>,
    Vec<LpMetadataPartitionGroup>,
    Vec<LpMetadataBlockDevice>,
);

fn try_read_slot(
    geometry: &LpMetadataGeometry,
    data: &[u8],
    slot: u32,
    backup: bool,
) -> FsResult<ParsedTables> {
    let slot_offset = if backup {
        geometry.backup_metadata_offset(slot)
    } else {
        geometry.primary_metadata_offset(slot)
    } as usize;

    let max = geometry.metadata_max_size as usize;
    if data.len() < slot_offset + max {
        return Err(FsError::OutOfBounds {
            offset: (slot_offset + max) as u64,
            size: data.len() as u64,
        });
    }
    let slot_data = &data[slot_offset..slot_offset + max];

    let header = LpMetadataHeader::parse(slot_data)?;

    // Verify header checksum (checksum field zeroed during computation)
    let header_checksum = compute_header_checksum(&header)?;
    if header_checksum != header.checksum {
        return Err(FsError::InvalidFormat(format!(
            "Header checksum mismatch in slot {slot} (backup={backup})"
        )));
    }

    // Tables blob starts immediately after the header
    let header_size = header.header_size as usize;
    let tables_size = header.tables_size as usize;
    if slot_data.len() < header_size + tables_size {
        return Err(FsError::InvalidFormat(format!(
            "Slot too small for tables: have {}, need {}",
            slot_data.len(),
            header_size + tables_size
        )));
    }
    let tables = &slot_data[header_size..header_size + tables_size];

    // Verify tables checksum
    let tables_chk = sha256(tables);
    if tables_chk != header.tables_checksum {
        return Err(FsError::InvalidFormat(format!(
            "Tables checksum mismatch in slot {slot} (backup={backup})"
        )));
    }

    let partitions = parse_table(tables, &header.partitions, LpMetadataPartition::DISK_SIZE,
        |t, b| LpMetadataPartition::parse(t, b))?;
    let extents = parse_table(tables, &header.extents, LpMetadataExtent::DISK_SIZE,
        |t, b| LpMetadataExtent::parse(t, b))?;
    let groups = parse_table(tables, &header.groups, LpMetadataPartitionGroup::DISK_SIZE,
        |t, b| LpMetadataPartitionGroup::parse(t, b))?;
    let block_devices = parse_table(tables, &header.block_devices, LpMetadataBlockDevice::DISK_SIZE,
        |t, b| LpMetadataBlockDevice::parse(t, b))?;

    Ok((header, partitions, extents, groups, block_devices))
}

/// Compute the SHA-256 checksum for a metadata header (checksum field zeroed).
fn compute_header_checksum(header: &LpMetadataHeader) -> FsResult<[u8; 32]> {
    let mut bytes = header.to_bytes();
    // Zero the checksum field (bytes 12..44)
    for b in bytes[12..44].iter_mut() {
        *b = 0;
    }
    Ok(sha256(&bytes))
}

/// Generic table parser: entry_size from descriptor is authoritative.
fn parse_table<T, F>(
    tables: &[u8],
    desc: &LpMetadataTableDescriptor,
    _expected_entry_size: usize,
    parse_fn: F,
) -> FsResult<Vec<T>>
where
    F: Fn(&[u8], usize) -> FsResult<T>,
{
    let mut out = Vec::with_capacity(desc.num_entries as usize);
    let entry_size = desc.entry_size as usize;
    if entry_size == 0 {
        return Ok(out);
    }
    for i in 0..desc.num_entries as usize {
        let base = desc.offset as usize + i * entry_size;
        if base + entry_size > tables.len() {
            return Err(FsError::OutOfBounds {
                offset: (base + entry_size) as u64,
                size: tables.len() as u64,
            });
        }
        out.push(parse_fn(tables, base)?);
    }
    Ok(out)
}

// ── Public helpers ────────────────────────────────────────────────────────────

/// Open and parse LP metadata from a raw or sparse super.img file.
/// If sparse, unsparsed to a temp file first.
pub fn open_super_img(path: &Path) -> FsResult<LpMetadata> {
    let raw_data = maybe_unsparse(path)?;
    parse_metadata(&raw_data)
}

/// Read a file (up to 512 MiB of the start that contains metadata) or
/// detect sparse and unsparse to a temporary file.
fn maybe_unsparse(path: &Path) -> FsResult<Vec<u8>> {
    use crate::sparse::is_sparse_image;
    use std::io::{Read, Seek, SeekFrom};

    let mut f = std::fs::File::open(path)?;
    let mut header = [0u8; 4];
    f.read_exact(&mut header)?;

    if is_sparse_image(&header) {
        // Partially decode sparse blocks — only need first ~1MB for LP metadata
        f.seek(SeekFrom::Start(0))?;
        let reader = android_sparse::Reader::new(&mut f).map_err(|e| {
            FsError::InvalidFormat(format!("Failed to parse sparse header: {}", e))
        })?;

        // Accumulate raw data until we have enough for LP metadata
        let mut raw = Vec::new();
        const METADATA_LIMIT: usize = 2 * 1024 * 1024; // 2MB should be more than enough

        for block_result in reader {
            let block = block_result.map_err(|e| {
                FsError::InvalidFormat(format!("Sparse block error: {}", e))
            })?;
            match block {
                android_sparse::Block::Fill(value) => {
                    // Fill block: repeat the 4-byte pattern for one block (4096 bytes)
                    for _ in 0..android_sparse::Block::SIZE / 4 {
                        raw.extend_from_slice(&value);
                    }
                }
                android_sparse::Block::Raw(data) => {
                    raw.extend_from_slice(&*data);
                }
                android_sparse::Block::Skip => {
                    // Skip block: zero-fill one block
                    raw.resize(raw.len() + android_sparse::Block::SIZE as usize, 0);
                }
                android_sparse::Block::Crc32(_) => {}
            }
            if raw.len() >= METADATA_LIMIT {
                break;
            }
        }
        Ok(raw)
    } else {
        // Raw image — read only the metadata region to avoid loading the full ~9GB
        // We need: geometry (4 KiB @ 4096) + metadata slots
        // Read the geometry first to know how much to load
        const INITIAL_READ: u64 = 16 * 1024; // 16 KiB covers both geometry copies
        let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let to_read = INITIAL_READ.min(file_len) as usize;

        f.seek(SeekFrom::Start(0))?;
        let mut initial = vec![0u8; to_read];
        f.read_exact(&mut initial)?;

        // Parse geometry to determine full metadata extent
        let geom = read_geometry(&initial)?;
        let slot_count = geom.metadata_slot_count;
        let max_size = geom.metadata_max_size as u64;
        let meta_end = geom.backup_metadata_offset(slot_count - 1) + max_size;
        let meta_end = meta_end as usize;

        if meta_end > initial.len() {
            let mut full = vec![0u8; meta_end];
            f.seek(SeekFrom::Start(0))?;
            f.read_exact(&mut full)?;
            Ok(full)
        } else {
            Ok(initial)
        }
    }
}

fn open_raw_file_for_metadata(path: &Path) -> FsResult<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    const INITIAL_READ: u64 = 16 * 1024;

    let mut f = std::fs::File::open(path)?;
    let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let to_read = INITIAL_READ.min(file_len) as usize;

    let mut initial = vec![0u8; to_read];
    f.read_exact(&mut initial)?;

    let geom = read_geometry(&initial)?;
    let slot_count = geom.metadata_slot_count;
    let max_size = geom.metadata_max_size as u64;
    let meta_end = geom.backup_metadata_offset(slot_count - 1) + max_size;
    let meta_end = meta_end as usize;

    if meta_end > initial.len() {
        let mut full = vec![0u8; meta_end];
        f.seek(SeekFrom::Start(0))?;
        f.read_exact(&mut full)?;
        Ok(full)
    } else {
        Ok(initial)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid raw super image with one partition.
    fn make_test_super_raw() -> Vec<u8> {
        use super::super::builder::build_metadata_blob;
        use super::super::types::*;

        // --- Geometry ---
        let metadata_max_size: u32 = 65536;
        let metadata_slot_count: u32 = 1;

        let mut geom = LpMetadataGeometry {
            magic: LP_METADATA_GEOMETRY_MAGIC,
            struct_size: LP_GEOMETRY_STRUCT_SIZE,
            checksum: [0u8; 32],
            metadata_max_size,
            metadata_slot_count,
            logical_block_size: 4096,
        };
        let chk = geom.compute_checksum();
        geom.checksum = chk;

        // --- Partition group ---
        let groups = vec![LpMetadataPartitionGroup {
            name: "default".to_string(),
            flags: 0,
            maximum_size: 0,
        }];

        // --- Block device ---
        let device_size: u64 = 8 * 1024 * 1024 * 1024; // 8 GiB
        let first_logical_sector: u64 = 2048; // typical
        let block_devices = vec![LpMetadataBlockDevice {
            first_logical_sector,
            alignment: 1048576,
            alignment_offset: 0,
            size: device_size,
            partition_name: "super".to_string(),
            flags: 0,
        }];

        // --- Partition and extent ---
        let partition_size_bytes: u64 = 512 * 1024; // 512 KiB
        let num_sectors = partition_size_bytes / 512;
        let extents = vec![LpMetadataExtent {
            num_sectors,
            target_type: LP_TARGET_TYPE_LINEAR,
            target_data: first_logical_sector,
            target_source: 0,
        }];

        let partitions = vec![LpMetadataPartition {
            name: "system".to_string(),
            attributes: 0,
            first_extent_index: 0,
            num_extents: 1,
            group_index: 0,
        }];

        let blob = build_metadata_blob(&partitions, &extents, &groups, &block_devices).unwrap();

        // Assemble image
        let meta_start = LpMetadataGeometry::DISK_SIZE as u64 * 3; // after 2 geometry copies
        let image_size = meta_start + (metadata_slot_count as u64) * (metadata_max_size as u64) * 2;
        let mut img = vec![0u8; image_size as usize];

        let geom_bytes = geom.to_bytes();
        let off1 = LP_GEOMETRY_OFFSET as usize;
        let off2 = LP_GEOMETRY_BACKUP_OFFSET as usize;
        img[off1..off1 + LpMetadataGeometry::DISK_SIZE].copy_from_slice(&geom_bytes);
        img[off2..off2 + LpMetadataGeometry::DISK_SIZE].copy_from_slice(&geom_bytes);

        // Write slot 0 (primary)
        let slot_off = geom.primary_metadata_offset(0) as usize;
        let end = slot_off + blob.len().min(metadata_max_size as usize);
        img[slot_off..end].copy_from_slice(&blob[..end - slot_off]);

        img
    }

    #[test]
    fn test_parse_synthetic_super() {
        let img = make_test_super_raw();
        let meta = parse_metadata(&img).expect("should parse synthetic super");
        assert_eq!(meta.partitions.len(), 1);
        assert_eq!(meta.partitions[0].name, "system");
        assert_eq!(meta.extents.len(), 1);
        assert_eq!(meta.groups[0].name, "default");
        assert_eq!(meta.block_devices[0].partition_name, "super");
    }

    #[test]
    fn test_geometry_checksum_roundtrip() {
        let mut geom = LpMetadataGeometry {
            magic: LP_METADATA_GEOMETRY_MAGIC,
            struct_size: LP_GEOMETRY_STRUCT_SIZE,
            checksum: [0u8; 32],
            metadata_max_size: 65536,
            metadata_slot_count: 3,
            logical_block_size: 4096,
        };
        let chk = geom.compute_checksum();
        geom.checksum = chk;
        let chk2 = geom.compute_checksum();
        assert_eq!(chk, chk2, "checksum should be stable");
    }

    #[test]
    fn test_geometry_bad_magic() {
        let mut data = vec![0u8; LpMetadataGeometry::DISK_SIZE];
        le_u32_write(&mut data, 0, 0xDEADBEEF);
        let err = LpMetadataGeometry::parse(&data);
        assert!(matches!(err, Err(FsError::InvalidMagic { .. })));
    }

    fn le_u32_write(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

}
