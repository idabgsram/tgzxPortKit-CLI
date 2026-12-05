use crate::error::{FsError, FsResult};
use serde::Serialize;

// ── Magic numbers ─────────────────────────────────────────────────────────────

/// LpMetadataGeometry magic: "gDla" LE = 0x616C4467
pub const LP_METADATA_GEOMETRY_MAGIC: u32 = 0x616C4467;
/// LpMetadataHeader magic: "0PLA" LE = 0x414C5030
pub const LP_METADATA_HEADER_MAGIC: u32 = 0x414C5030;

/// The two on-disk geometry copies start at these raw offsets.
pub const LP_GEOMETRY_OFFSET: u64 = 4096;
pub const LP_GEOMETRY_BACKUP_OFFSET: u64 = 8192;

/// Geometry struct_size on disk
pub const LP_GEOMETRY_STRUCT_SIZE: u32 = 52;

/// LpMetadataHeader current versions
pub const LP_METADATA_MAJOR_VERSION: u16 = 10;
pub const LP_METADATA_MINOR_VERSION: u16 = 2;

/// Target type values
pub const LP_TARGET_TYPE_LINEAR: u32 = 0;

/// Attribute flags for partitions
pub const LP_PARTITION_ATTR_READONLY: u32 = 0x1;

// ── On-disk geometry ──────────────────────────────────────────────────────────

/// Parsed LP metadata geometry (stored at raw offsets 4096 and 8192).
#[derive(Debug, Clone, Serialize)]
pub struct LpMetadataGeometry {
    pub magic: u32,
    pub struct_size: u32,
    /// SHA-256 of the rest of the struct (with checksum zeroed)
    pub checksum: [u8; 32],
    /// Maximum size of a single metadata slot in bytes
    pub metadata_max_size: u32,
    /// Number of metadata slots (A/B = 2, VAB = 3)
    pub metadata_slot_count: u32,
    /// Logical block size (always 4096)
    pub logical_block_size: u32,
}

impl LpMetadataGeometry {
    pub const DISK_SIZE: usize = 4096; // padded to 4 KiB on disk

    /// Parse geometry from a 4096-byte slice.
    pub fn parse(data: &[u8]) -> FsResult<Self> {
        if data.len() < Self::DISK_SIZE {
            return Err(FsError::InvalidFormat(
                format!("Geometry slice too small: {} < {}", data.len(), Self::DISK_SIZE),
            ));
        }
        let magic = le_u32(data, 0);
        if magic != LP_METADATA_GEOMETRY_MAGIC {
            return Err(FsError::InvalidMagic {
                expected: LP_METADATA_GEOMETRY_MAGIC,
                found: magic,
            });
        }
        let struct_size = le_u32(data, 4);
        if struct_size != LP_GEOMETRY_STRUCT_SIZE {
            return Err(FsError::InvalidFormat(
                format!("Unexpected geometry struct_size: {struct_size}"),
            ));
        }
        let mut checksum = [0u8; 32];
        checksum.copy_from_slice(&data[8..40]);

        let metadata_max_size = le_u32(data, 40);
        let metadata_slot_count = le_u32(data, 44);
        let logical_block_size = le_u32(data, 48);

        Ok(Self {
            magic,
            struct_size,
            checksum,
            metadata_max_size,
            metadata_slot_count,
            logical_block_size,
        })
    }

    /// Serialize geometry to bytes (52 bytes struct, zero-padded to 4096).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = vec![0u8; Self::DISK_SIZE];
        write_le_u32(&mut buf, 0, self.magic);
        write_le_u32(&mut buf, 4, self.struct_size);
        buf[8..40].copy_from_slice(&self.checksum);
        write_le_u32(&mut buf, 40, self.metadata_max_size);
        write_le_u32(&mut buf, 44, self.metadata_slot_count);
        write_le_u32(&mut buf, 48, self.logical_block_size);
        buf
    }

    /// Compute the SHA-256 checksum for this geometry struct (checksum field zeroed).
    pub fn compute_checksum(&self) -> [u8; 32] {
        let mut buf = self.to_bytes();
        // Zero the checksum field before hashing
        for b in buf[8..40].iter_mut() {
            *b = 0;
        }
        sha256(&buf[..LP_GEOMETRY_STRUCT_SIZE as usize])
    }

    /// Return raw byte offset for metadata slot `slot` (primary copy).
    pub fn primary_metadata_offset(&self, slot: u32) -> u64 {
        // Primary metadata copies begin after the two geometry blocks
        // i.e. at raw offset 4096 * 3 = 12288
        let base = LP_GEOMETRY_BACKUP_OFFSET + 4096;
        base + (slot as u64) * (self.metadata_max_size as u64)
    }

    /// Return raw byte offset for metadata slot `slot` (backup copy).
    pub fn backup_metadata_offset(&self, slot: u32) -> u64 {
        let primary_end = self.primary_metadata_offset(0)
            + (self.metadata_slot_count as u64) * (self.metadata_max_size as u64);
        primary_end + (slot as u64) * (self.metadata_max_size as u64)
    }
}

// ── Table descriptor ──────────────────────────────────────────────────────────

/// 12-byte table descriptor within the metadata header.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct LpMetadataTableDescriptor {
    /// Byte offset relative to the start of the tables blob
    pub offset: u32,
    pub num_entries: u32,
    pub entry_size: u32,
}

impl LpMetadataTableDescriptor {
    pub const DISK_SIZE: usize = 12;

    pub fn parse(data: &[u8], base: usize) -> FsResult<Self> {
        if data.len() < base + Self::DISK_SIZE {
            return Err(FsError::OutOfBounds {
                offset: (base + Self::DISK_SIZE) as u64,
                size: data.len() as u64,
            });
        }
        Ok(Self {
            offset: le_u32(data, base),
            num_entries: le_u32(data, base + 4),
            entry_size: le_u32(data, base + 8),
        })
    }

    pub fn write_to(&self, buf: &mut Vec<u8>) {
        let pos = buf.len();
        buf.extend_from_slice(&[0u8; Self::DISK_SIZE]);
        write_le_u32(buf, pos, self.offset);
        write_le_u32(buf, pos + 4, self.num_entries);
        write_le_u32(buf, pos + 8, self.entry_size);
    }
}

// ── Metadata header ───────────────────────────────────────────────────────────

/// The variable-size LP metadata header.
#[derive(Debug, Clone, Serialize)]
pub struct LpMetadataHeader {
    pub magic: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub header_size: u32,
    pub checksum: [u8; 32],
    pub tables_size: u32,
    pub tables_checksum: [u8; 32],
    pub partitions: LpMetadataTableDescriptor,
    pub extents: LpMetadataTableDescriptor,
    pub groups: LpMetadataTableDescriptor,
    pub block_devices: LpMetadataTableDescriptor,
    pub flags: u32,
}

impl LpMetadataHeader {
    /// Minimum header size (version 10.0 without flags field)
    pub const MIN_SIZE: usize = 120;

    /// Parse header from a slot blob.  `data` is the entire slot buffer.
    pub fn parse(data: &[u8]) -> FsResult<Self> {
        if data.len() < Self::MIN_SIZE {
            return Err(FsError::InvalidFormat(
                format!("Metadata header blob too small: {}", data.len()),
            ));
        }
        let magic = le_u32(data, 0);
        if magic != LP_METADATA_HEADER_MAGIC {
            return Err(FsError::InvalidMagic {
                expected: LP_METADATA_HEADER_MAGIC,
                found: magic,
            });
        }
        let major_version = le_u16(data, 4);
        let minor_version = le_u16(data, 6);
        let header_size = le_u32(data, 8) as usize;
        if header_size < Self::MIN_SIZE || header_size > data.len() {
            return Err(FsError::InvalidFormat(
                format!("Header size {header_size} is out of range"),
            ));
        }

        let mut checksum = [0u8; 32];
        checksum.copy_from_slice(&data[12..44]);

        let tables_size = le_u32(data, 44);

        let mut tables_checksum = [0u8; 32];
        tables_checksum.copy_from_slice(&data[48..80]);

        let partitions = LpMetadataTableDescriptor::parse(data, 80)?;
        let extents = LpMetadataTableDescriptor::parse(data, 92)?;
        let groups = LpMetadataTableDescriptor::parse(data, 104)?;
        let block_devices = LpMetadataTableDescriptor::parse(data, 116)?;

        let flags = if header_size >= 132 { le_u32(data, 128) } else { 0 };

        Ok(Self {
            magic,
            major_version,
            minor_version,
            header_size: header_size as u32,
            checksum,
            tables_size,
            tables_checksum,
            partitions,
            extents,
            groups,
            block_devices,
            flags,
        })
    }

    /// Serialize header to bytes (header_size long).
    pub fn to_bytes(&self) -> Vec<u8> {
        let sz = self.header_size as usize;
        let mut buf = vec![0u8; sz];
        write_le_u32(&mut buf, 0, self.magic);
        write_le_u16(&mut buf, 4, self.major_version);
        write_le_u16(&mut buf, 6, self.minor_version);
        write_le_u32(&mut buf, 8, self.header_size);
        buf[12..44].copy_from_slice(&self.checksum);
        write_le_u32(&mut buf, 44, self.tables_size);
        buf[48..80].copy_from_slice(&self.tables_checksum);
        self.partitions.write_to_slice(&mut buf[80..92]);
        self.extents.write_to_slice(&mut buf[92..104]);
        self.groups.write_to_slice(&mut buf[104..116]);
        self.block_devices.write_to_slice(&mut buf[116..128]);
        if sz >= 132 {
            write_le_u32(&mut buf, 128, self.flags);
        }
        buf
    }
}

impl LpMetadataTableDescriptor {
    fn write_to_slice(&self, dst: &mut [u8]) {
        write_le_u32_slice(dst, 0, self.offset);
        write_le_u32_slice(dst, 4, self.num_entries);
        write_le_u32_slice(dst, 8, self.entry_size);
    }
}

// ── Partition ─────────────────────────────────────────────────────────────────

/// One entry in the partition table.
#[derive(Debug, Clone, Serialize)]
pub struct LpMetadataPartition {
    /// Null-padded UTF-8 partition name (up to 35 chars + null).
    pub name: String,
    /// Attribute flags (bit 0: read-only).
    pub attributes: u32,
    pub first_extent_index: u32,
    pub num_extents: u32,
    pub group_index: u32,
}

impl LpMetadataPartition {
    pub const DISK_SIZE: usize = 52;

    pub fn parse(data: &[u8], base: usize) -> FsResult<Self> {
        if data.len() < base + Self::DISK_SIZE {
            return Err(FsError::OutOfBounds {
                offset: (base + Self::DISK_SIZE) as u64,
                size: data.len() as u64,
            });
        }
        let name = parse_name(&data[base..base + 36]);
        let attributes = le_u32(data, base + 36);
        let first_extent_index = le_u32(data, base + 40);
        let num_extents = le_u32(data, base + 44);
        let group_index = le_u32(data, base + 48);
        Ok(Self { name, attributes, first_extent_index, num_extents, group_index })
    }

    pub fn write_to(&self, buf: &mut Vec<u8>) {
        let start = buf.len();
        buf.extend_from_slice(&[0u8; Self::DISK_SIZE]);
        write_name(&mut buf[start..start + 36], &self.name);
        write_le_u32(buf, start + 36, self.attributes);
        write_le_u32(buf, start + 40, self.first_extent_index);
        write_le_u32(buf, start + 44, self.num_extents);
        write_le_u32(buf, start + 48, self.group_index);
    }

    pub fn is_readonly(&self) -> bool {
        self.attributes & LP_PARTITION_ATTR_READONLY != 0
    }
}

// ── Extent ────────────────────────────────────────────────────────────────────

/// One extent entry (mapping a range of sectors on a block device).
#[derive(Debug, Clone, Copy, Serialize)]
pub struct LpMetadataExtent {
    /// Length of this extent in 512-byte sectors.
    pub num_sectors: u64,
    /// Target type (0 = linear).
    pub target_type: u32,
    /// Byte offset of the data on the target device, expressed in 512-byte sectors.
    pub target_data: u64,
    /// Index into the block_devices table.
    pub target_source: u32,
}

impl LpMetadataExtent {
    pub const DISK_SIZE: usize = 24;

    pub fn parse(data: &[u8], base: usize) -> FsResult<Self> {
        if data.len() < base + Self::DISK_SIZE {
            return Err(FsError::OutOfBounds {
                offset: (base + Self::DISK_SIZE) as u64,
                size: data.len() as u64,
            });
        }
        Ok(Self {
            num_sectors: le_u64(data, base),
            target_type: le_u32(data, base + 8),
            target_data: le_u64(data, base + 12),
            target_source: le_u32(data, base + 20),
        })
    }

    pub fn write_to(&self, buf: &mut Vec<u8>) {
        let start = buf.len();
        buf.extend_from_slice(&[0u8; Self::DISK_SIZE]);
        write_le_u64(buf, start, self.num_sectors);
        write_le_u32(buf, start + 8, self.target_type);
        write_le_u64(buf, start + 12, self.target_data);
        write_le_u32(buf, start + 20, self.target_source);
    }

    pub fn size_bytes(&self) -> u64 {
        self.num_sectors * 512
    }
}

// ── Partition group ───────────────────────────────────────────────────────────

/// One entry in the partition groups table.
#[derive(Debug, Clone, Serialize)]
pub struct LpMetadataPartitionGroup {
    pub name: String,
    pub flags: u32,
    pub maximum_size: u64,
}

impl LpMetadataPartitionGroup {
    pub const DISK_SIZE: usize = 48;

    pub fn parse(data: &[u8], base: usize) -> FsResult<Self> {
        if data.len() < base + Self::DISK_SIZE {
            return Err(FsError::OutOfBounds {
                offset: (base + Self::DISK_SIZE) as u64,
                size: data.len() as u64,
            });
        }
        Ok(Self {
            name: parse_name(&data[base..base + 36]),
            flags: le_u32(data, base + 36),
            maximum_size: le_u64(data, base + 40),
        })
    }

    pub fn write_to(&self, buf: &mut Vec<u8>) {
        let start = buf.len();
        buf.extend_from_slice(&[0u8; Self::DISK_SIZE]);
        write_name(&mut buf[start..start + 36], &self.name);
        write_le_u32(buf, start + 36, self.flags);
        write_le_u64(buf, start + 40, self.maximum_size);
    }
}

// ── Block device ──────────────────────────────────────────────────────────────

/// One entry in the block devices table.
#[derive(Debug, Clone, Serialize)]
pub struct LpMetadataBlockDevice {
    pub first_logical_sector: u64,
    pub alignment: u32,
    pub alignment_offset: u32,
    pub size: u64,
    pub partition_name: String,
    pub flags: u32,
}

impl LpMetadataBlockDevice {
    pub const DISK_SIZE: usize = 64;

    pub fn parse(data: &[u8], base: usize) -> FsResult<Self> {
        if data.len() < base + Self::DISK_SIZE {
            return Err(FsError::OutOfBounds {
                offset: (base + Self::DISK_SIZE) as u64,
                size: data.len() as u64,
            });
        }
        Ok(Self {
            first_logical_sector: le_u64(data, base),
            alignment: le_u32(data, base + 8),
            alignment_offset: le_u32(data, base + 12),
            size: le_u64(data, base + 16),
            partition_name: parse_name(&data[base + 24..base + 60]),
            flags: le_u32(data, base + 60),
        })
    }

    pub fn write_to(&self, buf: &mut Vec<u8>) {
        let start = buf.len();
        buf.extend_from_slice(&[0u8; Self::DISK_SIZE]);
        write_le_u64(buf, start, self.first_logical_sector);
        write_le_u32(buf, start + 8, self.alignment);
        write_le_u32(buf, start + 12, self.alignment_offset);
        write_le_u64(buf, start + 16, self.size);
        write_name(&mut buf[start + 24..start + 60], &self.partition_name);
        write_le_u32(buf, start + 60, self.flags);
    }
}

// ── Parsed metadata (all tables) ─────────────────────────────────────────────

/// Fully-parsed LP metadata for one slot.
#[derive(Debug, Clone, Serialize)]
pub struct LpMetadata {
    pub geometry: LpMetadataGeometry,
    pub header: LpMetadataHeader,
    pub partitions: Vec<LpMetadataPartition>,
    pub extents: Vec<LpMetadataExtent>,
    pub groups: Vec<LpMetadataPartitionGroup>,
    pub block_devices: Vec<LpMetadataBlockDevice>,
}

impl LpMetadata {
    /// Total size of the partition named `name`, in bytes (sum over all its extents).
    pub fn partition_size(&self, name: &str) -> Option<u64> {
        let p = self.partitions.iter().find(|p| p.name == name)?;
        let total = (0..p.num_extents)
            .map(|i| {
                let idx = (p.first_extent_index + i) as usize;
                self.extents.get(idx).map(|e| e.size_bytes()).unwrap_or(0)
            })
            .sum();
        Some(total)
    }

    /// Return extents belonging to `partition`.
    pub fn partition_extents(&self, p: &LpMetadataPartition) -> Vec<&LpMetadataExtent> {
        (0..p.num_extents)
            .filter_map(|i| self.extents.get((p.first_extent_index + i) as usize))
            .collect()
    }
}

// ── Little-endian helpers ─────────────────────────────────────────────────────

#[inline]
pub fn le_u16(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([data[off], data[off + 1]])
}

#[inline]
pub fn le_u32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

#[inline]
pub fn le_u64(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        data[off], data[off + 1], data[off + 2], data[off + 3],
        data[off + 4], data[off + 5], data[off + 6], data[off + 7],
    ])
}

#[inline]
pub fn write_le_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn write_le_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn write_le_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn write_le_u32_slice(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Parse a null-padded fixed-length name field into a String.
pub fn parse_name(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Write a name into a fixed-length null-padded buffer.
pub fn write_name(dst: &mut [u8], name: &str) {
    let bytes = name.as_bytes();
    let n = bytes.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&bytes[..n]);
    // remaining bytes are already zero
}

/// Compute SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Sha256, Digest};
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}
