use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use crate::error::{FsError, FsResult};
use super::types::*;

// ── Public API types ──────────────────────────────────────────────────────────

/// Arguments for lpmake — equivalent to the lpmake CLI tool.
pub struct LpMakeArgs {
    /// Total size of the super block device in bytes.
    pub device_size: u64,
    /// Maximum size of one metadata slot in bytes (e.g. 65536).
    pub metadata_size: u32,
    /// Number of metadata slots (1 for non-A/B, 2 for A/B, 3 for VAB).
    pub metadata_slots: u32,
    /// Produce a sparse output image.
    pub sparse: bool,
    /// Set the Virtual A/B flag in the block device descriptor.
    pub virtual_ab: bool,
    /// Partition groups.
    pub groups: Vec<LpGroup>,
    /// Partitions (must reference a declared group).
    pub partitions: Vec<LpPartition>,
    /// Map from partition name to source image path.
    pub images: HashMap<String, PathBuf>,
}

/// A partition group (capacity pool).
pub struct LpGroup {
    pub name: String,
    /// 0 means unlimited.
    pub max_size: u64,
}

/// A partition definition.
pub struct LpPartition {
    pub name: String,
    pub readonly: bool,
    /// Exact size in bytes (must be a multiple of 512).
    pub size: u64,
    /// Must match an `LpGroup::name`.
    pub group: String,
}

// ── lpmake entry point ────────────────────────────────────────────────────────

/// Build a super.img from scratch.
///
/// Writes LP metadata followed by the raw partition data.
/// If `args.sparse` is false a plain raw image is written.
pub fn lpmake(args: &LpMakeArgs, output: &Path) -> FsResult<()> {
    // ── Validate ──────────────────────────────────────────────────────────────
    if args.metadata_slots == 0 {
        return Err(FsError::InvalidFormat("metadata_slots must be >= 1".into()));
    }
    for p in &args.partitions {
        if p.size % 512 != 0 {
            return Err(FsError::InvalidFormat(
                format!("Partition '{}' size {} is not a multiple of 512", p.name, p.size),
            ));
        }
        if !args.groups.iter().any(|g| g.name == p.group) {
            return Err(FsError::InvalidFormat(
                format!("Partition '{}' references unknown group '{}'", p.name, p.group),
            ));
        }
    }

    // ── Layout: where does partition data start? ──────────────────────────────
    // Geometry (2 × 4 KiB) + primary + backup metadata slots
    let metadata_region =
        3 * 4096u64  // reserved + 2× geometry
        + 2 * (args.metadata_slots as u64) * (args.metadata_size as u64);

    // Align up to 1 MiB
    let align = 1024 * 1024u64;
    let data_start = (metadata_region + align - 1) / align * align;
    let first_logical_sector = data_start / 512;

    // ── Assign extents ────────────────────────────────────────────────────────
    let mut extents: Vec<LpMetadataExtent> = Vec::new();
    let mut partitions: Vec<LpMetadataPartition> = Vec::new();

    let mut sector_cursor = first_logical_sector;
    for lp in &args.partitions {
        let first_extent_index = extents.len() as u32;
        let num_extents = if lp.size > 0 { 1u32 } else { 0u32 };
        if lp.size > 0 {
            let num_sectors = lp.size / 512;
            extents.push(LpMetadataExtent {
                num_sectors,
                target_type: LP_TARGET_TYPE_LINEAR,
                target_data: sector_cursor,
                target_source: 0,
            });
            sector_cursor += num_sectors;
        }
        let group_index = args.groups.iter().position(|g| g.name == lp.group).unwrap_or(0) as u32;
        partitions.push(LpMetadataPartition {
            name: lp.name.clone(),
            attributes: if lp.readonly { LP_PARTITION_ATTR_READONLY } else { 0 },
            first_extent_index,
            num_extents,
            group_index,
        });
    }

    let groups: Vec<LpMetadataPartitionGroup> = args.groups.iter().map(|g| {
        LpMetadataPartitionGroup { name: g.name.clone(), flags: 0, maximum_size: g.max_size }
    }).collect();

    let block_devices = vec![LpMetadataBlockDevice {
        first_logical_sector,
        alignment: 1048576,
        alignment_offset: 0,
        size: args.device_size,
        partition_name: "super".to_string(),
        flags: 0, // Block device flags are always 0
    }];

    // ── Build metadata blob ───────────────────────────────────────────────────
    let header_flags = if args.virtual_ab { 1u32 } else { 0u32 };
    let blob = build_metadata_blob_with_flags(&partitions, &extents, &groups, &block_devices, header_flags)?;
    if blob.len() > args.metadata_size as usize {
        return Err(FsError::InvalidFormat(format!(
            "Metadata blob {} bytes exceeds metadata_size {}",
            blob.len(), args.metadata_size
        )));
    }

    // ── Geometry ──────────────────────────────────────────────────────────────
    let mut geom = LpMetadataGeometry {
        magic: LP_METADATA_GEOMETRY_MAGIC,
        struct_size: LP_GEOMETRY_STRUCT_SIZE,
        checksum: [0u8; 32],
        metadata_max_size: args.metadata_size,
        metadata_slot_count: args.metadata_slots,
        logical_block_size: 4096,
    };
    geom.checksum = geom.compute_checksum();
    let geom_bytes = geom.to_bytes();

    // ── Write output ──────────────────────────────────────────────────────────
    if args.sparse {
        write_sparse_super(
            output, &geom, &geom_bytes, &blob, args, &partitions, &extents, data_start,
        )
    } else {
        write_raw_super(
            output, &geom, &geom_bytes, &blob, args, &partitions, &extents, data_start,
        )
    }
}

fn write_raw_super(
    output: &Path,
    _geom: &LpMetadataGeometry,
    geom_bytes: &[u8],
    blob: &[u8],
    args: &LpMakeArgs,
    partitions: &[LpMetadataPartition],
    extents: &[LpMetadataExtent],
    data_start: u64,
) -> FsResult<()> {
    use std::fs::File;

    let mut f = File::create(output)?;

    // Reserved block (4 KiB zeros)
    write_zeros(&mut f, 4096)?;

    // Primary geometry
    f.write_all(geom_bytes)?;

    // Backup geometry
    f.write_all(geom_bytes)?;

    // Primary metadata slots
    let slot_buf = padded_slot(blob, args.metadata_size as usize);
    for _ in 0..args.metadata_slots {
        f.write_all(&slot_buf)?;
    }
    // Backup metadata slots
    for _ in 0..args.metadata_slots {
        f.write_all(&slot_buf)?;
    }

    // Pad up to data_start
    let written = 4096u64
        + 2 * 4096u64
        + 2 * (args.metadata_slots as u64) * (args.metadata_size as u64);
    if data_start > written {
        write_zeros(&mut f, (data_start - written) as usize)?;
    }

    // Write partition data
    for p in partitions {
        if let Some(img_path) = args.images.get(&p.name) {
            let img_data = std::fs::read(img_path)?;
            f.write_all(&img_data)?;
            // Pad to sector boundary
            let rem = img_data.len() % 512;
            if rem != 0 {
                write_zeros(&mut f, 512 - rem)?;
            }
        } else {
            // No source image: write zeros for the allocated extent
            for i in 0..p.num_extents {
                if let Some(ext) = extents.get((p.first_extent_index + i) as usize) {
                    write_zeros(&mut f, ext.size_bytes() as usize)?;
                }
            }
        }
    }

    Ok(())
}

/// Sparse chunk kind for inline sparse building.
#[derive(Debug)]
enum SparseChunkKind {
    Raw(Vec<u8>),
    Fill(u32),
    DontCare,
}

/// A merged sparse chunk with block count.
#[derive(Debug)]
struct SparseChunk {
    kind: SparseChunkKind,
    block_count: u32,
}

/// Classify a 4 KiB block as DONT_CARE, FILL, or RAW.
/// Used for metadata regions where zero blocks can safely be DONT_CARE.
fn classify_sparse_block(block: &[u8]) -> SparseChunkKind {
    debug_assert_eq!(block.len() % 4, 0);
    if block.iter().all(|&b| b == 0) {
        return SparseChunkKind::DontCare;
    }
    let fill_val = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
    if block.chunks_exact(4).all(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]) == fill_val) {
        return SparseChunkKind::Fill(fill_val);
    }
    SparseChunkKind::Raw(block.to_vec())
}

/// Classify a 4 KiB block for partition data — zero blocks become FILL(0)
/// instead of DONT_CARE so partition size is preserved when unsparse'd.
fn classify_partition_block(block: &[u8]) -> SparseChunkKind {
    debug_assert_eq!(block.len() % 4, 0);
    let fill_val = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
    if block.chunks_exact(4).all(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]) == fill_val) {
        return SparseChunkKind::Fill(fill_val);
    }
    SparseChunkKind::Raw(block.to_vec())
}

/// Push N zero-fill blocks, coalescing with the previous chunk if possible.
fn push_fill_zero_blocks(chunks: &mut Vec<SparseChunk>, count: u32) {
    if count == 0 {
        return;
    }
    if let Some(last) = chunks.last_mut() {
        if matches!(last.kind, SparseChunkKind::Fill(0)) {
            last.block_count += count;
            return;
        }
    }
    chunks.push(SparseChunk { kind: SparseChunkKind::Fill(0), block_count: count });
}

/// Push N DONT_CARE blocks, coalescing with the previous chunk if possible.
fn push_dont_care_blocks(chunks: &mut Vec<SparseChunk>, count: u32) {
    if count == 0 {
        return;
    }
    if let Some(last) = chunks.last_mut() {
        if matches!(last.kind, SparseChunkKind::DontCare) {
            last.block_count += count;
            return;
        }
    }
    chunks.push(SparseChunk { kind: SparseChunkKind::DontCare, block_count: count });
}

/// Append a block-classified chunk into the running list, coalescing same-kind runs.
fn push_sparse_chunk(chunks: &mut Vec<SparseChunk>, kind: SparseChunkKind) {
    if let Some(last) = chunks.last_mut() {
        match (&mut last.kind, &kind) {
            (SparseChunkKind::DontCare, SparseChunkKind::DontCare) => {
                last.block_count += 1;
                return;
            }
            (SparseChunkKind::Fill(v1), SparseChunkKind::Fill(v2)) if *v1 == *v2 => {
                last.block_count += 1;
                return;
            }
            (SparseChunkKind::Raw(ref mut data), SparseChunkKind::Raw(ref new_data)) => {
                data.extend_from_slice(new_data);
                last.block_count += 1;
                return;
            }
            _ => {}
        }
    }
    chunks.push(SparseChunk { kind, block_count: 1 });
}

/// Write the sparse file header to the output.
fn write_sparse_header(out: &mut impl Write, block_size: u32, total_blocks: u32, total_chunks: u32) -> FsResult<()> {
    out.write_all(&0xED26FF3Au32.to_le_bytes())?; // magic
    out.write_all(&1u16.to_le_bytes())?;           // major_version
    out.write_all(&0u16.to_le_bytes())?;           // minor_version
    out.write_all(&28u16.to_le_bytes())?;          // file_hdr_sz
    out.write_all(&12u16.to_le_bytes())?;          // chunk_hdr_sz
    out.write_all(&block_size.to_le_bytes())?;
    out.write_all(&total_blocks.to_le_bytes())?;
    out.write_all(&total_chunks.to_le_bytes())?;
    out.write_all(&0u32.to_le_bytes())?;           // image_checksum (0 = not computed)
    Ok(())
}

/// Write a single sparse chunk header + data to the output.
fn write_sparse_chunk_record(out: &mut impl Write, chunk: &SparseChunk) -> FsResult<()> {
    match &chunk.kind {
        SparseChunkKind::DontCare => {
            out.write_all(&0xCAC3u16.to_le_bytes())?;
            out.write_all(&0u16.to_le_bytes())?;
            out.write_all(&chunk.block_count.to_le_bytes())?;
            out.write_all(&12u32.to_le_bytes())?;
        }
        SparseChunkKind::Fill(val) => {
            out.write_all(&0xCAC2u16.to_le_bytes())?;
            out.write_all(&0u16.to_le_bytes())?;
            out.write_all(&chunk.block_count.to_le_bytes())?;
            out.write_all(&16u32.to_le_bytes())?; // 12 header + 4 fill
            out.write_all(&val.to_le_bytes())?;
        }
        SparseChunkKind::Raw(data) => {
            let total_sz = 12u32 + data.len() as u32;
            out.write_all(&0xCAC1u16.to_le_bytes())?;
            out.write_all(&0u16.to_le_bytes())?;
            out.write_all(&chunk.block_count.to_le_bytes())?;
            out.write_all(&total_sz.to_le_bytes())?;
            out.write_all(data)?;
        }
    }
    Ok(())
}

fn write_sparse_super(
    output: &Path,
    _geom: &LpMetadataGeometry,
    geom_bytes: &[u8],
    blob: &[u8],
    args: &LpMakeArgs,
    partitions: &[LpMetadataPartition],
    extents: &[LpMetadataExtent],
    data_start: u64,
) -> FsResult<()> {
    use std::fs::File;
    use std::io::BufWriter;

    const BLOCK_SIZE: u32 = 4096;
    const BS: u64 = 4096;

    // Total blocks in the full device (sparse Size field must equal device_size)
    let total_blocks = (args.device_size / BS) as u32;

    // ── Build the metadata region as raw bytes ─────────────────────────────────
    let mut meta_region = Vec::<u8>::new();

    // Reserved block (4 KiB zeros)
    meta_region.resize(4096, 0);

    // Primary geometry + backup geometry
    meta_region.extend_from_slice(geom_bytes);
    let geom_padded_len = 4096; // geometry is padded to 4096
    if geom_bytes.len() < geom_padded_len {
        meta_region.resize(meta_region.len() + geom_padded_len - geom_bytes.len(), 0);
    }
    meta_region.extend_from_slice(geom_bytes);
    if geom_bytes.len() < geom_padded_len {
        meta_region.resize(meta_region.len() + geom_padded_len - geom_bytes.len(), 0);
    }

    // Primary metadata slots
    let slot_buf = padded_slot(blob, args.metadata_size as usize);
    for _ in 0..args.metadata_slots {
        meta_region.extend_from_slice(&slot_buf);
    }
    // Backup metadata slots
    for _ in 0..args.metadata_slots {
        meta_region.extend_from_slice(&slot_buf);
    }

    // Pad up to data_start
    if (meta_region.len() as u64) < data_start {
        meta_region.resize(data_start as usize, 0);
    }

    // ── Classify metadata region blocks ────────────────────────────────────────
    let mut chunks: Vec<SparseChunk> = Vec::new();
    {
        let mut offset = 0usize;
        while offset < meta_region.len() {
            let end = (offset + BS as usize).min(meta_region.len());
            let mut block = [0u8; 4096];
            let n = end - offset;
            block[..n].copy_from_slice(&meta_region[offset..end]);
            push_sparse_chunk(&mut chunks, classify_sparse_block(&block));
            offset += BS as usize;
        }
    }

    // ── Process each partition: read raw image data, classify blocks ──────────
    for p in partitions {
        let extent_blocks: u32 = (0..p.num_extents)
            .filter_map(|i| extents.get((p.first_extent_index + i) as usize))
            .map(|ext| (ext.size_bytes() / BS) as u32)
            .sum();

        if let Some(img_path) = args.images.get(&p.name) {
            let img_data = std::fs::read(img_path)?;
            let img_blocks = ((img_data.len() as u64 + BS - 1) / BS) as u32;

            // Classify each block of the image — use partition-aware
            // classifier so zero blocks become FILL(0), preserving
            // partition size when the sparse image is unsparse'd.
            let mut pos = 0usize;
            while pos < img_data.len() {
                let end = (pos + BS as usize).min(img_data.len());
                let mut block = [0u8; 4096];
                let n = end - pos;
                block[..n].copy_from_slice(&img_data[pos..end]);
                push_sparse_chunk(&mut chunks, classify_partition_block(&block));
                pos += BS as usize;
            }

            // Pad with zero-fill if extent is larger than image data
            // (DONT_CARE would truncate the partition when unsparse'd)
            if extent_blocks > img_blocks {
                let pad = extent_blocks - img_blocks;
                push_fill_zero_blocks(&mut chunks, pad);
            }
        } else if extent_blocks > 0 {
            // No source image: emit DONT_CARE for the full extent
            push_dont_care_blocks(&mut chunks, extent_blocks);
        }
    }

    // ── Pad remaining space to full device_size with DONT_CARE ─────────────────
    let blocks_accounted: u32 = chunks.iter().map(|c| c.block_count).sum();
    if blocks_accounted < total_blocks {
        push_dont_care_blocks(&mut chunks, total_blocks - blocks_accounted);
    }

    // ── Write sparse file ──────────────────────────────────────────────────────
    let num_chunks = chunks.len() as u32;
    let mut out = BufWriter::new(File::create(output)?);

    write_sparse_header(&mut out, BLOCK_SIZE, total_blocks, num_chunks)?;
    for chunk in &chunks {
        write_sparse_chunk_record(&mut out, chunk)?;
    }
    out.flush()?;

    Ok(())
}

// ── Internal: metadata blob construction ─────────────────────────────────────

/// Build a complete signed metadata blob (header + tables) ready to write into a slot.
pub fn build_metadata_blob(
    partitions: &[LpMetadataPartition],
    extents: &[LpMetadataExtent],
    groups: &[LpMetadataPartitionGroup],
    block_devices: &[LpMetadataBlockDevice],
) -> FsResult<Vec<u8>> {
    build_metadata_blob_with_flags(partitions, extents, groups, block_devices, 0)
}

/// Build a complete signed metadata blob with explicit header flags.
pub fn build_metadata_blob_with_flags(
    partitions: &[LpMetadataPartition],
    extents: &[LpMetadataExtent],
    groups: &[LpMetadataPartitionGroup],
    block_devices: &[LpMetadataBlockDevice],
    header_flags: u32,
) -> FsResult<Vec<u8>> {
    // ── Tables blob ───────────────────────────────────────────────────────────
    let mut tables = Vec::<u8>::new();

    let partitions_offset = 0u32;
    let partitions_count = partitions.len() as u32;
    for p in partitions {
        p.write_to(&mut tables);
    }

    let extents_offset = tables.len() as u32;
    let extents_count = extents.len() as u32;
    for e in extents {
        e.write_to(&mut tables);
    }

    let groups_offset = tables.len() as u32;
    let groups_count = groups.len() as u32;
    for g in groups {
        g.write_to(&mut tables);
    }

    let block_devices_offset = tables.len() as u32;
    let block_devices_count = block_devices.len() as u32;
    for bd in block_devices {
        bd.write_to(&mut tables);
    }

    let tables_checksum = sha256(&tables);

    // ── Header ────────────────────────────────────────────────────────────────
    // AOSP uses header_size = 256 (padded to match on-disk expectations)
    let header_size: u32 = 256;

    let mut header = LpMetadataHeader {
        magic: LP_METADATA_HEADER_MAGIC,
        major_version: LP_METADATA_MAJOR_VERSION,
        minor_version: LP_METADATA_MINOR_VERSION,
        header_size,
        checksum: [0u8; 32],
        tables_size: tables.len() as u32,
        tables_checksum,
        partitions: LpMetadataTableDescriptor {
            offset: partitions_offset,
            num_entries: partitions_count,
            entry_size: LpMetadataPartition::DISK_SIZE as u32,
        },
        extents: LpMetadataTableDescriptor {
            offset: extents_offset,
            num_entries: extents_count,
            entry_size: LpMetadataExtent::DISK_SIZE as u32,
        },
        groups: LpMetadataTableDescriptor {
            offset: groups_offset,
            num_entries: groups_count,
            entry_size: LpMetadataPartitionGroup::DISK_SIZE as u32,
        },
        block_devices: LpMetadataTableDescriptor {
            offset: block_devices_offset,
            num_entries: block_devices_count,
            entry_size: LpMetadataBlockDevice::DISK_SIZE as u32,
        },
        flags: header_flags,
    };

    // Compute header checksum (checksum field zeroed)
    let mut hbytes = header.to_bytes();
    for b in hbytes[12..44].iter_mut() {
        *b = 0;
    }
    header.checksum = sha256(&hbytes);

    let mut blob = header.to_bytes();
    blob.extend_from_slice(&tables);
    Ok(blob)
}

// ── lpunpack ──────────────────────────────────────────────────────────────────

/// Extract partition images from a super.img (raw or sparse).
///
/// Returns the list of partition names that were extracted.
pub fn lpunpack(super_img: &Path, output_dir: &Path) -> FsResult<Vec<String>> {
    use super::parser::open_super_img;
    use std::io::{Read, Seek, SeekFrom};
    use crate::sparse::{is_sparse_image, unsparse};

    std::fs::create_dir_all(output_dir)?;

    // Determine if we need to unsparse
    let raw_path: Option<PathBuf>;
    let work_path: &Path = {
        let mut hdr = [0u8; 4];
        let mut pf = std::fs::File::open(super_img)?;
        pf.read_exact(&mut hdr).ok();
        if is_sparse_image(&hdr) {
            let tmp = std::env::temp_dir().join(format!(
                "lp_unpack_{}.img",
                super_img.file_name().and_then(|n| n.to_str()).unwrap_or("super")
            ));
            unsparse(super_img, &tmp)?;
            raw_path = Some(tmp);
            raw_path.as_deref().unwrap()
        } else {
            raw_path = None;
            super_img
        }
    };

    let meta = open_super_img(work_path)?;
    let mut out_names = Vec::new();

    let mut raw_file = std::fs::File::open(work_path)?;

    for p in &meta.partitions {
        let exts = meta.partition_extents(p);
        if exts.is_empty() {
            continue;
        }

        let out_path = output_dir.join(format!("{}.img", p.name));
        let mut out_file = std::fs::File::create(&out_path)?;

        for ext in exts {
            if ext.target_type != LP_TARGET_TYPE_LINEAR {
                return Err(FsError::UnsupportedFeature(format!(
                    "Non-linear extent target_type={} for partition '{}'",
                    ext.target_type, p.name
                )));
            }
            let byte_offset = ext.target_data * 512;
            raw_file.seek(SeekFrom::Start(byte_offset))?;

            let mut remaining = ext.size_bytes() as usize;
            let mut buf = vec![0u8; 1024 * 1024]; // 1 MiB copy buffer
            while remaining > 0 {
                let n = remaining.min(buf.len());
                raw_file.read_exact(&mut buf[..n])?;
                out_file.write_all(&buf[..n])?;
                remaining -= n;
            }
        }

        out_names.push(p.name.clone());
    }

    // Clean up temp file
    if let Some(tmp) = raw_path {
        let _ = std::fs::remove_file(tmp);
    }

    Ok(out_names)
}

// ── Small helpers ─────────────────────────────────────────────────────────────

fn write_zeros<W: Write>(w: &mut W, n: usize) -> FsResult<()> {
    let zeros = vec![0u8; n];
    w.write_all(&zeros)?;
    Ok(())
}

fn padded_slot(blob: &[u8], slot_size: usize) -> Vec<u8> {
    let mut v = vec![0u8; slot_size];
    let n = blob.len().min(slot_size);
    v[..n].copy_from_slice(&blob[..n]);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::types::*;
    use super::super::parser::parse_metadata;

    fn simple_args(device_size: u64) -> LpMakeArgs {
        LpMakeArgs {
            device_size,
            metadata_size: 65536,
            metadata_slots: 1,
            sparse: false,
            virtual_ab: false,
            groups: vec![LpGroup { name: "default".into(), max_size: 0 }],
            partitions: vec![
                LpPartition {
                    name: "system".into(),
                    readonly: true,
                    size: 4096 * 10, // 10 blocks
                    group: "default".into(),
                },
            ],
            images: HashMap::new(),
        }
    }

    #[test]
    fn test_lpmake_roundtrip() {
        let tmp = std::env::temp_dir().join("test_lpmake_out.img");
        let args = simple_args(512 * 1024 * 1024);
        lpmake(&args, &tmp).expect("lpmake should succeed");

        // Parse it back
        let data = std::fs::read(&tmp).expect("read output image");
        let meta = parse_metadata(&data).expect("parse lpmake output");

        assert_eq!(meta.partitions.len(), 1);
        assert_eq!(meta.partitions[0].name, "system");
        assert!(meta.partitions[0].is_readonly());
        assert_eq!(meta.partition_size("system"), Some(4096 * 10));

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_lpmake_sparse_roundtrip() {
        let tmp = std::env::temp_dir().join("test_lpmake_sparse_out.img");
        let mut args = simple_args(512 * 1024 * 1024);
        args.sparse = true;
        lpmake(&args, &tmp).expect("lpmake sparse should succeed");

        // Sparse file must start with sparse magic
        let data = std::fs::read(&tmp).expect("read sparse output");
        let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        assert_eq!(magic, 0xED26FF3A, "output should be sparse");

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_lpunpack() {
        let tmp_img = std::env::temp_dir().join("test_lpunpack_super.img");
        let tmp_out = std::env::temp_dir().join("test_lpunpack_out");

        let mut args = simple_args(512 * 1024 * 1024);
        // Write actual content into the system partition
        let system_data: Vec<u8> = (0u8..=255u8).cycle().take(4096 * 10).collect();
        let system_img = std::env::temp_dir().join("test_system_src.img");
        std::fs::write(&system_img, &system_data).unwrap();
        args.images.insert("system".into(), system_img.clone());

        lpmake(&args, &tmp_img).expect("lpmake for lpunpack test");

        let names = lpunpack(&tmp_img, &tmp_out).expect("lpunpack should succeed");
        assert!(names.contains(&"system".to_string()));

        let out_system = tmp_out.join("system.img");
        assert!(out_system.exists(), "system.img should be extracted");
        let extracted = std::fs::read(&out_system).unwrap();
        assert_eq!(extracted, system_data, "extracted data should match source");

        let _ = std::fs::remove_file(&tmp_img);
        let _ = std::fs::remove_file(&system_img);
        let _ = std::fs::remove_dir_all(&tmp_out);
    }

}
