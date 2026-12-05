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

    for g in &args.groups {
        if g.max_size == 0 {
            continue;
        }
        let used: u64 = args.partitions.iter().filter(|p| p.group == g.name).map(|p| p.size).sum();
        if used > g.max_size {
            return Err(FsError::InvalidFormat(format!(
                "Group '{}': partitions need {} bytes but max_size is {}",
                g.name, used, g.max_size
            )));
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

    if sector_cursor * 512 > args.device_size {
        return Err(FsError::InvalidFormat(format!(
            "Partitions need {} bytes but the super device is {} bytes",
            sector_cursor * 512, args.device_size
        )));
    }
    for p in &args.partitions {
        if let Some(img) = args.images.get(&p.name) {
            let n = crate::sparse::RawView::open(img)?.len();
            if n > p.size {
                return Err(FsError::InvalidFormat(format!(
                    "Image for '{}' is {} bytes, larger than the partition ({} bytes)",
                    p.name, n, p.size
                )));
            }
        }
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
    use std::io::{BufWriter, Seek, SeekFrom};

    let file = std::fs::File::create(output)?;
    let mut f = BufWriter::with_capacity(4 << 20, file);
    let meta = metadata_region(geom_bytes, blob, args, data_start);
    f.write_all(&meta)?;

    // Partition data at its extent; zero ranges are left as holes.
    for p in partitions {
        let Some(img_path) = args.images.get(&p.name) else { continue };
        let Some(ext) = extents.get(p.first_extent_index as usize).filter(|_| p.num_extents > 0) else {
            continue;
        };
        let mut src = crate::sparse::RawView::open(img_path)?;
        f.seek(SeekFrom::Start(ext.target_data * 512))?;
        let n = src.len();
        src.copy_range(0, n, &mut f)?;
    }
    let file = f.into_inner().map_err(|e| FsError::Io(e.into_error()))?;
    file.set_len(args.device_size)?;
    Ok(())
}

/// Reserved block, both geometry copies, primary + backup metadata slots, zero-padded to
/// `data_start` (a few hundred KiB at most).
fn metadata_region(geom_bytes: &[u8], blob: &[u8], args: &LpMakeArgs, data_start: u64) -> Vec<u8> {
    let mut m = vec![0u8; 4096];
    for _ in 0..2 {
        m.extend_from_slice(geom_bytes);
        m.resize(m.len().div_ceil(4096) * 4096, 0);
    }
    let slot_buf = padded_slot(blob, args.metadata_size as usize);
    for _ in 0..2 * args.metadata_slots {
        m.extend_from_slice(&slot_buf);
    }
    if (m.len() as u64) < data_start {
        m.resize(data_start as usize, 0);
    }
    m
}

/// Streaming Android-sparse writer: coalesces runs of DONT_CARE / FILL / RAW blocks and
/// writes each chunk as soon as its run ends (RAW runs are capped at 4 MiB). The chunk
/// count is patched into the header at the end.
struct SparseOut<W: Write + std::io::Seek> {
    out: W,
    bs: usize,
    chunks: u32,
    blocks: u64,
    run: Run,
    raw: Vec<u8>,
}

#[derive(PartialEq, Clone, Copy)]
enum Run {
    None,
    DontCare(u32),
    Fill(u32, u32),
    Raw,
}

const RAW_RUN_MAX: usize = 4 << 20;

impl<W: Write + std::io::Seek> SparseOut<W> {
    fn new(mut out: W, bs: u32, total_blocks: u32) -> FsResult<Self> {
        write_sparse_header(&mut out, bs, total_blocks, 0)?;
        Ok(Self { out, bs: bs as usize, chunks: 0, blocks: 0, run: Run::None, raw: Vec::new() })
    }

    fn flush_run(&mut self) -> FsResult<()> {
        let (ctype, nblk, payload): (u16, u32, Option<Vec<u8>>) = match self.run {
            Run::None => return Ok(()),
            Run::DontCare(n) => (0xCAC3, n, None),
            Run::Fill(v, n) => (0xCAC2, n, Some(v.to_le_bytes().to_vec())),
            Run::Raw => ((0xCAC1), (self.raw.len() / self.bs) as u32, None),
        };
        let data_len = match (&payload, ctype) {
            (Some(p), _) => p.len(),
            (None, 0xCAC1) => self.raw.len(),
            _ => 0,
        };
        self.out.write_all(&ctype.to_le_bytes())?;
        self.out.write_all(&0u16.to_le_bytes())?;
        self.out.write_all(&nblk.to_le_bytes())?;
        self.out.write_all(&(12 + data_len as u32).to_le_bytes())?;
        if let Some(p) = payload {
            self.out.write_all(&p)?;
        } else if ctype == 0xCAC1 {
            self.out.write_all(&self.raw)?;
            self.raw.clear();
        }
        self.chunks += 1;
        self.blocks += nblk as u64;
        self.run = Run::None;
        Ok(())
    }

    fn dont_care(&mut self, n: u32) -> FsResult<()> {
        if n == 0 {
            return Ok(());
        }
        if let Run::DontCare(c) = self.run {
            self.run = Run::DontCare(c + n);
            return Ok(());
        }
        self.flush_run()?;
        self.run = Run::DontCare(n);
        Ok(())
    }

    fn fill(&mut self, v: u32, n: u32) -> FsResult<()> {
        if n == 0 {
            return Ok(());
        }
        if let Run::Fill(w, c) = self.run {
            if w == v {
                self.run = Run::Fill(v, c + n);
                return Ok(());
            }
        }
        self.flush_run()?;
        self.run = Run::Fill(v, n);
        Ok(())
    }

    /// One block of data; `zero_is_dont_care` maps all-zero blocks to DONT_CARE.
    fn block(&mut self, b: &[u8], zero_is_dont_care: bool) -> FsResult<()> {
        let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let uniform = b.chunks_exact(4).all(|w| w == &b[0..4]);
        if uniform && v == 0 && zero_is_dont_care {
            return self.dont_care(1);
        }
        if uniform {
            return self.fill(v, 1);
        }
        if self.run != Run::Raw || self.raw.len() >= RAW_RUN_MAX {
            self.flush_run()?;
            self.run = Run::Raw;
        }
        self.raw.extend_from_slice(b);
        Ok(())
    }

    fn finish(mut self, total_blocks: u32) -> FsResult<()> {
        self.flush_run()?;
        if self.blocks != total_blocks as u64 {
            return Err(FsError::InvalidFormat(format!(
                "sparse writer produced {} blocks, expected {total_blocks}", self.blocks
            )));
        }
        self.out.seek(std::io::SeekFrom::Start(20))?;
        self.out.write_all(&self.chunks.to_le_bytes())?;
        self.out.flush()?;
        Ok(())
    }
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
    use std::io::BufWriter;
    const BS: u64 = 4096;
    let total_blocks = (args.device_size / BS) as u32;
    let mut sp = SparseOut::new(BufWriter::with_capacity(4 << 20, std::fs::File::create(output)?), BS as u32, total_blocks)?;

    // Metadata region: zero blocks may be DONT_CARE.
    let meta = metadata_region(geom_bytes, blob, args, data_start);
    for b in meta.chunks(BS as usize) {
        let mut block = [0u8; BS as usize];
        block[..b.len()].copy_from_slice(b);
        sp.block(&block, true)?;
    }

    // Partitions are laid out back to back from data_start.
    let mut buf = vec![0u8; RAW_RUN_MAX];
    for p in partitions {
        let extent_blocks: u64 = (0..p.num_extents)
            .filter_map(|i| extents.get((p.first_extent_index + i) as usize))
            .map(|ext| ext.size_bytes() / BS)
            .sum();
        let Some(img_path) = args.images.get(&p.name) else {
            sp.dont_care(extent_blocks as u32)?;
            continue;
        };
        let mut src = crate::sparse::RawView::open(img_path)?;
        let len = src.len();
        let mut off = 0u64;
        while off < len {
            let n = ((len - off) as usize).min(buf.len());
            src.read_at(off, &mut buf[..n])?;
            let padded = n.div_ceil(BS as usize) * BS as usize;
            buf[n..padded].fill(0);
            // Zero blocks inside a partition stay FILL(0) so its size survives unsparsing.
            for b in buf[..padded].chunks(BS as usize) {
                sp.block(b, false)?;
            }
            off += n as u64;
        }
        let img_blocks = len.div_ceil(BS);
        if extent_blocks > img_blocks {
            sp.fill(0, (extent_blocks - img_blocks) as u32)?;
        }
    }

    let used = data_start / BS + partitions.iter()
        .flat_map(|p| (0..p.num_extents).filter_map(move |i| extents.get((p.first_extent_index + i) as usize)))
        .map(|e| e.size_bytes() / BS)
        .sum::<u64>();
    if (total_blocks as u64) > used {
        sp.dont_care((total_blocks as u64 - used) as u32)?;
    }
    sp.finish(total_blocks)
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
/// Sparse input is read in place through its chunk index (no raw copy). Partitions with no
/// extents produce no file. Returns the names of the extracted partitions.
pub fn lpunpack(super_img: &Path, output_dir: &Path) -> FsResult<Vec<String>> {
    std::fs::create_dir_all(output_dir)?;
    let mut view = crate::sparse::RawView::open(super_img)?;
    let meta = super::parser::read_metadata(&mut view)?;
    let mut out_names = Vec::new();
    for p in &meta.partitions {
        if meta.partition_extents(p).is_empty() {
            continue;
        }
        extract_partition(&mut view, &meta, p, &output_dir.join(format!("{}.img", p.name)))?;
        out_names.push(p.name.clone());
    }
    Ok(out_names)
}

/// Extract one partition `name` of a raw or sparse super image to `output`.
/// Returns the bytes written.
pub fn lpunpack_partition(super_img: &Path, name: &str, output: &Path) -> FsResult<u64> {
    let mut view = crate::sparse::RawView::open(super_img)?;
    let meta = super::parser::read_metadata(&mut view)?;
    let p = meta.partitions.iter().find(|p| p.name == name).ok_or_else(|| {
        FsError::InvalidFormat(format!("No partition named '{name}' in {}", super_img.display()))
    })?;
    extract_partition(&mut view, &meta, p, output)
}

fn extract_partition(
    view: &mut crate::sparse::RawView,
    meta: &LpMetadata,
    p: &LpMetadataPartition,
    output: &Path,
) -> FsResult<u64> {
    let mut out = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(output)?);
    let mut total = 0u64;
    for ext in meta.partition_extents(p) {
        if ext.target_type != LP_TARGET_TYPE_LINEAR {
            return Err(FsError::UnsupportedFeature(format!(
                "Non-linear extent target_type={} for partition '{}'",
                ext.target_type, p.name
            )));
        }
        view.copy_range(ext.target_data * 512, ext.size_bytes(), &mut out)?;
        total += ext.size_bytes();
    }
    out.flush()?;
    Ok(total)
}

// ── Small helpers ─────────────────────────────────────────────────────────────

fn padded_slot(blob: &[u8], slot_size: usize) -> Vec<u8> {
    let mut v = vec![0u8; slot_size];
    let n = blob.len().min(slot_size);
    v[..n].copy_from_slice(&blob[..n]);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    
    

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

        // Parse it back (metadata region only)
        let meta = super::super::parser::open_super_img(&tmp).expect("parse lpmake output");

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
        let mut data = [0u8; 4];
        std::io::Read::read_exact(&mut std::fs::File::open(&tmp).unwrap(), &mut data).unwrap();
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
