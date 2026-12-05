//! EROFS image builder — flat_inline, flat_plain, and LZ4 compressed layouts.
//!
//! Produces a valid EROFS image that can be read back by the existing ErofsImage reader.
//!
//! Layout:
//!   [0..1024)          : zeros (boot sector region)
//!   [1024..1152)       : superblock (128 bytes)
//!   [1152..)           : metadata area — inodes + inline data, packed at NID granularity (32 B)
//!   [meta_end..)       : data blocks — block-aligned, one file per allocation
//!
//! All inodes are extended (64 bytes) to preserve mtime.
//! All xattrs are stored inline (xattr_blkaddr = 0, h_shared_count = 0).
//! Small files (size < block_size) use FLAT_INLINE; larger use FLAT_PLAIN.
//!
//! When `compress=true`, regular files >= block_size use COMPRESSED_FULL layout
//! with LZ4 block compression. Each logical cluster is compressed independently.

use std::collections::HashMap;
use std::path::Path;

use crate::error::{FsError, FsResult};
use crate::FileNode;
use super::types::*;

// ─────────────────────────────────────────────────────────────────────────────
// Public API
// ─────────────────────────────────────────────────────────────────────────────

pub struct ErofsBuilder {
    pub block_size: u32,
    pub timestamp: u64,
    pub compress: bool,
}

impl Default for ErofsBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ErofsBuilder {
    pub fn new() -> Self {
        Self {
            block_size: 4096,
            timestamp: 1230768000, // 2009-01-01, reproducible
            compress: false,       // flat layouts only for now
        }
    }

    /// Build an EROFS image from a `FileNode` tree.
    ///
    /// `read_file`  — given a node `id` (NID/inode), returns the file bytes.
    /// `read_xattrs` — given a node `id`, returns the xattr map.
    pub fn build_from_tree(
        &self,
        root: &FileNode,
        read_file: impl Fn(u64) -> FsResult<Vec<u8>>,
        read_xattrs: impl Fn(u64) -> FsResult<HashMap<String, Vec<u8>>>,
        output: &Path,
    ) -> FsResult<()> {
        let image = self.build_image(root, read_file, read_xattrs)?;
        std::fs::write(output, &image)?;
        Ok(())
    }

    /// Build an EROFS image from an ext4 image's file tree (convenience wrapper).
    pub fn build_from_ext4(
        &self,
        source: &super::super::ext4::Ext4Image,
        output: &Path,
    ) -> FsResult<()> {
        let tree = source.build_tree()?;
        let read_file = |id: u64| -> FsResult<Vec<u8>> {
            source.read_file(id as u32)
        };
        let read_xattrs = |id: u64| -> FsResult<HashMap<String, Vec<u8>>> {
            source.read_xattrs(id as u32)
        };
        self.build_from_tree(&tree, read_file, read_xattrs, output)
    }

    /// Core builder — returns the raw image bytes.
    fn build_image(
        &self,
        root: &FileNode,
        read_file: impl Fn(u64) -> FsResult<Vec<u8>>,
        read_xattrs: impl Fn(u64) -> FsResult<HashMap<String, Vec<u8>>>,
    ) -> FsResult<Vec<u8>> {
        let bs = self.block_size as usize;

        // ── Phase 1: flatten tree into a linear list ──────────────────────────
        let mut nodes: Vec<NodeInfo> = Vec::new();
        collect_nodes(root, u64::MAX, &read_file, &read_xattrs, &mut nodes)?;

        let total_inos = nodes.len() as u64;

        // ── Phase 1b: pre-compute directory data sizes (before NID assignment) ──
        // Dir data size depends only on child count + name lengths, not on NIDs.
        // Build a map of parent_src_id → Vec<(name, dirent_ft)> to avoid borrow conflicts.
        {
            let mut dir_child_names: HashMap<u64, Vec<(String, u8)>> = HashMap::new();
            for info in &nodes {
                if info.parent_src_id != u64::MAX {
                    dir_child_names
                        .entry(info.parent_src_id)
                        .or_default()
                        .push((info.name.clone(), info.dirent_file_type));
                }
            }

            for info in &mut nodes {
                if info.is_dir {
                    // Build dummy dir block with nid=0 just to measure size
                    let mut dummy_entries: Vec<(u64, String, u8)> = vec![
                        (0, ".".to_string(), EROFS_FT_DIR),
                        (0, "..".to_string(), EROFS_FT_DIR),
                    ];
                    if let Some(children) = dir_child_names.get(&info.src_id) {
                        for (name, ft) in children {
                            dummy_entries.push((0, name.clone(), *ft));
                        }
                    }
                    let dummy_data = build_dir_block(&dummy_entries, bs);
                    let dir_size = dummy_data.len();
                    info.inline_tail_bytes = if dir_size < bs {
                        dir_size
                    } else {
                        dir_size % bs
                    };
                }
            }
        }

        // ── Phase 1c: compress regular files if compress=true ────────────────
        // Compress the entire file data as one LZ4 block. The compressed output
        // becomes a single physical extent, with the first cluster as HEAD1 and
        // remaining clusters as NONHEAD. This ensures the compressed data fills
        // the physical extent exactly (no zero padding issues).
        if self.compress {
            for info in &mut nodes {
                let is_reg = info.mode_file_type == S_IFREG;
                let data_size = info.file_data.len();
                if !is_reg || data_size < bs {
                    continue;
                }

                let num_clusters = (data_size + bs - 1) / bs;
                let compressed = lz4_flex::block::compress(&info.file_data);

                if compressed.len() < data_size {
                    let phys_blocks = ((compressed.len() + bs - 1) / bs) as u32;
                    info.compressed_extent = Some(CompressedExtent {
                        data: compressed,
                        num_clusters,
                        physical_blocks: phys_blocks,
                        is_compressed: true,
                    });
                } else {
                    // Compression not beneficial — store as PLAIN with full extent
                    let phys_blocks = ((data_size + bs - 1) / bs) as u32;
                    info.compressed_extent = Some(CompressedExtent {
                        data: info.file_data.clone(),
                        num_clusters,
                        physical_blocks: phys_blocks,
                        is_compressed: false,
                    });
                }

                // Compute compression index size:
                //   z_erofs_map_header (8 bytes) + 8 bytes padding + num_clusters * 8 bytes
                let index_bytes = 8 + 8 + num_clusters * 8;
                info.compress_index_bytes = index_bytes;
                info.use_compressed = true;
                info.inline_tail_bytes = 0;
            }
        }

        // ── Phase 2: assign NIDs ─────────────────────────────────────────────
        // meta_blkaddr = 0  ➜  inode_offset(nid) = nid * 32
        // Superblock occupies [1024, 1152), so the first usable slot is NID 36
        // (36*32 = 1152).
        //
        // For each inode the slots consumed = ceil(inode_on_disk_size / 32).
        // inode_on_disk_size for us = 64 (extended) + xattr_ibody + inline_tail (or compress_index),
        // rounded up to slot boundary.

        let first_nid: u64 = 36; // byte 1152
        let mut next_nid = first_nid;

        for info in &mut nodes {
            info.nid = next_nid;

            let meta_after_inode = if info.use_compressed {
                // Compressed: inode + xattr ibody + compression index (8-byte aligned)
                let base = 64 + info.xattr_ibody_bytes;
                let aligned = (base + 7) & !7; // align to 8 bytes for z_erofs_map_header
                aligned + info.compress_index_bytes
            } else {
                // Check if inline tail would cross a block boundary
                let inode_byte = next_nid as usize * EROFS_INODE_SLOT_SIZE;
                let inode_end = inode_byte + 64 + info.xattr_ibody_bytes + info.inline_tail_bytes;
                let block_start = inode_byte / bs * bs;
                let block_end = block_start + bs;

                if info.inline_tail_bytes > 0 && inode_end > block_end {
                    // Would cross block boundary — disable inline, use FLAT_PLAIN
                    info.inline_tail_bytes = 0;
                }
                64 + info.xattr_ibody_bytes + info.inline_tail_bytes
            };

            let slots = slots_needed(meta_after_inode);
            next_nid += slots as u64;
        }

        // Fix up parent NIDs in the nodes list.
        // Each node was assigned its own NID; now resolve parent→NID.
        // We stored the source tree id in `src_id`; build a map src_id → assigned NID.
        let id_to_nid: HashMap<u64, u64> = nodes.iter().map(|n| (n.src_id, n.nid)).collect();

        // Root's parent is itself
        for info in &mut nodes {
            if info.parent_src_id == u64::MAX {
                info.parent_nid = info.nid; // root
            } else {
                info.parent_nid = *id_to_nid.get(&info.parent_src_id).ok_or_else(|| {
                    FsError::InvalidFormat(format!("parent src_id {} not found", info.parent_src_id))
                })?;
            }
        }

        // ── Phase 3: build actual directory data with correct NIDs ────────────
        // Build children map keyed by parent NID
        let mut dir_children: HashMap<u64, Vec<(u64, String, u8)>> = HashMap::new();
        for info in &nodes {
            if info.parent_nid != info.nid {
                // not the root's self-reference
                dir_children
                    .entry(info.parent_nid)
                    .or_default()
                    .push((info.nid, info.name.clone(), info.dirent_file_type));
            }
        }

        // Sort children by name (EROFS requires sorted directory entries)
        for entries in dir_children.values_mut() {
            entries.sort_by(|a, b| a.1.cmp(&b.1));
        }

        for info in &mut nodes {
            if info.is_dir {
                let self_entry = (info.nid, ".".to_string(), EROFS_FT_DIR);
                let parent_entry = (info.parent_nid, "..".to_string(), EROFS_FT_DIR);
                let mut children_entries: Vec<(u64, String, u8)> = vec![self_entry, parent_entry];
                if let Some(ch) = dir_children.get(&info.nid) {
                    children_entries.extend(ch.iter().cloned());
                }
                info.dir_data = build_dir_block(&children_entries, bs);
                info.file_data = info.dir_data.clone();
            }
        }

        // ── Phase 4: determine metadata area end and assign data block addrs ──
        // Metadata area ends at the first block boundary after all inode slots.
        let meta_end_nid = next_nid;
        let meta_end_byte = meta_end_nid as usize * EROFS_INODE_SLOT_SIZE;
        let meta_blocks = (meta_end_byte + bs - 1) / bs;
        let data_start_block = meta_blocks; // first block after metadata
        let mut next_data_block = data_start_block;

        for info in &mut nodes {
            if info.use_compressed {
                if let Some(ref ext) = info.compressed_extent {
                    info.blkaddr = next_data_block as u32;
                    next_data_block += ext.physical_blocks as usize;
                }
                info.use_inline = false;
                continue;
            }

            let data_size = info.file_data.len();
            if data_size == 0 {
                info.blkaddr = 0;
                info.use_inline = false;
                continue;
            }

            let bulk_size = (data_size / bs) * bs; // bytes that go into full blocks
            let tail_size = data_size % bs;        // bytes that go inline

            if bulk_size == 0 && info.inline_tail_bytes > 0 {
                // Everything fits inline (file smaller than one block)
                info.use_inline = true;
                info.blkaddr = 0;
            } else if bulk_size == 0 && info.inline_tail_bytes == 0 {
                // Small file but inline was disabled (would cross block boundary)
                // Must allocate a full data block
                info.use_inline = false;
                info.blkaddr = next_data_block as u32;
                next_data_block += 1;
            } else {
                // Has bulk blocks; tail (if any) goes inline only if inline_tail_bytes > 0
                info.use_inline = tail_size > 0 && info.inline_tail_bytes > 0;
                let needed_blocks = if info.use_inline {
                    bulk_size / bs  // tail goes inline
                } else {
                    (data_size + bs - 1) / bs  // all data in blocks (incl. tail)
                };
                info.blkaddr = next_data_block as u32;
                next_data_block += needed_blocks;
            }
        }

        let total_data_blocks = next_data_block;
        let image_size = total_data_blocks * bs;
        let mut image = vec![0u8; image_size];

        // ── Phase 5: write superblock ─────────────────────────────────────────
        let root_nid = nodes[0].nid;
        let has_compressed = nodes.iter().any(|n| n.use_compressed);
        write_superblock(
            &mut image,
            root_nid as u16,
            total_inos,
            total_data_blocks as u32,
            /*meta_blkaddr*/ 0,
            /*xattr_blkaddr*/ 0,
            self.block_size,
            self.timestamp,
            has_compressed,
        );

        // ── Phase 6: write inodes + inline data ───────────────────────────────
        for info in &nodes {
            let inode_off = info.nid as usize * EROFS_INODE_SLOT_SIZE;
            let data_size = info.file_data.len();

            if info.use_compressed {
                let ext = info.compressed_extent.as_ref().unwrap();

                // ── Compressed inode ──
                write_extended_inode(
                    &mut image,
                    inode_off,
                    EROFS_INODE_COMPRESSED_FULL,
                    &info.mode_file_type,
                    info.mode,
                    data_size as u64, // i_size = uncompressed file size
                    ext.physical_blocks, // i_u = total compressed block count
                    info.uid,
                    info.gid,
                    self.timestamp,
                    info.nlink,
                    &info.xattr_ibody,
                );

                // Write compression index after inode + xattr ibody, 8-byte aligned
                let base_off = inode_off + 64 + info.xattr_ibody.len();
                let aligned_off = (base_off + 7) & !7;

                // z_erofs_map_header (8 bytes)
                let map_hdr = &mut image[aligned_off..aligned_off + 8];
                map_hdr[0..4].copy_from_slice(&0u32.to_le_bytes());
                map_hdr[4..6].copy_from_slice(&0u16.to_le_bytes());
                map_hdr[6] = Z_EROFS_COMPRESSION_LZ4;
                map_hdr[7] = 0;

                // 8 bytes padding (Z_EROFS_FULL_INDEX_START = 16)
                // Already zero from image init

                // Write lcluster_index entries (8 bytes each)
                // Cluster 0: HEAD1 with blkaddr pointing to the physical extent
                // Clusters 1..N: NONHEAD (continuation of the same physical extent)
                let idx_start = aligned_off + 16;

                for i in 0..ext.num_clusters {
                    let entry_off = idx_start + i * 8;

                    if i == 0 {
                        // HEAD1: first cluster, starts the physical extent
                        let di_advise = if ext.is_compressed {
                            Z_EROFS_LCLUSTER_TYPE_HEAD1
                        } else {
                            Z_EROFS_LCLUSTER_TYPE_PLAIN
                        };
                        image[entry_off..entry_off + 2].copy_from_slice(&di_advise.to_le_bytes());
                        image[entry_off + 2..entry_off + 4].copy_from_slice(&0u16.to_le_bytes()); // clusterofs=0
                        image[entry_off + 4..entry_off + 8].copy_from_slice(&info.blkaddr.to_le_bytes());
                    } else {
                        // NONHEAD: continuation of the same physical extent
                        let di_advise = Z_EROFS_LCLUSTER_TYPE_NONHEAD;
                        image[entry_off..entry_off + 2].copy_from_slice(&di_advise.to_le_bytes());
                        image[entry_off + 2..entry_off + 4].copy_from_slice(&0u16.to_le_bytes());

                        // di_u.delta[0] = distance back to HEAD (i clusters back)
                        // di_u.delta[1] = distance forward to next HEAD
                        let delta0 = i as u16;
                        let delta1 = (ext.num_clusters - i) as u16;
                        image[entry_off + 4..entry_off + 6].copy_from_slice(&delta0.to_le_bytes());
                        image[entry_off + 6..entry_off + 8].copy_from_slice(&delta1.to_le_bytes());
                    }
                }
            } else {
                // ── Flat inode (uncompressed) ──
                let (layout, blkaddr, size) = if data_size == 0 {
                    (EROFS_INODE_FLAT_PLAIN, 0u32, 0u64)
                } else if info.use_inline {
                    (EROFS_INODE_FLAT_INLINE, info.blkaddr, data_size as u64)
                } else {
                    (EROFS_INODE_FLAT_PLAIN, info.blkaddr, data_size as u64)
                };

                write_extended_inode(
                    &mut image,
                    inode_off,
                    layout,
                    &info.mode_file_type,
                    info.mode,
                    size,
                    blkaddr,
                    info.uid,
                    info.gid,
                    self.timestamp,
                    info.nlink,
                    &info.xattr_ibody,
                );

                // Write inline data (tail) right after inode + xattr ibody
                if info.use_inline && data_size > 0 {
                    let bs_local = bs;
                    let bulk_blocks = data_size / bs_local;
                    let tail_size = data_size % bs_local;

                    let inline_off = inode_off + 64 + info.xattr_ibody.len();
                    let tail_data = if tail_size > 0 {
                        &info.file_data[bulk_blocks * bs_local..]
                    } else {
                        &[]
                    };

                    if !tail_data.is_empty() {
                        let end = inline_off + tail_data.len();
                        if end <= image.len() {
                            image[inline_off..end].copy_from_slice(tail_data);
                        }
                    }
                }
            }
        }

        // ── Phase 7: write data blocks ────────────────────────────────────────
        for info in &nodes {
            if info.use_compressed {
                if let Some(ref ext) = info.compressed_extent {
                    let dst_off = info.blkaddr as usize * bs;
                    let end = dst_off + ext.data.len();
                    if end <= image.len() {
                        image[dst_off..end].copy_from_slice(&ext.data);
                    }
                }
                continue;
            }

            let data_size = info.file_data.len();
            if data_size == 0 || info.blkaddr == 0 {
                continue;
            }
            let dst_off = info.blkaddr as usize * bs;
            let write_size = if info.use_inline {
                // Only bulk blocks; tail is inline
                (data_size / bs) * bs
            } else {
                // All data goes into blocks
                data_size
            };
            if write_size == 0 {
                continue;
            }
            let end = dst_off + write_size;
            if end <= image.len() {
                image[dst_off..dst_off + write_size].copy_from_slice(&info.file_data[..write_size]);
            }
        }

        Ok(image)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Internal structures
// ─────────────────────────────────────────────────────────────────────────────

/// Compression result for an entire file.
struct CompressedExtent {
    /// Compressed data for the whole file (or uncompressed if compression not beneficial)
    data: Vec<u8>,
    /// Number of logical clusters this extent covers
    num_clusters: usize,
    /// Number of physical blocks needed
    physical_blocks: u32,
    /// True if the data is LZ4 compressed
    is_compressed: bool,
}

/// Per-node information gathered during tree traversal.
struct NodeInfo {
    /// Assigned EROFS NID (filled in phase 2)
    nid: u64,
    /// Source tree identifier (FileNode.id)
    src_id: u64,
    /// Parent's src_id (u64::MAX for root)
    parent_src_id: u64,
    /// Parent's NID (filled after phase 2)
    parent_nid: u64,
    name: String,
    mode: u16,
    /// S_IFXXX file type bits
    mode_file_type: u16,
    uid: u32,
    gid: u32,
    nlink: u32,
    is_dir: bool,
    dirent_file_type: u8,
    /// Serialized xattr ibody (may be empty)
    xattr_ibody: Vec<u8>,
    xattr_ibody_bytes: usize,
    /// File data (filled from read_file callback for regular files; dir data set later)
    file_data: Vec<u8>,
    /// Directory dirent data (built in phase 3)
    dir_data: Vec<u8>,
    /// Number of tail-inline bytes = file_data.len() % block_size (computed in phase 4)
    inline_tail_bytes: usize,
    /// Assigned data block address (i_u)
    blkaddr: u32,
    /// Whether to use FLAT_INLINE
    use_inline: bool,
    /// Whether this node uses compressed layout
    use_compressed: bool,
    /// Compressed extent for the whole file
    compressed_extent: Option<CompressedExtent>,
    /// Total bytes of the compression index metadata (z_erofs_map_header + padding + lcluster_indexes)
    compress_index_bytes: usize,
}

// ─────────────────────────────────────────────────────────────────────────────
// Tree traversal
// ─────────────────────────────────────────────────────────────────────────────

fn collect_nodes(
    node: &FileNode,
    parent_src_id: u64,
    read_file: &impl Fn(u64) -> FsResult<Vec<u8>>,
    read_xattrs: &impl Fn(u64) -> FsResult<HashMap<String, Vec<u8>>>,
    out: &mut Vec<NodeInfo>,
) -> FsResult<()> {
    let ft = node.mode & S_IFMT;
    let is_dir = ft == S_IFDIR;
    let is_reg = ft == S_IFREG;
    let is_lnk = ft == S_IFLNK;

    let dirent_ft = mode_to_dirent_ft(ft);

    // Read xattrs
    let xattrs = read_xattrs(node.id).unwrap_or_default();
    let xattr_ibody = build_xattr_ibody(&xattrs);
    let xattr_ibody_bytes = xattr_ibody.len();

    // Read file data (regular files and symlinks)
    let file_data = if is_reg || is_lnk {
        let data = read_file(node.id).unwrap_or_default();
        // For symlinks, prefer the FileNode field if populated
        if is_lnk && data.is_empty() {
            if let Some(ref target) = node.symlink_target {
                target.as_bytes().to_vec()
            } else {
                Vec::new()
            }
        } else if is_lnk {
            // Strip trailing NUL if any
            let len = data.iter().rposition(|&b| b != 0).map(|i| i + 1).unwrap_or(data.len());
            data[..len].to_vec()
        } else {
            data
        }
    } else {
        Vec::new()
    };

    let data_size = file_data.len();
    let inline_tail_bytes = if data_size == 0 { 0 } else { data_size % 4096 };

    let mut info = NodeInfo {
        nid: 0,
        src_id: node.id,
        parent_src_id,
        parent_nid: 0,
        name: node.name.clone(),
        mode: node.mode,
        mode_file_type: ft,
        uid: node.uid,
        gid: node.gid,
        nlink: node.nlink as u32,
        is_dir,
        dirent_file_type: dirent_ft,
        xattr_ibody,
        xattr_ibody_bytes,
        file_data,
        dir_data: Vec::new(),
        inline_tail_bytes,
        blkaddr: 0,
        use_inline: false,
        use_compressed: false,
        compressed_extent: None,
        compress_index_bytes: 0,
    };

    // Correct nlink for directories if not set properly
    if is_dir && info.nlink == 0 {
        info.nlink = 2;
    } else if !is_dir && info.nlink == 0 {
        info.nlink = 1;
    }

    // Push self before children so index 0 is always root
    out.push(info);
    let self_idx = out.len() - 1;
    let self_src_id = node.id;

    for child in &node.children {
        collect_nodes(child, self_src_id, read_file, read_xattrs, out)?;
    }

    // Fix inline_tail_bytes for directories — we don't know dir_data size yet,
    // so we'll recalculate after phase 3. For now, leave zero.
    // (Directories get their inline_tail_bytes recomputed in build_image after dir_data is set.)
    let _ = self_idx; // suppress unused warning

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Xattr ibody serialization
// ─────────────────────────────────────────────────────────────────────────────

/// Build the on-disk xattr ibody (header + inline entries).
///
/// If there are no xattrs, returns an empty vec (i_xattr_icount = 0).
///
/// Structure:
///   erofs_xattr_ibody_header (12 bytes):
///     h_reserved (u32) = 0
///     h_shared_count (u8) = 0
///     h_reserved2 ([u8;7]) = 0
///   inline entries (4-byte padded each):
///     e_name_len (u8)
///     e_name_index (u8)
///     e_value_size (u16 LE)
///     name[e_name_len]
///     value[e_value_size]
///     padding to 4-byte boundary
///
/// i_xattr_icount = (ibody_bytes - 12) / 4 + 1  (only if ibody_bytes > 0)
fn build_xattr_ibody(xattrs: &HashMap<String, Vec<u8>>) -> Vec<u8> {
    if xattrs.is_empty() {
        return Vec::new();
    }

    let mut entries: Vec<u8> = Vec::new();
    for (name, value) in xattrs {
        let (idx, suffix) = parse_xattr_name(name);
        let name_bytes = suffix.as_bytes();
        let val_bytes = value.as_slice();

        let e_name_len = name_bytes.len() as u8;
        let e_value_size = val_bytes.len() as u16;

        entries.push(e_name_len);
        entries.push(idx);
        entries.extend_from_slice(&e_value_size.to_le_bytes());
        entries.extend_from_slice(name_bytes);
        entries.extend_from_slice(val_bytes);

        // Pad to 4-byte boundary
        let total = 4 + name_bytes.len() + val_bytes.len();
        let padded = (total + 3) & !3;
        for _ in 0..(padded - total) {
            entries.push(0);
        }
    }

    if entries.is_empty() {
        return Vec::new();
    }

    // Header (12 bytes) + entries
    let mut ibody = vec![0u8; 12];
    // h_shared_count at offset 4 = 0
    ibody.extend_from_slice(&entries);

    // Pad ibody to a multiple of 4 bytes (should already be, but be safe)
    while ibody.len() % 4 != 0 {
        ibody.push(0);
    }

    ibody
}

/// Parse "security.selinux" → (6, "selinux") etc.
fn parse_xattr_name(full_name: &str) -> (u8, &str) {
    if let Some(suffix) = full_name.strip_prefix("user.") {
        (XATTR_INDEX_USER, suffix)
    } else if let Some(suffix) = full_name.strip_prefix("system.") {
        (XATTR_INDEX_SYSTEM, suffix)
    } else if let Some(suffix) = full_name.strip_prefix("trusted.") {
        (XATTR_INDEX_TRUSTED, suffix)
    } else if let Some(suffix) = full_name.strip_prefix("security.") {
        (XATTR_INDEX_SECURITY, suffix)
    } else {
        (0, full_name)
    }
}

/// Compute i_xattr_icount from ibody byte length.
/// Returns 0 if ibody is empty.
fn xattr_icount(ibody_bytes: usize) -> u16 {
    if ibody_bytes == 0 {
        0
    } else {
        // icount = (ibody_bytes - 12) / 4 + 1
        ((ibody_bytes - EROFS_XATTR_IBODY_HEADER_SIZE) / 4 + 1) as u16
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Directory data building
// ─────────────────────────────────────────────────────────────────────────────

/// Build raw directory dirent data for a single directory.
///
/// entries: (nid, name, file_type)
/// The caller must include "." and ".." as the first two entries.
///
/// Format per block:
///   [N × 12-byte dirent headers]
///   [concatenated names]
fn build_dir_block(entries: &[(u64, String, u8)], block_size: usize) -> Vec<u8> {
    if entries.is_empty() {
        return Vec::new();
    }

    // Split entries into block-sized chunks based on total bytes needed
    let mut result: Vec<u8> = Vec::new();
    let mut remaining = entries;

    while !remaining.is_empty() {
        // Greedily pack entries into one block
        let headers_start = result.len();
        let mut block_entries: Vec<&(u64, String, u8)> = Vec::new();
        let mut names_bytes = 0usize;

        for e in remaining {
            let needed_header = (block_entries.len() + 1) * EROFS_DIRENT_SIZE;
            let needed_names = names_bytes + e.1.len();
            if needed_header + needed_names > block_size && !block_entries.is_empty() {
                break;
            }
            block_entries.push(e);
            names_bytes += e.1.len();
        }

        remaining = &remaining[block_entries.len()..];

        let headers_size = block_entries.len() * EROFS_DIRENT_SIZE;
        // Compute nameoffs
        let mut nameoff = headers_size as u16;
        let mut header_data = Vec::with_capacity(headers_size);
        let mut name_data: Vec<u8> = Vec::with_capacity(names_bytes);

        for entry in &block_entries {
            let (nid, name, ft) = *entry;
            header_data.extend_from_slice(&nid.to_le_bytes());       // 8 bytes: nid
            header_data.extend_from_slice(&nameoff.to_le_bytes());   // 2 bytes: nameoff
            header_data.push(*ft);                                    // 1 byte: file_type
            header_data.push(0);                                      // 1 byte: reserved
            nameoff += name.len() as u16;
            name_data.extend_from_slice(name.as_bytes());
        }

        result.extend_from_slice(&header_data);
        result.extend_from_slice(&name_data);

        // Pad to block boundary
        let used = headers_size + name_data.len();
        let padded = if remaining.is_empty() {
            // Last (or only) block: no padding needed beyond data
            used
        } else {
            // Non-last block: pad to block_size
            ((used + block_size - 1) / block_size) * block_size
        };
        result.resize(headers_start + padded, 0);
    }

    result
}

// ─────────────────────────────────────────────────────────────────────────────
// Inode writing
// ─────────────────────────────────────────────────────────────────────────────

/// Number of 32-byte NID slots needed to hold `bytes` bytes.
fn slots_needed(bytes: usize) -> usize {
    (bytes + EROFS_INODE_SLOT_SIZE - 1) / EROFS_INODE_SLOT_SIZE
}

/// Write an extended (64-byte) inode into the image buffer.
#[allow(clippy::too_many_arguments)]
fn write_extended_inode(
    image: &mut [u8],
    offset: usize,
    layout: u16,
    file_type: &u16,
    mode: u16,
    size: u64,
    blkaddr: u32,
    uid: u32,
    gid: u32,
    mtime: u64,
    nlink: u32,
    xattr_ibody: &[u8],
) {
    // i_format: bit0=1 (extended), bits1-3 = layout
    let i_format: u16 = EROFS_I_VERSION_MASK | ((layout << EROFS_I_DATALAYOUT_SHIFT) & EROFS_I_DATALAYOUT_MASK);
    let i_xattr_icount = xattr_icount(xattr_ibody.len());

    let raw = &mut image[offset..offset + EROFS_INODE_EXTENDED_SIZE];
    raw[0..2].copy_from_slice(&i_format.to_le_bytes());
    raw[2..4].copy_from_slice(&i_xattr_icount.to_le_bytes());
    raw[4..6].copy_from_slice(&mode.to_le_bytes());
    raw[6..8].copy_from_slice(&0u16.to_le_bytes()); // i_reserved
    raw[8..16].copy_from_slice(&size.to_le_bytes());
    raw[16..20].copy_from_slice(&blkaddr.to_le_bytes()); // i_u
    raw[20..24].copy_from_slice(&0u32.to_le_bytes()); // i_ino (source inode; 0 fine)
    raw[24..28].copy_from_slice(&uid.to_le_bytes());
    raw[28..32].copy_from_slice(&gid.to_le_bytes());
    raw[32..40].copy_from_slice(&mtime.to_le_bytes());
    raw[40..44].copy_from_slice(&0u32.to_le_bytes()); // mtime_nsec
    raw[44..48].copy_from_slice(&nlink.to_le_bytes());
    // raw[48..64] reserved — already zero

    // Xattr ibody immediately follows
    if !xattr_ibody.is_empty() {
        let xattr_off = offset + EROFS_INODE_EXTENDED_SIZE;
        let xattr_end = xattr_off + xattr_ibody.len();
        if xattr_end <= image.len() {
            image[xattr_off..xattr_end].copy_from_slice(xattr_ibody);
        }
    }

    let _ = file_type; // used by caller for dirent; not needed in inode body
}

// ─────────────────────────────────────────────────────────────────────────────
// Superblock writing
// ─────────────────────────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
fn write_superblock(
    image: &mut [u8],
    root_nid: u16,
    inos: u64,
    total_blocks: u32,
    meta_blkaddr: u32,
    xattr_blkaddr: u32,
    block_size: u32,
    build_time: u64,
    has_compression: bool,
) {
    let blkszbits = block_size.trailing_zeros() as u8;
    let sb = &mut image[EROFS_SUPER_OFFSET..EROFS_SUPER_OFFSET + 128];

    sb[0..4].copy_from_slice(&EROFS_SUPER_MAGIC.to_le_bytes());
    sb[4..8].copy_from_slice(&0u32.to_le_bytes()); // checksum (0)
    sb[8..12].copy_from_slice(&0u32.to_le_bytes()); // feature_compat
    sb[12] = blkszbits;
    sb[13] = 0; // reserved
    sb[14..16].copy_from_slice(&root_nid.to_le_bytes());
    sb[16..24].copy_from_slice(&inos.to_le_bytes());
    sb[24..32].copy_from_slice(&build_time.to_le_bytes());
    sb[32..36].copy_from_slice(&0u32.to_le_bytes()); // build_time_nsec
    sb[36..40].copy_from_slice(&total_blocks.to_le_bytes());
    sb[40..44].copy_from_slice(&meta_blkaddr.to_le_bytes());
    sb[44..48].copy_from_slice(&xattr_blkaddr.to_le_bytes());
    // uuid[48..64] stays zero
    // volume_name[64..80] stays zero

    if has_compression {
        // Set EROFS_FEATURE_INCOMPAT_ZERO_PADDING
        let feature_incompat = EROFS_FEATURE_INCOMPAT_ZERO_PADDING;
        sb[80..84].copy_from_slice(&feature_incompat.to_le_bytes());
        // available_compr_algs at offset 84 (u16): bit 0 = LZ4
        sb[84..86].copy_from_slice(&1u16.to_le_bytes());
    } else {
        sb[80..84].copy_from_slice(&0u32.to_le_bytes()); // feature_incompat
    }
    // rest zero
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

fn mode_to_dirent_ft(mode: u16) -> u8 {
    match mode & S_IFMT {
        S_IFREG => EROFS_FT_REG_FILE,
        S_IFDIR => EROFS_FT_DIR,
        S_IFLNK => EROFS_FT_SYMLINK,
        S_IFCHR => EROFS_FT_CHRDEV,
        S_IFBLK => EROFS_FT_BLKDEV,
        S_IFIFO => EROFS_FT_FIFO,
        S_IFSOCK => EROFS_FT_SOCK,
        _ => EROFS_FT_UNKNOWN,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use crate::FileNode;
    use crate::erofs::{ErofsImage, types::*};
    use crate::erofs::dir::parse_dir_entries;
    use crate::erofs::inode::Inode;
    use crate::erofs::xattr::{read_xattrs, get_selinux_context};
    use crate::erofs::superblock::Superblock;
    use tempfile::NamedTempFile;

    /// Build a synthetic file tree and corresponding data map for tests.
    fn make_test_tree() -> (FileNode, HashMap<u64, Vec<u8>>, HashMap<u64, HashMap<String, Vec<u8>>>) {
        // IDs
        let root_id = 1u64;
        let file_small_id = 2u64;
        let file_large_id = 3u64;
        let symlink_id = 4u64;
        let subdir_id = 5u64;
        let file_xattr_id = 6u64;

        let small_data = b"hello erofs\n".to_vec();
        let large_data: Vec<u8> = (0u8..=255).cycle().take(8192).collect(); // 2 blocks
        let symlink_target = b"../etc/passwd".to_vec();
        let xattr_data = b"xattr test content\n".to_vec();

        let mut data: HashMap<u64, Vec<u8>> = HashMap::new();
        data.insert(file_small_id, small_data.clone());
        data.insert(file_large_id, large_data.clone());
        data.insert(symlink_id, symlink_target.clone());
        data.insert(file_xattr_id, xattr_data.clone());

        let mut xattrs: HashMap<u64, HashMap<String, Vec<u8>>> = HashMap::new();
        let mut selinux_xattr = HashMap::new();
        selinux_xattr.insert(
            "security.selinux".to_string(),
            b"u:object_r:vendor_file:s0\0".to_vec(),
        );
        xattrs.insert(file_xattr_id, selinux_xattr);

        let file_small = FileNode {
            id: file_small_id,
            name: "small.txt".to_string(),
            path: "/small.txt".to_string(),
            mode: S_IFREG | 0o644,
            size: small_data.len() as u64,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
            nlink: 1,
            selinux: None,
            symlink_target: None,
            children: vec![],
            depth: 1,
        };

        let file_large = FileNode {
            id: file_large_id,
            name: "large.bin".to_string(),
            path: "/large.bin".to_string(),
            mode: S_IFREG | 0o644,
            size: large_data.len() as u64,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
            nlink: 1,
            selinux: None,
            symlink_target: None,
            children: vec![],
            depth: 1,
        };

        let symlink = FileNode {
            id: symlink_id,
            name: "link".to_string(),
            path: "/link".to_string(),
            mode: S_IFLNK | 0o777,
            size: symlink_target.len() as u64,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
            nlink: 1,
            selinux: None,
            symlink_target: Some("../etc/passwd".to_string()),
            children: vec![],
            depth: 1,
        };

        let file_xattr = FileNode {
            id: file_xattr_id,
            name: "xattr_file.txt".to_string(),
            path: "/sub/xattr_file.txt".to_string(),
            mode: S_IFREG | 0o644,
            size: xattr_data.len() as u64,
            uid: 1000,
            gid: 1000,
            mtime: 0,
            mtime_nsec: 0,
            nlink: 1,
            selinux: Some("u:object_r:vendor_file:s0".to_string()),
            symlink_target: None,
            children: vec![],
            depth: 2,
        };

        let subdir = FileNode {
            id: subdir_id,
            name: "sub".to_string(),
            path: "/sub".to_string(),
            mode: S_IFDIR | 0o755,
            size: 0,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
            nlink: 2,
            selinux: None,
            symlink_target: None,
            children: vec![file_xattr],
            depth: 1,
        };

        let root = FileNode {
            id: root_id,
            name: "/".to_string(),
            path: "/".to_string(),
            mode: S_IFDIR | 0o755,
            size: 0,
            uid: 0,
            gid: 0,
            mtime: 0,
            mtime_nsec: 0,
            nlink: 3,
            selinux: None,
            symlink_target: None,
            children: vec![file_small, file_large, symlink, subdir],
            depth: 0,
        };

        (root, data, xattrs)
    }

    fn build_test_image() -> (Vec<u8>, NamedTempFile) {
        let (root, data, xattrs) = make_test_tree();

        let builder = ErofsBuilder::new();
        let tmp = NamedTempFile::new().unwrap();
        let read_file = |id: u64| -> FsResult<Vec<u8>> {
            Ok(data.get(&id).cloned().unwrap_or_default())
        };
        let read_xattrs = |id: u64| -> FsResult<HashMap<String, Vec<u8>>> {
            Ok(xattrs.get(&id).cloned().unwrap_or_default())
        };

        builder.build_from_tree(&root, read_file, read_xattrs, tmp.path()).unwrap();
        let image_data = std::fs::read(tmp.path()).unwrap();
        (image_data, tmp)
    }

    #[test]
    fn test_superblock_parses() {
        let (image, _tmp) = build_test_image();
        let sb = Superblock::parse(&image).unwrap();
        assert_eq!(sb.magic, EROFS_SUPER_MAGIC);
        assert_eq!(sb.block_size, 4096);
        assert!(sb.root_nid >= 36, "root NID should be >= 36 (after superblock)");
        assert!(sb.inos > 0);
        assert!(sb.blocks > 0);
    }

    #[test]
    fn test_root_is_dir() {
        let (image, _tmp) = build_test_image();
        let sb = Superblock::parse(&image).unwrap();
        let root_inode = Inode::parse(&image, sb.root_nid as u64, &sb).unwrap();
        assert!(root_inode.is_dir(), "root inode must be a directory");
        assert!(root_inode.is_extended, "root should use extended inode");
    }

    #[test]
    fn test_root_has_children() {
        let (image, _tmp) = build_test_image();
        let sb = Superblock::parse(&image).unwrap();
        let root_nid = sb.root_nid as u64;
        let root_inode = Inode::parse(&image, root_nid, &sb).unwrap();

        // Read root directory data
        let img = crate::erofs::ErofsImage::open(_tmp.path()).unwrap();
        let dir_data = img.read_file(root_nid).unwrap();
        let entries = parse_dir_entries(&dir_data, sb.block_size, root_inode.size).unwrap();

        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"small.txt"), "expected small.txt, got: {names:?}");
        assert!(names.contains(&"large.bin"), "expected large.bin, got: {names:?}");
        assert!(names.contains(&"link"), "expected link, got: {names:?}");
        assert!(names.contains(&"sub"), "expected sub directory, got: {names:?}");
    }

    #[test]
    fn test_small_file_inline() {
        let (image, _tmp) = build_test_image();
        let sb = Superblock::parse(&image).unwrap();
        let img = crate::erofs::ErofsImage::open(_tmp.path()).unwrap();

        let root_nid = sb.root_nid as u64;
        let root_inode = Inode::parse(&image, root_nid, &sb).unwrap();
        let dir_data = img.read_file(root_nid).unwrap();
        let entries = parse_dir_entries(&dir_data, sb.block_size, root_inode.size).unwrap();

        let small_entry = entries.iter().find(|e| e.name == "small.txt").unwrap();
        let small_inode = Inode::parse(&image, small_entry.nid, &sb).unwrap();

        assert_eq!(small_inode.size, 12, "small.txt should be 12 bytes");
        assert_eq!(small_inode.data_layout(), EROFS_INODE_FLAT_INLINE, "small file should be inline");

        let content = img.read_file(small_entry.nid).unwrap();
        assert_eq!(content, b"hello erofs\n", "small.txt content mismatch");
    }

    #[test]
    fn test_large_file_plain() {
        let (image, _tmp) = build_test_image();
        let sb = Superblock::parse(&image).unwrap();
        let img = crate::erofs::ErofsImage::open(_tmp.path()).unwrap();

        let root_nid = sb.root_nid as u64;
        let root_inode = Inode::parse(&image, root_nid, &sb).unwrap();
        let dir_data = img.read_file(root_nid).unwrap();
        let entries = parse_dir_entries(&dir_data, sb.block_size, root_inode.size).unwrap();

        let large_entry = entries.iter().find(|e| e.name == "large.bin").unwrap();
        let large_inode = Inode::parse(&image, large_entry.nid, &sb).unwrap();

        assert_eq!(large_inode.size, 8192, "large.bin should be 8192 bytes");

        let content = img.read_file(large_entry.nid).unwrap();
        let expected: Vec<u8> = (0u8..=255).cycle().take(8192).collect();
        assert_eq!(content, expected, "large.bin content mismatch");
    }

    #[test]
    fn test_symlink_target() {
        let (_image, _tmp) = build_test_image();
        let img = crate::erofs::ErofsImage::open(_tmp.path()).unwrap();
        let sb = &img.superblock;

        let root_nid = sb.root_nid as u64;
        let dir_data = img.read_file(root_nid).unwrap();
        let root_inode = Inode::parse(img.data(), root_nid, sb).unwrap();
        let entries = parse_dir_entries(&dir_data, sb.block_size, root_inode.size).unwrap();

        let link_entry = entries.iter().find(|e| e.name == "link").unwrap();
        let link_inode = Inode::parse(img.data(), link_entry.nid, sb).unwrap();
        assert!(link_inode.is_symlink(), "link should be a symlink");

        let target_bytes = img.read_file(link_entry.nid).unwrap();
        let target = std::str::from_utf8(&target_bytes).unwrap().trim_end_matches('\0');
        assert_eq!(target, "../etc/passwd", "symlink target mismatch: {target}");
    }

    #[test]
    fn test_xattr_selinux() {
        let (image, _tmp) = build_test_image();
        let sb = Superblock::parse(&image).unwrap();
        let img = crate::erofs::ErofsImage::open(_tmp.path()).unwrap();

        // Navigate to /sub/xattr_file.txt
        let root_nid = sb.root_nid as u64;
        let root_inode = Inode::parse(&image, root_nid, &sb).unwrap();
        let dir_data = img.read_file(root_nid).unwrap();
        let root_entries = parse_dir_entries(&dir_data, sb.block_size, root_inode.size).unwrap();

        let sub_entry = root_entries.iter().find(|e| e.name == "sub").unwrap();
        let sub_inode = Inode::parse(&image, sub_entry.nid, &sb).unwrap();
        assert!(sub_inode.is_dir());

        let sub_data = img.read_file(sub_entry.nid).unwrap();
        let sub_entries = parse_dir_entries(&sub_data, sb.block_size, sub_inode.size).unwrap();

        let xattr_entry = sub_entries.iter().find(|e| e.name == "xattr_file.txt").unwrap();
        let xattr_inode = Inode::parse(&image, xattr_entry.nid, &sb).unwrap();
        assert!(xattr_inode.i_xattr_icount > 0, "should have xattrs");

        let xattrs = read_xattrs(&image, &xattr_inode, &sb);
        let ctx = get_selinux_context(&xattrs);
        assert_eq!(
            ctx,
            Some("u:object_r:vendor_file:s0".to_string()),
            "SELinux context mismatch"
        );
    }

    #[test]
    fn test_subdirectory_traversal() {
        let (image, _tmp) = build_test_image();
        let sb = Superblock::parse(&image).unwrap();
        let img = crate::erofs::ErofsImage::open(_tmp.path()).unwrap();

        // Build full tree with the reader
        let tree = img.build_tree().unwrap();

        fn find_node<'a>(node: &'a FileNode, name: &str) -> Option<&'a FileNode> {
            if node.name == name { return Some(node); }
            for child in &node.children {
                if let Some(found) = find_node(child, name) {
                    return Some(found);
                }
            }
            None
        }

        assert!(find_node(&tree, "small.txt").is_some(), "small.txt not found in tree");
        assert!(find_node(&tree, "large.bin").is_some(), "large.bin not found in tree");
        assert!(find_node(&tree, "link").is_some(), "link not found in tree");
        assert!(find_node(&tree, "sub").is_some(), "sub not found in tree");
        assert!(find_node(&tree, "xattr_file.txt").is_some(), "xattr_file.txt not found in tree");
    }

    #[test]
    fn test_xattr_ibody_round_trip() {
        let mut xattrs = HashMap::new();
        xattrs.insert("security.selinux".to_string(), b"u:object_r:test:s0\0".to_vec());

        let ibody = build_xattr_ibody(&xattrs);
        assert!(!ibody.is_empty());
        assert_eq!(ibody.len() % 4, 0, "ibody must be 4-byte aligned");
        assert!(ibody.len() >= EROFS_XATTR_IBODY_HEADER_SIZE);

        let icount = xattr_icount(ibody.len());
        assert!(icount > 0);
        // Verify formula: ibody_size = 12 + (icount - 1) * 4
        let expected_ibody = EROFS_XATTR_IBODY_HEADER_SIZE + (icount as usize - 1) * 4;
        assert_eq!(ibody.len(), expected_ibody,
            "ibody size {} != expected {} (icount={})", ibody.len(), expected_ibody, icount);
    }

    fn build_compressed_test_image() -> (Vec<u8>, NamedTempFile) {
        let (root, data, xattrs) = make_test_tree();

        let builder = ErofsBuilder {
            block_size: 4096,
            timestamp: 1230768000,
            compress: true,
        };
        let tmp = NamedTempFile::new().unwrap();
        let read_file = |id: u64| -> FsResult<Vec<u8>> {
            Ok(data.get(&id).cloned().unwrap_or_default())
        };
        let read_xattrs = |id: u64| -> FsResult<HashMap<String, Vec<u8>>> {
            Ok(xattrs.get(&id).cloned().unwrap_or_default())
        };

        builder.build_from_tree(&root, read_file, read_xattrs, tmp.path()).unwrap();
        let image_data = std::fs::read(tmp.path()).unwrap();
        (image_data, tmp)
    }

    #[test]
    fn test_compressed_superblock() {
        let (image, _tmp) = build_compressed_test_image();
        let sb = Superblock::parse(&image).unwrap();
        assert_eq!(sb.magic, EROFS_SUPER_MAGIC);
        assert_eq!(sb.block_size, 4096);
        assert!(sb.root_nid >= 36);
        // feature_incompat should have ZERO_PADDING set
        assert_ne!(sb.feature_incompat & EROFS_FEATURE_INCOMPAT_ZERO_PADDING, 0,
            "ZERO_PADDING feature should be set for compressed images");
    }

    #[test]
    fn test_compressed_large_file_roundtrip() {
        let (_image, _tmp) = build_compressed_test_image();
        let img = crate::erofs::ErofsImage::open(_tmp.path()).unwrap();
        let sb = &img.superblock;

        // Navigate to large.bin via directory
        let root_nid = sb.root_nid as u64;
        let root_inode = Inode::parse(img.data(), root_nid, sb).unwrap();
        let dir_data = img.read_file(root_nid).unwrap();
        let entries = parse_dir_entries(&dir_data, sb.block_size, root_inode.size).unwrap();

        let large_entry = entries.iter().find(|e| e.name == "large.bin").unwrap();
        let large_inode = Inode::parse(img.data(), large_entry.nid, sb).unwrap();
        assert_eq!(large_inode.size, 8192, "large.bin should be 8192 bytes");
        assert_eq!(large_inode.data_layout(), EROFS_INODE_COMPRESSED_FULL,
            "large.bin should be compressed");

        // Read and verify content matches original
        let content = img.read_file(large_entry.nid).unwrap();
        let expected: Vec<u8> = (0u8..=255).cycle().take(8192).collect();
        assert_eq!(content.len(), expected.len(), "decompressed size mismatch");
        assert_eq!(content, expected, "large.bin compressed content mismatch");
    }

    #[test]
    fn test_compressed_small_file_stays_inline() {
        let (image, _tmp) = build_compressed_test_image();
        let sb = Superblock::parse(&image).unwrap();
        let img = crate::erofs::ErofsImage::open(_tmp.path()).unwrap();

        let root_nid = sb.root_nid as u64;
        let root_inode = Inode::parse(&image, root_nid, &sb).unwrap();
        let dir_data = img.read_file(root_nid).unwrap();
        let entries = parse_dir_entries(&dir_data, sb.block_size, root_inode.size).unwrap();

        let small_entry = entries.iter().find(|e| e.name == "small.txt").unwrap();
        let small_inode = Inode::parse(&image, small_entry.nid, &sb).unwrap();
        // Small files (< block_size) should NOT be compressed
        assert_ne!(small_inode.data_layout(), EROFS_INODE_COMPRESSED_FULL,
            "small files should not use compressed layout");
        let content = img.read_file(small_entry.nid).unwrap();
        assert_eq!(content, b"hello erofs\n");
    }

    #[test]
    fn test_compressed_symlink_not_compressed() {
        let (image, _tmp) = build_compressed_test_image();
        let sb = Superblock::parse(&image).unwrap();
        let img = crate::erofs::ErofsImage::open(_tmp.path()).unwrap();

        let root_nid = sb.root_nid as u64;
        let root_inode = Inode::parse(&image, root_nid, &sb).unwrap();
        let dir_data = img.read_file(root_nid).unwrap();
        let entries = parse_dir_entries(&dir_data, sb.block_size, root_inode.size).unwrap();

        let link_entry = entries.iter().find(|e| e.name == "link").unwrap();
        let link_inode = Inode::parse(&image, link_entry.nid, &sb).unwrap();
        assert!(link_inode.is_symlink());
        assert_ne!(link_inode.data_layout(), EROFS_INODE_COMPRESSED_FULL,
            "symlinks should not be compressed");

        let target_bytes = img.read_file(link_entry.nid).unwrap();
        let target = std::str::from_utf8(&target_bytes).unwrap().trim_end_matches('\0');
        assert_eq!(target, "../etc/passwd");
    }

    #[test]
    fn test_compressed_tree_roundtrip() {
        let (_image, _tmp) = build_compressed_test_image();
        let img = crate::erofs::ErofsImage::open(_tmp.path()).unwrap();

        let tree = img.build_tree().unwrap();

        fn find_node<'a>(node: &'a FileNode, name: &str) -> Option<&'a FileNode> {
            if node.name == name { return Some(node); }
            for child in &node.children {
                if let Some(found) = find_node(child, name) {
                    return Some(found);
                }
            }
            None
        }

        assert!(find_node(&tree, "small.txt").is_some());
        assert!(find_node(&tree, "large.bin").is_some());
        assert!(find_node(&tree, "link").is_some());
        assert!(find_node(&tree, "sub").is_some());
        assert!(find_node(&tree, "xattr_file.txt").is_some());
    }

    #[test]
    fn test_compressed_xattr_preserved() {
        let (image, _tmp) = build_compressed_test_image();
        let sb = Superblock::parse(&image).unwrap();
        let img = crate::erofs::ErofsImage::open(_tmp.path()).unwrap();

        // Navigate to /sub/xattr_file.txt
        let root_nid = sb.root_nid as u64;
        let root_inode = Inode::parse(&image, root_nid, &sb).unwrap();
        let dir_data = img.read_file(root_nid).unwrap();
        let root_entries = parse_dir_entries(&dir_data, sb.block_size, root_inode.size).unwrap();

        let sub_entry = root_entries.iter().find(|e| e.name == "sub").unwrap();
        let sub_inode = Inode::parse(&image, sub_entry.nid, &sb).unwrap();
        let sub_data = img.read_file(sub_entry.nid).unwrap();
        let sub_entries = parse_dir_entries(&sub_data, sb.block_size, sub_inode.size).unwrap();

        let xattr_entry = sub_entries.iter().find(|e| e.name == "xattr_file.txt").unwrap();
        let xattr_inode = Inode::parse(&image, xattr_entry.nid, &sb).unwrap();
        assert!(xattr_inode.i_xattr_icount > 0, "should have xattrs");

        let xattrs = read_xattrs(&image, &xattr_inode, &sb);
        let ctx = get_selinux_context(&xattrs);
        assert_eq!(ctx, Some("u:object_r:vendor_file:s0".to_string()));

        // Verify content
        let content = img.read_file(xattr_entry.nid).unwrap();
        assert_eq!(content, b"xattr test content\n");
    }
}
