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
//! When `compress=true`, regular files >= block_size use the COMPRESSED_FULL layout:
//! the file is cut into 64 KiB pclusters, each LZ4-compressed on its own and stored
//! right-aligned in as few blocks as it needs (big pclusters, ZERO_PADDING); pclusters
//! that do not shrink are stored as PLAIN lclusters.

use std::collections::HashMap;
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::error::{FsError, FsResult};
use crate::{FileNode, FileSource};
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
            compress: false,
        }
    }

    /// Build an EROFS image from a `FileNode` tree, with file content and xattrs from closures.
    ///
    /// Thin adapter over [`build`](Self::build); each closure call returns a whole file, so
    /// prefer `build` with a [`FileSource`] for large inputs.
    pub fn build_from_tree(
        &self,
        root: &FileNode,
        read_file: impl Fn(u64) -> FsResult<Vec<u8>>,
        read_xattrs: impl Fn(u64) -> FsResult<HashMap<String, Vec<u8>>>,
        output: &Path,
    ) -> FsResult<()> {
        struct Closures<F, X>(F, X);
        impl<F, X> FileSource for Closures<F, X>
        where
            F: Fn(u64) -> FsResult<Vec<u8>>,
            X: Fn(u64) -> FsResult<HashMap<String, Vec<u8>>>,
        {
            fn size(&self, id: u64) -> FsResult<u64> {
                Ok((self.0)(id)?.len() as u64)
            }
            fn read_to(&self, id: u64, out: &mut dyn Write) -> FsResult<u64> {
                let d = (self.0)(id)?;
                out.write_all(&d)?;
                Ok(d.len() as u64)
            }
            fn xattrs(&self, id: u64) -> FsResult<HashMap<String, Vec<u8>>> {
                (self.1)(id)
            }
        }
        self.build(root, &Closures(read_file, read_xattrs), output)
    }

    /// Build an EROFS image from an ext4 image's file tree (convenience wrapper).
    pub fn build_from_ext4(
        &self,
        source: &super::super::ext4::Ext4Image,
        output: &Path,
    ) -> FsResult<()> {
        let tree = source.build_tree()?;
        self.build(&tree, source, output)
    }

    /// Build an EROFS image of `root` into `output`.
    ///
    /// Two passes, bounded memory: pass 1 streams every file through the encoder into an
    /// unnamed spill file next to `output`, keeping only offsets and the pcluster list per
    /// node; pass 2 lays out the metadata (in memory) and writes metadata + spill ranges to
    /// a temporary file that is renamed to `output` on success. On error `output` is not
    /// created.
    pub fn build(&self, root: &FileNode, src: &dyn FileSource, output: &Path) -> FsResult<()> {
        let dir = match output.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => std::path::PathBuf::from("."),
        };
        let spill_file = tempfile::tempfile_in(&dir)?;
        let mut spill = Spill { w: BufWriter::with_capacity(1 << 20, spill_file), pos: 0 };

        // ── Pass 1: collect nodes, stream file data into the spill file ──────
        let mut nodes: Vec<NodeInfo> = Vec::new();
        let mut enc = BatchEncoder::new(self.block_size as usize);
        self.collect_nodes(root, u64::MAX, src, &mut spill, &mut enc, &mut nodes)?;
        enc.flush(&mut spill)?;
        enc.apply(&mut nodes);
        let mut spill_file = spill.w.into_inner().map_err(|e| FsError::Io(e.into_error()))?;

        // ── Pass 2: layout, then write ───────────────────────────────────────
        let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
        {
            let mut out = BufWriter::with_capacity(1 << 20, tmp.as_file_mut());
            self.layout_and_write(&mut nodes, &mut spill_file, &mut out)?;
            out.flush()?;
        }
        tmp.as_file().sync_all()?;
        tmp.persist(output).map_err(|e| FsError::Io(e.error))?;
        Ok(())
    }

    fn layout_and_write(
        &self,
        nodes: &mut [NodeInfo],
        spill: &mut std::fs::File,
        out: &mut dyn Write,
    ) -> FsResult<()> {
        let bs = self.block_size as usize;
        let total_inos = nodes.len() as u64;
        let has_compressed = nodes.iter().any(|n| n.pcls.is_some());

        // ── Phase 1b: directory data sizes (depend only on child names) ──────
        {
            let mut dir_child_names: HashMap<u64, Vec<(String, u8)>> = HashMap::new();
            for info in nodes.iter() {
                if info.parent_src_id != u64::MAX {
                    dir_child_names
                        .entry(info.parent_src_id)
                        .or_default()
                        .push((info.name.clone(), info.dirent_file_type));
                }
            }
            for info in nodes.iter_mut() {
                if info.is_dir {
                    let children: Vec<(u64, String, u8)> = dir_child_names
                        .get(&info.src_id)
                        .map(|c| c.iter().map(|(n, ft)| (0, n.clone(), *ft)).collect())
                        .unwrap_or_default();
                    // Same entry order as phase 3, so the block split (and the tail size)
                    // computed here matches the directory data written later.
                    let dir_size = build_dir_block(&dir_entries(0, 0, children), bs).len();
                    info.inline_tail_bytes = if dir_size < bs { dir_size } else { dir_size % bs };
                }
            }
        }

        // ── Phase 2: assign NIDs ─────────────────────────────────────────────
        // meta_blkaddr = 0, so inode_offset(nid) = nid * 32. The superblock ends at 1152;
        // with compression the LZ4 config record (2 + 14 bytes) follows it.
        let meta_start = if has_compressed { EROFS_SUPER_OFFSET + 128 + 16 } else { EROFS_SUPER_OFFSET + 128 };
        let mut next_nid = slots_needed(meta_start) as u64;

        for info in nodes.iter_mut() {
            info.nid = next_nid;
            let meta_after_inode = if let Some(pcls) = &info.pcls {
                let lclusters: usize = pcls.iter().map(|p| p.lclusters() as usize).sum();
                info.compress_index_bytes = 8 + 8 + lclusters * 8;
                let aligned = (64 + info.xattr_ibody.len() + 7) & !7;
                aligned + info.compress_index_bytes
            } else {
                let inode_byte = next_nid as usize * EROFS_INODE_SLOT_SIZE;
                let inode_end = inode_byte + 64 + info.xattr_ibody.len() + info.inline_tail_bytes;
                let block_end = inode_byte / bs * bs + bs;
                if info.inline_tail_bytes > 0 && inode_end > block_end {
                    info.inline_tail_bytes = 0; // would cross a block boundary
                }
                64 + info.xattr_ibody.len() + info.inline_tail_bytes
            };
            next_nid += slots_needed(meta_after_inode) as u64;
        }

        let id_to_nid: HashMap<u64, u64> = nodes.iter().map(|n| (n.src_id, n.nid)).collect();
        for info in nodes.iter_mut() {
            info.parent_nid = if info.parent_src_id == u64::MAX {
                info.nid
            } else {
                *id_to_nid.get(&info.parent_src_id).ok_or_else(|| {
                    FsError::InvalidFormat(format!("parent src_id {} not found", info.parent_src_id))
                })?
            };
        }

        // ── Phase 3: directory data with real NIDs ───────────────────────────
        let mut dir_children: HashMap<u64, Vec<(u64, String, u8)>> = HashMap::new();
        for info in nodes.iter() {
            if info.parent_nid != info.nid {
                dir_children
                    .entry(info.parent_nid)
                    .or_default()
                    .push((info.nid, info.name.clone(), info.dirent_file_type));
            }
        }
        for info in nodes.iter_mut() {
            if info.is_dir {
                let children = dir_children.remove(&info.nid).unwrap_or_default();
                let entries = dir_entries(info.nid, info.parent_nid, children);
                info.dir_data = build_dir_block(&entries, bs);
                info.size = info.dir_data.len() as u64;
            }
        }

        // ── Phase 4: data block addresses (sequential, in node order) ────────
        let meta_end_byte = next_nid as usize * EROFS_INODE_SLOT_SIZE;
        let data_start_block = (meta_end_byte + bs - 1) / bs;
        let mut next_data_block = data_start_block;

        for info in nodes.iter_mut() {
            if let Some(pcls) = &info.pcls {
                info.blkaddr = next_data_block as u32;
                next_data_block += pcls.iter().map(|p| p.blocks() as usize).sum::<usize>();
                info.use_inline = false;
                continue;
            }
            let data_size = info.size as usize;
            if data_size == 0 {
                info.blkaddr = 0;
                info.use_inline = false;
                continue;
            }
            let bulk_size = data_size / bs * bs;
            let tail_size = data_size % bs;
            if bulk_size == 0 && info.inline_tail_bytes > 0 {
                info.use_inline = true;
                info.blkaddr = 0;
            } else if bulk_size == 0 {
                info.use_inline = false;
                info.blkaddr = next_data_block as u32;
                next_data_block += 1;
            } else {
                info.use_inline = tail_size > 0 && info.inline_tail_bytes > 0;
                let needed = if info.use_inline { bulk_size / bs } else { (data_size + bs - 1) / bs };
                info.blkaddr = next_data_block as u32;
                next_data_block += needed;
            }
        }
        let total_data_blocks = next_data_block;
        if total_data_blocks > u32::MAX as usize {
            return Err(FsError::InvalidFormat("EROFS image exceeds 2^32 blocks".into()));
        }

        // ── Phase 5+6: metadata area (superblock, inodes, inline data) ───────
        let mut meta = vec![0u8; data_start_block * bs];
        write_superblock(
            &mut meta,
            nodes[0].nid as u16,
            total_inos,
            total_data_blocks as u32,
            0,
            0,
            self.block_size,
            self.timestamp,
            has_compressed,
        );
        if has_compressed {
            // z_erofs_lz4_cfgs record: le16 size, then { max_distance, max_pclusterblks, reserved[10] }
            let o = EROFS_SUPER_OFFSET + 128;
            meta[o..o + 2].copy_from_slice(&14u16.to_le_bytes());
            meta[o + 2..o + 4].copy_from_slice(&u16::MAX.to_le_bytes());
            meta[o + 4..o + 6].copy_from_slice(&(PCLUSTER_LCLUSTERS as u16).to_le_bytes());
        }

        for info in nodes.iter() {
            let inode_off = info.nid as usize * EROFS_INODE_SLOT_SIZE;
            if let Some(pcls) = &info.pcls {
                let total_blocks: u32 = pcls.iter().map(|p| p.blocks()).sum();
                write_extended_inode(
                    &mut meta, inode_off, EROFS_INODE_COMPRESSED_FULL, &info.mode_file_type,
                    info.mode, info.size, total_blocks, info.uid, info.gid, info.mtime,
                    info.mtime_nsec, info.nlink, &info.xattr_ibody,
                );
                let hdr = (inode_off + 64 + info.xattr_ibody.len() + 7) & !7;
                // z_erofs_map_header: fragmentoff(4)=0, advise, algorithmtype=LZ4, clusterbits=0
                meta[hdr + 4..hdr + 6].copy_from_slice(&Z_EROFS_ADVISE_BIG_PCLUSTER_1.to_le_bytes());
                meta[hdr + 6] = Z_EROFS_COMPRESSION_LZ4;
                meta[hdr + 7] = 0;
                write_full_index(&mut meta[hdr + 16..hdr + info.compress_index_bytes], pcls, info.blkaddr);
            } else {
                let data_size = info.size as usize;
                let layout = if data_size > 0 && info.use_inline {
                    EROFS_INODE_FLAT_INLINE
                } else {
                    EROFS_INODE_FLAT_PLAIN
                };
                let blkaddr = if data_size == 0 { 0 } else { info.blkaddr };
                write_extended_inode(
                    &mut meta, inode_off, layout, &info.mode_file_type, info.mode,
                    data_size as u64, blkaddr, info.uid, info.gid, info.mtime, info.mtime_nsec, info.nlink,
                    &info.xattr_ibody,
                );
                if info.use_inline && data_size % bs > 0 {
                    let tail = info.tail_bytes(bs);
                    let at = inode_off + 64 + info.xattr_ibody.len();
                    meta[at..at + tail.len()].copy_from_slice(tail);
                }
            }
        }
        out.write_all(&meta)?;
        drop(meta);

        // ── Phase 7: data blocks, in the order they were assigned ────────────
        let mut pos_block = data_start_block;
        let zeros = vec![0u8; bs];
        for info in nodes.iter() {
            if let Some(pcls) = &info.pcls {
                debug_assert_eq!(info.blkaddr as usize, pos_block);
                let blocks: u64 = pcls.iter().map(|p| p.blocks() as u64).sum();
                copy_spill(spill, info.spill_off, blocks * bs as u64, out)?;
                pos_block += blocks as usize;
                continue;
            }
            let data_size = info.size as usize;
            if data_size == 0 || info.blkaddr == 0 {
                continue;
            }
            debug_assert_eq!(info.blkaddr as usize, pos_block);
            if info.all_in_blocks {
                let blocks = (data_size + bs - 1) / bs;
                copy_spill(spill, info.spill_off, (blocks * bs) as u64, out)?;
                pos_block += blocks;
                continue;
            }
            let bulk = data_size / bs * bs;
            if bulk > 0 {
                if info.is_dir {
                    out.write_all(&info.dir_data[..bulk])?;
                } else {
                    copy_spill(spill, info.spill_off, bulk as u64, out)?;
                }
                pos_block += bulk / bs;
            }
            if !info.use_inline && data_size % bs > 0 {
                let tail = info.tail_bytes(bs);
                out.write_all(tail)?;
                out.write_all(&zeros[..bs - tail.len()])?;
                pos_block += 1;
            }
        }
        debug_assert_eq!(pos_block, total_data_blocks);
        Ok(())
    }

    /// Pass 1: flatten the tree (root first) and stream file data into the spill file.
    fn collect_nodes(
        &self,
        node: &FileNode,
        parent_src_id: u64,
        src: &dyn FileSource,
        spill: &mut Spill,
        enc: &mut BatchEncoder,
        out: &mut Vec<NodeInfo>,
    ) -> FsResult<()> {
        let bs = self.block_size as u64;
        let ft = node.mode & S_IFMT;
        let is_dir = ft == S_IFDIR;

        let xattrs = src.xattrs(node.id)?;
        let mut info = NodeInfo {
            nid: 0,
            src_id: node.id,
            parent_src_id,
            parent_nid: 0,
            name: node.name.clone(),
            mode: node.mode,
            mode_file_type: ft,
            uid: node.uid,
            mtime: u64::from(node.mtime),
            mtime_nsec: node.mtime_nsec,
            gid: node.gid,
            nlink: match (node.nlink, is_dir) {
                (0, true) => 2,
                (0, false) => 1,
                (n, _) => n as u32,
            },
            is_dir,
            dirent_file_type: mode_to_dirent_ft(ft),
            xattr_ibody: build_xattr_ibody(&xattrs),
            size: 0,
            spill_off: 0,
            tail: Vec::new(),
            dir_data: Vec::new(),
            pcls: None,
            inline_tail_bytes: 0,
            blkaddr: 0,
            use_inline: false,
            compress_index_bytes: 0,
            all_in_blocks: false,
        };

        if ft == S_IFREG {
            let size = src.size(node.id)?;
            info.size = size;
            info.spill_off = spill.pos;
            if self.compress && size >= bs {
                // Pclusters go into the shared batch encoder; their spill offsets and the
                // pcluster list are filled in by BatchEncoder::apply after pass 1.
                enc.begin(out.len());
                let n = src.read_to(node.id, &mut EncWriter { enc: &mut *enc, spill: &mut *spill })?;
                enc.end_file(spill)?;
                check_len(&node.name, n, size)?;
            } else {
                if size >= bs {
                    enc.flush(spill)?; // keep spill order: pending pclusters first
                }
                info.spill_off = spill.pos;
                let mut sink = FlatSink { spill, bulk_left: size / bs * bs, tail: Vec::new() };
                let n = src.read_to(node.id, &mut sink)?;
                check_len(&node.name, n, size)?;
                info.tail = sink.tail;
                info.inline_tail_bytes = (size % bs) as usize;
            }
        } else if ft == S_IFLNK {
            let mut data = Vec::new();
            let _ = src.read_to(node.id, &mut data);
            let data = if data.is_empty() {
                node.symlink_target.as_deref().unwrap_or("").as_bytes().to_vec()
            } else {
                let len = data.iter().rposition(|&b| b != 0).map(|i| i + 1).unwrap_or(data.len());
                data[..len].to_vec()
            };
            info.size = data.len() as u64;
            if info.size >= bs {
                enc.flush(spill)?;
            }
            info.spill_off = spill.pos;
            let mut sink = FlatSink { spill, bulk_left: info.size / bs * bs, tail: Vec::new() };
            sink.write_all(&data)?;
            info.tail = sink.tail;
            info.inline_tail_bytes = (info.size % bs) as usize;
        }

        out.push(info);
        for child in &node.children {
            self.collect_nodes(child, node.id, src, spill, enc, out)?;
        }
        Ok(())
    }
}

/// Lclusters per pcluster (64 KiB of input with 4 KiB blocks).
const PCLUSTER_LCLUSTERS: usize = 16;

fn check_len(name: &str, got: u64, want: u64) -> FsResult<()> {
    if got != want {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!("{name}: source gave {got} bytes, expected {want}"),
        )));
    }
    Ok(())
}

/// Copies `len` bytes at `off` of the spill file to `out`.
fn copy_spill(spill: &mut std::fs::File, off: u64, len: u64, out: &mut dyn Write) -> FsResult<()> {
    spill.seek(SeekFrom::Start(off))?;
    let n = std::io::copy(&mut (&mut *spill).take(len), out)?;
    if n != len {
        return Err(FsError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "spill file shorter than recorded",
        )));
    }
    Ok(())
}

/// Writes the lcluster index of a compressed inode (full layout, 8 bytes per lcluster).
fn write_full_index(idx: &mut [u8], pcls: &[Pcl], first_blk: u32) {
    let mut lcn = 0usize;
    let mut blk = first_blk;
    let mut put = |lcn: usize, advise: u16, a: u16, b: u16, blkaddr: Option<u32>| {
        let e = &mut idx[lcn * 8..lcn * 8 + 8];
        e[0..2].copy_from_slice(&advise.to_le_bytes());
        e[2..4].copy_from_slice(&0u16.to_le_bytes()); // clusterofs: pclusters start on lclusters
        match blkaddr {
            Some(addr) => e[4..8].copy_from_slice(&addr.to_le_bytes()),
            None => {
                e[4..6].copy_from_slice(&a.to_le_bytes());
                e[6..8].copy_from_slice(&b.to_le_bytes());
            }
        }
    };
    for p in pcls {
        match *p {
            Pcl::Compressed { lclusters, blocks } => {
                put(lcn, Z_EROFS_LCLUSTER_TYPE_HEAD1, 0, 0, Some(blk));
                for j in 1..lclusters as usize {
                    // delta[0]: distance back to the head; the first NONHEAD carries the
                    // pcluster's block count instead (big pcluster). delta[1]: to next head.
                    let d0 = if j == 1 { Z_EROFS_LI_D0_CBLKCNT | blocks as u16 } else { j as u16 };
                    put(lcn + j, Z_EROFS_LCLUSTER_TYPE_NONHEAD, d0, (lclusters as usize - j) as u16, None);
                }
                lcn += lclusters as usize;
                blk += blocks;
            }
            Pcl::Plain { lclusters } => {
                // An uncompressed pcluster is one lcluster: one PLAIN head per block.
                for j in 0..lclusters as usize {
                    put(lcn + j, Z_EROFS_LCLUSTER_TYPE_PLAIN, 0, 0, Some(blk + j as u32));
                }
                lcn += lclusters as usize;
                blk += lclusters;
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Internal structures
// ─────────────────────────────────────────────────────────────────────────────

/// One physical cluster of a compressed file.
#[derive(Clone, Copy)]
enum Pcl {
    /// LZ4 data right-aligned in `blocks` blocks, decoding to `lclusters` lclusters.
    Compressed { lclusters: u32, blocks: u32 },
    /// `lclusters` blocks stored as-is.
    Plain { lclusters: u32 },
}

impl Pcl {
    fn lclusters(&self) -> u32 {
        match *self {
            Pcl::Compressed { lclusters, .. } | Pcl::Plain { lclusters } => lclusters,
        }
    }
    fn blocks(&self) -> u32 {
        match *self {
            Pcl::Compressed { blocks, .. } => blocks,
            Pcl::Plain { lclusters } => lclusters,
        }
    }
}

struct Spill {
    w: BufWriter<std::fs::File>,
    pos: u64,
}

impl Spill {
    fn write(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.w.write_all(b)?;
        self.pos += b.len() as u64;
        Ok(())
    }
}

/// Writer for flat files: the whole blocks go to the spill file, the tail is kept.
struct FlatSink<'a> {
    spill: &'a mut Spill,
    bulk_left: u64,
    tail: Vec<u8>,
}

impl Write for FlatSink<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.bulk_left > 0 {
            let n = (buf.len() as u64).min(self.bulk_left) as usize;
            self.spill.write(&buf[..n])?;
            self.bulk_left -= n as u64;
            return Ok(n);
        }
        self.tail.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Cuts file contents into 64 KiB pclusters and compresses them in parallel batches
/// (several files may share a batch); results are spilled in input order, so the output
/// is identical to a sequential run.
struct BatchEncoder {
    bs: usize,
    max_batch: usize,
    node: usize,
    cur: Vec<u8>,
    batch: Vec<(usize, Vec<u8>)>,
    /// (node index, spill offset, pcluster), in spill order
    done: Vec<(usize, u64, Pcl)>,
}

impl BatchEncoder {
    fn new(bs: usize) -> Self {
        Self {
            bs,
            max_batch: rayon::current_num_threads() * 8,
            node: 0,
            cur: Vec::with_capacity(PCLUSTER_LCLUSTERS * bs),
            batch: Vec::new(),
            done: Vec::new(),
        }
    }

    fn begin(&mut self, node: usize) {
        self.node = node;
    }

    fn seal(&mut self, spill: &mut Spill) -> std::io::Result<()> {
        if self.cur.is_empty() {
            return Ok(());
        }
        let data = std::mem::replace(&mut self.cur, Vec::with_capacity(PCLUSTER_LCLUSTERS * self.bs));
        self.batch.push((self.node, data));
        if self.batch.len() >= self.max_batch {
            self.flush(spill)?;
        }
        Ok(())
    }

    fn end_file(&mut self, spill: &mut Spill) -> std::io::Result<()> {
        self.seal(spill)
    }

    /// Compresses the pending batch in parallel and spills it in order.
    fn flush(&mut self, spill: &mut Spill) -> std::io::Result<()> {
        use rayon::prelude::*;
        let bs = self.bs;
        let encoded: Vec<Option<Vec<u8>>> = self.batch.par_iter().map(|(_, d)| encode_pcluster(d, bs)).collect();
        for ((node, data), enc) in self.batch.drain(..).zip(encoded) {
            let off = spill.pos;
            let lclusters = data.len().div_ceil(bs);
            match enc {
                Some(c) => {
                    spill.write(&c)?;
                    self.done.push((node, off, Pcl::Compressed {
                        lclusters: lclusters as u32,
                        blocks: (c.len() / bs) as u32,
                    }));
                }
                None => {
                    spill.write(&data)?;
                    spill.write(&vec![0u8; lclusters * bs - data.len()])?;
                    self.done.push((node, off, Pcl::Plain { lclusters: lclusters as u32 }));
                }
            }
        }
        Ok(())
    }

    /// Attaches the spilled pclusters to their nodes. Nodes whose pclusters all stayed
    /// plain become FLAT_PLAIN files over the same blocks.
    fn apply(self, nodes: &mut [NodeInfo]) {
        for (node, off, pcl) in self.done {
            let n = &mut nodes[node];
            let list = n.pcls.get_or_insert_with(|| {
                n.spill_off = off;
                Vec::new()
            });
            match (list.last_mut(), pcl) {
                (Some(Pcl::Plain { lclusters: l }), Pcl::Plain { lclusters }) => *l += lclusters,
                _ => list.push(pcl),
            }
        }
        for n in nodes.iter_mut() {
            if let Some(p) = &n.pcls {
                if p.iter().all(|p| matches!(p, Pcl::Plain { .. })) {
                    n.spill_off_all_blocks();
                }
            }
        }
    }
}

/// LZ4-compresses one pcluster; returns its right-aligned, block-padded bytes
/// (EROFS ZERO_PADDING), or None if it does not save a block.
fn encode_pcluster(data: &[u8], bs: usize) -> Option<Vec<u8>> {
    let lclusters = data.len().div_ceil(bs);
    if lclusters < 2 {
        return None;
    }
    let c = lz4_flex::block::compress(data);
    let blocks = c.len().div_ceil(bs);
    if blocks >= lclusters {
        return None;
    }
    let mut v = vec![0u8; blocks * bs - c.len()];
    v.extend_from_slice(&c);
    Some(v)
}

/// Write adapter feeding one file into the batch encoder.
struct EncWriter<'a> {
    enc: &'a mut BatchEncoder,
    spill: &'a mut Spill,
}

impl Write for EncWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let cap = PCLUSTER_LCLUSTERS * self.enc.bs;
        let n = buf.len().min(cap - self.enc.cur.len());
        self.enc.cur.extend_from_slice(&buf[..n]);
        if self.enc.cur.len() == cap {
            self.enc.seal(self.spill)?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Per-node information gathered during tree traversal.
struct NodeInfo {
    /// Assigned EROFS NID (phase 2)
    nid: u64,
    /// Source tree identifier (FileNode.id)
    src_id: u64,
    /// Parent's src_id (u64::MAX for root)
    parent_src_id: u64,
    /// Parent's NID (after phase 2)
    parent_nid: u64,
    name: String,
    mode: u16,
    /// S_IFXXX file type bits
    mode_file_type: u16,
    uid: u32,
    gid: u32,
    mtime: u64,
    mtime_nsec: u32,
    nlink: u32,
    is_dir: bool,
    dirent_file_type: u8,
    /// Serialized xattr ibody (may be empty)
    xattr_ibody: Vec<u8>,
    /// Data size: file/symlink content, or directory data (phase 3)
    size: u64,
    /// Offset in the spill file of this node's whole blocks (flat) or pclusters (compressed)
    spill_off: u64,
    /// Flat files/symlinks: the bytes after the last whole block
    tail: Vec<u8>,
    /// Directory dirent data (phase 3)
    dir_data: Vec<u8>,
    /// Compressed layout: the pclusters, in order
    pcls: Option<Vec<Pcl>>,
    /// Bytes that may go inline after the inode (0 = none)
    inline_tail_bytes: usize,
    /// First data block (i_u)
    blkaddr: u32,
    /// Whether to use FLAT_INLINE
    use_inline: bool,
    /// Bytes of z_erofs_map_header + padding + lcluster indexes
    compress_index_bytes: usize,
    /// Flat file whose spilled blocks hold all of it, tail included (zero-padded)
    all_in_blocks: bool,
}

impl NodeInfo {
    /// The bytes after the last whole block.
    fn tail_bytes(&self, bs: usize) -> &[u8] {
        if self.is_dir {
            &self.dir_data[self.dir_data.len() / bs * bs..]
        } else {
            &self.tail
        }
    }

    /// A file whose pclusters all stayed plain: its spilled blocks hold the whole file,
    /// so it is stored FLAT_PLAIN from those blocks (no inline tail).
    fn spill_off_all_blocks(&mut self) {
        self.pcls = None;
        self.inline_tail_bytes = 0;
        self.all_in_blocks = true;
    }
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

/// All entries of one directory, "." and ".." included, in the byte order of their
/// names: EROFS readers (kernel, erofs-utils) binary-search names across blocks.
fn dir_entries(nid: u64, parent_nid: u64, children: Vec<(u64, String, u8)>) -> Vec<(u64, String, u8)> {
    let mut v = vec![(nid, ".".to_string(), EROFS_FT_DIR), (parent_nid, "..".to_string(), EROFS_FT_DIR)];
    v.extend(children);
    v.sort_by(|a, b| a.1.as_bytes().cmp(b.1.as_bytes()));
    v
}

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
    mtime_nsec: u32,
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
    raw[40..44].copy_from_slice(&mtime_nsec.to_le_bytes());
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
        // ZERO_PADDING (right-aligned LZ4) + COMPR_CFGS/BIG_PCLUSTER (the LZ4 config record
        // after the superblock; pclusters longer than one block).
        let feature_incompat = EROFS_FEATURE_INCOMPAT_ZERO_PADDING | EROFS_FEATURE_INCOMPAT_COMPR_CFGS;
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

    fn build_test_image() -> (Vec<u8>, tempfile::TempPath) {
        let (root, data, xattrs) = make_test_tree();

        let builder = ErofsBuilder::new();
        // closed: Windows does not replace a file that is open
        let tmp = NamedTempFile::new().unwrap().into_temp_path();
        let read_file = |id: u64| -> FsResult<Vec<u8>> {
            Ok(data.get(&id).cloned().unwrap_or_default())
        };
        let read_xattrs = |id: u64| -> FsResult<HashMap<String, Vec<u8>>> {
            Ok(xattrs.get(&id).cloned().unwrap_or_default())
        };

        builder.build_from_tree(&root, read_file, read_xattrs, &tmp).unwrap();
        let image_data = std::fs::read(&tmp).unwrap();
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
        let img = crate::erofs::ErofsImage::open(&_tmp).unwrap();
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
        let img = crate::erofs::ErofsImage::open(&_tmp).unwrap();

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
        let img = crate::erofs::ErofsImage::open(&_tmp).unwrap();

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
        let img = crate::erofs::ErofsImage::open(&_tmp).unwrap();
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
        let img = crate::erofs::ErofsImage::open(&_tmp).unwrap();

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
        let _sb = Superblock::parse(&image).unwrap();
        let img = crate::erofs::ErofsImage::open(&_tmp).unwrap();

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

    fn build_compressed_test_image() -> (Vec<u8>, tempfile::TempPath) {
        let (root, data, xattrs) = make_test_tree();

        let builder = ErofsBuilder {
            block_size: 4096,
            timestamp: 1230768000,
            compress: true,
        };
        // closed: Windows does not replace a file that is open
        let tmp = NamedTempFile::new().unwrap().into_temp_path();
        let read_file = |id: u64| -> FsResult<Vec<u8>> {
            Ok(data.get(&id).cloned().unwrap_or_default())
        };
        let read_xattrs = |id: u64| -> FsResult<HashMap<String, Vec<u8>>> {
            Ok(xattrs.get(&id).cloned().unwrap_or_default())
        };

        builder.build_from_tree(&root, read_file, read_xattrs, &tmp).unwrap();
        let image_data = std::fs::read(&tmp).unwrap();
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
        let img = crate::erofs::ErofsImage::open(&_tmp).unwrap();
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
        let img = crate::erofs::ErofsImage::open(&_tmp).unwrap();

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
        let img = crate::erofs::ErofsImage::open(&_tmp).unwrap();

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
        let img = crate::erofs::ErofsImage::open(&_tmp).unwrap();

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
        let img = crate::erofs::ErofsImage::open(&_tmp).unwrap();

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
