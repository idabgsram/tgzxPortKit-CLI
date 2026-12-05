pub mod types;
pub mod superblock;
pub mod inode;
pub mod dir;
pub mod xattr;
pub mod builder;

use std::path::Path;
use std::fs::File;
use memmap2::Mmap;

use crate::error::{FsError, FsResult};
use crate::FileNode;
use self::superblock::Superblock;
use self::inode::Inode;
use self::dir::parse_dir_entries;
use self::xattr::{read_xattrs, get_selinux_context, XattrMap};
use self::types::*;

/// An opened EROFS image (read-only)
pub struct ErofsImage {
    data: Mmap,
    pub superblock: Superblock,
}

impl ErofsImage {
    /// Open an EROFS image file read-only
    pub fn open(path: &Path) -> FsResult<Self> {
        let file = File::open(path)?;
        let mmap = unsafe { Mmap::map(&file)? };

        // Check for sparse image
        if crate::sparse::is_sparse_image(&mmap) {
            return Err(FsError::InvalidFormat(
                "Android sparse image detected. Convert to raw first.".into()
            ));
        }

        let superblock = Superblock::parse(&mmap)?;
        Ok(Self { data: mmap, superblock })
    }

    /// Build complete file tree starting from the root NID
    pub fn build_tree(&self) -> FsResult<FileNode> {
        let root_nid = self.superblock.root_nid as u64;
        self.build_node(root_nid, "/".to_string(), String::new(), 0)
    }

    fn build_node(&self, nid: u64, name: String, parent_path: String, depth: u32) -> FsResult<FileNode> {
        let data = &*self.data;
        let inode = Inode::parse(data, nid, &self.superblock)?;
        let xattrs = read_xattrs(data, &inode, &self.superblock);
        let selinux = get_selinux_context(&xattrs);

        let path = if parent_path.is_empty() || parent_path == "/" {
            format!("/{name}")
        } else {
            format!("{parent_path}/{name}")
        };

        // Symlink target
        let symlink_target = if inode.is_symlink() && inode.size > 0 && inode.size <= 4096 {
            self.read_file(nid)
                .ok()
                .map(|d| {
                    let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
                    String::from_utf8_lossy(&d[..end]).into_owned()
                })
        } else {
            None
        };

        let mut children = Vec::new();
        if inode.is_dir() && depth < 64 {
            if let Ok(dir_data) = self.read_file(nid) {
                if let Ok(dir_entries) = parse_dir_entries(&dir_data, self.superblock.block_size, inode.size) {
                    for entry in dir_entries {
                        match self.build_node(entry.nid, entry.name, path.clone(), depth + 1) {
                            Ok(child) => children.push(child),
                            Err(_) => continue,
                        }
                    }
                    // Sort: directories first, then alphabetical
                    children.sort_by(|a, b| {
                        let a_dir = (a.mode & S_IFMT) == S_IFDIR;
                        let b_dir = (b.mode & S_IFMT) == S_IFDIR;
                        b_dir.cmp(&a_dir).then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                    });
                }
            }
        }

        Ok(FileNode {
            id: nid,
            name,
            path,
            mode: inode.mode,
            size: inode.size,
            uid: inode.uid,
            gid: inode.gid,
            mtime: inode.mtime as u32,
            mtime_nsec: inode.mtime_nsec,
            nlink: inode.nlink as u16,
            selinux,
            symlink_target,
            children,
            depth,
        })
    }

    /// Read file content by NID
    pub fn read_file(&self, nid: u64) -> FsResult<Vec<u8>> {
        let mut out = Vec::new();
        self.read_file_to(nid, &mut out)?;
        Ok(out)
    }

    /// Size in bytes of the file `nid`.
    pub fn file_size(&self, nid: u64) -> FsResult<u64> {
        Ok(Inode::parse(&self.data, nid, &self.superblock)?.size)
    }

    /// Streams the file's content into `out` (one pcluster at a time for compressed files);
    /// returns bytes written.
    pub fn read_file_to(&self, nid: u64, out: &mut dyn std::io::Write) -> FsResult<u64> {
        let data = &*self.data;
        let inode = Inode::parse(data, nid, &self.superblock)?;
        let layout = inode.data_layout();

        match layout {
            EROFS_INODE_FLAT_PLAIN => {
                read_flat_plain(data, &inode, &self.superblock, out)
            }
            EROFS_INODE_FLAT_INLINE => {
                read_flat_inline(data, &inode, &self.superblock, out)
            }
            EROFS_INODE_COMPRESSED_FULL | EROFS_INODE_COMPRESSED_COMPACT => {
                read_compressed(data, &inode, &self.superblock, out)
            }
            EROFS_INODE_CHUNK_BASED => {
                Err(FsError::UnsupportedFeature("EROFS chunk-based layout not yet supported".into()))
            }
            _ => {
                Err(FsError::UnsupportedFeature(
                    format!("Unknown EROFS data layout: {layout}")
                ))
            }
        }
    }

    /// Read xattrs for a given NID
    pub fn read_xattrs(&self, nid: u64) -> FsResult<XattrMap> {
        let data = &*self.data;
        let inode = Inode::parse(data, nid, &self.superblock)?;
        Ok(read_xattrs(data, &inode, &self.superblock))
    }

    /// Image data for raw access
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Image size in bytes
    pub fn image_size(&self) -> u64 {
        self.data.len() as u64
    }
}

/// Read FLAT_PLAIN: data is in consecutive blocks starting at i_u
fn read_flat_plain(data: &[u8], inode: &Inode, sb: &Superblock, out: &mut dyn std::io::Write) -> FsResult<u64> {
    let size = inode.size as usize;
    if size == 0 {
        return Ok(0);
    }
    let offset = inode.i_u as usize * sb.block_size as usize;
    if offset + size > data.len() {
        return Err(FsError::OutOfBounds { offset: (offset + size) as u64, size: data.len() as u64 });
    }
    out.write_all(&data[offset..offset + size])?;
    Ok(size as u64)
}

/// Read FLAT_INLINE: bulk data in consecutive blocks (i_u), tail inline after inode+xattrs.
///
/// For a file of size S with block_size B: bulk = S / B blocks at i_u, tail = S % B bytes
/// inline after the inode. If S < B everything is inline.
fn read_flat_inline(data: &[u8], inode: &Inode, sb: &Superblock, out: &mut dyn std::io::Write) -> FsResult<u64> {
    let size = inode.size as usize;
    if size == 0 {
        return Ok(0);
    }
    let block_size = sb.block_size as usize;
    let bulk_size = size / block_size * block_size;
    let tail_size = size % block_size;

    if bulk_size > 0 {
        let bulk_offset = inode.i_u as usize * block_size;
        if bulk_offset + bulk_size > data.len() {
            return Err(FsError::OutOfBounds {
                offset: (bulk_offset + bulk_size) as u64,
                size: data.len() as u64,
            });
        }
        out.write_all(&data[bulk_offset..bulk_offset + bulk_size])?;
    }
    if tail_size > 0 {
        let inline_offset = inode.inline_data_offset(sb);
        if inline_offset + tail_size > data.len() {
            return Err(FsError::OutOfBounds {
                offset: (inline_offset + tail_size) as u64,
                size: data.len() as u64,
            });
        }
        out.write_all(&data[inline_offset..inline_offset + tail_size])?;
    }
    Ok(size as u64)
}

/// Read compressed data (LZ4) via the z_erofs cluster index.
fn read_compressed(data: &[u8], inode: &Inode, sb: &Superblock, out: &mut dyn std::io::Write) -> FsResult<u64> {
    read_compressed_impl(data, inode, sb, out)
}

/// LZ4 block decompressor equivalent to C `LZ4_decompress_safe`.
///
/// Unlike `lz4_flex::block::decompress` which fails on trailing zero padding,
/// this function stops when either:
/// - The output buffer is full (produced `uncompressed_size` bytes)
/// - All input is consumed
///
/// This handles the EROFS case where compressed data is stored in block-aligned
/// extents with zero padding at the end.
fn lz4_decompress_safe(src: &[u8], uncompressed_size: usize) -> Result<Vec<u8>, String> {
    let mut output = vec![0u8; uncompressed_size];
    let mut ip = 0usize; // input position
    let mut op = 0usize; // output position

    while ip < src.len() && op < uncompressed_size {
        // Read token
        let token = src[ip];
        ip += 1;

        // Literal length
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                if ip >= src.len() {
                    return Err("unexpected end of input reading literal length".into());
                }
                let b = src[ip] as usize;
                ip += 1;
                lit_len += b;
                if b != 255 {
                    break;
                }
            }
        }

        // Copy literals
        if lit_len > 0 {
            if ip + lit_len > src.len() {
                return Err("literal out of bounds".into());
            }
            if op + lit_len > uncompressed_size {
                // Partial copy to fill output
                let can_copy = uncompressed_size - op;
                output[op..op + can_copy].copy_from_slice(&src[ip..ip + can_copy]);
                op += can_copy;
                break;
            }
            output[op..op + lit_len].copy_from_slice(&src[ip..ip + lit_len]);
            ip += lit_len;
            op += lit_len;
        }

        // Check if output is full or input exhausted after literals
        if op >= uncompressed_size || ip >= src.len() {
            break;
        }

        // Read match offset (2 bytes, little-endian)
        if ip + 2 > src.len() {
            return Err("unexpected end of input reading match offset".into());
        }
        let offset = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
        ip += 2;

        if offset == 0 {
            // Zero offset in trailing padding — we're done
            break;
        }
        if offset > op {
            return Err(format!("match offset {} exceeds output position {}", offset, op));
        }

        // Match length
        let mut match_len = 4 + (token & 0x0F) as usize;
        if (token & 0x0F) == 15 {
            loop {
                if ip >= src.len() {
                    return Err("unexpected end of input reading match length".into());
                }
                let b = src[ip] as usize;
                ip += 1;
                match_len += b;
                if b != 255 {
                    break;
                }
            }
        }

        // Clamp match length to remaining output space
        let actual_match = match_len.min(uncompressed_size - op);

        // Copy match (may overlap)
        let match_start = op - offset;
        for i in 0..actual_match {
            output[op + i] = output[match_start + (i % offset)];
        }
        op += actual_match;
    }

    output.truncate(op);
    Ok(output)
}

/// LZ4 decompression with EROFS zero-padding support.
///
/// When `lz4_0padding` is true, the compressed data may have leading zero bytes
/// (block-aligned, right-justified). These leading zeros are skipped before
/// passing to the actual LZ4 decompressor.
fn erofs_lz4_decompress(src: &[u8], uncompressed_size: usize, lz4_0padding: bool) -> Result<Vec<u8>, String> {
    if lz4_0padding {
        let margin = src.iter().position(|&b| b != 0).unwrap_or(src.len());
        if margin >= src.len() {
            return Err("all-zero compressed block".into());
        }
        lz4_decompress_safe(&src[margin..], uncompressed_size)
    } else {
        lz4_decompress_safe(src, uncompressed_size)
    }
}

fn read_compressed_impl(data: &[u8], inode: &Inode, sb: &Superblock, out: &mut dyn std::io::Write) -> FsResult<u64> {
    let size = inode.size as usize;
    if size == 0 {
        return Ok(0);
    }

    let layout = inode.data_layout();
    match layout {
        EROFS_INODE_COMPRESSED_FULL => read_compressed_full(data, inode, sb, out),
        EROFS_INODE_COMPRESSED_COMPACT => read_compressed_compact(data, inode, sb, out),
        _ => Err(FsError::UnsupportedFeature(
            format!("Unknown compressed layout: {layout}")
        )),
    }
}

/// Parsed `z_erofs_map_header` of a compressed inode.
struct MapHeader {
    /// Offset of the 8-byte map header (8-byte aligned after inode + xattrs).
    off: usize,
    advise: u16,
    lclusterbits: u32,
    big_pcluster: bool,
    /// Algorithm for HEAD2 lclusters (high nibble of h_algorithmtype).
    head2_algorithm: u8,
    /// ztailpacking: size of the last pcluster stored inline after the index (0 = none).
    idata_size: usize,
    /// Uncompressed pclusters are rotated by their in-block offset.
    interlaced: bool,
}

fn parse_map_header(data: &[u8], inode: &Inode, sb: &Superblock) -> FsResult<MapHeader> {
    let base_off = sb.inode_offset(inode.nid) + inode.inode_size() + inode.xattr_ibody_size();
    let off = (base_off + 7) & !7;
    if off + 8 > data.len() {
        return Err(FsError::OutOfBounds { offset: (off + 8) as u64, size: data.len() as u64 });
    }
    let advise = le_u16(data, off + 4);
    let algorithmtype = data[off + 6];
    let clusterbits = data[off + 7];
    let head1 = algorithmtype & 0x0F;
    if head1 != Z_EROFS_COMPRESSION_LZ4 {
        return Err(FsError::UnsupportedFeature(format!("EROFS compression algorithm {head1}")));
    }
    if advise & Z_EROFS_ADVISE_FRAGMENT_PCLUSTER != 0 {
        return Err(FsError::UnsupportedFeature("EROFS fragments (packed inode)".into()));
    }
    let idata_size = if advise & Z_EROFS_ADVISE_INLINE_PCLUSTER != 0 {
        le_u16(data, off + 2) as usize
    } else {
        0
    };
    Ok(MapHeader {
        off,
        advise,
        lclusterbits: sb.blkszbits as u32 + (clusterbits & 0x0F) as u32,
        big_pcluster: (advise & (Z_EROFS_ADVISE_BIG_PCLUSTER_1 | Z_EROFS_ADVISE_BIG_PCLUSTER_2)) != 0,
        head2_algorithm: algorithmtype >> 4,
        idata_size,
        interlaced: advise & Z_EROFS_ADVISE_INTERLACED_PCLUSTER != 0,
    })
}

/// Read compressed data using COMPRESSED_FULL (layout=1) with 8-byte lcluster_index entries.
///
/// Each `z_erofs_lcluster_index` is { di_advise: u16, di_clusterofs: u16, di_u: u32 } where
/// di_u is the HEAD's blkaddr or, for NONHEAD, delta[0]/delta[1] (erofs-utils lib/zmap.c,
/// `z_erofs_load_full_lcluster`, Apache-2.0 option).
fn read_compressed_full(data: &[u8], inode: &Inode, sb: &Superblock, out: &mut dyn std::io::Write) -> FsResult<u64> {
    let size = inode.size as usize;
    let h = parse_map_header(data, inode, sb)?;
    let lcluster_size = 1usize << h.lclusterbits;
    let totalidx = (size + lcluster_size - 1) / lcluster_size;
    // Z_EROFS_FULL_INDEX_START: map header (8) + 8 reserved bytes.
    let idx_start = h.off + 16;
    let idx_end = idx_start + totalidx * 8;
    if idx_end > data.len() {
        return Err(FsError::OutOfBounds { offset: idx_end as u64, size: data.len() as u64 });
    }

    let load = |lcn: usize| -> CompactLcluster {
        let e = idx_start + lcn * 8;
        let entry_type = le_u16(data, e) & 0x0003;
        if entry_type == Z_EROFS_LCLUSTER_TYPE_NONHEAD {
            let d0 = le_u16(data, e + 4);
            let (delta0, compressed_blks) = if d0 & Z_EROFS_LI_D0_CBLKCNT != 0 {
                (1, (d0 & !Z_EROFS_LI_D0_CBLKCNT) as u32)
            } else {
                (d0 as u32, 0)
            };
            CompactLcluster { entry_type, clusterofs: lcluster_size as u32, delta0, pblk: 0, compressed_blks }
        } else {
            CompactLcluster {
                entry_type,
                clusterofs: le_u16(data, e + 2) as u32,
                delta0: 0,
                pblk: le_u32(data, e + 4),
                compressed_blks: 0,
            }
        }
    };

    decode_extents(data, sb, size, &h, totalidx, &load, idx_end, out)
}

/// Result of loading a single compact lcluster entry.
/// Fields of erofs-utils' `z_erofs_maprecorder` (lib/zmap.c, Apache-2.0 option).
struct CompactLcluster {
    entry_type: u16,       // Z_EROFS_LCLUSTER_TYPE_*
    clusterofs: u32,       // for HEAD: clusterofs; for NONHEAD: set to lcluster_size
    delta0: u32,           // for NONHEAD: delta[0] (lookback distance)
    pblk: u32,             // for HEAD: physical block address
    compressed_blks: u32,  // for NONHEAD with D0_CBLKCNT: block count
}

/// Decode one compact entry's bit fields from position `pos` in the raw data.
/// Returns (lo, type) like `decode_compactedbits` in erofs-utils lib/zmap.c.
fn decode_compactedbits(data: &[u8], base: usize, lobits: u32, encodebits: u32, i: usize) -> (u32, u16) {
    let bit_pos = encodebits as usize * i;
    let byte_off = base + bit_pos / 8;
    let bit_off = (bit_pos % 8) as u32;

    let v = le_u32(data, byte_off) >> bit_off;
    let lo = v & ((1u32 << lobits) - 1);
    let entry_type = ((v >> lobits) & 3) as u16;
    (lo, entry_type)
}

/// Port of `z_erofs_load_compact_lcluster` from erofs-utils lib/zmap.c (used under Apache-2.0).
/// Given an lcn, computes the zone, finds the group, decodes the entry, and
/// computes the pblk for HEAD entries by walking backward through the group.
fn load_compact_lcluster(
    data: &[u8],
    ebase: usize,
    lclusterbits: u32,
    _totalidx: usize,
    compacted_4b_initial: usize,
    compacted_2b: usize,
    big_pcluster: bool,
    lcn: usize,
) -> CompactLcluster {
    let lobits = lclusterbits.max(12); // max(lclusterbits, ilog2(Z_EROFS_LI_D0_CBLKCNT) + 1)

    // Determine which zone this lcn falls in and compute pos
    let mut pos = ebase;
    let mut remaining_lcn = lcn;
    let amortizedshift: u32;

    if remaining_lcn < compacted_4b_initial {
        amortizedshift = 2; // compact_4b
    } else {
        pos += compacted_4b_initial * 4;
        remaining_lcn -= compacted_4b_initial;
        if remaining_lcn < compacted_2b {
            amortizedshift = 1; // compact_2b
        } else {
            pos += compacted_2b * 2;
            remaining_lcn -= compacted_2b;
            amortizedshift = 2; // compact_4b (trailing)
        }
    }
    pos += remaining_lcn << amortizedshift;

    // Determine vcnt for this zone
    let vcnt: usize = if amortizedshift == 2 { 2 } else { 16 };

    let group_bytes = vcnt << amortizedshift; // total bytes per group
    let encodebits = ((group_bytes as u32) - 4) * 8 / vcnt as u32;
    let bytes = pos & (group_bytes - 1); // offset within group
    let group_start = pos - bytes;        // start of this group
    let i = bytes >> amortizedshift;       // entry index within group

    let (lo, entry_type) = decode_compactedbits(data, group_start, lobits, encodebits, i);

    if entry_type == Z_EROFS_LCLUSTER_TYPE_NONHEAD {
        let mut result = CompactLcluster {
            entry_type,
            clusterofs: 1 << lclusterbits,
            delta0: 0,
            pblk: 0,
            compressed_blks: 0,
        };

        if (lo & Z_EROFS_LI_D0_CBLKCNT as u32) != 0 {
            // CBLKCNT encoding
            result.compressed_blks = lo & !(Z_EROFS_LI_D0_CBLKCNT as u32);
            result.delta0 = 1;
        } else if i + 1 != vcnt {
            // Normal NONHEAD (not last in group)
            result.delta0 = lo;
        } else {
            // Last entry in group: lo stores delta[1], not delta[0].
            // Get delta[0] from the previous entry indirectly.
            let (prev_lo, prev_type) = decode_compactedbits(data, group_start, lobits, encodebits, i - 1);
            if prev_type != Z_EROFS_LCLUSTER_TYPE_NONHEAD {
                result.delta0 = 1; // lo was 0 + 1
            } else if (prev_lo & Z_EROFS_LI_D0_CBLKCNT as u32) != 0 {
                result.delta0 = 1; // lo was 1
            } else {
                result.delta0 = prev_lo + 1;
            }
        }
        return result;
    }

    // HEAD entry: compute pblk by walking backward through the group
    let nblk: u32;
    if !big_pcluster {
        let mut n = 1u32;
        let mut j = i as isize;
        while j > 0 {
            j -= 1;
            let (elo, etype) = decode_compactedbits(data, group_start, lobits, encodebits, j as usize);
            if etype == Z_EROFS_LCLUSTER_TYPE_NONHEAD {
                j -= elo as isize;
            }
            if j >= 0 {
                n += 1;
            }
        }
        nblk = n;
    } else {
        let mut n = 0u32;
        let mut j = i as isize;
        while j > 0 {
            j -= 1;
            let (elo, etype) = decode_compactedbits(data, group_start, lobits, encodebits, j as usize);
            if etype == Z_EROFS_LCLUSTER_TYPE_NONHEAD {
                if (elo & Z_EROFS_LI_D0_CBLKCNT as u32) != 0 {
                    j -= 1;
                    n += elo & !(Z_EROFS_LI_D0_CBLKCNT as u32);
                    continue;
                }
                if elo > 1 {
                    j -= (elo as isize) - 2;
                }
                continue;
            }
            n += 1;
        }
        nblk = n;
    }

    // Read the 4-byte blkaddr at the end of the group
    let blkaddr_off = group_start + group_bytes - 4;
    let base_blkaddr = le_u32(data, blkaddr_off);

    CompactLcluster {
        entry_type,
        clusterofs: lo,
        delta0: 0,
        pblk: base_blkaddr + nblk,
        compressed_blks: 0,
    }
}

/// Read compressed data using COMPRESSED_COMPACT (layout=3) with packed compact index.
///
/// Follows erofs-utils lib/zmap.c (`z_erofs_load_compact_lcluster`) and
/// `z_erofs_map_blocks_fo` logic to iterate through logical clusters,
/// resolve HEAD entries via lookback, and decompress each physical extent.
fn read_compressed_compact(data: &[u8], inode: &Inode, sb: &Superblock, out: &mut dyn std::io::Write) -> FsResult<u64> {
    let size = inode.size as usize;
    let h = parse_map_header(data, inode, sb)?;
    let lcluster_size = 1usize << h.lclusterbits;
    let totalidx = (size + lcluster_size - 1) / lcluster_size;

    // ebase: start of compact index data (right after the 8-byte map_header)
    let ebase = h.off + 8;

    // Compute the three zones of the compact index
    let compacted_4b_initial = ((32 - ebase % 32) / 4) & 7;
    let compacted_2b = if (h.advise & Z_EROFS_ADVISE_COMPACTED_2B) != 0
        && compacted_4b_initial < totalidx
    {
        ((totalidx - compacted_4b_initial) / 16) * 16
    } else {
        0
    };
    // Upper bound of the index area (4B zones use 8 bytes per 2 lclusters, 2B 32 per 16),
    // plus the 4-byte read overhang of decode_compactedbits.
    let trailing = totalidx - compacted_4b_initial.min(totalidx) - compacted_2b;
    let idx_end = ebase + (compacted_4b_initial + trailing + 2) * 4 + compacted_2b * 2 + 4;
    if idx_end > data.len() {
        return Err(FsError::OutOfBounds { offset: idx_end as u64, size: data.len() as u64 });
    }

    let load = |lcn: usize| -> CompactLcluster {
        load_compact_lcluster(
            data, ebase, h.lclusterbits, totalidx,
            compacted_4b_initial, compacted_2b, h.big_pcluster, lcn,
        )
    };

    // ztailpacking data follows the pack (group) that holds the last lcluster.
    let idata_off = {
        let lcn = totalidx - 1;
        let (mut pos, mut rem, shift);
        pos = ebase;
        rem = lcn;
        if rem < compacted_4b_initial {
            shift = 2;
        } else {
            pos += compacted_4b_initial * 4;
            rem -= compacted_4b_initial;
            if rem < compacted_2b {
                shift = 1;
            } else {
                pos += compacted_2b * 2;
                rem -= compacted_2b;
                shift = 2;
            }
        }
        pos += rem << shift;
        let group_bytes = (if shift == 2 { 2usize } else { 16 }) << shift;
        pos / group_bytes * group_bytes + group_bytes
    };

    decode_extents(data, sb, size, &h, totalidx, &load, idata_off, out)
}

/// Turn per-lcluster records into extents and decode them, following the
/// HEAD/NONHEAD walk of `z_erofs_map_blocks_fo` (erofs-utils lib/zmap.c, Apache-2.0 option).
/// Each HEAD starts an extent at `lcn * lcluster_size + clusterofs`; it ends where the next
/// HEAD starts (or at EOF). With big pclusters the first NONHEAD carries the block count.
fn decode_extents(
    data: &[u8],
    sb: &Superblock,
    size: usize,
    h: &MapHeader,
    totalidx: usize,
    load: &dyn Fn(usize) -> CompactLcluster,
    idata_off: usize,
    out: &mut dyn std::io::Write,
) -> FsResult<u64> {
    let block_size = sb.block_size as usize;
    let lcluster_size = 1usize << h.lclusterbits;

    struct Extent {
        logical_start: usize,
        logical_end: usize,
        pblk: u32,
        compressed_blocks: u32,
        is_compressed: bool,
    }
    let mut extents: Vec<Extent> = Vec::new();

    for lcn in 0..totalidx {
        let m = load(lcn);
        if m.entry_type == Z_EROFS_LCLUSTER_TYPE_NONHEAD {
            continue;
        }
        if m.entry_type == Z_EROFS_LCLUSTER_TYPE_HEAD2 && h.head2_algorithm != Z_EROFS_COMPRESSION_LZ4 {
            return Err(FsError::UnsupportedFeature(format!(
                "EROFS compression algorithm {}", h.head2_algorithm
            )));
        }
        let logical_start = lcn * lcluster_size + m.clusterofs as usize;
        let is_compressed = m.entry_type != Z_EROFS_LCLUSTER_TYPE_PLAIN;

        let compressed_blocks = if !h.big_pcluster || !is_compressed {
            // Without big pclusters a pcluster is one lcluster; plain extents are read by length.
            (lcluster_size / block_size).max(1) as u32
        } else if lcn + 1 < totalidx {
            let next = load(lcn + 1);
            if next.entry_type == Z_EROFS_LCLUSTER_TYPE_NONHEAD && next.compressed_blks > 0 {
                next.compressed_blks
            } else {
                1
            }
        } else {
            1
        };

        if let Some(prev) = extents.last_mut() {
            prev.logical_end = logical_start;
        }
        extents.push(Extent {
            logical_start,
            logical_end: size,
            pblk: m.pblk,
            compressed_blocks,
            is_compressed,
        });
    }

    // The tail extent is the one holding the file's last byte (a zero-length head at EOF
    // may follow it).
    let tail_idx = extents.iter().rposition(|e| e.logical_start < size);

    // 1. Validate every extent and turn it into a job (sequential, cheap).
    struct Job {
        off: usize,
        span: usize,
        len: usize,
        compressed: bool,
        shift: usize,
        pblk: u32,
    }
    let mut jobs = Vec::with_capacity(extents.len());
    let mut written = 0usize;
    for (i, ext) in extents.iter().enumerate() {
        if ext.logical_start > written {
            return Err(FsError::UnsupportedFeature("EROFS extent gap".into()));
        }
        let ext_end = ext.logical_end.min(size);
        let ext_len = ext_end.saturating_sub(ext.logical_start);
        if ext_len == 0 {
            continue;
        }
        // ztailpacking: the last extent's pcluster lives inline in the metadata.
        let is_tail = Some(i) == tail_idx && h.idata_size > 0;
        let (phys_offset, phys_size) = if is_tail {
            (idata_off, h.idata_size)
        } else {
            (ext.pblk as usize * block_size, ext.compressed_blocks as usize * block_size)
        };
        if phys_offset >= data.len() {
            return Err(FsError::OutOfBounds { offset: phys_offset as u64, size: data.len() as u64 });
        }
        let job = if ext.is_compressed {
            let span = (phys_offset + phys_size).min(data.len()) - phys_offset;
            Job { off: phys_offset, span, len: ext_len, compressed: true, shift: 0, pblk: ext.pblk }
        } else {
            // Plain pcluster. Interlaced: the block is rotated so that file offset `la`
            // sits at in-block offset `la % block_size`.
            let span = if is_tail { ext_len } else { phys_size.max(ext_len) };
            if phys_offset + span > data.len() || (!is_tail && ext_len > phys_size) {
                return Err(FsError::OutOfBounds {
                    offset: (phys_offset + span) as u64,
                    size: data.len() as u64,
                });
            }
            let shift = if h.interlaced && !is_tail { ext.logical_start % block_size } else { 0 };
            Job { off: phys_offset, span, len: ext_len, compressed: false, shift, pblk: ext.pblk }
        };
        jobs.push(job);
        written = ext_end;
    }
    if written != size {
        return Err(FsError::InvalidFormat(format!("EROFS extents cover {written} of {size} bytes")));
    }

    // 2. Decode in windows: compressed pclusters of a window are decompressed in
    //    parallel, then everything is written in order. A window holds at most
    //    4 jobs per thread and 32 MiB of output.
    let lz4_0padding = sb.has_lz4_0padding();
    let decode = |j: &Job| -> FsResult<Vec<u8>> {
        let d = erofs_lz4_decompress(&data[j.off..j.off + j.span], j.len, lz4_0padding)
            .map_err(|e| FsError::UnsupportedFeature(format!("LZ4 decompression failed at pblk {}: {e}", j.pblk)))?;
        if d.len() != j.len {
            return Err(FsError::InvalidFormat(format!(
                "EROFS pcluster at pblk {} decoded to {} of {} bytes",
                j.pblk, d.len(), j.len
            )));
        }
        Ok(d)
    };
    let max_jobs = rayon::current_num_threads() * 4;
    let mut start = 0;
    while start < jobs.len() {
        let mut end = start;
        let mut bytes = 0;
        while end < jobs.len() && end - start < max_jobs && bytes < (32 << 20) {
            bytes += jobs[end].len;
            end += 1;
        }
        let window = &jobs[start..end];
        let compressed = window.iter().filter(|j| j.compressed).count();
        let decoded: Vec<Option<FsResult<Vec<u8>>>> = if compressed > 1 {
            use rayon::prelude::*;
            window.par_iter().map(|j| j.compressed.then(|| decode(j))).collect()
        } else {
            window.iter().map(|j| j.compressed.then(|| decode(j))).collect()
        };
        for (j, d) in window.iter().zip(decoded) {
            match d {
                Some(r) => out.write_all(&r?)?,
                None => {
                    let blk = &data[j.off..j.off + j.span];
                    if j.shift == 0 {
                        out.write_all(&blk[..j.len])?;
                    } else {
                        let first = (block_size - j.shift).min(j.len);
                        out.write_all(&blk[j.shift..j.shift + first])?;
                        out.write_all(&blk[..j.len - first])?;
                    }
                }
            }
        }
        start = end;
    }
    Ok(size as u64)
}

#[cfg(test)]
mod tests {
    
    

    // --- COMPRESSED_COMPACT (layout=3) tests using camon40 system.img ---

}
