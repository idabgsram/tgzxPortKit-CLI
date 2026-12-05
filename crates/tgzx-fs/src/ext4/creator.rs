//
// Pure Rust ext4 filesystem image creator and file populator.
// Replaces mke2fs + e2fsdroid for Android image building.

use std::path::Path;
use crate::backing::Backing;
use crate::error::{FsError, FsResult};
use crate::FileNode;
use super::types::*;

// ── Constants ────────────────────────────────────────────────────────

const BLOCK_SIZE: u32 = 4096;
const LOG_BLOCK_SIZE: u32 = 2; // 1024 << 2 = 4096
const INODE_SIZE: u16 = 256;
const BLOCKS_PER_GROUP: u32 = 32768;
const INODES_PER_GROUP: u32 = 8192;
const FIRST_NON_RESERVED_INO: u32 = 11;
const EXTRA_ISIZE: u16 = 32;

// Android reproducible build timestamp: 2009-01-01 00:00:00 UTC
const ANDROID_TIMESTAMP: u32 = 1230768000;

// Feature flags matching mke2fs.android output
const FEATURE_COMPAT: u32 = COMPAT_EXT_ATTR | COMPAT_DIR_INDEX;
const FEATURE_INCOMPAT: u32 =
    INCOMPAT_FILETYPE | INCOMPAT_EXTENTS | INCOMPAT_64BIT | INCOMPAT_FLEX_BG;
const RO_COMPAT_DIR_NLINK: u32 = 0x0020;
// Note: METADATA_CSUM (0x0400) omitted — requires computing crc32c for every
// block group descriptor, inode, extent block, and directory block.
// 7z shows .ext instead of .img without it, but this is cosmetic only.
const FEATURE_RO_COMPAT: u32 =
    RO_COMPAT_SPARSE_SUPER | RO_COMPAT_LARGE_FILE | RO_COMPAT_HUGE_FILE
    | RO_COMPAT_DIR_NLINK | RO_COMPAT_EXTRA_ISIZE;

// const COMPAT_RESIZE_INODE: u32 = 0x0010; // included in FEATURE_COMPAT via 0x0010

// ── Write helpers ────────────────────────────────────────────────────

#[inline]
fn write_u16(data: &mut [u8], offset: usize, val: u16) {
    data[offset..offset + 2].copy_from_slice(&val.to_le_bytes());
}

#[inline]
fn write_u32(data: &mut [u8], offset: usize, val: u32) {
    data[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
}

#[inline]
// write_u64 is available for future use (e.g. 64-bit block numbers)
#[allow(dead_code)]
fn write_u64(data: &mut [u8], offset: usize, val: u64) {
    data[offset..offset + 8].copy_from_slice(&val.to_le_bytes());
}

// ── Ext4Creator ──────────────────────────────────────────────────────

/// Pure Rust ext4 filesystem image builder.
///
/// Usage:
/// ```ignore
/// let mut creator = Ext4Creator::new(128 * 1024 * 1024)?; // 128 MiB
/// creator.add_file(ROOT_INODE, "build.prop", b"content", 0o644, 0, 0, 0, None)?;
/// let dir = creator.create_dir(ROOT_INODE, "etc", 0o755, 0, 0, 0, None)?;
/// creator.add_file(dir, "hosts", b"127.0.0.1 localhost", 0o644, 0, 0, 0, None)?;
/// std::fs::write("system.img", creator.finish())?;
/// ```
pub struct Ext4Creator {
    data: Backing,
    block_size: u32,
    total_blocks: u64,
    blocks_per_group: u32,
    inodes_per_group: u32,
    inode_size: u16,
    num_groups: u32,
    #[allow(dead_code)]
    total_inodes: u32,
    desc_size: u16,
    // Cached group descriptor offsets for fast lookup
    gdt_offset: u64,
    // Track next hint for faster allocation
    next_free_block_hint: u64,
    next_free_inode_hint: u32,
}

impl Ext4Creator {
    /// Create a new empty ext4 filesystem image of the given size in bytes.
    ///
    /// Equivalent to: `mke2fs -O ^has_journal -I 256 -m 0 -t ext4 -b 4096`
    ///
    /// Uses the default 8192 inodes per group (backward compatible).
    pub fn new(total_bytes: u64) -> FsResult<Self> {
        Self::new_with_params(total_bytes, None, None, None)
    }

    /// Create with dynamically-sized inode tables based on expected file count.
    ///
    /// This dramatically reduces inode table overhead: for a partition with
    /// 4000 files across 10 block groups, inode tables shrink from ~20MB
    /// (81,920 inodes) to ~1.2MB (4,800 inodes).
    pub fn new_for_file_count(total_bytes: u64, file_count: u32) -> FsResult<Self> {
        Self::new_for_file_count_with_params(total_bytes, file_count, None, None)
    }

    /// Create with dynamically-sized inode tables, optional volume name and UUID.
    pub fn new_for_file_count_with_params(
        total_bytes: u64,
        file_count: u32,
        volume_name: Option<&str>,
        uuid: Option<[u8; 16]>,
    ) -> FsResult<Self> {
        let ipg = Self::inodes_per_group_for(total_bytes, file_count);
        Self::new_with_params(total_bytes, volume_name, uuid, Some(ipg))
    }

    /// Create with optional volume name and UUID.
    pub fn new_with_params(
        total_bytes: u64,
        volume_name: Option<&str>,
        uuid: Option<[u8; 16]>,
        custom_inodes_per_group: Option<u32>,
    ) -> FsResult<Self> {
        Self::check_min_size(total_bytes)?;
        let data = Backing::mem(total_bytes as usize);
        Self::new_with_backing(data, total_bytes, volume_name, uuid, custom_inodes_per_group)
    }

    fn check_min_size(total_bytes: u64) -> FsResult<()> {
        if total_bytes < BLOCK_SIZE as u64 * 64 {
            return Err(FsError::InvalidFormat(
                "Image too small: need at least 256 KiB".into(),
            ));
        }
        Ok(())
    }

    /// Inodes per group sized for `file_count` files (+10 reserved, +20% spare).
    fn inodes_per_group_for(total_bytes: u64, file_count: u32) -> u32 {
        let total_blocks = total_bytes / BLOCK_SIZE as u64;
        let num_groups =
            ((total_blocks + BLOCKS_PER_GROUP as u64 - 1) / BLOCKS_PER_GROUP as u64) as u32;
        let total_inodes_needed = ((file_count + 10) as f64 * 1.2) as u32;
        let inodes_per_group = ((total_inodes_needed + num_groups - 1) / num_groups).max(64);
        (inodes_per_group + 7) & !7
    }

    /// Like [`new_for_file_count`](Self::new_for_file_count), but the image lives in a sparse
    /// file at `path` (created or truncated) instead of memory. Finish with
    /// [`finish_file`](Self::finish_file).
    pub fn create_in_file(path: &Path, total_bytes: u64, file_count: u32) -> FsResult<Self> {
        Self::create_in_file_with_params(path, total_bytes, file_count, None, None)
    }

    /// [`create_in_file`](Self::create_in_file) with optional volume name and UUID.
    pub fn create_in_file_with_params(
        path: &Path,
        total_bytes: u64,
        file_count: u32,
        volume_name: Option<&str>,
        uuid: Option<[u8; 16]>,
    ) -> FsResult<Self> {
        Self::check_min_size(total_bytes)?;
        let ipg = Self::inodes_per_group_for(total_bytes, file_count);
        let data = Backing::create_file(path, total_bytes)?;
        Self::new_with_backing(data, total_bytes, volume_name, uuid, Some(ipg))
    }

    /// Opens an existing ext4 image file for modification in place (no full copy in memory).
    pub fn open_file(path: &Path) -> FsResult<Self> {
        Self::from_backing(Backing::open_file(path)?)
    }

    /// Updates the superblock/group counts and flushes the file. The image is the file
    /// given to [`create_in_file`](Self::create_in_file) or [`open_file`](Self::open_file).
    pub fn finish_file(mut self) -> FsResult<()> {
        if self.data.path().is_none() {
            return Err(FsError::InvalidFormat("finish_file on an in-memory image".into()));
        }
        self.update_superblock_counts();
        self.data.flush()
    }

    fn new_with_backing(
        mut data: Backing,
        total_bytes: u64,
        volume_name: Option<&str>,
        uuid: Option<[u8; 16]>,
        custom_inodes_per_group: Option<u32>,
    ) -> FsResult<Self> {

        let inodes_per_group = custom_inodes_per_group.unwrap_or(INODES_PER_GROUP);

        let total_blocks = total_bytes / BLOCK_SIZE as u64;
        let num_groups =
            ((total_blocks + BLOCKS_PER_GROUP as u64 - 1) / BLOCKS_PER_GROUP as u64) as u32;
        let total_inodes = num_groups * inodes_per_group;
        let desc_size: u16 = 64; // 64-bit mode


        // GDT starts at block 1
        let gdt_offset = BLOCK_SIZE as u64; // block 1
        let gdt_blocks = Self::gdt_blocks(num_groups, desc_size);

        // Calculate inode table blocks per group
        let inode_table_blocks =
            ((inodes_per_group as u64 * INODE_SIZE as u64) + BLOCK_SIZE as u64 - 1)
                / BLOCK_SIZE as u64;

        // ── Write superblock at offset 1024 ──
        let uuid = uuid.unwrap_or_else(|| Self::generate_uuid());
        Self::write_superblock(
            &mut data,
            total_blocks,
            total_inodes,
            num_groups,
            inodes_per_group,
            desc_size,
            &uuid,
            volume_name.unwrap_or(""),
        );

        // ── Write block group descriptors and initialize bitmaps/inode tables ──
        // For each group, lay out:
        //   Group 0: block 0 (superblock), blocks 1..1+gdt_blocks (GDT),
        //            then block_bitmap, inode_bitmap, inode_table
        //   Group N (N>0): block_bitmap, inode_bitmap, inode_table (sparse_super
        //            groups also have sb+gdt copies, but we skip for simplicity)

        for g in 0..num_groups {
            let group_start = g as u64 * BLOCKS_PER_GROUP as u64;

            // Determine metadata block positions for this group
            let (meta_start, _has_super) = if g == 0 {
                // Group 0: superblock(block 0) + GDT
                (1 + gdt_blocks as u64, true)
            } else if Self::has_superblock_backup(g) {
                // Sparse superblock backup groups
                (group_start + 1 + gdt_blocks as u64, true)
            } else {
                (group_start, false)
            };

            let block_bitmap_block = meta_start;
            let inode_bitmap_block = meta_start + 1;
            let inode_table_start = meta_start + 2;
            let first_data_block = inode_table_start + inode_table_blocks;

            // How many blocks are in this group (last group may be smaller)
            let blocks_in_group = if g == num_groups - 1 {
                total_blocks - group_start
            } else {
                BLOCKS_PER_GROUP as u64
            };

            // Count used blocks (metadata)
            let metadata_blocks = first_data_block - group_start;
            let free_blocks = if blocks_in_group > metadata_blocks {
                blocks_in_group - metadata_blocks
            } else {
                0
            };

            // Write group descriptor
            let gd_off = gdt_offset as usize + g as usize * desc_size as usize;
            Self::write_group_desc(
                &mut data,
                gd_off,
                block_bitmap_block,
                inode_bitmap_block,
                inode_table_start,
                free_blocks as u32,
                if g == 0 {
                    inodes_per_group - (FIRST_NON_RESERVED_INO - 1)
                } else {
                    inodes_per_group
                },
                0, // used_dirs_count
            );

            // Initialize block bitmap: mark metadata blocks as used
            let bb_offset = block_bitmap_block as usize * BLOCK_SIZE as usize;
            for b in 0..metadata_blocks {
                let bit = (group_start + b) % BLOCKS_PER_GROUP as u64;
                Self::set_bit(&mut data, bb_offset, bit as u32);
            }
            // Mark blocks beyond end of filesystem (in last group)
            if g == num_groups - 1 {
                for b in blocks_in_group..BLOCKS_PER_GROUP as u64 {
                    Self::set_bit(&mut data, bb_offset, b as u32);
                }
            }

            // Initialize inode bitmap
            let ib_offset = inode_bitmap_block as usize * BLOCK_SIZE as usize;
            if g == 0 {
                // Mark reserved inodes 1..FIRST_NON_RESERVED_INO-1 as used
                for i in 0..(FIRST_NON_RESERVED_INO - 1) {
                    Self::set_bit(&mut data, ib_offset, i);
                }
            }
            // Mark inode bits beyond inodes_per_group as used (if inodes don't fill the bitmap)
            // Each bitmap block can track 4096*8 = 32768 inodes, so bits beyond
            // inodes_per_group..32767 should be marked used
            for i in inodes_per_group..BLOCKS_PER_GROUP {
                Self::set_bit(&mut data, ib_offset, i);
            }

            // Inode table is already zeroed
        }

        let mut creator = Ext4Creator {
            data,
            block_size: BLOCK_SIZE,
            total_blocks,
            blocks_per_group: BLOCKS_PER_GROUP,
            inodes_per_group,
            inode_size: INODE_SIZE,
            num_groups,
            total_inodes,
            desc_size,
            gdt_offset,
            next_free_block_hint: 0,
            next_free_inode_hint: FIRST_NON_RESERVED_INO,
        };

        // ── Create root directory (inode 2) ──
        creator.init_root_inode()?;

        // Update superblock free counts
        creator.update_superblock_counts();

        Ok(creator)
    }

    /// Load an existing ext4 image for modification.
    ///
    /// Parses the superblock to recover allocation state, allowing add/delete
    /// operations on an image that was previously created or extracted.
    pub fn from_existing_data(data: Vec<u8>) -> FsResult<Self> {
        Self::from_backing(Backing::Mem(data))
    }

    fn from_backing(data: Backing) -> FsResult<Self> {
        use super::superblock::Superblock;

        let sb = Superblock::parse(&data)?;
        // Dedup'd images share blocks between inodes: in-place writes would corrupt them.
        if sb.feature_ro_compat & 0x4000 != 0 {
            return Err(FsError::UnsupportedFeature(
                "ext4 shared_blocks (deduplicated image; unshare with e2fsck -E unshare_blocks)".into(),
            ));
        }
        let image_bytes = sb.blocks_count.checked_mul(sb.block_size as u64);
        if image_bytes.is_none_or(|n| n > data.len() as u64) {
            return Err(FsError::InvalidFormat(format!(
                "ext4 image is truncated: superblock describes {} blocks of {} bytes, file has {} bytes",
                sb.blocks_count, sb.block_size, data.len()
            )));
        }
        let block_size = sb.block_size;
        let total_blocks = sb.blocks_count;
        let blocks_per_group = sb.blocks_per_group;
        let inodes_per_group = sb.inodes_per_group;
        let inode_size = sb.inode_size;
        let desc_size = if sb.desc_size == 0 { 32 } else { sb.desc_size };
        let num_groups = sb.num_groups() as u32;
        let total_inodes = num_groups * inodes_per_group;
        let gdt_offset = block_size as u64; // GDT is at block 1

        Ok(Ext4Creator {
            data,
            block_size,
            total_blocks,
            blocks_per_group,
            inodes_per_group,
            inode_size,
            num_groups,
            total_inodes,
            desc_size,
            gdt_offset,
            next_free_block_hint: 0,
            next_free_inode_hint: sb.first_ino,
        })
    }

    /// Consume the creator and return the raw image data.
    ///
    /// For a file-backed creator this returns a copy of the whole image (meant for tests);
    /// use [`finish_file`](Self::finish_file) there instead.
    pub fn finish(mut self) -> Vec<u8> {
        self.update_superblock_counts();
        match self.data {
            Backing::Mem(v) => v,
            Backing::File { ref map, .. } => {
                let _ = map.flush();
                map.to_vec()
            }
        }
    }

    /// Update superblock and group descriptor counts in-place.
    /// Call this before reading data() if the image has been modified.
    pub fn finalize(&mut self) {
        self.update_superblock_counts();
    }

    /// Return a reference to the image data (for testing).
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Return a mutable reference to the image data.
    pub fn data_mut(&mut self) -> &mut [u8] {
        &mut self.data
    }

    /// Return image size in bytes.
    pub fn image_size(&self) -> u64 {
        self.data.len() as u64
    }

    /// Find a directory entry by name (public wrapper). Returns (inode, file_type).
    pub fn lookup(&self, dir_ino: u32, name: &str) -> FsResult<(u32, u8)> {
        self.find_dir_entry(dir_ino, name)
    }

    /// List directory entries (public, with inode + name + file_type).
    /// Excludes `.` and `..`.
    pub fn list_dir_entries_pub(&self, dir_ino: u32) -> FsResult<Vec<(u32, String, u8)>> {
        let (dir_blocks, _) = self.read_inode_extents(dir_ino)?;
        let mut entries = Vec::new();

        for &(phys_block, block_count) in &dir_blocks {
            for b in 0..block_count as u64 {
                let block_offset = (phys_block + b) as usize * self.block_size as usize;
                let block_end = block_offset + self.block_size as usize;
                let mut offset = block_offset;
                while offset < block_end {
                    if offset + 8 > block_end { break; }
                    let entry_ino = le_u32(&self.data, offset);
                    let rec_len = le_u16(&self.data, offset + 4) as usize;
                    let name_len = self.data[offset + 6] as usize;
                    let file_type = self.data[offset + 7];
                    if rec_len == 0 { break; }
                    if entry_ino != 0 && name_len > 0 {
                        let name = &self.data[offset + 8..offset + 8 + name_len];
                        if name != b"." && name != b".." {
                            entries.push((
                                entry_ino,
                                String::from_utf8_lossy(name).into_owned(),
                                file_type,
                            ));
                        }
                    }
                    offset += rec_len;
                }
            }
        }
        Ok(entries)
    }

    /// Read the extents of an inode (public wrapper). Returns extents and file size.
    pub fn read_extents(&self, ino: u32) -> FsResult<(Vec<(u64, u16)>, u64)> {
        self.read_inode_extents(ino)
    }

    /// Get the byte offset of an inode (public wrapper).
    pub fn inode_byte_offset(&self, ino: u32) -> FsResult<usize> {
        self.inode_offset(ino)
    }

    // ── Block allocation ─────────────────────────────────────────────

    /// Allocate `n` contiguous blocks. Returns the physical block number of the first block.
    pub fn allocate_blocks(&mut self, n: u32) -> FsResult<u64> {
        if n == 0 {
            return Err(FsError::InvalidFormat("Cannot allocate 0 blocks".into()));
        }

        // Try each group starting from hint
        for attempt in 0..self.num_groups {
            let g = (self.next_free_block_hint as u32 / self.blocks_per_group + attempt)
                % self.num_groups;
            let group_start = g as u64 * self.blocks_per_group as u64;

            // Read group descriptor to get block bitmap location and free count
            let gd_off = self.gdt_offset as usize + g as usize * self.desc_size as usize;
            let free_blocks = self.read_gd_free_blocks(gd_off);

            if free_blocks < n {
                continue;
            }

            let bb_block = self.read_gd_block_bitmap(gd_off);
            let bb_offset = bb_block as usize * self.block_size as usize;

            // Determine valid block range for this group
            let blocks_in_group = if g == self.num_groups - 1 {
                (self.total_blocks - group_start) as u32
            } else {
                self.blocks_per_group
            };

            // Scan for n consecutive free bits
            if let Some(start_bit) = Self::find_free_bits(&self.data, bb_offset, blocks_in_group, n)
            {
                // Mark them used
                for i in 0..n {
                    Self::set_bit(&mut self.data, bb_offset, start_bit + i);
                }

                // Update group descriptor free count
                self.write_gd_free_blocks(gd_off, free_blocks - n);

                let block_num = group_start + start_bit as u64;
                self.next_free_block_hint = block_num + n as u64;
                return Ok(block_num);
            }
        }

        // Collect diagnostic info
        let mut total_free = 0u64;
        for g in 0..self.num_groups {
            let gd_off = self.gdt_offset as usize + g as usize * self.desc_size as usize;
            total_free += self.read_gd_free_blocks(gd_off) as u64;
        }
        Err(FsError::InvalidFormat(format!(
            "No space for {} contiguous blocks (total free across all groups: {})",
            n, total_free
        )))
    }

    /// Allocate up to `max_blocks` contiguous blocks, returning at least 1.
    /// Returns (first_block, count_allocated).
    /// Tries `max_blocks` first, then halves until it finds a fit.
    pub fn allocate_blocks_best_effort(&mut self, max_blocks: u32) -> FsResult<(u64, u32)> {
        let mut try_n = max_blocks;
        let mut last_err = None;
        while try_n > 0 {
            match self.allocate_blocks(try_n) {
                Ok(block) => return Ok((block, try_n)),
                Err(e) => last_err = Some(e),
            }
            if try_n == 1 { break; }
            try_n = (try_n / 2).max(1);
        }
        Err(last_err.unwrap_or_else(|| FsError::InvalidFormat("No space".into())))
    }

    /// Free `n` blocks starting at `first_block`.
    pub fn free_blocks(&mut self, first_block: u64, n: u32) -> FsResult<()> {
        for i in 0..n as u64 {
            let block = first_block + i;
            let g = (block / self.blocks_per_group as u64) as u32;
            let bit = (block % self.blocks_per_group as u64) as u32;

            let gd_off = self.gdt_offset as usize + g as usize * self.desc_size as usize;
            let bb_block = self.read_gd_block_bitmap(gd_off);
            let bb_offset = bb_block as usize * self.block_size as usize;

            Self::clear_bit(&mut self.data, bb_offset, bit);

            let free = self.read_gd_free_blocks(gd_off);
            self.write_gd_free_blocks(gd_off, free + 1);
        }
        Ok(())
    }

    // ── Inode allocation ─────────────────────────────────────────────

    /// Allocate a new inode number. Returns the 1-based inode number.
    pub fn allocate_inode(&mut self) -> FsResult<u32> {
        for attempt in 0..self.num_groups {
            let g = ((self.next_free_inode_hint - 1) / self.inodes_per_group + attempt)
                % self.num_groups;

            let gd_off = self.gdt_offset as usize + g as usize * self.desc_size as usize;
            let free_inodes = self.read_gd_free_inodes(gd_off);

            if free_inodes == 0 {
                continue;
            }

            let ib_block = self.read_gd_inode_bitmap(gd_off);
            let ib_offset = ib_block as usize * self.block_size as usize;

            // Find first free bit
            if let Some(bit) = Self::find_free_bits(&self.data, ib_offset, self.inodes_per_group, 1)
            {
                Self::set_bit(&mut self.data, ib_offset, bit);
                self.write_gd_free_inodes(gd_off, free_inodes - 1);

                let ino = g * self.inodes_per_group + bit + 1; // 1-based
                self.next_free_inode_hint = ino + 1;
                return Ok(ino);
            }
        }

        Err(FsError::InvalidFormat("No free inodes".into()))
    }

    /// Free an inode number.
    pub fn free_inode(&mut self, ino: u32) -> FsResult<()> {
        if ino == 0 {
            return Err(FsError::InodeNotFound(0));
        }
        let g = (ino - 1) / self.inodes_per_group;
        let bit = (ino - 1) % self.inodes_per_group;

        let gd_off = self.gdt_offset as usize + g as usize * self.desc_size as usize;
        let ib_block = self.read_gd_inode_bitmap(gd_off);
        let ib_offset = ib_block as usize * self.block_size as usize;

        Self::clear_bit(&mut self.data, ib_offset, bit);

        let free = self.read_gd_free_inodes(gd_off);
        self.write_gd_free_inodes(gd_off, free + 1);
        Ok(())
    }

    // ── File creation ────────────────────────────────────────────────

    /// Add a regular file to the filesystem.
    /// Returns the new inode number.
    pub fn add_file(
        &mut self,
        parent_ino: u32,
        name: &str,
        content: &[u8],
        mode: u16,
        uid: u32,
        gid: u32,
        mtime: u32,
        selinux: Option<&str>,
    ) -> FsResult<u32> {
        self.add_file_sink(
            parent_ino, name, content.len() as u64,
            &mut |w| { w.write_all(content)?; Ok(content.len() as u64) },
            mode, uid, gid, mtime, selinux,
        )
    }

    /// Like [`add_file`](Self::add_file), content from a reader of exactly `size` bytes.
    /// If the reader ends early the file is not added and its blocks/inode are released.
    pub fn add_file_from_reader(
        &mut self,
        parent_ino: u32,
        name: &str,
        size: u64,
        content: &mut dyn std::io::Read,
        mode: u16,
        uid: u32,
        gid: u32,
        mtime: u32,
        selinux: Option<&str>,
    ) -> FsResult<u32> {
        self.add_file_sink(
            parent_ino, name, size,
            &mut |w| Ok(std::io::copy(&mut std::io::Read::take(&mut *content, size), w)?),
            mode, uid, gid, mtime, selinux,
        )
    }

    /// Shared body of the add_file variants: allocates the data blocks for `size` bytes,
    /// lets `produce` write the content straight into them, then writes inode, extents,
    /// SELinux label and directory entry. `produce` must write exactly `size` bytes.
    fn add_file_sink(
        &mut self,
        parent_ino: u32,
        name: &str,
        size: u64,
        produce: &mut dyn FnMut(&mut dyn std::io::Write) -> FsResult<u64>,
        mode: u16,
        uid: u32,
        gid: u32,
        mtime: u32,
        selinux: Option<&str>,
    ) -> FsResult<u32> {
        let ino = self.allocate_inode()?;
        let file_mode = S_IFREG | (mode & 0o7777);
        let bs = self.block_size as u64;

        // 1. Allocate data blocks: one run if possible, otherwise chunks
        //    (u16 extent length, contiguous within a block group).
        let blocks_needed = ((size + bs - 1) / bs) as u32;
        let max_chunk = self.blocks_per_group.min(32767);
        let mut chunks: Vec<(u64, u32)> = Vec::new();
        let mut alloc_err = None;
        if blocks_needed > 0 && blocks_needed <= max_chunk {
            if let Ok(b) = self.allocate_blocks(blocks_needed) {
                chunks.push((b, blocks_needed));
            }
        }
        if chunks.is_empty() {
            let mut remaining = blocks_needed;
            while remaining > 0 {
                match self.allocate_blocks_best_effort(remaining.min(max_chunk)) {
                    Ok((b, n)) => {
                        chunks.push((b, n));
                        remaining -= n;
                    }
                    Err(e) => {
                        alloc_err = Some(e);
                        break;
                    }
                }
            }
        }

        // 2. Fill them.
        let filled = match alloc_err {
            Some(e) => Err(e),
            None => {
                let mut w = ChunkWriter { data: &mut self.data, chunks: &chunks, bs, pos: 0, size };
                match produce(&mut w) {
                    Ok(_) if w.pos == size => Ok(()),
                    Ok(_) => Err(FsError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        format!("{name}: content ended after {} of {size} bytes", w.pos),
                    ))),
                    Err(e) => Err(e),
                }
            }
        };
        if let Err(e) = filled {
            for &(b, n) in &chunks {
                let _ = self.free_blocks(b, n);
            }
            let _ = self.free_inode(ino);
            return Err(e);
        }

        // Zero the tail of the last block (blocks may be reused).
        if let Some(&(b, n)) = chunks.last() {
            let last_end = ((b + n as u64) * bs) as usize;
            let used_in_last = (size % bs) as usize;
            if used_in_last != 0 {
                self.data[last_end - (bs as usize - used_in_last)..last_end].fill(0);
            }
        }

        // 3. All-zero blocks become holes (as AOSP's image tools do): free them and map
        //    only the data runs.
        let runs = self.data_runs(&chunks);
        for (b, n) in zero_ranges(&chunks, &runs) {
            self.free_blocks(b, n)?;
        }

        // 4. Inode and extents.
        if chunks.is_empty() {
            self.write_inode(ino, file_mode, uid, gid, size, mtime, 0, 1, None)?;
        } else if runs.is_empty() {
            self.write_inode(ino, file_mode, uid, gid, size, mtime, EXT4_EXTENTS_FL, 1, None)?;
            let off = self.inode_offset(ino)?;
            write_u16(&mut self.data, off + 0x28, EXTENT_MAGIC);
            write_u16(&mut self.data, off + 0x2A, 0);
            write_u16(&mut self.data, off + 0x2C, 4);
            write_u16(&mut self.data, off + 0x2E, 0);
        } else {
            let (l0, b0, n0) = runs[0];
            self.write_inode(ino, file_mode, uid, gid, size, mtime, EXT4_EXTENTS_FL, 1,
                Some((b0, n0 as u16)))?;
            let off = self.inode_offset(ino)?;
            write_u32(&mut self.data, off + 0x28 + 12, l0);
            for &(l, b, n) in &runs[1..] {
                // May allocate extent tree blocks (which update i_blocks itself).
                self.add_extent_to_inode_at(ino, b, n as u16, l)?;
                let inode_off = self.inode_offset(ino)?;
                let current_blocks = le_u32(&self.data, inode_off + 0x1C);
                write_u32(&mut self.data, inode_off + 0x1C, current_blocks + n * (self.block_size / 512));
            }
        }

        if let Some(ctx) = selinux {
            self.write_inline_selinux(ino, ctx)?;
        }
        self.add_dir_entry(parent_ino, name, ino, FT_REG_FILE)?;
        Ok(ino)
    }

    /// Runs of non-zero blocks in `chunks`: (logical block, physical block, length),
    /// split at chunk boundaries and at the extent length limit.
    fn data_runs(&self, chunks: &[(u64, u32)]) -> Vec<(u32, u64, u32)> {
        let bs = self.block_size as usize;
        let mut runs: Vec<(u32, u64, u32)> = Vec::new();
        let mut logical = 0u32;
        for &(b, n) in chunks {
            let mut open: Option<(u32, u64, u32)> = None;
            for k in 0..n {
                let pb = b + k as u64;
                let off = pb as usize * bs;
                let zero = self.data[off..off + bs].iter().all(|&x| x == 0);
                match (&mut open, zero) {
                    (Some(r), false) if r.2 < 32767 => r.2 += 1,
                    (_, false) => {
                        if let Some(r) = open.take() {
                            runs.push(r);
                        }
                        open = Some((logical + k, pb, 1));
                    }
                    (_, true) => {
                        if let Some(r) = open.take() {
                            runs.push(r);
                        }
                    }
                }
            }
            if let Some(r) = open {
                runs.push(r);
            }
            logical += n;
        }
        runs
    }

    /// Create a directory.
    /// Returns the new inode number.
    pub fn create_dir(
        &mut self,
        parent_ino: u32,
        name: &str,
        mode: u16,
        uid: u32,
        gid: u32,
        mtime: u32,
        selinux: Option<&str>,
    ) -> FsResult<u32> {
        let ino = self.allocate_inode()?;
        let dir_mode = S_IFDIR | (mode & 0o7777);

        // Allocate one block for directory entries
        let dir_block = self.allocate_blocks(1)?;

        // Write . and .. entries
        let block_offset = dir_block as usize * self.block_size as usize;
        self.write_dot_entries(block_offset, ino, parent_ino);

        // Write inode
        self.write_inode(
            ino,
            dir_mode,
            uid,
            gid,
            self.block_size as u64,
            mtime,
            EXT4_EXTENTS_FL,
            2, // . and parent
            Some((dir_block, 1)),
        )?;

        if let Some(ctx) = selinux {
            self.write_inline_selinux(ino, ctx)?;
        }

        // Add entry in parent directory
        self.add_dir_entry(parent_ino, name, ino, FT_DIR)?;

        // Increment parent link count (for .. entry)
        self.increment_link_count(parent_ino)?;

        // Update used_dirs_count in the group descriptor
        let g = ((ino - 1) / self.inodes_per_group) as usize;
        let gd_off = self.gdt_offset as usize + g * self.desc_size as usize;
        let used_dirs = self.read_gd_used_dirs(gd_off);
        self.write_gd_used_dirs(gd_off, used_dirs + 1);

        Ok(ino)
    }

    /// Add a symlink to the filesystem.
    /// Returns the new inode number.
    pub fn add_symlink(
        &mut self,
        parent_ino: u32,
        name: &str,
        target: &str,
        uid: u32,
        gid: u32,
        mtime: u32,
        selinux: Option<&str>,
    ) -> FsResult<u32> {
        self.add_symlink_with_mode(parent_ino, name, target, 0o777, uid, gid, mtime, selinux)
    }

    /// Like `add_symlink`, with explicit permission bits (kept when copying images:
    /// Android trees carry symlinks with modes other than 0777).
    #[allow(clippy::too_many_arguments)]
    pub fn add_symlink_with_mode(
        &mut self,
        parent_ino: u32,
        name: &str,
        target: &str,
        mode: u16,
        uid: u32,
        gid: u32,
        mtime: u32,
        selinux: Option<&str>,
    ) -> FsResult<u32> {
        let ino = self.allocate_inode()?;
        let sym_mode = S_IFLNK | (mode & 0o7777);
        let target_bytes = target.as_bytes();
        let size = target_bytes.len() as u64;

        if target_bytes.len() < 60 {
            // Inline symlink: target stored in i_block area
            self.write_inode(ino, sym_mode, uid, gid, size, mtime, 0, 1, None)?;

            // Write target into i_block (offset 0x28 within inode)
            let inode_off = self.inode_offset(ino)?;
            self.data[inode_off + 0x28..inode_off + 0x28 + target_bytes.len()]
                .copy_from_slice(target_bytes);
        } else {
            // Extent-based symlink
            let blocks_needed =
                ((size + self.block_size as u64 - 1) / self.block_size as u64) as u32;
            let first_block = self.allocate_blocks(blocks_needed)?;

            // Write target to block
            let offset = first_block as usize * self.block_size as usize;
            self.data[offset..offset + target_bytes.len()].copy_from_slice(target_bytes);

            self.write_inode(
                ino,
                sym_mode,
                uid,
                gid,
                size,
                mtime,
                EXT4_EXTENTS_FL,
                1,
                Some((first_block, blocks_needed as u16)),
            )?;
        }

        if let Some(ctx) = selinux {
            self.write_inline_selinux(ino, ctx)?;
        }

        self.add_dir_entry(parent_ino, name, ino, FT_SYMLINK)?;
        Ok(ino)
    }

    /// Add a special file (block device, char device, fifo, socket).
    /// `dev` is the device number (major << 8 | minor) for block/char devices.
    pub fn add_special(
        &mut self,
        parent_ino: u32,
        name: &str,
        mode: u16,
        uid: u32,
        gid: u32,
        mtime: u32,
        dev: u32,
        selinux: Option<&str>,
    ) -> FsResult<u32> {
        let ino = self.allocate_inode()?;

        // Determine file type code for directory entry
        let ft = match mode & S_IFMT {
            S_IFBLK => FT_BLKDEV,
            S_IFCHR => FT_CHRDEV,
            S_IFIFO => FT_FIFO,
            S_IFSOCK => FT_SOCK,
            _ => FT_UNKNOWN,
        };

        self.write_inode(ino, mode, uid, gid, 0, mtime, 0, 1, None)?;

        // Write device number into i_block[0] and i_block[1]
        if (mode & S_IFMT) == S_IFBLK || (mode & S_IFMT) == S_IFCHR {
            let inode_off = self.inode_offset(ino)?;
            write_u32(&mut self.data, inode_off + 0x28, dev);
        }

        if let Some(ctx) = selinux {
            self.write_inline_selinux(ino, ctx)?;
        }

        self.add_dir_entry(parent_ino, name, ino, ft)?;
        Ok(ino)
    }

    // ── Delete operations ────────────────────────────────────────────

    /// Free blocks over all groups (from the block bitmaps).
    pub fn free_blocks_count(&mut self) -> u64 {
        self.update_superblock_counts();
        let lo = le_u32(&self.data, 1024 + 0x0C) as u64;
        let hi = if self.desc_size > 32 { le_u32(&self.data, 1024 + 0x158) as u64 } else { 0 };
        (hi << 32) | lo
    }

    /// Replaces all extended attributes of `ino` with `xattrs` (full names such as
    /// "security.capability"). They go into the inode body when they fit, otherwise into
    /// one xattr block.
    pub fn set_xattrs(&mut self, ino: u32, xattrs: &std::collections::HashMap<String, Vec<u8>>) -> FsResult<()> {
        let mut entries: Vec<(u8, &[u8], &[u8])> = Vec::with_capacity(xattrs.len());
        for (name, value) in xattrs {
            let (index, suffix) = xattr_name_index(name)?;
            entries.push((index, suffix, value));
        }
        // Order used by ext4 for block entries (index, name length, name).
        entries.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.len().cmp(&b.1.len())).then(a.1.cmp(b.1)));

        let inode_off = self.inode_offset(ino)?;
        self.release_xattr_block(ino)?;
        let ibody_start = inode_off + 128 + EXTRA_ISIZE as usize;
        let ibody_end = inode_off + self.inode_size as usize;
        self.data[ibody_start.min(ibody_end)..ibody_end].fill(0);
        if entries.is_empty() {
            return Ok(());
        }
        let pad4 = |n: usize| (n + 3) & !3;
        let names: usize = entries.iter().map(|e| pad4(16 + e.1.len())).sum();
        let values: usize = entries.iter().map(|e| pad4(e.2.len())).sum();

        if ibody_end > ibody_start && 4 + names + 4 + values <= ibody_end - ibody_start {
            write_u32(&mut self.data, ibody_start, XATTR_MAGIC);
            let base = ibody_start + 4;
            let area = ibody_end - base;
            write_xattr_entries(&mut self.data[base..ibody_end], 0, area, &entries, false);
            return Ok(());
        }

        let bs = self.block_size as usize;
        if 32 + names + 4 + values > bs {
            return Err(FsError::InvalidFormat(format!("xattrs of inode {ino} do not fit in one block")));
        }
        let blk = self.allocate_blocks(1)?;
        let start = blk as usize * bs;
        let block = &mut self.data[start..start + bs];
        block.fill(0);
        write_u32(block, 0, XATTR_MAGIC);
        write_u32(block, 4, 1); // h_refcount
        write_u32(block, 8, 1); // h_blocks
        let hash = write_xattr_entries(block, 32, bs, &entries, true);
        write_u32(block, 16, hash); // h_hash
        write_u32(&mut self.data, inode_off + 0x68, blk as u32);
        write_u16(&mut self.data, inode_off + 0x76, (blk >> 32) as u16);
        let sectors = le_u32(&self.data, inode_off + 0x1C);
        write_u32(&mut self.data, inode_off + 0x1C, sectors + self.block_size / 512);
        Ok(())
    }

    /// Frees the xattr block of `ino`, if any, and clears its reference.
    fn release_xattr_block(&mut self, ino: u32) -> FsResult<()> {
        let inode_off = self.inode_offset(ino)?;
        let blk = le_u32(&self.data, inode_off + 0x68) as u64
            | (le_u16(&self.data, inode_off + 0x76) as u64) << 32;
        if blk == 0 {
            return Ok(());
        }
        self.free_blocks(blk, 1)?;
        write_u32(&mut self.data, inode_off + 0x68, 0);
        write_u16(&mut self.data, inode_off + 0x76, 0);
        let sectors = le_u32(&self.data, inode_off + 0x1C);
        write_u32(&mut self.data, inode_off + 0x1C, sectors.saturating_sub(self.block_size / 512));
        Ok(())
    }

    /// Set root inode (inode 2) attributes from a source tree node.
    pub fn set_root_attrs(
        &mut self,
        mode: u16,
        uid: u32,
        gid: u32,
        mtime: u32,
        selinux: Option<&str>,
    ) -> FsResult<()> {
        self.set_inode_mode(ROOT_INODE, mode)?;
        self.set_inode_uid(ROOT_INODE, uid)?;
        self.set_inode_gid(ROOT_INODE, gid)?;
        self.set_inode_mtime(ROOT_INODE, mtime)?;
        if let Some(ctx) = selinux {
            self.set_selinux_inline(ROOT_INODE, ctx)?;
        }
        Ok(())
    }

    // ── Inode attribute setters (for copy_tree_from root node) ──

    fn set_inode_mode(&mut self, ino: u32, mode: u16) -> FsResult<()> {
        let off = self.inode_offset(ino)?;
        write_u16(&mut self.data, off, mode);
        Ok(())
    }

    fn set_inode_uid(&mut self, ino: u32, uid: u32) -> FsResult<()> {
        let off = self.inode_offset(ino)?;
        write_u16(&mut self.data, off + 0x02, uid as u16);
        write_u16(&mut self.data, off + 0x78, (uid >> 16) as u16);
        Ok(())
    }

    fn set_inode_gid(&mut self, ino: u32, gid: u32) -> FsResult<()> {
        let off = self.inode_offset(ino)?;
        write_u16(&mut self.data, off + 0x18, gid as u16);
        write_u16(&mut self.data, off + 0x7A, (gid >> 16) as u16);
        Ok(())
    }

    /// Sets the sub-second part of an inode's mtime (i_mtime_extra, epoch bits 0).
    pub fn set_mtime_nsec(&mut self, ino: u32, nsec: u32) -> FsResult<()> {
        let off = self.inode_offset(ino)?;
        if le_u16(&self.data, off + 0x80) < 12 {
            return Ok(());
        }
        write_u32(&mut self.data, off + 0x88, nsec.min(999_999_999) << 2);
        Ok(())
    }

    fn set_inode_mtime(&mut self, ino: u32, mtime: u32) -> FsResult<()> {
        let off = self.inode_offset(ino)?;
        write_u32(&mut self.data, off + 0x10, mtime);
        write_u32(&mut self.data, off + 0x0C, mtime); // ctime too
        Ok(())
    }

    fn set_selinux_inline(&mut self, ino: u32, context: &str) -> FsResult<()> {
        let off = self.inode_offset(ino)?;
        let extra_isize = le_u16(&self.data, off + 0x80) as usize;
        if extra_isize == 0 { return Ok(()); }

        let xattr_start = off + 128 + extra_isize;
        let inode_end = off + INODE_SIZE as usize;
        let available = inode_end - xattr_start;
        if available < 4 { return Ok(()); }

        // Write xattr magic
        write_u32(&mut self.data, xattr_start, XATTR_MAGIC);

        let entry_start = xattr_start + 4;
        let name_bytes = b"selinux";
        let value = format!("{context}\0");
        let value_len = value.len();
        let padded_entry = (16 + 7 + 3) & !3; // 24
        let total_needed = 4 + padded_entry + value_len + 4;
        if total_needed > available { return Ok(()); }

        // Clear area
        for b in &mut self.data[entry_start..inode_end] { *b = 0; }

        // Value goes at the END of available space (grows downward)
        let entries_space = available - 4; // after magic
        let padded_value_len = (value_len + 3) & !3;
        let value_offs = entries_space - padded_value_len; // offset from first entry

        // Write entry header
        self.data[entry_start] = 7; // name_len
        self.data[entry_start + 1] = XATTR_INDEX_SECURITY;
        write_u16(&mut self.data, entry_start + 2, value_offs as u16);
        write_u32(&mut self.data, entry_start + 8, value_len as u32); // value_size
        self.data[entry_start + 16..entry_start + 23].copy_from_slice(name_bytes);

        // Write value at the end of the xattr space
        let value_start = entry_start + value_offs;
        self.data[value_start..value_start + value_len].copy_from_slice(value.as_bytes());

        Ok(())
    }

    /// Delete a file, symlink, special file, or directory (recursively).
    /// Frees all blocks and inodes, removes directory entry from parent.
    pub fn delete_entry(&mut self, parent_ino: u32, name: &str) -> FsResult<()> {
        // Find the inode from parent directory
        let (target_ino, _file_type) = self.find_dir_entry(parent_ino, name)?;

        // Read inode metadata
        let inode_off = self.inode_offset(target_ino)?;
        let mode = le_u16(&self.data, inode_off);

        // If it's a directory, recursively delete all children first
        if (mode & S_IFMT) == S_IFDIR {
            // Collect child names from this directory (skip . and ..)
            let child_names = self.list_dir_entries(target_ino)?;
            for child_name in child_names {
                self.delete_entry(target_ino, &child_name)?;
            }
        }

        // Free all data blocks (handles both depth-0 and multi-level extent trees)
        self.free_inode_blocks(target_ino)?;

        // Zero out the inode
        let inode_off = self.inode_offset(target_ino)?;
        let inode_end = inode_off + self.inode_size as usize;
        for b in &mut self.data[inode_off..inode_end] {
            *b = 0;
        }

        // Free the inode
        self.free_inode(target_ino)?;

        // Remove directory entry from parent
        self.remove_dir_entry(parent_ino, name)?;

        // If it was a directory, decrement parent link count and used_dirs
        if (mode & S_IFMT) == S_IFDIR {
            self.decrement_link_count(parent_ino)?;

            let g = ((target_ino - 1) / self.inodes_per_group) as usize;
            let gd_off = self.gdt_offset as usize + g * self.desc_size as usize;
            let used_dirs = self.read_gd_used_dirs(gd_off);
            if used_dirs > 0 {
                self.write_gd_used_dirs(gd_off, used_dirs - 1);
            }
        }

        Ok(())
    }

    /// List directory entry names (excluding . and ..).
    fn list_dir_entries(&self, dir_ino: u32) -> FsResult<Vec<String>> {
        let (dir_blocks, _) = self.read_inode_extents(dir_ino)?;
        let mut names = Vec::new();

        for &(phys_block, block_count) in &dir_blocks {
            for b in 0..block_count as u64 {
                let block_offset = (phys_block + b) as usize * self.block_size as usize;
                let block_end = block_offset + self.block_size as usize;

                let mut offset = block_offset;
                while offset < block_end {
                    if offset + 8 > block_end {
                        break;
                    }
                    let entry_ino = le_u32(&self.data, offset);
                    let rec_len = le_u16(&self.data, offset + 4) as usize;
                    let entry_name_len = self.data[offset + 6] as usize;

                    if rec_len == 0 {
                        break;
                    }

                    if entry_ino != 0 && entry_name_len > 0 {
                        let entry_name = &self.data[offset + 8..offset + 8 + entry_name_len];
                        if entry_name != b"." && entry_name != b".." {
                            names.push(
                                String::from_utf8_lossy(entry_name).into_owned(),
                            );
                        }
                    }

                    offset += rec_len;
                }
            }
        }

        Ok(names)
    }

    /// Free all blocks owned by an inode (data blocks + extent tree blocks).
    fn free_inode_blocks(&mut self, ino: u32) -> FsResult<()> {
        self.release_xattr_block(ino)?;
        let inode_off = self.inode_offset(ino)?;
        let flags = le_u32(&self.data, inode_off + 0x20);

        if flags & EXT4_EXTENTS_FL == 0 {
            return Ok(()); // No extent-based blocks to free
        }

        let mut block_data = [0u8; 60];
        block_data.copy_from_slice(&self.data[inode_off + 0x28..inode_off + 0x28 + 60]);

        let magic = le_u16(&block_data, 0);
        if magic != EXTENT_MAGIC {
            return Ok(());
        }

        let entries = le_u16(&block_data, 2);
        let depth = le_u16(&block_data, 6);

        if depth == 0 {
            // Inline leaf extents
            for i in 0..entries as usize {
                let off = 12 + i * 12;
                if off + 12 > 60 {
                    break;
                }
                let len = le_u16(&block_data, off + 4);
                let start_hi = le_u16(&block_data, off + 6) as u64;
                let start_lo = le_u32(&block_data, off + 8) as u64;
                let phys = (start_hi << 32) | start_lo;
                let actual_len = if len > 32768 { len - 32768 } else { len };
                self.free_blocks(phys, actual_len as u32)?;
            }
        } else {
            // Multi-level extent tree: collect all tree blocks and data blocks,
            // then free them all.
            let mut blocks_to_free: Vec<(u64, u32)> = Vec::new();
            self.collect_extent_tree_blocks(&block_data, depth, &mut blocks_to_free)?;
            for (phys, count) in blocks_to_free {
                self.free_blocks(phys, count)?;
            }
        }

        Ok(())
    }

    /// Recursively collect all blocks from an extent tree (both data blocks and
    /// tree/index blocks) for freeing.
    fn collect_extent_tree_blocks(
        &self,
        node_data: &[u8],
        depth: u16,
        blocks: &mut Vec<(u64, u32)>,
    ) -> FsResult<()> {
        let entries = le_u16(node_data, 2);

        if depth == 0 {
            // Leaf: collect data extents
            for i in 0..entries as usize {
                let off = 12 + i * 12;
                if off + 12 > node_data.len() {
                    break;
                }
                let len = le_u16(node_data, off + 4);
                let start_hi = le_u16(node_data, off + 6) as u64;
                let start_lo = le_u32(node_data, off + 8) as u64;
                let phys = (start_hi << 32) | start_lo;
                let actual_len = if len > 32768 { len - 32768 } else { len };
                blocks.push((phys, actual_len as u32));
            }
        } else {
            // Index node: recurse into children, then free the child blocks
            for i in 0..entries as usize {
                let off = 12 + i * 12;
                if off + 12 > node_data.len() {
                    break;
                }
                let child_lo = le_u32(node_data, off + 4) as u64;
                let child_hi = le_u16(node_data, off + 8) as u64;
                let child_block = (child_hi << 32) | child_lo;

                let child_offset = child_block as usize * self.block_size as usize;
                if child_offset + self.block_size as usize > self.data.len() {
                    continue;
                }

                // Read child block data (copy to avoid borrow issues)
                let mut child_data = vec![0u8; self.block_size as usize];
                child_data.copy_from_slice(
                    &self.data[child_offset..child_offset + self.block_size as usize],
                );

                self.collect_extent_tree_blocks(&child_data, depth - 1, blocks)?;

                // Free the tree block itself
                blocks.push((child_block, 1));
            }
        }

        Ok(())
    }

    // ── Copy tree from source Ext4Image ──────────────────────────────

    /// Copy an entire file tree (a `FileNode` tree of `source`) below `parent_ino`.
    /// File content and every extended attribute (not only SELinux contexts, also
    /// security.capability and others) are taken from `source`.
    pub fn copy_tree_from(
        &mut self,
        node: &FileNode,
        parent_ino: u32,
        source: &dyn crate::FileSource,
    ) -> FsResult<()> {
        self.copy_tree_inner(node, parent_ino, source)?;
        self.copy_extra_xattrs(node.id, parent_ino, source)
    }

    /// Writes the xattrs of source node `src_id` to `ino` byte for byte, unless they are
    /// exactly what creating the inode already wrote (the SELinux context plus a NUL).
    fn copy_extra_xattrs(&mut self, src_id: u64, ino: u32, source: &dyn crate::FileSource) -> FsResult<()> {
        let xa = source.xattrs(src_id)?;
        let as_created = match xa.get("security.selinux") {
            Some(v) => xa.len() == 1 && v.last() == Some(&0) && !v[..v.len() - 1].contains(&0),
            None => xa.is_empty(),
        };
        if !as_created {
            self.set_xattrs(ino, &xa)?;
        }
        Ok(())
    }

    fn copy_tree_inner(
        &mut self,
        node: &FileNode,
        parent_ino: u32,
        source: &dyn crate::FileSource,
    ) -> FsResult<()> {
        // Set attributes on parent_ino from the source node
        // (mode, uid, gid, mtime, SELinux) — especially important for root inode
        self.set_inode_mode(parent_ino, node.mode)?;
        self.set_inode_uid(parent_ino, node.uid)?;
        self.set_inode_gid(parent_ino, node.gid)?;
        self.set_inode_mtime(parent_ino, node.mtime)?;
        self.set_mtime_nsec(parent_ino, node.mtime_nsec)?;
        if let Some(ctx) = &node.selinux {
            self.set_selinux_inline(parent_ino, ctx)?;
        }

        for child in &node.children {
            let file_type = child.mode & S_IFMT;
            let perm = child.mode & 0o7777;
            let selinux = child.selinux.as_deref();

            match file_type {
                S_IFDIR => {
                    let dir_ino = self.create_dir(
                        parent_ino,
                        &child.name,
                        perm,
                        child.uid,
                        child.gid,
                        child.mtime,
                        selinux,
                    )?;
                    self.copy_tree_inner(child, dir_ino, source)?;
                    self.copy_extra_xattrs(child.id, dir_ino, source)?;
                    self.set_mtime_nsec(dir_ino, child.mtime_nsec)?;
                }
                S_IFLNK => {
                    let target = child
                        .symlink_target
                        .as_deref()
                        .unwrap_or("");
                    let ino = self.add_symlink_with_mode(
                        parent_ino,
                        &child.name,
                        target,
                        perm,
                        child.uid,
                        child.gid,
                        child.mtime,
                        selinux,
                    )?;
                    self.copy_extra_xattrs(child.id, ino, source)?;
                    self.set_mtime_nsec(ino, child.mtime_nsec)?;
                }
                S_IFREG => {
                    let ino = self.add_file_sink(
                        parent_ino,
                        &child.name,
                        child.size,
                        &mut |w| source.read_to(child.id, w),
                        perm,
                        child.uid,
                        child.gid,
                        child.mtime,
                        selinux,
                    )?;
                    self.copy_extra_xattrs(child.id, ino, source)?;
                    self.set_mtime_nsec(ino, child.mtime_nsec)?;
                }
                S_IFBLK | S_IFCHR | S_IFIFO | S_IFSOCK => {
                    let ino = self.add_special(
                        parent_ino,
                        &child.name,
                        child.mode,
                        child.uid,
                        child.gid,
                        child.mtime,
                        0, // device number not preserved in FileNode
                        selinux,
                    )?;
                    self.copy_extra_xattrs(child.id, ino, source)?;
                    self.set_mtime_nsec(ino, child.mtime_nsec)?;
                }
                _ => {
                    // Unknown file type, skip
                }
            }
        }
        Ok(())
    }

    // ══════════════════════════════════════════════════════════════════
    // Internal helpers
    // ══════════════════════════════════════════════════════════════════

    /// Number of blocks needed for the group descriptor table.
    fn gdt_blocks(num_groups: u32, desc_size: u16) -> u32 {
        let gdt_bytes = num_groups as u64 * desc_size as u64;
        ((gdt_bytes + BLOCK_SIZE as u64 - 1) / BLOCK_SIZE as u64) as u32
    }

    /// Whether group `g` has a superblock backup (sparse_super algorithm).
    fn has_superblock_backup(g: u32) -> bool {
        if g == 0 {
            return true;
        }
        // Groups 0, 1, and powers of 3, 5, 7
        if g == 1 {
            return true;
        }
        for base in [3u32, 5, 7] {
            let mut n = base;
            while n < g {
                n *= base;
            }
            if n == g {
                return true;
            }
        }
        false
    }

    /// Generate a simple UUID based on timestamp and a counter.
    /// For reproducible builds, callers should provide a fixed UUID.
    fn generate_uuid() -> [u8; 16] {
        use std::time::{SystemTime, UNIX_EPOCH};
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut uuid = [0u8; 16];
        let nanos = ts.as_nanos();
        uuid[0..8].copy_from_slice(&(nanos as u64).to_le_bytes());
        uuid[8..16].copy_from_slice(&((nanos >> 64) as u64).to_le_bytes());
        // Set version 4 (random) and variant bits
        uuid[6] = (uuid[6] & 0x0F) | 0x40; // version 4
        uuid[8] = (uuid[8] & 0x3F) | 0x80; // variant 1
        uuid
    }

    /// Write the superblock at offset 1024.
    fn write_superblock(
        data: &mut [u8],
        total_blocks: u64,
        total_inodes: u32,
        _num_groups: u32,
        inodes_per_group: u32,
        desc_size: u16,
        uuid: &[u8; 16],
        volume_name: &str,
    ) {
        let sb = &mut data[SUPERBLOCK_OFFSET as usize..SUPERBLOCK_OFFSET as usize + SUPERBLOCK_SIZE];

        // s_inodes_count
        write_u32(sb, 0x00, total_inodes);
        // s_blocks_count_lo
        write_u32(sb, 0x04, total_blocks as u32);
        // s_r_blocks_count_lo (reserved = 0 for -m 0)
        write_u32(sb, 0x08, 0);
        // s_free_blocks_count_lo — will be updated later
        write_u32(sb, 0x0C, 0);
        // s_free_inodes_count — will be updated later
        write_u32(sb, 0x10, 0);
        // s_first_data_block (0 for 4K block size)
        write_u32(sb, 0x14, 0);
        // s_log_block_size
        write_u32(sb, 0x18, LOG_BLOCK_SIZE);
        // s_log_cluster_size (same as log_block_size)
        write_u32(sb, 0x1C, LOG_BLOCK_SIZE);
        // s_blocks_per_group
        write_u32(sb, 0x20, BLOCKS_PER_GROUP);
        // s_clusters_per_group (same as blocks_per_group when no bigalloc)
        write_u32(sb, 0x24, BLOCKS_PER_GROUP);
        // s_inodes_per_group
        write_u32(sb, 0x28, inodes_per_group);
        // s_mtime
        write_u32(sb, 0x2C, ANDROID_TIMESTAMP);
        // s_wtime
        write_u32(sb, 0x30, ANDROID_TIMESTAMP);
        // s_mnt_count
        write_u16(sb, 0x34, 0);
        // s_max_mnt_count
        write_u16(sb, 0x36, u16::MAX);
        // s_magic
        write_u16(sb, 0x38, EXT4_SUPER_MAGIC);
        // s_state = EXT4_VALID_FS
        write_u16(sb, 0x3A, 1);
        // s_errors = EXT4_ERRORS_CONTINUE
        write_u16(sb, 0x3C, 1);
        // s_minor_rev_level
        write_u16(sb, 0x3E, 0);
        // s_lastcheck
        write_u32(sb, 0x40, ANDROID_TIMESTAMP);
        // s_checkinterval
        write_u32(sb, 0x44, 0);
        // s_creator_os (0 = Linux)
        write_u32(sb, 0x48, 0);
        // s_rev_level = 1 (dynamic)
        write_u32(sb, 0x4C, 1);
        // s_def_resuid
        write_u16(sb, 0x50, 0);
        // s_def_resgid
        write_u16(sb, 0x52, 0);

        // ── EXT4_DYNAMIC_REV fields ──
        // s_first_ino
        write_u32(sb, 0x54, FIRST_NON_RESERVED_INO);
        // s_inode_size
        write_u16(sb, 0x58, INODE_SIZE);
        // s_block_group_nr (this superblock's group, = 0)
        write_u16(sb, 0x5A, 0);
        // s_feature_compat
        write_u32(sb, 0x5C, FEATURE_COMPAT);
        // s_feature_incompat
        write_u32(sb, 0x60, FEATURE_INCOMPAT);
        // s_feature_ro_compat
        write_u32(sb, 0x64, FEATURE_RO_COMPAT);

        // s_uuid
        sb[0x68..0x78].copy_from_slice(uuid);

        // s_volume_name (16 bytes, null-padded)
        let name_bytes = volume_name.as_bytes();
        let name_len = name_bytes.len().min(16);
        sb[0x78..0x78 + name_len].copy_from_slice(&name_bytes[..name_len]);

        // s_last_mounted (64 bytes) — leave empty

        // s_min_extra_isize
        write_u16(sb, 0x10C, EXTRA_ISIZE);
        // s_want_extra_isize
        write_u16(sb, 0x10E, EXTRA_ISIZE);

        // s_mkfs_time
        write_u32(sb, 0x108, ANDROID_TIMESTAMP);

        // s_blocks_count_hi
        write_u32(sb, 0x150, (total_blocks >> 32) as u32);
        // s_r_blocks_count_hi
        write_u32(sb, 0x154, 0);
        // s_free_blocks_count_hi — updated later
        write_u32(sb, 0x158, 0);

        // s_desc_size (group descriptor size for 64-bit)
        write_u16(sb, 0xFE, desc_size);

        // s_log_groups_per_flex = 0 (no flex_bg grouping for simplicity)
        // Actually, flex_bg is set in incompat but log_groups_per_flex can be 0 meaning
        // flex group size = 1, which is effectively no grouping.
        sb[0x174] = 0;

        // s_flags
        write_u32(sb, 0x160, 0);
    }

    /// Write a block group descriptor at the given offset.
    fn write_group_desc(
        data: &mut [u8],
        gd_off: usize,
        block_bitmap: u64,
        inode_bitmap: u64,
        inode_table: u64,
        free_blocks: u32,
        free_inodes: u32,
        used_dirs: u32,
    ) {
        // 32-bit low parts
        write_u32(data, gd_off + 0x00, block_bitmap as u32); // bg_block_bitmap_lo
        write_u32(data, gd_off + 0x04, inode_bitmap as u32); // bg_inode_bitmap_lo
        write_u32(data, gd_off + 0x08, inode_table as u32);  // bg_inode_table_lo
        write_u16(data, gd_off + 0x0C, free_blocks as u16);  // bg_free_blocks_count_lo
        write_u16(data, gd_off + 0x0E, free_inodes as u16);  // bg_free_inodes_count_lo
        write_u16(data, gd_off + 0x10, used_dirs as u16);    // bg_used_dirs_count_lo
        write_u16(data, gd_off + 0x12, 0x0004);              // bg_flags: INODE_ZEROED

        // 64-bit high parts
        write_u32(data, gd_off + 0x20, (block_bitmap >> 32) as u32);
        write_u32(data, gd_off + 0x24, (inode_bitmap >> 32) as u32);
        write_u32(data, gd_off + 0x28, (inode_table >> 32) as u32);
        write_u16(data, gd_off + 0x2C, (free_blocks >> 16) as u16);
        write_u16(data, gd_off + 0x2E, (free_inodes >> 16) as u16);
        write_u16(data, gd_off + 0x30, (used_dirs >> 16) as u16);
    }

    /// Initialize root directory inode (inode 2).
    fn init_root_inode(&mut self) -> FsResult<()> {
        // Mark inode 2 as used in group 0's inode bitmap
        // (inode 2 is index 1, and inodes 1-10 are already marked)
        // Inode 2 is within the reserved range, so it's already marked.

        // Allocate a data block for the root directory entries
        let dir_block = self.allocate_blocks(1)?;
        let block_offset = dir_block as usize * self.block_size as usize;

        // Write . and .. entries
        self.write_dot_entries(block_offset, ROOT_INODE, ROOT_INODE);

        // Write root inode at position for inode 2
        self.write_inode(
            ROOT_INODE,
            S_IFDIR | 0o755,
            0,
            0,
            self.block_size as u64,
            ANDROID_TIMESTAMP,
            EXT4_EXTENTS_FL,
            2, // . and ..
            Some((dir_block, 1)),
        )?;

        // Update used_dirs_count for group 0
        let gd_off = self.gdt_offset as usize;
        let used_dirs = self.read_gd_used_dirs(gd_off);
        self.write_gd_used_dirs(gd_off, used_dirs + 1);

        Ok(())
    }

    /// Write . and .. directory entries at the given block offset.
    fn write_dot_entries(&mut self, block_offset: usize, self_ino: u32, parent_ino: u32) {
        let bs = self.block_size as usize;

        // Zero the entire block first (critical for reused blocks —
        // old data causes "directory entry not NULL terminated" errors)
        for b in &mut self.data[block_offset..block_offset + bs] {
            *b = 0;
        }

        // "." entry: rec_len = 12
        write_u32(&mut self.data, block_offset, self_ino);     // inode
        write_u16(&mut self.data, block_offset + 4, 12);       // rec_len
        self.data[block_offset + 6] = 1;                       // name_len
        self.data[block_offset + 7] = FT_DIR;                  // file_type
        self.data[block_offset + 8] = b'.';                    // name

        // ".." entry: rec_len = rest of block
        let dotdot_off = block_offset + 12;
        let dotdot_rec_len = (bs - 12) as u16;
        write_u32(&mut self.data, dotdot_off, parent_ino);     // inode
        write_u16(&mut self.data, dotdot_off + 4, dotdot_rec_len); // rec_len
        self.data[dotdot_off + 6] = 2;                         // name_len
        self.data[dotdot_off + 7] = FT_DIR;                    // file_type
        self.data[dotdot_off + 8] = b'.';                      // name[0]
        self.data[dotdot_off + 9] = b'.';                      // name[1]
    }

    /// Write an inode at its position in the inode table.
    ///
    /// `extent` is `Some((first_block, num_blocks))` for extent-based files.
    fn write_inode(
        &mut self,
        ino: u32,
        mode: u16,
        uid: u32,
        gid: u32,
        size: u64,
        mtime: u32,
        flags: u32,
        links_count: u16,
        extent: Option<(u64, u16)>,
    ) -> FsResult<()> {
        let off = self.inode_offset(ino)?;
        let inode_end = off + self.inode_size as usize;

        if inode_end > self.data.len() {
            return Err(FsError::OutOfBounds {
                offset: inode_end as u64,
                size: self.data.len() as u64,
            });
        }

        let inode = &mut self.data[off..inode_end];

        // i_mode
        write_u16(inode, 0x00, mode);
        // i_uid (lower 16)
        write_u16(inode, 0x02, uid as u16);
        // i_size_lo
        write_u32(inode, 0x04, size as u32);
        // i_atime
        write_u32(inode, 0x08, mtime);
        // i_ctime
        write_u32(inode, 0x0C, mtime);
        // i_mtime
        write_u32(inode, 0x10, mtime);
        // i_dtime = 0
        write_u32(inode, 0x14, 0);
        // i_gid (lower 16)
        write_u16(inode, 0x18, gid as u16);
        // i_links_count
        write_u16(inode, 0x1A, links_count);

        // i_blocks_lo: count in 512-byte units (or fs-block units if HUGE_FILE flag)
        // For simplicity, use 512-byte units
        if let Some((_, num_blocks)) = extent {
            let sectors = num_blocks as u32 * (self.block_size / 512);
            write_u32(inode, 0x1C, sectors);
        } else {
            write_u32(inode, 0x1C, 0);
        }

        // i_flags
        write_u32(inode, 0x20, flags);

        // i_osd1
        write_u32(inode, 0x24, 0);

        // i_block (60 bytes at 0x28)
        if let Some((first_block, num_blocks)) = extent {
            // Write extent header
            write_u16(inode, 0x28, EXTENT_MAGIC); // eh_magic
            write_u16(inode, 0x2A, 1);            // eh_entries
            write_u16(inode, 0x2C, 4);            // eh_max (4 extents in inode)
            write_u16(inode, 0x2E, 0);            // eh_depth (leaf)
            write_u32(inode, 0x30, 0);            // eh_generation

            // Write single extent entry at offset 12 from i_block start
            let ee_off = 0x28 + 12;
            write_u32(inode, ee_off, 0);           // ee_block (logical start = 0)
            write_u16(inode, ee_off + 4, num_blocks); // ee_len
            write_u16(inode, ee_off + 6, (first_block >> 32) as u16); // ee_start_hi
            write_u32(inode, ee_off + 8, first_block as u32);        // ee_start_lo
        } else if flags & EXT4_EXTENTS_FL == 0 {
            // For non-extent files (inline symlinks etc), i_block is already written or left as-is
            // But we still need an empty extent header if no extents
            // Actually, for inline symlinks, we DON'T write an extent header — the i_block
            // area holds the symlink target directly.
        }

        // i_generation
        write_u32(inode, 0x64, 0);
        // i_file_acl_lo
        write_u32(inode, 0x68, 0);
        // i_size_high (for regular files)
        write_u32(inode, 0x6C, (size >> 32) as u32);

        // Linux-specific osd2 fields (at 0x74)
        // l_i_blocks_high
        write_u16(inode, 0x74, 0);
        // l_i_file_acl_high
        write_u16(inode, 0x76, 0);
        // l_i_uid_high
        write_u16(inode, 0x78, (uid >> 16) as u16);
        // l_i_gid_high
        write_u16(inode, 0x7A, (gid >> 16) as u16);

        // i_extra_isize
        write_u16(inode, 0x80, EXTRA_ISIZE);
        // i_ctime_extra (nanoseconds + extra epoch bits)
        write_u32(inode, 0x84, 0);
        // i_mtime_extra
        write_u32(inode, 0x88, 0);
        // i_atime_extra
        write_u32(inode, 0x8C, 0);
        // i_crtime (creation time)
        write_u32(inode, 0x90, mtime);
        // i_crtime_extra
        write_u32(inode, 0x94, 0);

        Ok(())
    }

    /// Write inline SELinux xattr into an inode's extra space.
    pub fn write_inline_selinux(&mut self, ino: u32, context: &str) -> FsResult<()> {
        let inode_off = self.inode_offset(ino)?;
        let xattr_start = inode_off + 128 + EXTRA_ISIZE as usize;
        let inode_end = inode_off + self.inode_size as usize;
        let available = inode_end - xattr_start;

        if available < 4 {
            return Err(FsError::InvalidFormat("No space for inline xattr".into()));
        }

        // Value with null terminator
        let value_bytes = format!("{context}\0");
        let value_len = value_bytes.len();

        let name = b"selinux";
        let name_len = name.len(); // 7
        let entry_header_size = 16 + name_len; // 23
        let padded_entry_size = (entry_header_size + 3) & !3; // 24

        // Value goes at END of available space (grows downward from inode end)
        let entries_space = available - 4; // after magic
        let padded_value_len = (value_len + 3) & !3;
        let total_needed = 4 + padded_entry_size + padded_value_len;

        if total_needed > available {
            return Err(FsError::InvalidFormat(format!(
                "SELinux context too long: need {total_needed} bytes, have {available}"
            )));
        }

        let value_offs = entries_space - padded_value_len; // offset from first entry

        // Write xattr ibody header magic
        write_u32(&mut self.data, xattr_start, XATTR_MAGIC);

        let entry_start = xattr_start + 4;

        // Clear the entry area
        for b in &mut self.data[entry_start..inode_end] {
            *b = 0;
        }

        // Write xattr entry
        self.data[entry_start] = name_len as u8;
        self.data[entry_start + 1] = XATTR_INDEX_SECURITY;
        write_u16(&mut self.data, entry_start + 2, value_offs as u16);
        write_u32(&mut self.data, entry_start + 8, value_len as u32);
        self.data[entry_start + 16..entry_start + 16 + name_len].copy_from_slice(name);

        // Write value at end of xattr space
        let value_start = entry_start + value_offs;
        self.data[value_start..value_start + value_len].copy_from_slice(value_bytes.as_bytes());

        Ok(())
    }

    /// Add a directory entry to a directory inode.
    pub fn add_dir_entry(
        &mut self,
        dir_ino: u32,
        name: &str,
        target_ino: u32,
        file_type: u8,
    ) -> FsResult<()> {
        // Remove any existing entry with the same name to prevent duplicates.
        // (find_dir_entry + remove_dir_entry is safe here; if the name doesn't
        // exist, we silently continue.)
        if name != "." && name != ".." {
            if let Ok((old_ino, _old_ft)) = self.find_dir_entry(dir_ino, name) {
                if old_ino != target_ino {
                    // Different inode — delete the old entry and free its resources
                    self.delete_entry(dir_ino, name)?;
                } else {
                    // Same inode — just remove the directory entry (re-added below)
                    let _ = self.remove_dir_entry(dir_ino, name);
                }
            }
        }

        let name_bytes = name.as_bytes();
        let name_len = name_bytes.len();
        // Minimum entry size: 8 (header) + name_len, rounded to 4
        let needed = ((8 + name_len) + 3) & !3;

        // Find the directory's data blocks via its extent
        let (dir_blocks, dir_size) = self.read_inode_extents(dir_ino)?;

        // Scan existing directory blocks for space
        for &(phys_block, block_count) in &dir_blocks {
            for b in 0..block_count as u64 {
                let block_offset = (phys_block + b) as usize * self.block_size as usize;
                let block_end = block_offset + self.block_size as usize;

                let mut offset = block_offset;
                while offset < block_end {
                    if offset + 8 > block_end {
                        break;
                    }
                    let entry_ino = le_u32(&self.data, offset);
                    let rec_len = le_u16(&self.data, offset + 4) as usize;
                    let entry_name_len = self.data[offset + 6] as usize;

                    if rec_len == 0 {
                        break;
                    }

                    // Calculate actual size of this entry
                    let actual_size = if entry_ino == 0 {
                        // Deleted entry: entire rec_len is available
                        0
                    } else {
                        ((8 + entry_name_len) + 3) & !3
                    };

                    let slack = rec_len - actual_size;

                    if slack >= needed {
                        // Split this entry
                        if actual_size > 0 {
                            // Shrink existing entry
                            write_u16(&mut self.data, offset + 4, actual_size as u16);
                        }

                        // Write new entry in the slack space
                        let new_off = offset + actual_size;
                        let new_rec_len = rec_len - actual_size;

                        write_u32(&mut self.data, new_off, target_ino);
                        write_u16(&mut self.data, new_off + 4, new_rec_len as u16);
                        self.data[new_off + 6] = name_len as u8;
                        self.data[new_off + 7] = file_type;
                        self.data[new_off + 8..new_off + 8 + name_len]
                            .copy_from_slice(name_bytes);
                        // Zero padding after name
                        let pad_start = new_off + 8 + name_len;
                        let pad_end = new_off + needed;
                        for b in &mut self.data[pad_start..pad_end] {
                            *b = 0;
                        }

                        return Ok(());
                    }

                    offset += rec_len;
                }
            }
        }

        // No space in existing blocks — allocate a new block
        let new_block = self.allocate_blocks(1)?;
        let block_offset = new_block as usize * self.block_size as usize;
        let bs = self.block_size as usize;

        // Zero the entire block first (allocated blocks may contain old data)
        for b in &mut self.data[block_offset..block_offset + bs] {
            *b = 0;
        }

        // Write entry taking up the entire block
        write_u32(&mut self.data, block_offset, target_ino);
        write_u16(&mut self.data, block_offset + 4, self.block_size as u16);
        self.data[block_offset + 6] = name_len as u8;
        self.data[block_offset + 7] = file_type;
        self.data[block_offset + 8..block_offset + 8 + name_len].copy_from_slice(name_bytes);

        // Update directory inode to add this new extent
        self.add_extent_to_inode(dir_ino, new_block, 1, dir_size)?;

        // Update directory size
        let inode_off = self.inode_offset(dir_ino)?;
        let new_size = dir_size + self.block_size as u64;
        write_u32(&mut self.data, inode_off + 0x04, new_size as u32);
        write_u32(&mut self.data, inode_off + 0x6C, (new_size >> 32) as u32);

        // Update i_blocks
        let current_blocks = le_u32(&self.data, inode_off + 0x1C);
        let added_sectors = self.block_size / 512;
        write_u32(&mut self.data, inode_off + 0x1C, current_blocks + added_sectors);

        Ok(())
    }

    /// Find a directory entry by name. Returns (inode, file_type).
    fn find_dir_entry(&self, dir_ino: u32, name: &str) -> FsResult<(u32, u8)> {
        let (dir_blocks, _) = self.read_inode_extents(dir_ino)?;

        for &(phys_block, block_count) in &dir_blocks {
            for b in 0..block_count as u64 {
                let block_offset = (phys_block + b) as usize * self.block_size as usize;
                let block_end = block_offset + self.block_size as usize;

                let mut offset = block_offset;
                while offset < block_end {
                    if offset + 8 > block_end {
                        break;
                    }
                    let entry_ino = le_u32(&self.data, offset);
                    let rec_len = le_u16(&self.data, offset + 4) as usize;
                    let entry_name_len = self.data[offset + 6] as usize;
                    let entry_file_type = self.data[offset + 7];

                    if rec_len == 0 {
                        break;
                    }

                    if entry_ino != 0 && entry_name_len == name.len() {
                        let entry_name =
                            &self.data[offset + 8..offset + 8 + entry_name_len];
                        if entry_name == name.as_bytes() {
                            return Ok((entry_ino, entry_file_type));
                        }
                    }

                    offset += rec_len;
                }
            }
        }

        Err(FsError::InvalidFormat(format!(
            "Directory entry '{}' not found",
            name
        )))
    }

    /// Rename a directory entry (change its name in the parent directory).
    ///
    /// The simplest correct approach: remove the old entry and add a new one
    /// with the same inode and file type.
    pub fn rename_entry(&mut self, parent_ino: u32, old_name: &str, new_name: &str) -> FsResult<()> {
        // Find the old entry to get its inode and file type
        let (ino, file_type) = self.find_dir_entry(parent_ino, old_name)?;

        // Remove old directory entry
        self.remove_dir_entry(parent_ino, old_name)?;

        // Add new directory entry with the same inode and file type
        self.add_dir_entry(parent_ino, new_name, ino, file_type)?;

        Ok(())
    }

    /// Remove a directory entry by name (sets inode to 0, merges with previous entry).
    pub fn remove_dir_entry(&mut self, dir_ino: u32, name: &str) -> FsResult<()> {
        let (dir_blocks, _) = self.read_inode_extents(dir_ino)?;

        for &(phys_block, block_count) in &dir_blocks {
            for b in 0..block_count as u64 {
                let block_offset = (phys_block + b) as usize * self.block_size as usize;
                let block_end = block_offset + self.block_size as usize;

                let mut offset = block_offset;
                let mut prev_offset: Option<usize> = None;

                while offset < block_end {
                    if offset + 8 > block_end {
                        break;
                    }
                    let entry_ino = le_u32(&self.data, offset);
                    let rec_len = le_u16(&self.data, offset + 4) as usize;
                    let entry_name_len = self.data[offset + 6] as usize;

                    if rec_len == 0 {
                        break;
                    }

                    if entry_ino != 0 && entry_name_len == name.len() {
                        let entry_name =
                            &self.data[offset + 8..offset + 8 + entry_name_len];
                        if entry_name == name.as_bytes() {
                            if let Some(prev) = prev_offset {
                                // Merge with previous entry
                                let prev_rec_len = le_u16(&self.data, prev + 4) as usize;
                                write_u16(
                                    &mut self.data,
                                    prev + 4,
                                    (prev_rec_len + rec_len) as u16,
                                );
                            } else {
                                // First entry in block — just zero the inode
                                write_u32(&mut self.data, offset, 0);
                            }
                            return Ok(());
                        }
                    }

                    prev_offset = Some(offset);
                    offset += rec_len;
                }
            }
        }

        Err(FsError::InvalidFormat(format!(
            "Directory entry '{}' not found for removal",
            name
        )))
    }

    /// Read the extents from an inode. Returns Vec<(physical_block, block_count)> and file size.
    fn read_inode_extents(&self, ino: u32) -> FsResult<(Vec<(u64, u16)>, u64)> {
        let inode_off = self.inode_offset(ino)?;
        let size_lo = le_u32(&self.data, inode_off + 0x04) as u64;
        let size_hi = le_u32(&self.data, inode_off + 0x6C) as u64;
        let size = (size_hi << 32) | size_lo;
        let flags = le_u32(&self.data, inode_off + 0x20);

        if flags & EXT4_EXTENTS_FL == 0 {
            // No extents (e.g., inline symlink or empty file)
            return Ok((Vec::new(), size));
        }

        let block_data = &self.data[inode_off + 0x28..inode_off + 0x28 + 60];
        let magic = le_u16(block_data, 0);
        if magic != EXTENT_MAGIC {
            return Err(FsError::InvalidMagic {
                expected: EXTENT_MAGIC as u32,
                found: magic as u32,
            });
        }

        let entries = le_u16(block_data, 2);
        let depth = le_u16(block_data, 6);

        let mut extents = Vec::new();

        if depth == 0 {
            for i in 0..entries as usize {
                let off = 12 + i * 12;
                if off + 12 > 60 {
                    break;
                }
                let len = le_u16(block_data, off + 4);
                let start_hi = le_u16(block_data, off + 6) as u64;
                let start_lo = le_u32(block_data, off + 8) as u64;
                let phys = (start_hi << 32) | start_lo;
                let actual_len = if len > 32768 { len - 32768 } else { len };
                extents.push((phys, actual_len));
            }
        } else {
            // Multi-level extent tree — follow index entries
            self.read_extent_tree_recursive(block_data, depth, &mut extents)?;
        }

        Ok((extents, size))
    }

    /// Recursively read extent tree nodes.
    fn read_extent_tree_recursive(
        &self,
        node_data: &[u8],
        depth: u16,
        extents: &mut Vec<(u64, u16)>,
    ) -> FsResult<()> {
        let entries = le_u16(node_data, 2);

        if depth == 0 {
            // Leaf
            for i in 0..entries as usize {
                let off = 12 + i * 12;
                if off + 12 > node_data.len() {
                    break;
                }
                let len = le_u16(node_data, off + 4);
                let start_hi = le_u16(node_data, off + 6) as u64;
                let start_lo = le_u32(node_data, off + 8) as u64;
                let phys = (start_hi << 32) | start_lo;
                let actual_len = if len > 32768 { len - 32768 } else { len };
                extents.push((phys, actual_len));
            }
        } else {
            // Index node
            for i in 0..entries as usize {
                let off = 12 + i * 12;
                if off + 12 > node_data.len() {
                    break;
                }
                let child_lo = le_u32(node_data, off + 4) as u64;
                let child_hi = le_u16(node_data, off + 8) as u64;
                let child_block = (child_hi << 32) | child_lo;

                let child_offset = child_block as usize * self.block_size as usize;
                if child_offset + self.block_size as usize > self.data.len() {
                    return Err(FsError::OutOfBounds {
                        offset: child_offset as u64,
                        size: self.data.len() as u64,
                    });
                }

                let child_data =
                    &self.data[child_offset..child_offset + self.block_size as usize];
                self.read_extent_tree_recursive(child_data, depth - 1, extents)?;
            }
        }

        Ok(())
    }

    /// Add an extent to an inode's extent tree.
    /// Supports inline extents (depth=0, up to 4 entries) and automatically
    /// promotes to a depth-1 tree when the inline area is full.
    fn add_extent_to_inode(
        &mut self,
        ino: u32,
        phys_block: u64,
        num_blocks: u16,
        current_size: u64,
    ) -> FsResult<()> {
        let inode_off = self.inode_offset(ino)?;
        let flags = le_u32(&self.data, inode_off + 0x20);

        let logical_block = (current_size / self.block_size as u64) as u32;

        if flags & EXT4_EXTENTS_FL == 0 {
            // First extent — initialize extent header
            write_u32(&mut self.data, inode_off + 0x20, flags | EXT4_EXTENTS_FL);

            write_u16(&mut self.data, inode_off + 0x28, EXTENT_MAGIC);
            write_u16(&mut self.data, inode_off + 0x2A, 1);  // entries
            write_u16(&mut self.data, inode_off + 0x2C, 4);  // max
            write_u16(&mut self.data, inode_off + 0x2E, 0);  // depth
            write_u32(&mut self.data, inode_off + 0x30, 0);  // generation

            let ee_off = inode_off + 0x28 + 12;
            write_u32(&mut self.data, ee_off, logical_block);
            write_u16(&mut self.data, ee_off + 4, num_blocks);
            write_u16(&mut self.data, ee_off + 6, (phys_block >> 32) as u16);
            write_u32(&mut self.data, ee_off + 8, phys_block as u32);

            return Ok(());
        }

        let depth = le_u16(&self.data, inode_off + 0x28 + 6);

        if depth == 0 {
            // Inline leaf extents (max 4 entries in the inode i_block area)
            let entries = le_u16(&self.data, inode_off + 0x2A);
            let max_entries = le_u16(&self.data, inode_off + 0x2C);

            // Try to merge with the last extent
            if entries > 0 {
                let last_off = inode_off + 0x28 + 12 + (entries as usize - 1) * 12;
                let last_logical = le_u32(&self.data, last_off);
                let last_len = le_u16(&self.data, last_off + 4);
                let last_hi = le_u16(&self.data, last_off + 6) as u64;
                let last_lo = le_u32(&self.data, last_off + 8) as u64;
                let last_phys = (last_hi << 32) | last_lo;

                if last_logical + last_len as u32 == logical_block
                    && last_phys + last_len as u64 == phys_block
                    && last_len as u32 + num_blocks as u32 <= 32768
                {
                    write_u16(&mut self.data, last_off + 4, last_len + num_blocks);
                    return Ok(());
                }
            }

            if entries < max_entries {
                // Room for another inline entry
                let new_off = inode_off + 0x28 + 12 + entries as usize * 12;
                write_u32(&mut self.data, new_off, logical_block);
                write_u16(&mut self.data, new_off + 4, num_blocks);
                write_u16(&mut self.data, new_off + 6, (phys_block >> 32) as u16);
                write_u32(&mut self.data, new_off + 8, phys_block as u32);
                write_u16(&mut self.data, inode_off + 0x2A, entries + 1);
                return Ok(());
            }

            // ── Promote to depth-1 tree ──
            // Allocate a block for the leaf node, copy existing inline extents
            // into it, add the new extent, then replace inline area with a
            // single index entry pointing to the leaf block.

            let leaf_block = self.allocate_blocks(1)?;
            let leaf_off = leaf_block as usize * self.block_size as usize;
            let max_leaf_entries = ((self.block_size as usize - 12) / 12) as u16; // 340 for 4096

            // Write leaf extent header
            write_u16(&mut self.data, leaf_off + 0, EXTENT_MAGIC);
            write_u16(&mut self.data, leaf_off + 2, entries + 1); // existing + new
            write_u16(&mut self.data, leaf_off + 4, max_leaf_entries);
            write_u16(&mut self.data, leaf_off + 6, 0); // depth=0 (leaf)
            write_u32(&mut self.data, leaf_off + 8, 0); // generation

            // Copy existing inline extent entries into the leaf
            for i in 0..entries as usize {
                let src = inode_off + 0x28 + 12 + i * 12;
                let dst = leaf_off + 12 + i * 12;
                // Copy 12 bytes per extent entry
                let bytes: [u8; 12] = self.data[src..src + 12].try_into().unwrap();
                self.data[dst..dst + 12].copy_from_slice(&bytes);
            }

            // Append the new extent entry
            let new_ext_off = leaf_off + 12 + entries as usize * 12;
            write_u32(&mut self.data, new_ext_off, logical_block);
            write_u16(&mut self.data, new_ext_off + 4, num_blocks);
            write_u16(&mut self.data, new_ext_off + 6, (phys_block >> 32) as u16);
            write_u32(&mut self.data, new_ext_off + 8, phys_block as u32);

            // Get the first logical block from the first inline extent for the
            // index entry's logical block field.
            let first_logical = le_u32(&self.data, inode_off + 0x28 + 12);

            // Rewrite the inline area as a depth-1 index header with 1 index entry
            write_u16(&mut self.data, inode_off + 0x28, EXTENT_MAGIC);
            write_u16(&mut self.data, inode_off + 0x2A, 1);  // 1 index entry
            write_u16(&mut self.data, inode_off + 0x2C, 4);  // max (still 4 index entries)
            write_u16(&mut self.data, inode_off + 0x2E, 1);  // depth=1
            write_u32(&mut self.data, inode_off + 0x30, 0);  // generation

            // Write index entry: [logical_block(4)] [leaf_lo(4)] [leaf_hi(2)] [unused(2)]
            let idx_off = inode_off + 0x28 + 12;
            write_u32(&mut self.data, idx_off, first_logical);
            write_u32(&mut self.data, idx_off + 4, leaf_block as u32);
            write_u16(&mut self.data, idx_off + 8, (leaf_block >> 32) as u16);
            write_u16(&mut self.data, idx_off + 10, 0); // unused

            // Update i_blocks to account for the new extent tree block
            let current_blocks = le_u32(&self.data, inode_off + 0x1C);
            let added_sectors = self.block_size / 512;
            write_u32(&mut self.data, inode_off + 0x1C, current_blocks + added_sectors);

            return Ok(());
        }

        // ── depth >= 1: find the last leaf node and try to add there ──
        self.add_extent_to_tree(inode_off, logical_block, phys_block, num_blocks)
    }

    /// Add an extent to a depth>=1 extent tree.
    /// Finds the last leaf block and either merges or appends. If the last
    /// leaf is full, allocates a new leaf and adds an index entry.
    fn add_extent_to_tree(
        &mut self,
        inode_off: usize,
        logical_block: u32,
        phys_block: u64,
        num_blocks: u16,
    ) -> FsResult<()> {
        let depth = le_u16(&self.data, inode_off + 0x28 + 6);
        assert!(depth >= 1, "add_extent_to_tree called with depth 0");

        // Walk the tree to find the rightmost leaf block.
        // For depth=1 this is straightforward: the last index entry
        // points to the leaf.
        let root_entries = le_u16(&self.data, inode_off + 0x2A);

        // Find the last index entry at the root level
        let last_idx_off = inode_off + 0x28 + 12 + (root_entries as usize - 1) * 12;
        let leaf_block_lo = le_u32(&self.data, last_idx_off + 4) as u64;
        let leaf_block_hi = le_u16(&self.data, last_idx_off + 8) as u64;
        let leaf_block = (leaf_block_hi << 32) | leaf_block_lo;
        let leaf_off = leaf_block as usize * self.block_size as usize;

        let leaf_entries = le_u16(&self.data, leaf_off + 2);
        let leaf_max = le_u16(&self.data, leaf_off + 4);

        // Try to merge with the last extent in the leaf
        if leaf_entries > 0 {
            let last_ext_off = leaf_off + 12 + (leaf_entries as usize - 1) * 12;
            let last_logical = le_u32(&self.data, last_ext_off);
            let last_len = le_u16(&self.data, last_ext_off + 4);
            let last_hi = le_u16(&self.data, last_ext_off + 6) as u64;
            let last_lo = le_u32(&self.data, last_ext_off + 8) as u64;
            let last_phys = (last_hi << 32) | last_lo;

            if last_logical + last_len as u32 == logical_block
                && last_phys + last_len as u64 == phys_block
                && last_len as u32 + num_blocks as u32 <= 32768
            {
                write_u16(&mut self.data, last_ext_off + 4, last_len + num_blocks);
                return Ok(());
            }
        }

        if leaf_entries < leaf_max {
            // Append to this leaf
            let new_off = leaf_off + 12 + leaf_entries as usize * 12;
            write_u32(&mut self.data, new_off, logical_block);
            write_u16(&mut self.data, new_off + 4, num_blocks);
            write_u16(&mut self.data, new_off + 6, (phys_block >> 32) as u16);
            write_u32(&mut self.data, new_off + 8, phys_block as u32);
            write_u16(&mut self.data, leaf_off + 2, leaf_entries + 1);
            return Ok(());
        }

        // Leaf is full — allocate a new leaf block and add index entry
        let root_max = le_u16(&self.data, inode_off + 0x2C);
        if root_entries >= root_max {
            return Err(FsError::InvalidFormat(
                "Extent tree index full — depth-2+ trees not yet supported for writes".into(),
            ));
        }

        let new_leaf_block = self.allocate_blocks(1)?;
        let new_leaf_off = new_leaf_block as usize * self.block_size as usize;
        let max_leaf_entries = ((self.block_size as usize - 12) / 12) as u16;

        // Write new leaf header
        write_u16(&mut self.data, new_leaf_off + 0, EXTENT_MAGIC);
        write_u16(&mut self.data, new_leaf_off + 2, 1); // 1 entry
        write_u16(&mut self.data, new_leaf_off + 4, max_leaf_entries);
        write_u16(&mut self.data, new_leaf_off + 6, 0); // depth=0
        write_u32(&mut self.data, new_leaf_off + 8, 0);

        // Write extent entry in new leaf
        let ext_off = new_leaf_off + 12;
        write_u32(&mut self.data, ext_off, logical_block);
        write_u16(&mut self.data, ext_off + 4, num_blocks);
        write_u16(&mut self.data, ext_off + 6, (phys_block >> 32) as u16);
        write_u32(&mut self.data, ext_off + 8, phys_block as u32);

        // Add index entry at root level
        let new_idx_off = inode_off + 0x28 + 12 + root_entries as usize * 12;
        write_u32(&mut self.data, new_idx_off, logical_block);
        write_u32(&mut self.data, new_idx_off + 4, new_leaf_block as u32);
        write_u16(&mut self.data, new_idx_off + 8, (new_leaf_block >> 32) as u16);
        write_u16(&mut self.data, new_idx_off + 10, 0);

        // Increment root entry count
        write_u16(&mut self.data, inode_off + 0x2A, root_entries + 1);

        // Update i_blocks for the new tree block
        let current_blocks = le_u32(&self.data, inode_off + 0x1C);
        let added_sectors = self.block_size / 512;
        write_u32(&mut self.data, inode_off + 0x1C, current_blocks + added_sectors);

        Ok(())
    }

    /// Add an extent at a specific logical block offset. Used by chunked
    /// file allocation where the logical position is tracked externally.
    fn add_extent_to_inode_at(
        &mut self,
        ino: u32,
        phys_block: u64,
        num_blocks: u16,
        logical_block: u32,
    ) -> FsResult<()> {
        let inode_off = self.inode_offset(ino)?;
        let depth = le_u16(&self.data, inode_off + 0x28 + 6);

        if depth == 0 {
            let entries = le_u16(&self.data, inode_off + 0x2A);
            let max_entries = le_u16(&self.data, inode_off + 0x2C);

            // Try merge
            if entries > 0 {
                let last_off = inode_off + 0x28 + 12 + (entries as usize - 1) * 12;
                let last_logical = le_u32(&self.data, last_off);
                let last_len = le_u16(&self.data, last_off + 4);
                let last_hi = le_u16(&self.data, last_off + 6) as u64;
                let last_lo = le_u32(&self.data, last_off + 8) as u64;
                let last_phys = (last_hi << 32) | last_lo;

                if last_logical + last_len as u32 == logical_block
                    && last_phys + last_len as u64 == phys_block
                    && last_len as u32 + num_blocks as u32 <= 32768
                {
                    write_u16(&mut self.data, last_off + 4, last_len + num_blocks);
                    return Ok(());
                }
            }

            if entries < max_entries {
                let new_off = inode_off + 0x28 + 12 + entries as usize * 12;
                write_u32(&mut self.data, new_off, logical_block);
                write_u16(&mut self.data, new_off + 4, num_blocks);
                write_u16(&mut self.data, new_off + 6, (phys_block >> 32) as u16);
                write_u32(&mut self.data, new_off + 8, phys_block as u32);
                write_u16(&mut self.data, inode_off + 0x2A, entries + 1);
                return Ok(());
            }

            // Promote to depth-1 (same logic as add_extent_to_inode)
            let leaf_block = self.allocate_blocks(1)?;
            let leaf_off = leaf_block as usize * self.block_size as usize;
            let max_leaf_entries = ((self.block_size as usize - 12) / 12) as u16;

            write_u16(&mut self.data, leaf_off + 0, EXTENT_MAGIC);
            write_u16(&mut self.data, leaf_off + 2, entries + 1);
            write_u16(&mut self.data, leaf_off + 4, max_leaf_entries);
            write_u16(&mut self.data, leaf_off + 6, 0);
            write_u32(&mut self.data, leaf_off + 8, 0);

            for i in 0..entries as usize {
                let src = inode_off + 0x28 + 12 + i * 12;
                let dst = leaf_off + 12 + i * 12;
                let bytes: [u8; 12] = self.data[src..src + 12].try_into().unwrap();
                self.data[dst..dst + 12].copy_from_slice(&bytes);
            }

            let new_ext_off = leaf_off + 12 + entries as usize * 12;
            write_u32(&mut self.data, new_ext_off, logical_block);
            write_u16(&mut self.data, new_ext_off + 4, num_blocks);
            write_u16(&mut self.data, new_ext_off + 6, (phys_block >> 32) as u16);
            write_u32(&mut self.data, new_ext_off + 8, phys_block as u32);

            let first_logical = le_u32(&self.data, inode_off + 0x28 + 12);

            write_u16(&mut self.data, inode_off + 0x28, EXTENT_MAGIC);
            write_u16(&mut self.data, inode_off + 0x2A, 1);
            write_u16(&mut self.data, inode_off + 0x2C, 4);
            write_u16(&mut self.data, inode_off + 0x2E, 1);
            write_u32(&mut self.data, inode_off + 0x30, 0);

            let idx_off = inode_off + 0x28 + 12;
            write_u32(&mut self.data, idx_off, first_logical);
            write_u32(&mut self.data, idx_off + 4, leaf_block as u32);
            write_u16(&mut self.data, idx_off + 8, (leaf_block >> 32) as u16);
            write_u16(&mut self.data, idx_off + 10, 0);

            let current_blocks = le_u32(&self.data, inode_off + 0x1C);
            let added_sectors = self.block_size / 512;
            write_u32(&mut self.data, inode_off + 0x1C, current_blocks + added_sectors);

            return Ok(());
        }

        // depth >= 1
        self.add_extent_to_tree(inode_off, logical_block, phys_block, num_blocks)
    }

    /// Calculate the byte offset of an inode in the image.
    fn inode_offset(&self, ino: u32) -> FsResult<usize> {
        if ino == 0 {
            return Err(FsError::InodeNotFound(0));
        }
        let g = ((ino - 1) / self.inodes_per_group) as usize;
        let index = ((ino - 1) % self.inodes_per_group) as usize;

        let gd_off = self.gdt_offset as usize + g * self.desc_size as usize;
        let inode_table = self.read_gd_inode_table(gd_off);

        Ok(inode_table as usize * self.block_size as usize + index * self.inode_size as usize)
    }

    /// Increment link count for an inode.
    fn increment_link_count(&mut self, ino: u32) -> FsResult<()> {
        let off = self.inode_offset(ino)?;
        let links = le_u16(&self.data, off + 0x1A);
        write_u16(&mut self.data, off + 0x1A, links + 1);
        Ok(())
    }

    /// Decrement link count for an inode.
    fn decrement_link_count(&mut self, ino: u32) -> FsResult<()> {
        let off = self.inode_offset(ino)?;
        let links = le_u16(&self.data, off + 0x1A);
        if links > 0 {
            write_u16(&mut self.data, off + 0x1A, links - 1);
        }
        Ok(())
    }

    // ── Bitmap operations ────────────────────────────────────────────

    /// Set a bit in a bitmap at the given base offset.
    #[inline]
    fn set_bit(data: &mut [u8], bitmap_offset: usize, bit: u32) {
        let byte_idx = bitmap_offset + (bit / 8) as usize;
        let bit_idx = bit % 8;
        data[byte_idx] |= 1 << bit_idx;
    }

    /// Clear a bit in a bitmap.
    #[inline]
    fn clear_bit(data: &mut [u8], bitmap_offset: usize, bit: u32) {
        let byte_idx = bitmap_offset + (bit / 8) as usize;
        let bit_idx = bit % 8;
        data[byte_idx] &= !(1 << bit_idx);
    }

    /// Test a bit in a bitmap.
    #[inline]
    fn test_bit(data: &[u8], bitmap_offset: usize, bit: u32) -> bool {
        let byte_idx = bitmap_offset + (bit / 8) as usize;
        let bit_idx = bit % 8;
        data[byte_idx] & (1 << bit_idx) != 0
    }

    /// Find `n` consecutive free bits in a bitmap. Returns the index of the first bit.
    fn find_free_bits(data: &[u8], bitmap_offset: usize, total_bits: u32, n: u32) -> Option<u32> {
        let mut run_start = 0u32;
        let mut run_len = 0u32;

        for bit in 0..total_bits {
            if Self::test_bit(data, bitmap_offset, bit) {
                // Bit is used, reset run
                run_start = bit + 1;
                run_len = 0;
            } else {
                run_len += 1;
                if run_len >= n {
                    return Some(run_start);
                }
            }
        }
        None
    }

    // ── Group descriptor field readers/writers ───────────────────────

    fn read_gd_block_bitmap(&self, gd_off: usize) -> u64 {
        let lo = le_u32(&self.data, gd_off + 0x00) as u64;
        let hi = le_u32(&self.data, gd_off + 0x20) as u64;
        (hi << 32) | lo
    }

    fn read_gd_inode_bitmap(&self, gd_off: usize) -> u64 {
        let lo = le_u32(&self.data, gd_off + 0x04) as u64;
        let hi = le_u32(&self.data, gd_off + 0x24) as u64;
        (hi << 32) | lo
    }

    fn read_gd_inode_table(&self, gd_off: usize) -> u64 {
        let lo = le_u32(&self.data, gd_off + 0x08) as u64;
        let hi = le_u32(&self.data, gd_off + 0x28) as u64;
        (hi << 32) | lo
    }

    fn read_gd_free_blocks(&self, gd_off: usize) -> u32 {
        let lo = le_u16(&self.data, gd_off + 0x0C) as u32;
        let hi = le_u16(&self.data, gd_off + 0x2C) as u32;
        (hi << 16) | lo
    }

    fn write_gd_free_blocks(&mut self, gd_off: usize, val: u32) {
        write_u16(&mut self.data, gd_off + 0x0C, val as u16);
        write_u16(&mut self.data, gd_off + 0x2C, (val >> 16) as u16);
    }

    fn read_gd_free_inodes(&self, gd_off: usize) -> u32 {
        let lo = le_u16(&self.data, gd_off + 0x0E) as u32;
        let hi = le_u16(&self.data, gd_off + 0x2E) as u32;
        (hi << 16) | lo
    }

    fn write_gd_free_inodes(&mut self, gd_off: usize, val: u32) {
        write_u16(&mut self.data, gd_off + 0x0E, val as u16);
        write_u16(&mut self.data, gd_off + 0x2E, (val >> 16) as u16);
    }

    fn read_gd_used_dirs(&self, gd_off: usize) -> u32 {
        let lo = le_u16(&self.data, gd_off + 0x10) as u32;
        let hi = le_u16(&self.data, gd_off + 0x30) as u32;
        (hi << 16) | lo
    }

    fn write_gd_used_dirs(&mut self, gd_off: usize, val: u32) {
        write_u16(&mut self.data, gd_off + 0x10, val as u16);
        write_u16(&mut self.data, gd_off + 0x30, (val >> 16) as u16);
    }

    /// Update superblock free block/inode counts by summing all group descriptors.
    fn update_superblock_counts(&mut self) {
        let mut total_free_blocks: u64 = 0;
        let mut total_free_inodes: u32 = 0;

        for g in 0..self.num_groups {
            let gd_off = self.gdt_offset as usize + g as usize * self.desc_size as usize;
            let group_start = g as u64 * self.blocks_per_group as u64;

            // Count free blocks by scanning the actual block bitmap
            let bb_block = self.read_gd_block_bitmap(gd_off);
            let bb_offset = bb_block as usize * self.block_size as usize;
            let blocks_in_group = if g == self.num_groups - 1 {
                (self.total_blocks - group_start) as u32
            } else {
                self.blocks_per_group
            };

            let mut group_free_blocks: u32 = 0;
            for bit in 0..blocks_in_group {
                if !Self::test_bit(&self.data, bb_offset, bit) {
                    group_free_blocks += 1;
                }
            }

            // Count free inodes by scanning the actual inode bitmap
            let ib_block = self.read_gd_inode_bitmap(gd_off);
            let ib_offset = ib_block as usize * self.block_size as usize;

            let mut group_free_inodes: u32 = 0;
            for bit in 0..self.inodes_per_group {
                if !Self::test_bit(&self.data, ib_offset, bit) {
                    group_free_inodes += 1;
                }
            }

            // Update the per-group descriptor with accurate counts
            self.write_gd_free_blocks(gd_off, group_free_blocks);
            self.write_gd_free_inodes(gd_off, group_free_inodes);

            total_free_blocks += group_free_blocks as u64;
            total_free_inodes += group_free_inodes;
        }

        // Update superblock totals
        let sb_off = SUPERBLOCK_OFFSET as usize;
        write_u32(&mut self.data, sb_off + 0x0C, total_free_blocks as u32);
        write_u32(&mut self.data, sb_off + 0x158, (total_free_blocks >> 32) as u32);
        write_u32(&mut self.data, sb_off + 0x10, total_free_inodes);
    }
}

// ══════════════════════════════════════════════════════════════════════
// Tests
// ══════════════════════════════════════════════════════════════════════

/// Splits a full xattr name into the ext4 name index and the stored suffix.
fn xattr_name_index(name: &str) -> FsResult<(u8, &[u8])> {
    let table: [(&str, u8); 6] = [
        ("system.posix_acl_access", 2),
        ("system.posix_acl_default", 3),
        ("security.", XATTR_INDEX_SECURITY),
        ("trusted.", XATTR_INDEX_TRUSTED),
        ("user.", XATTR_INDEX_USER),
        ("system.", 7),
    ];
    for (prefix, index) in table {
        if let Some(rest) = name.strip_prefix(prefix) {
            if (index == 2 || index == 3) && !rest.is_empty() {
                continue; // e.g. "system.posix_acl_accessX" belongs to "system."
            }
            if rest.len() > 255 {
                return Err(FsError::InvalidFormat(format!("xattr name too long: {name}")));
            }
            return Ok((index, rest.as_bytes()));
        }
    }
    Err(FsError::UnsupportedFeature(format!("xattr namespace of '{name}'")))
}

/// Writes xattr entries at `buf[entries_at..]` and their values at the end of
/// `buf[..end]`. Value offsets are relative to `entries_at` for the inode body and to
/// the block start for an xattr block. Returns the block hash (ext4_xattr_rehash).
fn write_xattr_entries(buf: &mut [u8], entries_at: usize, end: usize, entries: &[(u8, &[u8], &[u8])], in_block: bool) -> u32 {
    let mut pos = entries_at;
    let mut value_end = end;
    let mut block_hash = 0u32;
    for (index, name, value) in entries {
        let padded = (value.len() + 3) & !3;
        value_end -= padded;
        buf[value_end..value_end + value.len()].copy_from_slice(value);
        let offs = if in_block { value_end } else { value_end - entries_at };
        let mut hash = 0u32;
        for &c in *name {
            hash = (hash << 5) ^ (hash >> 27) ^ (c as i8 as i32 as u32);
        }
        for w in buf[value_end..value_end + padded].chunks(4) {
            hash = (hash << 16) ^ (hash >> 16) ^ u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        buf[pos] = name.len() as u8;
        buf[pos + 1] = *index;
        buf[pos + 2..pos + 4].copy_from_slice(&(offs as u16).to_le_bytes());
        buf[pos + 4..pos + 8].fill(0); // e_value_inum
        buf[pos + 8..pos + 12].copy_from_slice(&(value.len() as u32).to_le_bytes());
        buf[pos + 12..pos + 16].copy_from_slice(&(if in_block { hash } else { 0 }).to_le_bytes());
        buf[pos + 16..pos + 16 + name.len()].copy_from_slice(name);
        pos += (16 + name.len() + 3) & !3;
        block_hash = (block_hash << 16) ^ (block_hash >> 16) ^ hash;
    }
    block_hash
}

/// The blocks of `chunks` not covered by `runs`, as (first block, count) ranges.
fn zero_ranges(chunks: &[(u64, u32)], runs: &[(u32, u64, u32)]) -> Vec<(u64, u32)> {
    let mut out = Vec::new();
    for &(b, n) in chunks {
        let end = b + n as u64;
        let mut cur = b;
        let mut inside: Vec<(u64, u64)> =
            runs.iter().map(|r| (r.1, r.1 + r.2 as u64)).filter(|r| r.0 >= b && r.1 <= end).collect();
        inside.sort();
        for (s, e) in inside {
            if s > cur {
                out.push((cur, (s - cur) as u32));
            }
            cur = e;
        }
        if cur < end {
            out.push((cur, (end - cur) as u32));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ext4::superblock::Superblock;
    use crate::ext4::group::read_group_descs;
    use crate::ext4::inode::Inode;
    use crate::ext4::dir::parse_dir_entries;
    use crate::ext4::extent::read_file_data;
    use crate::ext4::xattr::{read_xattrs, get_selinux_context};

    // ── Test 1: Create empty image and verify superblock ──

    #[test]
    fn test_create_empty_image() {
        let size = 4 * 1024 * 1024; // 4 MiB
        let creator = Ext4Creator::new(size).unwrap();
        let data = creator.data();

        // Parse superblock with the existing reader
        let sb = Superblock::parse(data).unwrap();
        assert_eq!(sb.block_size, 4096);
        assert_eq!(sb.inode_size, 256);
        assert_eq!(sb.blocks_per_group, 32768);
        assert_eq!(sb.inodes_per_group, 8192);
        assert_eq!(sb.first_ino, 11);
        assert!(sb.has_incompat(INCOMPAT_EXTENTS));
        assert!(sb.has_incompat(INCOMPAT_FILETYPE));
        assert!(sb.has_incompat(INCOMPAT_64BIT));
        assert!(!sb.has_compat(COMPAT_HAS_JOURNAL));
        assert_eq!(sb.desc_size, 64);

        // Total blocks = 4MiB / 4KiB = 1024
        assert_eq!(sb.blocks_count, 1024);

        // Verify root inode exists
        let groups = read_group_descs(data, &sb).unwrap();
        let root = Inode::parse(data, ROOT_INODE, &sb, &groups).unwrap();
        assert!(root.is_dir());
        assert_eq!(root.perm_octal(), "0755");
        assert_eq!(root.uid, 0);
        assert_eq!(root.gid, 0);
        assert_eq!(root.links_count, 2); // . and ..
    }

    #[test]
    fn test_create_with_volume_name() {
        let size = 4 * 1024 * 1024;
        let uuid = [1u8; 16];
        let creator = Ext4Creator::new_with_params(size, Some("system"), Some(uuid), None).unwrap();
        let sb = Superblock::parse(creator.data()).unwrap();
        assert_eq!(sb.volume_name, "system");
        assert_eq!(sb.uuid, [1u8; 16]);
    }

    // ── Test 2: Block allocation and bitmap verification ──

    #[test]
    fn test_allocate_blocks() {
        let size = 4 * 1024 * 1024;
        let mut creator = Ext4Creator::new(size).unwrap();

        let block1 = creator.allocate_blocks(1).unwrap();
        let block2 = creator.allocate_blocks(1).unwrap();

        // Blocks should be different
        assert_ne!(block1, block2);

        // Both should be within the image
        assert!(block1 < creator.total_blocks);
        assert!(block2 < creator.total_blocks);

        // Verify bits are set in bitmap
        let gd_off = creator.gdt_offset as usize;
        let bb_block = creator.read_gd_block_bitmap(gd_off);
        let bb_offset = bb_block as usize * BLOCK_SIZE as usize;

        assert!(Ext4Creator::test_bit(creator.data(), bb_offset, block1 as u32));
        assert!(Ext4Creator::test_bit(creator.data(), bb_offset, block2 as u32));
    }

    #[test]
    fn test_allocate_contiguous_blocks() {
        let size = 4 * 1024 * 1024;
        let mut creator = Ext4Creator::new(size).unwrap();

        let first = creator.allocate_blocks(5).unwrap();

        // Verify 5 consecutive bits are set
        let gd_off = creator.gdt_offset as usize;
        let bb_block = creator.read_gd_block_bitmap(gd_off);
        let bb_offset = bb_block as usize * BLOCK_SIZE as usize;

        for i in 0..5 {
            assert!(
                Ext4Creator::test_bit(creator.data(), bb_offset, (first + i) as u32),
                "Block {} should be allocated",
                first + i
            );
        }
    }

    #[test]
    fn test_free_blocks() {
        let size = 4 * 1024 * 1024;
        let mut creator = Ext4Creator::new(size).unwrap();

        let block = creator.allocate_blocks(3).unwrap();
        let gd_off = creator.gdt_offset as usize;
        let free_before = creator.read_gd_free_blocks(gd_off);

        creator.free_blocks(block, 3).unwrap();
        let free_after = creator.read_gd_free_blocks(gd_off);

        assert_eq!(free_after, free_before + 3);
    }

    // ── Test 3: Inode allocation ──

    #[test]
    fn test_allocate_inode() {
        let size = 4 * 1024 * 1024;
        let mut creator = Ext4Creator::new(size).unwrap();

        let ino1 = creator.allocate_inode().unwrap();
        let ino2 = creator.allocate_inode().unwrap();

        // First non-reserved inode is 11
        assert!(ino1 >= FIRST_NON_RESERVED_INO);
        assert!(ino2 >= FIRST_NON_RESERVED_INO);
        assert_ne!(ino1, ino2);
    }

    // ── Test 4: Add file and read it back ──

    #[test]
    fn test_add_file_and_read_back() {
        let size = 4 * 1024 * 1024;
        let mut creator = Ext4Creator::new(size).unwrap();

        let content = b"Hello, ext4 world!\n";
        let ino = creator
            .add_file(ROOT_INODE, "test.txt", content, 0o644, 1000, 2000, 1700000000, None)
            .unwrap();

        let data = creator.finish();

        // Read back using the existing reader
        let sb = Superblock::parse(&data).unwrap();
        let groups = read_group_descs(&data, &sb).unwrap();

        // Verify inode
        let inode = Inode::parse(&data, ino, &sb, &groups).unwrap();
        assert!(inode.is_regular());
        assert_eq!(inode.perm_octal(), "0644");
        assert_eq!(inode.uid, 1000);
        assert_eq!(inode.gid, 2000);
        assert_eq!(inode.size, content.len() as u64);
        assert_eq!(inode.mtime, 1700000000);

        // Verify content
        let read_content = read_file_data(&data, &inode, sb.block_size).unwrap();
        assert_eq!(&read_content, content);

        // Verify directory entry
        let root = Inode::parse(&data, ROOT_INODE, &sb, &groups).unwrap();
        let root_data = read_file_data(&data, &root, sb.block_size).unwrap();
        let entries = parse_dir_entries(&root_data, sb.block_size).unwrap();

        let found = entries.iter().find(|e| e.name == "test.txt");
        assert!(found.is_some(), "test.txt not found in root directory");
        assert_eq!(found.unwrap().inode, ino);
        assert_eq!(found.unwrap().file_type, FT_REG_FILE);
    }

    #[test]
    fn zero_blocks_become_holes() {
        let mut creator = Ext4Creator::new(8 * 1024 * 1024).unwrap();
        let free_before = creator.free_blocks_count();
        // blocks: [zero][data][zero][zero][data tail]
        let mut content = vec![0u8; 4 * 4096 + 100];
        content[4096..8192].fill(7);
        content[4 * 4096..].fill(9);
        let ino = creator.add_file(ROOT_INODE, "sparse", &content, 0o644, 0, 0, 0, None).unwrap();
        let all_zero = creator.add_file(ROOT_INODE, "zeros", &vec![0u8; 3 * 4096], 0o644, 0, 0, 0, None).unwrap();
        let used = free_before - creator.free_blocks_count();
        let data = creator.finish();
        let sb = Superblock::parse(&data).unwrap();
        let groups = read_group_descs(&data, &sb).unwrap();
        let inode = Inode::parse(&data, ino, &sb, &groups).unwrap();
        assert_eq!(read_file_data(&data, &inode, sb.block_size).unwrap(), content);
        assert_eq!(inode.blocks, 2 * 8, "i_blocks counts only the 2 data blocks");
        let z = Inode::parse(&data, all_zero, &sb, &groups).unwrap();
        assert_eq!(read_file_data(&data, &z, sb.block_size).unwrap(), vec![0u8; 3 * 4096]);
        assert_eq!(z.blocks, 0);
        assert_eq!(used, 2, "only data blocks stay allocated");
    }

    #[test]
    fn test_add_empty_file() {
        let size = 4 * 1024 * 1024;
        let mut creator = Ext4Creator::new(size).unwrap();

        let ino = creator
            .add_file(ROOT_INODE, "empty", b"", 0o644, 0, 0, 0, None)
            .unwrap();

        let data = creator.finish();
        let sb = Superblock::parse(&data).unwrap();
        let groups = read_group_descs(&data, &sb).unwrap();
        let inode = Inode::parse(&data, ino, &sb, &groups).unwrap();
        assert_eq!(inode.size, 0);
    }

    #[test]
    fn test_add_file_with_selinux() {
        let size = 4 * 1024 * 1024;
        let mut creator = Ext4Creator::new(size).unwrap();

        let ino = creator
            .add_file(
                ROOT_INODE,
                "build.prop",
                b"ro.build.type=userdebug\n",
                0o644,
                0,
                0,
                0,
                Some("u:object_r:system_file:s0"),
            )
            .unwrap();

        let data = creator.finish();
        let sb = Superblock::parse(&data).unwrap();
        let groups = read_group_descs(&data, &sb).unwrap();

        let inode = Inode::parse(&data, ino, &sb, &groups).unwrap();
        let offset = Inode::raw_offset(ino, &sb, &groups).unwrap();
        let xattrs = read_xattrs(&data, &inode, &sb, offset);
        let ctx = get_selinux_context(&xattrs);
        assert_eq!(ctx, Some("u:object_r:system_file:s0".to_string()));
    }

    // ── Test 5: Create directory with children ──

    #[test]
    fn test_create_directory() {
        let size = 4 * 1024 * 1024;
        let mut creator = Ext4Creator::new(size).unwrap();

        let etc_ino = creator
            .create_dir(ROOT_INODE, "etc", 0o755, 0, 0, 0, None)
            .unwrap();

        // Add files in the directory
        creator
            .add_file(etc_ino, "hosts", b"127.0.0.1 localhost\n", 0o644, 0, 0, 0, None)
            .unwrap();
        creator
            .add_file(etc_ino, "fstab", b"/dev/sda1 / ext4 defaults 0 1\n", 0o644, 0, 0, 0, None)
            .unwrap();

        let data = creator.finish();
        let sb = Superblock::parse(&data).unwrap();
        let groups = read_group_descs(&data, &sb).unwrap();

        // Verify etc directory
        let etc_inode = Inode::parse(&data, etc_ino, &sb, &groups).unwrap();
        assert!(etc_inode.is_dir());
        assert_eq!(etc_inode.perm_octal(), "0755");

        // Verify etc has children
        let etc_data = read_file_data(&data, &etc_inode, sb.block_size).unwrap();
        let entries = parse_dir_entries(&etc_data, sb.block_size).unwrap();
        assert_eq!(entries.len(), 2); // hosts, fstab (. and .. filtered)

        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"hosts"));
        assert!(names.contains(&"fstab"));

        // Verify root has etc
        let root = Inode::parse(&data, ROOT_INODE, &sb, &groups).unwrap();
        let root_data = read_file_data(&data, &root, sb.block_size).unwrap();
        let root_entries = parse_dir_entries(&root_data, sb.block_size).unwrap();
        assert!(root_entries.iter().any(|e| e.name == "etc" && e.file_type == FT_DIR));

        // Verify parent link count incremented
        assert_eq!(root.links_count, 3); // . + .. + etc's ..
    }

    #[test]
    fn test_nested_directories() {
        let size = 4 * 1024 * 1024;
        let mut creator = Ext4Creator::new(size).unwrap();

        let d1 = creator.create_dir(ROOT_INODE, "a", 0o755, 0, 0, 0, None).unwrap();
        let d2 = creator.create_dir(d1, "b", 0o755, 0, 0, 0, None).unwrap();
        let _d3 = creator.create_dir(d2, "c", 0o755, 0, 0, 0, None).unwrap();

        creator
            .add_file(d2, "deep.txt", b"deep content", 0o644, 0, 0, 0, None)
            .unwrap();

        let data = creator.finish();
        let sb = Superblock::parse(&data).unwrap();
        let groups = read_group_descs(&data, &sb).unwrap();

        // Read b's entries
        let b_inode = Inode::parse(&data, d2, &sb, &groups).unwrap();
        let b_data = read_file_data(&data, &b_inode, sb.block_size).unwrap();
        let b_entries = parse_dir_entries(&b_data, sb.block_size).unwrap();

        let names: Vec<&str> = b_entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"c"));
        assert!(names.contains(&"deep.txt"));
    }

    // ── Test 6: Symlinks ──

    #[test]
    fn test_inline_symlink() {
        let size = 4 * 1024 * 1024;
        let mut creator = Ext4Creator::new(size).unwrap();

        let ino = creator
            .add_symlink(ROOT_INODE, "link", "target.txt", 0, 0, 0, None)
            .unwrap();

        let data = creator.finish();
        let sb = Superblock::parse(&data).unwrap();
        let groups = read_group_descs(&data, &sb).unwrap();

        let inode = Inode::parse(&data, ino, &sb, &groups).unwrap();
        assert!(inode.is_symlink());
        assert_eq!(inode.size, 10); // "target.txt" = 10 bytes
        assert_eq!(inode.inline_symlink_target(), Some("target.txt".to_string()));
    }

    #[test]
    fn test_long_symlink() {
        let size = 4 * 1024 * 1024;
        let mut creator = Ext4Creator::new(size).unwrap();

        // Target > 60 bytes, needs extent-based storage
        let long_target = "/very/long/path/that/exceeds/sixty/bytes/and/needs/extent/storage/target.txt";
        assert!(long_target.len() >= 60);

        let ino = creator
            .add_symlink(ROOT_INODE, "longlink", long_target, 0, 0, 0, None)
            .unwrap();

        let data = creator.finish();
        let sb = Superblock::parse(&data).unwrap();
        let groups = read_group_descs(&data, &sb).unwrap();

        let inode = Inode::parse(&data, ino, &sb, &groups).unwrap();
        assert!(inode.is_symlink());
        assert_eq!(inode.size, long_target.len() as u64);

        // Read via extent
        let target_data = read_file_data(&data, &inode, sb.block_size).unwrap();
        assert_eq!(std::str::from_utf8(&target_data).unwrap(), long_target);
    }

    // ── Test 7: Delete entry ──

    #[test]
    fn test_delete_file() {
        let size = 4 * 1024 * 1024;
        let mut creator = Ext4Creator::new(size).unwrap();

        let ino = creator
            .add_file(ROOT_INODE, "to_delete.txt", b"delete me", 0o644, 0, 0, 0, None)
            .unwrap();

        // Verify it exists
        let (found_ino, _) = creator.find_dir_entry(ROOT_INODE, "to_delete.txt").unwrap();
        assert_eq!(found_ino, ino);

        // Delete it
        creator.delete_entry(ROOT_INODE, "to_delete.txt").unwrap();

        // Verify it's gone
        assert!(creator.find_dir_entry(ROOT_INODE, "to_delete.txt").is_err());
    }

    // ── Test 8: Integration — create image, open with reader, build tree ──

    #[test]
    fn test_full_integration() {
        let size = 8 * 1024 * 1024; // 8 MiB
        let mut creator =
            Ext4Creator::new_with_params(size, Some("system"), Some([0xAA; 16]), None).unwrap();

        // Build a small file tree
        let etc = creator.create_dir(ROOT_INODE, "etc", 0o755, 0, 2000, ANDROID_TIMESTAMP, Some("u:object_r:system_file:s0")).unwrap();
        creator.add_file(etc, "hosts", b"127.0.0.1 localhost\n::1 localhost\n", 0o644, 0, 0, ANDROID_TIMESTAMP, Some("u:object_r:system_file:s0")).unwrap();

        let bin = creator.create_dir(ROOT_INODE, "bin", 0o755, 0, 2000, ANDROID_TIMESTAMP, Some("u:object_r:system_file:s0")).unwrap();
        creator.add_symlink(bin, "sh", "/system/bin/toybox", 0, 2000, ANDROID_TIMESTAMP, Some("u:object_r:system_file:s0")).unwrap();

        // A large-ish file
        let large_content = vec![0x42u8; 16384]; // 4 blocks
        creator.add_file(ROOT_INODE, "large.bin", &large_content, 0o600, 1000, 1000, ANDROID_TIMESTAMP, None).unwrap();

        creator.add_file(ROOT_INODE, "build.prop", b"ro.build.type=userdebug\nro.product.model=Test\n", 0o644, 0, 0, ANDROID_TIMESTAMP, Some("u:object_r:build_prop:s0")).unwrap();

        let raw = creator.finish();

        // Now open with the existing reader
        let sb = Superblock::parse(&raw).unwrap();
        assert_eq!(sb.volume_name, "system");
        assert_eq!(sb.block_size, 4096);

        let groups = read_group_descs(&raw, &sb).unwrap();

        // Check root
        let root = Inode::parse(&raw, ROOT_INODE, &sb, &groups).unwrap();
        assert!(root.is_dir());
        let root_data = read_file_data(&raw, &root, sb.block_size).unwrap();
        let root_entries = parse_dir_entries(&root_data, sb.block_size).unwrap();

        let root_names: Vec<&str> = root_entries.iter().map(|e| e.name.as_str()).collect();
        assert!(root_names.contains(&"etc"), "Missing etc: {:?}", root_names);
        assert!(root_names.contains(&"bin"), "Missing bin: {:?}", root_names);
        assert!(root_names.contains(&"large.bin"), "Missing large.bin: {:?}", root_names);
        assert!(root_names.contains(&"build.prop"), "Missing build.prop: {:?}", root_names);

        // Read large file back
        let large_entry = root_entries.iter().find(|e| e.name == "large.bin").unwrap();
        let large_inode = Inode::parse(&raw, large_entry.inode, &sb, &groups).unwrap();
        let large_data = read_file_data(&raw, &large_inode, sb.block_size).unwrap();
        assert_eq!(large_data.len(), 16384);
        assert!(large_data.iter().all(|&b| b == 0x42));

        // Check symlink
        let bin_inode = Inode::parse(&raw, bin, &sb, &groups).unwrap();
        let bin_data = read_file_data(&raw, &bin_inode, sb.block_size).unwrap();
        let bin_entries = parse_dir_entries(&bin_data, sb.block_size).unwrap();
        let sh_entry = bin_entries.iter().find(|e| e.name == "sh").unwrap();
        let sh_inode = Inode::parse(&raw, sh_entry.inode, &sb, &groups).unwrap();
        assert!(sh_inode.is_symlink());
        assert_eq!(sh_inode.inline_symlink_target(), Some("/system/bin/toybox".to_string()));

        // Check SELinux on build.prop
        let bp_entry = root_entries.iter().find(|e| e.name == "build.prop").unwrap();
        let bp_inode = Inode::parse(&raw, bp_entry.inode, &sb, &groups).unwrap();
        let bp_offset = Inode::raw_offset(bp_entry.inode, &sb, &groups).unwrap();
        let bp_xattrs = read_xattrs(&raw, &bp_inode, &sb, bp_offset);
        let bp_ctx = get_selinux_context(&bp_xattrs);
        assert_eq!(bp_ctx, Some("u:object_r:build_prop:s0".to_string()));

        // Verify free counts are consistent
        assert!(sb.free_blocks_count > 0, "Should have free blocks remaining");
        assert!(sb.free_inodes_count > 0, "Should have free inodes remaining");
    }

    // ── Test 9: Many files in one directory (tests dir entry splitting) ──

    #[test]
    fn test_many_files_in_directory() {
        let size = 8 * 1024 * 1024;
        let mut creator = Ext4Creator::new(size).unwrap();

        // Add 50 files to root
        for i in 0..50 {
            let name = format!("file_{:03}.txt", i);
            let content = format!("Content of file {}", i);
            creator
                .add_file(ROOT_INODE, &name, content.as_bytes(), 0o644, 0, 0, 0, None)
                .unwrap();
        }

        let data = creator.finish();
        let sb = Superblock::parse(&data).unwrap();
        let groups = read_group_descs(&data, &sb).unwrap();

        let root = Inode::parse(&data, ROOT_INODE, &sb, &groups).unwrap();
        let root_data = read_file_data(&data, &root, sb.block_size).unwrap();
        let entries = parse_dir_entries(&root_data, sb.block_size).unwrap();

        assert_eq!(entries.len(), 50, "Expected 50 files, got {}", entries.len());

        // Verify specific files can be read back
        for entry in &entries {
            let inode = Inode::parse(&data, entry.inode, &sb, &groups).unwrap();
            let content = read_file_data(&data, &inode, sb.block_size).unwrap();
            assert!(!content.is_empty() || inode.size == 0);
        }
    }

    // ── Test 10: Sparse superblock backup check ──

    #[test]
    fn test_sparse_super_check() {
        // Groups 0, 1, 3, 5, 7, 9, 25, 27, 49, 125 should have backups
        assert!(Ext4Creator::has_superblock_backup(0));
        assert!(Ext4Creator::has_superblock_backup(1));
        assert!(Ext4Creator::has_superblock_backup(3));
        assert!(Ext4Creator::has_superblock_backup(5));
        assert!(Ext4Creator::has_superblock_backup(7));
        assert!(Ext4Creator::has_superblock_backup(9));  // 3^2
        assert!(Ext4Creator::has_superblock_backup(25)); // 5^2
        assert!(Ext4Creator::has_superblock_backup(27)); // 3^3
        assert!(Ext4Creator::has_superblock_backup(49)); // 7^2
        assert!(Ext4Creator::has_superblock_backup(125)); // 5^3

        // These should NOT have backups
        assert!(!Ext4Creator::has_superblock_backup(2));
        assert!(!Ext4Creator::has_superblock_backup(4));
        assert!(!Ext4Creator::has_superblock_backup(6));
        assert!(!Ext4Creator::has_superblock_backup(8));
        assert!(!Ext4Creator::has_superblock_backup(10));
    }

    // ── Test 11: Bitmap operations ──

    #[test]
    fn test_bitmap_operations() {
        let mut data = vec![0u8; 4096];
        let offset = 0;

        // Set bit 0
        Ext4Creator::set_bit(&mut data, offset, 0);
        assert!(Ext4Creator::test_bit(&data, offset, 0));
        assert!(!Ext4Creator::test_bit(&data, offset, 1));

        // Set bit 7
        Ext4Creator::set_bit(&mut data, offset, 7);
        assert!(Ext4Creator::test_bit(&data, offset, 7));

        // Set bit 8 (second byte)
        Ext4Creator::set_bit(&mut data, offset, 8);
        assert!(Ext4Creator::test_bit(&data, offset, 8));

        // Clear bit 0
        Ext4Creator::clear_bit(&mut data, offset, 0);
        assert!(!Ext4Creator::test_bit(&data, offset, 0));
        assert!(Ext4Creator::test_bit(&data, offset, 7)); // unaffected

        // Find free bits
        // Bits: 0=free, 1-6=free, 7=used, 8=used, 9-31=free
        assert_eq!(Ext4Creator::find_free_bits(&data, offset, 32, 1), Some(0));
        // 6 consecutive free bits starting at 0: bits 0,1,2,3,4,5
        assert_eq!(Ext4Creator::find_free_bits(&data, offset, 32, 6), Some(0));
        // 7 consecutive: bits 0-6 = 7 free, starting at 0
        assert_eq!(Ext4Creator::find_free_bits(&data, offset, 32, 7), Some(0));
        // 8 consecutive would need to skip bits 7,8 => starts at 9
        assert_eq!(Ext4Creator::find_free_bits(&data, offset, 32, 8), Some(9));
    }
}

/// Sequential writer over the allocated block runs of a file being added.
struct ChunkWriter<'a> {
    data: &'a mut [u8],
    chunks: &'a [(u64, u32)],
    bs: u64,
    pos: u64,
    size: u64,
}

impl std::io::Write for ChunkWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.pos >= self.size || buf.is_empty() {
            return Ok(0); // more than `size` bytes: write_all reports WriteZero
        }
        // Locate the chunk holding `pos`.
        let mut logical = 0u64;
        for &(b, n) in self.chunks {
            let len = n as u64 * self.bs;
            if self.pos < logical + len {
                let within = self.pos - logical;
                let k = (len - within).min(self.size - self.pos).min(buf.len() as u64) as usize;
                let off = (b * self.bs + within) as usize;
                self.data[off..off + k].copy_from_slice(&buf[..k]);
                self.pos += k as u64;
                return Ok(k);
            }
            logical += len;
        }
        Ok(0)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
