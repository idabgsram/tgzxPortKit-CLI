pub mod types;
pub mod superblock;
pub mod group;
pub mod inode;
pub mod extent;
pub mod dir;
pub mod xattr;
pub mod writer;
pub mod creator;

use std::path::Path;
use std::fs::{File, OpenOptions};
use memmap2::{Mmap, MmapMut};

use crate::error::{FsError, FsResult};
use crate::FileNode;
use self::superblock::Superblock;
use self::group::{BlockGroupDesc, read_group_descs};
use self::inode::Inode;
use self::extent::read_file_data;
use self::dir::parse_dir_entries;
use self::xattr::{read_xattrs, get_selinux_context};
use self::types::ROOT_INODE;

/// Internal image data storage — either read-only or read-write
enum ImageData {
    ReadOnly(Mmap),
    ReadWrite(MmapMut),
}

impl ImageData {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::ReadOnly(m) => m,
            Self::ReadWrite(m) => m,
        }
    }

    fn as_mut_slice(&mut self) -> FsResult<&mut [u8]> {
        match self {
            Self::ReadWrite(m) => Ok(m.as_mut()),
            Self::ReadOnly(_) => Err(FsError::InvalidFormat("Image opened read-only".into())),
        }
    }
}

/// An opened ext4 image
pub struct Ext4Image {
    data: ImageData,
    pub superblock: Superblock,
    groups: Vec<BlockGroupDesc>,
    path: std::path::PathBuf,
}

impl Ext4Image {
    /// Open an ext4 image file read-only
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
        let groups = read_group_descs(&mmap, &superblock)?;

        Ok(Self { data: ImageData::ReadOnly(mmap), superblock, groups, path: path.to_path_buf() })
    }

    /// Open an ext4 image file read-write
    pub fn open_rw(path: &Path) -> FsResult<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let mmap = unsafe { MmapMut::map_mut(&file)? };

        // Check for sparse image
        if crate::sparse::is_sparse_image(&mmap) {
            return Err(FsError::InvalidFormat(
                "Android sparse image detected. Convert to raw first.".into()
            ));
        }

        let superblock = Superblock::parse(&mmap)?;
        // EXT4_FEATURE_RO_COMPAT_SHARED_BLOCKS (dedup'd Android images): blocks may be
        // referenced by several inodes, so in-place writes would corrupt other files.
        if superblock.feature_ro_compat & 0x4000 != 0 {
            return Err(FsError::UnsupportedFeature(
                "ext4 shared_blocks (deduplicated image; unshare with e2fsck -E unshare_blocks)".into(),
            ));
        }
        let groups = read_group_descs(&mmap, &superblock)?;

        Ok(Self { data: ImageData::ReadWrite(mmap), superblock, groups, path: path.to_path_buf() })
    }

    /// Whether this image was opened in read-write mode
    pub fn is_writable(&self) -> bool {
        matches!(self.data, ImageData::ReadWrite(_))
    }

    /// Read an inode by number
    pub fn read_inode(&self, ino: u32) -> FsResult<Inode> {
        Inode::parse(self.data.as_slice(), ino, &self.superblock, &self.groups)
    }

    /// Read file content as bytes
    pub fn read_file(&self, ino: u32) -> FsResult<Vec<u8>> {
        let inode = self.read_inode(ino)?;
        read_file_data(self.data.as_slice(), &inode, self.superblock.block_size)
    }

    /// Read xattrs for an inode
    pub fn read_xattrs(&self, ino: u32) -> FsResult<xattr::XattrMap> {
        let inode = self.read_inode(ino)?;
        let offset = Inode::raw_offset(ino, &self.superblock, &self.groups)?;
        Ok(read_xattrs(self.data.as_slice(), &inode, &self.superblock, offset))
    }

    /// Set file permissions (lower 12 bits of i_mode, file type preserved)
    pub fn set_permissions(&mut self, ino: u32, perm: u16) -> FsResult<()> {
        let data = self.data.as_mut_slice()?;
        writer::set_permissions(data, ino, perm, &self.superblock, &self.groups)
    }

    /// Set owner UID
    pub fn set_uid(&mut self, ino: u32, uid: u32) -> FsResult<()> {
        let data = self.data.as_mut_slice()?;
        writer::set_uid(data, ino, uid, &self.superblock, &self.groups)
    }

    /// Set group GID
    pub fn set_gid(&mut self, ino: u32, gid: u32) -> FsResult<()> {
        let data = self.data.as_mut_slice()?;
        writer::set_gid(data, ino, gid, &self.superblock, &self.groups)
    }

    /// Set SELinux context (inline xattr only)
    pub fn set_selinux(&mut self, ino: u32, context: &str) -> FsResult<()> {
        let data = self.data.as_mut_slice()?;
        writer::set_selinux_context(data, ino, context, &self.superblock, &self.groups)
    }

    /// Write file content by overwriting existing data blocks in-place.
    /// The new content must fit within the existing allocated blocks.
    pub fn write_file(&mut self, ino: u32, content: &[u8]) -> FsResult<()> {
        if !self.is_writable() {
            return Err(FsError::InvalidFormat("Image is read-only".into()));
        }
        let inode = self.read_inode(ino)?;
        let bs = self.superblock.block_size as usize;

        // Read extents to know the physical block layout
        let extents = extent::read_extents(self.data.as_slice(), &inode, self.superblock.block_size)?;
        let total_allocated = extents.iter().map(|e| e.len as usize).sum::<usize>() * bs;

        if content.len() > total_allocated {
            return Err(FsError::InvalidFormat(format!(
                "New content ({} bytes) exceeds allocation ({} bytes)",
                content.len(), total_allocated
            )));
        }

        let data = self.data.as_mut_slice()?;
        let mut written = 0usize;

        // Sort extents by logical block
        let mut sorted = extents;
        sorted.sort_by_key(|e| e.logical_block);

        for ext in &sorted {
            if written >= content.len() { break; }
            let phys_offset = ext.physical_block as usize * bs;
            let extent_bytes = ext.len as usize * bs;

            let to_write = (content.len() - written).min(extent_bytes);
            data[phys_offset..phys_offset + to_write]
                .copy_from_slice(&content[written..written + to_write]);

            // Zero-fill remainder of last extent if content is shorter
            if to_write < extent_bytes {
                for b in &mut data[phys_offset + to_write..phys_offset + extent_bytes] {
                    *b = 0;
                }
            }

            written += to_write;
        }

        // Update inode size fields
        let inode_off = inode::Inode::raw_offset(ino, &self.superblock, &self.groups)?;
        let new_size = content.len() as u64;
        // i_size_lo at offset 0x04
        data[inode_off + 0x04..inode_off + 0x08]
            .copy_from_slice(&(new_size as u32).to_le_bytes());
        // i_size_high at offset 0x6C
        data[inode_off + 0x6C..inode_off + 0x70]
            .copy_from_slice(&((new_size >> 32) as u32).to_le_bytes());

        Ok(())
    }

    /// Build complete file tree starting from root inode
    pub fn build_tree(&self) -> FsResult<FileNode> {
        self.build_node(ROOT_INODE, "/".to_string(), String::new(), 0)
    }

    fn build_node(&self, ino: u32, name: String, parent_path: String, depth: u32) -> FsResult<FileNode> {
        let data = self.data.as_slice();
        let inode = self.read_inode(ino)?;
        let offset = Inode::raw_offset(ino, &self.superblock, &self.groups)?;
        let xattrs = read_xattrs(data, &inode, &self.superblock, offset);
        let selinux = get_selinux_context(&xattrs);

        let path = if parent_path.is_empty() {
            format!("/{name}")
        } else if parent_path == "/" {
            format!("/{name}")
        } else {
            format!("{parent_path}/{name}")
        };

        let symlink_target = inode.inline_symlink_target().or_else(|| {
            if inode.is_symlink() && inode.size > 0 && inode.size <= 4096 {
                read_file_data(data, &inode, self.superblock.block_size)
                    .ok()
                    .map(|d| String::from_utf8_lossy(&d).trim_end_matches('\0').to_string())
            } else {
                None
            }
        });

        let mut children = Vec::new();
        if inode.is_dir() && depth < 64 {
            if let Ok(dir_data) = read_file_data(data, &inode, self.superblock.block_size) {
                if let Ok(entries) = parse_dir_entries(&dir_data, self.superblock.block_size) {
                    for entry in entries {
                        match self.build_node(entry.inode, entry.name, path.clone(), depth + 1) {
                            Ok(child) => children.push(child),
                            Err(_) => continue, // skip unreadable entries
                        }
                    }
                    // Sort: directories first, then alphabetical
                    children.sort_by(|a, b| {
                        let a_dir = (a.mode & types::S_IFMT) == types::S_IFDIR;
                        let b_dir = (b.mode & types::S_IFMT) == types::S_IFDIR;
                        b_dir.cmp(&a_dir).then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                    });
                }
            }
        }

        Ok(FileNode {
            id: ino as u64,
            name,
            path,
            mode: inode.mode,
            size: inode.size,
            uid: inode.uid,
            gid: inode.gid,
            mtime: inode.mtime,
            mtime_nsec: inode.mtime_nsec,
            nlink: inode.links_count,
            selinux,
            symlink_target,
            children,
            depth,
        })
    }

    /// Copy the file tree from this image into an Ext4Creator.
    /// The `node` should be a FileNode from `build_tree()`.
    pub fn copy_tree_to(
        &self,
        creator: &mut creator::Ext4Creator,
        node: &FileNode,
    ) -> FsResult<()> {
        let reader = |ino: u32| -> FsResult<Vec<u8>> { self.read_file(ino) };
        creator.copy_tree_from(node, types::ROOT_INODE, &reader)
    }

    /// Image data for raw access
    pub fn data(&self) -> &[u8] {
        self.data.as_slice()
    }

    /// Image size in bytes
    pub fn image_size(&self) -> u64 {
        self.data.as_slice().len() as u64
    }

    /// Execute a structural modification using `Ext4Creator` on the underlying data.
    ///
    /// Copies the mmap data to a Vec, creates an Ext4Creator, runs `f`, then
    /// copies modified data back to the mmap and re-parses superblock/groups.
    pub fn with_creator<F, R>(&mut self, f: F) -> FsResult<R>
    where
        F: FnOnce(&mut creator::Ext4Creator) -> FsResult<R>,
    {
        if !self.is_writable() {
            return Err(FsError::InvalidFormat("Image is read-only".into()));
        }

        // Copy mmap data to owned Vec
        let data_vec = self.data.as_slice().to_vec();
        let mut cr = creator::Ext4Creator::from_existing_data(data_vec)?;

        // Perform the operation
        let result = f(&mut cr)?;

        // Finalize counts
        cr.finalize();

        // Copy modified data back to mmap
        let modified = cr.finish();
        let dest = self.data.as_mut_slice()?;
        dest.copy_from_slice(&modified);

        // Re-parse superblock and groups to reflect changes
        self.superblock = Superblock::parse(self.data.as_slice())?;
        self.groups = read_group_descs(self.data.as_slice(), &self.superblock)?;

        Ok(result)
    }

    /// Get the SELinux context of an inode (convenience for inheritance).
    pub fn get_selinux_context(&self, ino: u32) -> Option<String> {
        let xattrs = self.read_xattrs(ino).ok()?;
        xattrs.into_iter()
            .find(|(k, _)| k == "security.selinux")
            .map(|(_, v)| {
                String::from_utf8_lossy(&v).trim_end_matches('\0').to_string()
            })
    }

    /// Resize the ext4 image to a new size (must be >= current size).
    /// Extends the underlying data, updates superblock block count,
    /// adds new block groups with empty bitmaps if needed.
    pub fn resize(&mut self, new_size: u64) -> FsResult<()> {
        if !self.is_writable() {
            return Err(FsError::InvalidFormat("Image is read-only".into()));
        }
        let current_size = self.data.as_slice().len() as u64;
        if new_size <= current_size {
            return Ok(()); // nothing to do
        }

        // Read current data, extend, create new creator, finalize, write back
        let mut data_vec = self.data.as_slice().to_vec();
        let block_size = self.superblock.block_size as u64;
        let new_blocks = new_size / block_size;

        // Extend data
        data_vec.resize(new_size as usize, 0);

        // Update superblock s_blocks_count at offset 1024+4 (4 bytes LE)
        let sb_off = 1024usize;
        data_vec[sb_off + 4..sb_off + 8].copy_from_slice(&(new_blocks as u32).to_le_bytes());

        // For simplicity, use Ext4Creator to properly handle the resize
        // by re-creating from the extended data
        let mut cr = creator::Ext4Creator::from_existing_data(data_vec)
            .map_err(|_| FsError::InvalidFormat("Failed to parse resized image".into()))?;
        cr.finalize();
        let modified = cr.finish();

        // Write back via mmap
        // Need to resize the mmap first
        let path = self.path.clone();
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().write(true).open(&path)
                .map_err(FsError::Io)?;
            f.set_len(new_size).map_err(FsError::Io)?;
            f.write_all(&modified).map_err(FsError::Io)?;
        }

        // Re-open the mmap
        let file = std::fs::OpenOptions::new().read(true).write(true).open(&path)
            .map_err(FsError::Io)?;
        let mmap = unsafe { memmap2::MmapMut::map_mut(&file).map_err(FsError::Io)? };
        self.data = ImageData::ReadWrite(mmap);

        // Re-parse
        self.superblock = Superblock::parse(self.data.as_slice())?;
        self.groups = read_group_descs(self.data.as_slice(), &self.superblock)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

}
