//! Android image formats: sparse, LP (super), ext4, EROFS, A/B OTA payloads, and the
//! vendor firmware containers Sony `.sin` and LG KDZ / DZ.

pub mod backing;
pub mod bootimg;
pub mod cpio;
pub mod erofs;
pub mod error;
pub mod ext4;
pub mod kdz;
pub mod lp;
pub mod payload;
pub mod puffin;
pub mod rawout;
pub mod simg;
pub mod sin;
pub mod sparse;
pub mod zucchini;

pub use error::{FsError, FsResult};

use serde::Serialize;

/// Files larger than this are streamed instead of being held in memory.
pub const STREAM_THRESHOLD: u64 = 64 << 20;

/// A parsed file tree node, shared by the ext4 and EROFS readers.
#[derive(Debug, Clone, Serialize)]
pub struct FileNode {
    /// Inode number (ext4) or NID (EROFS).
    pub id: u64,
    pub name: String,
    pub path: String,
    pub mode: u16,
    pub size: u64,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u32,
    pub mtime_nsec: u32,
    pub nlink: u16,
    pub selinux: Option<String>,
    pub symlink_target: Option<String>,
    pub children: Vec<FileNode>,
    pub depth: u32,
}

/// Source of file contents for image builders: lets them stream each file instead of
/// holding it in memory.
pub trait FileSource {
    /// Size in bytes of file `id`.
    fn size(&self, id: u64) -> FsResult<u64>;
    /// Writes the content of file `id` to `out`; returns bytes written.
    fn read_to(&self, id: u64, out: &mut dyn std::io::Write) -> FsResult<u64>;
    /// Extended attributes of `id` (name -> value).
    fn xattrs(&self, id: u64) -> FsResult<std::collections::HashMap<String, Vec<u8>>>;
}

impl FileSource for ext4::Ext4Image {
    fn size(&self, id: u64) -> FsResult<u64> {
        self.file_size(id as u32)
    }
    fn read_to(&self, id: u64, out: &mut dyn std::io::Write) -> FsResult<u64> {
        self.read_file_to(id as u32, out)
    }
    fn xattrs(&self, id: u64) -> FsResult<std::collections::HashMap<String, Vec<u8>>> {
        self.read_xattrs(id as u32)
    }
}

impl FileSource for erofs::ErofsImage {
    fn size(&self, id: u64) -> FsResult<u64> {
        self.file_size(id)
    }
    fn read_to(&self, id: u64, out: &mut dyn std::io::Write) -> FsResult<u64> {
        self.read_file_to(id, out)
    }
    fn xattrs(&self, id: u64) -> FsResult<std::collections::HashMap<String, Vec<u8>>> {
        self.read_xattrs(id)
    }
}
