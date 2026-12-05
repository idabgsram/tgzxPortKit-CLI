//! Android image formats: sparse, LP (super), ext4, EROFS, and A/B OTA payloads.

pub mod backing;
pub mod erofs;
pub mod error;
pub mod ext4;
pub mod lp;
pub mod payload;
pub mod puffin;
pub mod simg;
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
