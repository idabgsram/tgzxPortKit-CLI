//! Building a whole ext4 image from a file tree and a [`FileSource`].

use std::path::Path;

use crate::backing::{ensure_free_space, PendingOutput};
use crate::ext4::creator::Ext4Creator;
use crate::{FileNode, FileSource, FsError, FsResult};

/// Image size that fits `tree` with about 10 % free, rounded to 1 MiB.
pub fn size_for_tree(tree: &FileNode) -> u64 {
    fn walk(n: &FileNode, acc: &mut (u64, u64)) {
        acc.1 += 1;
        match n.mode & 0o170000 {
            0o100000 => acc.0 += n.size.div_ceil(4096) * 4096,
            0o040000 => {
                let names: u64 = n.children.iter().map(|c| 8 + c.name.len() as u64 + 4).sum();
                acc.0 += (names + 24).div_ceil(4096).max(1) * 4096;
            }
            0o120000 if n.symlink_target.as_deref().map_or(0, str::len) >= 60 => acc.0 += 4096,
            _ => {}
        }
        for c in &n.children {
            walk(c, acc);
        }
    }
    let mut acc = (0u64, 0u64);
    walk(tree, &mut acc);
    let (data, nodes) = acc;
    let inodes = (nodes + 10) * 12 / 10 * 256;
    let raw = data + inodes + (data / (128 << 20) + 1) * 3 * 4096 + (4 << 20);
    (raw + raw / 10).div_ceil(1 << 20) * (1 << 20)
}

fn count_nodes(n: &FileNode) -> u64 {
    1 + n.children.iter().map(count_nodes).sum::<u64>()
}

/// Bytes the image will allocate on disk: file data in 4 KiB blocks, one block per
/// node for directories, symlinks and xattrs, plus 64 MiB for metadata.
pub fn data_bytes(tree: &FileNode) -> u64 {
    fn walk(n: &FileNode) -> u64 {
        let own = if n.mode & 0o170000 == 0o100000 { n.size.div_ceil(4096) * 4096 } else { 0 } + 4096;
        own + n.children.iter().map(walk).sum::<u64>()
    }
    walk(tree) + (64 << 20)
}

/// Builds an ext4 image of `tree` (contents and xattrs from `src`) at `output`.
/// `size` defaults to [`size_for_tree`]. The image is written through a mapping,
/// where a full disk would kill the process, so free space is checked first, and it
/// is built under a temporary name: `output` only ever holds a finished image.
/// Returns the image size.
pub fn build_image(tree: &FileNode, src: &dyn FileSource, output: &Path, size: Option<u64>) -> FsResult<u64> {
    let size = size.unwrap_or_else(|| size_for_tree(tree));
    let files = u32::try_from(count_nodes(tree))
        .map_err(|_| FsError::InvalidFormat("too many files for one ext4 image".into()))?;
    let pending = PendingOutput::new(output)?;
    let dir = pending.path().parent().map(Path::to_path_buf).unwrap_or_default();
    ensure_free_space(&dir, data_bytes(tree))?;
    let mut c = Ext4Creator::create_in_file(pending.path(), size, files)?;
    c.copy_tree_from(tree, 2, src)?;
    c.finish_file()?;
    pending.commit(output)?;
    Ok(size)
}
