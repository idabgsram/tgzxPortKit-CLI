//! Byte storage for image writers: a Vec for small images, or a read-write
//! mapping of a sparse file so a 10 GB+ image never has to fit in RAM.

use std::fs::{File, OpenOptions};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};

use memmap2::MmapMut;

use crate::FsResult;

pub enum Backing {
    Mem(Vec<u8>),
    File { map: MmapMut, file: File, path: PathBuf },
}

impl Backing {
    /// Zeroed in-memory storage of `len` bytes.
    pub fn mem(len: usize) -> Self {
        Backing::Mem(vec![0u8; len])
    }

    /// Creates/truncates `path` as a sparse file of `len` bytes and maps it read-write.
    /// The file reads as zeros; no page is touched until it is written.
    pub fn create_file(path: &Path, len: u64) -> FsResult<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.set_len(len)?;
        Self::map(file, path)
    }

    /// Maps an existing file read-write.
    pub fn open_file(path: &Path) -> FsResult<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        Self::map(file, path)
    }

    fn map(file: File, path: &Path) -> FsResult<Self> {
        // SAFETY: the file is opened read-write by us; concurrent external
        // modification of an image being built is not supported.
        let map = unsafe { MmapMut::map_mut(&file)? };
        Ok(Backing::File { map, file, path: path.to_path_buf() })
    }

    /// Grows or shrinks the storage; new bytes read as zero.
    pub fn resize(&mut self, new_len: u64) -> FsResult<()> {
        match self {
            Backing::Mem(v) => v.resize(new_len as usize, 0),
            Backing::File { map, file, .. } => {
                map.flush()?;
                // Unmap before set_len: Windows refuses to resize a mapped file.
                *map = MmapMut::map_anon(1)?;
                file.set_len(new_len)?;
                *map = unsafe { MmapMut::map_mut(&*file)? };
            }
        }
        Ok(())
    }

    /// Writes dirty pages back to the file (no-op for memory).
    pub fn flush(&self) -> FsResult<()> {
        if let Backing::File { map, .. } = self {
            map.flush()?;
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.deref().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Path of the backing file, if any.
    pub fn path(&self) -> Option<&Path> {
        match self {
            Backing::Mem(_) => None,
            Backing::File { path, .. } => Some(path),
        }
    }
}

impl Deref for Backing {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Backing::Mem(v) => v,
            Backing::File { map, .. } => map,
        }
    }
}

impl DerefMut for Backing {
    fn deref_mut(&mut self) -> &mut [u8] {
        match self {
            Backing::Mem(v) => v,
            Backing::File { map, .. } => map,
        }
    }
}
