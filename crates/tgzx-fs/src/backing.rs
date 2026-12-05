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
        mark_sparse(&file)?;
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

/// Marks `file` sparse where the filesystem needs it (NTFS), so `set_len` and skipped
/// ranges leave holes instead of allocating zeros. No-op elsewhere.
pub fn mark_sparse(file: &File) -> FsResult<()> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
        use windows_sys::Win32::System::IO::DeviceIoControl;
        let mut ret = 0u32;
        // SAFETY: valid handle owned by `file`; no in/out buffers.
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle() as _,
                FSCTL_SET_SPARSE,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut ret,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    #[cfg(not(windows))]
    let _ = file;
    Ok(())
}

/// Fails with an I/O error if the filesystem holding `dir` has less than `needed`
/// bytes available. File-backed (mapped) writers check this first: running out of
/// space while writing through a mapping kills the process instead of returning an error.
pub fn ensure_free_space(dir: &Path, needed: u64) -> FsResult<()> {
    let avail = fs4::available_space(dir)?;
    if avail < needed {
        return Err(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            format!("not enough free space in {}: need {needed} bytes, {avail} free", dir.display()),
        )
        .into());
    }
    Ok(())
}

/// An output written under a temporary name next to its final path and renamed into
/// place by [`commit`](Self::commit): a failed or killed run never leaves a partial
/// file at the final path. Dropped without commit, the temporary file is removed.
pub struct PendingOutput {
    temp: tempfile::TempPath,
    pub file: File,
}

impl PendingOutput {
    pub fn new(path: &Path) -> FsResult<Self> {
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        let (file, temp) = tempfile::Builder::new().prefix(".tgzx-").suffix(".part").tempfile_in(dir)?.into_parts();
        Ok(Self { temp, file })
    }

    /// Path of the temporary file.
    pub fn path(&self) -> &Path {
        &self.temp
    }

    /// Syncs the data and renames the file to `path` (replacing it), mode 0644 on Unix.
    pub fn commit(self, path: &Path) -> FsResult<()> {
        self.file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            self.file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        }
        drop(self.file);
        self.temp.persist(path).map_err(|e| crate::FsError::Io(e.error))?;
        Ok(())
    }
}
