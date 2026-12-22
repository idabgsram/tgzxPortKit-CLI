//! Lazy files: a large binary file of a workspace whose content is still in the image it
//! was extracted from. On the host it is a small stub naming the image and the file's id
//! there, with every permission bit cleared, so reading or writing it by accident fails
//! instead of handing out the stub's text. Image builds read the content straight from
//! the image; [`readable`] and [`crate::unshare`] turn a stub into the real file.
//! Only hosts with unix permissions extract lazily.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use tgzx_fs::FileSource;

const MAGIC: &str = "TGZX-LAZY 1";
const STUB_MAX: u64 = 8192;

/// Where a lazy file's content is.
pub(crate) struct Stub {
    pub image: PathBuf,
    pub id: u64,
    pub size: u64,
}

#[cfg(unix)]
fn chmod(p: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
}

#[cfg(unix)]
fn no_access(m: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    m.permissions().mode() & 0o777 == 0
}

/// Writes the stub of a lazy file at `p` (which must not be a shared or lazy file).
#[cfg(unix)]
pub(crate) fn write_stub(p: &Path, image: &Path, id: u64, size: u64) -> std::io::Result<()> {
    let image = image.to_str().filter(|s| !s.contains('\n')).ok_or_else(|| std::io::Error::other("image path not usable for a lazy file"))?;
    std::fs::write(p, format!("{MAGIC}\n{id}\n{size}\n{image}\n"))?;
    chmod(p, 0)
}

#[cfg(not(unix))]
pub(crate) fn write_stub(_: &Path, _: &Path, _: u64, _: u64) -> std::io::Result<()> {
    Err(std::io::Error::other("lazy files need unix permissions"))
}

/// The stub at `p`, `None` when `p` is an ordinary file or absent.
#[cfg(unix)]
pub(crate) fn stub(p: &Path) -> std::io::Result<Option<Stub>> {
    let Ok(m) = std::fs::symlink_metadata(p) else { return Ok(None) };
    if !m.is_file() || !no_access(&m) || m.len() > STUB_MAX {
        return Ok(None);
    }
    chmod(p, 0o400)?;
    let text = std::fs::read_to_string(p);
    chmod(p, 0)?;
    let Ok(text) = text else { return Ok(None) };
    let mut l = text.lines();
    if l.next() != Some(MAGIC) {
        return Ok(None);
    }
    let bad = || std::io::Error::other(format!("{}: damaged lazy file", p.display()));
    let id = l.next().and_then(|s| s.parse().ok()).ok_or_else(bad)?;
    let size = l.next().and_then(|s| s.parse().ok()).ok_or_else(bad)?;
    let image = PathBuf::from(l.next().ok_or_else(bad)?);
    Ok(Some(Stub { image, id, size }))
}

#[cfg(not(unix))]
pub(crate) fn stub(_: &Path) -> std::io::Result<Option<Stub>> {
    Ok(None)
}

thread_local! {
    static IMAGES: RefCell<HashMap<PathBuf, Rc<dyn FileSource>>> = RefCell::new(HashMap::new());
}

fn image(p: &Path) -> std::io::Result<Rc<dyn FileSource>> {
    IMAGES.with(|c| {
        if let Some(i) = c.borrow().get(p) {
            return Ok(i.clone());
        }
        let i = crate::extract::open_source(p).map_err(|e| std::io::Error::other(format!("{}: {e}", p.display())))?;
        c.borrow_mut().insert(p.to_path_buf(), i.clone());
        Ok(i)
    })
}

/// Writes the content of the lazy file behind `s` to `out`.
pub(crate) fn stub_read_to(s: &Stub, out: &mut dyn Write) -> std::io::Result<u64> {
    image(&s.image)?.read_to(s.id, out).map_err(|e| std::io::Error::other(format!("{}: {e}", s.image.display())))
}

fn materialize(p: &Path, s: &Stub) -> std::io::Result<()> {
    let mut name = std::ffi::OsString::from(".tgzx-lazy.");
    name.push(p.file_name().unwrap_or_default());
    let tmp = p.with_file_name(name);
    let mut w = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(&tmp)?);
    stub_read_to(s, &mut w)?;
    w.flush()?;
    drop(w);
    std::fs::remove_file(p)?;
    std::fs::rename(&tmp, p)
}

/// Before reading host file `p`: fetches its content when it is a lazy file. The result
/// is a private, writable file.
pub fn readable(p: &Path) -> std::io::Result<()> {
    match stub(p)? {
        Some(s) => materialize(p, &s),
        None => Ok(()),
    }
}

/// [`readable`] for every file at and below `dir` (symlinks are not followed).
pub fn materialize_tree(dir: &Path) -> std::io::Result<()> {
    let m = std::fs::symlink_metadata(dir)?;
    if m.is_file() {
        return readable(dir);
    }
    if !m.is_dir() {
        return Ok(());
    }
    for ent in std::fs::read_dir(dir)? {
        materialize_tree(&ent?.path())?;
    }
    Ok(())
}

/// Content size of host file `p`: what a lazy file holds in its image, else the file's size.
pub fn content_len(p: &Path) -> std::io::Result<u64> {
    match stub(p)? {
        Some(s) => Ok(s.size),
        None => Ok(std::fs::symlink_metadata(p)?.len()),
    }
}

/// Content of host file `p`, read from the image when it is a lazy file.
pub(crate) fn content(p: &Path) -> std::io::Result<Vec<u8>> {
    match stub(p)? {
        Some(s) => {
            let mut v = Vec::with_capacity(s.size as usize);
            stub_read_to(&s, &mut v)?;
            Ok(v)
        }
        None => std::fs::read(p),
    }
}

/// Whether the first 4 KiB of file `id` of `src` hold a NUL byte.
pub(crate) fn head_is_binary(src: &dyn FileSource, id: u64) -> bool {
    struct Head(Vec<u8>);
    impl Write for Head {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            let room = 4096 - self.0.len();
            if room == 0 {
                return Err(std::io::Error::other("enough"));
            }
            let n = room.min(b.len());
            self.0.extend_from_slice(&b[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut h = Head(Vec::with_capacity(4096));
    let _ = src.read_to(id, &mut h);
    h.0.contains(&0)
}
