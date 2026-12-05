use std::path::Path;
use crate::error::{FsError, FsResult};

/// Android sparse image magic number (little-endian)
pub const SPARSE_MAGIC: u32 = 0xED26FF3A;

/// Check if a byte slice starts with the Android sparse image magic
pub fn is_sparse_image(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    magic == SPARSE_MAGIC
}

/// Convert an Android sparse image file to a raw image file.
///
/// Reads the sparse image at `input_path` and writes the decoded raw image
/// to `output_path`. Uses the `android-sparse` crate's `Reader` + `Decoder`.
pub fn unsparse(input_path: &Path, output_path: &Path) -> FsResult<()> {
    unsparse_with_progress(input_path, output_path, |_, _| {})
}

/// Same as [`unsparse`] but reports incremental progress.
///
/// `on_progress(bytes_done, total_bytes)` is invoked roughly once per
/// 4 MiB of decoded output. `total_bytes` is the raw output size
/// derived from the sparse header (`total_blocks * block_size`); for
/// some malformed inputs this may be 0, in which case progress
/// reporting is skipped.
pub fn unsparse_with_progress(
    input_path: &Path,
    output_path: &Path,
    mut on_progress: impl FnMut(u64, u64),
) -> FsResult<()> {
    use android_sparse::{Block, Reader, Decoder};

    // Reader doesn't expose header fields, so probe them manually
    // before handing the file off. Sparse header layout (28 bytes,
    // little-endian): magic(4) | major(2) | minor(2) | file_hdr(2)
    // | chunk_hdr(2) | block_size(4) | total_blocks(4) | …
    let (block_size, total_blocks) = {
        use std::io::Read as _;
        let mut hdr = [0u8; 28];
        let mut probe = std::fs::File::open(input_path).map_err(FsError::Io)?;
        let n = probe.read(&mut hdr).map_err(FsError::Io)?;
        if n < 28 {
            (0u64, 0u64)
        } else {
            let bs = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as u64;
            let tb = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as u64;
            (bs, tb)
        }
    };
    let total_bytes = block_size.saturating_mul(total_blocks);

    let input = std::fs::File::open(input_path).map_err(FsError::Io)?;
    let output = std::fs::File::create(output_path).map_err(FsError::Io)?;

    let reader = Reader::new(input).map_err(|e| {
        FsError::InvalidFormat(format!("Failed to parse sparse image: {}", e))
    })?;

    let mut decoder = Decoder::new(output).map_err(|e| {
        FsError::InvalidFormat(format!("Failed to create raw image decoder: {}", e))
    })?;

    let mut bytes_done: u64 = 0;
    // Report at most ~once per 4 MiB so progress callbacks stay cheap
    // on multi-GiB super images.
    const TICK_BYTES: u64 = 4 * 1024 * 1024;
    let mut last_tick: u64 = 0;
    on_progress(0, total_bytes);

    for block_result in reader {
        let block = block_result.map_err(|e| {
            FsError::InvalidFormat(format!("Error reading sparse block: {}", e))
        })?;
        let block_blocks: u64 = match &block {
            Block::Raw(_) => 1,
            Block::Fill(_) => 1,
            Block::Skip => 1,
            Block::Crc32(_) => 0,
        };
        decoder.write_block(&block).map_err(|e| {
            FsError::InvalidFormat(format!("Error writing raw block: {}", e))
        })?;
        bytes_done = bytes_done.saturating_add(block_blocks * block_size);
        if total_bytes > 0 && bytes_done.saturating_sub(last_tick) >= TICK_BYTES {
            last_tick = bytes_done;
            on_progress(bytes_done.min(total_bytes), total_bytes);
        }
    }

    decoder.close().map_err(|e| {
        FsError::InvalidFormat(format!("Failed to finalize raw image: {}", e))
    })?;
    on_progress(total_bytes, total_bytes);

    Ok(())
}

/// Merge multiple Android-sparse "chunk" files (e.g.
/// `super.img_sparsechunk.0`, `.1`, …) into a single raw image at
/// `output_path`. Each chunk is itself a valid sparse image whose
/// `total_blocks` field describes the FULL output (super.img),
/// using DONT_CARE blocks to skip the regions another chunk
/// covers — this is the MediaTek / Motorola / Realme split-super
/// distribution format. Reading order matters: pass chunks in
/// `0..N` order.
///
/// Output file is created/truncated, sized to `total_blocks *
/// block_size` from the first chunk's header, then each chunk's
/// non-DONT_CARE blocks are written at their absolute offsets.
pub fn merge_sparse_chunks(
    chunks: &[std::path::PathBuf],
    output_path: &Path,
    mut on_progress: impl FnMut(usize, usize),
) -> FsResult<()> {
    use android_sparse::{Block, Reader};
    use std::fs::OpenOptions;
    use std::io::{Read, Seek, SeekFrom, Write};

    if chunks.is_empty() {
        return Err(FsError::InvalidFormat(
            "merge_sparse_chunks: no chunks supplied".into(),
        ));
    }

    // Peek the first chunk's file header to learn total_blocks +
    // block_size. We trust every chunk in the set to share these
    // values — that's the invariant the splitting tool maintains.
    let (block_size, total_blocks) = {
        let mut f = std::fs::File::open(&chunks[0]).map_err(FsError::Io)?;
        let mut hdr = [0u8; 28];
        f.read_exact(&mut hdr).map_err(FsError::Io)?;
        let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        if magic != SPARSE_MAGIC {
            return Err(FsError::InvalidFormat(format!(
                "first chunk {} is not a sparse image",
                chunks[0].display()
            )));
        }
        let blk_sz = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as u64;
        let total = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]) as u64;
        (blk_sz, total)
    };
    let total_bytes = total_blocks
        .checked_mul(block_size)
        .ok_or_else(|| FsError::InvalidFormat("super size overflow".into()))?;

    let mut out = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(output_path)
        .map_err(FsError::Io)?;
    out.set_len(total_bytes).map_err(FsError::Io)?;

    let total_chunks = chunks.len();
    on_progress(0, total_chunks);
    for (idx, chunk_path) in chunks.iter().enumerate() {
        let f = std::fs::File::open(chunk_path).map_err(FsError::Io)?;
        let reader = Reader::new(f).map_err(|e| {
            FsError::InvalidFormat(format!(
                "parse {}: {}",
                chunk_path.display(),
                e
            ))
        })?;
        let mut block_idx: u64 = 0;
        for block_result in reader {
            let block = block_result.map_err(|e| {
                FsError::InvalidFormat(format!(
                    "read block ({}): {}",
                    chunk_path.display(),
                    e
                ))
            })?;
            match block {
                Block::Raw(buf) => {
                    let off = block_idx * block_size;
                    out.seek(SeekFrom::Start(off)).map_err(FsError::Io)?;
                    out.write_all(&*buf).map_err(FsError::Io)?;
                    block_idx += 1;
                }
                Block::Fill(value) => {
                    let off = block_idx * block_size;
                    out.seek(SeekFrom::Start(off)).map_err(FsError::Io)?;
                    let count = (block_size as usize) / 4;
                    for _ in 0..count {
                        out.write_all(&value).map_err(FsError::Io)?;
                    }
                    block_idx += 1;
                }
                Block::Skip => {
                    // DONT_CARE — another chunk owns this region.
                    block_idx += 1;
                }
                Block::Crc32(_) => {
                    // Doesn't represent a data block, don't advance.
                }
            }
        }
        on_progress(idx + 1, total_chunks);
    }
    out.flush().map_err(FsError::Io)?;
    Ok(())
}

/// Streaming Android-sparse writer: coalesces runs of DONT_CARE / FILL / RAW blocks and
/// writes each chunk as soon as its run ends (RAW runs are capped at 4 MiB). The chunk
/// count is patched into the header at the end.
pub(crate) struct SparseWriter<W: std::io::Write + std::io::Seek> {
    out: W,
    bs: usize,
    chunks: u32,
    blocks: u64,
    run: Run,
    raw: Vec<u8>,
}

#[derive(PartialEq, Clone, Copy)]
enum Run {
    None,
    DontCare(u32),
    Fill(u32, u32),
    Raw,
}

const RAW_RUN_MAX: usize = 4 << 20;

impl<W: std::io::Write + std::io::Seek> SparseWriter<W> {
    pub(crate) fn new(mut out: W, bs: u32, total_blocks: u32) -> FsResult<Self> {
        write_sparse_header(&mut out, bs, total_blocks, 0)?;
        Ok(Self { out, bs: bs as usize, chunks: 0, blocks: 0, run: Run::None, raw: Vec::new() })
    }

    fn flush_run(&mut self) -> FsResult<()> {
        let (ctype, nblk, payload): (u16, u32, Option<Vec<u8>>) = match self.run {
            Run::None => return Ok(()),
            Run::DontCare(n) => (0xCAC3, n, None),
            Run::Fill(v, n) => (0xCAC2, n, Some(v.to_le_bytes().to_vec())),
            Run::Raw => ((0xCAC1), (self.raw.len() / self.bs) as u32, None),
        };
        let data_len = match (&payload, ctype) {
            (Some(p), _) => p.len(),
            (None, 0xCAC1) => self.raw.len(),
            _ => 0,
        };
        self.out.write_all(&ctype.to_le_bytes())?;
        self.out.write_all(&0u16.to_le_bytes())?;
        self.out.write_all(&nblk.to_le_bytes())?;
        self.out.write_all(&(12 + data_len as u32).to_le_bytes())?;
        if let Some(p) = payload {
            self.out.write_all(&p)?;
        } else if ctype == 0xCAC1 {
            self.out.write_all(&self.raw)?;
            self.raw.clear();
        }
        self.chunks += 1;
        self.blocks += nblk as u64;
        self.run = Run::None;
        Ok(())
    }

    pub(crate) fn dont_care(&mut self, n: u32) -> FsResult<()> {
        if n == 0 {
            return Ok(());
        }
        if let Run::DontCare(c) = self.run {
            self.run = Run::DontCare(c + n);
            return Ok(());
        }
        self.flush_run()?;
        self.run = Run::DontCare(n);
        Ok(())
    }

    pub(crate) fn fill(&mut self, v: u32, n: u32) -> FsResult<()> {
        if n == 0 {
            return Ok(());
        }
        if let Run::Fill(w, c) = self.run {
            if w == v {
                self.run = Run::Fill(v, c + n);
                return Ok(());
            }
        }
        self.flush_run()?;
        self.run = Run::Fill(v, n);
        Ok(())
    }

    /// One block of data; `zero_is_dont_care` maps all-zero blocks to DONT_CARE.
    pub(crate) fn block(&mut self, b: &[u8], zero_is_dont_care: bool) -> FsResult<()> {
        let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let uniform = b.chunks_exact(4).all(|w| w == &b[0..4]);
        if uniform && v == 0 && zero_is_dont_care {
            return self.dont_care(1);
        }
        if uniform {
            return self.fill(v, 1);
        }
        if self.run != Run::Raw || self.raw.len() >= RAW_RUN_MAX {
            self.flush_run()?;
            self.run = Run::Raw;
        }
        self.raw.extend_from_slice(b);
        Ok(())
    }

    pub(crate) fn finish(mut self, total_blocks: u32) -> FsResult<()> {
        self.flush_run()?;
        if self.blocks != total_blocks as u64 {
            return Err(FsError::InvalidFormat(format!(
                "sparse writer produced {} blocks, expected {total_blocks}", self.blocks
            )));
        }
        self.out.seek(std::io::SeekFrom::Start(20))?;
        self.out.write_all(&self.chunks.to_le_bytes())?;
        self.out.flush()?;
        Ok(())
    }
}

/// Write the sparse file header to the output.
fn write_sparse_header(out: &mut impl std::io::Write, block_size: u32, total_blocks: u32, total_chunks: u32) -> FsResult<()> {
    out.write_all(&0xED26FF3Au32.to_le_bytes())?; // magic
    out.write_all(&1u16.to_le_bytes())?;           // major_version
    out.write_all(&0u16.to_le_bytes())?;           // minor_version
    out.write_all(&28u16.to_le_bytes())?;          // file_hdr_sz
    out.write_all(&12u16.to_le_bytes())?;          // chunk_hdr_sz
    out.write_all(&block_size.to_le_bytes())?;
    out.write_all(&total_blocks.to_le_bytes())?;
    out.write_all(&total_chunks.to_le_bytes())?;
    out.write_all(&0u32.to_le_bytes())?;           // image_checksum (0 = not computed)
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum ChunkKind {
    /// Raw data at this offset of the sparse file.
    Raw(u64),
    Fill([u8; 4]),
    DontCare,
}

#[derive(Debug, Clone, Copy)]
struct Chunk {
    /// First raw byte this chunk covers.
    start: u64,
    /// Raw bytes covered.
    len: u64,
    kind: ChunkKind,
}

/// Random access to the raw view of an Android sparse image, through an index of its
/// chunks (nothing is decoded up front). DONT_CARE ranges read as zeros.
pub struct SparseReader {
    file: std::fs::File,
    chunks: Vec<Chunk>,
    raw_size: u64,
    pos: u64,
}

impl SparseReader {
    pub fn open(path: &Path) -> FsResult<Self> {
        use std::io::{Read, Seek, SeekFrom};
        let mut file = std::fs::File::open(path)?;
        let file_len = file.metadata()?.len();
        let mut h = [0u8; 28];
        file.read_exact(&mut h)?;
        let u16_at = |b: &[u8], o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let u32_at = |b: &[u8], o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        if u32_at(&h, 0) != SPARSE_MAGIC {
            return Err(FsError::InvalidMagic { expected: SPARSE_MAGIC, found: u32_at(&h, 0) });
        }
        if u16_at(&h, 4) != 1 {
            return Err(FsError::UnsupportedFeature(format!("sparse major version {}", u16_at(&h, 4))));
        }
        let file_hdr = u16_at(&h, 8) as u64;
        let chunk_hdr = u16_at(&h, 10) as u64;
        let blk = u32_at(&h, 12) as u64;
        let total_blks = u32_at(&h, 16) as u64;
        let total_chunks = u32_at(&h, 20);
        if file_hdr < 28 || chunk_hdr < 12 || blk == 0 || blk % 4 != 0 {
            return Err(FsError::InvalidFormat("bad sparse header".into()));
        }

        let mut chunks = Vec::with_capacity(total_chunks.min(1 << 20) as usize);
        let mut off = file_hdr;
        let mut raw = 0u64;
        let mut ch = [0u8; 12];
        for i in 0..total_chunks {
            file.seek(SeekFrom::Start(off))?;
            file.read_exact(&mut ch).map_err(|_| {
                FsError::InvalidFormat(format!("sparse chunk {i} header past end of file"))
            })?;
            let ctype = u16_at(&ch, 0);
            let nblk = u32_at(&ch, 4) as u64;
            let total_sz = u32_at(&ch, 8) as u64;
            let data_off = off + chunk_hdr;
            let len = nblk * blk;
            let expected_sz = match ctype {
                0xCAC1 => chunk_hdr + len,
                0xCAC2 | 0xCAC4 => chunk_hdr + 4,
                _ => chunk_hdr,
            };
            if total_sz != expected_sz || off + total_sz > file_len {
                return Err(FsError::InvalidFormat(format!("sparse chunk {i} malformed or past end of file")));
            }
            let kind = match ctype {
                0xCAC1 => {
                    if total_sz != chunk_hdr + len || data_off + len > file_len {
                        return Err(FsError::InvalidFormat(format!("sparse raw chunk {i} truncated or malformed")));
                    }
                    Some(ChunkKind::Raw(data_off))
                }
                0xCAC2 => {
                    let mut v = [0u8; 4];
                    file.seek(SeekFrom::Start(data_off))?;
                    file.read_exact(&mut v)?;
                    Some(ChunkKind::Fill(v))
                }
                0xCAC3 => Some(ChunkKind::DontCare),
                0xCAC4 => None, // CRC32: covers no blocks
                t => return Err(FsError::InvalidFormat(format!("unknown sparse chunk type {t:#x}"))),
            };
            if let Some(kind) = kind {
                if len > 0 {
                    chunks.push(Chunk { start: raw, len, kind });
                }
                raw += len;
                if raw > total_blks * blk {
                    return Err(FsError::InvalidFormat("sparse chunks exceed the header's block count".into()));
                }
            }
            off += total_sz;
        }
        let raw_size = total_blks * blk;
        if raw < raw_size {
            chunks.push(Chunk { start: raw, len: raw_size - raw, kind: ChunkKind::DontCare });
        }
        Ok(Self { file, chunks, raw_size, pos: 0 })
    }

    /// Size of the raw image in bytes.
    pub fn raw_size(&self) -> u64 {
        self.raw_size
    }

    /// Fills `buf` from raw offset `offset`; error if that range passes the end.
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> FsResult<()> {
        use std::io::{Read, Seek, SeekFrom};
        let end = offset.checked_add(buf.len() as u64).unwrap_or(u64::MAX);
        if end > self.raw_size {
            return Err(FsError::OutOfBounds { offset: end, size: self.raw_size });
        }
        let mut done = 0usize;
        let mut idx = self.chunks.partition_point(|c| c.start + c.len <= offset);
        while done < buf.len() {
            let c = self.chunks[idx];
            let at = offset + done as u64;
            let within = at - c.start;
            let n = ((c.len - within) as usize).min(buf.len() - done);
            let dst = &mut buf[done..done + n];
            match c.kind {
                ChunkKind::Raw(foff) => {
                    self.file.seek(SeekFrom::Start(foff + within))?;
                    self.file.read_exact(dst)?;
                }
                ChunkKind::Fill(v) => {
                    for (k, b) in dst.iter_mut().enumerate() {
                        *b = v[((within as usize) + k) % 4];
                    }
                }
                ChunkKind::DontCare => dst.fill(0),
            }
            done += n;
            idx += 1;
        }
        Ok(())
    }
}

impl std::io::Read for SparseReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = (self.raw_size.saturating_sub(self.pos)).min(buf.len() as u64) as usize;
        if n == 0 {
            return Ok(0);
        }
        self.read_at(self.pos, &mut buf[..n]).map_err(std::io::Error::other)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl std::io::Seek for SparseReader {
    fn seek(&mut self, to: std::io::SeekFrom) -> std::io::Result<u64> {
        self.pos = seek_target(self.pos, self.raw_size, to)?;
        Ok(self.pos)
    }
}

fn seek_target(pos: u64, len: u64, to: std::io::SeekFrom) -> std::io::Result<u64> {
    let t = match to {
        std::io::SeekFrom::Start(n) => n as i128,
        std::io::SeekFrom::End(d) => len as i128 + d as i128,
        std::io::SeekFrom::Current(d) => pos as i128 + d as i128,
    };
    if t < 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek before start"));
    }
    Ok(t as u64)
}

/// The raw contents of an image file, whether it is stored raw or Android-sparse.
pub enum RawView {
    Raw { file: std::fs::File, len: u64 },
    Sparse(SparseReader),
}

impl RawView {
    /// Opens `path`, detecting the sparse magic.
    pub fn open(path: &Path) -> FsResult<Self> {
        use std::io::Read;
        let mut file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        let mut magic = [0u8; 4];
        let n = file.read(&mut magic)?;
        if n == 4 && is_sparse_image(&magic) {
            return Ok(RawView::Sparse(SparseReader::open(path)?));
        }
        use std::io::Seek;
        file.rewind()?;
        Ok(RawView::Raw { file, len })
    }

    /// Raw size in bytes.
    pub fn len(&self) -> u64 {
        match self {
            RawView::Raw { len, .. } => *len,
            RawView::Sparse(s) => s.raw_size(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Fills `buf` from raw offset `offset`; error if that range passes the end.
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> FsResult<()> {
        match self {
            RawView::Raw { file, len } => {
                use std::io::{Read, Seek, SeekFrom};
                let end = offset + buf.len() as u64;
                if end > *len {
                    return Err(FsError::OutOfBounds { offset: end, size: *len });
                }
                file.seek(SeekFrom::Start(offset))?;
                file.read_exact(buf)?;
                Ok(())
            }
            RawView::Sparse(s) => s.read_at(offset, buf),
        }
    }

    /// Copies `len` raw bytes at `offset` to `out` through a 4 MiB buffer.
    pub fn copy_range(&mut self, offset: u64, len: u64, out: &mut dyn std::io::Write) -> FsResult<()> {
        let mut buf = vec![0u8; (4usize << 20).min(len as usize)];
        let mut done = 0u64;
        while done < len {
            let n = ((len - done) as usize).min(buf.len());
            self.read_at(offset + done, &mut buf[..n])?;
            out.write_all(&buf[..n])?;
            done += n as u64;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sparse_magic_detected() {
        let data = [0x3A, 0xFF, 0x26, 0xED, 0x00, 0x00]; // sparse magic LE
        assert!(is_sparse_image(&data));
    }

    #[test]
    fn test_ext4_not_sparse() {
        // ext4 superblock starts at offset 1024, first bytes are typically zeros
        let data = [0x00; 1028];
        assert!(!is_sparse_image(&data));
    }

    #[test]
    fn test_too_short() {
        assert!(!is_sparse_image(&[0x3A, 0xFF]));
        assert!(!is_sparse_image(&[]));
    }

    /// Build a minimal valid Android sparse image in memory:
    ///   - File header (28 bytes)
    ///   - One RAW chunk containing one block of 4096 bytes
    /// Returns (sparse_bytes, expected_raw_bytes).
    fn make_minimal_sparse_image() -> (Vec<u8>, Vec<u8>) {
        const BLOCK_SIZE: u32 = 4096;
        const TOTAL_BLOCKS: u32 = 1;
        const TOTAL_CHUNKS: u32 = 1;

        // Raw payload: 4096 bytes of 0xAB
        let raw_block: Vec<u8> = vec![0xABu8; BLOCK_SIZE as usize];

        let mut sparse = Vec::new();

        // File header (28 bytes)
        sparse.extend_from_slice(&SPARSE_MAGIC.to_le_bytes());    // magic
        sparse.extend_from_slice(&1u16.to_le_bytes());             // major_version=1
        sparse.extend_from_slice(&0u16.to_le_bytes());             // minor_version=0
        sparse.extend_from_slice(&28u16.to_le_bytes());            // file_hdr_sz=28
        sparse.extend_from_slice(&12u16.to_le_bytes());            // chunk_hdr_sz=12
        sparse.extend_from_slice(&BLOCK_SIZE.to_le_bytes());       // blk_sz=4096
        sparse.extend_from_slice(&TOTAL_BLOCKS.to_le_bytes());     // total_blks
        sparse.extend_from_slice(&TOTAL_CHUNKS.to_le_bytes());     // total_chunks
        sparse.extend_from_slice(&0u32.to_le_bytes());             // image_checksum=0

        // Chunk header for RAW chunk (12 bytes)
        // type=0xCAC1, reserved=0, chunk_sz=1 block, total_sz=12+4096=4108
        sparse.extend_from_slice(&0xCAC1u16.to_le_bytes());        // chunk_type=RAW
        sparse.extend_from_slice(&0u16.to_le_bytes());             // reserved
        sparse.extend_from_slice(&1u32.to_le_bytes());             // chunk_sz=1 block
        sparse.extend_from_slice(&(12u32 + BLOCK_SIZE).to_le_bytes()); // total_sz

        // Raw data
        sparse.extend_from_slice(&raw_block);

        (sparse, raw_block)
    }

    #[test]
    fn test_unsparse_roundtrip() {
        let (sparse_bytes, expected_raw) = make_minimal_sparse_image();

        let tmp_dir = std::env::temp_dir();
        let sparse_path = tmp_dir.join("test_sparse_input.img");
        let raw_path = tmp_dir.join("test_sparse_output.img");

        std::fs::write(&sparse_path, &sparse_bytes).expect("write sparse input");

        unsparse(&sparse_path, &raw_path).expect("unsparse should succeed");

        let raw_bytes = std::fs::read(&raw_path).expect("read raw output");

        // Clean up
        let _ = std::fs::remove_file(&sparse_path);
        let _ = std::fs::remove_file(&raw_path);

        assert_eq!(raw_bytes, expected_raw, "raw output should match expected data");
    }
}
pub use crate::simg::img2simg;
