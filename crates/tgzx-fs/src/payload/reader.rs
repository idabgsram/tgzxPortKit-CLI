//! Read-side of payload.bin: open a file, parse the manifest, and
//! reconstruct per-partition raw images.
//!
//! The reader handles both **full** payloads (REPLACE / REPLACE_BZ /
//! REPLACE_XZ / ZERO ops only) and **delta** payloads (adds SOURCE_COPY
//! and SOURCE_BSDIFF — the two lossless delta ops we can apply with
//! pure Rust dependencies). PUFFDIFF / ZUCCHINI / LZ4DIFF are rejected
//! with a clear error rather than silently producing wrong data; they
//! need specialised diff engines we don't ship yet.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use prost::Message;

use super::bsdiff::apply_bsdiff_patch;
use super::ops::{
    decompress_op_body, extents_byte_length, scatter_to_extents, verify_sha256,
    DEFAULT_BLOCK_SIZE,
};
use super::proto::{install_operation, InstallOperation, Manifest, PartitionUpdate};
use super::{PayloadError, PayloadResult, PayloadHeader};

/// Random-access reader over a payload.bin file. Reads the header and
/// manifest up front, then exposes lazy per-partition extraction.
pub struct PayloadReader {
    file: File,
    /// Where the payload starts in the file (0 for a `payload.bin`).
    base: u64,
    pub header: PayloadHeader,
    pub manifest: Manifest,
    /// AOSP manifest fields left out because a vendor stores other data under their
    /// numbers (see [`super::tolerant`]).
    pub skipped_fields: Vec<u32>,
}

impl PayloadReader {
    /// Open + parse a payload.bin from disk.
    pub fn open(path: &Path) -> PayloadResult<Self> {
        Self::open_at(path, 0)
    }

    /// Open a payload stored inside another file (an uncompressed zip member) at byte
    /// offset `base`.
    pub fn open_at(path: &Path, base: u64) -> PayloadResult<Self> {
        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(base))?;
        let mut head = [0u8; 24];
        let mut n = 0;
        while n < head.len() {
            match file.read(&mut head[n..])? {
                0 => break,
                k => n += k,
            }
        }
        let header = PayloadHeader::parse(&mut std::io::Cursor::new(&head[..n]))?;

        // The manifest lives directly after the fixed header.
        let left = file.metadata()?.len().saturating_sub(base + header.manifest_offset);
        if header.manifest_size > left {
            return Err(PayloadError::Decode(format!("manifest of {} bytes in a file with {left} left (truncated?)", header.manifest_size)));
        }
        file.seek(SeekFrom::Start(base + header.manifest_offset))?;
        let mut manifest_buf = vec![0u8; header.manifest_size as usize];
        file.read_exact(&mut manifest_buf)?;
        let (clean, skipped_fields) = super::tolerant::sanitize(&manifest_buf)?;
        let manifest = Manifest::decode(clean.as_slice())?;

        Ok(Self { file, base, header, manifest, skipped_fields })
    }

    /// Effective block size for this payload (defaults to 4096).
    pub fn block_size(&self) -> u32 {
        self.manifest.block_size.unwrap_or(DEFAULT_BLOCK_SIZE)
    }

    /// Names of every partition this payload updates.
    pub fn partition_names(&self) -> Vec<&str> {
        self.manifest
            .partitions
            .iter()
            .map(|p| p.partition_name.as_str())
            .collect()
    }

    /// Raw target size (in bytes) for a partition, or `None` if the
    /// payload doesn't name it. Computed from `new_partition_info.size`
    /// when present, otherwise from the highest dst extent end.
    pub fn partition_size(&self, name: &str) -> Option<u64> {
        let p = self.partition(name)?;
        if let Some(info) = &p.new_partition_info {
            if let Some(sz) = info.size {
                return Some(sz);
            }
        }
        let block = self.block_size() as u64;
        let mut max_end = 0u64;
        for op in &p.operations {
            for ext in &op.dst_extents {
                let end = (ext.start_block.unwrap_or_default()
                    + ext.num_blocks.unwrap_or_default())
                    * block;
                if end > max_end {
                    max_end = end;
                }
            }
        }
        Some(max_end)
    }

    /// True if this payload needs a source image to apply (i.e. any
    /// partition has at least one delta op). Full A/B factory OTAs are
    /// all-REPLACE and return false.
    pub fn is_delta(&self) -> bool {
        self.manifest
            .partitions
            .iter()
            .flat_map(|p| p.operations.iter())
            .any(|op| matches!(
                op.r#type(),
                install_operation::Type::SourceCopy
                    | install_operation::Type::SourceBsdiff
                    | install_operation::Type::BrotliBsdiff
                    | install_operation::Type::Puffdiff
                    | install_operation::Type::Zucchini
                    | install_operation::Type::Lz4diffBsdiff
                    | install_operation::Type::Lz4diffPuffdiff
            ))
    }

    /// Look up a partition by name.
    pub fn partition(&self, name: &str) -> Option<&PartitionUpdate> {
        self.manifest
            .partitions
            .iter()
            .find(|p| p.partition_name == name)
    }

    /// Extract a partition to `out_path` as a raw image. `source` is
    /// optional: if the payload is full you can pass `None`; for delta
    /// payloads provide the old partition image on disk so SOURCE_COPY
    /// / SOURCE_BSDIFF ops can resolve.
    pub fn extract_partition(
        &mut self,
        name: &str,
        out_path: &Path,
        source: Option<&Path>,
        mut on_progress: impl FnMut(f32),
    ) -> PayloadResult<()> {
        let partition = self
            .partition(name)
            .ok_or_else(|| PayloadError::Decode(format!("partition {name} not in payload")))?
            .clone();
        let block_size = self.block_size();
        let partition_size = self
            .partition_size(name)
            .ok_or_else(|| PayloadError::Decode(format!("cannot size {name}")))?;

        // Output strategy:
        //
        //   - Unix: open file, set_len(partition_size), mmap, scatter
        //     ops directly into the page cache. ~2× faster than the
        //     allocate-Vec-and-write-all approach because the final
        //     4 GiB write doesn't dominate.
        //
        //   - Windows: allocate a Vec<u8> and write_all at the end.
        //     `MmapMut` on Windows holds a Section object handle that
        //     can outlive `drop(mmap)` for a beat — long enough that
        //     a sibling `lpmake` call opening the same file
        //     immediately after the worker returns intermittently
        //     fails to read the freshly-written bytes (or hits
        //     ERROR_SHARING_VIOLATION). The slower-but-bulletproof
        //     heap path bypasses the Section + page-cache contention
        //     entirely.
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        #[cfg(unix)]
        let (out_file, mut mmap) = {
            let f = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(out_path)?;
            f.set_len(partition_size)?;
            let m = unsafe { memmap2::MmapMut::map_mut(&f)? };
            (f, m)
        };
        #[cfg(not(unix))]
        let mut heap_buf: Vec<u8> = vec![0u8; partition_size as usize];

        // Delta payloads still need a source image in RAM (bsdiff /
        // puffdiff / zucchini all index into source blocks). Full
        // payloads skip this entirely so we never allocate the source.
        let source_bytes = match source {
            Some(p) => {
                let mut f = File::open(p)?;
                let mut buf = Vec::with_capacity(partition_size as usize);
                f.read_to_end(&mut buf)?;
                Some(buf)
            }
            None => None,
        };

        // Pre-seed mmap with source bytes for delta payloads so blocks
        // no op mentions inherit the source content (Virtual A/B COW,
        // minor_version >= 6).
        let seed_from_source =
            source_bytes.is_some() && partition.operations.iter().any(|op| matches!(
                op.r#type(),
                install_operation::Type::SourceCopy
                    | install_operation::Type::SourceBsdiff
                    | install_operation::Type::BrotliBsdiff
                    | install_operation::Type::Puffdiff
                    | install_operation::Type::Zucchini
                    | install_operation::Type::Lz4diffBsdiff
                    | install_operation::Type::Lz4diffPuffdiff
            ));
        // Unified write surface — mmap on Unix, plain heap on Windows.
        #[cfg(unix)]
        let target: &mut [u8] = &mut mmap[..];
        #[cfg(not(unix))]
        let target: &mut [u8] = &mut heap_buf[..];

        if seed_from_source {
            let src = source_bytes.as_deref().unwrap();
            let copy_len = src.len().min(target.len());
            target[..copy_len].copy_from_slice(&src[..copy_len]);
        }

        let total_ops = partition.operations.len().max(1) as f32;
        for (idx, op) in partition.operations.iter().enumerate() {
            self.apply_op(&partition.partition_name, idx, op, target, source_bytes.as_deref(), block_size)?;
            on_progress((idx as f32 + 1.0) / total_ops);
        }

        // Replay dm-verity hash tree on top of the applied blocks.
        super::verity::write_hash_tree(target, &partition)?;

        // Hash + size verification reads from the same buffer.
        if let Some(info) = &partition.new_partition_info {
            if let Some(hash) = &info.hash {
                if !hash.is_empty() {
                    verify_sha256(target, hash, name, usize::MAX)?;
                }
            }
            if let Some(sz) = info.size {
                if sz != target.len() as u64 {
                    return Err(PayloadError::SizeMismatch {
                        partition: name.to_string(),
                        expected: sz,
                        got: target.len() as u64,
                    });
                }
            }
        }

        // ---- write the buffer to disk ----
        // Use `target` directly (not `&heap_buf`) so the Windows path
        // doesn't re-borrow heap_buf while target still holds the
        // exclusive mutable reference. Auto-coerces &mut [u8] → &[u8].
        #[cfg(not(unix))]
        {
            use std::io::Write;
            eprintln!(
                "[payload] writing partition {} ({} bytes) → {}",
                name,
                target.len(),
                out_path.display(),
            );
            let mut out = File::create(out_path)
                .map_err(|e| PayloadError::Io(std::io::Error::new(
                    e.kind(),
                    format!("create {}: {e}", out_path.display()),
                )))?;
            out.write_all(target)
                .map_err(|e| PayloadError::Io(std::io::Error::new(
                    e.kind(),
                    format!("write {}: {e}", out_path.display()),
                )))?;
            out.sync_all()
                .map_err(|e| PayloadError::Io(std::io::Error::new(
                    e.kind(),
                    format!("sync {}: {e}", out_path.display()),
                )))?;
            drop(out);
            // Confirm the file is now visible at the expected size.
            let on_disk = std::fs::metadata(out_path).map(|m| m.len()).unwrap_or(0);
            eprintln!(
                "[payload] wrote {} (on-disk {} bytes, expected {})",
                out_path.display(),
                on_disk,
                target.len(),
            );
        }
        #[cfg(unix)]
        {
            // Best-effort flush so subsequent reads from disk see the data.
            let _ = mmap.flush();
            drop(mmap);
            drop(out_file);
        }
        Ok(())
    }

    /// Read the raw (possibly compressed) bytes for a single op.
    pub fn read_op_body(&mut self, op: &InstallOperation) -> PayloadResult<Vec<u8>> {
        let offset = self.base + self.header.data_blob_offset + op.data_offset.unwrap_or_default();
        let len = op.data_length.unwrap_or_default();
        self.file.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; len as usize];
        self.file.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn apply_op(
        &mut self,
        partition: &str,
        idx: usize,
        op: &InstallOperation,
        dst: &mut [u8],
        source: Option<&[u8]>,
        block_size: u32,
    ) -> PayloadResult<()> {
        use install_operation::Type;
        let op_type = op.r#type();

        // Compressed / full ops: read the blob, verify hash, decompress,
        // scatter into destination extents.
        let is_full_op = matches!(
            op_type,
            Type::Replace | Type::ReplaceBz | Type::ReplaceXz | Type::Zero | Type::Discard
        );
        if is_full_op {
            let body = self.read_op_body(op)?;
            if let Some(hash) = &op.data_sha256_hash {
                verify_sha256(&body, hash, partition, idx)?;
            }
            let expected = extents_byte_length(&op.dst_extents, block_size);
            let decoded = decompress_op_body(op_type, &body, expected)?;
            scatter_to_extents(dst, &decoded, &op.dst_extents, block_size)?;
            return Ok(());
        }

        // Delta ops from here down — need a source image.
        let source = source.ok_or_else(|| {
            PayloadError::Unsupported(format!(
                "{partition} op #{idx} ({op_type:?}) is a delta op but no source image was provided"
            ))
        })?;

        match op_type {
            Type::SourceCopy => {
                // Blit source extents directly into destination extents.
                // The op body is empty.
                copy_source_extents(dst, source, op, block_size)?;
            }
            Type::SourceBsdiff | Type::BrotliBsdiff => {
                let body = self.read_op_body(op)?;
                if let Some(hash) = &op.data_sha256_hash {
                    verify_sha256(&body, hash, partition, idx)?;
                }
                // Both op types share the same BSDIFF40/BSDF2 dispatch —
                // the "brotli" bit is about the per-section compressor
                // *inside* the patch, which the applier auto-detects.
                apply_bsdiff_op(dst, source, &body, op, block_size)?;
            }
            Type::Puffdiff => {
                let body = self.read_op_body(op)?;
                if let Some(hash) = &op.data_sha256_hash {
                    verify_sha256(&body, hash, partition, idx)?;
                }
                apply_puffdiff_op(dst, source, &body, op, block_size)?;
            }
            Type::Zucchini => {
                let body = self.read_op_body(op)?;
                if let Some(hash) = &op.data_sha256_hash {
                    verify_sha256(&body, hash, partition, idx)?;
                }
                apply_zucchini_op(dst, source, &body, op, block_size)
                    .map_err(|e| {
                        PayloadError::Unsupported(format!(
                            "{partition} op #{idx}: {e}"
                        ))
                    })?;
            }
            Type::Lz4diffBsdiff | Type::Lz4diffPuffdiff => {
                return Err(PayloadError::Unsupported(format!(
                    "{partition} op #{idx}: {op_type:?} not yet ported"
                )));
            }
            Type::Move | Type::Bsdiff => {
                return Err(PayloadError::Unsupported(format!(
                    "{partition} op #{idx}: deprecated op {op_type:?} not handled"
                )));
            }
            _ => unreachable!("full ops handled above"),
        }

        Ok(())
    }
}

/// Implements SOURCE_COPY. Gathers every source extent into a single
/// contiguous buffer, then scatters that buffer across destination
/// extents. Equivalent to `dd if=<src_ext> of=<dst_ext>` for each pair.
fn copy_source_extents(
    dst: &mut [u8],
    src: &[u8],
    op: &InstallOperation,
    block_size: u32,
) -> PayloadResult<()> {
    let total_len = extents_byte_length(&op.src_extents, block_size);
    let mut gathered = Vec::with_capacity(total_len as usize);
    for ext in &op.src_extents {
        let start = ext.start_block.unwrap_or_default() * block_size as u64;
        let len = ext.num_blocks.unwrap_or_default() * block_size as u64;
        let end = start
            .checked_add(len)
            .ok_or_else(|| PayloadError::Unsupported("source extent overflow".into()))?;
        if end as usize > src.len() {
            return Err(PayloadError::Unsupported(format!(
                "source extent out of range: {start}..{end} vs src_len={}",
                src.len()
            )));
        }
        gathered.extend_from_slice(&src[start as usize..end as usize]);
    }

    if let Some(src_hash) = &op.src_sha256_hash {
        if !src_hash.is_empty() {
            // Upstream verifies src hash too; we do so to catch corrupt
            // source images early.
            verify_sha256(&gathered, src_hash, "(source_copy)", 0)?;
        }
    }

    scatter_to_extents(dst, &gathered, &op.dst_extents, block_size)
}

/// Implements SOURCE_BSDIFF / BROTLI_BSDIFF. Gathers the source
/// extents, applies either a BSDIFF40 or a BSDF2 patch, and scatters
/// the result into destination extents.
fn apply_bsdiff_op(
    dst: &mut [u8],
    src: &[u8],
    patch: &[u8],
    op: &InstallOperation,
    block_size: u32,
) -> PayloadResult<()> {
    // Gather source extents, then trim to src_length (update_engine
    // pads source blocks to block alignment; bsdiff only sees the real
    // payload).
    let src_total = extents_byte_length(&op.src_extents, block_size);
    let mut src_buf = Vec::with_capacity(src_total as usize);
    for ext in &op.src_extents {
        let start = ext.start_block.unwrap_or_default() * block_size as u64;
        let len = ext.num_blocks.unwrap_or_default() * block_size as u64;
        if (start + len) as usize > src.len() {
            return Err(PayloadError::Unsupported(
                "source extent beyond source image".into(),
            ));
        }
        src_buf.extend_from_slice(&src[start as usize..(start + len) as usize]);
    }
    if let Some(src_len) = op.src_length {
        src_buf.truncate(src_len as usize);
    }

    // Cross-check: if the manifest carries a source hash for this op,
    // catch source-gathering bugs HERE rather than silently producing
    // garbage bytes for bsdiff to scramble further.
    if let Some(src_hash) = &op.src_sha256_hash {
        if !src_hash.is_empty() {
            verify_sha256(&src_buf, src_hash, "(bsdiff src)", 0)?;
        }
    }

    // Target buffer is the exact dst_length (pre-padding). We pad with
    // zeros before scattering so each extent gets written in full.
    let dst_real_len = op
        .dst_length
        .unwrap_or_else(|| extents_byte_length(&op.dst_extents, block_size));
    let mut target = vec![0u8; dst_real_len as usize];
    apply_bsdiff_patch(&src_buf, patch, &mut target)?;

    let dst_total = extents_byte_length(&op.dst_extents, block_size) as usize;
    if target.len() < dst_total {
        target.resize(dst_total, 0);
    }
    scatter_to_extents(dst, &target, &op.dst_extents, block_size)
}

/// PUFFDIFF applier: puff the source view, run bsdiff in puff space,
/// then huff back to deflate bytes before scattering into the
/// destination extents.
fn apply_puffdiff_op(
    dst: &mut [u8],
    src: &[u8],
    patch: &[u8],
    op: &InstallOperation,
    block_size: u32,
) -> PayloadResult<()> {
    let src_total = extents_byte_length(&op.src_extents, block_size);
    let mut src_buf = Vec::with_capacity(src_total as usize);
    for ext in &op.src_extents {
        let start = ext.start_block.unwrap_or_default() * block_size as u64;
        let len = ext.num_blocks.unwrap_or_default() * block_size as u64;
        if (start + len) as usize > src.len() {
            return Err(PayloadError::Unsupported(
                "puffdiff source extent beyond source image".into(),
            ));
        }
        src_buf.extend_from_slice(&src[start as usize..(start + len) as usize]);
    }
    if let Some(src_len) = op.src_length {
        src_buf.truncate(src_len as usize);
    }
    if let Some(src_hash) = &op.src_sha256_hash {
        if !src_hash.is_empty() {
            verify_sha256(&src_buf, src_hash, "(puffdiff src)", 0)?;
        }
    }

    let mut target = crate::puffin::patch::apply_puff_patch(&src_buf, patch)?;

    let dst_real_len = op
        .dst_length
        .unwrap_or_else(|| extents_byte_length(&op.dst_extents, block_size));
    if target.len() < dst_real_len as usize {
        target.resize(dst_real_len as usize, 0);
    }
    let dst_total = extents_byte_length(&op.dst_extents, block_size) as usize;
    if target.len() < dst_total {
        target.resize(dst_total, 0);
    }
    scatter_to_extents(dst, &target, &op.dst_extents, block_size)
}

/// ZUCCHINI applier: gather source extents, run our pure-Rust
/// patch reader (NoOp / raw mode for now — disassembler-backed
/// elements bubble UnsupportedExeType which the caller surfaces),
/// scatter the result across destination extents. Same shape as
/// `apply_puffdiff_op` so progress + hashing stay consistent.
fn apply_zucchini_op(
    dst: &mut [u8],
    src: &[u8],
    patch: &[u8],
    op: &InstallOperation,
    block_size: u32,
) -> PayloadResult<()> {
    let src_total = extents_byte_length(&op.src_extents, block_size);
    let mut src_buf = Vec::with_capacity(src_total as usize);
    for ext in &op.src_extents {
        let start = ext.start_block.unwrap_or_default() * block_size as u64;
        let len = ext.num_blocks.unwrap_or_default() * block_size as u64;
        if (start + len) as usize > src.len() {
            return Err(PayloadError::Unsupported(
                "zucchini source extent beyond source image".into(),
            ));
        }
        src_buf.extend_from_slice(&src[start as usize..(start + len) as usize]);
    }
    if let Some(src_len) = op.src_length {
        src_buf.truncate(src_len as usize);
    }
    if let Some(src_hash) = &op.src_sha256_hash {
        if !src_hash.is_empty() {
            verify_sha256(&src_buf, src_hash, "(zucchini src)", 0)?;
        }
    }

    // AOSP's update_engine wraps the zucchini patch in brotli for
    // transit (see payload_consumer/zucchini_partition_writer.cc).
    // Detect the wrapper by sniffing for the raw 'Zucc' magic — if
    // it's there, the patch is already plain; otherwise feed it
    // through brotli first.
    let plain_patch: std::borrow::Cow<'_, [u8]> = if patch.len() >= 4 && &patch[..4] == b"Zucc" {
        std::borrow::Cow::Borrowed(patch)
    } else {
        let mut decompressed = Vec::with_capacity(patch.len() * 4);
        let mut reader = brotli::Decompressor::new(patch, 4096);
        std::io::Read::read_to_end(&mut reader, &mut decompressed)
            .map_err(|e| PayloadError::Unsupported(format!("zucchini brotli decode: {e}")))?;
        std::borrow::Cow::Owned(decompressed)
    };
    let mut target = crate::zucchini::apply::apply(&src_buf, &plain_patch)
        .map_err(|e| PayloadError::Unsupported(format!("zucchini apply: {e}")))?;

    let dst_real_len = op
        .dst_length
        .unwrap_or_else(|| extents_byte_length(&op.dst_extents, block_size));
    if target.len() < dst_real_len as usize {
        target.resize(dst_real_len as usize, 0);
    }
    let dst_total = extents_byte_length(&op.dst_extents, block_size) as usize;
    if target.len() < dst_total {
        target.resize(dst_total, 0);
    }
    scatter_to_extents(dst, &target, &op.dst_extents, block_size)
}

/// Convenience helper: extract every partition in the payload to
/// `out_dir`, naming each file `<partition>.img`. Progress callback is
/// invoked as `(global_fraction_done, current_partition_name)`.
pub fn extract_all(
    reader: &mut PayloadReader,
    out_dir: &Path,
    source_dir: Option<&Path>,
    mut on_progress: impl FnMut(f32, &str),
) -> PayloadResult<Vec<PathBuf>> {
    std::fs::create_dir_all(out_dir)?;
    let names: Vec<String> = reader
        .partition_names()
        .iter()
        .map(|s| s.to_string())
        .collect();
    let total = names.len().max(1) as f32;
    let mut written = Vec::with_capacity(names.len());

    for (i, name) in names.iter().enumerate() {
        let out_path = out_dir.join(format!("{name}.img"));
        let source_path = source_dir.map(|d| d.join(format!("{name}.img")));
        let source_ref: Option<&Path> = source_path
            .as_deref()
            .filter(|p| p.exists());
        on_progress(i as f32 / total, name);
        reader.extract_partition(name, &out_path, source_ref, |sub| {
            on_progress((i as f32 + sub) / total, name);
        })?;
        written.push(out_path);
    }
    on_progress(1.0, "");
    Ok(written)
}
