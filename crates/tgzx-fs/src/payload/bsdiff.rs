//! AOSP-flavoured bsdiff applier used by SOURCE_BSDIFF and BROTLI_BSDIFF.
//!
//! Chromium's `external/bsdiff` ships two on-disk formats:
//!
//! * **BSDIFF40** — original Colin Percival bsdiff-4.3 layout.
//!   Three bzip2 streams (control, diff, extra) glued together after
//!   a 32-byte header. `qbsdiff` decodes this out of the box but
//!   Android has been deprecating it for years.
//! * **BSDF2**    — Chromium's reshuffle that lets each of the three
//!   streams pick its own compressor (raw / bzip2 / brotli). Header
//!   layout:
//!   ```text
//!   0   5  "BSDF2"
//!   5   1  compressor_type(control)   (0=raw, 1=bz2, 2=brotli)
//!   6   1  compressor_type(diff)
//!   7   1  compressor_type(extra)
//!   8   8  LE u64 compressed control length
//!   16  8  LE u64 compressed diff length
//!   24  8  LE u64 new-file length (uncompressed)
//!   32  ...  <ctrl bytes> <diff bytes> <extra bytes>
//!   ```
//!   Both length fields at 8 and 16 are post-compression; `new_len`
//!   is the final target size.
//!
//! This module recognises both magics, decompresses the three streams,
//! then runs Colin Percival's standard bspatch loop against the source
//! buffer the caller hands us. No bsdiff40 re-assembly, no round-trip
//! through qbsdiff — keeps the hot loop small and auditable.

use std::io::Read;

use super::{PayloadError, PayloadResult};

const MAGIC_BSDIFF40: &[u8; 8] = b"BSDIFF40";
const MAGIC_BSDF2: &[u8; 5] = b"BSDF2";

/// Apply a BSDIFF40 or BSDF2 patch against `old`, writing the resulting
/// target bytes to `new`. `new.len()` must already be the expected
/// output size (callers preallocate so the block-device contract
/// is preserved).
pub fn apply_bsdiff_patch(old: &[u8], patch: &[u8], new: &mut [u8]) -> PayloadResult<()> {
    let (ctrl, diff, extra, new_len) = split_sections(patch)?;
    if new_len != new.len() as u64 {
        return Err(PayloadError::Unsupported(format!(
            "bsdiff: output size mismatch: patch says {}, buffer has {}",
            new_len,
            new.len()
        )));
    }
    apply_streams(old, &ctrl, &diff, &extra, new)
}

/// Decompress the three bsdiff streams and return them plus the
/// advertised output size.
fn split_sections(patch: &[u8]) -> PayloadResult<(Vec<u8>, Vec<u8>, Vec<u8>, u64)> {
    if patch.len() < 32 {
        return Err(PayloadError::Unsupported(format!(
            "bsdiff: patch too short ({} bytes)",
            patch.len()
        )));
    }

    if &patch[..8] == MAGIC_BSDIFF40 {
        // Legacy bzip2-everywhere layout.
        let ctrl_len = read_offtin(&patch[8..16]);
        let diff_len = read_offtin(&patch[16..24]);
        let new_len = read_offtin(&patch[24..32]);
        if ctrl_len < 0 || diff_len < 0 || new_len < 0 {
            return Err(PayloadError::Unsupported(
                "bsdiff: negative length in BSDIFF40 header".into(),
            ));
        }
        let base = 32usize;
        let ctrl_end = base + ctrl_len as usize;
        let diff_end = ctrl_end + diff_len as usize;
        if diff_end > patch.len() {
            return Err(PayloadError::Unsupported(
                "bsdiff: BSDIFF40 truncated".into(),
            ));
        }
        let ctrl = decompress_section(CompType::Bz2, &patch[base..ctrl_end])?;
        let diff = decompress_section(CompType::Bz2, &patch[ctrl_end..diff_end])?;
        let extra = decompress_section(CompType::Bz2, &patch[diff_end..])?;
        return Ok((ctrl, diff, extra, new_len as u64));
    }

    if &patch[..5] == MAGIC_BSDF2 {
        let ctype_ctrl = CompType::from_tag(patch[5])?;
        let ctype_diff = CompType::from_tag(patch[6])?;
        let ctype_extra = CompType::from_tag(patch[7])?;
        let ctrl_len = read_u64_le(&patch[8..16]);
        let diff_len = read_u64_le(&patch[16..24]);
        let new_len = read_u64_le(&patch[24..32]);

        let base = 32usize;
        let ctrl_end = base
            .checked_add(ctrl_len as usize)
            .ok_or_else(|| PayloadError::Unsupported("bsdiff: ctrl_len overflow".into()))?;
        let diff_end = ctrl_end
            .checked_add(diff_len as usize)
            .ok_or_else(|| PayloadError::Unsupported("bsdiff: diff_len overflow".into()))?;
        if diff_end > patch.len() {
            return Err(PayloadError::Unsupported(format!(
                "bsdiff: BSDF2 truncated: ctrl={ctrl_len} diff={diff_len} total={}",
                patch.len()
            )));
        }

        let ctrl = decompress_section(ctype_ctrl, &patch[base..ctrl_end])?;
        let diff = decompress_section(ctype_diff, &patch[ctrl_end..diff_end])?;
        let extra = decompress_section(ctype_extra, &patch[diff_end..])?;
        return Ok((ctrl, diff, extra, new_len));
    }

    Err(PayloadError::Unsupported(format!(
        "bsdiff: unknown magic {:02x?}",
        &patch[..8.min(patch.len())]
    )))
}

#[derive(Debug, Clone, Copy)]
enum CompType {
    Raw,
    Bz2,
    Brotli,
}

impl CompType {
    fn from_tag(b: u8) -> PayloadResult<Self> {
        match b {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Bz2),
            2 => Ok(Self::Brotli),
            other => Err(PayloadError::Unsupported(format!(
                "bsdiff: unknown BSDF2 compressor tag {other}"
            ))),
        }
    }
}

fn decompress_section(kind: CompType, src: &[u8]) -> PayloadResult<Vec<u8>> {
    match kind {
        CompType::Raw => Ok(src.to_vec()),
        CompType::Bz2 => {
            let mut out = Vec::new();
            let mut reader = bzip2_rs::DecoderReader::new(src);
            reader
                .read_to_end(&mut out)
                .map_err(|e| PayloadError::Unsupported(format!("bsdiff: bz2 decode: {e}")))?;
            Ok(out)
        }
        CompType::Brotli => {
            // Use the one-shot BrotliDecompress so buffering choices
            // in `Decompressor` can't truncate or mis-frame the output.
            let mut out = Vec::new();
            let mut reader = std::io::Cursor::new(src);
            brotli::BrotliDecompress(&mut reader, &mut out)
                .map_err(|e| PayloadError::Unsupported(format!("bsdiff: brotli decode: {e}")))?;
            Ok(out)
        }
    }
}

/// The actual bspatch loop. Reads 24-byte control triples and alternates
/// between "copy with delta overlay" and "copy literal from extra".
fn apply_streams(
    old: &[u8],
    ctrl: &[u8],
    diff: &[u8],
    extra: &[u8],
    new: &mut [u8],
) -> PayloadResult<()> {
    let mut old_pos: i64 = 0;
    let mut new_pos: i64 = 0;
    let new_len = new.len() as i64;

    let mut ctrl_cursor = 0usize;
    let mut diff_cursor = 0usize;
    let mut extra_cursor = 0usize;

    while new_pos < new_len {
        if ctrl_cursor + 24 > ctrl.len() {
            return Err(PayloadError::Unsupported(
                "bsdiff: ran out of control stream mid-patch".into(),
            ));
        }
        let diff_bytes = read_offtin(&ctrl[ctrl_cursor..ctrl_cursor + 8]);
        let extra_bytes = read_offtin(&ctrl[ctrl_cursor + 8..ctrl_cursor + 16]);
        let seek = read_offtin(&ctrl[ctrl_cursor + 16..ctrl_cursor + 24]);
        ctrl_cursor += 24;

        if diff_bytes < 0 || extra_bytes < 0 {
            return Err(PayloadError::Unsupported(
                "bsdiff: negative segment length in control stream".into(),
            ));
        }
        if new_pos + diff_bytes > new_len {
            return Err(PayloadError::Unsupported(
                "bsdiff: diff segment writes past new_len".into(),
            ));
        }
        if diff_cursor + diff_bytes as usize > diff.len() {
            return Err(PayloadError::Unsupported(
                "bsdiff: diff stream exhausted".into(),
            ));
        }

        // diff section: overlay diff stream onto old[old_pos..]
        for i in 0..diff_bytes as usize {
            let np = new_pos as usize + i;
            let op = old_pos + i as i64;
            let o = if op >= 0 && (op as usize) < old.len() {
                old[op as usize]
            } else {
                0
            };
            new[np] = o.wrapping_add(diff[diff_cursor + i]);
        }
        diff_cursor += diff_bytes as usize;
        new_pos += diff_bytes;
        old_pos += diff_bytes;

        if new_pos + extra_bytes > new_len {
            return Err(PayloadError::Unsupported(
                "bsdiff: extra segment writes past new_len".into(),
            ));
        }
        if extra_cursor + extra_bytes as usize > extra.len() {
            return Err(PayloadError::Unsupported(
                "bsdiff: extra stream exhausted".into(),
            ));
        }
        // extra section: raw literal bytes from extra stream
        new[new_pos as usize..new_pos as usize + extra_bytes as usize]
            .copy_from_slice(&extra[extra_cursor..extra_cursor + extra_bytes as usize]);
        extra_cursor += extra_bytes as usize;
        new_pos += extra_bytes;
        old_pos += seek;
    }
    Ok(())
}

/// bsdiff "offtin": signed 64-bit integer stored little-endian with the
/// MSB of the final byte reserved as the sign bit (sign-magnitude, not
/// two's complement). Callers always pass exactly 8 bytes.
fn read_offtin(b: &[u8]) -> i64 {
    debug_assert_eq!(b.len(), 8);
    let mut y: i64 = b[7] as i64 & 0x7F;
    for i in (0..=6).rev() {
        y = (y << 8) | b[i] as i64;
    }
    if b[7] & 0x80 != 0 {
        -y
    } else {
        y
    }
}

fn read_u64_le(b: &[u8]) -> u64 {
    debug_assert!(b.len() >= 8);
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&b[..8]);
    u64::from_le_bytes(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offtin_positive() {
        assert_eq!(read_offtin(&[0x12, 0, 0, 0, 0, 0, 0, 0]), 18);
        assert_eq!(read_offtin(&[0x00, 0x30, 0, 0, 0, 0, 0, 0]), 0x3000);
    }

    #[test]
    fn offtin_negative() {
        // -5 = 0x05 magnitude with sign bit set
        assert_eq!(read_offtin(&[0x05, 0, 0, 0, 0, 0, 0, 0x80]), -5);
    }

    #[test]
    fn identity_patch() {
        // Build a minimal BSDF2 patch that copies `old` unchanged.
        // ctrl:  (copy_len=4, extra_len=0, seek=0)
        // diff:  4 zero bytes (delta = 0)
        // extra: empty
        let old = [1u8, 2, 3, 4];
        let mut ctrl = Vec::new();
        for v in [4i64, 0, 0] {
            ctrl.extend_from_slice(&v.to_le_bytes());
        }
        let diff = vec![0u8; 4];
        let extra: Vec<u8> = Vec::new();

        let mut patch = Vec::new();
        patch.extend_from_slice(MAGIC_BSDF2);
        patch.push(0); // ctrl raw
        patch.push(0); // diff raw
        patch.push(0); // extra raw
        patch.extend_from_slice(&(ctrl.len() as u64).to_le_bytes());
        patch.extend_from_slice(&(diff.len() as u64).to_le_bytes());
        patch.extend_from_slice(&(old.len() as u64).to_le_bytes());
        patch.extend_from_slice(&ctrl);
        patch.extend_from_slice(&diff);
        patch.extend_from_slice(&extra);

        let mut out = vec![0u8; 4];
        apply_bsdiff_patch(&old, &patch, &mut out).unwrap();
        assert_eq!(out, old);
    }
}
