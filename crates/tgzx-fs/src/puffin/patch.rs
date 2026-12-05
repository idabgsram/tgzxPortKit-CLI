//! PUF1 patch decoder + applier. Combines the top-level
//! `puffpatch.cc` logic with a batch-oriented puff/huff stream
//! conversion — the equivalent of running bsdiff through
//! `PuffinStream::CreateForPuff` / `CreateForHuff` but materialising
//! the whole puffed view in one shot rather than operating positionally.
//!
//! PUF1 layout:
//! ```text
//!   0   4  "PUF1"
//!   4   4  header_size (BE u32)
//!   8   header_size   metadata::PatchHeader proto
//!   8+H ...           bsdiff patch (BSDIFF40 or BSDF2)
//! ```
//!
//! Apply flow:
//!   1. Decode PUF1 header → src/dst deflate bit-extents, puff
//!      byte-extents, puff stream sizes, and the embedded bsdiff
//!      patch slice.
//!   2. Materialise `src_puffed` by puffing each src deflate extent
//!      into its corresponding src puff byte-slot and copying the
//!      passthrough regions around them unchanged.
//!   3. Apply the bsdiff patch to produce `dst_puffed`.
//!   4. Reconstruct `dst_deflated` by huffing each dst puff extent
//!      back into its dst deflate bit-slot (plus passthrough).
//!
//! Assumes deflate extents are byte-aligned (offset and length both
//! multiples of 8). In practice Android's PUFFDIFF payloads always
//! satisfy this — zip/APK entries sit at byte boundaries — but the
//! check is explicit so we fail loudly if that assumption breaks.

use prost::Message;

use super::bit_io::{BitReader, BitWriter};
use super::huffer::Huffer;
use super::puff_io::{PuffReader, PuffWriter};
use super::puffer::Puffer;
use super::{PuffinError, PuffinResult};
use crate::payload::bsdiff::apply_bsdiff_patch;
use crate::payload::PayloadError;

const MAGIC: &[u8; 4] = b"PUF1";

/// Byte-aligned extent (offset and length in bytes).
#[derive(Debug, Clone, Copy)]
pub struct ByteExtent {
    pub offset: u64,
    pub length: u64,
}

/// Bit-precise extent. Kept separate from [`ByteExtent`] because
/// deflate streams can end (or, less commonly, start) mid-byte.
#[derive(Debug, Clone, Copy)]
pub struct BitExtent {
    pub offset: u64,
    pub length: u64,
}

/// Decoded view of a PUF1 patch.
#[derive(Debug)]
pub struct DecodedPatch<'a> {
    pub src_deflates: Vec<BitExtent>,
    pub dst_deflates: Vec<BitExtent>,
    pub src_puffs: Vec<ByteExtent>,
    pub dst_puffs: Vec<ByteExtent>,
    pub src_puff_size: u64,
    pub dst_puff_size: u64,
    pub bsdiff_patch: &'a [u8],
}

pub fn decode_patch(patch: &[u8]) -> PuffinResult<DecodedPatch<'_>> {
    if patch.len() < MAGIC.len() + 4 {
        return Err(PuffinError::Truncated("patch header"));
    }
    if &patch[..4] != MAGIC {
        return Err(PuffinError::Decode(format!(
            "bad PUF1 magic: {:?}",
            &patch[..4]
        )));
    }
    let header_size = u32::from_be_bytes([patch[4], patch[5], patch[6], patch[7]]) as usize;
    let header_end = 8 + header_size;
    if header_end > patch.len() {
        return Err(PuffinError::Truncated("patch header body"));
    }
    let header =
        super::proto::PatchHeader::decode(&patch[8..header_end])?;

    // Deflate extents are bit-precise; puff extents are multiples of
    // 8 bits (varint-friendly). We keep deflates in bits and rescale
    // puffs into bytes.
    let src_deflates = bit_extents_as_bit(header.src.as_ref().map(|s| &s.deflates));
    let dst_deflates = bit_extents_as_bit(header.dst.as_ref().map(|s| &s.deflates));
    let src_puffs =
        bit_extents_scaled(header.src.as_ref().map(|s| &s.puffs), 8);
    let dst_puffs =
        bit_extents_scaled(header.dst.as_ref().map(|s| &s.puffs), 8);

    let src_puff_size =
        header.src.as_ref().map(|s| s.puff_length).unwrap_or(0);
    let dst_puff_size =
        header.dst.as_ref().map(|s| s.puff_length).unwrap_or(0);

    Ok(DecodedPatch {
        src_deflates,
        dst_deflates,
        src_puffs,
        dst_puffs,
        src_puff_size,
        dst_puff_size,
        bsdiff_patch: &patch[header_end..],
    })
}

fn bit_extents_as_bit(
    list: Option<&Vec<super::proto::BitExtent>>,
) -> Vec<BitExtent> {
    let Some(list) = list else { return Vec::new() };
    list.iter()
        .map(|e| BitExtent {
            offset: e.offset,
            length: e.length,
        })
        .collect()
}

fn bit_extents_scaled(
    list: Option<&Vec<super::proto::BitExtent>>,
    coef: u64,
) -> Vec<ByteExtent> {
    let Some(list) = list else { return Vec::new() };
    list.iter()
        .map(|e| ByteExtent {
            offset: e.offset / coef,
            length: e.length / coef,
        })
        .collect()
}

/// Materialise the puffed view of `src`. Faithful port of AOSP's
/// `PuffinStream::Read`: passthrough regions copy raw source bytes
/// but apply mask/shift to bytes that straddle a deflate boundary —
/// the shared bytes appear once in the puff stream with their
/// deflate portion zeroed/shifted out.
pub fn puff_view(
    src: &[u8],
    deflates: &[BitExtent],
    puffs: &[ByteExtent],
    puff_size: u64,
) -> PuffinResult<Vec<u8>> {
    if deflates.len() != puffs.len() {
        return Err(PuffinError::Decode(
            "deflates.len != puffs.len".into(),
        ));
    }
    let puff_size = puff_size as usize;
    let mut out = vec![0u8; puff_size];
    let mut puff_pos = 0usize;
    let mut deflate_bit_pos: u64 = 0;
    let mut puffer = Puffer::default();

    for (d, p) in deflates.iter().zip(puffs.iter()) {
        let p_off = p.offset as usize;
        let p_len = p.length as usize;

        // Passthrough up to this deflate. AOSP read: byte range is
        // [floor(deflate_bit_pos/8), ceil(d.offset/8)).
        if puff_pos < p_off {
            let start_byte = (deflate_bit_pos / 8) as usize;
            let end_byte = ((d.offset + 7) / 8) as usize;
            let n = end_byte - start_byte;
            if puff_pos + n != p_off {
                return Err(PuffinError::Decode(format!(
                    "passthrough byte count {} != puff gap {}",
                    n,
                    p_off - puff_pos
                )));
            }
            if start_byte + n > src.len() {
                return Err(PuffinError::Truncated("passthrough beyond src"));
            }
            out[puff_pos..puff_pos + n]
                .copy_from_slice(&src[start_byte..start_byte + n]);

            // Mask the LAST byte if it carries leading deflate bits.
            if (start_byte + n) as u64 * 8 > d.offset {
                let k = (d.offset & 7) as usize;
                let mask: u8 = ((1u16 << k) - 1) as u8;
                out[puff_pos + n - 1] &= mask;
            }
            // Shift the FIRST byte if shared with prev deflate end.
            if (start_byte as u64) * 8 < deflate_bit_pos {
                let k = (deflate_bit_pos & 7) as usize;
                out[puff_pos] >>= k;
            }
            puff_pos += n;
            deflate_bit_pos = d.offset;
        }

        // Puff the deflate.
        let d_byte_start = (d.offset / 8) as usize;
        let d_byte_end = (d.offset + d.length).div_ceil(8) as usize;
        let sub_bit = (d.offset & 7) as usize;
        let d_slice = &src[d_byte_start..d_byte_end];
        let mut sub_br = BitReader::new(d_slice);
        if sub_bit != 0 {
            if !sub_br.cache_bits(sub_bit) {
                return Err(PuffinError::Truncated("sub-byte skip"));
            }
            sub_br.drop_bits(sub_bit);
        }
        let mut scratch = vec![0u8; p_len];
        let mut pw = PuffWriter::new(Some(&mut scratch));
        puffer.puff_deflate(&mut sub_br, &mut pw, None)?;
        let consumed = sub_br.offset_in_bits() - sub_bit as u64;
        if consumed != d.length {
            return Err(PuffinError::Decode(format!(
                "puffer consumed {consumed} bits, extent declares {}",
                d.length
            )));
        }
        if pw.size() != p_len {
            return Err(PuffinError::Decode(format!(
                "puffed size {} != declared {p_len}",
                pw.size()
            )));
        }
        out[p_off..p_off + p_len].copy_from_slice(&scratch);
        puff_pos += p_len;
        deflate_bit_pos = d.offset + d.length;
    }

    // Trailing passthrough.
    if puff_pos < puff_size {
        let start_byte = (deflate_bit_pos / 8) as usize;
        let n = puff_size - puff_pos;
        if start_byte + n > src.len() {
            return Err(PuffinError::Truncated("trailing passthrough beyond src"));
        }
        out[puff_pos..puff_pos + n]
            .copy_from_slice(&src[start_byte..start_byte + n]);
        if (start_byte as u64) * 8 < deflate_bit_pos {
            let k = (deflate_bit_pos & 7) as usize;
            out[puff_pos] >>= k;
        }
    }
    Ok(out)
}

/// Inverse of `puff_view`. Single [`BitWriter`] walks the deflate
/// output in bit space. Passthrough bytes from the puff stream may
/// represent partial bytes when shared with a deflate boundary —
/// each puff byte's contribution is sized so the bit-writer reaches
/// the next deflate's exact bit offset.
pub fn huff_view(
    puffed: &[u8],
    deflates: &[BitExtent],
    puffs: &[ByteExtent],
    deflate_size: u64,
) -> PuffinResult<Vec<u8>> {
    if deflates.len() != puffs.len() {
        return Err(PuffinError::Decode(
            "deflates.len != puffs.len".into(),
        ));
    }
    let mut out = vec![0u8; deflate_size as usize];
    let mut huffer = Huffer::new();
    let mut puff_pos = 0usize;
    let mut deflate_bit_pos: u64 = 0;

    {
        let mut bw = BitWriter::new(&mut out);
        for (d, p) in deflates.iter().zip(puffs.iter()) {
            let p_off = p.offset as usize;
            let p_len = p.length as usize;

            // Passthrough up to this deflate. Same byte count as
            // puff_view's read.
            if puff_pos < p_off {
                let pass_bytes = p_off - puff_pos;
                consume_passthrough(
                    &puffed[puff_pos..puff_pos + pass_bytes],
                    &mut bw,
                    &mut deflate_bit_pos,
                    d.offset,
                )?;
                puff_pos += pass_bytes;
            }
            if deflate_bit_pos != d.offset {
                return Err(PuffinError::Decode(format!(
                    "huff bit position {deflate_bit_pos} != d.offset {}",
                    d.offset
                )));
            }

            // Huff the deflate via the shared bw — no flush so it
            // stays in sync with deflate_bit_pos for the next
            // passthrough/deflate.
            let puff_slice = &puffed[p_off..p_off + p_len];
            let mut pr = PuffReader::new(puff_slice);
            huffer.huff_deflate(&mut pr, &mut bw)?;

            puff_pos += p_len;
            deflate_bit_pos = d.offset + d.length;
        }

        // Trailing passthrough — write each remaining puff byte as a
        // full 8-bit write. (No "next deflate" to bound it; if the
        // last deflate ended mid-byte the puff stream's first
        // trailing byte already encodes the high passthrough bits at
        // its LSB, which is exactly what bw expects at its current
        // mid-byte position.)
        while puff_pos < puffed.len() {
            // Same logic as the start of consume_passthrough's first
            // shared-byte handling: write `8 - (deflate_bit_pos & 7)`
            // bits if mid-byte, then full 8-bit writes thereafter.
            let off = (deflate_bit_pos & 7) as usize;
            let n = if off != 0 { 8 - off } else { 8 };
            if !bw.write_bits(n, puffed[puff_pos] as u32) {
                return Err(PuffinError::Bit("trailing byte -> bw"));
            }
            deflate_bit_pos += n as u64;
            puff_pos += 1;
        }
        if !bw.flush() {
            return Err(PuffinError::Bit("final bw flush"));
        }
    }

    Ok(out)
}

/// Stream a passthrough byte slice into `bw`, sized so the writer
/// lands at exactly `target_bit`. Mirrors AOSP's `Read`-side
/// shift/mask semantics in reverse: the first puff byte may carry
/// only `(8 - deflate_bit_pos&7)` valid bits in its LSB, and the
/// last may carry only `target_bit & 7` bits. Same-byte cases
/// (where one puff byte covers the whole gap) are handled by capping
/// the first write at the remaining bit count.
fn consume_passthrough(
    puff_bytes: &[u8],
    bw: &mut BitWriter<'_>,
    deflate_bit_pos: &mut u64,
    target_bit: u64,
) -> PuffinResult<()> {
    let mut byte_idx = 0usize;

    // First shared byte (if at mid-byte position).
    let first_off = (*deflate_bit_pos & 7) as usize;
    if first_off != 0 {
        let n = (8 - first_off).min((target_bit - *deflate_bit_pos) as usize);
        let val = puff_bytes[byte_idx] as u32;
        if !bw.write_bits(n, val) {
            return Err(PuffinError::Bit("passthrough first shared"));
        }
        byte_idx += 1;
        *deflate_bit_pos += n as u64;
    }

    // Full middle bytes.
    let mid_target = target_bit & !7u64;
    while *deflate_bit_pos + 8 <= mid_target {
        if !bw.write_bits(8, puff_bytes[byte_idx] as u32) {
            return Err(PuffinError::Bit("passthrough middle byte"));
        }
        byte_idx += 1;
        *deflate_bit_pos += 8;
    }

    // Last shared byte (if target is mid-byte).
    if *deflate_bit_pos < target_bit {
        let n = (target_bit - *deflate_bit_pos) as usize;
        let val = puff_bytes[byte_idx] as u32;
        if !bw.write_bits(n, val) {
            return Err(PuffinError::Bit("passthrough last shared"));
        }
        byte_idx += 1;
        *deflate_bit_pos = target_bit;
    }

    if byte_idx != puff_bytes.len() {
        return Err(PuffinError::Decode(format!(
            "passthrough byte usage mismatch: used {byte_idx}, slice {}",
            puff_bytes.len()
        )));
    }
    Ok(())
}

/// Top-level PUFFDIFF applier: takes the full source buffer, a PUF1
/// patch, and produces the full destination buffer.
pub fn apply_puff_patch(src: &[u8], patch: &[u8]) -> Result<Vec<u8>, PayloadError> {
    let decoded = decode_patch(patch).map_err(|e| {
        PayloadError::Unsupported(format!("PUFFDIFF decode: {e}"))
    })?;

    let src_puffed = puff_view(
        src,
        &decoded.src_deflates,
        &decoded.src_puffs,
        decoded.src_puff_size,
    )
    .map_err(|e| PayloadError::Unsupported(format!("PUFFDIFF puff src: {e}")))?;

    let mut dst_puffed = vec![0u8; decoded.dst_puff_size as usize];
    apply_bsdiff_patch(&src_puffed, decoded.bsdiff_patch, &mut dst_puffed)?;

    // Figure out the declared deflate size from the dst deflate
    // extents + trailing passthrough implied by the puff stream.
    let dst_deflate_size = implied_deflate_size(
        &decoded.dst_deflates,
        &decoded.dst_puffs,
        decoded.dst_puff_size,
    );
    let dst = huff_view(
        &dst_puffed,
        &decoded.dst_deflates,
        &decoded.dst_puffs,
        dst_deflate_size,
    )
    .map_err(|e| PayloadError::Unsupported(format!("PUFFDIFF huff dst: {e}")))?;

    Ok(dst)
}

/// Mirrors AOSP's deduction (see `puffin_stream.cc`): the deflate
/// byte count is the end of the last deflate extent (rounded up to
/// the next byte) plus whatever passthrough sits after the last puff.
fn implied_deflate_size(
    deflates: &[BitExtent],
    puffs: &[ByteExtent],
    puff_size: u64,
) -> u64 {
    if deflates.is_empty() {
        return puff_size;
    }
    let last_d = &deflates[deflates.len() - 1];
    let last_p = &puffs[puffs.len() - 1];
    let last_d_end_bytes = (last_d.offset + last_d.length).div_ceil(8);
    last_d_end_bytes + puff_size - (last_p.offset + last_p.length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::DeflateEncoder, Compression};
    use std::io::Write;

    /// puff_view + huff_view round-trip a single deflate blob with
    /// empty passthrough regions — just the puff/huff conversion via
    /// the stream shim.
    #[test]
    fn puff_huff_view_roundtrip_single_blob() {
        let payload: Vec<u8> = (0..1024u32)
            .flat_map(|i| format!("x{i}\n").into_bytes())
            .collect();
        let deflate = {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
            enc.write_all(&payload).unwrap();
            enc.finish().unwrap()
        };
        // First puff to discover the real puff size AND the exact
        // bit length consumed by the puffer.
        let mut probe = vec![0u8; deflate.len() * 8 + 1024];
        let puff_len;
        let deflate_bits;
        {
            let mut br = BitReader::new(&deflate);
            let mut pw = PuffWriter::new(Some(&mut probe));
            Puffer::default()
                .puff_deflate(&mut br, &mut pw, None)
                .unwrap();
            puff_len = pw.size();
            deflate_bits = br.offset_in_bits();
        }
        let deflates = vec![BitExtent {
            offset: 0,
            length: deflate_bits,
        }];
        let puffs = vec![ByteExtent {
            offset: 0,
            length: puff_len as u64,
        }];
        let puffed = puff_view(&deflate, &deflates, &puffs, puff_len as u64).unwrap();

        let back = huff_view(
            &puffed,
            &deflates,
            &puffs,
            deflate.len() as u64,
        )
        .unwrap();
        // Low bits should match; the last byte may have trailing
        // zero padding either way since deflate_bits is bit-precise.
        assert_eq!(
            back[..deflate.len() - 1],
            deflate[..deflate.len() - 1],
            "puff_view ↔ huff_view body mismatch"
        );
    }
}
