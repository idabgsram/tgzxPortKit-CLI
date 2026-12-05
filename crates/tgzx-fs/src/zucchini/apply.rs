//! Apply a parsed Zucchini patch to a source buffer, producing the
//! new buffer. NoOp (raw, no-disassembler) elements are fully
//! supported; non-NoOp elements bubble an
//! `UnsupportedExeType(...)` error so the caller can fall back.
//!
//! Algorithm follows `ApplyEquivalenceAndExtraData` +
//! `ApplyRawDelta` from Chromium's `zucchini_apply.cc`. Reference
//! correction is skipped (NoOp's `reference_delta` stream is
//! always empty + `pool_count == 0`).

use super::aarch64;
use super::elf::Elf64;
use super::patch::{
    ElementHeader, ElementStreams, ParsedPatch, ZucchiniError, EXE_TYPE_EA64,
};
use super::references::{
    apply_reference_correction, build_new_pool, decode_reference_pools, extract_and_pool,
    EquivalenceIndex, FileEquivalence,
};
use super::varint::{read_varint, read_varuint};

/// Top-level entry: apply `patch` against `old`, returning the new
/// buffer. Validates the file-level header's `old_size`/`old_crc`
/// against `old` and the produced buffer's `new_size`/`new_crc`
/// against the patch's claimed values.
pub fn apply(old: &[u8], patch_bytes: &[u8]) -> Result<Vec<u8>, ZucchiniError> {
    let parsed = ParsedPatch::parse(patch_bytes)?;
    apply_parsed(old, &parsed)
}

pub fn apply_parsed(old: &[u8], parsed: &ParsedPatch<'_>) -> Result<Vec<u8>, ZucchiniError> {
    let header = &parsed.header;
    if old.len() != header.old_size as usize {
        return Err(ZucchiniError::SizeMismatch {
            kind: "old",
            expected: header.old_size,
            got: old.len(),
        });
    }
    let actual_old_crc = crc32(old);
    if actual_old_crc != header.old_crc {
        return Err(ZucchiniError::CrcMismatch {
            kind: "old",
            expected: header.old_crc,
            got: actual_old_crc,
        });
    }

    // Allocate the full output up-front. Each element writes to a
    // contiguous region of it identified by `new_offset`/`new_length`.
    let mut new_buf = vec![0u8; header.new_size as usize];

    for (elem_hdr, streams) in &parsed.elements {
        if elem_hdr.is_noop() {
            if !streams.reference_delta.is_empty() || !streams.reference_pools.is_empty() {
                return Err(ZucchiniError::Decode(
                    "NoOp element carries reference data — corrupt patch?".into(),
                ));
            }
            apply_element(old, elem_hdr, streams, &mut new_buf)?;
        } else if elem_hdr.exe_type == EXE_TYPE_EA64 {
            // Phase 2 scaffolding (ELF64 parser, AArch64 decoder,
            // target pools, reference-correction pass) is all
            // present, but bit-exact wire-format compatibility
            // with Chromium's `zucchini_apply.cc` is not yet
            // achieved — the encode step produces out-of-range
            // branch offsets on real AOSP patches. Dispatch is
            // gated behind an env flag so experimentation can
            // continue without breaking the main extract path.
            if std::env::var("TGZX_ZUCCHINI_EA64").is_ok() {
                apply_element_ea64(old, elem_hdr, streams, &mut new_buf)?;
            } else {
                return Err(ZucchiniError::UnsupportedExeType(elem_hdr.exe_type));
            }
        } else {
            return Err(ZucchiniError::UnsupportedExeType(elem_hdr.exe_type));
        }
    }

    let actual_new_crc = crc32(&new_buf);
    if actual_new_crc != header.new_crc {
        return Err(ZucchiniError::CrcMismatch {
            kind: "new",
            expected: header.new_crc,
            got: actual_new_crc,
        });
    }
    Ok(new_buf)
}

/// Materialise one element's slice of `new_buf`.
fn apply_element(
    old: &[u8],
    hdr: &ElementHeader,
    streams: &ElementStreams<'_>,
    new_buf: &mut [u8],
) -> Result<(), ZucchiniError> {
    let new_off = hdr.new_offset as usize;
    let new_len = hdr.new_length as usize;
    let old_off = hdr.old_offset as usize;
    let old_len = hdr.old_length as usize;

    if new_off + new_len > new_buf.len() {
        return Err(ZucchiniError::Decode(format!(
            "element new range {new_off}..{} exceeds new buffer {}",
            new_off + new_len,
            new_buf.len()
        )));
    }
    if old_off + old_len > old.len() {
        return Err(ZucchiniError::Decode(format!(
            "element old range {old_off}..{} exceeds old buffer {}",
            old_off + old_len,
            old.len()
        )));
    }

    // Decode all equivalences up-front — we need to walk them twice
    // (once for extra-data interleave, once for raw_delta address
    // lookups), and there are usually only thousands of them.
    let equivalences = decode_equivalences(streams, old_len)?;

    // ── Stage 1: equivalences + extra_data ──
    let elem_dst = &mut new_buf[new_off..new_off + new_len];
    let elem_src = &old[old_off..old_off + old_len];
    let mut dst = 0usize;
    let mut extra_cursor = 0usize;
    for eq in &equivalences {
        // gap before this equivalence is filled from extra_data.
        if eq.dst > dst {
            let gap = eq.dst - dst;
            if extra_cursor + gap > streams.extra_data.len() {
                return Err(ZucchiniError::Decode(
                    "extra_data exhausted before equivalences consumed".into(),
                ));
            }
            elem_dst[dst..dst + gap]
                .copy_from_slice(&streams.extra_data[extra_cursor..extra_cursor + gap]);
            extra_cursor += gap;
            dst += gap;
        } else if eq.dst < dst {
            return Err(ZucchiniError::Decode(format!(
                "equivalence dst={} overlaps already-written {}",
                eq.dst, dst
            )));
        }
        if eq.src + eq.length > elem_src.len() {
            return Err(ZucchiniError::Decode(format!(
                "equivalence src out of bounds: {}+{} > {}",
                eq.src,
                eq.length,
                elem_src.len()
            )));
        }
        elem_dst[dst..dst + eq.length]
            .copy_from_slice(&elem_src[eq.src..eq.src + eq.length]);
        dst += eq.length;
    }
    // Trailing extra_data fills anything past the last equivalence.
    if dst < new_len {
        let tail = new_len - dst;
        if extra_cursor + tail != streams.extra_data.len() {
            return Err(ZucchiniError::Decode(format!(
                "extra_data size mismatch: have {} bytes, need {}",
                streams.extra_data.len() - extra_cursor,
                tail
            )));
        }
        elem_dst[dst..].copy_from_slice(&streams.extra_data[extra_cursor..]);
    } else if extra_cursor != streams.extra_data.len() {
        return Err(ZucchiniError::Decode(format!(
            "{} extra_data bytes left over after equivalences",
            streams.extra_data.len() - extra_cursor
        )));
    }

    // ── Stage 2: raw_delta byte-level corrections ──
    // `copy_offset` addresses bytes inside the *concatenation* of
    // equivalence destinations (NOT the whole element) — see the
    // patch_reader.cc comment "compensation = copy_offset + 1".
    let mut skip_cursor = 0usize;
    let mut diff_cursor = 0usize;
    let mut abs_co: u64 = 0;
    let mut equiv_idx = 0usize;
    let mut equiv_base: u64 = 0;
    while skip_cursor < streams.raw_delta_skip.len() {
        let (skip_delta, used) =
            read_varuint(&streams.raw_delta_skip[skip_cursor..]).map_err(|e| {
                ZucchiniError::Decode(format!("raw_delta skip varuint: {:?}", e))
            })?;
        skip_cursor += used;
        if diff_cursor >= streams.raw_delta_diff.len() {
            return Err(ZucchiniError::Decode(
                "raw_delta diff exhausted before skip".into(),
            ));
        }
        let diff_byte = streams.raw_delta_diff[diff_cursor];
        diff_cursor += 1;
        // Locate the equivalence that contains `abs_co`.
        abs_co = abs_co
            .checked_add(skip_delta)
            .ok_or_else(|| ZucchiniError::Decode("raw_delta skip overflow".into()))?;
        while equiv_idx < equivalences.len()
            && abs_co >= equiv_base + equivalences[equiv_idx].length as u64
        {
            equiv_base += equivalences[equiv_idx].length as u64;
            equiv_idx += 1;
        }
        if equiv_idx >= equivalences.len() {
            return Err(ZucchiniError::Decode(format!(
                "raw_delta copy_offset {abs_co} past last equivalence"
            )));
        }
        let inside = (abs_co - equiv_base) as usize;
        let target = equivalences[equiv_idx].dst + inside;
        if target >= elem_dst.len() {
            return Err(ZucchiniError::Decode(format!(
                "raw_delta target {target} >= element new_len {}",
                elem_dst.len()
            )));
        }
        elem_dst[target] = elem_dst[target].wrapping_add(diff_byte);
        // -1 bias bakes into the next iteration (see C++ source).
        abs_co = abs_co.wrapping_add(1);
    }
    if diff_cursor != streams.raw_delta_diff.len() {
        return Err(ZucchiniError::Decode(format!(
            "{} raw_delta diff bytes left over",
            streams.raw_delta_diff.len() - diff_cursor
        )));
    }
    Ok(())
}

/// EA64 element: run the NoOp stages, then the AArch64
/// reference-correction pass. Requires the element slices of both
/// old and new (post-apply) to parse as valid ELF64.
fn apply_element_ea64(
    old: &[u8],
    hdr: &ElementHeader,
    streams: &ElementStreams<'_>,
    new_buf: &mut [u8],
) -> Result<(), ZucchiniError> {
    // Stages 1 + 2 (equivalences, extra_data, raw_delta) exactly as
    // NoOp does — references get fixed up afterwards.
    apply_element(old, hdr, streams, new_buf)?;

    let old_off = hdr.old_offset as usize;
    let old_len = hdr.old_length as usize;
    let new_off = hdr.new_offset as usize;
    let new_len = hdr.new_length as usize;
    let elem_src = &old[old_off..old_off + old_len];

    // The element bytes themselves must be valid ELF64.
    let old_elf = Elf64::parse(elem_src)
        .map_err(|e| ZucchiniError::Decode(format!("EA64 old ELF parse: {e}")))?;
    let new_elf = Elf64::parse(&new_buf[new_off..new_off + new_len])
        .map_err(|e| ZucchiniError::Decode(format!("EA64 new ELF parse: {e}")))?;

    // Re-decode equivalences (element-local, already validated by
    // apply_element above). Convert to FileEquivalence flavour.
    let equivs_elem = decode_equivalences(streams, old_len)?;
    let equivs: Vec<FileEquivalence> = equivs_elem
        .iter()
        .map(|e| FileEquivalence {
            src_file_off: e.src as u64,
            dst_file_off: e.dst as u64,
            length: e.length as u64,
        })
        .collect();
    let equiv_idx = EquivalenceIndex::new(equivs);

    let _ = extract_and_pool; // retained for other callers

    let old_refs = aarch64::extract_references(elem_src, &old_elf);
    let new_refs =
        aarch64::extract_references(&new_buf[new_off..new_off + new_len], &new_elf);

    // Per Chromium `disassembler_elf_aarch64`: all three
    // reference types (Immd14/19/26) share a single pool
    // (`kPoolRel32`). The patch emits one `(tag, extras)` entry
    // per pool — for AArch64 pool_count is 3 but only the Rel32
    // pool carries extras; the others are empty. Merge all
    // extras — empty streams contribute nothing.
    let mut extras_all: Vec<u64> = Vec::new();
    for (_tag, buf) in &streams.reference_pools {
        extras_all.extend(decode_reference_pools(buf)?);
    }

    // Build the unified new target pool.
    let mut old_targets: Vec<u64> = old_refs.iter().map(|r| r.target).collect();
    old_targets.sort_unstable();
    old_targets.dedup();
    let projected: Vec<u64> = old_targets
        .iter()
        .filter_map(|&t| equiv_idx.project_forward(t))
        .collect();
    let new_pool = build_new_pool(projected, extras_all);

    apply_reference_correction(
        &mut new_buf[new_off..new_off + new_len],
        0,
        &old_refs,
        &new_refs,
        &new_pool,
        &equiv_idx,
        streams.reference_delta,
    )?;
    Ok(())
}

/// One equivalence triple, fully resolved — `src`/`dst` are byte
/// offsets into the ELEMENT (not into old/new globally) and
/// `length` is the run length.
#[derive(Debug, Clone, Copy)]
struct Equivalence {
    src: usize,
    dst: usize,
    length: usize,
}

/// Decode the three parallel equivalence streams into a single
/// flat list. Validates total length sum vs element new_length —
/// extra_data must fill the rest.
fn decode_equivalences(
    s: &ElementStreams<'_>,
    old_len: usize,
) -> Result<Vec<Equivalence>, ZucchiniError> {
    let mut src_cur = 0usize;
    let mut dst_cur = 0usize;
    let mut cnt_cur = 0usize;
    let mut prev_src: i64 = 0;
    let mut prev_dst: u64 = 0;
    let mut out: Vec<Equivalence> = Vec::new();
    while cnt_cur < s.equiv_copy_count.len() {
        let (length, used) = read_varuint(&s.equiv_copy_count[cnt_cur..]).map_err(|e| {
            ZucchiniError::Decode(format!("equiv copy_count: {:?}", e))
        })?;
        cnt_cur += used;
        let (src_diff, used) = read_varint(&s.equiv_src_skip[src_cur..]).map_err(|e| {
            ZucchiniError::Decode(format!("equiv src_skip: {:?}", e))
        })?;
        src_cur += used;
        let (dst_diff, used) = read_varuint(&s.equiv_dst_skip[dst_cur..]).map_err(|e| {
            ZucchiniError::Decode(format!("equiv dst_skip: {:?}", e))
        })?;
        dst_cur += used;

        let src_off = prev_src + src_diff;
        if src_off < 0 {
            return Err(ZucchiniError::Decode(format!(
                "equiv src offset went negative: prev={} diff={}",
                prev_src, src_diff
            )));
        }
        let src = src_off as usize;
        let dst = (prev_dst + dst_diff) as usize;
        if src + length as usize > old_len {
            return Err(ZucchiniError::Decode(format!(
                "equiv src {}+{} exceeds element old_len {}",
                src, length, old_len
            )));
        }
        out.push(Equivalence {
            src,
            dst,
            length: length as usize,
        });
        prev_src = src_off + length as i64;
        prev_dst = (dst as u64) + length;
    }
    // Final: src/dst skip streams must also be exactly drained.
    if src_cur != s.equiv_src_skip.len() {
        return Err(ZucchiniError::Decode("equiv src_skip stream not drained".into()));
    }
    if dst_cur != s.equiv_dst_skip.len() {
        return Err(ZucchiniError::Decode("equiv dst_skip stream not drained".into()));
    }
    Ok(out)
}

// ── CRC-32 (IEEE / zlib polynomial 0xEDB88320) ────────────────────

fn crc32(buf: &[u8]) -> u32 {
    let table = crc32_table();
    let mut crc = !0u32;
    for &b in buf {
        let idx = ((crc ^ b as u32) & 0xFF) as usize;
        crc = (crc >> 8) ^ table[idx];
    }
    !crc
}

fn crc32_table() -> &'static [u32; 256] {
    use std::sync::OnceLock;
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for i in 0u32..256 {
            let mut c = i;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB88320 ^ (c >> 1) } else { c >> 1 };
            }
            t[i as usize] = c;
        }
        t
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal NoOp patch by hand and round-trip apply
    /// against a known-good source. Exercises every parser path
    /// (header, element header, all 7 streams, pool_count=0).
    /// Produces a 12-byte "new" from a 12-byte "old" via:
    ///   - one equivalence of length 4 at src=0, dst=0
    ///   - extra_data fills bytes [4..8] with chosen content
    ///   - one equivalence of length 4 at src=8, dst=8
    ///   - one raw_delta correction at copy_offset=2 with diff=+1
    #[test]
    fn noop_apply_roundtrip_minimal() {
        let old: Vec<u8> = (0u8..12).collect(); // 0,1,2,...,11
        // Expected new bytes:
        //  [0..4)   -> from old[0..4]   = [0,1,2,3]   then raw_delta @co=2 +1 -> [0,1,3,3]
        //  [4..8)   -> extra            = [0xFF,0xEE,0xDD,0xCC]
        //  [8..12)  -> from old[8..12]  = [8,9,10,11]
        let expected: Vec<u8> = vec![0, 1, 3, 3, 0xFF, 0xEE, 0xDD, 0xCC, 8, 9, 10, 11];

        // ── Build streams ──
        // equivalences: two of length 4
        // src_skip varint stream (signed): first eq src=0 -> diff 0; second eq src=8 -> prev_src+length=4, diff=4
        let equiv_src_skip: Vec<u8> = vec![
            zigzag_encode_signed(0)[0], // 0
            zigzag_encode_signed(4)[0], // 4 -> 8 in zig-zag
        ];
        // dst_skip varuint stream (unsigned): first eq dst=0 -> diff 0; second eq dst=8 -> prev_dst+length=4, diff=4
        let equiv_dst_skip: Vec<u8> = vec![0, 4];
        // copy_count varuint: 4, 4
        let equiv_copy_count: Vec<u8> = vec![4, 4];
        let extra_data: Vec<u8> = vec![0xFF, 0xEE, 0xDD, 0xCC];
        // raw_delta: one entry at copy_offset=2, diff=+1
        // Wire format: skip = co (varuint), diff = i8 byte.
        let raw_delta_skip: Vec<u8> = vec![2];
        let raw_delta_diff: Vec<u8> = vec![1];
        let reference_delta: Vec<u8> = vec![];

        // ── Build patch buffer ──
        let mut patch = Vec::new();
        patch.extend_from_slice(b"Zucc"); // magic
        patch.extend_from_slice(&1u16.to_le_bytes()); // major
        patch.extend_from_slice(&0u16.to_le_bytes()); // minor
        patch.extend_from_slice(&(old.len() as u32).to_le_bytes());
        patch.extend_from_slice(&crc32(&old).to_le_bytes());
        patch.extend_from_slice(&(expected.len() as u32).to_le_bytes());
        patch.extend_from_slice(&crc32(&expected).to_le_bytes());
        // element_count
        patch.extend_from_slice(&1u32.to_le_bytes());
        // element header
        patch.extend_from_slice(&0u32.to_le_bytes()); // old_offset
        patch.extend_from_slice(&(old.len() as u32).to_le_bytes()); // old_length
        patch.extend_from_slice(&0u32.to_le_bytes()); // new_offset
        patch.extend_from_slice(&(expected.len() as u32).to_le_bytes()); // new_length
        patch.extend_from_slice(b"NoOp"); // exe_type
        patch.extend_from_slice(&0u16.to_le_bytes()); // disasm_version
        // 7 lp buffers
        for s in &[
            &equiv_src_skip[..],
            &equiv_dst_skip[..],
            &equiv_copy_count[..],
            &extra_data[..],
            &raw_delta_skip[..],
            &raw_delta_diff[..],
            &reference_delta[..],
        ] {
            patch.extend_from_slice(&(s.len() as u32).to_le_bytes());
            patch.extend_from_slice(s);
        }
        // pool_count
        patch.extend_from_slice(&0u32.to_le_bytes());

        let got = apply(&old, &patch).expect("apply");
        assert_eq!(got, expected);
    }

    /// Tiny helper to encode a single small signed varint. Only
    /// covers values whose zig-zag form fits in 7 bits — enough for
    /// the unit test.
    fn zigzag_encode_signed(v: i64) -> Vec<u8> {
        let zig = if v < 0 { ((!v) << 1) | 1 } else { v << 1 } as u64;
        let mut out = Vec::new();
        let mut x = zig;
        while x >= 0x80 {
            out.push(((x & 0x7F) | 0x80) as u8);
            x >>= 7;
        }
        out.push(x as u8);
        out
    }

    #[test]
    fn rejects_unknown_exe_type() {
        // Same as roundtrip but with exe_type "Win2"
        let old = vec![0u8; 4];
        let mut patch = Vec::new();
        patch.extend_from_slice(b"Zucc");
        patch.extend_from_slice(&1u16.to_le_bytes());
        patch.extend_from_slice(&0u16.to_le_bytes());
        patch.extend_from_slice(&4u32.to_le_bytes());
        patch.extend_from_slice(&crc32(&old).to_le_bytes());
        patch.extend_from_slice(&4u32.to_le_bytes());
        patch.extend_from_slice(&crc32(&old).to_le_bytes());
        patch.extend_from_slice(&1u32.to_le_bytes());
        patch.extend_from_slice(&0u32.to_le_bytes());
        patch.extend_from_slice(&4u32.to_le_bytes());
        patch.extend_from_slice(&0u32.to_le_bytes());
        patch.extend_from_slice(&4u32.to_le_bytes());
        patch.extend_from_slice(b"Win2");
        patch.extend_from_slice(&1u16.to_le_bytes());
        for _ in 0..7 {
            patch.extend_from_slice(&0u32.to_le_bytes());
        }
        patch.extend_from_slice(&0u32.to_le_bytes());

        let err = apply(&old, &patch).unwrap_err();
        assert!(matches!(err, ZucchiniError::UnsupportedExeType(t) if &t == b"Win2"));
    }
}
