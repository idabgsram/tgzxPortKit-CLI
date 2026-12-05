//! AArch64 PC-relative reference extractor + re-encoder.
//!
//! Matches the three reference groups that Chromium's
//! `disassembler_elf_aarch64.cc` tracks:
//!
//! | Group   | Instructions      | Mask        | Pattern    | Imm bits | Range |
//! |---------|-------------------|-------------|------------|----------|-------|
//! | Immd14  | TBZ, TBNZ         | 0x7E000000  | 0x36000000 | [18:5]   | ±32KB |
//! | Immd19  | B.cond, CBZ, CBNZ | mixed       | (see below)| [23:5]   | ±1MB  |
//! | Immd26  | B, BL             | 0x7C000000  | 0x14000000 | [25:0]   | ±128MB|
//!
//! For Immd19 we OR together three mask/pattern pairs:
//!   - B.cond:  mask 0xFF000010, pattern 0x54000000
//!   - CBZ/CBNZ: mask 0x7E000000, pattern 0x34000000
//!
//! Each instruction is 32-bit little-endian. Immediates are signed,
//! shift-left-2 (all branch targets are 4-byte aligned), and
//! PC-relative to the instruction's own address.
//!
//! Zucchini stores each reference as `(file_offset_of_instruction,
//! target_file_offset)`. The decoder returns both parts so the
//! caller can match targets by file offset across old/new images.
//!
//! Re-encode path (`encode_*`) is the inverse — given a new target
//! file offset, it rewrites the immediate field of the existing
//! instruction word. Used by the reference-aware applier when a
//! reference's target was equivalence-mapped.

use super::elf::Elf64;

/// One PC-relative reference found in an AArch64 executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AArch64Ref {
    pub group: Imm,
    /// File offset of the 32-bit instruction word.
    pub file_offset: u64,
    /// File offset of the branch target (already resolved via
    /// exec-segment VA↔offset mapping). `None` when the branch
    /// lands outside any executable segment — those references
    /// are skipped entirely (Chromium does the same).
    pub target: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Imm {
    Immd14,
    Immd19,
    Immd26,
}

/// Extract every PC-relative branch reference from the image's
/// executable segments. Yielded in file-offset order, stable
/// across parse of identical inputs — required for Zucchini's
/// target-pool matching.
pub fn extract_references(image: &[u8], elf: &Elf64) -> Vec<AArch64Ref> {
    let mut out = Vec::new();
    for seg in &elf.exec_segments {
        let start = seg.file_offset as usize;
        let size = (seg.file_size as usize) & !3;
        for rel in (0..size).step_by(4) {
            let o = start + rel;
            let w = u32::from_le_bytes(image[o..o + 4].try_into().unwrap());
            let pc_off = seg.file_offset + rel as u64;
            let pc_va = seg.vaddr + rel as u64;
            if let Some((group, target_va)) = decode(w, pc_va) {
                if let Some(target_off) = elf.exec_file_offset_of_va(target_va) {
                    out.push(AArch64Ref {
                        group,
                        file_offset: pc_off,
                        target: target_off,
                    });
                }
            }
        }
    }
    out
}

/// Decode a single AArch64 instruction word. Returns the
/// reference group + absolute target virtual address, or None if
/// it isn't a recognised PC-relative branch.
pub fn decode(word: u32, pc_va: u64) -> Option<(Imm, u64)> {
    // B / BL — mask 0x7C000000, pattern 0x14000000
    if (word & 0x7C00_0000) == 0x1400_0000 {
        let imm26 = word & 0x03FF_FFFF;
        let offset = sign_extend(imm26 as i64, 26) << 2;
        return Some((Imm::Immd26, pc_va.wrapping_add(offset as u64)));
    }
    // B.cond — mask 0xFF000010, pattern 0x54000000
    if (word & 0xFF00_0010) == 0x5400_0000 {
        let imm19 = (word >> 5) & 0x7_FFFF;
        let offset = sign_extend(imm19 as i64, 19) << 2;
        return Some((Imm::Immd19, pc_va.wrapping_add(offset as u64)));
    }
    // CBZ / CBNZ — mask 0x7E000000, pattern 0x34000000
    if (word & 0x7E00_0000) == 0x3400_0000 {
        let imm19 = (word >> 5) & 0x7_FFFF;
        let offset = sign_extend(imm19 as i64, 19) << 2;
        return Some((Imm::Immd19, pc_va.wrapping_add(offset as u64)));
    }
    // TBZ / TBNZ — mask 0x7E000000, pattern 0x36000000
    if (word & 0x7E00_0000) == 0x3600_0000 {
        let imm14 = (word >> 5) & 0x3FFF;
        let offset = sign_extend(imm14 as i64, 14) << 2;
        return Some((Imm::Immd14, pc_va.wrapping_add(offset as u64)));
    }
    None
}

/// Inverse of `decode`: rewrite the immediate field of a known
/// instruction word so its target becomes `new_target_va`. Does
/// not change the opcode; the reference group must match what
/// `decode` originally returned. Returns Err if the new offset
/// doesn't fit the immediate width.
pub fn encode(
    word: u32,
    pc_va: u64,
    group: Imm,
    new_target_va: u64,
) -> Result<u32, EncodeError> {
    let raw_offset = (new_target_va as i64).wrapping_sub(pc_va as i64);
    if raw_offset & 0b11 != 0 {
        return Err(EncodeError::UnalignedTarget);
    }
    let words = raw_offset >> 2;
    match group {
        Imm::Immd26 => {
            if !fits_signed(words, 26) {
                return Err(EncodeError::OutOfRange);
            }
            let imm = (words as u32) & 0x03FF_FFFF;
            Ok((word & !0x03FF_FFFF) | imm)
        }
        Imm::Immd19 => {
            if !fits_signed(words, 19) {
                return Err(EncodeError::OutOfRange);
            }
            let imm = (words as u32) & 0x7_FFFF;
            // imm19 sits at bits [23:5]
            Ok((word & !(0x7_FFFF << 5)) | (imm << 5))
        }
        Imm::Immd14 => {
            if !fits_signed(words, 14) {
                return Err(EncodeError::OutOfRange);
            }
            let imm = (words as u32) & 0x3FFF;
            // imm14 sits at bits [18:5]
            Ok((word & !(0x3FFF << 5)) | (imm << 5))
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum EncodeError {
    UnalignedTarget,
    OutOfRange,
}

impl std::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EncodeError::UnalignedTarget => write!(f, "branch target not 4-byte aligned"),
            EncodeError::OutOfRange => write!(f, "branch offset exceeds immediate width"),
        }
    }
}

impl std::error::Error for EncodeError {}

// ── helpers ──

fn sign_extend(value: i64, bits: u32) -> i64 {
    let shift = 64 - bits;
    (value << shift) >> shift
}

fn fits_signed(value: i64, bits: u32) -> bool {
    let lo = -(1i64 << (bits - 1));
    let hi = (1i64 << (bits - 1)) - 1;
    value >= lo && value <= hi
}

#[cfg(test)]
mod tests {
    use super::*;

    // Hand-assembled instruction words for known branches.
    //
    // B (imm26=0x10) → offset = 0x40  => word = 0x14000010
    // BL (imm26=-1 two's-complement within 26 bits = 0x03FFFFFF) → word = 0x97FFFFFF... actually BL pattern is 0x94000000.
    //   BL with imm26 = 0x3FFFFFF (i.e. -1) → word = 0x94000000 | 0x3FFFFFF = 0x97FFFFFF
    // B.cond NE (0x1) with imm19=3 → 0x54000000 | (3 << 5) | 1 = 0x54000061
    // CBZ X0 imm19=-2 → sf=1 op=0 pattern 0xB4000000? Wait — 0x34 is sf=0 (32-bit). Combined mask 0x7E covers both.
    //   CBNZ w0 imm19=4 → 0x35000000 | (4 << 5) | 0 = 0x35000080
    // TBZ imm14=5, bit=3, Rt=0 → pattern 0x36000000 | (3 << 19) | (5 << 5) = 0x36180000 + 0xA0 = 0x361800A0

    #[test]
    fn decodes_b() {
        // B +0x40 at pc_va=0x1000
        let w = 0x14000010u32;
        let (g, tgt) = decode(w, 0x1000).unwrap();
        assert_eq!(g, Imm::Immd26);
        assert_eq!(tgt, 0x1000 + 0x40);
    }

    #[test]
    fn decodes_bl_backward() {
        // BL -4 (imm26 = 0x3FFFFFF) at pc_va=0x2000
        let w = 0x94000000u32 | 0x03FF_FFFF;
        let (g, tgt) = decode(w, 0x2000).unwrap();
        assert_eq!(g, Imm::Immd26);
        assert_eq!(tgt, 0x2000u64.wrapping_sub(4));
    }

    #[test]
    fn decodes_b_cond() {
        // B.NE +12 (imm19=3)
        let w = 0x5400_0000 | (3 << 5) | 1;
        let (g, tgt) = decode(w, 0x4000).unwrap();
        assert_eq!(g, Imm::Immd19);
        assert_eq!(tgt, 0x4000 + 12);
    }

    #[test]
    fn decodes_cbnz() {
        // CBNZ w0 +16 (imm19=4)
        let w = 0x3500_0000 | (4 << 5);
        let (g, tgt) = decode(w, 0x8000).unwrap();
        assert_eq!(g, Imm::Immd19);
        assert_eq!(tgt, 0x8000 + 16);
    }

    #[test]
    fn decodes_tbz() {
        // TBZ x3, #35, +20 → bit5=1, b40=3, imm14=5, Rt=0
        // opcode byte base = 0xB6 (TBZ with bit5=1), but let's use
        // TBNZ sf=0 bit5=0: pattern 0x37. Just verify mask works.
        let w = 0x3700_0000 | (5 << 5); // TBNZ, imm14=5, bit=0, Rt=0
        let (g, tgt) = decode(w, 0x10000).unwrap();
        assert_eq!(g, Imm::Immd14);
        assert_eq!(tgt, 0x10000 + 20);
    }

    #[test]
    fn non_branch_returns_none() {
        // ADD x0, x0, x0 = 0x8B000000
        assert!(decode(0x8B00_0000, 0).is_none());
        // MOV x0, #0 = 0xAA1F03E0 (ORR x0, xzr, xzr)
        assert!(decode(0xAA1F_03E0, 0).is_none());
    }

    #[test]
    fn encode_inverts_decode_b() {
        let pc = 0x1000u64;
        let orig = 0x1400_0010u32;
        let (_, tgt) = decode(orig, pc).unwrap();
        let re = encode(orig, pc, Imm::Immd26, tgt).unwrap();
        assert_eq!(re, orig);
    }

    #[test]
    fn encode_rewrites_target() {
        // B at pc=0x1000 targeting 0x1040 (imm=0x10). Rewrite to 0x2000.
        let pc = 0x1000u64;
        let orig = 0x1400_0010u32;
        let new = encode(orig, pc, Imm::Immd26, 0x2000).unwrap();
        let (_, got) = decode(new, pc).unwrap();
        assert_eq!(got, 0x2000);
        // Opcode bits preserved.
        assert_eq!(new & 0xFC00_0000, 0x1400_0000);
    }

    #[test]
    fn encode_rejects_out_of_range_imm19() {
        let pc = 0x0u64;
        let orig = 0x5400_0000u32; // B.EQ
        // imm19 range is ±(2^18 * 4) = ±1MB.
        let too_far = 2 << 20;
        assert_eq!(
            encode(orig, pc, Imm::Immd19, too_far),
            Err(EncodeError::OutOfRange)
        );
    }

    #[test]
    fn encode_rejects_unaligned() {
        let pc = 0x0u64;
        let orig = 0x1400_0000u32;
        assert_eq!(
            encode(orig, pc, Imm::Immd26, 3),
            Err(EncodeError::UnalignedTarget)
        );
    }

    /// End-to-end: build a tiny 2-segment ELF64 with a B
    /// instruction pointing in-segment, and verify the extractor
    /// yields exactly one reference with the right target offset.
    #[test]
    fn extracts_reference_from_synthetic_elf() {
        // Reuse elf::tests helper shape — build manually.
        let exec_off = 0x1000u64;
        let exec_sz = 16u64;
        let exec_va = 0x400_0000u64;
        let total = (exec_off + exec_sz) as usize;
        let mut buf = vec![0u8; total];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
        buf[0x12..0x14].copy_from_slice(&0xB7u16.to_le_bytes());
        buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        buf[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        buf[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        buf[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
        let ph = 64usize;
        buf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[ph + 4..ph + 8].copy_from_slice(&(1u32 | 4).to_le_bytes());
        buf[ph + 8..ph + 16].copy_from_slice(&exec_off.to_le_bytes());
        buf[ph + 16..ph + 24].copy_from_slice(&exec_va.to_le_bytes());
        buf[ph + 24..ph + 32].copy_from_slice(&exec_va.to_le_bytes());
        buf[ph + 32..ph + 40].copy_from_slice(&exec_sz.to_le_bytes());
        buf[ph + 40..ph + 48].copy_from_slice(&exec_sz.to_le_bytes());

        // B +8 at pc 0x1000 → target pc=0x1008 (in-segment)
        let b_word = 0x1400_0002u32;
        buf[0x1000..0x1004].copy_from_slice(&b_word.to_le_bytes());
        // The other 3 words stay NOP-ish zero (and decode() returns None for 0).

        let elf = Elf64::parse(&buf).unwrap();
        let refs = extract_references(&buf, &elf);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].group, Imm::Immd26);
        assert_eq!(refs[0].file_offset, 0x1000);
        assert_eq!(refs[0].target, 0x1008);
    }
}
