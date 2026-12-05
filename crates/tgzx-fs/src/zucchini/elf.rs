//! Minimal ELF64 parser for Zucchini AArch64 disassembly.
//!
//! Zucchini's reference extractor needs two things from the ELF:
//!   1. The set of file-offset ranges that hold executable
//!      instructions (so it knows where to walk looking for B/BL
//!      etc. encodings — not every byte in the file is code).
//!   2. A way to convert a virtual address embedded inside an
//!      instruction's immediate field back to a file offset (so a
//!      reference can be stored as a file-offset target that lines
//!      up across old/new images).
//!
//! Matches Chromium's `disassembler_elf.cc` behaviour at the level
//! we need: scan program headers for PT_LOAD entries with PF_X
//! flag, record their `[p_offset, p_offset + p_filesz)` ranges,
//! and remember the `p_vaddr - p_offset` delta so VA↔offset math
//! is a simple subtraction per segment.

use std::convert::TryInto;

/// ELF64 executable segment: contiguous file-offset range plus the
/// mapping back to virtual address space.
#[derive(Debug, Clone)]
pub struct ExecSegment {
    /// File offset where this segment starts.
    pub file_offset: u64,
    /// Size in the file (not the memory size — `.bss`-like tails
    /// are beyond our reach).
    pub file_size: u64,
    /// Virtual address at `file_offset`. `va = file_offset + vaddr_delta`.
    pub vaddr: u64,
}

impl ExecSegment {
    /// File offset of a VA inside this segment, if it falls in range.
    pub fn file_offset_of_va(&self, va: u64) -> Option<u64> {
        if va < self.vaddr {
            return None;
        }
        let off_in_seg = va - self.vaddr;
        if off_in_seg >= self.file_size {
            return None;
        }
        Some(self.file_offset + off_in_seg)
    }

    /// VA of a file offset inside this segment, if in range.
    pub fn va_of_file_offset(&self, off: u64) -> Option<u64> {
        if off < self.file_offset {
            return None;
        }
        let rel = off - self.file_offset;
        if rel >= self.file_size {
            return None;
        }
        Some(self.vaddr + rel)
    }

    pub fn end_file_offset(&self) -> u64 {
        self.file_offset + self.file_size
    }
}

#[derive(Debug)]
pub enum ElfError {
    TooShort,
    BadMagic,
    NotElf64,
    UnsupportedEndian,
    UnsupportedMachine(u16),
    Malformed(&'static str),
}

impl std::fmt::Display for ElfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ElfError::TooShort => write!(f, "ELF: input too short"),
            ElfError::BadMagic => write!(f, "ELF: bad magic"),
            ElfError::NotElf64 => write!(f, "ELF: not 64-bit"),
            ElfError::UnsupportedEndian => write!(f, "ELF: only little-endian supported"),
            ElfError::UnsupportedMachine(m) => write!(f, "ELF: unsupported e_machine 0x{m:x}"),
            ElfError::Malformed(s) => write!(f, "ELF: malformed — {s}"),
        }
    }
}

impl std::error::Error for ElfError {}

/// Parsed ELF64 container — just the pieces the disassembler needs.
#[derive(Debug, Clone)]
pub struct Elf64 {
    /// `e_machine`. 0xB7 = AArch64, 0x28 = ARM (32-bit).
    pub machine: u16,
    /// All PT_LOAD segments with PF_X set, in file-offset order.
    pub exec_segments: Vec<ExecSegment>,
}

pub const EM_AARCH64: u16 = 0xB7;
pub const EM_ARM: u16 = 0x28;

const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;

impl Elf64 {
    /// Parse just the header + program-header table. Does not touch
    /// the section header table — not needed for reference walking.
    pub fn parse(buf: &[u8]) -> Result<Self, ElfError> {
        if buf.len() < 64 {
            return Err(ElfError::TooShort);
        }
        if &buf[0..4] != b"\x7fELF" {
            return Err(ElfError::BadMagic);
        }
        if buf[4] != 2 {
            return Err(ElfError::NotElf64);
        }
        if buf[5] != 1 {
            return Err(ElfError::UnsupportedEndian);
        }

        let read_u16 = |off: usize| -> u16 {
            u16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
        };
        let read_u32 = |off: usize| -> u32 {
            u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
        };
        let read_u64 = |off: usize| -> u64 {
            u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
        };

        let machine = read_u16(0x12);
        // We allow any machine here; the caller (AArch64 extractor)
        // will check for EM_AARCH64 specifically.
        let e_phoff = read_u64(0x20);
        let e_phentsize = read_u16(0x36);
        let e_phnum = read_u16(0x38);

        if e_phentsize < 56 {
            return Err(ElfError::Malformed("phentsize < 56"));
        }
        let ph_bytes = (e_phentsize as usize).saturating_mul(e_phnum as usize);
        let Some(ph_end) = (e_phoff as usize).checked_add(ph_bytes) else {
            return Err(ElfError::Malformed("phoff overflow"));
        };
        if ph_end > buf.len() {
            return Err(ElfError::Malformed("program header table out of bounds"));
        }

        let mut exec_segments = Vec::new();
        for i in 0..e_phnum as usize {
            let base = e_phoff as usize + i * e_phentsize as usize;
            let p_type = read_u32(base);
            let p_flags = read_u32(base + 4);
            let p_offset = read_u64(base + 8);
            let p_vaddr = read_u64(base + 16);
            let p_filesz = read_u64(base + 32);
            if p_type != PT_LOAD {
                continue;
            }
            if p_flags & PF_X == 0 {
                continue;
            }
            if p_filesz == 0 {
                continue;
            }
            let Some(end) = p_offset.checked_add(p_filesz) else {
                return Err(ElfError::Malformed("PT_LOAD range overflow"));
            };
            if end as usize > buf.len() {
                return Err(ElfError::Malformed("PT_LOAD extends past file"));
            }
            exec_segments.push(ExecSegment {
                file_offset: p_offset,
                file_size: p_filesz,
                vaddr: p_vaddr,
            });
        }
        exec_segments.sort_by_key(|s| s.file_offset);
        Ok(Elf64 {
            machine,
            exec_segments,
        })
    }

    /// Walk every executable file offset as a 32-bit-aligned u32
    /// slice — AArch64 instructions are fixed-width 4 bytes.
    /// Yields `(file_offset, instruction_word)` pairs.
    pub fn aarch64_words<'a>(
        &'a self,
        buf: &'a [u8],
    ) -> impl Iterator<Item = (u64, u32)> + 'a {
        self.exec_segments.iter().flat_map(move |seg| {
            let start = seg.file_offset as usize;
            let size = seg.file_size as usize;
            let aligned_size = size & !3; // truncate to multiple of 4
            (0..aligned_size).step_by(4).map(move |rel| {
                let o = start + rel;
                let w = u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
                (seg.file_offset + rel as u64, w)
            })
        })
    }

    /// Convert VA → file offset by scanning segments. None if the
    /// VA isn't mapped by any exec segment.
    pub fn exec_file_offset_of_va(&self, va: u64) -> Option<u64> {
        self.exec_segments
            .iter()
            .find_map(|s| s.file_offset_of_va(va))
    }

    /// Which exec segment contains the given file offset.
    pub fn exec_segment_of_offset(&self, off: u64) -> Option<&ExecSegment> {
        self.exec_segments
            .iter()
            .find(|s| off >= s.file_offset && off < s.end_file_offset())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal synthetic ELF64 with one PT_LOAD / PF_X
    /// segment and verify parse + VA↔offset round-trip.
    fn make_tiny_elf(
        exec_file_off: u64,
        exec_size: u64,
        exec_vaddr: u64,
        machine: u16,
    ) -> Vec<u8> {
        // Layout: [0..64) ehdr, [64..120) phdr, then payload at
        // `exec_file_off`. exec_file_off must be >= 120.
        assert!(exec_file_off >= 120);
        let total = (exec_file_off + exec_size) as usize;
        let mut buf = vec![0u8; total];
        // e_ident
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // little endian
        buf[6] = 1; // EV_CURRENT
        // e_type = ET_DYN (3)
        buf[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
        buf[0x12..0x14].copy_from_slice(&machine.to_le_bytes());
        buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // e_version
        // e_phoff = 64
        buf[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        buf[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

        // Program header at 64: PT_LOAD, PF_X|PF_R
        let ph = 64usize;
        buf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        buf[ph + 4..ph + 8].copy_from_slice(&(PF_X | 4).to_le_bytes());
        buf[ph + 8..ph + 16].copy_from_slice(&exec_file_off.to_le_bytes());
        buf[ph + 16..ph + 24].copy_from_slice(&exec_vaddr.to_le_bytes());
        buf[ph + 24..ph + 32].copy_from_slice(&exec_vaddr.to_le_bytes()); // p_paddr
        buf[ph + 32..ph + 40].copy_from_slice(&exec_size.to_le_bytes());
        buf[ph + 40..ph + 48].copy_from_slice(&exec_size.to_le_bytes()); // p_memsz

        buf
    }

    #[test]
    fn parses_aarch64_elf_with_exec_segment() {
        let buf = make_tiny_elf(0x1000, 0x40, 0x400_0000, EM_AARCH64);
        let elf = Elf64::parse(&buf).unwrap();
        assert_eq!(elf.machine, EM_AARCH64);
        assert_eq!(elf.exec_segments.len(), 1);
        let seg = &elf.exec_segments[0];
        assert_eq!(seg.file_offset, 0x1000);
        assert_eq!(seg.file_size, 0x40);
        assert_eq!(seg.vaddr, 0x400_0000);
        // VA round-trip
        assert_eq!(seg.file_offset_of_va(0x400_0020), Some(0x1020));
        assert_eq!(seg.va_of_file_offset(0x1020), Some(0x400_0020));
        assert_eq!(seg.file_offset_of_va(0x500_0000), None);
    }

    #[test]
    fn rejects_non_elf() {
        let bad = vec![0u8; 128];
        assert!(matches!(Elf64::parse(&bad), Err(ElfError::BadMagic)));
    }

    #[test]
    fn rejects_elf32() {
        let mut buf = vec![0u8; 128];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 1; // ELFCLASS32
        assert!(matches!(Elf64::parse(&buf), Err(ElfError::NotElf64)));
    }

    #[test]
    fn word_iteration_yields_aligned_instructions() {
        let mut buf = make_tiny_elf(0x1000, 16, 0x400_0000, EM_AARCH64);
        // Write 4 instructions into the exec segment.
        for (i, w) in [0x11111111u32, 0x22222222, 0x33333333, 0x44444444]
            .iter()
            .enumerate()
        {
            let off = 0x1000 + i * 4;
            buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        let elf = Elf64::parse(&buf).unwrap();
        let words: Vec<_> = elf.aarch64_words(&buf).collect();
        assert_eq!(
            words,
            vec![
                (0x1000, 0x11111111),
                (0x1004, 0x22222222),
                (0x1008, 0x33333333),
                (0x100C, 0x44444444),
            ]
        );
    }
}
