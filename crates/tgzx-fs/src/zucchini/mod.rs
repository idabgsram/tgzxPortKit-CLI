//! Pure-Rust Chromium Zucchini patch applier — phase 1.
//!
//! What's here today:
//!   * Patch header + per-element header parsers (little-endian).
//!   * LEB128 / zig-zag varint codecs.
//!   * NoOp ("kExeTypeNoOp" — raw, no disassembler) element apply
//!     with full equivalences + extra_data + raw_delta semantics.
//!   * CRC32 source/output validation.
//!
//! What's NOT here yet:
//!   * Per-architecture disassemblers (x86, x64, ARM, AArch64, ELF,
//!     PE, DEX). When a payload's element is non-NoOp we surface a
//!     clear "disassembler not implemented" error so the caller
//!     can fall back rather than corrupt output.
//!
//! Why this is split into phases: real-world Android OTAs use
//! ZUCCHINI for partitions like system / vendor that contain
//! ELF + DEX, so the disassembler ports are where the size win
//! actually comes from. NoOp coverage by itself unlocks "vbmeta
//! and other non-code partitions delivered via ZUCCHINI" which
//! does happen in some OEM payloads.

pub mod aarch64;
pub mod apply;
pub mod elf;
pub mod patch;
pub mod references;
pub mod varint;
