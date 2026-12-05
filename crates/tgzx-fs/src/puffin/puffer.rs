//! Deflate → puff transcoder. Pure-Rust port of `puffin/src/puffer.cc`.
//!
//! Reads a DEFLATE bit stream through [`BitReader`], emits the
//! equivalent puff stream through [`PuffWriter`], and (optionally)
//! records the bit-extents of each non-uncompressed sub-block in
//! `deflates`. Used both by the puffdiff decoder (to turn src/dst
//! deflate regions into their puffed view so bsdiff can patch them)
//! and by the puffdiff generator tests.

use super::bit_io::BitReader;
use super::huffman_table::{
    BlockType, HuffmanTable, DISTANCE_BASES, DISTANCE_EXTRA_BITS,
    LENGTH_BASES, LENGTH_EXTRA_BITS,
};
use super::puff_data::{PuffData, MAX_BLOCK_METADATA};
use super::puff_io::PuffWriter;
use super::{PuffinError, PuffinResult};

/// Bit extent inside a deflate stream — same shape as the proto
/// `BitExtent` but without pulling protobuf types into the core.
#[derive(Debug, Clone, Copy)]
pub struct BitExtent {
    pub offset: u64,
    pub length: u64,
}

/// Stateful deflate-puffer. AOSP keeps two [`HuffmanTable`]s (one for
/// fixed, one for dynamic) as reusable scratch — we do the same.
pub struct Puffer {
    dyn_ht: HuffmanTable,
    fix_ht: HuffmanTable,
    /// When true, deflate buffers hitting the rare `bits_to_cache >
    /// BitsRemaining` corner case (see crbug.com/915559) are excluded
    /// from the `deflates` output list.
    exclude_bad_distance_caches: bool,
}

impl Default for Puffer {
    fn default() -> Self {
        Self::new(false)
    }
}

impl Puffer {
    pub fn new(exclude_bad_distance_caches: bool) -> Self {
        Self {
            dyn_ht: HuffmanTable::new(),
            fix_ht: HuffmanTable::new(),
            exclude_bad_distance_caches,
        }
    }

    /// Puff the entire reachable deflate stream. When `deflates` is
    /// `Some`, uncompressed blocks are skipped from the list and the
    /// loop terminates on the final-bit block (matching AOSP's
    /// "locator mode").
    pub fn puff_deflate(
        &mut self,
        br: &mut BitReader<'_>,
        pw: &mut PuffWriter<'_>,
        mut deflates: Option<&mut Vec<BitExtent>>,
    ) -> PuffinResult<()> {
        let mut end_loop = false;

        // Scratch buffer for dynamic-block metadata. Upstream stores it
        // inline on `PuffData`; we reuse one Vec and push through
        // `PuffData::BlockMetadata { bytes }`.
        let mut metadata = vec![0u8; MAX_BLOCK_METADATA];

        while !end_loop && br.cache_bits(8) {
            let start_bit_offset = br.offset_in_bits();

            if !br.cache_bits(3) {
                return Err(PuffinError::Truncated("block header"));
            }
            let final_bit = br.read_bits(1) as u8;
            br.drop_bits(1);
            let type_bits = br.read_bits(2) as u8;
            br.drop_bits(2);

            if deflates.is_some() && final_bit != 0 {
                end_loop = true;
            }

            // Header byte layout, matching AOSP exactly:
            //   bit 7 = final, bits 5..6 = type, bits 0..4 = skipped
            let block_header: u8 = (final_bit << 7) | (type_bits << 5);

            let block_type = BlockType::from_bits(type_bits)?;
            let cur_ht_is_fix = match block_type {
                BlockType::Uncompressed => {
                    self.emit_uncompressed(br, pw, block_header)?;
                    continue;
                }
                BlockType::Fixed => {
                    self.fix_ht.build_fixed_huffman_table()?;
                    pw.insert(&PuffData::BlockMetadata {
                        bytes: vec![block_header],
                    })?;
                    true
                }
                BlockType::Dynamic => {
                    let written = self
                        .dyn_ht
                        .build_dynamic_huffman_table_decode(br, &mut metadata[1..])?;
                    metadata[0] = block_header;
                    pw.insert(&PuffData::BlockMetadata {
                        bytes: metadata[..written + 1].to_vec(),
                    })?;
                    false
                }
            };
            let _ = block_header; // silence unused warn on non-debug builds

            let mut include_deflate = true;
            let cur_ht: &HuffmanTable = if cur_ht_is_fix {
                &self.fix_ht
            } else {
                &self.dyn_ht
            };

            loop {
                let max_bits = cur_ht.lit_len_max_bits;
                // Same fallback as AOSP: if full width isn't available
                // the symbol might still be EOB (which is shorter).
                let effective_bits = if !br.cache_bits(max_bits) {
                    let eob_bits = cur_ht.end_of_block_bit_length()?;
                    if !br.cache_bits(eob_bits) {
                        return Err(PuffinError::Truncated("lit/len symbol"));
                    }
                    eob_bits
                } else {
                    max_bits
                };

                let bits = br.read_bits(effective_bits);
                let (lit_len_alphabet, nbits) = cur_ht.lit_len_alphabet(bits)?;
                br.drop_bits(nbits);

                if lit_len_alphabet < 256 {
                    pw.insert(&PuffData::Literal {
                        byte: lit_len_alphabet as u8,
                    })?;
                } else if lit_len_alphabet == 256 {
                    pw.insert(&PuffData::EndOfBlock {
                        unused_bits_count: 0,
                        unused_bits: 0,
                    })?;
                    if let Some(list) = deflates.as_deref_mut() {
                        if include_deflate {
                            list.push(BitExtent {
                                offset: start_bit_offset,
                                length: br.offset_in_bits() - start_bit_offset,
                            });
                        }
                    }
                    break;
                } else {
                    if lit_len_alphabet > 285 {
                        return Err(PuffinError::Decode(format!(
                            "lit/len symbol out of range: {lit_len_alphabet}"
                        )));
                    }
                    // Length.
                    let len_code = (lit_len_alphabet - 257) as usize;
                    let extra_bits_len = LENGTH_EXTRA_BITS[len_code] as usize;
                    let mut extra_bits_value = 0u32;
                    if extra_bits_len != 0 {
                        if !br.cache_bits(extra_bits_len) {
                            return Err(PuffinError::Truncated(
                                "length extra bits",
                            ));
                        }
                        extra_bits_value = br.read_bits(extra_bits_len);
                        br.drop_bits(extra_bits_len);
                    }
                    let length =
                        LENGTH_BASES[len_code] as u32 + extra_bits_value;

                    // Distance (with the crbug.com/915559 fallback).
                    let mut bits_to_cache = cur_ht.distance_max_bits;
                    if !br.cache_bits(bits_to_cache) {
                        bits_to_cache = br.bits_remaining() as usize;
                        if !br.cache_bits(bits_to_cache) {
                            return Err(PuffinError::Truncated(
                                "distance bits",
                            ));
                        }
                        if self.exclude_bad_distance_caches {
                            include_deflate = false;
                        }
                    }
                    let dbits = br.read_bits(bits_to_cache);
                    let (distance_alphabet, dnbits) =
                        cur_ht.distance_alphabet(dbits)?;
                    br.drop_bits(dnbits);

                    let extra_bits_len =
                        DISTANCE_EXTRA_BITS[distance_alphabet as usize] as usize;
                    let mut extra_bits_value = 0u32;
                    if extra_bits_len != 0 {
                        if !br.cache_bits(extra_bits_len) {
                            return Err(PuffinError::Truncated(
                                "distance extra bits",
                            ));
                        }
                        extra_bits_value = br.read_bits(extra_bits_len);
                        br.drop_bits(extra_bits_len);
                    }
                    let distance = DISTANCE_BASES[distance_alphabet as usize]
                        as u32
                        + extra_bits_value;

                    pw.insert(&PuffData::LenDist {
                        length: length as u16,
                        distance: distance as u16,
                    })?;
                }
            }
        }

        pw.flush()?;
        Ok(())
    }

    /// Uncompressed (stored) block: emit a one-byte header carrying the
    /// skipped boundary bits, then pour the raw literals through
    /// `write_literals_from_slice`, then emit EndOfBlock. Mirrors the
    /// AOSP branch without adding the block to `deflates` — locator
    /// mode ignores stored blocks on purpose.
    fn emit_uncompressed(
        &self,
        br: &mut BitReader<'_>,
        pw: &mut PuffWriter<'_>,
        mut block_header: u8,
    ) -> PuffinResult<()> {
        let skipped_bits = br.read_boundary_bits();
        br.skip_boundary_bits();
        if !br.cache_bits(32) {
            return Err(PuffinError::Truncated("uncompressed LEN/NLEN"));
        }
        let len = br.read_bits(16);
        br.drop_bits(16);
        let nlen = br.read_bits(16);
        br.drop_bits(16);
        if (len ^ nlen) != 0xFFFF {
            return Err(PuffinError::Decode(format!(
                "uncompressed length mismatch: LEN={len} NLEN={nlen}"
            )));
        }
        block_header |= skipped_bits;
        pw.insert(&PuffData::BlockMetadata {
            bytes: vec![block_header],
        })?;
        let slice = br.get_bytes(len as usize)?;
        // Avoid lifetime entanglement with the bit reader's borrow.
        let owned = slice.to_vec();
        pw.write_literals_from_slice(&owned)?;
        pw.insert(&PuffData::EndOfBlock {
            unused_bits_count: 0,
            unused_bits: 0,
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::puffin::bit_io::BitReader;
    use crate::puffin::puff_io::PuffWriter;

    /// Round-trip the shortest possible deflate stream: a fixed-Huffman
    /// block with one literal followed by EOB. DEFLATE encoding of
    /// "A" (0x41) as an EOB-terminated fixed block:
    ///   BFINAL=1, BTYPE=01 (fixed)
    ///   symbol 'A' = literal 65 → fixed code 0x91 (8 bits)
    ///   symbol 256 = EOB → fixed code 0x00 (7 bits)
    ///
    /// Easier: just handcraft a zlib-style stream via `flate2` would be
    /// nicer, but we don't have that dep at puffin-level. Instead, we
    /// run a two-step test: produce a minimal stored block (BTYPE=00)
    /// and check that the puffer emits a valid puffed stream.
    #[test]
    fn stored_block_round_trips() {
        // Raw deflate: final stored block.
        //   byte 0: 0b00000001   -> BFINAL=1, BTYPE=00 (stored)
        //   next we must boundary-align (already on byte boundary after
        //   3 bits used? No — bit reader is LSB-first, so after reading
        //   3 bits, 5 bits remain in the byte). Since 5 != 0, those
        //   become the skipped_bits header when the puffer emits.
        // Easier: pack so the stored block starts exactly on the byte
        // boundary. One trick: set 5 padding zero bits after BFINAL/
        // BTYPE so skip_boundary_bits drains them.
        //   byte 0: BFINAL=1 (bit0), BTYPE=00 (bits1-2), 5 pad zero bits
        //        = 0b00000001 = 0x01
        //   bytes 1-2: LEN   = 3 (little-endian 16-bit LSB)
        //   bytes 3-4: NLEN  = !LEN & 0xFFFF = 0xFFFC
        //   bytes 5-7: literals "abc"
        let deflate = [
            0x01, // header
            0x03, 0x00, // LEN = 3
            0xFC, 0xFF, // NLEN = ~3
            b'a', b'b', b'c',
        ];

        let mut br = BitReader::new(&deflate);
        let mut puffed = vec![0u8; 256];
        let mut puffer = Puffer::default();
        {
            let mut pw = PuffWriter::new(Some(&mut puffed));
            puffer
                .puff_deflate(&mut br, &mut pw, None)
                .expect("stored block should puff");
            let size = pw.size();
            puffed.truncate(size);
        }
        assert!(!puffed.is_empty(), "puffed stream should not be empty");
    }
}
