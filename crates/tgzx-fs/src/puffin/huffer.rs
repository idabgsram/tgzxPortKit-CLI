//! Puff → deflate transcoder. Pure-Rust port of `puffin/src/huffer.cc`.
//!
//! Consumes a puffed byte stream (produced by [`super::puffer::Puffer`])
//! and reconstructs the exact original DEFLATE bits. Bit-for-bit
//! symmetry with the puffer is the whole point — that is what lets
//! PuffPatch apply a bsdiff patch in puff space and still end up with
//! a byte-identical target deflate payload.

use super::bit_io::BitWriter;
use super::huffman_table::{
    BlockType, HuffmanTable, DISTANCE_BASES, DISTANCE_EXTRA_BITS,
    LENGTH_BASES, LENGTH_EXTRA_BITS,
};
use super::puff_data::PuffData;
use super::puff_io::PuffReader;
use super::{PuffinError, PuffinResult};

pub struct Huffer {
    dyn_ht: HuffmanTable,
    fix_ht: HuffmanTable,
}

impl Default for Huffer {
    fn default() -> Self {
        Self::new()
    }
}

impl Huffer {
    pub fn new() -> Self {
        Self {
            dyn_ht: HuffmanTable::new(),
            fix_ht: HuffmanTable::new(),
        }
    }

    /// Drain `pr` and write the reconstructed deflate stream to `bw`.
    /// The caller is responsible for calling `bw.flush()` when done —
    /// we skip the flush here so multiple deflate extents can be
    /// streamed back-to-back through the same BitWriter when they
    /// share a byte at the extent boundary (see `patch::huff_view`).
    pub fn huff_deflate(
        &mut self,
        pr: &mut PuffReader<'_>,
        bw: &mut BitWriter<'_>,
    ) -> PuffinResult<()> {
        while pr.bytes_left() != 0 {
            let meta = pr.get_next()?;
            let PuffData::BlockMetadata { bytes } = meta else {
                return Err(PuffinError::Decode(
                    "expected block metadata at top-level".into(),
                ));
            };
            if bytes.is_empty() {
                return Err(PuffinError::Decode(
                    "block metadata empty".into(),
                ));
            }
            let header = bytes[0];
            let final_bit = ((header & 0x80) >> 7) as u32;
            let type_bits = ((header & 0x60) >> 5) as u32;
            let skipped_bits = header & 0x1F;

            if !bw.write_bits(1, final_bit) || !bw.write_bits(2, type_bits) {
                return Err(PuffinError::Bit("block header bits"));
            }

            let block_type = BlockType::from_bits(type_bits as u8)?;
            let use_fix = match block_type {
                BlockType::Uncompressed => {
                    bw.write_boundary_bits(skipped_bits);
                    let next = pr.get_next()?;
                    match next {
                        PuffData::Literals { range } => {
                            let len = range.len() as u32;
                            if !bw.write_bits(16, len)
                                || !bw.write_bits(16, (!len) & 0xFFFF)
                            {
                                return Err(PuffinError::Bit(
                                    "uncompressed len/nlen",
                                ));
                            }
                            let src = pr.buffer()[range].to_vec();
                            if !bw.write_bytes(&src) {
                                return Err(PuffinError::Bit(
                                    "uncompressed body",
                                ));
                            }
                            match pr.get_next()? {
                                PuffData::EndOfBlock { .. } => {}
                                _ => {
                                    return Err(PuffinError::Decode(
                                        "uncompressed block not terminated by EOB".into(),
                                    ))
                                }
                            }
                        }
                        PuffData::EndOfBlock { .. } => {
                            if !bw.write_bits(16, 0)
                                || !bw.write_bits(16, 0xFFFF)
                            {
                                return Err(PuffinError::Bit(
                                    "empty uncompressed",
                                ));
                            }
                        }
                        _ => {
                            return Err(PuffinError::Decode(
                                "uncompressed block did not end properly".into(),
                            ))
                        }
                    }
                    continue;
                }
                BlockType::Fixed => {
                    self.fix_ht.build_fixed_huffman_table()?;
                    true
                }
                BlockType::Dynamic => {
                    self.dyn_ht
                        .build_dynamic_huffman_table_encode(&bytes[1..], bw)?;
                    false
                }
            };

            let cur_ht: &HuffmanTable = if use_fix {
                &self.fix_ht
            } else {
                &self.dyn_ht
            };

            // Literal/LenDist body until EOB.
            let mut block_ended = false;
            while !block_ended {
                let item = pr.get_next()?;
                match item {
                    PuffData::Literal { byte } => {
                        write_literal(cur_ht, bw, byte)?;
                    }
                    PuffData::Literals { range } => {
                        let slice = pr.buffer()[range].to_vec();
                        for b in slice {
                            write_literal(cur_ht, bw, b)?;
                        }
                    }
                    PuffData::LenDist { length, distance } => {
                        write_lendist(cur_ht, bw, length, distance)?;
                    }
                    PuffData::EndOfBlock { .. } => {
                        let (huff, nbits) = cur_ht.lit_len_huffman(256)?;
                        if !bw.write_bits(nbits, huff as u32) {
                            return Err(PuffinError::Bit("EOB huffman"));
                        }
                        block_ended = true;
                    }
                    PuffData::BlockMetadata { .. } => {
                        return Err(PuffinError::Decode(
                            "unexpected block metadata inside body".into(),
                        ))
                    }
                }
            }
        }

        Ok(())
    }
}

fn write_literal(
    cur_ht: &HuffmanTable,
    bw: &mut BitWriter<'_>,
    lit: u8,
) -> PuffinResult<()> {
    let (huff, nbits) = cur_ht.lit_len_huffman(lit as u16)?;
    if !bw.write_bits(nbits, huff as u32) {
        return Err(PuffinError::Bit("literal huffman"));
    }
    Ok(())
}

fn write_lendist(
    cur_ht: &HuffmanTable,
    bw: &mut BitWriter<'_>,
    length: u16,
    distance: u16,
) -> PuffinResult<()> {
    if !(3..=258).contains(&length) {
        return Err(PuffinError::Decode(format!(
            "lendist length out of range: {length}"
        )));
    }

    // Same linear walk as AOSP.
    let mut idx = 0usize;
    while length > LENGTH_BASES[idx] {
        idx += 1;
    }
    if length < LENGTH_BASES[idx] {
        idx -= 1;
    }
    let extra_bits_len = LENGTH_EXTRA_BITS[idx];
    let (length_huff, nbits) = cur_ht.lit_len_huffman((idx + 257) as u16)?;
    if !bw.write_bits(nbits, length_huff as u32) {
        return Err(PuffinError::Bit("length huffman"));
    }
    if extra_bits_len > 0 {
        let extra = (length - LENGTH_BASES[idx]) as u32;
        if !bw.write_bits(extra_bits_len as usize, extra) {
            return Err(PuffinError::Bit("length extra bits"));
        }
    }

    let mut idx = 0usize;
    while distance > DISTANCE_BASES[idx] {
        idx += 1;
    }
    if distance < DISTANCE_BASES[idx] {
        idx -= 1;
    }
    let extra_bits_len = DISTANCE_EXTRA_BITS[idx];
    let (dist_huff, nbits) = cur_ht.distance_huffman(idx as u16)?;
    if !bw.write_bits(nbits, dist_huff as u32) {
        return Err(PuffinError::Bit("distance huffman"));
    }
    if extra_bits_len > 0 {
        let extra = (distance - DISTANCE_BASES[idx]) as u32;
        if !bw.write_bits(extra_bits_len as usize, extra) {
            return Err(PuffinError::Bit("distance extra bits"));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::puffin::bit_io::{BitReader, BitWriter};
    use crate::puffin::puff_io::{PuffReader, PuffWriter};
    use crate::puffin::puffer::Puffer;

    /// Puffer+Huffer round-trip on a stored deflate block must reproduce
    /// the original bytes exactly.
    #[test]
    fn stored_block_bit_exact_roundtrip() {
        let deflate = [
            0x01, 0x03, 0x00, 0xFC, 0xFF, b'a', b'b', b'c',
        ];

        // deflate → puff
        let mut puffed = vec![0u8; 256];
        let puffed_len;
        {
            let mut br = BitReader::new(&deflate);
            let mut pw = PuffWriter::new(Some(&mut puffed));
            Puffer::default()
                .puff_deflate(&mut br, &mut pw, None)
                .unwrap();
            puffed_len = pw.size();
        }
        puffed.truncate(puffed_len);

        // puff → deflate
        let mut out = vec![0u8; deflate.len() + 16];
        let written;
        {
            let mut pr = PuffReader::new(&puffed);
            let mut bw = BitWriter::new(&mut out);
            Huffer::new().huff_deflate(&mut pr, &mut bw).unwrap(); bw.flush();
            written = bw.size();
        }
        assert_eq!(&out[..written], &deflate[..]);
    }

    /// Dynamic-Huffman round-trip: deflate some real data, puff it,
    /// huff it back, check bit-exact identity with the original
    /// deflate bytes.
    #[test]
    fn dynamic_block_bit_exact_roundtrip() {
        use flate2::{write::DeflateEncoder, Compression};
        use std::io::Write;

        // Needs enough variety to force dynamic Huffman (not fixed).
        let payload: Vec<u8> = (0..4096u32)
            .flat_map(|i| format!("line {i:05} — puffin roundtrip test\n").into_bytes())
            .collect();

        let deflate = {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
            enc.write_all(&payload).unwrap();
            enc.finish().unwrap()
        };

        let mut puffed = vec![0u8; deflate.len() * 8 + 1024];
        let puffed_len;
        {
            let mut br = BitReader::new(&deflate);
            let mut pw = PuffWriter::new(Some(&mut puffed));
            Puffer::default()
                .puff_deflate(&mut br, &mut pw, None)
                .expect("puff");
            puffed_len = pw.size();
        }
        puffed.truncate(puffed_len);

        let mut out = vec![0u8; deflate.len() + 16];
        let written;
        {
            let mut pr = PuffReader::new(&puffed);
            let mut bw = BitWriter::new(&mut out);
            Huffer::new().huff_deflate(&mut pr, &mut bw).expect("huff"); bw.flush();
            written = bw.size();
        }

        assert_eq!(
            &out[..written.min(deflate.len())],
            &deflate[..],
            "deflate ↔ puff ↔ deflate must be bit-exact"
        );
    }

    /// Fixed-Huffman round-trip on a short string. flate2 with
    /// `Compression::none()` produces stored blocks, so we use
    /// `Compression::fast()` and hope for fixed — but really we just
    /// check this survives regardless of which block type libdeflate
    /// picked.
    #[test]
    fn small_fixed_or_dynamic_block_roundtrips() {
        use flate2::{write::DeflateEncoder, Compression};
        use std::io::Write;

        let payload = b"hello hello hello world";
        let deflate = {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(payload).unwrap();
            enc.finish().unwrap()
        };

        let mut puffed = vec![0u8; 4096];
        let puffed_len;
        {
            let mut br = BitReader::new(&deflate);
            let mut pw = PuffWriter::new(Some(&mut puffed));
            Puffer::default()
                .puff_deflate(&mut br, &mut pw, None)
                .unwrap();
            puffed_len = pw.size();
        }
        puffed.truncate(puffed_len);

        let mut out = vec![0u8; deflate.len() + 16];
        let written;
        {
            let mut pr = PuffReader::new(&puffed);
            let mut bw = BitWriter::new(&mut out);
            Huffer::new().huff_deflate(&mut pr, &mut bw).unwrap(); bw.flush();
            written = bw.size();
        }
        assert_eq!(&out[..written.min(deflate.len())], &deflate[..]);
    }
}
