//! Internal data shape exchanged between puffer ↔ puff IO ↔ huffer.
//! Direct port of `puffin/src/puff_data.h`.
//!
//! A puffed DEFLATE block looks like a sequence of `PuffData`
//! values: one `BlockMetadata` (the dynamic / fixed Huffman header),
//! interleaved `Literal{,s}` and `LenDist` entries, and a closing
//! `EndOfBlock` (which also carries any unused bits at the end of
//! the last byte so huffer can recreate them).

use std::ops::Range;

/// One unit in the puff stream.
#[derive(Debug, Clone)]
pub enum PuffData {
    /// Single literal byte. Used only by the puffer when its lookahead
    /// holds exactly one literal — most runs become `Literals`.
    Literal { byte: u8 },

    /// Run of literal bytes. Index range refers to the source buffer
    /// the puffer was reading from. The puff_writer materialises them
    /// into the puff stream when it sees this variant.
    Literals { range: Range<usize> },

    /// LZ77 length / distance pair (RFC 1951 § 3.2.5).
    /// Length is in 3..=258; distance in 1..=32_768.
    LenDist { length: u16, distance: u16 },

    /// Header bytes for the next block. Format follows AOSP's
    /// `puff_data.h`:
    ///   - 1 byte: header type / flag
    ///   - 3 bytes: length triple
    ///   - up to 286 + 30 + 19 bytes: code-length tables
    /// Total upper bound = 1 + 3 + 286 + 30 + 19 = 339 bytes.
    BlockMetadata {
        bytes: Vec<u8>,
    },

    /// End-of-block marker. `unused_bits_count` are the bits that
    /// remained in the input cache after the LAST block (so the huffer
    /// can flush identical trailing bits), and `unused_bits` carries
    /// their actual value.
    EndOfBlock {
        unused_bits_count: u8,
        unused_bits: u8,
    },
}

/// Header byte that flags the next puff item as a literals run.
pub const LITERALS_HEADER: u8 = 0x00;
/// Header byte that flags the next puff item as a length/distance.
pub const LEN_DIST_HEADER: u8 = 0x80;

/// Maximum size of a `BlockMetadata.bytes` payload — matches AOSP.
pub const MAX_BLOCK_METADATA: usize = 1 + 3 + 286 + 30 + 19;
