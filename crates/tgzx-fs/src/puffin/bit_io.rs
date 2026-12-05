//! Bit-level reader + writer over byte slices, mirroring puffin's
//! `BufferBitReader` and `BufferBitWriter`.
//!
//! DEFLATE packs codes LSB-first inside bytes (RFC 1951 § 3.1.1):
//! the first bit of an N-bit code lives in the LSB of the next byte
//! to consume. Both readers/writers here respect that ordering so the
//! puffer + huffer can be wired together for bit-exact roundtrip.
//!
//! Cache size is 32 bits — enough for any single DEFLATE Huffman code
//! (max 15 bits) plus the longest associated extra-bit field
//! (5 bits length + 13 bits distance + a pad), matching upstream.

use super::{PuffinError, PuffinResult};

const CACHE_BITS: usize = 32;

/// Reader half. Pulls bytes from `in_buf`, exposes them as a stream
/// of unsigned bit-fields.
pub struct BitReader<'a> {
    in_buf: &'a [u8],
    /// Index of the next *unconsumed* byte in `in_buf`.
    index: usize,
    /// Pending bits not yet drained, low bits first.
    cache: u32,
    /// Number of valid bits in `cache`.
    cache_bits: usize,
}

impl<'a> BitReader<'a> {
    pub fn new(in_buf: &'a [u8]) -> Self {
        Self {
            in_buf,
            index: 0,
            cache: 0,
            cache_bits: 0,
        }
    }

    /// Pull bytes into the cache until at least `nbits` are available.
    /// Returns `false` if the underlying buffer is too short or
    /// `nbits` exceeds the cache capacity (32). Mirrors AOSP's
    /// `CacheBits` exactly so puffer behaviour is unchanged.
    pub fn cache_bits(&mut self, nbits: usize) -> bool {
        if (self.in_buf.len() - self.index) * 8 + self.cache_bits < nbits {
            return false;
        }
        if nbits > CACHE_BITS {
            return false;
        }
        while self.cache_bits < nbits {
            self.cache |= (self.in_buf[self.index] as u32) << self.cache_bits;
            self.index += 1;
            self.cache_bits += 8;
        }
        true
    }

    /// Peek `nbits` from the cache (does not advance). Caller must
    /// have first reserved them via `cache_bits`.
    #[inline]
    pub fn read_bits(&self, nbits: usize) -> u32 {
        // (1 << 32) is undefined for u32; the cache is at most 32 bits
        // so 32-bit reads are unmasked.
        if nbits >= CACHE_BITS {
            self.cache
        } else {
            self.cache & ((1u32 << nbits) - 1)
        }
    }

    /// Drop `nbits` from the cache (advance the bit cursor).
    #[inline]
    pub fn drop_bits(&mut self, nbits: usize) {
        debug_assert!(nbits <= self.cache_bits);
        if nbits == CACHE_BITS {
            self.cache = 0;
        } else {
            self.cache >>= nbits;
        }
        self.cache_bits -= nbits;
    }

    /// Convenience: cache, read, drop.
    pub fn read_and_drop(&mut self, nbits: usize) -> PuffinResult<u32> {
        if !self.cache_bits(nbits) {
            return Err(PuffinError::Truncated("bit reader exhausted"));
        }
        let v = self.read_bits(nbits);
        self.drop_bits(nbits);
        Ok(v)
    }

    /// Bits already cached but not yet aligned to the next byte
    /// boundary. Useful when DEFLATE leaves trailing bits between
    /// blocks.
    pub fn read_boundary_bits(&self) -> u8 {
        ((self.cache & ((1u32 << (self.cache_bits & 7)) - 1)) & 0xFF) as u8
    }

    /// Discard whatever bits are needed to land on a byte boundary;
    /// returns how many bits were skipped.
    pub fn skip_boundary_bits(&mut self) -> usize {
        let nbits = self.cache_bits & 7;
        self.cache >>= nbits;
        self.cache_bits -= nbits;
        nbits
    }

    /// Hand back a borrowed byte slice of length `length` starting at
    /// the current byte position, *invalidating* the cached bits.
    /// Used for DEFLATE "stored" blocks where the payload is byte-
    /// aligned literal data. Mirrors `GetByteReaderFn` semantics
    /// without the closure indirection.
    pub fn get_bytes(&mut self, length: usize) -> PuffinResult<&'a [u8]> {
        // Push the cache pointer back to the byte boundary just like
        // upstream so subsequent bit reads start from the right spot.
        self.index -= self.cache_bits.div_ceil(8);
        self.cache = 0;
        self.cache_bits = 0;
        if length > self.in_buf.len() - self.index {
            return Err(PuffinError::Truncated("byte read beyond buffer"));
        }
        let slice = &self.in_buf[self.index..self.index + length];
        self.index += length;
        Ok(slice)
    }

    /// Number of source bytes consumed (last partially-cached byte
    /// counts as consumed).
    pub fn offset(&self) -> usize {
        self.index - self.cache_bits / 8
    }

    /// Bit cursor across the whole stream.
    pub fn offset_in_bits(&self) -> u64 {
        (self.index as u64) * 8 - self.cache_bits as u64
    }

    /// Bits remaining (cached + unread).
    pub fn bits_remaining(&self) -> u64 {
        ((self.in_buf.len() - self.index) as u64) * 8 + self.cache_bits as u64
    }
}

/// Writer half. Bytes accumulate into `out_buf` LSB-first inside each
/// emitted byte.
pub struct BitWriter<'a> {
    out_buf: &'a mut [u8],
    /// Next byte to write into `out_buf`.
    index: usize,
    /// Pending bits not yet emitted, low bits first.
    holder: u32,
    /// Number of valid bits in `holder`.
    holder_bits: usize,
}

impl<'a> BitWriter<'a> {
    pub fn new(out_buf: &'a mut [u8]) -> Self {
        Self {
            out_buf,
            index: 0,
            holder: 0,
            holder_bits: 0,
        }
    }

    /// Emit the low `nbits` of `bits`, LSB first. Returns false if
    /// the destination buffer can't hold them. Loop structure mirrors
    /// AOSP's `WriteBits` so we stay byte-equivalent on edge cases.
    pub fn write_bits(&mut self, mut nbits: usize, mut bits: u32) -> bool {
        let avail_bits = (self.out_buf.len() - self.index) * 8 - self.holder_bits;
        if avail_bits < nbits {
            return false;
        }
        if nbits > 32 {
            return false;
        }
        while nbits > 0 {
            while self.holder_bits >= 8 {
                self.out_buf[self.index] = (self.holder & 0xFF) as u8;
                self.index += 1;
                self.holder >>= 8;
                self.holder_bits -= 8;
            }
            while self.holder_bits < 24 && nbits > 0 {
                self.holder |= (bits & 0xFF) << self.holder_bits;
                let take = nbits.min(8);
                self.holder_bits += take;
                bits >>= take;
                nbits -= take;
            }
        }
        true
    }

    /// Bypass the bit cache and emit `nbytes` raw at the current byte
    /// boundary. Caller is expected to have flushed first; we also
    /// flush internally so that's safe to assume.
    pub fn write_bytes(&mut self, src: &[u8]) -> bool {
        if src.is_empty() {
            return true;
        }
        if (self.out_buf.len() - self.index) * 8 < self.holder_bits + src.len() * 8 {
            return false;
        }
        if self.holder_bits % 8 != 0 {
            return false;
        }
        if !self.flush() {
            return false;
        }
        let n = src.len();
        self.out_buf[self.index..self.index + n].copy_from_slice(src);
        self.index += n;
        true
    }

    /// Pad with zero bits up to the next byte boundary.
    pub fn write_boundary_bits(&mut self, bits: u8) -> bool {
        let pad = (8 - (self.holder_bits & 7)) & 7;
        self.write_bits(pad, bits as u32)
    }

    /// Drain any pending bits (zero-padding the last byte).
    pub fn flush(&mut self) -> bool {
        if !self.write_boundary_bits(0) {
            return false;
        }
        while self.holder_bits > 0 {
            self.out_buf[self.index] = (self.holder & 0xFF) as u8;
            self.index += 1;
            self.holder >>= 8;
            self.holder_bits -= 8;
        }
        true
    }

    /// Total bytes written so far (excludes still-pending cache bits).
    pub fn size(&self) -> usize {
        self.index
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_then_drop_lsb_first() {
        // Bytes 0xAB, 0xCD; LSB-first inside each byte.
        let mut r = BitReader::new(&[0xAB, 0xCD]);
        assert!(r.cache_bits(16));
        // Low nibble of 0xAB = 0xB
        assert_eq!(r.read_bits(4), 0xB);
        r.drop_bits(4);
        assert_eq!(r.read_bits(4), 0xA);
        r.drop_bits(4);
        assert_eq!(r.read_bits(8), 0xCD);
        r.drop_bits(8);
    }

    #[test]
    fn write_round_trip() {
        let mut buf = [0u8; 4];
        {
            let mut w = BitWriter::new(&mut buf);
            assert!(w.write_bits(4, 0xB));
            assert!(w.write_bits(4, 0xA));
            assert!(w.write_bits(8, 0xCD));
            assert!(w.flush());
        }
        assert_eq!(&buf[..2], &[0xAB, 0xCD]);
    }

    #[test]
    fn boundary_bits_skip() {
        // Read 3 bits, then jump to byte boundary and continue.
        let mut r = BitReader::new(&[0b1010_1101, 0xFF]);
        assert!(r.cache_bits(3));
        let _ = r.read_bits(3);
        r.drop_bits(3);
        assert_eq!(r.skip_boundary_bits(), 5);
        assert!(r.cache_bits(8));
        assert_eq!(r.read_bits(8), 0xFF);
    }

    #[test]
    fn get_bytes_aligns_and_returns_slice() {
        let mut r = BitReader::new(&[0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(r.cache_bits(8));
        let _ = r.read_bits(8); // peek 0xDE
        // Even with cached bits, get_bytes rewinds to the byte boundary.
        let bytes = r.get_bytes(4).unwrap();
        assert_eq!(bytes, &[0xDE, 0xAD, 0xBE, 0xEF]);
    }
}
