//! Puff stream serializer + deserializer — the AOSP "puff" format
//! that the puffer emits and the huffer consumes.
//!
//! Encoding (matches `puff_writer.cc` / `puff_reader.cc` exactly):
//!
//!   * `[len:u8]` little run of `len + 1` literal bytes (header bit 7
//!     clear, len 0..=126). When `len == 127` the next two bytes
//!     hold a big-endian uint16 with `len_real - 127 - 1`, total run
//!     can reach 65663 bytes.
//!   * `[0x80 | (length-3):u8] [distance-1:u16 BE]` — length/distance
//!     pair with the length tucked into the same byte, distance
//!     stored zero-based in big-endian. When the encoded length doesn't
//!     fit (length > 129) the first byte is `0x80 | 127` and the next
//!     byte holds `length - 3 - 127`. Distance always follows in 2 BE
//!     bytes.
//!   * End-of-block is encoded as a length/distance with length=259
//!     (i.e. first byte `0x80 | 127`, second byte `259 - 3 - 127 = 129`)
//!     and no distance. The huffer treats that as a block terminator.
//!   * Block headers are framed as `[length-1:u16 BE]` followed by
//!     `length` raw bytes of metadata.
//!
//! The state machine alternates between writing block metadata and
//! writing literal/lendist runs — a literal write inside the
//! `WritingNonLiteral` state inserts a length placeholder first so the
//! reader can find run boundaries.

use std::ops::Range;

use super::puff_data::{
    PuffData, LEN_DIST_HEADER, LITERALS_HEADER, MAX_BLOCK_METADATA,
};
use super::{PuffinError, PuffinResult};

/// Maximum literal-run length the format can encode in one shot.
pub const LITERALS_MAX_LENGTH: usize = (1 << 16) + 127; // 65663

// ─── reader ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReaderState {
    ReadingBlockMetadata,
    ReadingLenDist,
}

/// Streaming reader over a serialised puff buffer.
pub struct PuffReader<'a> {
    buf: &'a [u8],
    index: usize,
    state: ReaderState,
}

impl<'a> PuffReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            index: 0,
            state: ReaderState::ReadingBlockMetadata,
        }
    }

    /// Bytes still to consume.
    pub fn bytes_left(&self) -> usize {
        self.buf.len().saturating_sub(self.index)
    }

    /// Pull the next puff item from the stream.
    pub fn get_next(&mut self) -> PuffinResult<PuffData> {
        match self.state {
            ReaderState::ReadingBlockMetadata => self.read_block_metadata(),
            ReaderState::ReadingLenDist => self.read_lendist_or_literals(),
        }
    }

    fn read_block_metadata(&mut self) -> PuffinResult<PuffData> {
        if self.index + 2 > self.buf.len() {
            return Err(PuffinError::Truncated("block metadata length missing"));
        }
        let length = read_u16_be(&self.buf[self.index..]) as usize + 1;
        self.index += 2;
        if length > MAX_BLOCK_METADATA {
            return Err(PuffinError::Decode(format!(
                "block metadata too large: {length}"
            )));
        }
        if self.index + length > self.buf.len() {
            return Err(PuffinError::Truncated("block metadata payload"));
        }
        let bytes = self.buf[self.index..self.index + length].to_vec();
        self.index += length;
        self.state = ReaderState::ReadingLenDist;
        Ok(PuffData::BlockMetadata { bytes })
    }

    fn read_lendist_or_literals(&mut self) -> PuffinResult<PuffData> {
        if self.index >= self.buf.len() {
            return Err(PuffinError::Truncated("expected lendist or literals"));
        }
        let head = self.buf[self.index];

        if head & 0x80 != 0 {
            // Length / distance.
            let length_low = head & 0x7F;
            let mut length = if length_low < 127 {
                self.index += 1;
                length_low as usize
            } else {
                self.index += 1;
                if self.index >= self.buf.len() {
                    return Err(PuffinError::Truncated("len ext byte"));
                }
                let ext = self.buf[self.index] as usize;
                self.index += 1;
                ext + 127
            };
            length += 3;
            if length > 259 {
                return Err(PuffinError::Decode(format!(
                    "len/dist length out of range: {length}"
                )));
            }

            // Length 259 == EndOfBlock marker (no distance bytes).
            if length == 259 {
                self.state = ReaderState::ReadingBlockMetadata;
                // The puff stream itself doesn't carry the trailing
                // unused bits — the huffer handles those out-of-band
                // (they live in the bsdiff source/dest match-ups, not
                // here). Return the zero-bit form.
                return Ok(PuffData::EndOfBlock {
                    unused_bits_count: 0,
                    unused_bits: 0,
                });
            }

            if self.index + 2 > self.buf.len() {
                return Err(PuffinError::Truncated("len/dist distance"));
            }
            let raw_dist = read_u16_be(&self.buf[self.index..]) as u32;
            if raw_dist >= (1u32 << 15) {
                return Err(PuffinError::Decode(format!(
                    "len/dist distance overflow: {raw_dist}"
                )));
            }
            self.index += 2;
            let distance = (raw_dist + 1) as u16;
            Ok(PuffData::LenDist {
                length: length as u16,
                distance,
            })
        } else {
            // Literals run.
            let length_low = head & 0x7F;
            let length = if length_low < 127 {
                self.index += 1;
                length_low as usize + 1
            } else {
                self.index += 1;
                if self.index + 2 > self.buf.len() {
                    return Err(PuffinError::Truncated("literals ext bytes"));
                }
                let ext = read_u16_be(&self.buf[self.index..]) as usize + 127;
                self.index += 2;
                ext + 1
            };
            if self.index + length > self.buf.len() {
                return Err(PuffinError::Truncated("literals payload"));
            }
            // We hand back the source range so the huffer can copy
            // these bytes verbatim — same shape as AOSP's read_fn
            // closure, just without the closure indirection.
            let range = self.index..self.index + length;
            self.index += length;
            Ok(PuffData::Literals { range })
        }
    }

    /// Bytes the reader's lookups index into. Useful when handing
    /// back `Literals { range }` to a downstream consumer.
    pub fn buffer(&self) -> &[u8] {
        self.buf
    }
}

// ─── writer ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriterState {
    WritingNonLiteral,
    WritingSmallLiteral,
    WritingLargeLiteral,
}

/// Streaming writer that materialises [`PuffData`] into the on-disk
/// puff format. Two modes:
///   * sized: caller passes a pre-allocated `Vec<u8>` — boundary
///     checks fail loudly when an op would overflow it.
///   * length-only: pass `None` and we just track the byte count
///     without copying anything (used to size the output up front).
pub struct PuffWriter<'a> {
    out: Option<&'a mut Vec<u8>>,
    /// Logical byte position of the next write — advances even when
    /// `out` is None so callers can pre-size their buffer.
    index: usize,
    /// Where the current literals run started in the buffer (so we
    /// can patch the length byte once flushed).
    len_index: usize,
    /// Bytes accumulated in the current literals run.
    cur_literals_length: usize,
    state: WriterState,
}

impl<'a> PuffWriter<'a> {
    pub fn new(out: Option<&'a mut Vec<u8>>) -> Self {
        Self {
            out,
            index: 0,
            len_index: 0,
            cur_literals_length: 0,
            state: WriterState::WritingNonLiteral,
        }
    }

    /// Total bytes written (or that would have been written).
    pub fn size(&self) -> usize {
        self.index
    }

    /// Push one puff item. Mirrors AOSP's `BufferPuffWriter::Insert`
    /// state machine carefully — same offsets, same memmove on the
    /// 127-byte literal run boundary so the layout matches bit-for-bit.
    pub fn insert(&mut self, item: &PuffData) -> PuffinResult<()> {
        match item {
            PuffData::Literal { byte } => self.insert_literal_byte(*byte),
            PuffData::Literals { range } => self.insert_literals_range(range.clone()),
            PuffData::LenDist { length, distance } => {
                self.insert_lendist(*length, *distance)
            }
            PuffData::BlockMetadata { bytes } => self.insert_block_metadata(bytes),
            PuffData::EndOfBlock { .. } => self.insert_end_of_block(),
        }
    }

    fn enter_literals(&mut self) {
        if self.state == WriterState::WritingNonLiteral {
            self.len_index = self.index;
            self.index += 1;
            self.state = WriterState::WritingSmallLiteral;
        }
    }

    fn promote_to_large_literals(&mut self) -> PuffinResult<()> {
        // Only transition once when crossing the 127-byte threshold.
        if self.cur_literals_length > 127 {
            return Ok(());
        }
        if let Some(out) = self.out.as_deref_mut() {
            if self.index + 2 > out.len() {
                return Err(PuffinError::Truncated(
                    "puff buffer too small for literal upgrade",
                ));
            }
            // Shift two bytes forward to make room for the length
            // pair. The shift starts AFTER the 1-byte placeholder
            // header, just like upstream's `memmove`.
            let from = self.len_index + 1;
            let to = self.len_index + 3;
            out.copy_within(from..from + self.cur_literals_length, to);
        }
        self.index += 2;
        self.state = WriterState::WritingLargeLiteral;
        Ok(())
    }

    fn insert_literal_byte(&mut self, byte: u8) -> PuffinResult<()> {
        self.enter_literals();
        if self.cur_literals_length + 1 > 127 {
            self.promote_to_large_literals()?;
        }
        if let Some(out) = self.out.as_deref_mut() {
            if self.index >= out.len() {
                return Err(PuffinError::Truncated("puff literal byte"));
            }
            out[self.index] = byte;
        }
        self.index += 1;
        self.cur_literals_length += 1;
        if self.cur_literals_length == LITERALS_MAX_LENGTH {
            self.flush_literals()?;
        }
        Ok(())
    }

    fn insert_literals_range(&mut self, range: Range<usize>) -> PuffinResult<()> {
        let length = range.len();
        if length == 0 {
            return Ok(());
        }
        self.enter_literals();
        if self.cur_literals_length + length > 127
            && self.state == WriterState::WritingSmallLiteral
        {
            self.promote_to_large_literals()?;
        }
        if let Some(out) = self.out.as_deref_mut() {
            if self.index + length > out.len() {
                return Err(PuffinError::Truncated("puff literals range"));
            }
            // The Range form references some external source slice we
            // don't own; the huffer side knows how to feed those
            // bytes through `write_literals_from_slice` instead.
            return Err(PuffinError::Unsupported(format!(
                "PuffWriter::insert(Literals {{ range }}) needs caller to use write_literals_from_slice; got range len={length}"
            )));
        }
        self.index += length;
        self.cur_literals_length += length;
        if self.cur_literals_length >= LITERALS_MAX_LENGTH {
            self.flush_literals()?;
        }
        Ok(())
    }

    /// Like [`insert_literals_range`], but takes the actual bytes —
    /// callers that emit a literals run hand us the slice directly so
    /// we don't need lifetime gymnastics with the puff_reader's
    /// internal buffer.
    pub fn write_literals_from_slice(&mut self, src: &[u8]) -> PuffinResult<()> {
        let mut written = 0usize;
        while written < src.len() {
            let chunk = (src.len() - written).min(LITERALS_MAX_LENGTH - self.cur_literals_length);
            self.enter_literals();
            if self.cur_literals_length + chunk > 127
                && self.state == WriterState::WritingSmallLiteral
            {
                self.promote_to_large_literals()?;
            }
            if let Some(out) = self.out.as_deref_mut() {
                if self.index + chunk > out.len() {
                    return Err(PuffinError::Truncated("puff literals payload"));
                }
                out[self.index..self.index + chunk]
                    .copy_from_slice(&src[written..written + chunk]);
            }
            self.index += chunk;
            self.cur_literals_length += chunk;
            written += chunk;
            if self.cur_literals_length == LITERALS_MAX_LENGTH {
                self.flush_literals()?;
            }
        }
        Ok(())
    }

    fn insert_lendist(&mut self, length: u16, distance: u16) -> PuffinResult<()> {
        self.flush_literals()?;
        if !(3..=258).contains(&length) {
            return Err(PuffinError::Decode(format!(
                "lendist length out of range: {length}"
            )));
        }
        if !(1..=32_768).contains(&distance) {
            return Err(PuffinError::Decode(format!(
                "lendist distance out of range: {distance}"
            )));
        }
        if length < 130 {
            if let Some(out) = self.out.as_deref_mut() {
                if self.index + 3 > out.len() {
                    return Err(PuffinError::Truncated("lendist short"));
                }
                out[self.index] = LEN_DIST_HEADER | (length as u8 - 3);
            }
            self.index += 1;
        } else {
            if let Some(out) = self.out.as_deref_mut() {
                if self.index + 4 > out.len() {
                    return Err(PuffinError::Truncated("lendist long"));
                }
                out[self.index] = LEN_DIST_HEADER | 127;
                out[self.index + 1] = (length - 3 - 127) as u8;
            }
            self.index += 2;
        }
        if let Some(out) = self.out.as_deref_mut() {
            write_u16_be(&mut out[self.index..], distance - 1);
        }
        self.index += 2;
        self.len_index = self.index;
        self.state = WriterState::WritingNonLiteral;
        Ok(())
    }

    fn insert_block_metadata(&mut self, bytes: &[u8]) -> PuffinResult<()> {
        self.flush_literals()?;
        let length = bytes.len();
        if !(1..=MAX_BLOCK_METADATA).contains(&length) {
            return Err(PuffinError::Decode(format!(
                "block metadata length out of range: {length}"
            )));
        }
        if let Some(out) = self.out.as_deref_mut() {
            if self.index + 2 + length > out.len() {
                return Err(PuffinError::Truncated("block metadata"));
            }
            write_u16_be(&mut out[self.index..], (length - 1) as u16);
        }
        self.index += 2;
        if let Some(out) = self.out.as_deref_mut() {
            out[self.index..self.index + length].copy_from_slice(bytes);
        }
        self.index += length;
        self.len_index = self.index;
        self.state = WriterState::WritingNonLiteral;
        Ok(())
    }

    fn insert_end_of_block(&mut self) -> PuffinResult<()> {
        self.flush_literals()?;
        if let Some(out) = self.out.as_deref_mut() {
            if self.index + 2 > out.len() {
                return Err(PuffinError::Truncated("end of block"));
            }
            out[self.index] = LEN_DIST_HEADER | 127;
            out[self.index + 1] = (259 - 3 - 127) as u8;
        }
        self.index += 2;
        self.len_index = self.index;
        self.state = WriterState::WritingNonLiteral;
        Ok(())
    }

    /// Patch up the pending literals run header byte(s) and roll the
    /// state machine back to `WritingNonLiteral`.
    pub fn flush_literals(&mut self) -> PuffinResult<()> {
        if self.cur_literals_length == 0 {
            return Ok(());
        }
        match self.state {
            WriterState::WritingSmallLiteral => {
                debug_assert_eq!(
                    self.cur_literals_length,
                    self.index - self.len_index - 1,
                    "small literals book-keeping desync"
                );
                if let Some(out) = self.out.as_deref_mut() {
                    out[self.len_index] =
                        LITERALS_HEADER | ((self.cur_literals_length - 1) as u8);
                }
                self.len_index = self.index;
                self.state = WriterState::WritingNonLiteral;
            }
            WriterState::WritingLargeLiteral => {
                debug_assert_eq!(
                    self.cur_literals_length,
                    self.index - self.len_index - 3,
                    "large literals book-keeping desync"
                );
                if let Some(out) = self.out.as_deref_mut() {
                    out[self.len_index] = LITERALS_HEADER | 127;
                    let off = self.len_index + 1;
                    write_u16_be(
                        &mut out[off..],
                        (self.cur_literals_length - 127 - 1) as u16,
                    );
                }
                self.len_index = self.index;
                self.state = WriterState::WritingNonLiteral;
            }
            WriterState::WritingNonLiteral => {}
        }
        self.cur_literals_length = 0;
        Ok(())
    }

    /// Public flush — mirrors AOSP's idempotent `Flush`.
    pub fn flush(&mut self) -> PuffinResult<()> {
        self.flush_literals()
    }
}

// ─── helpers ───────────────────────────────────────────────────────────

fn read_u16_be(buf: &[u8]) -> u16 {
    debug_assert!(buf.len() >= 2);
    ((buf[0] as u16) << 8) | (buf[1] as u16)
}

fn write_u16_be(buf: &mut [u8], v: u16) {
    debug_assert!(buf.len() >= 2);
    buf[0] = (v >> 8) as u8;
    buf[1] = (v & 0xFF) as u8;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(items: &[PuffData]) -> Vec<u8> {
        // Sizing pass.
        let mut sizer = PuffWriter::new(None);
        for it in items {
            match it {
                PuffData::Literal { byte } => sizer.insert_literal_byte(*byte).unwrap(),
                PuffData::Literals { range } => {
                    let _ = range; // sized below via slice path
                }
                PuffData::LenDist { length, distance } => {
                    sizer.insert_lendist(*length, *distance).unwrap();
                }
                PuffData::BlockMetadata { bytes } => {
                    sizer.insert_block_metadata(bytes).unwrap()
                }
                PuffData::EndOfBlock { .. } => sizer.insert_end_of_block().unwrap(),
            }
        }
        sizer.flush().unwrap();
        let mut buf = vec![0u8; sizer.size()];

        let mut w = PuffWriter::new(Some(&mut buf));
        for it in items {
            match it {
                PuffData::Literal { byte } => w.insert_literal_byte(*byte).unwrap(),
                PuffData::Literals { range } => {
                    let _ = range;
                }
                PuffData::LenDist { length, distance } => {
                    w.insert_lendist(*length, *distance).unwrap();
                }
                PuffData::BlockMetadata { bytes } => w.insert_block_metadata(bytes).unwrap(),
                PuffData::EndOfBlock { .. } => w.insert_end_of_block().unwrap(),
            }
        }
        w.flush().unwrap();
        buf
    }

    #[test]
    fn meta_then_lendist_then_eob_roundtrips() {
        let items = vec![
            PuffData::BlockMetadata {
                bytes: vec![0x42, 0x10, 0x20, 0x30],
            },
            PuffData::LenDist {
                length: 4,
                distance: 1,
            },
            PuffData::EndOfBlock {
                unused_bits_count: 0,
                unused_bits: 0,
            },
        ];
        let buf = roundtrip(&items);

        let mut r = PuffReader::new(&buf);
        let m = r.get_next().unwrap();
        match m {
            PuffData::BlockMetadata { bytes } => assert_eq!(bytes, vec![0x42, 0x10, 0x20, 0x30]),
            other => panic!("expected metadata, got {other:?}"),
        }
        match r.get_next().unwrap() {
            PuffData::LenDist { length, distance } => {
                assert_eq!(length, 4);
                assert_eq!(distance, 1);
            }
            other => panic!("expected lendist, got {other:?}"),
        }
        match r.get_next().unwrap() {
            PuffData::EndOfBlock { .. } => {}
            other => panic!("expected eob, got {other:?}"),
        }
    }

    #[test]
    fn small_literals_run() {
        let mut buf = vec![0u8; 32];
        let mut w = PuffWriter::new(Some(&mut buf));
        w.insert_block_metadata(&[0x01]).unwrap();
        w.write_literals_from_slice(b"hello").unwrap();
        w.insert_end_of_block().unwrap();
        w.flush().unwrap();

        let used = w.size();
        let mut r = PuffReader::new(&buf[..used]);
        let _ = r.get_next().unwrap(); // metadata
        match r.get_next().unwrap() {
            PuffData::Literals { range } => {
                assert_eq!(&r.buffer()[range.clone()], b"hello");
            }
            other => panic!("expected literals, got {other:?}"),
        }
    }

    #[test]
    fn long_literal_promotion() {
        // 200 bytes — crosses the 127-byte upgrade boundary.
        let payload: Vec<u8> = (0..200u8).collect();
        let mut buf = vec![0u8; 1024];
        let mut w = PuffWriter::new(Some(&mut buf));
        w.insert_block_metadata(&[0x99]).unwrap();
        w.write_literals_from_slice(&payload).unwrap();
        w.insert_end_of_block().unwrap();
        w.flush().unwrap();

        let used = w.size();
        let mut r = PuffReader::new(&buf[..used]);
        let _ = r.get_next().unwrap();
        match r.get_next().unwrap() {
            PuffData::Literals { range } => {
                assert_eq!(&r.buffer()[range.clone()], &payload[..]);
            }
            other => panic!("expected long literals, got {other:?}"),
        }
    }
}
