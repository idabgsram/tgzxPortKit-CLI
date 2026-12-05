//! Pure-Rust port of `puffin/src/huffman_table.cc` — the shared
//! Huffman code builder used by both [`puffer`] and [`huffer`].
//!
//! Keeps the same dual personality as upstream:
//!   * decode side: read a dynamic Huffman header out of a deflate
//!     bit stream and build forward (code → alphabet) lookup tables;
//!   * encode side: read the puffed metadata bytes back, build
//!     reverse (alphabet → Huffman code) tables, and emit the
//!     deflate header bits identically.
//!
//! The forward lookup table layout mirrors AOSP exactly: indexed by
//! the next `max_bits` bits cached from the bit reader, every entry
//! is `(alphabet | 0x8000)` when it represents a real code or `0` when
//! the bit pattern is unused. The 0x8000 flag bit lets the puffer skip
//! a separate "is set?" check.

use super::bit_io::{BitReader, BitWriter};
use super::{PuffinError, PuffinResult};

pub const MAX_HUFFMAN_BITS: usize = 15;

// ─── RFC 1951 lookup tables (identical to upstream) ─────────────────────

#[rustfmt::skip]
pub const PERMUTATIONS: [u8; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

#[rustfmt::skip]
pub const LENGTH_BASES: [u16; 30] = [
    3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23,  27,
    31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258, 0xFFFF,
];

#[rustfmt::skip]
pub const LENGTH_EXTRA_BITS: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

#[rustfmt::skip]
pub const DISTANCE_BASES: [u16; 31] = [
    1,    2,    3,    4,    5,    7,     9,     13,    17,    25,   33,
    49,   65,   97,   129,  193,  257,   385,   513,   769,   1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 0xFFFF,
];

#[rustfmt::skip]
pub const DISTANCE_EXTRA_BITS: [u8; 30] = [
    0, 0, 0,  0,  1,  1,  2,  2,  3,  3,
    4, 4, 5,  5,  6,  6,  7,  7,  8,  8,
    9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];

// ─── DEFLATE block type ─────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockType {
    Uncompressed = 0,
    Fixed = 1,
    Dynamic = 2,
}

impl BlockType {
    pub fn from_bits(b: u8) -> PuffinResult<Self> {
        match b {
            0 => Ok(Self::Uncompressed),
            1 => Ok(Self::Fixed),
            2 => Ok(Self::Dynamic),
            other => Err(PuffinError::Decode(format!(
                "invalid block type: {other}"
            ))),
        }
    }
}

// ─── HuffmanTable ───────────────────────────────────────────────────────

/// Per-block Huffman code state. Reused across blocks within one
/// puff/huff session — each `build_*` method resets the relevant
/// vectors so we don't reallocate.
pub struct HuffmanTable {
    // Sized once on first dynamic / fixed build and kept at that size
    // for the lifetime of this table — same trick as AOSP's
    // `lit_len_lens_` etc. We never store length 0 for unused slots,
    // so the `lens` vectors track exactly the active alphabet count.
    lit_len_lens: Vec<u8>,
    lit_len_hcodes: Vec<u16>, // forward (decode): bits → alphabet|0x8000
    lit_len_rcodes: Vec<u16>, // reverse (encode): alphabet → Huffman code
    pub lit_len_max_bits: usize,

    distance_lens: Vec<u8>,
    distance_hcodes: Vec<u16>,
    distance_rcodes: Vec<u16>,
    pub distance_max_bits: usize,

    // Code-length code tables (only used for dynamic blocks).
    code_lens: Vec<u8>,
    code_hcodes: Vec<u16>,
    code_rcodes: Vec<u16>,
    code_max_bits: usize,

    /// Scratch buffer for the contiguous lit_len + distance code
    /// length array. AOSP uses one contiguous buffer because RLE
    /// repeats may straddle the lit_len/distance boundary
    /// (b/72815313).
    tmp_lens: Vec<u8>,

    /// Reusable scratch for `init_huffman_codes`.
    code_index_pairs: Vec<CodeIndexPair>,

    initialized_decoder: bool,
    initialized_encoder: bool,
    fixed_built: bool,
}

#[derive(Debug, Clone, Copy)]
struct CodeIndexPair {
    code: u16,
    index: u16,
}

impl Default for HuffmanTable {
    fn default() -> Self {
        Self::new()
    }
}

impl HuffmanTable {
    pub fn new() -> Self {
        Self {
            lit_len_lens: Vec::new(),
            lit_len_hcodes: Vec::new(),
            lit_len_rcodes: Vec::new(),
            lit_len_max_bits: 0,
            distance_lens: Vec::new(),
            distance_hcodes: Vec::new(),
            distance_rcodes: Vec::new(),
            distance_max_bits: 0,
            code_lens: Vec::new(),
            code_hcodes: Vec::new(),
            code_rcodes: Vec::new(),
            code_max_bits: 0,
            tmp_lens: Vec::new(),
            code_index_pairs: Vec::with_capacity(288),
            initialized_decoder: false,
            initialized_encoder: false,
            fixed_built: false,
        }
    }

    // ───── Decoder-side accessors (puffer uses these) ──────────────

    /// Decode a code-length code (alphabet 0..=18). Returns the
    /// alphabet symbol and how many bits the matching Huffman code
    /// occupies. The caller passes the next `code_max_bits` cached
    /// bits as `bits` and uses `nbits` to drop the right amount.
    #[inline]
    pub fn code_alphabet(&self, bits: u32) -> PuffinResult<(u16, usize)> {
        let hc = self.code_hcodes[bits as usize];
        if hc & 0x8000 == 0 {
            return Err(PuffinError::Decode(
                "code-length lookup hit unused slot".into(),
            ));
        }
        let alphabet = hc & 0x7FFF;
        let nbits = self.code_lens[alphabet as usize] as usize;
        Ok((alphabet, nbits))
    }

    #[inline]
    pub fn lit_len_alphabet(&self, bits: u32) -> PuffinResult<(u16, usize)> {
        let hc = self.lit_len_hcodes[bits as usize];
        if hc & 0x8000 == 0 {
            return Err(PuffinError::Decode(
                "lit/len lookup hit unused slot".into(),
            ));
        }
        let alphabet = hc & 0x7FFF;
        let nbits = self.lit_len_lens[alphabet as usize] as usize;
        Ok((alphabet, nbits))
    }

    #[inline]
    pub fn distance_alphabet(&self, bits: u32) -> PuffinResult<(u16, usize)> {
        let hc = self.distance_hcodes[bits as usize];
        if hc & 0x8000 == 0 {
            return Err(PuffinError::Decode(
                "distance lookup hit unused slot".into(),
            ));
        }
        let alphabet = hc & 0x7FFF;
        let nbits = self.distance_lens[alphabet as usize] as usize;
        Ok((alphabet, nbits))
    }

    /// Bit length of the end-of-block symbol (alphabet 256). Used by
    /// the puffer's tight loop as a safety hatch when the bit cache
    /// can't service the full lit_len_max_bits.
    pub fn end_of_block_bit_length(&self) -> PuffinResult<usize> {
        if self.lit_len_lens.len() <= 256 {
            return Err(PuffinError::Decode(
                "EOB symbol not defined in current table".into(),
            ));
        }
        Ok(self.lit_len_lens[256] as usize)
    }

    // ───── Encoder-side accessors (huffer uses these) ──────────────

    #[inline]
    pub fn code_huffman(&self, alphabet: u16) -> PuffinResult<(u16, usize)> {
        let i = alphabet as usize;
        if i >= self.code_lens.len() {
            return Err(PuffinError::Decode(format!(
                "code_huffman: alphabet {alphabet} out of range"
            )));
        }
        Ok((self.code_rcodes[i], self.code_lens[i] as usize))
    }

    #[inline]
    pub fn lit_len_huffman(&self, alphabet: u16) -> PuffinResult<(u16, usize)> {
        let i = alphabet as usize;
        if i >= self.lit_len_lens.len() {
            return Err(PuffinError::Decode(format!(
                "lit_len_huffman: alphabet {alphabet} out of range"
            )));
        }
        Ok((self.lit_len_rcodes[i], self.lit_len_lens[i] as usize))
    }

    #[inline]
    pub fn distance_huffman(&self, alphabet: u16) -> PuffinResult<(u16, usize)> {
        let i = alphabet as usize;
        if i >= self.distance_lens.len() {
            return Err(PuffinError::Decode(format!(
                "distance_huffman: alphabet {alphabet} out of range"
            )));
        }
        Ok((self.distance_rcodes[i], self.distance_lens[i] as usize))
    }

    // ───── Core code-table construction ────────────────────────────

    /// Build the canonical RFC 1951 codes from a length array. After
    /// this returns, `self.code_index_pairs` lists every assigned
    /// code (pre-bit-reversed) and `*max_bits` holds the longest
    /// code length encountered. Direct port of `InitHuffmanCodes`.
    fn init_huffman_codes(&mut self, lens: &[u8], max_bits: &mut usize) -> PuffinResult<()> {
        let mut len_count = [0u16; MAX_HUFFMAN_BITS + 1];
        let mut next_code = [0u16; MAX_HUFFMAN_BITS + 1];

        for &len in lens {
            if len as usize > MAX_HUFFMAN_BITS {
                return Err(PuffinError::Decode(format!(
                    "huffman length {len} exceeds {}",
                    MAX_HUFFMAN_BITS
                )));
            }
            len_count[len as usize] += 1;
        }

        // Find longest code.
        *max_bits = 0;
        for bits in (1..=MAX_HUFFMAN_BITS).rev() {
            if len_count[bits] != 0 {
                *max_bits = bits;
                break;
            }
        }

        // Reject oversubscribed sets — same constraint as upstream.
        for idx in 1..=*max_bits {
            if len_count[idx] as u32 > (1u32 << idx) {
                return Err(PuffinError::Decode("oversubscribed huffman code".into()));
            }
        }

        // Compute the first canonical code at each length.
        let mut code = 0u16;
        len_count[0] = 0;
        for bits in 1..=MAX_HUFFMAN_BITS {
            code = (code + len_count[bits - 1]) << 1;
            next_code[bits] = code;
        }

        self.code_index_pairs.clear();
        for (idx, &len) in lens.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let len = len as usize;
            // Reverse the canonical code so the decoder, which reads
            // LSB-first, finds the right alphabet from the cached
            // bits. Same bit-twiddle as AOSP.
            let mut rev = 0u16;
            let mut tmp = next_code[len];
            for _ in 0..len {
                rev <<= 1;
                rev |= tmp & 1;
                tmp >>= 1;
            }
            self.code_index_pairs.push(CodeIndexPair {
                code: rev,
                index: idx as u16,
            });
            next_code[len] += 1;
        }
        Ok(())
    }

    /// Build the forward lookup table (code bits → alphabet|0x8000)
    /// used by the decoder. `*max_bits` and `*hcodes` are written.
    fn build_huffman_codes(
        &mut self,
        lens: &[u8],
        hcodes: &mut Vec<u16>,
        max_bits: &mut usize,
    ) -> PuffinResult<()> {
        self.init_huffman_codes(lens, max_bits)?;
        // Keep alphabets ordered by descending bit length so shorter
        // codes get to "win" overlapping table slots. Same sort key
        // as AOSP's `BuildHuffmanCodes`.
        self.code_index_pairs
            .sort_by(|a, b| lens[b.index as usize].cmp(&lens[a.index as usize]));

        let table_size = 1usize << *max_bits;
        if hcodes.len() < table_size {
            hcodes.resize(table_size, 0);
        }
        // Only zero out the region we'll actually populate.
        for v in &mut hcodes[..table_size] {
            *v = 0;
        }

        // Spread each code across every higher-bit slot whose low bits
        // collide with this code, mirroring AOSP's loop unrolling.
        let pairs = self.code_index_pairs.clone();
        for cip in &pairs {
            hcodes[cip.code as usize] = cip.index | 0x8000;
            let len = lens[cip.index as usize] as usize;
            let fill_bits = *max_bits - len;
            let stride = 1usize << len;
            for k in 1..(1usize << fill_bits) {
                let location = (k << len) | cip.code as usize;
                if hcodes[location] & 0x8000 == 0 {
                    hcodes[location] = cip.index | 0x8000;
                }
            }
            let _ = stride; // kept for clarity; not used post-loop
        }
        Ok(())
    }

    /// Build the reverse table (alphabet → Huffman code) used by the
    /// encoder. Symbols with length 0 stay at 0.
    fn build_huffman_reverse_codes(
        &mut self,
        lens: &[u8],
        rcodes: &mut Vec<u16>,
        max_bits: &mut usize,
    ) -> PuffinResult<()> {
        self.init_huffman_codes(lens, max_bits)?;
        self.code_index_pairs.sort_by_key(|p| p.index);

        if rcodes.len() < lens.len() {
            rcodes.resize(lens.len(), 0);
        }
        let pairs = self.code_index_pairs.clone();
        let mut pi = 0usize;
        for (idx, slot) in rcodes.iter_mut().enumerate().take(lens.len()) {
            if pi < pairs.len() && idx == pairs[pi].index as usize {
                *slot = pairs[pi].code;
                pi += 1;
            } else {
                *slot = 0;
            }
        }
        Ok(())
    }

    // ───── Fixed Huffman table (RFC 1951 § 3.2.6) ──────────────────

    /// Populate this table with the static Huffman codes mandated by
    /// RFC 1951 for fixed-block deflate. Idempotent.
    pub fn build_fixed_huffman_table(&mut self) -> PuffinResult<()> {
        if self.fixed_built {
            return Ok(());
        }

        self.lit_len_lens.resize(288, 0);
        self.lit_len_rcodes.resize(288, 0);
        self.lit_len_hcodes.resize(1 << 9, 0);

        self.distance_lens.resize(30, 0);
        self.distance_rcodes.resize(30, 0);
        self.distance_hcodes.resize(1 << 5, 0);

        let mut i = 0;
        while i < 144 {
            self.lit_len_lens[i] = 8;
            i += 1;
        }
        while i < 256 {
            self.lit_len_lens[i] = 9;
            i += 1;
        }
        while i < 280 {
            self.lit_len_lens[i] = 7;
            i += 1;
        }
        while i < 288 {
            self.lit_len_lens[i] = 8;
            i += 1;
        }
        for slot in &mut self.distance_lens[..30] {
            *slot = 5;
        }

        let lens = std::mem::take(&mut self.lit_len_lens);
        let mut tmp_max = 0;
        let mut hcodes = std::mem::take(&mut self.lit_len_hcodes);
        self.build_huffman_codes(&lens, &mut hcodes, &mut tmp_max)?;
        self.lit_len_hcodes = hcodes;
        self.lit_len_max_bits = tmp_max;
        let mut rcodes = std::mem::take(&mut self.lit_len_rcodes);
        self.build_huffman_reverse_codes(&lens, &mut rcodes, &mut tmp_max)?;
        self.lit_len_rcodes = rcodes;
        self.lit_len_lens = lens;

        let dlens = std::mem::take(&mut self.distance_lens);
        let mut dhcodes = std::mem::take(&mut self.distance_hcodes);
        self.build_huffman_codes(&dlens, &mut dhcodes, &mut tmp_max)?;
        self.distance_hcodes = dhcodes;
        self.distance_max_bits = tmp_max;
        let mut drcodes = std::mem::take(&mut self.distance_rcodes);
        self.build_huffman_reverse_codes(&dlens, &mut drcodes, &mut tmp_max)?;
        self.distance_rcodes = drcodes;
        self.distance_lens = dlens;

        self.fixed_built = true;
        Ok(())
    }

    // ───── Dynamic Huffman table — DECODE side ─────────────────────

    /// Read a dynamic Huffman header from the deflate bit stream and
    /// also serialise it into the puffed `buffer`. Returns the number
    /// of bytes written to `buffer`. Direct port of the decoder
    /// branch of `BuildDynamicHuffmanTable`.
    pub fn build_dynamic_huffman_table_decode(
        &mut self,
        br: &mut BitReader<'_>,
        buffer: &mut [u8],
    ) -> PuffinResult<usize> {
        if !self.initialized_decoder {
            self.code_lens.resize(19, 0);
            self.code_hcodes.resize(1 << 7, 0);
            self.lit_len_lens.resize(286, 0);
            self.lit_len_hcodes.resize(1 << 15, 0);
            self.distance_lens.resize(30, 0);
            self.distance_hcodes.resize(1 << 15, 0);
            self.tmp_lens.resize(286 + 30, 0);
            self.initialized_decoder = true;
        }

        if buffer.len() < 3 {
            return Err(PuffinError::Truncated("dyn header buffer < 3 bytes"));
        }
        let mut index = 0usize;

        // HLIT / HDIST / HCLEN.
        if !br.cache_bits(14) {
            return Err(PuffinError::Truncated("dyn header bits"));
        }
        buffer[index] = br.read_bits(5) as u8;
        let num_lit_len = (br.read_bits(5) as usize) + 257;
        br.drop_bits(5);
        index += 1;

        buffer[index] = br.read_bits(5) as u8;
        let num_distance = (br.read_bits(5) as usize) + 1;
        br.drop_bits(5);
        index += 1;

        buffer[index] = br.read_bits(4) as u8;
        let num_codes = (br.read_bits(4) as usize) + 4;
        br.drop_bits(4);
        index += 1;

        check_dyn_array_lengths(num_lit_len, num_distance, num_codes)?;

        if buffer.len() - index < num_codes.div_ceil(2) {
            return Err(PuffinError::Truncated("code lengths buffer"));
        }

        // Read 19 code-length codes via PERMUTATIONS, two per byte
        // (4-bit nibbles). Same packing as upstream so the decoder
        // can be paired with their encoder.
        let mut checked = false;
        let mut idx = 0usize;
        while idx < num_codes {
            if !br.cache_bits(3) {
                return Err(PuffinError::Truncated("code-length nibble"));
            }
            let v = br.read_bits(3) as u8;
            self.code_lens[PERMUTATIONS[idx] as usize] = v;
            if checked {
                buffer[index] |= v;
                index += 1;
            } else {
                buffer[index] = v << 4;
            }
            checked = !checked;
            br.drop_bits(3);
            idx += 1;
        }
        if checked {
            index += 1;
        }
        for i in idx..19 {
            self.code_lens[PERMUTATIONS[i] as usize] = 0;
        }

        let lens_clone = self.code_lens.clone();
        let mut hcodes = std::mem::take(&mut self.code_hcodes);
        let mut max_bits = 0;
        self.build_huffman_codes(&lens_clone, &mut hcodes, &mut max_bits)?;
        self.code_hcodes = hcodes;
        self.code_max_bits = max_bits;

        // Now run RLE expansion of lit_len + distance code lengths.
        let bytes_avail_before = buffer.len() - index;
        let mut tmp = std::mem::take(&mut self.tmp_lens);
        tmp.clear();
        let consumed = self.build_huffman_code_lengths_decode(
            br,
            &mut buffer[index..index + bytes_avail_before],
            self.code_max_bits,
            num_lit_len + num_distance,
            &mut tmp,
        )?;
        self.tmp_lens = tmp;
        index += consumed;

        self.lit_len_lens.clear();
        self.lit_len_lens
            .extend_from_slice(&self.tmp_lens[..num_lit_len]);
        self.distance_lens.clear();
        self.distance_lens
            .extend_from_slice(&self.tmp_lens[num_lit_len..num_lit_len + num_distance]);

        let l = std::mem::take(&mut self.lit_len_lens);
        let mut hc = std::mem::take(&mut self.lit_len_hcodes);
        self.build_huffman_codes(&l, &mut hc, &mut max_bits)?;
        self.lit_len_hcodes = hc;
        self.lit_len_lens = l;
        self.lit_len_max_bits = max_bits;

        let d = std::mem::take(&mut self.distance_lens);
        let mut dh = std::mem::take(&mut self.distance_hcodes);
        self.build_huffman_codes(&d, &mut dh, &mut max_bits)?;
        self.distance_hcodes = dh;
        self.distance_lens = d;
        self.distance_max_bits = max_bits;

        Ok(index)
    }

    fn build_huffman_code_lengths_decode(
        &self,
        br: &mut BitReader<'_>,
        buffer: &mut [u8],
        max_bits: usize,
        num_codes: usize,
        lens: &mut Vec<u8>,
    ) -> PuffinResult<usize> {
        let mut index = 0usize;
        lens.clear();
        let mut idx = 0usize;
        while idx < num_codes {
            if !br.cache_bits(max_bits) {
                return Err(PuffinError::Truncated("code-length symbol"));
            }
            let bits = br.read_bits(max_bits);
            let (code, nbits) = self.code_alphabet(bits)?;
            if index >= buffer.len() {
                return Err(PuffinError::Truncated("code-length output buffer"));
            }
            br.drop_bits(nbits);
            if code < 16 {
                buffer[index] = code as u8;
                index += 1;
                lens.push(code as u8);
                idx += 1;
            } else {
                if code >= 19 {
                    return Err(PuffinError::Decode(format!(
                        "code-length code {code} out of range"
                    )));
                }
                let (copy_num, copy_val) = match code {
                    16 => {
                        if idx == 0 {
                            return Err(PuffinError::Decode(
                                "code-length repeat with no previous symbol".into(),
                            ));
                        }
                        if !br.cache_bits(2) {
                            return Err(PuffinError::Truncated("rle 16 ext"));
                        }
                        let extra = br.read_bits(2) as usize;
                        let copy_num = 3 + extra;
                        buffer[index] = (16 + extra) as u8;
                        index += 1;
                        let copy_val = lens[idx - 1];
                        br.drop_bits(2);
                        (copy_num, copy_val)
                    }
                    17 => {
                        if !br.cache_bits(3) {
                            return Err(PuffinError::Truncated("rle 17 ext"));
                        }
                        let extra = br.read_bits(3) as usize;
                        let copy_num = 3 + extra;
                        buffer[index] = (20 + extra) as u8;
                        index += 1;
                        br.drop_bits(3);
                        (copy_num, 0)
                    }
                    18 => {
                        if !br.cache_bits(7) {
                            return Err(PuffinError::Truncated("rle 18 ext"));
                        }
                        let extra = br.read_bits(7) as usize;
                        let copy_num = 11 + extra;
                        buffer[index] = (28 + extra) as u8;
                        index += 1;
                        br.drop_bits(7);
                        (copy_num, 0)
                    }
                    other => {
                        return Err(PuffinError::Decode(format!(
                            "unexpected code-length code {other}"
                        )));
                    }
                };
                idx += copy_num;
                for _ in 0..copy_num {
                    lens.push(copy_val);
                }
            }
        }
        if lens.len() != num_codes {
            return Err(PuffinError::Decode(format!(
                "code-length expansion produced {} entries, expected {}",
                lens.len(),
                num_codes
            )));
        }
        Ok(index)
    }

    // ───── Dynamic Huffman table — ENCODE side ─────────────────────

    /// Read the puffed-side dynamic header from `buffer` and emit the
    /// matching deflate bits via `bw`. Direct port of the encoder
    /// branch of `BuildDynamicHuffmanTable`.
    pub fn build_dynamic_huffman_table_encode(
        &mut self,
        buffer: &[u8],
        bw: &mut BitWriter<'_>,
    ) -> PuffinResult<()> {
        if !self.initialized_encoder {
            self.code_lens.resize(19, 0);
            self.code_rcodes.resize(19, 0);
            self.lit_len_lens.resize(286, 0);
            self.lit_len_rcodes.resize(286, 0);
            self.distance_lens.resize(30, 0);
            self.distance_rcodes.resize(30, 0);
            self.tmp_lens.resize(286 + 30, 0);
            self.initialized_encoder = true;
        }

        if buffer.len() < 3 {
            return Err(PuffinError::Truncated("dyn header buffer too short"));
        }
        let mut index = 0usize;
        let num_lit_len = buffer[index] as usize + 257;
        if !bw.write_bits(5, buffer[index] as u32) {
            return Err(PuffinError::Bit("write HLIT"));
        }
        index += 1;
        let num_distance = buffer[index] as usize + 1;
        if !bw.write_bits(5, buffer[index] as u32) {
            return Err(PuffinError::Bit("write HDIST"));
        }
        index += 1;
        let num_codes = buffer[index] as usize + 4;
        if !bw.write_bits(4, buffer[index] as u32) {
            return Err(PuffinError::Bit("write HCLEN"));
        }
        index += 1;

        check_dyn_array_lengths(num_lit_len, num_distance, num_codes)?;
        if buffer.len() - index < num_codes.div_ceil(2) {
            return Err(PuffinError::Truncated("code-length nibble buffer"));
        }

        // Unpack the 4-bit nibbles back into the code-length array.
        let mut checked = false;
        let mut idx = 0usize;
        while idx < num_codes {
            let len = if checked {
                let v = buffer[index] & 0x0F;
                index += 1;
                v
            } else {
                buffer[index] >> 4
            };
            checked = !checked;
            self.code_lens[PERMUTATIONS[idx] as usize] = len;
            if !bw.write_bits(3, len as u32) {
                return Err(PuffinError::Bit("write code-length nibble"));
            }
            idx += 1;
        }
        if checked {
            index += 1;
        }
        for i in idx..19 {
            self.code_lens[PERMUTATIONS[i] as usize] = 0;
        }

        let lens_clone = self.code_lens.clone();
        let mut rcodes = std::mem::take(&mut self.code_rcodes);
        let mut max_bits = 0;
        self.build_huffman_reverse_codes(&lens_clone, &mut rcodes, &mut max_bits)?;
        self.code_rcodes = rcodes;
        self.code_max_bits = max_bits;

        let mut tmp = std::mem::take(&mut self.tmp_lens);
        let consumed = self.build_huffman_code_lengths_encode(
            &buffer[index..],
            bw,
            num_lit_len + num_distance,
            &mut tmp,
        )?;
        self.tmp_lens = tmp;
        index += consumed;

        self.lit_len_lens.clear();
        self.lit_len_lens
            .extend_from_slice(&self.tmp_lens[..num_lit_len]);
        self.distance_lens.clear();
        self.distance_lens
            .extend_from_slice(&self.tmp_lens[num_lit_len..num_lit_len + num_distance]);

        let l = std::mem::take(&mut self.lit_len_lens);
        let mut rc = std::mem::take(&mut self.lit_len_rcodes);
        self.build_huffman_reverse_codes(&l, &mut rc, &mut max_bits)?;
        self.lit_len_rcodes = rc;
        self.lit_len_lens = l;
        self.lit_len_max_bits = max_bits;

        let d = std::mem::take(&mut self.distance_lens);
        let mut drc = std::mem::take(&mut self.distance_rcodes);
        self.build_huffman_reverse_codes(&d, &mut drc, &mut max_bits)?;
        self.distance_rcodes = drc;
        self.distance_lens = d;
        self.distance_max_bits = max_bits;

        if buffer.len() != index {
            return Err(PuffinError::Decode(format!(
                "dyn header trailing bytes: consumed {} of {}",
                index,
                buffer.len()
            )));
        }
        Ok(())
    }

    fn build_huffman_code_lengths_encode(
        &self,
        buffer: &[u8],
        bw: &mut BitWriter<'_>,
        num_codes: usize,
        lens: &mut Vec<u8>,
    ) -> PuffinResult<usize> {
        lens.clear();
        let mut index = 0usize;
        let mut idx = 0usize;
        while idx < num_codes {
            if index >= buffer.len() {
                return Err(PuffinError::Truncated("rle byte"));
            }
            let pcode = buffer[index];
            index += 1;
            if pcode > 155 {
                return Err(PuffinError::Decode(format!(
                    "rle pcode {pcode} out of range"
                )));
            }
            let code = if pcode < 16 {
                pcode
            } else if pcode < 20 {
                16
            } else if pcode < 28 {
                17
            } else {
                18
            };
            let (hcode, nbits) = self.code_huffman(code as u16)?;
            if !bw.write_bits(nbits, hcode as u32) {
                return Err(PuffinError::Bit("write code-length code"));
            }
            if code < 16 {
                lens.push(code);
                idx += 1;
            } else {
                let (copy_num, copy_val) = match code {
                    16 => {
                        if idx == 0 {
                            return Err(PuffinError::Decode(
                                "rle 16 with no previous symbol".into(),
                            ));
                        }
                        if !bw.write_bits(2, (pcode - 16) as u32) {
                            return Err(PuffinError::Bit("write rle 16 ext"));
                        }
                        let copy_num = 3 + (pcode as usize - 16);
                        let copy_val = lens[idx - 1];
                        (copy_num, copy_val)
                    }
                    17 => {
                        if !bw.write_bits(3, (pcode - 20) as u32) {
                            return Err(PuffinError::Bit("write rle 17 ext"));
                        }
                        let copy_num = 3 + (pcode as usize - 20);
                        (copy_num, 0)
                    }
                    18 => {
                        if !bw.write_bits(7, (pcode - 28) as u32) {
                            return Err(PuffinError::Bit("write rle 18 ext"));
                        }
                        let copy_num = 11 + (pcode as usize - 28);
                        (copy_num, 0)
                    }
                    _ => unreachable!("code clamped above"),
                };
                idx += copy_num;
                for _ in 0..copy_num {
                    lens.push(copy_val);
                }
            }
        }
        if lens.len() != num_codes {
            return Err(PuffinError::Decode(format!(
                "rle expansion produced {} entries, expected {}",
                lens.len(),
                num_codes
            )));
        }
        Ok(index)
    }
}

fn check_dyn_array_lengths(
    num_lit_len: usize,
    num_distance: usize,
    num_codes: usize,
) -> PuffinResult<()> {
    if num_lit_len > 286 || num_distance > 30 || num_codes > 19 {
        return Err(PuffinError::Decode(format!(
            "dyn header: num_lit_len={num_lit_len} num_distance={num_distance} num_codes={num_codes}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_table_builds() {
        let mut t = HuffmanTable::new();
        t.build_fixed_huffman_table().unwrap();
        // EOB symbol (256) sits at length 7 per RFC 1951.
        assert_eq!(t.lit_len_lens[256], 7);
        // Distance codes are all 5 bits.
        assert!(t.distance_lens.iter().all(|&l| l == 5));
        // Decoder lookup picks up the EOB symbol.
        let (a, n) = t.lit_len_huffman(256).unwrap();
        assert_eq!(n, 7);
        // Forward and reverse must agree.
        let (alphabet, nbits) = t.lit_len_alphabet(a as u32).unwrap();
        assert_eq!(alphabet, 256);
        assert_eq!(nbits, 7);
    }

    #[test]
    fn block_type_from_bits() {
        assert_eq!(BlockType::from_bits(0).unwrap(), BlockType::Uncompressed);
        assert_eq!(BlockType::from_bits(1).unwrap(), BlockType::Fixed);
        assert_eq!(BlockType::from_bits(2).unwrap(), BlockType::Dynamic);
        assert!(BlockType::from_bits(3).is_err());
    }
}
