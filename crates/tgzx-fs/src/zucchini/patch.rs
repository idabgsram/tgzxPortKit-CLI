//! Zucchini patch parser — pulls the on-disk header + per-element
//! header + the seven length-prefixed streams out of the patch
//! buffer. No interpretation of the streams happens here; that's
//! the apply module's job.

#[derive(Debug)]
pub enum ZucchiniError {
    /// Patch buffer too short for the field we tried to read.
    Truncated(&'static str),
    /// First 4 bytes don't match the expected `Zucc` magic.
    BadMagic([u8; 4]),
    /// Major or minor version we don't speak.
    UnsupportedVersion { major: u16, minor: u16 },
    /// New / old size declared in the header doesn't match what
    /// the caller passed to `apply`.
    SizeMismatch { kind: &'static str, expected: u32, got: usize },
    /// CRC32 mismatch (either source or output).
    CrcMismatch { kind: &'static str, expected: u32, got: u32 },
    /// The patch declares an element type we haven't ported a
    /// disassembler for. Carries the raw `exe_type` bytes so the
    /// caller can log + decide whether to fall back.
    UnsupportedExeType([u8; 4]),
    /// Internal invariant break — varint overran a stream, eq
    /// covers more bytes than the new image, etc. Carries the
    /// developer-facing description.
    Decode(String),
}

impl std::fmt::Display for ZucchiniError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated(s) => write!(f, "zucchini truncated: {s}"),
            Self::BadMagic(m) => write!(f, "bad zucchini magic: {m:?}"),
            Self::UnsupportedVersion { major, minor } => {
                write!(f, "zucchini patch version {major}.{minor} unsupported")
            }
            Self::SizeMismatch { kind, expected, got } => {
                write!(f, "zucchini {kind} size: declared {expected}, got {got}")
            }
            Self::CrcMismatch { kind, expected, got } => write!(
                f,
                "zucchini {kind} CRC32 mismatch: expected {expected:08x}, got {got:08x}"
            ),
            Self::UnsupportedExeType(t) => {
                let s = std::str::from_utf8(t).unwrap_or("?");
                write!(f, "zucchini element exe_type '{s}' has no Rust disassembler yet")
            }
            Self::Decode(s) => write!(f, "zucchini decode: {s}"),
        }
    }
}

impl std::error::Error for ZucchiniError {}

/// Magic bytes at the start of every Zucchini patch — `Zucc` LE
/// (== 0x6363_755A as a u32).
pub const ZUCCHINI_MAGIC: &[u8; 4] = b"Zucc";

/// Element-header `exe_type` for the no-disassembler / raw element
/// kind. Spelled `NoOp` in big-endian text, stored as 4 bytes
/// little-endian inside the patch (== 0x704F_6F4E).
pub const EXE_TYPE_NOOP: [u8; 4] = *b"NoOp";

/// Element-header `exe_type` for AArch64 ELF — branches (B/BL,
/// B.cond/CBZ/CBNZ, TBZ/TBNZ) get reference-corrected.
pub const EXE_TYPE_EA64: [u8; 4] = *b"EA64";

/// Major version we speak. Chromium currently ships 1.x; refusing
/// to apply unknown majors keeps us from silently mis-parsing a
/// future format break.
pub const SUPPORTED_MAJOR: u16 = 1;

/// File-level header that prefixes every patch (24 bytes).
#[derive(Debug, Clone)]
pub struct PatchHeader {
    pub major_version: u16,
    pub minor_version: u16,
    pub old_size: u32,
    pub old_crc: u32,
    pub new_size: u32,
    pub new_crc: u32,
}

impl PatchHeader {
    pub const SIZE: usize = 24;

    pub fn parse(buf: &[u8]) -> Result<Self, ZucchiniError> {
        if buf.len() < Self::SIZE {
            return Err(ZucchiniError::Truncated("patch header"));
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&buf[0..4]);
        if &magic != ZUCCHINI_MAGIC {
            return Err(ZucchiniError::BadMagic(magic));
        }
        let major_version = u16::from_le_bytes(buf[4..6].try_into().unwrap());
        let minor_version = u16::from_le_bytes(buf[6..8].try_into().unwrap());
        if major_version != SUPPORTED_MAJOR {
            return Err(ZucchiniError::UnsupportedVersion {
                major: major_version,
                minor: minor_version,
            });
        }
        Ok(Self {
            major_version,
            minor_version,
            old_size: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            old_crc: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            new_size: u32::from_le_bytes(buf[16..20].try_into().unwrap()),
            new_crc: u32::from_le_bytes(buf[20..24].try_into().unwrap()),
        })
    }
}

/// Per-element header (22 bytes). One of these prefixes each
/// element block; the patch declares `element_count` of them.
#[derive(Debug, Clone)]
pub struct ElementHeader {
    pub old_offset: u32,
    pub old_length: u32,
    pub new_offset: u32,
    pub new_length: u32,
    pub exe_type: [u8; 4],
    pub disasm_version: u16,
}

impl ElementHeader {
    pub const SIZE: usize = 22;

    pub fn parse(buf: &[u8]) -> Result<Self, ZucchiniError> {
        if buf.len() < Self::SIZE {
            return Err(ZucchiniError::Truncated("element header"));
        }
        let mut exe_type = [0u8; 4];
        exe_type.copy_from_slice(&buf[16..20]);
        Ok(Self {
            old_offset: u32::from_le_bytes(buf[0..4].try_into().unwrap()),
            old_length: u32::from_le_bytes(buf[4..8].try_into().unwrap()),
            new_offset: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            new_length: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            exe_type,
            disasm_version: u16::from_le_bytes(buf[20..22].try_into().unwrap()),
        })
    }

    pub fn is_noop(&self) -> bool {
        self.exe_type == EXE_TYPE_NOOP
    }
}

/// The seven length-prefixed streams + reference pools that every
/// element carries, in patch byte order.
#[derive(Debug, Clone)]
pub struct ElementStreams<'a> {
    pub equiv_src_skip: &'a [u8],
    pub equiv_dst_skip: &'a [u8],
    pub equiv_copy_count: &'a [u8],
    pub extra_data: &'a [u8],
    pub raw_delta_skip: &'a [u8],
    pub raw_delta_diff: &'a [u8],
    pub reference_delta: &'a [u8],
    /// `[(pool_tag, varuint_extra_targets_bytes), ...]`. Empty for
    /// NoOp elements (pool_count = 0).
    pub reference_pools: Vec<(u8, &'a [u8])>,
}

/// Parsed-but-not-applied patch view. `apply` consumes this.
#[derive(Debug)]
pub struct ParsedPatch<'a> {
    pub header: PatchHeader,
    pub elements: Vec<(ElementHeader, ElementStreams<'a>)>,
}

impl<'a> ParsedPatch<'a> {
    /// Parse a complete patch buffer. Returns the header + each
    /// element with its seven streams sliced out (no copy).
    pub fn parse(patch: &'a [u8]) -> Result<Self, ZucchiniError> {
        let header = PatchHeader::parse(patch)?;
        let mut cursor = PatchHeader::SIZE;
        if patch.len() < cursor + 4 {
            return Err(ZucchiniError::Truncated("element_count"));
        }
        let element_count =
            u32::from_le_bytes(patch[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;

        let mut elements = Vec::with_capacity(element_count);
        for _ in 0..element_count {
            let elem_hdr = ElementHeader::parse(&patch[cursor..])?;
            cursor += ElementHeader::SIZE;
            // Six length-prefixed buffers in this exact order.
            let mut streams: [&[u8]; 7] = [&[]; 7];
            for slot in streams.iter_mut() {
                *slot = read_lp_buffer(patch, &mut cursor)?;
            }
            // pool_count + entries
            if patch.len() < cursor + 4 {
                return Err(ZucchiniError::Truncated("pool_count"));
            }
            let pool_count =
                u32::from_le_bytes(patch[cursor..cursor + 4].try_into().unwrap()) as usize;
            cursor += 4;
            let mut pools = Vec::with_capacity(pool_count);
            for _ in 0..pool_count {
                if patch.len() < cursor + 1 {
                    return Err(ZucchiniError::Truncated("pool_tag"));
                }
                let tag = patch[cursor];
                cursor += 1;
                let buf = read_lp_buffer(patch, &mut cursor)?;
                pools.push((tag, buf));
            }
            elements.push((
                elem_hdr,
                ElementStreams {
                    equiv_src_skip: streams[0],
                    equiv_dst_skip: streams[1],
                    equiv_copy_count: streams[2],
                    extra_data: streams[3],
                    raw_delta_skip: streams[4],
                    raw_delta_diff: streams[5],
                    reference_delta: streams[6],
                    reference_pools: pools,
                },
            ));
        }
        Ok(Self { header, elements })
    }
}

/// Read a `u32 size; bytes[size]` length-prefixed buffer at
/// `cursor`, advancing the cursor past it. Returns the slice
/// (zero-copy reference into `patch`).
fn read_lp_buffer<'a>(patch: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], ZucchiniError> {
    if patch.len() < *cursor + 4 {
        return Err(ZucchiniError::Truncated("lp size"));
    }
    let size = u32::from_le_bytes(patch[*cursor..*cursor + 4].try_into().unwrap()) as usize;
    *cursor += 4;
    if patch.len() < *cursor + size {
        return Err(ZucchiniError::Truncated("lp body"));
    }
    let slice = &patch[*cursor..*cursor + size];
    *cursor += size;
    Ok(slice)
}
