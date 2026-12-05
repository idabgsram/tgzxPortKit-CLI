//! Pure-Rust port of AOSP `external/puffin` — the engine behind the
//! `PUFFDIFF` install-operation type used by Android A/B OTA payloads.
//!
//! Why "puffin" exists at all: when two zip / gzip files differ by a
//! tiny logical change (e.g. one APK inside system.img bumped its
//! version), their *compressed* bytes diverge wildly because deflate
//! is sensitive to any input change. A naive bsdiff over the raw
//! deflate streams is therefore enormous. Puffin sidesteps this by
//! "puffing" each deflate stream into a deterministic, alignment-
//! friendly format that a generator + decompressor pair can losslessly
//! round-trip. bsdiff over the puffed bytes shrinks dramatically.
//!
//! On-disk PUF1 patch layout:
//!
//! ```text
//! "PUF1" (4 B) | header_size u32 BE | metadata::PatchHeader proto
//! | bsdiff patch (BSDIFF40 or BSDF2)
//! ```
//!
//! The PatchHeader carries, for both source and destination:
//! - `deflates`: bit-extents inside the deflate stream that should be
//!   puffed (everything else is byte-level passthrough).
//! - `puffs`: the corresponding byte-extents inside the puffed stream
//!   where each deflate slice expands to.
//! - `puff_length`: total length of the puffed view.
//!
//! Reader integration: `payload::reader` wraps src bytes through
//! `PuffinStream::for_puff` so bsdiff sees the puffed view; writes go
//! into `PuffinStream::for_huff` which converts puffed bytes back
//! into deflate. Result: a pure-Rust replay of AOSP's PuffPatch.
//!
//! This module is split per concern:
//!  * `bit_io`     — bit-level reader/writer over byte slices
//!  * `puff_data`  — types shared between the puff↔deflate conversion
//!  * `puff_io`    — serialiser + parser for the puff byte stream
//!  * `huffman_table` — RFC 1951 Huffman code tables + dynamic
//!                     header helpers
//!  * `puffer`     — deflate → puff transcoder
//!  * `huffer`     — puff → deflate transcoder (bit-exact roundtrip)
//!  * `stream`     — `PuffinStream` random-access wrapper
//!  * `patch`      — top-level `decode_patch` + `apply` driver

pub mod bit_io;
pub mod huffman_table;
pub mod proto;
pub mod puff_data;
pub mod puff_io;
pub mod puffer;
pub mod huffer;
pub mod patch;

/// Errors common to every puffin operation. Kept distinct from the
/// payload-level error type so a payload reader can decide whether
/// to wrap or surface them.
#[derive(Debug)]
pub enum PuffinError {
    Decode(String),
    Bit(&'static str),
    Truncated(&'static str),
    Unsupported(String),
}

impl std::fmt::Display for PuffinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Decode(s) => write!(f, "puffin decode: {s}"),
            Self::Bit(s) => write!(f, "puffin bit IO: {s}"),
            Self::Truncated(s) => write!(f, "puffin truncated: {s}"),
            Self::Unsupported(s) => write!(f, "puffin unsupported: {s}"),
        }
    }
}

impl std::error::Error for PuffinError {}

impl From<prost::DecodeError> for PuffinError {
    fn from(e: prost::DecodeError) -> Self {
        Self::Decode(e.to_string())
    }
}

pub type PuffinResult<T> = Result<T, PuffinError>;
