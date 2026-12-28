//! Chromium-style A/B OTA payload.bin support.
//!
//! A payload.bin is the modern Android OTA container every A/B device has
//! consumed since Android 7. Structure on disk:
//!
//! ```text
//!  +--------------------------------------+
//!  | "CrAU" magic (4 B)                   |
//!  | major_version u64 BE (=2 currently)  |
//!  | manifest_size u64 BE                 |
//!  | metadata_signature_size u32 BE       |   (major >= 2)
//!  | manifest (protobuf, manifest_size B) |
//!  | metadata_signature                   |
//!  | --- blobs area (data_offset refs) ---|
//!  | payload_signature                    |   (optional)
//!  +--------------------------------------+
//! ```
//!
//! Each `PartitionUpdate` inside the manifest is a list of
//! `InstallOperation`s. Executing them in order against the source image
//! (or `/dev/zero` for a full OTA) reconstructs the target partition
//! image, block for block.
//!
//! This module lives inside `crate::payload` and is organised so each
//! concern has its own file:
//!   * `proto`   — prost-generated schema types (DeltaArchiveManifest, …)
//!   * `header`  — the 24-byte + optional signature-size header
//!   * `ops`     — shared helpers: extent math, SHA-256 verify, decompress
//!   * `reader`  — open(path) → manifest + random-access blob fetch
//!   * `writer`  — full OTA writer (later session)
//!   * `delta`   — delta writer (last session)

pub mod bsdiff;
pub mod header;
pub mod ops;
pub mod proto;
pub mod reader;
pub mod tolerant;
pub mod verity;
pub mod writer;

pub use header::{PayloadHeader, PAYLOAD_MAGIC};
pub use reader::PayloadReader;

/// Errors surfaced by every payload.bin operation. Keeps the common
/// decode / I/O / op-execution flavours distinct so the caller can
/// choose which to log versus which to fail the build on.
#[derive(Debug)]
pub enum PayloadError {
    Io(std::io::Error),
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u64),
    Decode(String),
    Unsupported(String),
    HashMismatch { partition: String, op_index: usize, expected: String, got: String },
    SizeMismatch { partition: String, expected: u64, got: u64 },
}

impl std::fmt::Display for PayloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "payload I/O: {e}"),
            Self::InvalidMagic(b) => write!(
                f,
                "payload.bin magic mismatch: got {:?}, expected CrAU",
                std::str::from_utf8(b).unwrap_or("<non-utf8>")
            ),
            Self::UnsupportedVersion(v) => write!(f, "payload.bin major version {v} not supported"),
            Self::Decode(e) => write!(f, "payload protobuf: {e}"),
            Self::Unsupported(s) => write!(f, "payload op not supported: {s}"),
            Self::HashMismatch { partition, op_index, expected, got } => write!(
                f,
                "payload hash mismatch in {partition} op #{op_index}: expected {expected}, got {got}"
            ),
            Self::SizeMismatch { partition, expected, got } => write!(
                f,
                "payload size mismatch for {partition}: expected {expected}, got {got}"
            ),
        }
    }
}

impl std::error::Error for PayloadError {}

impl From<std::io::Error> for PayloadError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<prost::DecodeError> for PayloadError {
    fn from(e: prost::DecodeError) -> Self {
        Self::Decode(e.to_string())
    }
}

pub type PayloadResult<T> = Result<T, PayloadError>;
