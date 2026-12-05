//! Fixed-layout header that sits at the start of every payload.bin.
//!
//! The header is *versioned*: the original payload format (major == 1)
//! only carried `manifest_size`, while the modern major == 2 format adds
//! a 4-byte `metadata_signature_size` so the metadata can be signed
//! independently of the data blobs. Real-world Android OTAs have been
//! exclusively major 2 for years, but we parse both so historical
//! sources keep working.

use std::io::{Read, Seek, SeekFrom};

use super::{PayloadError, PayloadResult};

/// Raw "CrAU" bytes as they appear on disk.
pub const PAYLOAD_MAGIC: [u8; 4] = *b"CrAU";

/// Header version that introduced `metadata_signature_size`.
pub const MIN_VERSION_WITH_METADATA_SIG: u64 = 2;

/// The fixed-size portion at the very start of a payload.bin.
///
/// * `manifest_offset` is where the protobuf starts inside the file,
///   i.e. right after this header.
/// * `manifest_size` + `metadata_signature_size` locate the end of the
///   metadata block; all install-operation `data_offset`s are relative
///   to that boundary.
#[derive(Debug, Clone, Copy)]
pub struct PayloadHeader {
    pub major_version: u64,
    pub manifest_size: u64,
    pub metadata_signature_size: u32,
    pub manifest_offset: u64,
    /// Absolute file offset where the install-ops data blobs start.
    /// AOSP calls this `data_offset` in update_engine sources.
    pub data_blob_offset: u64,
}

impl PayloadHeader {
    /// Total byte count occupied by the header itself (magic + version
    /// + sizes). Differs between major 1 and 2.
    pub fn on_disk_size(major_version: u64) -> u64 {
        // 4 (magic) + 8 (version) + 8 (manifest_size) + maybe 4 (sig size)
        if major_version >= MIN_VERSION_WITH_METADATA_SIG {
            24
        } else {
            20
        }
    }

    /// Read + validate a header from any `Read + Seek` source. Leaves
    /// the cursor positioned at `manifest_offset` so a follow-up read
    /// of `manifest_size` bytes grabs the protobuf directly.
    pub fn parse<R: Read + Seek>(r: &mut R) -> PayloadResult<Self> {
        r.seek(SeekFrom::Start(0))?;

        let mut magic = [0u8; 4];
        r.read_exact(&mut magic)?;
        if magic != PAYLOAD_MAGIC {
            return Err(PayloadError::InvalidMagic(magic));
        }

        let major_version = read_u64_be(r)?;
        if major_version == 0 || major_version > 2 {
            // Upstream has only ever defined v1 and v2; bail out loudly
            // rather than silently mis-parsing a future format.
            return Err(PayloadError::UnsupportedVersion(major_version));
        }

        let manifest_size = read_u64_be(r)?;
        let metadata_signature_size = if major_version >= MIN_VERSION_WITH_METADATA_SIG {
            read_u32_be(r)?
        } else {
            0
        };

        let header_len = Self::on_disk_size(major_version);
        let manifest_offset = header_len;
        let data_blob_offset =
            header_len + manifest_size + metadata_signature_size as u64;

        Ok(Self {
            major_version,
            manifest_size,
            metadata_signature_size,
            manifest_offset,
            data_blob_offset,
        })
    }
}

fn read_u64_be<R: Read>(r: &mut R) -> std::io::Result<u64> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)?;
    Ok(u64::from_be_bytes(buf))
}

fn read_u32_be<R: Read>(r: &mut R) -> std::io::Result<u32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)?;
    Ok(u32::from_be_bytes(buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parses_v2_header() {
        // CrAU | major=2 | manifest_size=1000 | sig_size=256
        let mut buf = Vec::new();
        buf.extend_from_slice(&PAYLOAD_MAGIC);
        buf.extend_from_slice(&2u64.to_be_bytes());
        buf.extend_from_slice(&1000u64.to_be_bytes());
        buf.extend_from_slice(&256u32.to_be_bytes());

        let mut cursor = Cursor::new(buf);
        let h = PayloadHeader::parse(&mut cursor).unwrap();

        assert_eq!(h.major_version, 2);
        assert_eq!(h.manifest_size, 1000);
        assert_eq!(h.metadata_signature_size, 256);
        assert_eq!(h.manifest_offset, 24);
        assert_eq!(h.data_blob_offset, 24 + 1000 + 256);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"ZZZZ");
        buf.extend_from_slice(&2u64.to_be_bytes());
        buf.extend_from_slice(&1u64.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        let mut cursor = Cursor::new(buf);
        match PayloadHeader::parse(&mut cursor) {
            Err(PayloadError::InvalidMagic(m)) => assert_eq!(&m, b"ZZZZ"),
            other => panic!("expected InvalidMagic, got {other:?}"),
        }
    }

    #[test]
    fn rejects_future_version() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&PAYLOAD_MAGIC);
        buf.extend_from_slice(&99u64.to_be_bytes());
        buf.extend_from_slice(&0u64.to_be_bytes());
        buf.extend_from_slice(&0u32.to_be_bytes());
        let mut cursor = Cursor::new(buf);
        match PayloadHeader::parse(&mut cursor) {
            Err(PayloadError::UnsupportedVersion(v)) => assert_eq!(v, 99),
            other => panic!("expected UnsupportedVersion, got {other:?}"),
        }
    }
}
