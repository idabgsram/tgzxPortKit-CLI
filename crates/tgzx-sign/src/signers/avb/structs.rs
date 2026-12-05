//! Fixed-layout big-endian structs that map 1:1 to libavb's C defs.
//!
//! Sources:
//!   * <https://android.googlesource.com/platform/external/avb/+/refs/heads/master/libavb/avb_vbmeta_image.h>
//!   * avbtool.py (for the concrete byte layouts when the header
//!     file's ambiguous).

/// `AVB0`.
pub const AVB_MAGIC: &[u8; 4] = b"AVB0";

/// libavb major / minor version we produce. Devices shipped Android 10+
/// accept 1.0, 1.1, 1.2. We emit 1.0 — the feature set we use (hash
/// + hashtree + chain + RSA SHA-256) has been there since the
/// beginning so picking the lowest version keeps old devices happy.
pub const AVB_VERSION_MAJOR: u32 = 1;
pub const AVB_VERSION_MINOR: u32 = 0;

/// Algorithm IDs from libavb's `AvbAlgorithmType`.
#[repr(u32)]
#[derive(Debug, Clone, Copy)]
pub enum AvbAlgorithm {
    None = 0,
    Sha256Rsa2048 = 1,
    Sha256Rsa4096 = 2,
    Sha256Rsa8192 = 3,
    Sha512Rsa2048 = 4,
    Sha512Rsa4096 = 5,
    Sha512Rsa8192 = 6,
}

impl AvbAlgorithm {
    /// Size in bytes of the RSA signature that goes into the
    /// authentication block for this algorithm.
    pub fn signature_size(self) -> usize {
        match self {
            AvbAlgorithm::None => 0,
            AvbAlgorithm::Sha256Rsa2048 | AvbAlgorithm::Sha512Rsa2048 => 256,
            AvbAlgorithm::Sha256Rsa4096 | AvbAlgorithm::Sha512Rsa4096 => 512,
            AvbAlgorithm::Sha256Rsa8192 | AvbAlgorithm::Sha512Rsa8192 => 1024,
        }
    }
    /// Size of the hash the auth block carries (SHA-256 = 32, SHA-512 = 64).
    pub fn hash_size(self) -> usize {
        match self {
            AvbAlgorithm::None => 0,
            AvbAlgorithm::Sha256Rsa2048
            | AvbAlgorithm::Sha256Rsa4096
            | AvbAlgorithm::Sha256Rsa8192 => 32,
            AvbAlgorithm::Sha512Rsa2048
            | AvbAlgorithm::Sha512Rsa4096
            | AvbAlgorithm::Sha512Rsa8192 => 64,
        }
    }
    /// Modulus byte length for the RSA variant.
    pub fn key_modulus_bytes(self) -> usize {
        match self {
            AvbAlgorithm::None => 0,
            AvbAlgorithm::Sha256Rsa2048 | AvbAlgorithm::Sha512Rsa2048 => 256,
            AvbAlgorithm::Sha256Rsa4096 | AvbAlgorithm::Sha512Rsa4096 => 512,
            AvbAlgorithm::Sha256Rsa8192 | AvbAlgorithm::Sha512Rsa8192 => 1024,
        }
    }
}

/// VBMeta image header — 256 bytes total on disk, all big-endian.
/// Fields with _offset are relative to the start of their respective
/// auth / aux block; _size is the exact byte count.
pub struct VbmetaHeader {
    pub required_libavb_version_major: u32,
    pub required_libavb_version_minor: u32,
    pub authentication_data_block_size: u64,
    pub auxiliary_data_block_size: u64,
    pub algorithm_type: u32,
    pub hash_offset: u64,
    pub hash_size: u64,
    pub signature_offset: u64,
    pub signature_size: u64,
    pub public_key_offset: u64,
    pub public_key_size: u64,
    pub public_key_metadata_offset: u64,
    pub public_key_metadata_size: u64,
    pub descriptors_offset: u64,
    pub descriptors_size: u64,
    pub rollback_index: u64,
    pub flags: u32,
    pub rollback_index_location: u32,
    pub release_string: [u8; 47],
}

/// Encoded size of the header struct including padding — must be
/// exactly 256 so block offsets land where libavb expects.
pub const VBMETA_HEADER_SIZE: usize = 256;

impl VbmetaHeader {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VBMETA_HEADER_SIZE);
        out.extend_from_slice(AVB_MAGIC);
        out.extend_from_slice(&self.required_libavb_version_major.to_be_bytes());
        out.extend_from_slice(&self.required_libavb_version_minor.to_be_bytes());
        out.extend_from_slice(&self.authentication_data_block_size.to_be_bytes());
        out.extend_from_slice(&self.auxiliary_data_block_size.to_be_bytes());
        out.extend_from_slice(&self.algorithm_type.to_be_bytes());
        out.extend_from_slice(&self.hash_offset.to_be_bytes());
        out.extend_from_slice(&self.hash_size.to_be_bytes());
        out.extend_from_slice(&self.signature_offset.to_be_bytes());
        out.extend_from_slice(&self.signature_size.to_be_bytes());
        out.extend_from_slice(&self.public_key_offset.to_be_bytes());
        out.extend_from_slice(&self.public_key_size.to_be_bytes());
        out.extend_from_slice(&self.public_key_metadata_offset.to_be_bytes());
        out.extend_from_slice(&self.public_key_metadata_size.to_be_bytes());
        out.extend_from_slice(&self.descriptors_offset.to_be_bytes());
        out.extend_from_slice(&self.descriptors_size.to_be_bytes());
        out.extend_from_slice(&self.rollback_index.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&self.rollback_index_location.to_be_bytes());
        out.extend_from_slice(&self.release_string);
        // Remaining bytes to reach 256 — libavb pads to VBMETA_HEADER_SIZE.
        while out.len() < VBMETA_HEADER_SIZE {
            out.push(0);
        }
        assert_eq!(out.len(), VBMETA_HEADER_SIZE);
        out
    }
}

/// Default `release_string` — any ASCII the OEM wants; NULL-padded.
pub fn default_release_string() -> [u8; 47] {
    let tag = b"avbtool 1.2.0 (tgzxPortKit native)";
    let mut out = [0u8; 47];
    out[..tag.len().min(47)].copy_from_slice(&tag[..tag.len().min(47)]);
    out
}
