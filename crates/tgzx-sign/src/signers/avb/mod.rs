//! Android Verified Boot 2.0 (AVB) — `vbmeta.img` signer.
//!
//! Produces byte-for-byte compatible output with AOSP's `avbtool.py`
//! for the combination of features we actually emit:
//!
//! * Big-endian vbmeta header (256 bytes) with algorithm id, auth /
//!   aux block sizes, descriptor offsets, rollback index, etc.
//! * Hash descriptors (`AVB_DESCRIPTOR_TAG_HASH` = 2) for
//!   small whole-image-hashed partitions (boot, dtbo, init_boot).
//! * Hashtree descriptors (`AVB_DESCRIPTOR_TAG_HASHTREE` = 1) for
//!   dm-verity-protected filesystems (system, vendor, product, …).
//! * Chain-partition descriptors
//!   (`AVB_DESCRIPTOR_TAG_CHAIN_PARTITION` = 4) linking a top-level
//!   vbmeta to `vbmeta_system` / `vbmeta_vendor` so the three-image
//!   layout a modern A/B device expects works.
//! * AVB-format RSA public key (`key_num_bits`, `n0inv`, `N`, `RR`).
//! * RSA-SHA256 signature over `header || auxiliary_data` with the
//!   hash and signature byte ranges zeroed during the computation.
//!
//! Not emitted yet (separate follow-up): property descriptors, kernel
//! cmdline descriptors, ECDSA / SHA-512 / SHA-256-HKDF algorithms.
//! RSA-2048 / RSA-4096 + SHA-256 covers every OEM vbmeta we care
//! about today.

pub mod descriptors;
pub mod hashtree;
pub mod pubkey;
pub mod signer;
pub mod structs;

pub use signer::{sign_vbmeta, VbmetaBuilder, VbmetaPartition};
