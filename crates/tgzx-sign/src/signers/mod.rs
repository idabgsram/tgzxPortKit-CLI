//! Concrete signers that consume keys from the [`super::store`] and
//! actually attach signatures to outputs.
//!
//! Currently:
//!   * `jar_v1` — META-INF MANIFEST.MF / .SF / .RSA scheme, accepted
//!     by `jarsigner -verify` on the host. Recoveries do not read it. RSA-SHA256 only for now.
//!   * `ota` — whole-file signature of a flashable zip, the one recoveries check.
//!
//! Planned:
//!   * `apk_v2_v3` — APK Signature Scheme v2/v3 (block before central
//!     directory). Needed for APEX repack and modern APK signing.
//!   * `avb` — Android Verified Boot 2.0 vbmeta signing. Needed for
//!     boot/vendor signing on modern devices.

pub mod apk_v2;
pub mod avb;
pub mod jar_v1;
pub mod ota;
