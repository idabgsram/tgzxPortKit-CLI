//! Manifests with vendor data in AOSP field numbers.
//!
//! Some vendors store their own data in `DeltaArchiveManifest` under numbers AOSP defines
//! differently (a string where `partial_update` is a bool, another message where
//! `apex_info` goes). A strict protobuf decoder refuses the whole manifest for that.
//! [`sanitize`] walks the top level of the manifest before it is decoded:
//!
//! * fields extraction depends on (block size, signature position, minor version,
//!   partitions, dynamic partition metadata) are passed through untouched, so anything
//!   wrong with them is still an error;
//! * the other AOSP fields are kept when their content is what AOSP defines and skipped
//!   when it is not;
//! * numbers AOSP does not define are dropped.

use prost::Message;

use super::proto::ApexInfo;
use super::{PayloadError, PayloadResult};

const VARINT: u8 = 0;
const FIXED64: u8 = 1;
const LEN: u8 = 2;
const FIXED32: u8 = 5;

/// Top-level fields passed through as they are: block_size, signatures_offset,
/// signatures_size, minor_version, partitions, dynamic_partition_metadata.
const STRICT: [u32; 6] = [3, 4, 5, 12, 13, 15];

fn varint(b: &[u8], i: &mut usize) -> PayloadResult<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let c = *b.get(*i).ok_or_else(|| PayloadError::Decode("manifest ends inside a field".into()))?;
        *i += 1;
        v |= ((c & 0x7f) as u64) << shift;
        if c & 0x80 == 0 {
            return Ok(v);
        }
    }
    Err(PayloadError::Decode("manifest: varint too long".into()))
}

/// Whether optional top-level field `num` holds what AOSP defines for it.
fn as_defined(num: u32, wire: u8, body: &[u8]) -> bool {
    match num {
        14 | 16 => wire == VARINT,                                // max_timestamp, partial_update
        17 => wire == LEN && ApexInfo::decode(body).is_ok(),      // apex_info
        18 => wire == LEN && std::str::from_utf8(body).is_ok(),   // security_patch_level
        _ => false,
    }
}

/// Returns the manifest bytes to decode and the AOSP field numbers that were skipped
/// because their content is not what AOSP defines.
pub fn sanitize(manifest: &[u8]) -> PayloadResult<(Vec<u8>, Vec<u32>)> {
    let mut out = Vec::with_capacity(manifest.len());
    let mut skipped = Vec::new();
    let mut i = 0;
    while i < manifest.len() {
        let start = i;
        let key = varint(manifest, &mut i)?;
        let (num, wire) = ((key >> 3) as u32, (key & 7) as u8);
        let body_start;
        match wire {
            VARINT => {
                body_start = i;
                varint(manifest, &mut i)?;
            }
            FIXED64 => {
                body_start = i;
                i += 8;
            }
            FIXED32 => {
                body_start = i;
                i += 4;
            }
            LEN => {
                let n = varint(manifest, &mut i)?;
                body_start = i;
                i = i.checked_add(n as usize).ok_or_else(|| PayloadError::Decode("manifest: field too long".into()))?;
            }
            w => return Err(PayloadError::Decode(format!("manifest field {num}: wire type {w} is not read"))),
        }
        if num == 0 || i > manifest.len() {
            return Err(PayloadError::Decode(format!("manifest ends inside field {num}")));
        }
        if STRICT.contains(&num) || as_defined(num, wire, &manifest[body_start..i]) {
            out.extend_from_slice(&manifest[start..i]);
        } else if (14..=18).contains(&num) && !skipped.contains(&num) {
            skipped.push(num);
        }
    }
    Ok((out, skipped))
}
