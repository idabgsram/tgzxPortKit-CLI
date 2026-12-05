//! LEB128 + zig-zag varint codecs that match Chromium's
//! `patch_utils.h::EncodeVarUInt` / `EncodeVarInt`.
//!
//! Format (per the spec doc + buffer_source.h):
//!   * Unsigned: 7 bits per byte, LSB-first, top bit = continuation.
//!   * Signed: zig-zag — non-negative `v` → `v << 1`,
//!                       negative     `v` → `(~v << 1) | 1`.
//!     Decode: `(raw & 1) ? !(raw >> 1) : (raw >> 1)`.
//!
//! Returns `(value, bytes_consumed)`. Refuses overlong encodings
//! (>10 bytes for u64) so a malformed patch can't blow our stack.

#[derive(Debug)]
pub enum VarintError {
    Truncated,
    Overflow,
}

pub fn read_varuint(buf: &[u8]) -> Result<(u64, usize), VarintError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    for (i, &b) in buf.iter().enumerate() {
        if i >= 10 {
            return Err(VarintError::Overflow);
        }
        let lo = (b & 0x7F) as u64;
        // Detect overflow when shift + 7 > 64.
        if shift >= 64 && lo != 0 {
            return Err(VarintError::Overflow);
        }
        result |= lo.checked_shl(shift).ok_or(VarintError::Overflow)?;
        if b & 0x80 == 0 {
            return Ok((result, i + 1));
        }
        shift += 7;
    }
    Err(VarintError::Truncated)
}

pub fn read_varint(buf: &[u8]) -> Result<(i64, usize), VarintError> {
    let (raw, used) = read_varuint(buf)?;
    let zig = if (raw & 1) != 0 {
        !((raw >> 1) as i64)
    } else {
        (raw >> 1) as i64
    };
    Ok((zig, used))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varuint_roundtrip_known_values() {
        // Hand-crafted LEB128 for some milestone values.
        // 0          -> [0x00]
        // 127        -> [0x7F]
        // 128        -> [0x80, 0x01]
        // 300        -> [0xAC, 0x02]
        // 0xFFFF_FFFF-> [0xFF, 0xFF, 0xFF, 0xFF, 0x0F]
        for (bytes, want) in [
            (&[0x00u8][..], 0u64),
            (&[0x7F][..], 127),
            (&[0x80, 0x01][..], 128),
            (&[0xAC, 0x02][..], 300),
            (&[0xFF, 0xFF, 0xFF, 0xFF, 0x0F][..], 0xFFFF_FFFF),
        ] {
            let (got, used) = read_varuint(bytes).unwrap();
            assert_eq!(got, want, "varuint {bytes:?}");
            assert_eq!(used, bytes.len());
        }
    }

    #[test]
    fn varint_zigzag_roundtrip() {
        // Zig-zag mapping: 0,1,-1,2,-2 -> 0,1,2,3,4 in unsigned form.
        // Encoded LEB128: [0x00], [0x02], [0x01], [0x04], [0x03].
        for (bytes, want) in [
            (&[0x00u8][..], 0i64),
            (&[0x02][..], 1),
            (&[0x01][..], -1),
            (&[0x04][..], 2),
            (&[0x03][..], -2),
        ] {
            let (got, used) = read_varint(bytes).unwrap();
            assert_eq!(got, want);
            assert_eq!(used, bytes.len());
        }
    }

    #[test]
    fn varuint_overlong_rejected() {
        let too_long = [0x80u8; 11];
        assert!(matches!(
            read_varuint(&too_long),
            Err(VarintError::Truncated | VarintError::Overflow),
        ));
    }
}
