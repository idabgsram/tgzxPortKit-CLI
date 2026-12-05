//! AVB-flavoured RSA public-key packing.
//!
//! `libavb` accepts a pubkey in this custom form (big-endian):
//!
//! ```text
//!   key_num_bits   u32 BE     (e.g. 2048, 4096)
//!   n0inv          u32 BE     (-N^-1 mod 2^32)
//!   N              key_num_bits/8 bytes BE   (RSA modulus)
//!   RR             key_num_bits/8 bytes BE   (R^2 mod N, where R = 2^key_num_bits)
//! ```
//!
//! The `n0inv` + `RR` precomputation exists so the on-device verifier
//! can do Montgomery reduction without re-deriving them every boot.

use num_bigint::{BigUint, ToBigInt};
use num_traits::{One, Zero};
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};

/// Pack an RSA public key into the AVB on-disk format.
pub fn pack_rsa_pubkey(public: &RsaPublicKey) -> Result<Vec<u8>, String> {
    let n = public.n();
    let key_num_bits = n.bits() as u32;
    if key_num_bits % 32 != 0 {
        return Err(format!(
            "AVB requires the modulus bit-length to be a multiple of 32, got {key_num_bits}"
        ));
    }
    let key_num_bytes = (key_num_bits / 8) as usize;

    // `rsa` uses `num_bigint_dig::BigUint`; we convert via the raw
    // big-endian byte encoding.
    let n_be = n.to_bytes_be();
    let n_big = BigUint::from_bytes_be(&n_be);

    // n0inv = -N^-1 mod 2^32.
    let modulus_32 = BigUint::from(1u64) << 32;
    let n_low = &n_big % &modulus_32;
    let inv = modinv_u32(&n_low, &modulus_32)
        .ok_or_else(|| "modular inverse of N mod 2^32 does not exist".to_string())?;
    let n0inv = {
        let neg = &modulus_32 - inv;
        let bytes = neg.to_bytes_be();
        // bytes may be shorter than 4 when neg has leading zeros —
        // pad left to exactly 4.
        let mut out = [0u8; 4];
        let start = 4 - bytes.len().min(4);
        out[start..].copy_from_slice(&bytes[bytes.len().saturating_sub(4)..]);
        u32::from_be_bytes(out)
    };

    // RR = (2^(key_num_bits * 2)) mod N.
    let rr = {
        let r_sq = BigUint::from(1u64) << (key_num_bits * 2);
        r_sq % &n_big
    };

    // Emit the 4+4+N+N buffer.
    let mut out = Vec::with_capacity(8 + 2 * key_num_bytes);
    out.extend_from_slice(&key_num_bits.to_be_bytes());
    out.extend_from_slice(&n0inv.to_be_bytes());
    out.extend_from_slice(&be_pad(&n_be, key_num_bytes));
    let rr_be = rr.to_bytes_be();
    out.extend_from_slice(&be_pad(&rr_be, key_num_bytes));
    Ok(out)
}

/// Convenience — parse a PKCS#8 PEM private key, take its pubkey,
/// pack it. Matches our keystore's private_pem format.
pub fn pack_from_pkcs8_pem(pem: &str) -> Result<Vec<u8>, String> {
    let priv_key = RsaPrivateKey::from_pkcs8_pem(pem)
        .map_err(|e| format!("rsa key parse: {e}"))?;
    let public = RsaPublicKey::from(&priv_key);
    pack_rsa_pubkey(&public)
}

fn be_pad(bytes: &[u8], target_len: usize) -> Vec<u8> {
    if bytes.len() == target_len {
        return bytes.to_vec();
    }
    if bytes.len() > target_len {
        return bytes[bytes.len() - target_len..].to_vec();
    }
    let mut out = vec![0u8; target_len];
    out[target_len - bytes.len()..].copy_from_slice(bytes);
    out
}

/// Extended-gcd based modular inverse. Returns None if `a` and `m`
/// aren't coprime (shouldn't happen for RSA moduli since `N` is
/// odd and we're working mod 2^32, which is coprime with any odd).
fn modinv_u32(a: &BigUint, m: &BigUint) -> Option<BigUint> {
    let a_s = a.to_bigint()?;
    let m_s = m.to_bigint()?;
    let (g, x, _) = extended_gcd(a_s, m_s.clone());
    if !g.is_one() {
        return None;
    }
    let result = ((x % &m_s) + &m_s) % &m_s;
    result.to_biguint()
}

fn extended_gcd(
    a: num_bigint::BigInt,
    b: num_bigint::BigInt,
) -> (num_bigint::BigInt, num_bigint::BigInt, num_bigint::BigInt) {
    if a.is_zero() {
        return (b, num_bigint::BigInt::zero(), num_bigint::BigInt::one());
    }
    let (g, x1, y1) = extended_gcd(&b % &a, a.clone());
    let x = y1 - (&b / &a) * &x1;
    let y = x1;
    (g, x, y)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{generate_keypair, GenerateArgs};

    #[test]
    fn pack_rsa2048_pubkey_shape() {
        let key = generate_keypair(&GenerateArgs {
            name: "avb-test".into(),
            key_type: "rsa".into(),
            common_name: "avb test".into(),
            organisation: "".into(),
            country: "".into(),
            validity_days: 30,
        })
        .unwrap();
        let packed = pack_from_pkcs8_pem(&key.private_pem).unwrap();
        // 4 (key_num_bits) + 4 (n0inv) + 256 (N) + 256 (RR) for RSA-2048
        assert_eq!(packed.len(), 520);
        assert_eq!(&packed[..4], &2048u32.to_be_bytes());
    }
}
