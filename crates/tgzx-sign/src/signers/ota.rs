//! Whole-file signature of a flashable zip, the one recoveries check ("zip signature
//! verification").
//!
//! The signature is in the zip's archive comment, so the entries do not change:
//!
//! ```text
//!   zip ... end of central directory, without its last field   <- signed
//!   comment size (u16 LE)
//!   "signed by tgzx" 00
//!   CMS SignedData (DER) with one RSA signature, no signed attributes
//!   signature start, counted from the end of the file (u16 LE), ff ff, comment size (u16 LE)
//! ```
//!
//! The digest follows the certificate: SHA-1 when that is signed with SHA-1 or MD5 (like the
//! public test key), else SHA-256. A recovery picks it the same way.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{CertificateSet, EncapsulatedContentInfo, SignatureValue, SignedData, SignerIdentifier, SignerInfo, SignerInfos};
use const_oid::db::rfc5911::{ID_DATA, ID_SIGNED_DATA};
use const_oid::db::rfc5912::{ID_SHA_1, ID_SHA_256, MD_5_WITH_RSA_ENCRYPTION, RSA_ENCRYPTION, SHA_1_WITH_RSA_ENCRYPTION, SHA_256_WITH_RSA_ENCRYPTION};
use der::asn1::SetOfVec;
use der::{Any, Decode, DecodePem, Encode, Tag};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;

/// Android's public test key. Everybody has it: it shows that a zip is complete, not who made it.
const TESTKEY: &[u8] = include_bytes!("testkey/testkey.pk8");
const TESTKEY_CERT: &str = include_str!("testkey/testkey.x509.crt");

/// Where signed zips carry the certificate, for people and tools to look at.
pub const OTACERT: &str = "META-INF/com/android/otacert";

const EOCD: &[u8; 4] = b"PK\x05\x06";
const EOCD_SIZE: u64 = 22;
const FOOTER: usize = 6;
const MESSAGE: &[u8] = b"signed by tgzx\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha1,
    Sha256,
}

impl Hash {
    /// The digest a recovery uses for this certificate.
    fn of(cert: &Certificate) -> Result<Hash, String> {
        match cert.signature_algorithm.oid {
            MD_5_WITH_RSA_ENCRYPTION | SHA_1_WITH_RSA_ENCRYPTION => Ok(Hash::Sha1),
            SHA_256_WITH_RSA_ENCRYPTION => Ok(Hash::Sha256),
            o => Err(format!("recoveries do not know certificates signed with {o}; use RSA with SHA-256")),
        }
    }

    fn padding(self) -> Pkcs1v15Sign {
        match self {
            Hash::Sha1 => Pkcs1v15Sign::new::<Sha1>(),
            Hash::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Hash::Sha1 => "SHA-1",
            Hash::Sha256 => "SHA-256",
        }
    }
}

fn public_key(cert: &Certificate) -> Result<RsaPublicKey, String> {
    let der = cert.tbs_certificate.subject_public_key_info.to_der().map_err(|e| e.to_string())?;
    let k = RsaPublicKey::from_public_key_der(&der).map_err(|_| "the certificate has no RSA key".to_string())?;
    let e = k.e().to_bytes_be();
    if !matches!(k.n().bits(), 2048 | 4096) || (e != [3] && e != [1, 0, 1]) {
        return Err("recoveries only take RSA keys of 2048 or 4096 bits with exponent 3 or 65537".into());
    }
    Ok(k)
}

fn fingerprint(cert: &Certificate) -> Result<String, String> {
    let der = cert.to_der().map_err(|e| e.to_string())?;
    Ok(Sha256::digest(der)[..4].iter().map(|b| format!("{b:02x}")).collect())
}

fn parse_cert(pem: &str) -> Result<Certificate, String> {
    // other text may stand before the certificate
    let from = pem.find("-----BEGIN CERTIFICATE-----").ok_or("no certificate in PEM format")?;
    Certificate::from_pem(pem[from..].trim_end()).map_err(|e| format!("certificate: {e}"))
}

/// A key and its certificate.
#[derive(Clone)]
pub struct OtaKey {
    key: RsaPrivateKey,
    cert: Certificate,
    cert_pem: String,
    hash: Hash,
}

impl std::fmt::Debug for OtaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OtaKey({})", self.name())
    }
}

impl OtaKey {
    pub fn testkey() -> OtaKey {
        OtaKey::new(TESTKEY, TESTKEY_CERT).expect("built-in test key")
    }

    /// `key`: PEM or, like Android's `.pk8` files, DER. `cert`: PEM (`.x509.pem`).
    pub fn new(key: &[u8], cert: &str) -> Result<OtaKey, String> {
        let k = match std::str::from_utf8(key) {
            Ok(pem) => RsaPrivateKey::from_pkcs8_pem(pem).ok().or_else(|| RsaPrivateKey::from_pkcs1_pem(pem).ok()),
            Err(_) => RsaPrivateKey::from_pkcs8_der(key).ok(),
        };
        let key = k.ok_or("not an RSA private key without password (PEM or .pk8)")?;
        let c = parse_cert(cert)?;
        if public_key(&c)? != key.to_public_key() {
            return Err("the certificate belongs to another key".into());
        }
        Ok(OtaKey { hash: Hash::of(&c)?, key, cert: c, cert_pem: cert.to_string() })
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn is_testkey(&self) -> bool {
        is_testkey(&self.cert)
    }

    /// `testkey`, or the first 8 hex digits of the certificate's SHA-256.
    pub fn name(&self) -> String {
        cert_name(&self.cert)
    }

    fn cms(&self, digest: &[u8]) -> Result<Vec<u8>, String> {
        let err = |e: der::Error| format!("signature: {e}");
        let null = Any::new(Tag::Null, Vec::new()).map_err(err)?;
        let alg = |oid| AlgorithmIdentifierOwned { oid, parameters: Some(null.clone()) };
        let digest_alg = alg(if self.hash == Hash::Sha1 { ID_SHA_1 } else { ID_SHA_256 });
        let signature = self.key.sign(self.hash.padding(), digest).map_err(|e| format!("signature: {e}"))?;
        // recoveries read the fields in this order and do not know signed attributes
        let info = SignerInfo {
            version: CmsVersion::V1,
            sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                issuer: self.cert.tbs_certificate.issuer.clone(),
                serial_number: self.cert.tbs_certificate.serial_number.clone(),
            }),
            digest_alg: digest_alg.clone(),
            signed_attrs: None,
            signature_algorithm: alg(RSA_ENCRYPTION),
            signature: SignatureValue::new(signature).map_err(err)?,
            unsigned_attrs: None,
        };
        let data = SignedData {
            version: CmsVersion::V1,
            digest_algorithms: SetOfVec::try_from(vec![digest_alg]).map_err(err)?,
            encap_content_info: EncapsulatedContentInfo { econtent_type: ID_DATA, econtent: None },
            certificates: Some(CertificateSet(SetOfVec::try_from(vec![CertificateChoices::Certificate(self.cert.clone())]).map_err(err)?)),
            crls: None,
            signer_infos: SignerInfos(SetOfVec::try_from(vec![info]).map_err(err)?),
        };
        ContentInfo { content_type: ID_SIGNED_DATA, content: Any::encode_from(&data).map_err(err)? }.to_der().map_err(err)
    }
}

fn is_testkey(cert: &Certificate) -> bool {
    parse_cert(TESTKEY_CERT).is_ok_and(|t| t == *cert)
}

fn cert_name(cert: &Certificate) -> String {
    if is_testkey(cert) {
        "testkey".into()
    } else {
        fingerprint(cert).unwrap_or_default()
    }
}

/// The comment of a signed zip: its size, and the DER signature.
fn comment(f: &mut File, len: u64) -> Result<Option<(u64, Vec<u8>)>, String> {
    let e = |e: std::io::Error| e.to_string();
    if len < EOCD_SIZE {
        return Err("not a zip file".into());
    }
    let mut foot = [0u8; FOOTER];
    f.seek(SeekFrom::Start(len - FOOTER as u64)).map_err(e)?;
    f.read_exact(&mut foot).map_err(e)?;
    let start = u16::from_le_bytes([foot[0], foot[1]]) as usize;
    let size = u16::from_le_bytes([foot[4], foot[5]]) as usize;
    if foot[2..4] != [0xff, 0xff] || start > size || start <= FOOTER || len < size as u64 + EOCD_SIZE {
        return Ok(None);
    }
    let mut tail = vec![0u8; size + EOCD_SIZE as usize];
    f.seek(SeekFrom::Start(len - tail.len() as u64)).map_err(e)?;
    f.read_exact(&mut tail).map_err(e)?;
    if !tail.starts_with(EOCD) {
        return Ok(None);
    }
    if tail[1..].windows(4).any(|w| w == EOCD) {
        return Err("a second end of central directory inside the signature".into());
    }
    let at = tail.len();
    Ok(Some((size as u64, tail[at - start..at - FOOTER].to_vec())))
}

fn digest(f: &mut File, len: u64, hash: Hash) -> Result<Vec<u8>, String> {
    fn run<D: Digest>(f: &mut File, len: u64) -> std::io::Result<Vec<u8>> {
        let mut d = D::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut left = len;
        f.seek(SeekFrom::Start(0))?;
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            f.read_exact(&mut buf[..n])?;
            d.update(&buf[..n]);
            left -= n as u64;
        }
        Ok(d.finalize().to_vec())
    }
    match hash {
        Hash::Sha1 => run::<Sha1>(f, len),
        Hash::Sha256 => run::<Sha256>(f, len),
    }
    .map_err(|e| e.to_string())
}

/// Signs a zip in place. A signature it already has is replaced; any other archive comment
/// is an error. Nothing is written before the signature is complete.
pub fn sign(zip: &Path, key: &OtaKey) -> Result<(), String> {
    let e = |e: std::io::Error| e.to_string();
    let mut f = OpenOptions::new().read(true).write(true).open(zip).map_err(e)?;
    let len = f.metadata().map_err(e)?.len();
    let bare = len - comment(&mut f, len)?.map_or(0, |(size, _)| size);
    if bare < EOCD_SIZE {
        return Err("not a zip file".into());
    }
    let mut head = [0u8; 4];
    f.seek(SeekFrom::Start(bare - EOCD_SIZE)).map_err(e)?;
    f.read_exact(&mut head).map_err(e)?;
    if head != *EOCD {
        return Err("not a complete zip file, or it has an archive comment".into());
    }
    let signed = bare - 2;
    let cms = key.cms(&digest(&mut f, signed, key.hash)?)?;
    let size = MESSAGE.len() + cms.len() + FOOTER;
    let size16 = u16::try_from(size).map_err(|_| "the certificate is too big for a zip comment")?.to_le_bytes();
    let start = ((cms.len() + FOOTER) as u16).to_le_bytes();
    let mut tail = size16.to_vec();
    tail.extend_from_slice(MESSAGE);
    tail.extend_from_slice(&cms);
    tail.extend_from_slice(&[start[0], start[1], 0xff, 0xff, size16[0], size16[1]]);
    if tail.windows(4).any(|w| w == EOCD) {
        return Err("the signature looks like the end of a zip by chance; build again".into());
    }
    f.seek(SeekFrom::Start(signed)).map_err(e)?;
    f.write_all(&tail).map_err(e)?;
    f.set_len(signed + tail.len() as u64).map_err(e)?;
    f.sync_all().map_err(e)
}

/// A signature that is right.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// `testkey`, or the fingerprint of the certificate.
    pub key: String,
    pub testkey: bool,
    pub hash: Hash,
}

/// Checks a zip the way a recovery does that trusts `cert` (PEM), or without it the
/// certificate inside the signature: then the result only says that the zip is unchanged.
pub fn verify(zip: &Path, cert: Option<&str>) -> Result<Signature, String> {
    let mut f = File::open(zip).map_err(|e| e.to_string())?;
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    let (size, der) = comment(&mut f, len)?.ok_or("the zip is not signed")?;
    let bad = |_| "the signature cannot be read".to_string();
    let info = ContentInfo::from_der(&der).map_err(bad)?;
    let data: SignedData = info.content.decode_as().map_err(bad)?;
    let signer = data.signer_infos.0.iter().next().ok_or("the signature is empty")?;
    if signer.signed_attrs.is_some() {
        return Err("the signature has signed attributes, which recoveries do not read".into());
    }
    let cert = match cert {
        Some(pem) => parse_cert(pem)?,
        None => data
            .certificates
            .iter()
            .flat_map(|c| c.0.iter())
            .find_map(|c| match c {
                CertificateChoices::Certificate(c) => Some(c.clone()),
                _ => None,
            })
            .ok_or("the signature has no certificate; name one")?,
    };
    let hash = Hash::of(&cert)?;
    let d = digest(&mut f, len - size - 2, hash)?;
    public_key(&cert)?
        .verify(hash.padding(), &d, signer.signature.as_bytes())
        .map_err(|_| format!("the zip was changed, or it was not signed with key {}", cert_name(&cert)))?;
    Ok(Signature { key: cert_name(&cert), testkey: is_testkey(&cert), hash })
}
