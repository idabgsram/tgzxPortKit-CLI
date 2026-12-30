//! The vbmeta image: a header, the signature, and descriptors of the partitions.

use rsa::Pkcs1v15Sign;
use sha2::{Digest, Sha256, Sha512};

use super::key::{unpack_public, AvbKey};

const HEADER: usize = 256;
const RELEASE: &str = concat!("tgzx ", env!("CARGO_PKG_VERSION"));

/// dm-verity data of a partition that is read block by block (system, vendor, ...).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hashtree {
    pub partition: String,
    pub image_size: u64,
    pub tree_offset: u64,
    pub tree_size: u64,
    pub data_block: u32,
    pub hash_block: u32,
    pub fec_roots: u32,
    pub fec_offset: u64,
    pub fec_size: u64,
    pub algorithm: String,
    pub salt: Vec<u8>,
    pub root: Vec<u8>,
    pub flags: u32,
}

/// Digest of a partition that is read at once (boot, dtbo, ...).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hash {
    pub partition: String,
    pub image_size: u64,
    pub algorithm: String,
    pub salt: Vec<u8>,
    pub digest: Vec<u8>,
    pub flags: u32,
}

/// A partition with a vbmeta of its own, signed with this key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Chain {
    pub partition: String,
    pub rollback_location: u32,
    pub public_key: Vec<u8>,
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Descriptor {
    Property { key: String, value: Vec<u8> },
    Hashtree(Hashtree),
    Hash(Hash),
    Cmdline { flags: u32, text: String },
    Chain(Chain),
    /// A kind this version does not know; kept as it is.
    Other { tag: u64, data: Vec<u8> },
}

impl Descriptor {
    /// The partition a descriptor is about.
    pub fn partition(&self) -> Option<&str> {
        match self {
            Self::Hashtree(h) => Some(&h.partition),
            Self::Hash(h) => Some(&h.partition),
            Self::Chain(c) => Some(&c.partition),
            _ => None,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        let len = |v: &[u8]| (v.len() as u32).to_be_bytes();
        let name32 = |s: &str| {
            let mut n = [0u8; 32];
            n[..s.len().min(31)].copy_from_slice(&s.as_bytes()[..s.len().min(31)]);
            n
        };
        let tag = match self {
            Self::Property { key, value } => {
                b.extend((key.len() as u64).to_be_bytes());
                b.extend((value.len() as u64).to_be_bytes());
                b.extend(key.as_bytes());
                b.push(0);
                b.extend(value);
                b.push(0);
                0
            }
            Self::Hashtree(h) => {
                b.extend(1u32.to_be_bytes());
                [h.image_size, h.tree_offset, h.tree_size].iter().for_each(|v| b.extend(v.to_be_bytes()));
                [h.data_block, h.hash_block, h.fec_roots].iter().for_each(|v| b.extend(v.to_be_bytes()));
                [h.fec_offset, h.fec_size].iter().for_each(|v| b.extend(v.to_be_bytes()));
                b.extend(name32(&h.algorithm));
                [h.partition.as_bytes(), &h.salt, &h.root].iter().for_each(|v| b.extend(len(v)));
                b.extend(h.flags.to_be_bytes());
                b.extend([0; 60]);
                [h.partition.as_bytes(), &h.salt, &h.root].iter().for_each(|v| b.extend(*v));
                1
            }
            Self::Hash(h) => {
                b.extend(h.image_size.to_be_bytes());
                b.extend(name32(&h.algorithm));
                [h.partition.as_bytes(), &h.salt, &h.digest].iter().for_each(|v| b.extend(len(v)));
                b.extend(h.flags.to_be_bytes());
                b.extend([0; 60]);
                [h.partition.as_bytes(), &h.salt, &h.digest].iter().for_each(|v| b.extend(*v));
                2
            }
            Self::Cmdline { flags, text } => {
                b.extend(flags.to_be_bytes());
                b.extend(len(text.as_bytes()));
                b.extend(text.as_bytes());
                3
            }
            Self::Chain(c) => {
                b.extend(c.rollback_location.to_be_bytes());
                b.extend(len(c.partition.as_bytes()));
                b.extend(len(&c.public_key));
                b.extend(c.flags.to_be_bytes());
                b.extend([0; 60]);
                b.extend(c.partition.as_bytes());
                b.extend(&c.public_key);
                4
            }
            Self::Other { tag, data } => {
                b.extend(data);
                *tag
            }
        };
        b.resize(b.len().next_multiple_of(8), 0);
        let mut out = tag.to_be_bytes().to_vec();
        out.extend((b.len() as u64).to_be_bytes());
        out.extend(b);
        out
    }

    fn decode(tag: u64, data: &[u8]) -> Result<Self, String> {
        let mut r = Reader { data, at: 0 };
        Ok(match tag {
            0 => {
                let (k, v) = (r.u64()?, r.u64()?);
                let key = r.text(k)?;
                r.take(1)?;
                Self::Property { key, value: r.take(v)?.to_vec() }
            }
            1 => {
                let version = r.u32()?;
                if version != 1 {
                    return Err(format!("dm-verity version {version} is not known"));
                }
                let mut h = Hashtree { image_size: r.u64()?, tree_offset: r.u64()?, tree_size: r.u64()?, ..Default::default() };
                (h.data_block, h.hash_block, h.fec_roots) = (r.u32()?, r.u32()?, r.u32()?);
                (h.fec_offset, h.fec_size) = (r.u64()?, r.u64()?);
                h.algorithm = r.text(32)?;
                let (n, s, d) = (r.u32()?, r.u32()?, r.u32()?);
                h.flags = r.u32()?;
                r.take(60)?;
                h.partition = r.text(n.into())?;
                h.salt = r.take(s.into())?.to_vec();
                h.root = r.take(d.into())?.to_vec();
                Self::Hashtree(h)
            }
            2 => {
                let mut h = Hash { image_size: r.u64()?, algorithm: r.text(32)?, ..Default::default() };
                let (n, s, d) = (r.u32()?, r.u32()?, r.u32()?);
                h.flags = r.u32()?;
                r.take(60)?;
                h.partition = r.text(n.into())?;
                h.salt = r.take(s.into())?.to_vec();
                h.digest = r.take(d.into())?.to_vec();
                Self::Hash(h)
            }
            3 => {
                let (flags, n) = (r.u32()?, r.u32()?);
                Self::Cmdline { flags, text: r.text(n.into())? }
            }
            4 => {
                let mut c = Chain { rollback_location: r.u32()?, ..Default::default() };
                let (n, k) = (r.u32()?, r.u32()?);
                c.flags = r.u32()?;
                r.take(60)?;
                c.partition = r.text(n.into())?;
                c.public_key = r.take(k.into())?.to_vec();
                Self::Chain(c)
            }
            _ => Self::Other { tag, data: data.to_vec() },
        })
    }
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: u64) -> Result<&'a [u8], String> {
        let end = usize::try_from(n).ok().and_then(|n| self.at.checked_add(n)).filter(|e| *e <= self.data.len());
        let end = end.ok_or("the vbmeta data ends too early")?;
        let v = &self.data[self.at..end];
        self.at = end;
        Ok(v)
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    /// Text up to the first NUL.
    fn text(&mut self, n: u64) -> Result<String, String> {
        let b = self.take(n)?;
        let b = &b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())];
        String::from_utf8(b.to_vec()).map_err(|_| "a name in the vbmeta data is not text".into())
    }
}

/// What a vbmeta image says.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VbMeta {
    /// libavb's number of the signature algorithm; 0 is unsigned. Set again when signing.
    pub algorithm: u32,
    pub rollback_index: u64,
    pub rollback_location: u32,
    /// 1: dm-verity is off, 2: verification is off.
    pub flags: u32,
    /// The libavb 1.x version the content needs.
    pub minor: u32,
    pub release: String,
    /// Packed public key of the signer; empty when unsigned.
    pub public_key: Vec<u8>,
    pub key_metadata: Vec<u8>,
    pub descriptors: Vec<Descriptor>,
}

impl VbMeta {
    pub const VERITY_OFF: u32 = 1;
    pub const VERIFICATION_OFF: u32 = 2;

    /// Reads a vbmeta image; data after it (padding) is ignored.
    pub fn parse(data: &[u8]) -> Result<Self, String> {
        let mut r = Reader { data, at: 0 };
        if data.get(..4) != Some(b"AVB0") {
            return Err("not a vbmeta image".into());
        }
        r.take(4)?;
        let (major, minor) = (r.u32()?, r.u32()?);
        if major != 1 {
            return Err(format!("AVB version {major}.{minor} is not known"));
        }
        let (auth, aux) = (r.u64()?, r.u64()?);
        let algorithm = r.u32()?;
        r.take(32)?; // places of the digest and the signature
        let (key, key_len, meta, meta_len) = (r.u64()?, r.u64()?, r.u64()?, r.u64()?);
        let (desc, desc_len) = (r.u64()?, r.u64()?);
        let (rollback_index, flags, rollback_location) = (r.u64()?, r.u32()?, r.u32()?);
        let release = r.text(48)?;
        r.at = HEADER;
        r.take(auth)?;
        let aux = r.take(aux)?;
        let part = |at: u64, len: u64| {
            let mut r = Reader { data: aux, at: 0 };
            r.take(at)?;
            r.take(len)
        };
        let mut v = VbMeta {
            algorithm,
            rollback_index,
            rollback_location,
            flags,
            minor,
            release,
            public_key: part(key, key_len)?.to_vec(),
            key_metadata: part(meta, meta_len)?.to_vec(),
            descriptors: Vec::new(),
        };
        let mut d = Reader { data: part(desc, desc_len)?, at: 0 };
        while d.at < d.data.len() {
            let (tag, n) = (d.u64()?, d.u64()?);
            v.descriptors.push(Descriptor::decode(tag, d.take(n)?)?);
        }
        Ok(v)
    }

    /// The image, signed with `key` (SHA-256), or unsigned.
    pub fn to_bytes(&self, key: Option<&AvbKey>) -> Result<Vec<u8>, String> {
        let public = key.map(AvbKey::public).transpose()?.unwrap_or_default();
        let (algorithm, sig_len) = match key.map(AvbKey::bits) {
            None => (0u32, 0usize),
            Some(2048) => (1, 256),
            Some(4096) => (2, 512),
            Some(_) => (3, 1024),
        };
        let hash_len = if key.is_some() { 32 } else { 0 };
        let mut aux: Vec<u8> = self.descriptors.iter().flat_map(Descriptor::encode).collect();
        let (desc_len, key_at) = (aux.len(), aux.len());
        aux.extend(&public);
        let meta_at = aux.len();
        aux.extend(&self.key_metadata);
        aux.resize(aux.len().next_multiple_of(64), 0);
        let auth_len = (hash_len + sig_len).next_multiple_of(64);

        let mut h = b"AVB0".to_vec();
        [1, self.minor].iter().for_each(|v| h.extend(v.to_be_bytes()));
        [auth_len, aux.len()].iter().for_each(|v| h.extend((*v as u64).to_be_bytes()));
        h.extend(algorithm.to_be_bytes());
        [0, hash_len, hash_len, sig_len, key_at, public.len(), meta_at, self.key_metadata.len(), 0, desc_len]
            .iter()
            .for_each(|v| h.extend((*v as u64).to_be_bytes()));
        h.extend(self.rollback_index.to_be_bytes());
        h.extend(self.flags.to_be_bytes());
        h.extend(self.rollback_location.to_be_bytes());
        h.extend(&RELEASE.as_bytes()[..RELEASE.len().min(47)]);
        h.resize(HEADER, 0);

        let mut auth = Vec::new();
        if let Some(key) = key {
            let digest = Sha256::new().chain_update(&h).chain_update(&aux).finalize();
            auth.extend(digest);
            auth.extend(key.sign(&digest)?);
        }
        auth.resize(auth_len, 0);
        h.extend(auth);
        h.extend(aux);
        Ok(h)
    }

    /// Checks digest and signature of an image against the public key inside it. Whether
    /// that key is the right one is up to the caller.
    pub fn verify(data: &[u8]) -> Result<Self, String> {
        let v = Self::parse(data)?;
        let mut r = Reader { data, at: 12 };
        let (auth_len, aux_len) = (r.u64()?, r.u64()?);
        r.take(4)?;
        let (hash_at, hash_len, sig_at, sig_len) = (r.u64()?, r.u64()?, r.u64()?, r.u64()?);
        r.at = HEADER;
        let auth = r.take(auth_len)?;
        let aux = r.take(aux_len)?;
        let part = |at: u64, len: u64| {
            let mut r = Reader { data: auth, at: 0 };
            r.take(at)?;
            r.take(len)
        };
        let (hash, sig) = (part(hash_at, hash_len)?, part(sig_at, sig_len)?);
        let (digest, scheme) = match v.algorithm {
            0 => return Err("the vbmeta image is not signed".into()),
            1..=3 => (Sha256::new().chain_update(&data[..HEADER]).chain_update(aux).finalize().to_vec(), Pkcs1v15Sign::new::<Sha256>()),
            4..=6 => (Sha512::new().chain_update(&data[..HEADER]).chain_update(aux).finalize().to_vec(), Pkcs1v15Sign::new::<Sha512>()),
            a => return Err(format!("signature algorithm {a} is not known")),
        };
        if hash != digest {
            return Err("the vbmeta image was changed after it was signed".into());
        }
        unpack_public(&v.public_key)?.verify(scheme, &digest, sig).map_err(|_| "wrong signature on the vbmeta image")?;
        Ok(v)
    }

    pub fn partition(&self, name: &str) -> Option<&Descriptor> {
        self.descriptors.iter().find(|d| d.partition() == Some(name))
    }

    /// Puts `d` in the place of what was said about its partition, or at the end.
    pub fn set(&mut self, d: Descriptor) {
        let same = |x: &Descriptor| x.partition().is_some() && x.partition() == d.partition();
        match self.descriptors.iter().position(same) {
            Some(i) => {
                let mut n = 0;
                self.descriptors.retain(|x| !same(x) || (n += 1, n == 1).1);
                self.descriptors[i] = d;
            }
            None => self.descriptors.push(d),
        }
    }
}
