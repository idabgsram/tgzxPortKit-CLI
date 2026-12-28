//! Android boot images, header versions 0, 1 and 2 (`ANDROID!`).
//!
//! [`BootImage::parse`] splits an image into its sections; [`BootImage::to_bytes`] gives the
//! input back byte for byte while nothing was changed (the original id and anything after
//! the last section, such as a verity boot signature, are kept). Once a section or the
//! command line is changed, the image is rebuilt like AOSP `mkbootimg`: sections padded to
//! the page size, a new SHA-1 id, and no trailing data.
//!
//! Version 0 images of older Qualcomm trees use the `header_version` field as the size of
//! a device tree section that follows `second`; such images parse with
//! [`BootImage::qcom_dt`] set.

use sha1::{Digest, Sha1};

use crate::{FsError, FsResult};

pub const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";
const NAME_SIZE: usize = 16;
const ARGS_SIZE: usize = 512;
const EXTRA_ARGS_SIZE: usize = 1024;
const V0_HEADER_SIZE: usize = 1632;
const V1_HEADER_SIZE: usize = 1648;
const V2_HEADER_SIZE: usize = 1660;

/// A parsed boot image (header v0-v2).
#[derive(Debug, Clone)]
pub struct BootImage {
    /// Header version (0, 1 or 2).
    pub header_version: u32,
    pub page_size: u32,
    pub kernel_addr: u32,
    pub ramdisk_addr: u32,
    pub second_addr: u32,
    pub tags_addr: u32,
    pub os_version: u32,
    /// v2 only.
    pub dtb_addr: u64,
    /// Board name (16 bytes, NUL padded).
    pub name: [u8; NAME_SIZE],
    /// v0 with a Qualcomm device tree section after `second`: the header_version field
    /// held its size.
    pub qcom_dt: bool,
    kernel: Vec<u8>,
    ramdisk: Vec<u8>,
    second: Vec<u8>,
    /// Qualcomm dt (v0) or recovery dtbo (v1/v2).
    extra: Vec<u8>,
    /// v2 dtb.
    dtb: Vec<u8>,
    cmdline: [u8; ARGS_SIZE],
    extra_cmdline: [u8; EXTRA_ARGS_SIZE],
    id: [u8; 32],
    /// v1/v2 recovery_dtbo_offset as found.
    recovery_dtbo_offset: u64,
    /// The input image, returned by `to_bytes` until something changes.
    original: Option<Vec<u8>>,
    /// Bytes after the last section of the input.
    tail_len: usize,
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn cstr(b: &[u8]) -> &[u8] {
    &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]
}

fn pad(n: usize, page: usize) -> usize {
    n.div_ceil(page) * page
}

impl BootImage {
    /// Parses a boot image. Header versions above 2 are refused.
    pub fn parse(data: &[u8]) -> FsResult<Self> {
        if data.len() < V0_HEADER_SIZE || &data[..8] != BOOT_MAGIC {
            return Err(FsError::InvalidFormat("not an Android boot image (no ANDROID! magic)".into()));
        }
        let kernel_size = u32_at(data, 8) as usize;
        let ramdisk_size = u32_at(data, 16) as usize;
        let second_size = u32_at(data, 24) as usize;
        let page_size = u32_at(data, 36);
        let hv_field = u32_at(data, 40);
        if !(2048..=65536).contains(&page_size) || !page_size.is_power_of_two() {
            return Err(FsError::InvalidFormat(format!("boot image page size {page_size}")));
        }
        // A v0 Qualcomm image stores its dt size here; real versions are small numbers.
        let (header_version, qcom_dt_size) = match hv_field {
            0..=2 => (hv_field, 0usize),
            3 | 4 => {
                return Err(FsError::UnsupportedFeature(format!("boot image header version {hv_field}")));
            }
            n => (0, n as usize),
        };
        let need = match header_version {
            0 => V0_HEADER_SIZE,
            1 => V1_HEADER_SIZE,
            _ => V2_HEADER_SIZE,
        };
        if data.len() < need {
            return Err(FsError::InvalidFormat("boot image header truncated".into()));
        }
        let (extra_size, recovery_dtbo_offset) = if header_version >= 1 {
            (u32_at(data, 1632) as usize, u64_at(data, 1636))
        } else {
            (qcom_dt_size, 0)
        };
        let (dtb_size, dtb_addr) = if header_version >= 2 { (u32_at(data, 1648) as usize, u64_at(data, 1652)) } else { (0, 0) };
        let page = page_size as usize;
        let mut pos = page;
        let mut take = |size: usize, what: &str| -> FsResult<Vec<u8>> {
            if pos + size > data.len() {
                return Err(FsError::InvalidFormat(format!("boot image {what} section runs past the end")));
            }
            let v = data[pos..pos + size].to_vec();
            pos += pad(size, page);
            Ok(v)
        };
        let kernel = take(kernel_size, "kernel")?;
        let ramdisk = take(ramdisk_size, "ramdisk")?;
        let second = take(second_size, "second")?;
        let extra = take(extra_size, if header_version >= 1 { "recovery_dtbo" } else { "dt" })?;
        let dtb = take(dtb_size, "dtb")?;
        let end = pos.min(data.len());
        let mut name = [0u8; NAME_SIZE];
        name.copy_from_slice(&data[48..64]);
        let mut cmdline = [0u8; ARGS_SIZE];
        cmdline.copy_from_slice(&data[64..576]);
        let mut id = [0u8; 32];
        id.copy_from_slice(&data[576..608]);
        let mut extra_cmdline = [0u8; EXTRA_ARGS_SIZE];
        extra_cmdline.copy_from_slice(&data[608..1632]);
        Ok(BootImage {
            header_version,
            page_size,
            kernel_addr: u32_at(data, 12),
            ramdisk_addr: u32_at(data, 20),
            second_addr: u32_at(data, 28),
            tags_addr: u32_at(data, 32),
            os_version: u32_at(data, 44),
            dtb_addr,
            name,
            qcom_dt: qcom_dt_size > 0,
            kernel,
            ramdisk,
            second,
            extra,
            dtb,
            cmdline,
            extra_cmdline,
            id,
            recovery_dtbo_offset,
            original: Some(data.to_vec()),
            tail_len: data.len() - end,
        })
    }

    fn touch(&mut self) {
        self.original = None;
        self.tail_len = 0;
    }

    /// Whether anything was changed since parsing.
    pub fn is_modified(&self) -> bool {
        self.original.is_none()
    }

    pub fn kernel(&self) -> &[u8] {
        &self.kernel
    }
    pub fn ramdisk(&self) -> &[u8] {
        &self.ramdisk
    }
    pub fn second(&self) -> &[u8] {
        &self.second
    }
    /// v1/v2 recovery dtbo, or the v0 Qualcomm dt section.
    pub fn recovery_dtbo(&self) -> &[u8] {
        &self.extra
    }
    pub fn dtb(&self) -> &[u8] {
        &self.dtb
    }
    /// The 32-byte id field (SHA-1 digest, zero padded).
    pub fn id(&self) -> &[u8; 32] {
        &self.id
    }
    /// Length of the data after the last section of the parsed image (0 once modified).
    pub fn tail_len(&self) -> usize {
        self.tail_len
    }

    pub fn set_kernel(&mut self, k: Vec<u8>) {
        self.kernel = k;
        self.touch();
    }
    pub fn set_ramdisk(&mut self, r: Vec<u8>) {
        self.ramdisk = r;
        self.touch();
    }
    pub fn set_second(&mut self, s: Vec<u8>) {
        self.second = s;
        self.touch();
    }
    pub fn set_dtb(&mut self, d: Vec<u8>) -> FsResult<()> {
        if self.header_version < 2 {
            return Err(FsError::UnsupportedFeature("dtb section needs boot header version 2".into()));
        }
        self.dtb = d;
        self.touch();
        Ok(())
    }

    /// The whole kernel command line (`cmdline` followed by `extra_cmdline`).
    pub fn cmdline(&self) -> String {
        let mut s = String::from_utf8_lossy(cstr(&self.cmdline)).into_owned();
        s.push_str(&String::from_utf8_lossy(cstr(&self.extra_cmdline)));
        s
    }

    /// Sets the command line, split like mkbootimg: the first 511 bytes in `cmdline`,
    /// the rest (at most 1023 bytes) in `extra_cmdline`.
    pub fn set_cmdline(&mut self, s: &str) -> FsResult<()> {
        let b = s.as_bytes();
        if b.len() > ARGS_SIZE - 1 + EXTRA_ARGS_SIZE - 1 {
            return Err(FsError::InvalidFormat(format!("kernel command line too long ({} bytes)", b.len())));
        }
        let (a, e) = b.split_at(b.len().min(ARGS_SIZE - 1));
        self.cmdline = [0; ARGS_SIZE];
        self.cmdline[..a.len()].copy_from_slice(a);
        self.extra_cmdline = [0; EXTRA_ARGS_SIZE];
        self.extra_cmdline[..e.len()].copy_from_slice(e);
        self.touch();
        Ok(())
    }

    /// Appends ` <args>` to the command line unless every word is already present.
    pub fn append_cmdline(&mut self, args: &str) -> FsResult<()> {
        let cur = self.cmdline();
        let have: Vec<&str> = cur.split_whitespace().collect();
        let add: Vec<&str> = args.split_whitespace().filter(|a| !have.contains(a)).collect();
        if add.is_empty() {
            return Ok(());
        }
        let mut s = cur.trim_end().to_string();
        for a in add {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(a);
        }
        self.set_cmdline(&s)
    }

    /// The id mkbootimg computes: SHA-1 over each section and its little-endian u32 size.
    pub fn compute_id(&self) -> [u8; 32] {
        let mut h = Sha1::new();
        let mut add = |d: &[u8]| {
            h.update(d);
            h.update((d.len() as u32).to_le_bytes());
        };
        add(&self.kernel);
        add(&self.ramdisk);
        add(&self.second);
        // v1+: always (recovery_dtbo, maybe empty); v0: only a Qualcomm dt section
        if self.header_version >= 1 || (self.qcom_dt && !self.extra.is_empty()) {
            add(&self.extra);
        }
        if self.header_version >= 2 {
            add(&self.dtb);
        }
        let mut id = [0u8; 32];
        id[..20].copy_from_slice(&h.finalize());
        id
    }

    /// The image: the parsed input unchanged, else a fresh mkbootimg-style build.
    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.original {
            Some(o) => o.clone(),
            None => self.build(&self.compute_id()),
        }
    }

    /// Builds the image from the sections with `id` (no trailing data).
    pub fn build(&self, id: &[u8; 32]) -> Vec<u8> {
        let page = self.page_size as usize;
        let mut h = vec![0u8; page];
        let put32 = |h: &mut Vec<u8>, o: usize, v: u32| h[o..o + 4].copy_from_slice(&v.to_le_bytes());
        h[..8].copy_from_slice(BOOT_MAGIC);
        put32(&mut h, 8, self.kernel.len() as u32);
        put32(&mut h, 12, self.kernel_addr);
        put32(&mut h, 16, self.ramdisk.len() as u32);
        put32(&mut h, 20, self.ramdisk_addr);
        put32(&mut h, 24, self.second.len() as u32);
        put32(&mut h, 28, self.second_addr);
        put32(&mut h, 32, self.tags_addr);
        put32(&mut h, 36, self.page_size);
        let hv = if self.qcom_dt && self.header_version == 0 { self.extra.len() as u32 } else { self.header_version };
        put32(&mut h, 40, hv);
        put32(&mut h, 44, self.os_version);
        h[48..64].copy_from_slice(&self.name);
        h[64..576].copy_from_slice(&self.cmdline);
        h[576..608].copy_from_slice(id);
        h[608..1632].copy_from_slice(&self.extra_cmdline);
        if self.header_version >= 1 {
            put32(&mut h, 1632, self.extra.len() as u32);
            let off = if self.extra.is_empty() {
                0
            } else if self.original.is_some() {
                self.recovery_dtbo_offset
            } else {
                (page + pad(self.kernel.len(), page) + pad(self.ramdisk.len(), page) + pad(self.second.len(), page)) as u64
            };
            h[1636..1644].copy_from_slice(&off.to_le_bytes());
            let hs = if self.header_version >= 2 { V2_HEADER_SIZE } else { V1_HEADER_SIZE } as u32;
            put32(&mut h, 1644, hs);
        }
        if self.header_version >= 2 {
            put32(&mut h, 1648, self.dtb.len() as u32);
            h[1652..1660].copy_from_slice(&self.dtb_addr.to_le_bytes());
        }
        let mut out = h;
        for s in [&self.kernel, &self.ramdisk, &self.second, &self.extra, &self.dtb] {
            out.extend_from_slice(s);
            out.resize(pad(out.len(), page), 0);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(version: u32) -> BootImage {
        let mut b = BootImage {
            header_version: version,
            page_size: 2048,
            kernel_addr: 0x8000,
            ramdisk_addr: 0x0100_0000,
            second_addr: 0x00f0_0000,
            tags_addr: 0x100,
            os_version: 0x1200_0147,
            dtb_addr: if version >= 2 { 0x0110_0000 } else { 0 },
            name: [0; NAME_SIZE],
            qcom_dt: false,
            kernel: vec![1; 5000],
            ramdisk: vec![2; 3000],
            second: vec![],
            extra: if version >= 1 { vec![3; 100] } else { vec![] },
            dtb: if version >= 2 { vec![4; 777] } else { vec![] },
            cmdline: [0; ARGS_SIZE],
            extra_cmdline: [0; EXTRA_ARGS_SIZE],
            id: [0; 32],
            recovery_dtbo_offset: 0,
            original: None,
            tail_len: 0,
        };
        b.set_cmdline("console=ttyMSM0 androidboot.hardware=qcom").unwrap();
        b
    }

    #[test]
    fn round_trip_each_version() {
        for v in 0..=2 {
            let img = sample(v).to_bytes();
            let p = BootImage::parse(&img).unwrap();
            assert_eq!(p.header_version, v);
            assert!(!p.is_modified());
            assert_eq!(p.to_bytes(), img, "v{v} unchanged");
            assert_eq!(p.build(p.id()), img, "v{v} rebuilt");
            assert_eq!(p.compute_id(), *p.id(), "v{v} id");
            assert_eq!(p.kernel(), &[1u8; 5000][..]);
            assert_eq!(p.recovery_dtbo().len(), if v >= 1 { 100 } else { 0 });
            assert_eq!(p.dtb().len(), if v >= 2 { 777 } else { 0 });
        }
    }

    #[test]
    fn tail_kept_until_modified() {
        let mut img = sample(0).to_bytes();
        img.extend_from_slice(b"SIGNATURE-TAIL");
        let mut p = BootImage::parse(&img).unwrap();
        assert_eq!(p.tail_len(), 14);
        assert_eq!(p.to_bytes(), img);
        p.set_kernel(vec![9; 10]);
        let out = p.to_bytes();
        assert_eq!(out.len(), 2048 * 4);
        let q = BootImage::parse(&out).unwrap();
        assert_eq!(q.kernel(), &[9u8; 10][..]);
        assert_eq!(q.tail_len(), 0);
        assert_eq!(q.id(), &q.compute_id());
    }

    #[test]
    fn long_cmdline_split() {
        let mut p = sample(1);
        let long: String = (0..90).map(|i| format!("opt{i}=x ")).collect::<String>().trim().to_string();
        assert!(long.len() > 600);
        p.set_cmdline(&long).unwrap();
        let q = BootImage::parse(&p.to_bytes()).unwrap();
        assert_eq!(q.cmdline(), long);
        let mut q = q;
        q.append_cmdline("androidboot.selinux=permissive opt3=x").unwrap();
        assert!(q.cmdline().ends_with(" androidboot.selinux=permissive"));
        assert_eq!(q.cmdline().matches("opt3=x").count(), 1);
    }

    #[test]
    fn qcom_dt_v0() {
        let mut b = sample(0);
        b.qcom_dt = true;
        b.extra = vec![7; 4100];
        let img = b.build(&b.compute_id());
        let p = BootImage::parse(&img).unwrap();
        assert!(p.qcom_dt);
        assert_eq!(p.recovery_dtbo().len(), 4100);
        assert_eq!(p.to_bytes(), img);
        assert_eq!(p.build(p.id()), img);
    }

    #[test]
    fn rejects_garbage() {
        assert!(BootImage::parse(b"nope").is_err());
        let mut img = sample(0).to_bytes();
        img[40..44].copy_from_slice(&3u32.to_le_bytes());
        assert!(BootImage::parse(&img).is_err());
    }

    /// The MIUI Pie whyred boot.img (v0, gzip ramdisk, verity signature tail),
    /// named by `TGZX_TEST_BOOT_IMG`.
    #[test]
    #[ignore]
    fn miui_whyred_round_trip() {
        let path = std::env::var("TGZX_TEST_BOOT_IMG").expect("TGZX_TEST_BOOT_IMG");
        let img = std::fs::read(path).unwrap();
        let p = BootImage::parse(&img).unwrap();
        assert_eq!(p.to_bytes(), img);
        let rebuilt = p.build(p.id());
        assert_eq!(rebuilt[..], img[..img.len() - p.tail_len()]);
        assert_eq!(p.compute_id(), *p.id(), "mkbootimg id");
        eprintln!("v{} page {} kernel {} ramdisk {} tail {} cmdline {:?}", p.header_version, p.page_size, p.kernel().len(), p.ramdisk().len(), p.tail_len(), p.cmdline());
    }
}
