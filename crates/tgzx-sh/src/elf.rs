//! The libraries an ELF file asks for (`DT_NEEDED`): reading the list and putting one more
//! in front. 32- and 64-bit little-endian executables and shared objects.
//!
//! One more `DT_NEEDED` entry needs one more slot in the dynamic section and a new string
//! in its string table, and neither has room to grow where it is. So both are written
//! again, with the program header table (which gets one more entry), into a new loaded
//! segment at the end of the file:
//!
//! ```text
//! before  | ELF header | program headers | ...code and data... | section headers |
//! after   | ELF header | (old headers)   | ...code and data... | section headers | pad |
//!         | program headers + 1 | string table + name | dynamic section + 1 |   <- new PT_LOAD
//! ```
//!
//! Nothing else moves, so no address inside the code or data changes. The old tables stay
//! in the file as unused bytes. The new segment is placed where
//! `address - file offset` is the same as for the first loaded segment: a loader that
//! looks for the program headers at "load address + e_phoff" (older kernels do) then
//! finds them as well as one that reads `PT_PHDR`. The segment is writable because a
//! dynamic linker may store a debugger pointer in the dynamic section.

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_PHDR: u32 = 6;
const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const SHT_STRTAB: u32 = 3;
const SHT_DYNAMIC: u32 = 6;
const PF_RW: u32 = 6;

type R<T> = Result<T, String>;

fn truncated() -> String {
    "truncated ELF file".into()
}

fn rd(d: &[u8], off: u64, n: usize) -> R<u64> {
    let o = usize::try_from(off).map_err(|_| truncated())?;
    let s = d.get(o..o.checked_add(n).ok_or_else(truncated)?).ok_or_else(truncated)?;
    let mut b = [0u8; 8];
    b[..n].copy_from_slice(s);
    Ok(u64::from_le_bytes(b))
}

#[derive(Clone, Debug)]
struct Ph {
    ty: u32,
    flags: u32,
    off: u64,
    vaddr: u64,
    paddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

struct Elf<'a> {
    d: &'a [u8],
    is64: bool,
    shoff: u64,
    shentsize: u64,
    shnum: u64,
    phs: Vec<Ph>,
    /// Dynamic entries before the terminating `DT_NULL`.
    dynamic: Vec<(i64, u64)>,
    /// Index of `PT_DYNAMIC` in `phs`.
    dyn_ph: usize,
    strtab_vaddr: u64,
    strtab_off: u64,
    strsz: u64,
}

impl<'a> Elf<'a> {
    /// Size of an address field.
    fn word(&self) -> usize {
        if self.is64 {
            8
        } else {
            4
        }
    }

    fn phentsize(&self) -> u64 {
        if self.is64 {
            56
        } else {
            32
        }
    }

    fn parse(d: &'a [u8]) -> R<Self> {
        if d.len() < 4 || d[..4] != [0x7f, b'E', b'L', b'F'] {
            return Err("not an ELF file".into());
        }
        if d.len() < 52 {
            return Err(truncated());
        }
        let is64 = match d[4] {
            1 => false,
            2 => true,
            c => return Err(format!("unknown ELF class {c}")),
        };
        if d[5] != 1 {
            return Err("big-endian ELF files are not supported".into());
        }
        let ty = rd(d, 16, 2)?;
        if ty != 2 && ty != 3 {
            return Err(format!("not an executable or shared library (ELF type {ty})"));
        }
        let (phoff, shoff, phentsize, phnum, shentsize, shnum) = if is64 {
            (rd(d, 32, 8)?, rd(d, 40, 8)?, rd(d, 54, 2)?, rd(d, 56, 2)?, rd(d, 58, 2)?, rd(d, 60, 2)?)
        } else {
            (rd(d, 28, 4)?, rd(d, 32, 4)?, rd(d, 42, 2)?, rd(d, 44, 2)?, rd(d, 46, 2)?, rd(d, 48, 2)?)
        };
        let mut e = Elf { d, is64, shoff, shentsize, shnum, phs: Vec::new(), dynamic: Vec::new(), dyn_ph: 0, strtab_vaddr: 0, strtab_off: 0, strsz: 0 };
        if phnum == 0 || phnum >= 0xffff || phentsize != e.phentsize() {
            return Err(format!("unusual program header table ({phnum} entries of {phentsize} bytes)"));
        }
        for i in 0..phnum {
            let p = phoff + i * phentsize;
            e.phs.push(if is64 {
                Ph { ty: rd(d, p, 4)? as u32, flags: rd(d, p + 4, 4)? as u32, off: rd(d, p + 8, 8)?, vaddr: rd(d, p + 16, 8)?, paddr: rd(d, p + 24, 8)?, filesz: rd(d, p + 32, 8)?, memsz: rd(d, p + 40, 8)?, align: rd(d, p + 48, 8)? }
            } else {
                Ph { ty: rd(d, p, 4)? as u32, off: rd(d, p + 4, 4)?, vaddr: rd(d, p + 8, 4)?, paddr: rd(d, p + 12, 4)?, filesz: rd(d, p + 16, 4)?, memsz: rd(d, p + 20, 4)?, flags: rd(d, p + 24, 4)? as u32, align: rd(d, p + 28, 4)? }
            });
        }
        e.dyn_ph = e.phs.iter().position(|p| p.ty == PT_DYNAMIC).ok_or("static binary: it has no dynamic section to name libraries in")?;
        let dy = e.phs[e.dyn_ph].clone();
        let w = e.word();
        let size = 2 * w as u64;
        let mut ended = false;
        for i in 0..dy.filesz / size {
            let o = dy.off + i * size;
            let tag = if is64 { rd(d, o, 8)? as i64 } else { i64::from(rd(d, o, 4)? as u32 as i32) };
            if tag == DT_NULL {
                ended = true;
                break;
            }
            e.dynamic.push((tag, rd(d, o + w as u64, w)?));
        }
        if !ended {
            return Err("dynamic section without an end".into());
        }
        let val = |tag: i64| e.dynamic.iter().find(|x| x.0 == tag).map(|x| x.1);
        e.strtab_vaddr = val(DT_STRTAB).ok_or("dynamic section without a string table")?;
        e.strsz = val(DT_STRSZ).ok_or("dynamic section without a string table size")?;
        e.strtab_off = e.offset_of(e.strtab_vaddr).ok_or("the dynamic string table is not in a loaded segment")?;
        let end = e.strtab_off.checked_add(e.strsz).ok_or_else(truncated)?;
        if end > d.len() as u64 {
            return Err(truncated());
        }
        Ok(e)
    }

    fn loads(&self) -> impl Iterator<Item = &Ph> {
        self.phs.iter().filter(|p| p.ty == PT_LOAD)
    }

    /// File offset of a loaded address.
    fn offset_of(&self, vaddr: u64) -> Option<u64> {
        self.loads().find(|p| vaddr >= p.vaddr && vaddr - p.vaddr < p.filesz).map(|p| vaddr - p.vaddr + p.off)
    }

    fn strtab(&self) -> &'a [u8] {
        &self.d[self.strtab_off as usize..(self.strtab_off + self.strsz) as usize]
    }

    fn string(&self, at: u64) -> R<String> {
        let t = self.strtab();
        let s = t.get(usize::try_from(at).map_err(|_| truncated())?..).ok_or("library name outside the string table")?;
        let end = s.iter().position(|&b| b == 0).ok_or("library name without an end")?;
        Ok(String::from_utf8_lossy(&s[..end]).into_owned())
    }

    fn needed(&self) -> R<Vec<String>> {
        self.dynamic.iter().filter(|x| x.0 == DT_NEEDED).map(|x| self.string(x.1)).collect()
    }
}

/// The libraries the file asks for, in the order a dynamic linker loads them.
pub fn needed(data: &[u8]) -> Result<Vec<String>, String> {
    Elf::parse(data)?.needed()
}

fn put(out: &mut Vec<u8>, is64: bool, x: u64) {
    if is64 {
        out.extend(x.to_le_bytes());
    } else {
        out.extend((x as u32).to_le_bytes());
    }
}

fn put_at(out: &mut [u8], off: u64, n: usize, x: u64) {
    out[off as usize..off as usize + n].copy_from_slice(&x.to_le_bytes()[..n]);
}

fn ph_bytes(out: &mut Vec<u8>, is64: bool, p: &Ph) {
    out.extend(p.ty.to_le_bytes());
    if is64 {
        out.extend(p.flags.to_le_bytes());
    }
    for x in [p.off, p.vaddr, p.paddr, p.filesz, p.memsz] {
        put(out, is64, x);
    }
    if !is64 {
        out.extend(p.flags.to_le_bytes());
    }
    put(out, is64, p.align);
}

/// Makes `lib` the first library the file asks for. Returns the new file content, or
/// `None` when the file already names `lib` (it is then left as it is, wherever in the
/// list the name stands).
pub fn add_needed(data: &[u8], lib: &str) -> Result<Option<Vec<u8>>, String> {
    if lib.is_empty() || lib.contains('\0') {
        return Err("empty or malformed library name".into());
    }
    let e = Elf::parse(data)?;
    if e.needed()?.iter().any(|n| n == lib) {
        return Ok(None);
    }
    let (is64, w) = (e.is64, e.word() as u64);
    let first = e.loads().next().ok_or("no loaded segment")?.clone();
    let shift = first.vaddr.checked_sub(first.off).ok_or("unusual layout: the first segment is loaded below its file offset")?;
    let align = e.loads().map(|p| p.align).filter(|a| a.is_power_of_two()).max().unwrap_or(0).max(0x1000);
    let mem_end = e.loads().map(|p| p.vaddr.saturating_add(p.memsz)).max().unwrap_or(0);
    let last_load = e.phs.iter().rposition(|p| p.ty == PT_LOAD).unwrap_or(0);

    // the new segment: program headers, string table, dynamic section
    let mut strtab = e.strtab().to_vec();
    if strtab.last() != Some(&0) {
        strtab.push(0);
    }
    let name_at = strtab.len() as u64;
    strtab.extend(lib.as_bytes());
    strtab.push(0);
    let ph_len = (e.phs.len() as u64 + 1) * e.phentsize();
    let str_at = ph_len;
    let dyn_at = (str_at + strtab.len() as u64).next_multiple_of(w);
    let dyn_len = (e.dynamic.len() as u64 + 2) * 2 * w;
    let seg_len = dyn_at + dyn_len;

    let vaddr = mem_end.max((data.len() as u64).checked_add(shift).ok_or("file too large")?).checked_next_multiple_of(align).ok_or("no address space left for a new segment")?;
    let off = vaddr - shift;
    if !is64 && vaddr.checked_add(seg_len).is_none_or(|end| end > u64::from(u32::MAX)) {
        return Err("no address space left for a new segment".into());
    }

    let mut phs = e.phs.clone();
    for p in &mut phs {
        let (at, len) = match p.ty {
            PT_PHDR => (0, ph_len),
            PT_DYNAMIC => (dyn_at, dyn_len),
            _ => continue,
        };
        (p.off, p.vaddr, p.paddr, p.filesz, p.memsz) = (off + at, vaddr + at, vaddr + at, len, len);
    }
    phs.insert(last_load + 1, Ph { ty: PT_LOAD, flags: PF_RW, off, vaddr, paddr: vaddr, filesz: seg_len, memsz: seg_len, align });

    let mut out = data.to_vec();
    out.resize(off as usize, 0);
    for p in &phs {
        ph_bytes(&mut out, is64, p);
    }
    out.extend(&strtab);
    out.resize((off + dyn_at) as usize, 0);
    put(&mut out, is64, DT_NEEDED as u64);
    put(&mut out, is64, name_at);
    for &(tag, val) in &e.dynamic {
        put(&mut out, is64, tag as u64);
        put(
            &mut out,
            is64,
            match tag {
                DT_STRTAB => vaddr + str_at,
                DT_STRSZ => strtab.len() as u64,
                _ => val,
            },
        );
    }
    put(&mut out, is64, DT_NULL as u64);
    put(&mut out, is64, 0);
    debug_assert_eq!(out.len() as u64, off + seg_len);

    // ELF header: where the program headers are now, and how many
    if is64 {
        put_at(&mut out, 32, 8, off);
        put_at(&mut out, 56, 2, phs.len() as u64);
    } else {
        put_at(&mut out, 28, 4, off);
        put_at(&mut out, 44, 2, phs.len() as u64);
    }

    // The section headers of the two tables that moved follow them. They are not only for
    // tools: Android's linker compares the .dynamic section header with PT_DYNAMIC when it
    // loads a library, and reads the string table through its section header.
    let expect = if is64 { 64 } else { 40 };
    let table_end = e.shoff.checked_add(e.shnum * e.shentsize);
    if e.shoff != 0 && e.shentsize == expect && table_end.is_some_and(|end| end <= data.len() as u64) {
        let old_dyn = &e.phs[e.dyn_ph];
        for i in 0..e.shnum {
            let s = e.shoff + i * e.shentsize;
            let ty = rd(data, s + 4, 4)? as u32;
            // (address, offset, size) fields
            let f = if is64 { (s + 16, s + 24, s + 32) } else { (s + 12, s + 16, s + 20) };
            let (addr, at) = (rd(data, f.0, w as usize)?, rd(data, f.1, w as usize)?);
            let new = if ty == SHT_DYNAMIC && at == old_dyn.off {
                (vaddr + dyn_at, off + dyn_at, dyn_len)
            } else if ty == SHT_STRTAB && addr == e.strtab_vaddr && at == e.strtab_off {
                (vaddr + str_at, off + str_at, strtab.len() as u64)
            } else {
                continue;
            };
            put_at(&mut out, f.0, w as usize, new.0);
            put_at(&mut out, f.1, w as usize, new.1);
            put_at(&mut out, f.2, w as usize, new.2);
        }
    }
    Ok(Some(out))
}
