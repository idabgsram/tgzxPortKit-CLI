//! Raw image output that leaves untouched and all-zero ranges as holes.

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

const BLOCK: usize = 4096;

/// A new raw image file written piece by piece. Blocks that are never written, or are
/// written as zeros past everything written before, take no disk space.
pub struct RawOut {
    file: File,
    /// End of the highest range written so far; below it zeros are written out, because
    /// they may replace earlier data.
    high: u64,
}

impl RawOut {
    /// Creates (or empties) `path`.
    pub fn create(path: &Path) -> std::io::Result<Self> {
        if let Some(d) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(d)?;
        }
        Ok(RawOut { file: File::create(path)?, high: 0 })
    }

    fn put(&mut self, off: u64, data: &[u8]) -> std::io::Result<()> {
        self.file.seek(SeekFrom::Start(off))?;
        self.file.write_all(data)
    }

    /// Writes `data` at byte offset `off`.
    pub fn write_at(&mut self, off: u64, data: &[u8]) -> std::io::Result<()> {
        let end = off + data.len() as u64;
        if off < self.high {
            // overlaps or precedes earlier output: no skipping
            self.put(off, data)?;
            self.high = self.high.max(end);
            return Ok(());
        }
        // whole zero blocks (aligned to the image) become holes
        let mut run: Option<usize> = None;
        let mut i = 0;
        while i < data.len() {
            let abs = off + i as u64;
            let n = (BLOCK - (abs % BLOCK as u64) as usize).min(data.len() - i);
            let zero = n == BLOCK && data[i..i + n].iter().all(|&b| b == 0);
            match (zero, run) {
                (true, Some(s)) => {
                    self.put(off + s as u64, &data[s..i])?;
                    run = None;
                }
                (false, None) => run = Some(i),
                _ => {}
            }
            i += n;
        }
        if let Some(s) = run {
            self.put(off + s as u64, &data[s..])?;
        }
        self.high = end;
        Ok(())
    }

    /// Sets the final image size and closes the file.
    pub fn finish(mut self, size: u64) -> std::io::Result<()> {
        self.file.flush()?;
        self.file.set_len(size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_blocks_are_skipped_but_content_is_exact() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("o.img");
        let mut o = RawOut::create(&p).unwrap();
        let mut data = vec![0u8; 5 * BLOCK];
        data[10] = 1; // block 0 has data
        data[3 * BLOCK + 5] = 2; // block 3 has data
        o.write_at(100, &data[..2 * BLOCK]).unwrap(); // unaligned start
        o.write_at(8 * BLOCK as u64, &data).unwrap();
        // an overlapping write of zeros must clear what was there
        o.write_at(8 * BLOCK as u64, &vec![0u8; BLOCK]).unwrap();
        o.finish(16 * BLOCK as u64).unwrap();
        let got = std::fs::read(&p).unwrap();
        let mut want = vec![0u8; 16 * BLOCK];
        want[100..100 + 2 * BLOCK].copy_from_slice(&data[..2 * BLOCK]);
        want[8 * BLOCK..13 * BLOCK].copy_from_slice(&data);
        want[8 * BLOCK..9 * BLOCK].fill(0);
        assert!(got == want);
    }
}
