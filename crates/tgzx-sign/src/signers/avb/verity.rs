//! dm-verity hash tree (SHA-256, 4 KiB blocks) and the error correction data (FEC) behind
//! it. Both read the image in pieces on all CPU cores; memory use stays at a few MiB plus
//! the result.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use sha2::{Digest, Sha256};

pub const BLOCK: usize = 4096;
/// Parity bytes per codeword of 255.
pub const FEC_ROOTS: usize = 2;
const FEC_DATA: usize = 255 - FEC_ROOTS;

fn threads() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

/// Size of the tree over `size` bytes of data.
pub fn tree_size(size: u64) -> u64 {
    let (mut n, mut total) = (size, 0);
    while n > BLOCK as u64 {
        n = (n.div_ceil(BLOCK as u64) * 32).next_multiple_of(BLOCK as u64);
        total += n;
    }
    total
}

/// Size of the FEC data over `size` bytes of data and tree.
pub fn fec_size(size: u64) -> u64 {
    size.div_ceil(BLOCK as u64).div_ceil(FEC_DATA as u64) * (FEC_ROOTS * BLOCK) as u64
}

fn hash_blocks(salted: &Sha256, data: &[u8], out: &mut [u8]) {
    for (b, d) in data.chunks(BLOCK).zip(out.chunks_mut(32)) {
        d.copy_from_slice(&salted.clone().chain_update(b).finalize());
    }
}

/// Root digest and tree of the first `size` bytes (whole blocks) of a file.
pub fn hashtree(path: &Path, size: u64, salt: &[u8]) -> std::io::Result<([u8; 32], Vec<u8>)> {
    assert!(size > 0 && size % BLOCK as u64 == 0);
    let salted = Sha256::new().chain_update(salt);
    let blocks = (size / BLOCK as u64) as usize;
    let mut level = vec![0u8; blocks * 32];
    let share = blocks.div_ceil(threads()).max(1);
    std::thread::scope(|s| {
        let jobs: Vec<_> = level
            .chunks_mut(share * 32)
            .enumerate()
            .map(|(i, out)| {
                let salted = &salted;
                s.spawn(move || -> std::io::Result<()> {
                    let mut f = File::open(path)?;
                    f.seek(SeekFrom::Start((i * share * BLOCK) as u64))?;
                    let mut buf = vec![0u8; 256 * BLOCK];
                    for out in out.chunks_mut(256 * 32) {
                        let b = &mut buf[..out.len() / 32 * BLOCK];
                        f.read_exact(b)?;
                        hash_blocks(salted, b, out);
                    }
                    Ok(())
                })
            })
            .collect();
        jobs.into_iter().try_for_each(|j| j.join().expect("hash thread"))
    })?;
    // the tree starts with the level next to the root
    let mut levels: Vec<Vec<u8>> = Vec::new();
    while level.len() > 32 {
        level.resize(level.len().next_multiple_of(BLOCK), 0);
        let mut up = vec![0u8; level.len() / BLOCK * 32];
        hash_blocks(&salted, &level, &mut up);
        levels.push(std::mem::replace(&mut level, up));
    }
    levels.reverse();
    Ok((level.try_into().expect("one digest"), levels.concat()))
}

/// Reed-Solomon RS(255, 253) parity over the first `size` bytes of a file, interleaved like
/// Android's libfec: byte `i` of every one of the 253 columns forms a codeword.
pub fn fec(path: &Path, size: u64) -> std::io::Result<Vec<u8>> {
    let stride = fec_size(size) as usize / FEC_ROOTS;
    let mut out = vec![0u8; stride * FEC_ROOTS];
    if stride == 0 {
        return Ok(out);
    }
    let share = stride.div_ceil(threads()).next_multiple_of(BLOCK);
    std::thread::scope(|s| {
        let jobs: Vec<_> = out
            .chunks_mut(share * FEC_ROOTS)
            .enumerate()
            .map(|(i, out)| {
                s.spawn(move || -> std::io::Result<()> {
                    let n = out.len() / FEC_ROOTS;
                    let mut f = File::open(path)?;
                    let (mut p0, mut p1, mut data) = (vec![0u8; n], vec![0u8; n], vec![0u8; n]);
                    for col in 0..FEC_DATA {
                        let at = (col * stride + i * share) as u64;
                        // zeros follow the end of the data
                        let have = size.saturating_sub(at).min(n as u64) as usize;
                        if have > 0 {
                            f.seek(SeekFrom::Start(at))?;
                            f.read_exact(&mut data[..have])?;
                        }
                        data[have..].fill(0);
                        // generator x^2 + 3x + 2 over GF(256) with polynomial 0x11d
                        for ((a, b), d) in p0.iter_mut().zip(p1.iter_mut()).zip(&data) {
                            let fb = *d ^ *a;
                            let twice = (fb << 1) ^ (0x1d & 0u8.wrapping_sub(fb >> 7));
                            *a = *b ^ twice ^ fb;
                            *b = twice;
                        }
                    }
                    for ((o, a), b) in out.chunks_exact_mut(2).zip(&p0).zip(&p1) {
                        o.copy_from_slice(&[*a, *b]);
                    }
                    Ok(())
                })
            })
            .collect();
        jobs.into_iter().try_for_each(|j| j.join().expect("fec thread"))
    })?;
    Ok(out)
}
