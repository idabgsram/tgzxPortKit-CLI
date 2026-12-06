//! `.tbp` version 2: chunked new data, compressed in parallel (format: README of the
//! updater source, "`.tbp` new data").
//!
//! Header: `TBP1`, version 2, 12-byte nonce, u32 LE chunk size. Then frames, each
//! `u32 LE compressed length`, `u32 LE raw length`, an independent brotli stream of that
//! many raw bytes; a frame with compressed length 0 (and raw length 0) ends the file.
//! Everything after the header is XORed with one ChaCha20 keystream (IETF, counter 0 at
//! the first byte after the header), so the byte at offset `o` uses block `o / 64`.
//!
//! The writer cuts the raw new data into chunks of [`TBP_CHUNK`] bytes, compresses them on a
//! shared thread pool ([`Compressor`], `TGZX_JOBS` threads, default: available
//! parallelism), and writes the frames in order. At most [`Compressor::max_in_flight`]
//! chunks (over all writers) are buffered at a time.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use chacha20::cipher::{KeyIvInit, StreamCipher};

use crate::release::{TBP_HEADER, TBP_MAGIC, TBP_VERSION};
use crate::{PError, PResult};

/// Version byte of the chunked format.
pub const TBP_VERSION_CHUNKED: u8 = 2;
/// Header bytes of version 2: magic, version, nonce, chunk size.
pub const TBP_HEADER_V2: usize = 21;
/// Raw bytes per frame (the last frame may be shorter). A power of two and a multiple of
/// 4096; the updater accepts 4 KiB to 64 MiB.
pub const TBP_CHUNK: usize = 16 << 20;
/// Brotli quality and window of every frame (and of `.new.dat.br`).
pub const BROTLI_QUALITY: u32 = 6;
pub const BROTLI_LGWIN: u32 = 22;
/// Frame header bytes.
const FRAME_HEADER: usize = 8;

/// Worker threads: `TGZX_JOBS` when set to a number > 0, else the available parallelism.
pub fn jobs() -> usize {
    std::env::var("TGZX_JOBS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1))
}

fn chacha(key: &[u8; 32], nonce: &[u8; 12]) -> chacha20::ChaCha20 {
    chacha20::ChaCha20::new(key.into(), nonce.into())
}

/// Brotli of one chunk, quality [`BROTLI_QUALITY`], window [`BROTLI_LGWIN`].
pub fn compress_chunk(raw: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut enc = brotli::CompressorWriter::new(Vec::with_capacity(raw.len() / 3 + 1024), 1 << 16, BROTLI_QUALITY, BROTLI_LGWIN);
    enc.write_all(raw)?;
    enc.flush()?;
    Ok(enc.into_inner())
}

/// Thread pool that compresses chunks for every [`TbpV2Writer`] of a process, with one
/// budget of in-flight chunks so that writers running in parallel stay bounded in memory.
pub struct Compressor {
    pool: rayon::ThreadPool,
    jobs: usize,
    max_in_flight: usize,
    in_flight: Mutex<usize>,
}

impl Compressor {
    pub fn new(jobs: usize) -> PResult<Self> {
        let jobs = jobs.max(1);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(jobs)
            .thread_name(|i| format!("tbp-{i}"))
            .build()
            .map_err(|e| PError::Config(format!("compression threads: {e}")))?;
        Ok(Self { pool, jobs, max_in_flight: 2 * jobs + 2, in_flight: Mutex::new(0) })
    }

    /// The process-wide compressor ([`jobs()`] threads, made on first use).
    pub fn shared() -> PResult<Arc<Compressor>> {
        static SHARED: OnceLock<Arc<Compressor>> = OnceLock::new();
        if let Some(c) = SHARED.get() {
            return Ok(c.clone());
        }
        let c = Arc::new(Compressor::new(jobs())?);
        Ok(SHARED.get_or_init(|| c).clone())
    }

    pub fn jobs(&self) -> usize {
        self.jobs
    }

    /// Chunks buffered at most at a time over all writers: `2 * jobs + 2`.
    pub fn max_in_flight(&self) -> usize {
        self.max_in_flight
    }

    fn try_acquire(&self) -> bool {
        let mut n = self.in_flight.lock().unwrap();
        if *n < self.max_in_flight {
            *n += 1;
            true
        } else {
            false
        }
    }

    fn release(&self) {
        *self.in_flight.lock().unwrap() -= 1;
    }
}

type Done = (u64, u32, std::io::Result<Vec<u8>>);

/// Writes a version 2 `.tbp` file: everything written to it is the raw new data.
/// Call [`TbpV2Writer::finish`] at the end (it writes the last frame and the end marker).
pub struct TbpV2Writer<W: Write> {
    inner: Option<W>,
    cipher: chacha20::ChaCha20,
    chunk: usize,
    buf: Vec<u8>,
    comp: Arc<Compressor>,
    tx: Sender<Done>,
    rx: Receiver<Done>,
    next_submit: u64,
    next_write: u64,
    ready: BTreeMap<u64, (u32, Vec<u8>)>,
    frame_buf: Vec<u8>,
}

impl<W: Write> TbpV2Writer<W> {
    pub fn new(mut inner: W, key: &[u8; 32], nonce: [u8; 12], chunk: usize, comp: Arc<Compressor>) -> std::io::Result<Self> {
        assert!(chunk.is_power_of_two() && chunk.is_multiple_of(4096) && chunk <= 64 << 20, "bad chunk size {chunk}");
        inner.write_all(TBP_MAGIC)?;
        inner.write_all(&[TBP_VERSION_CHUNKED])?;
        inner.write_all(&nonce)?;
        inner.write_all(&(chunk as u32).to_le_bytes())?;
        let (tx, rx) = channel();
        Ok(Self {
            inner: Some(inner),
            cipher: chacha(key, &nonce),
            chunk,
            buf: Vec::with_capacity(chunk),
            comp,
            tx,
            rx,
            next_submit: 0,
            next_write: 0,
            ready: BTreeMap::new(),
            frame_buf: Vec::new(),
        })
    }

    /// Random nonce, [`TBP_CHUNK`] chunks, the shared compressor.
    pub fn with_random_nonce(inner: W, key: &[u8; 32]) -> PResult<Self> {
        let mut nonce = [0u8; 12];
        getrandom::getrandom(&mut nonce).map_err(|e| PError::Config(format!("random: {e}")))?;
        Self::new(inner, key, nonce, TBP_CHUNK, Compressor::shared()?).map_err(|e| PError::Config(format!("tbp: {e}")))
    }

    fn take(&mut self, d: Done) -> std::io::Result<()> {
        let (i, raw_len, r) = d;
        let c = r?;
        self.ready.insert(i, (raw_len, c));
        Ok(())
    }

    /// Writes every frame that is next in order.
    fn drain(&mut self) -> std::io::Result<()> {
        while let Some((raw_len, c)) = self.ready.remove(&self.next_write) {
            self.frame_buf.clear();
            self.frame_buf.extend_from_slice(&(c.len() as u32).to_le_bytes());
            self.frame_buf.extend_from_slice(&raw_len.to_le_bytes());
            self.frame_buf.extend_from_slice(&c);
            drop(c);
            self.cipher.apply_keystream(&mut self.frame_buf);
            self.inner.as_mut().expect("writer finished").write_all(&self.frame_buf)?;
            self.next_write += 1;
            self.comp.release();
        }
        Ok(())
    }

    fn poll(&mut self, wait: bool) -> std::io::Result<()> {
        if wait {
            match self.rx.recv_timeout(Duration::from_millis(20)) {
                Ok(d) => self.take(d)?,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => unreachable!("the writer holds a sender"),
            }
        }
        while let Ok(d) = self.rx.try_recv() {
            self.take(d)?;
        }
        self.drain()
    }

    fn submit(&mut self, raw: Vec<u8>) -> std::io::Result<()> {
        // Wait for a slot of the shared budget; keep writing finished frames meanwhile so that
        // no writer waits on a budget held by its own finished chunks.
        loop {
            self.poll(false)?;
            if self.comp.try_acquire() {
                break;
            }
            self.poll(true)?;
        }
        let (i, tx) = (self.next_submit, self.tx.clone());
        self.next_submit += 1;
        self.comp.pool.spawn(move || {
            let r = compress_chunk(&raw);
            let _ = tx.send((i, raw.len() as u32, r));
        });
        Ok(())
    }

    /// Compresses the rest, writes the end marker and returns the inner writer.
    pub fn finish(mut self) -> std::io::Result<W> {
        if !self.buf.is_empty() {
            let raw = std::mem::take(&mut self.buf);
            self.submit(raw)?;
        }
        while self.next_write < self.next_submit {
            self.poll(true)?;
        }
        let mut end = [0u8; FRAME_HEADER];
        self.cipher.apply_keystream(&mut end);
        let mut inner = self.inner.take().expect("writer finished");
        inner.write_all(&end)?;
        inner.flush()?;
        Ok(inner)
    }
}

impl<W: Write> Write for TbpV2Writer<W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let mut d = data;
        while !d.is_empty() {
            let n = (self.chunk - self.buf.len()).min(d.len());
            self.buf.extend_from_slice(&d[..n]);
            d = &d[n..];
            if self.buf.len() == self.chunk {
                let raw = std::mem::replace(&mut self.buf, Vec::with_capacity(self.chunk));
                self.submit(raw)?;
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<W: Write> Drop for TbpV2Writer<W> {
    fn drop(&mut self) {
        // Give back the budget of chunks that were never written (error paths).
        while self.next_write < self.next_submit {
            self.next_write += 1;
            self.comp.release();
        }
        self.ready.clear();
    }
}

/// Decrypting reader (keystream from the first byte after the header).
struct Decrypt<R: Read> {
    inner: R,
    cipher: chacha20::ChaCha20,
}

impl<R: Read> Read for Decrypt<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(out)?;
        self.cipher.apply_keystream(&mut out[..n]);
        Ok(n)
    }
}

fn bad(msg: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg)
}

/// Raw new data of a version 2 file: frames decoded one after the other.
struct FrameReader<R: Read> {
    inner: Decrypt<R>,
    chunk: usize,
    frame: u64,
    out: Vec<u8>,
    pos: usize,
    done: bool,
}

impl<R: Read> FrameReader<R> {
    fn next_frame(&mut self) -> std::io::Result<()> {
        let mut h = [0u8; FRAME_HEADER];
        self.inner.read_exact(&mut h).map_err(|e| bad(format!("tbp frame {}: header: {e} (truncated file?)", self.frame)))?;
        let comp = u32::from_le_bytes(h[..4].try_into().unwrap()) as usize;
        let raw = u32::from_le_bytes(h[4..].try_into().unwrap()) as usize;
        if comp == 0 {
            if raw != 0 {
                return Err(bad(format!("tbp frame {}: end marker with raw length {raw} (wrong key or corrupt file)", self.frame)));
            }
            let mut extra = [0u8; 1];
            if self.inner.read(&mut extra)? != 0 {
                return Err(bad(format!("tbp: data after the end marker (frame {})", self.frame)));
            }
            self.done = true;
            return Ok(());
        }
        if raw == 0 || raw > self.chunk || !raw.is_multiple_of(4096) || comp > self.chunk + self.chunk / 4 + 65536 {
            return Err(bad(format!(
                "tbp frame {}: compressed {comp} / raw {raw} bytes do not fit chunk size {} (wrong key or corrupt file)",
                self.frame, self.chunk
            )));
        }
        let mut c = vec![0u8; comp];
        self.inner.read_exact(&mut c).map_err(|e| bad(format!("tbp frame {}: {e} (truncated file?)", self.frame)))?;
        self.out.clear();
        let mut d = brotli::Decompressor::new(&c[..], 1 << 16);
        d.read_to_end(&mut self.out).map_err(|e| bad(format!("tbp frame {}: brotli: {e} (wrong key or corrupt file)", self.frame)))?;
        if self.out.len() != raw {
            return Err(bad(format!("tbp frame {}: decodes to {} bytes, header says {raw}", self.frame, self.out.len())));
        }
        self.pos = 0;
        self.frame += 1;
        Ok(())
    }
}

impl<R: Read> Read for FrameReader<R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos == self.out.len() {
            if self.done {
                return Ok(0);
            }
            self.next_frame()?;
        }
        let n = out.len().min(self.out.len() - self.pos);
        out[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Raw new data of a `.tbp` file, version 1 (one brotli stream) or 2 (frames). Fails on a
/// bad header; decode errors (wrong key, corruption) come from `read`.
pub fn tbp_new_data_reader<'a, R: Read + 'a>(mut inner: R, key: &[u8; 32]) -> PResult<Box<dyn Read + 'a>> {
    let mut h = [0u8; TBP_HEADER];
    inner.read_exact(&mut h).map_err(|e| PError::Input(format!("tbp header: {e}")))?;
    if &h[..4] != TBP_MAGIC || !(h[4] == TBP_VERSION || h[4] == TBP_VERSION_CHUNKED) {
        return Err(PError::Input(format!("not a TBP1 version 1 or 2 new-data file (magic {:02x?}, version {})", &h[..4], h[4])));
    }
    let nonce: [u8; 12] = h[5..].try_into().unwrap();
    if h[4] == TBP_VERSION {
        let dec = Decrypt { inner, cipher: chacha(key, &nonce) };
        return Ok(Box::new(brotli::Decompressor::new(dec, 1 << 16)));
    }
    let mut c = [0u8; 4];
    inner.read_exact(&mut c).map_err(|e| PError::Input(format!("tbp header: {e}")))?;
    let chunk = u32::from_le_bytes(c) as usize;
    if !chunk.is_power_of_two() || !chunk.is_multiple_of(4096) || chunk > 64 << 20 {
        return Err(PError::Input(format!("tbp: chunk size {chunk} is not a power of two from 4 KiB to 64 MiB")));
    }
    let dec = Decrypt { inner, cipher: chacha(key, &nonce) };
    Ok(Box::new(FrameReader { inner: dec, chunk, frame: 0, out: Vec::new(), pos: 0, done: false }))
}
