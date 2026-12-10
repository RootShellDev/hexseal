//! Chunked authenticated encryption (STREAM construction, Hoang et al. 2015).
//!
//! Nonce = per-file prefix ‖ chunk counter (u32 BE) ‖ last-chunk flag.
//! Reordering, dropping, duplicating or truncating chunks is detected.
//! Plaintext is never released before its chunk has been authenticated.

use std::io::{self, BufRead, Read, Write};

use aes_gcm::Aes256Gcm;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::{Zeroize, Zeroizing};

use crate::error::Error;
use crate::format::Suite;

pub struct ChunkCipher {
    suite: Suite,
    xchacha: XChaCha20Poly1305,
    aes: Option<Aes256Gcm>,
    x_prefix: [u8; 19],
    a_prefix: [u8; 7],
    aad: [u8; 64],
}

impl ChunkCipher {
    pub fn new(suite: Suite, file_key: &[u8; 32], file_id: &[u8; 32], header_hash: [u8; 64]) -> Self {
        let hk = Hkdf::<Sha512>::new(Some(file_id), file_key);
        let mut okm = Zeroizing::new([0u8; 32 + 32 + 19 + 7]);
        hk.expand(b"hexseal-v1-payload-keys", okm.as_mut()).expect("valid length");
        let xchacha = XChaCha20Poly1305::new(okm[..32].into());
        let aes = match suite {
            Suite::CascadeAesXChaCha => Some(Aes256Gcm::new(okm[32..64].into())),
            Suite::XChaCha20Poly1305 => None,
        };
        let mut x_prefix = [0u8; 19];
        x_prefix.copy_from_slice(&okm[64..83]);
        let mut a_prefix = [0u8; 7];
        a_prefix.copy_from_slice(&okm[83..90]);
        Self { suite, xchacha, aes, x_prefix, a_prefix, aad: header_hash }
    }

    fn nonces(&self, counter: u32, last: bool) -> ([u8; 24], [u8; 12]) {
        let mut x = [0u8; 24];
        x[..19].copy_from_slice(&self.x_prefix);
        x[19..23].copy_from_slice(&counter.to_be_bytes());
        x[23] = last as u8;
        let mut a = [0u8; 12];
        a[..7].copy_from_slice(&self.a_prefix);
        a[7..11].copy_from_slice(&counter.to_be_bytes());
        a[11] = last as u8;
        (x, a)
    }

    pub fn seal(&self, counter: u32, last: bool, buf: &mut Vec<u8>) -> Result<(), Error> {
        let (xn, an) = self.nonces(counter, last);
        if let Some(aes) = &self.aes {
            aes.encrypt_in_place(aes_gcm::Nonce::from_slice(&an), &self.aad, buf)
                .map_err(|_| Error::Crypto)?;
        }
        self.xchacha
            .encrypt_in_place(XNonce::from_slice(&xn), &self.aad, buf)
            .map_err(|_| Error::Crypto)
    }

    pub fn open(&self, counter: u32, last: bool, buf: &mut Vec<u8>) -> Result<(), Error> {
        let (xn, an) = self.nonces(counter, last);
        self.xchacha
            .decrypt_in_place(XNonce::from_slice(&xn), &self.aad, buf)
            .map_err(|_| Error::Tampered)?;
        if let Some(aes) = &self.aes {
            aes.decrypt_in_place(aes_gcm::Nonce::from_slice(&an), &self.aad, buf)
                .map_err(|_| Error::Tampered)?;
        }
        Ok(())
    }

    pub fn overhead(&self) -> usize {
        self.suite.overhead()
    }
}

impl Drop for ChunkCipher {
    fn drop(&mut self) {
        self.x_prefix.zeroize();
        self.a_prefix.zeroize();
    }
}

fn to_io(e: Error) -> io::Error {
    io::Error::other(e)
}

/// Encrypts everything written to it. Call [`EncryptWriter::finish`].
pub struct EncryptWriter<W: Write> {
    inner: W,
    cipher: ChunkCipher,
    chunk: usize,
    buf: Zeroizing<Vec<u8>>,
    counter: u32,
}

impl<W: Write> EncryptWriter<W> {
    pub fn new(inner: W, cipher: ChunkCipher, chunk_size: u32) -> Self {
        let chunk = chunk_size as usize;
        Self { inner, cipher, chunk, buf: Zeroizing::new(Vec::with_capacity(chunk + 64)), counter: 0 }
    }

    fn emit(&mut self, last: bool) -> io::Result<()> {
        let take = self.buf.len().min(self.chunk);
        let mut block = Zeroizing::new(Vec::with_capacity(self.chunk + self.cipher.overhead()));
        block.extend_from_slice(&self.buf[..take]);
        self.buf.drain(..take);
        self.cipher.seal(self.counter, last, &mut block).map_err(to_io)?;
        self.inner.write_all(&block)?;
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| io::Error::other("file too large"))?;
        Ok(())
    }

    /// Writes the final (authenticated "last") chunk and returns the inner writer.
    pub fn finish(mut self) -> io::Result<W> {
        while self.buf.len() > self.chunk {
            self.emit(false)?;
        }
        self.emit(true)?;
        self.inner.flush()?;
        let EncryptWriter { inner, .. } = self;
        Ok(inner)
    }
}

impl<W: Write> Write for EncryptWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        // Keep at least one byte buffered beyond a full chunk so the final
        // chunk is always emitted by `finish` with the "last" flag.
        while self.buf.len() > self.chunk {
            self.emit(false)?;
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Decrypts a chunk stream. Returns an error if any chunk fails
/// authentication or the stream ends before the authenticated last chunk.
pub struct DecryptReader<R: BufRead> {
    inner: R,
    cipher: ChunkCipher,
    ct_chunk: usize,
    out: Zeroizing<Vec<u8>>,
    pos: usize,
    counter: u32,
    done: bool,
}

impl<R: BufRead> DecryptReader<R> {
    pub fn new(inner: R, cipher: ChunkCipher, chunk_size: u32) -> Self {
        let ct_chunk = chunk_size as usize + cipher.overhead();
        Self { inner, cipher, ct_chunk, out: Zeroizing::new(Vec::new()), pos: 0, counter: 0, done: false }
    }

    pub fn is_done(&self) -> bool {
        self.done && self.pos >= self.out.len()
    }

    fn next_chunk(&mut self) -> io::Result<()> {
        let mut block = Zeroizing::new(Vec::with_capacity(self.ct_chunk));
        let mut limited = (&mut self.inner).take(self.ct_chunk as u64);
        limited.read_to_end(&mut block)?;
        let last = if block.len() < self.ct_chunk {
            true
        } else {
            self.inner.fill_buf()?.is_empty()
        };
        if block.len() < self.cipher.overhead() {
            return Err(to_io(Error::Tampered));
        }
        self.cipher.open(self.counter, last, &mut block).map_err(to_io)?;
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| to_io(Error::Tampered))?;
        self.out.clear();
        self.out.extend_from_slice(&block);
        self.pos = 0;
        self.done = last;
        Ok(())
    }
}

impl<R: BufRead> Read for DecryptReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.out.len() {
            if self.done {
                return Ok(0);
            }
            self.next_chunk()?;
        }
        let n = dst.len().min(self.out.len() - self.pos);
        dst[..n].copy_from_slice(&self.out[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Map an io::Error produced by the stream back to a crate error.
pub fn unwrap_io(e: io::Error) -> Error {
    if e.get_ref().map(|i| i.is::<Error>()).unwrap_or(false) {
        match e.into_inner().map(|b| b.downcast::<Error>()) {
            Some(Ok(err)) => *err,
            _ => Error::Crypto,
        }
    } else {
        Error::Io(e)
    }
}
