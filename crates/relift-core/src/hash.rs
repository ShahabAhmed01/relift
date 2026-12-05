use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::source::hex;

/// Hash algorithm selectable on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlgorithm {
    Md5,
    Sha1,
    Sha256,
}

impl HashAlgorithm {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().replace('-', "").as_str() {
            "md5" => Some(Self::Md5),
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    pub fn hex_len(self) -> usize {
        match self {
            Self::Md5 => 32,
            Self::Sha1 => 40,
            Self::Sha256 => 64,
        }
    }
}

/// Streaming SHA-256 helper.
#[derive(Debug)]
pub struct Hasher {
    inner: Sha256,
    bytes: u64,
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Hasher {
    pub fn new() -> Self {
        Self {
            inner: Sha256::new(),
            bytes: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
        self.bytes = self.bytes.saturating_add(data.len() as u64);
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Snapshot the digest without consuming the streaming hasher.
    pub fn snapshot_hex(&self) -> String {
        hex(&self.inner.clone().finalize())
    }

    pub fn finish_hex(self) -> String {
        hex(&self.inner.finalize())
    }
}

pub fn hash_bytes(data: &[u8]) -> String {
    let mut h = Hasher::new();
    h.update(data);
    h.finish_hex()
}

pub fn hash_file(path: impl AsRef<Path>) -> Result<String> {
    let mut f = File::open(path).map_err(|e| Error::Io {
        offset: 0,
        source: e,
    })?;
    hash_reader(&mut f)
}

/// Hash arbitrary bytes with the requested algorithm.
pub fn hash_bytes_with(algorithm: HashAlgorithm, data: &[u8]) -> String {
    match algorithm {
        HashAlgorithm::Md5 => hex(&md5::Md5::digest(data)),
        HashAlgorithm::Sha1 => hex(&sha1::Sha1::digest(data)),
        HashAlgorithm::Sha256 => hex(&Sha256::digest(data)),
    }
}

/// Hash a file with the requested algorithm.
pub fn hash_file_with(algorithm: HashAlgorithm, path: impl AsRef<Path>) -> Result<String> {
    let mut f = File::open(path).map_err(|e| Error::Io {
        offset: 0,
        source: e,
    })?;
    hash_reader_with(algorithm, &mut f)
}

/// Hash an already-open reader with the requested algorithm.
pub fn hash_reader_with<R: Read + Seek>(
    algorithm: HashAlgorithm,
    reader: &mut R,
) -> Result<String> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|source| Error::Io { offset: 0, source })?;
    match algorithm {
        HashAlgorithm::Md5 => digest_reader::<md5::Md5, _>(reader),
        HashAlgorithm::Sha1 => digest_reader::<sha1::Sha1, _>(reader),
        HashAlgorithm::Sha256 => digest_reader::<Sha256, _>(reader),
    }
}

fn digest_reader<D: Digest, R: Read>(reader: &mut R) -> Result<String> {
    let mut hasher = D::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|source| Error::Io { offset: 0, source })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

/// Hash an already-open file handle from its beginning without reopening a
/// destination path that could have changed since the file was created.
pub fn hash_reader<R: Read + Seek>(reader: &mut R) -> Result<String> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|source| Error::Io { offset: 0, source })?;
    let mut h = Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = reader.read(&mut buf).map_err(|e| Error::Io {
            offset: 0,
            source: e,
        })?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finish_hex())
}

/// Compute the SHA-256 hash of an all-zero byte sequence of the given length.
/// Used by `relift verify --all-zero-check` to detect TRIM-zeroed / erased files.
pub fn sha256_of_zeroes(len: u64) -> String {
    let mut h = Hasher::new();
    let chunk = vec![0u8; 1 << 20];
    let mut remaining = len;
    while remaining > 0 {
        let take = remaining.min(chunk.len() as u64) as usize;
        h.update(&chunk[..take]);
        remaining -= take as u64;
    }
    h.finish_hex()
}

/// Constant-time comparison for hex digests (avoids timing leaks in the rare
/// case a hash is compared against user-supplied evidence).
pub fn digest_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn io_err(e: io::Error) -> Error {
    Error::Io {
        offset: 0,
        source: e,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_sha256() {
        assert_eq!(
            hash_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(digest_eq("abc", "abc"));
        assert!(!digest_eq("abc", "abd"));
        assert!(!digest_eq("abc", "ab"));
    }

    #[test]
    fn known_md5_and_sha1() {
        assert_eq!(
            hash_bytes_with(HashAlgorithm::Md5, b"abc"),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            hash_bytes_with(HashAlgorithm::Sha1, b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hash_bytes_with(HashAlgorithm::Sha256, b"abc"),
            hash_bytes(b"abc")
        );
    }
}
