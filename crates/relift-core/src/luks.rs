//! Read-only LUKS1/LUKS2 credential verification and payload decryption.
//!
//! The implementation follows the on-disk LUKS1 and LUKS2 specifications:
//!
//! - Parse the LUKS1 binary header or the LUKS2 binary header + JSON metadata.
//! - Derive each active key slot's key (PBKDF2-HMAC for LUKS1; PBKDF2 or
//!   Argon2i/Argon2id for LUKS2).
//! - Decrypt the anti-forensic split key material (AES-XTS) and merge it with
//!   the LUKS1 AF-splitter (`AFmerge`).
//! - Verify the recovered volume key against the LUKS1 master-key digest or
//!   the LUKS2 assigned digest. A wrong credential fails closed here; no
//!   plaintext is ever returned for an unverified key.
//! - Decrypt payload sectors on the fly with AES-XTS (`plain`/`plain64`).
//!
//! Relift never cracks passwords, never writes to the source, and never logs
//! key material. Unsupported ciphers, KDFs, integrity segments, and
//! out-of-range KDF parameters are rejected explicitly.

use std::fmt;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use serde_json::{Map, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::source::{ReadOnlySource, SourceIdentity};

const LUKS_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";

/// LUKS1 on-disk header (key slots end at byte 592).
const LUKS1_HEADER_SIZE: usize = 592;
const LUKS1_KEYSLOT_OFFSET: usize = 208;
const LUKS1_KEYSLOT_SIZE: usize = 48;
const LUKS1_KEY_ENABLED: u32 = 0x00AC_71F3;
const LUKS1_DIGEST_LEN: usize = 20;
const LUKS1_SECTOR_SIZE: usize = 512;

/// LUKS2 binary header and checksum layout (big-endian fields).
const LUKS2_BINARY_HEADER_SIZE: usize = 4096;
const LUKS2_CHECKSUM_OFFSET: usize = 448;
const LUKS2_MAX_HEADER_SIZE: u64 = 16 * 1024 * 1024;
const LUKS2_MAX_AREA_BYTES: u64 = 64 * 1024 * 1024;

/// Safety caps for attacker-controlled KDF and keyslot parameters.
const MAX_STRIPES: u32 = 1_000_000;
const MAX_KEY_BYTES: usize = 64;
const MAX_PBKDF2_ITERATIONS: u64 = 100_000_000;
const MAX_ARGON2_MEMORY_KIB: u32 = 4 * 1024 * 1024;
const MAX_ARGON2_TIME: u32 = 64;
const MAX_ARGON2_CPUS: u32 = 64;

/// Supported hash algorithms for PBKDF2, AF diffusion, and digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashAlg {
    Sha1,
    Sha256,
    Sha512,
}

impl HashAlg {
    fn parse(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "sha1" => Ok(Self::Sha1),
            "sha256" => Ok(Self::Sha256),
            "sha512" => Ok(Self::Sha512),
            other => Err(Error::unsupported(format!(
                "hash algorithm {other:?} is not supported"
            ))),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    fn block_len(self) -> usize {
        match self {
            Self::Sha1 | Self::Sha256 => 64,
            Self::Sha512 => 128,
        }
    }

    fn hash_parts(self, parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::Sha1 => {
                let mut hasher = Sha1::new();
                for part in parts {
                    hasher.update(part);
                }
                hasher.finalize().to_vec()
            }
            Self::Sha256 => {
                let mut hasher = Sha256::new();
                for part in parts {
                    hasher.update(part);
                }
                hasher.finalize().to_vec()
            }
            Self::Sha512 => {
                let mut hasher = Sha512::new();
                for part in parts {
                    hasher.update(part);
                }
                hasher.finalize().to_vec()
            }
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        self.hash_parts(&[data])
    }

    /// HMAC (RFC 2104) using this hash.
    fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let block = self.block_len();
        let mut padded_key = Zeroizing::new(vec![0u8; block]);
        if key.len() > block {
            let hashed = self.hash(key);
            padded_key[..hashed.len()].copy_from_slice(&hashed);
        } else {
            padded_key[..key.len()].copy_from_slice(key);
        }
        let mut inner = Zeroizing::new(Vec::with_capacity(block + data.len()));
        inner.extend(padded_key.iter().map(|byte| byte ^ 0x36));
        inner.extend_from_slice(data);
        let inner_hash = self.hash(&inner);

        let mut outer = Zeroizing::new(Vec::with_capacity(block + inner_hash.len()));
        outer.extend(padded_key.iter().map(|byte| byte ^ 0x5c));
        outer.extend_from_slice(&inner_hash);
        self.hash(&outer)
    }

    /// PBKDF2-HMAC (RFC 8018). Returns a zeroizing buffer of `dk_len` bytes.
    fn pbkdf2(
        self,
        password: &[u8],
        salt: &[u8],
        iterations: u64,
        dk_len: usize,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
            return Err(Error::corrupt(format!(
                "PBKDF2 iteration count {iterations} is outside the supported range"
            )));
        }
        if dk_len == 0 || dk_len > MAX_KEY_BYTES * 8 {
            return Err(Error::corrupt("PBKDF2 output length is invalid"));
        }
        let hash_len = self.digest_len();
        let block_count = dk_len.div_ceil(hash_len);
        let mut out = Zeroizing::new(vec![0u8; dk_len]);
        for block_index in 1..=block_count {
            let mut input = Vec::with_capacity(salt.len() + 4);
            input.extend_from_slice(salt);
            input.extend_from_slice(&(block_index as u32).to_be_bytes());
            let mut u = self.hmac(password, &input);
            let mut t = u.clone();
            for _ in 1..iterations {
                u = self.hmac(password, &u);
                for (acc, byte) in t.iter_mut().zip(u.iter()) {
                    *acc ^= *byte;
                }
            }
            let start = (block_index - 1) * hash_len;
            let take = (dk_len - start).min(hash_len);
            out[start..start + take].copy_from_slice(&t[..take]);
        }
        Ok(out)
    }
}

fn argon2_derive(
    algorithm: Algorithm,
    password: &[u8],
    salt: &[u8],
    time_cost: u32,
    memory_kib: u32,
    cpus: u32,
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if time_cost == 0 || time_cost > MAX_ARGON2_TIME {
        return Err(Error::corrupt(format!(
            "Argon2 time cost {time_cost} is outside the supported range"
        )));
    }
    if memory_kib == 0 || memory_kib > MAX_ARGON2_MEMORY_KIB {
        return Err(Error::corrupt(format!(
            "Argon2 memory {memory_kib} KiB is outside the supported range"
        )));
    }
    if cpus == 0 || cpus > MAX_ARGON2_CPUS {
        return Err(Error::corrupt(format!(
            "Argon2 parallelism {cpus} is outside the supported range"
        )));
    }
    if out_len == 0 || out_len > MAX_KEY_BYTES * 2 {
        return Err(Error::corrupt("Argon2 output length is invalid"));
    }
    let params = Params::new(memory_kib, time_cost, cpus, Some(out_len))
        .map_err(|error| Error::corrupt(format!("invalid Argon2 parameters: {error}")))?;
    let hasher = Argon2::new(algorithm, Version::V0x13, params);
    let mut out = Zeroizing::new(vec![0u8; out_len]);
    hasher
        .hash_password_into(password, salt, &mut out)
        .map_err(|error| Error::corrupt(format!("Argon2 key derivation failed: {error}")))?;
    Ok(out)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= *a ^ *b;
    }
    difference == 0
}

/// Read exactly `buf.len()` bytes or fail with an explicit EOF error.
fn read_exact_at(source: &dyn ReadOnlySource, offset: u64, buf: &mut [u8]) -> Result<()> {
    let mut done = 0usize;
    while done < buf.len() {
        let at = offset
            .checked_add(done as u64)
            .ok_or_else(|| Error::corrupt("read offset overflow"))?;
        let read = source.read_at(at, &mut buf[done..])?;
        if read == 0 {
            return Err(Error::UnexpectedEof {
                offset: at,
                wanted: buf.len() - done,
                got: 0,
            });
        }
        done += read;
    }
    Ok(())
}

/// A single AES block primitive that works for 128- and 256-bit keys.
///
/// AES-128's expanded key schedules are larger than AES-256's, but this enum
/// is created once per unlock attempt, so boxing would only add indirection.
#[allow(clippy::large_enum_variant)]
enum AesCipher {
    Aes128(Aes128),
    Aes256(Aes256),
}

impl AesCipher {
    fn new(key: &[u8]) -> Result<Self> {
        match key.len() {
            16 => {
                Ok(Self::Aes128(Aes128::new_from_slice(key).map_err(|_| {
                    Error::invalid("invalid AES-128 key length")
                })?))
            }
            32 => {
                Ok(Self::Aes256(Aes256::new_from_slice(key).map_err(|_| {
                    Error::invalid("invalid AES-256 key length")
                })?))
            }
            other => Err(Error::unsupported(format!(
                "AES key length {other} is not supported"
            ))),
        }
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut generic = GenericArray::from(*block);
        match self {
            Self::Aes128(cipher) => cipher.encrypt_block(&mut generic),
            Self::Aes256(cipher) => cipher.encrypt_block(&mut generic),
        }
        block.copy_from_slice(&generic);
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        let mut generic = GenericArray::from(*block);
        match self {
            Self::Aes128(cipher) => cipher.decrypt_block(&mut generic),
            Self::Aes256(cipher) => cipher.decrypt_block(&mut generic),
        }
        block.copy_from_slice(&generic);
    }
}

/// IV/tweak convention for XTS (`plain64` uses a 64-bit little-endian sector
/// number; legacy `plain` uses a 32-bit little-endian sector number).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XtsMode {
    Plain64,
    Plain,
}

impl XtsMode {
    fn parse(spec: &str) -> Result<Self> {
        let normalized = spec.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "aes-xts-plain64" => Ok(Self::Plain64),
            "aes-xts-plain" => Ok(Self::Plain),
            other => Err(Error::unsupported(format!(
                "cipher {other:?} is not supported; Relift decrypts AES-XTS (aes-xts-plain64/aes-xts-plain) LUKS payloads"
            ))),
        }
    }

    fn build_tweak(self, sector_index: u64, tweak_key: &AesCipher) -> Result<[u8; 16]> {
        let mut tweak = [0u8; 16];
        match self {
            Self::Plain64 => tweak[..8].copy_from_slice(&sector_index.to_le_bytes()),
            Self::Plain => {
                let sector = u32::try_from(sector_index).map_err(|_| {
                    Error::unsupported("sector index exceeds the 32-bit plain IV range")
                })?;
                tweak[..4].copy_from_slice(&sector.to_le_bytes());
            }
        }
        tweak_key.encrypt_block(&mut tweak);
        Ok(tweak)
    }
}

/// Multiply a 16-byte XTS tweak by x in GF(2^128) (little-endian bit order).
fn xts_mul_x(tweak: &mut [u8; 16]) {
    let carry = (tweak[15] >> 7) & 1;
    for index in (1..16).rev() {
        tweak[index] = (tweak[index] << 1) | (tweak[index - 1] >> 7);
    }
    tweak[0] = (tweak[0] << 1) ^ if carry != 0 { 0x87 } else { 0 };
}

struct XtsCipher {
    data_key: AesCipher,
    tweak_key: AesCipher,
    mode: XtsMode,
}

impl XtsCipher {
    fn new(key: &[u8], mode: XtsMode) -> Result<Self> {
        if key.len() != 32 && key.len() != 64 {
            return Err(Error::unsupported(format!(
                "AES-XTS key length {} is not supported (expected 32 or 64 bytes)",
                key.len()
            )));
        }
        let half = key.len() / 2;
        Ok(Self {
            data_key: AesCipher::new(&key[..half])?,
            tweak_key: AesCipher::new(&key[half..])?,
            mode,
        })
    }

    /// Encrypt or decrypt one XTS data unit (sector). `buf.len()` must be a
    /// multiple of 16 bytes. No ciphertext stealing is implemented; LUKS
    /// payloads and key areas are sector aligned.
    fn crypt_sector(&self, sector_index: u64, buf: &mut [u8], decrypt: bool) -> Result<()> {
        if buf.len() % 16 != 0 {
            return Err(Error::corrupt(
                "XTS data unit length is not a multiple of the AES block size",
            ));
        }
        let mut tweak = self.mode.build_tweak(sector_index, &self.tweak_key)?;
        for chunk in buf.chunks_exact_mut(16) {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            for (byte, tweak_byte) in block.iter_mut().zip(tweak.iter()) {
                *byte ^= *tweak_byte;
            }
            if decrypt {
                self.data_key.decrypt_block(&mut block);
            } else {
                self.data_key.encrypt_block(&mut block);
            }
            for (byte, tweak_byte) in block.iter_mut().zip(tweak.iter()) {
                *byte ^= *tweak_byte;
            }
            chunk.copy_from_slice(&block);
            xts_mul_x(&mut tweak);
        }
        Ok(())
    }
}

/// One diffusion pass of the LUKS AF-splitter (cryptsetup `diffuse`).
fn af_diffuse(alg: HashAlg, input: &[u8]) -> Vec<u8> {
    let digest_len = alg.digest_len();
    let mut output = vec![0u8; input.len()];
    for (index, chunk) in input.chunks(digest_len).enumerate() {
        let digest = alg.hash_parts(&[&(index as u32).to_be_bytes(), chunk]);
        output[index * digest_len..index * digest_len + chunk.len()]
            .copy_from_slice(&digest[..chunk.len()]);
    }
    output
}

/// Merge anti-forensic split key material back into the volume key.
fn af_merge(
    material: &[u8],
    key_len: usize,
    stripes: u32,
    alg: HashAlg,
) -> Result<Zeroizing<Vec<u8>>> {
    if key_len == 0 || key_len > MAX_KEY_BYTES {
        return Err(Error::corrupt("LUKS volume key length is invalid"));
    }
    if stripes == 0 || stripes > MAX_STRIPES {
        return Err(Error::corrupt(format!(
            "LUKS AF stripe count {stripes} is outside the supported range"
        )));
    }
    let total = key_len
        .checked_mul(stripes as usize)
        .ok_or_else(|| Error::corrupt("LUKS AF material length overflow"))?;
    if material.len() < total {
        return Err(Error::corrupt("LUKS AF key material is truncated"));
    }
    let mut accumulator = Zeroizing::new(vec![0u8; key_len]);
    for stripe_index in 0..stripes as usize {
        let start = stripe_index * key_len;
        let stripe = &material[start..start + key_len];
        for (acc, byte) in accumulator.iter_mut().zip(stripe.iter()) {
            *acc ^= *byte;
        }
        if stripe_index + 1 < stripes as usize {
            accumulator = Zeroizing::new(af_diffuse(alg, &accumulator[..]));
        }
    }
    Ok(accumulator)
}

/// Byte length of AF-split material after rounding up to 512-byte sectors.
fn af_material_len(key_len: usize, stripes: u32) -> Result<usize> {
    if stripes == 0 || stripes > MAX_STRIPES || key_len == 0 || key_len > MAX_KEY_BYTES {
        return Err(Error::corrupt("LUKS AF parameters are invalid"));
    }
    let raw = key_len
        .checked_mul(stripes as usize)
        .ok_or_else(|| Error::corrupt("LUKS AF material length overflow"))?;
    let rounded = raw
        .checked_add(LUKS1_SECTOR_SIZE - 1)
        .ok_or_else(|| Error::corrupt("LUKS AF material length overflow"))?;
    let sectors = rounded / LUKS1_SECTOR_SIZE;
    let len = sectors
        .checked_mul(LUKS1_SECTOR_SIZE)
        .ok_or_else(|| Error::corrupt("LUKS AF material length overflow"))?;
    if len as u64 > LUKS2_MAX_AREA_BYTES {
        return Err(Error::corrupt("LUKS AF key material is too large"));
    }
    Ok(len)
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

fn be_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| Error::corrupt("LUKS header is truncated"))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn be_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or_else(|| Error::corrupt("LUKS header is truncated"))?;
    Ok(u64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Metadata returned after a verified LUKS unlock. Contains no key material.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LuksUnlockInfo {
    pub version: u8,
    pub cipher: String,
    pub key_bits: u32,
    /// Offset of the encrypted data area, relative to the LUKS volume start.
    pub data_offset: u64,
    /// Decrypted payload length in bytes (sector aligned).
    pub data_size: u64,
    pub sector_size: u32,
    pub iv_tweak: u64,
    /// Offset of the LUKS volume inside the opened source.
    pub volume_offset: u64,
    pub keyslot: String,
    pub kdf: String,
}

/// A verified LUKS volume key plus its payload metadata.
pub struct UnlockedLuksVolume {
    pub info: LuksUnlockInfo,
    pub volume_key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for UnlockedLuksVolume {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UnlockedLuksVolume")
            .field("info", &self.info)
            .field("volume_key", &"[redacted]")
            .finish()
    }
}

/// Read-only source that decrypts LUKS payload sectors on the fly.
pub struct LuksDecryptedSource {
    inner: Box<dyn ReadOnlySource>,
    cipher: XtsCipher,
    info: LuksUnlockInfo,
    sector_size: u64,
    _key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for LuksDecryptedSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LuksDecryptedSource")
            .field("info", &self.info)
            .finish()
    }
}

impl LuksDecryptedSource {
    /// Wrap an encrypted source with a verified volume key and payload info.
    pub fn new(
        inner: Box<dyn ReadOnlySource>,
        volume_key: &[u8],
        info: &LuksUnlockInfo,
    ) -> Result<Self> {
        let mode = XtsMode::parse(&info.cipher)?;
        let cipher = XtsCipher::new(volume_key, mode)?;
        if !matches!(info.sector_size, 512 | 1024 | 2048 | 4096) {
            return Err(Error::unsupported(format!(
                "LUKS sector size {} is not supported",
                info.sector_size
            )));
        }
        Ok(Self {
            inner,
            cipher,
            info: info.clone(),
            sector_size: u64::from(info.sector_size),
            _key: Zeroizing::new(volume_key.to_vec()),
        })
    }
}

impl ReadOnlySource for LuksDecryptedSource {
    fn len(&self) -> u64 {
        self.info.data_size
    }

    fn sector_size(&self) -> u32 {
        self.info.sector_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || offset >= self.info.data_size {
            return Ok(0);
        }
        let wanted = buf.len().min((self.info.data_size - offset) as usize);
        let sector_size = self.sector_size;
        let first_sector = offset / sector_size;
        let last_sector = (offset + wanted as u64 - 1) / sector_size;
        let aligned_start = first_sector * sector_size;
        let sector_count = (last_sector - first_sector + 1) as usize;
        let aligned_len = sector_count
            .checked_mul(sector_size as usize)
            .ok_or_else(|| Error::corrupt("decrypted read length overflow"))?;
        let physical = self
            .info
            .volume_offset
            .checked_add(self.info.data_offset)
            .and_then(|base| base.checked_add(aligned_start))
            .ok_or_else(|| Error::corrupt("decrypted read offset overflow"))?;
        let mut ciphertext = vec![0u8; aligned_len];
        read_exact_at(self.inner.as_ref(), physical, &mut ciphertext)?;
        for index in 0..sector_count {
            let start = index * sector_size as usize;
            let sector_index = self
                .info
                .iv_tweak
                .checked_add(first_sector + index as u64)
                .ok_or_else(|| Error::corrupt("decrypted sector index overflow"))?;
            self.cipher.crypt_sector(
                sector_index,
                &mut ciphertext[start..start + sector_size as usize],
                true,
            )?;
        }
        let skip = (offset - aligned_start) as usize;
        let take = wanted.min(aligned_len - skip);
        buf[..take].copy_from_slice(&ciphertext[skip..skip + take]);
        Ok(take)
    }

    fn identity(&self) -> SourceIdentity {
        let mut identity = self.inner.identity();
        identity.path = format!("{}#luks-decrypted", identity.path);
        identity.size = self.info.data_size;
        identity.fingerprint = format!("{}+luks-decrypted", identity.fingerprint);
        identity
    }
}

// ---------------------------------------------------------------------------
// LUKS1
// ---------------------------------------------------------------------------

struct Luks1Header {
    hash: HashAlg,
    mode: XtsMode,
    cipher: String,
    key_bytes: usize,
    payload_offset: u64,
    mk_digest: [u8; LUKS1_DIGEST_LEN],
    mk_digest_salt: [u8; 32],
    mk_digest_iterations: u32,
    slots: Vec<Luks1Slot>,
}

struct Luks1Slot {
    index: usize,
    iterations: u32,
    salt: [u8; 32],
    material_offset: u64,
    stripes: u32,
}

fn parse_luks1_header(source: &dyn ReadOnlySource, volume_offset: u64) -> Result<Luks1Header> {
    let mut header = [0u8; LUKS1_HEADER_SIZE];
    read_exact_at(source, volume_offset, &mut header)?;
    if &header[..6] != LUKS_MAGIC {
        return Err(Error::invalid("not a LUKS1 header"));
    }
    let version = u16::from_be_bytes([header[6], header[7]]);
    if version != 1 {
        return Err(Error::invalid(format!(
            "expected LUKS1 but header reports version {version}"
        )));
    }
    let cipher_name = c_string(&header[8..40]).to_ascii_lowercase();
    let cipher_mode = c_string(&header[40..72]).to_ascii_lowercase();
    if cipher_name != "aes" {
        return Err(Error::unsupported(format!(
            "LUKS1 cipher {cipher_name:?} is not supported (only aes-xts)"
        )));
    }
    let cipher = format!("{cipher_name}-{cipher_mode}");
    let mode = XtsMode::parse(&cipher)?;
    let hash = HashAlg::parse(&c_string(&header[72..104]))?;
    let payload_offset = u64::from(be_u32(&header, 104)?) * LUKS1_SECTOR_SIZE as u64;
    let key_bytes = be_u32(&header, 108)? as usize;
    if key_bytes != 32 && key_bytes != 64 {
        return Err(Error::unsupported(format!(
            "LUKS1 key size {key_bytes} bytes is not supported for AES-XTS"
        )));
    }
    let mut mk_digest = [0u8; LUKS1_DIGEST_LEN];
    mk_digest.copy_from_slice(&header[112..132]);
    let mut mk_digest_salt = [0u8; 32];
    mk_digest_salt.copy_from_slice(&header[132..164]);
    let mk_digest_iterations = be_u32(&header, 164)?;

    let mut slots = Vec::new();
    for index in 0..8usize {
        let base = LUKS1_KEYSLOT_OFFSET + index * LUKS1_KEYSLOT_SIZE;
        let active = be_u32(&header, base)?;
        if active != LUKS1_KEY_ENABLED {
            continue;
        }
        let iterations = be_u32(&header, base + 4)?;
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&header[base + 8..base + 40]);
        let material_offset = u64::from(be_u32(&header, base + 40)?) * LUKS1_SECTOR_SIZE as u64;
        let stripes = be_u32(&header, base + 44)?;
        slots.push(Luks1Slot {
            index,
            iterations,
            salt,
            material_offset,
            stripes,
        });
    }
    if slots.is_empty() {
        return Err(Error::invalid("LUKS1 header has no active key slots"));
    }
    Ok(Luks1Header {
        hash,
        mode,
        cipher,
        key_bytes,
        payload_offset,
        mk_digest,
        mk_digest_salt,
        mk_digest_iterations,
        slots,
    })
}

fn unlock_luks1(
    source: &dyn ReadOnlySource,
    volume_offset: u64,
    secret: &[u8],
) -> Result<UnlockedLuksVolume> {
    let header = parse_luks1_header(source, volume_offset)?;
    let source_len = source.len();
    let payload_absolute = volume_offset
        .checked_add(header.payload_offset)
        .ok_or_else(|| Error::corrupt("LUKS1 payload offset overflow"))?;
    let remaining = source_len
        .checked_sub(payload_absolute)
        .ok_or_else(|| Error::corrupt("LUKS1 payload offset is outside the source"))?;
    let data_size = remaining - remaining % LUKS1_SECTOR_SIZE as u64;
    if data_size == 0 {
        return Err(Error::corrupt("LUKS1 payload area is empty"));
    }

    let mut credential_rejected = false;
    let mut last_error: Option<Error> = None;
    for slot in &header.slots {
        let result: Result<UnlockedLuksVolume> = (|| {
            if slot.iterations == 0 || u64::from(slot.iterations) > MAX_PBKDF2_ITERATIONS {
                return Err(Error::corrupt("LUKS1 key slot iteration count is invalid"));
            }
            let af_len = af_material_len(header.key_bytes, slot.stripes)?;
            let material_absolute = volume_offset
                .checked_add(slot.material_offset)
                .ok_or_else(|| Error::corrupt("LUKS1 key material offset overflow"))?;
            if material_absolute
                .checked_add(af_len as u64)
                .is_none_or(|end| end > source_len)
            {
                return Err(Error::corrupt(
                    "LUKS1 key material extends past the end of the source",
                ));
            }
            let derived = header.hash.pbkdf2(
                secret,
                &slot.salt,
                u64::from(slot.iterations),
                header.key_bytes,
            )?;
            let cipher = XtsCipher::new(&derived, header.mode)?;
            let mut material = Zeroizing::new(vec![0u8; af_len]);
            read_exact_at(source, material_absolute, &mut material)?;
            let sector_size = LUKS1_SECTOR_SIZE;
            for (index, chunk) in material.chunks_mut(sector_size).enumerate() {
                cipher.crypt_sector(index as u64, chunk, true)?;
            }
            let volume_key = af_merge(&material, header.key_bytes, slot.stripes, header.hash)?;
            let check = header.hash.pbkdf2(
                &volume_key[..],
                &header.mk_digest_salt,
                u64::from(header.mk_digest_iterations),
                LUKS1_DIGEST_LEN,
            )?;
            if !constant_time_eq(&check[..], &header.mk_digest) {
                credential_rejected = true;
                return Err(Error::invalid("LUKS1 credential was not accepted"));
            }
            Ok(UnlockedLuksVolume {
                info: LuksUnlockInfo {
                    version: 1,
                    cipher: header.cipher.clone(),
                    key_bits: (header.key_bytes * 8) as u32,
                    data_offset: header.payload_offset,
                    data_size,
                    sector_size: LUKS1_SECTOR_SIZE as u32,
                    iv_tweak: 0,
                    volume_offset,
                    keyslot: slot.index.to_string(),
                    kdf: format!("pbkdf2-{}", header.hash.name()),
                },
                volume_key,
            })
        })();
        match result {
            Ok(unlocked) => return Ok(unlocked),
            Err(error) => last_error = Some(error),
        }
    }
    if credential_rejected {
        Err(Error::invalid(
            "no LUKS1 key slot accepted the credential; check the passphrase or keyfile",
        ))
    } else {
        Err(last_error.unwrap_or_else(|| Error::invalid("no LUKS1 key slot opened")))
    }
}

// ---------------------------------------------------------------------------
// LUKS2
// ---------------------------------------------------------------------------

struct Luks2Digest {
    keyslots: Vec<String>,
    segments: Vec<String>,
    hash: HashAlg,
    iterations: u64,
    salt: Vec<u8>,
    digest: Vec<u8>,
}

struct Luks2Segment {
    offset: u64,
    size: u64,
    cipher: String,
    sector_size: u32,
    iv_tweak: u64,
}

fn required<'a>(object: &'a Map<String, Value>, name: &str, context: &str) -> Result<&'a Value> {
    object
        .get(name)
        .ok_or_else(|| Error::corrupt(format!("LUKS2 {context} is missing field {name:?}")))
}

fn as_object<'a>(value: &'a Value, context: &str) -> Result<&'a Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| Error::corrupt(format!("LUKS2 {context} is not an object")))
}

fn as_string<'a>(value: &'a Value, context: &str) -> Result<&'a str> {
    value
        .as_str()
        .ok_or_else(|| Error::corrupt(format!("LUKS2 {context} is not a string")))
}

fn as_u64(value: &Value, context: &str) -> Result<u64> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| Error::corrupt(format!("LUKS2 {context} is not an unsigned integer"))),
        Value::String(text) => text
            .trim()
            .parse::<u64>()
            .map_err(|_| Error::corrupt(format!("LUKS2 {context} is not an unsigned integer"))),
        _ => Err(Error::corrupt(format!(
            "LUKS2 {context} is not an unsigned integer"
        ))),
    }
}

fn as_base64(value: &Value, context: &str) -> Result<Vec<u8>> {
    let encoded = as_string(value, context)?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|error| Error::corrupt(format!("LUKS2 {context} is not valid base64: {error}")))
}

fn parse_luks2_header(source: &dyn ReadOnlySource, volume_offset: u64) -> Result<Value> {
    let binary = source.read_vec(volume_offset, LUKS2_BINARY_HEADER_SIZE as u64)?;
    if &binary[..6] != LUKS_MAGIC {
        return Err(Error::invalid("not a LUKS2 header"));
    }
    let version = u16::from_be_bytes([binary[6], binary[7]]);
    if version != 2 {
        return Err(Error::invalid(format!(
            "expected LUKS2 but header reports version {version}"
        )));
    }
    let header_size = be_u64(&binary, 8)?;
    if header_size < LUKS2_BINARY_HEADER_SIZE as u64 || header_size > LUKS2_MAX_HEADER_SIZE {
        return Err(Error::corrupt(format!(
            "LUKS2 header size {header_size} is outside the supported range"
        )));
    }
    let header_offset = be_u64(&binary, 256)?;
    if header_offset != 0 {
        return Err(Error::invalid(
            "relocated LUKS2 headers are not supported; pass --offset for the LUKS volume start",
        ));
    }
    let checksum_algorithm = HashAlg::parse(&c_string(&binary[72..104]))?;
    if !matches!(checksum_algorithm, HashAlg::Sha256 | HashAlg::Sha512) {
        return Err(Error::unsupported(
            "LUKS2 header checksum algorithm is not supported",
        ));
    }
    let header = source.read_vec(volume_offset, header_size)?;
    let digest_len = checksum_algorithm.digest_len();
    let expected = header
        .get(LUKS2_CHECKSUM_OFFSET..LUKS2_CHECKSUM_OFFSET + digest_len)
        .ok_or_else(|| Error::corrupt("LUKS2 header checksum field is truncated"))?;
    let mut checksum_view = Zeroizing::new(header.clone());
    checksum_view[LUKS2_CHECKSUM_OFFSET..LUKS2_CHECKSUM_OFFSET + 64].fill(0);
    let computed = checksum_algorithm.hash(&checksum_view[..]);
    if !constant_time_eq(&computed, expected) {
        return Err(Error::corrupt(
            "LUKS2 header checksum mismatch; the header is damaged or not a LUKS2 header",
        ));
    }
    let json_area = header
        .get(LUKS2_BINARY_HEADER_SIZE..header_size as usize)
        .ok_or_else(|| Error::corrupt("LUKS2 JSON area is truncated"))?;
    let json_end = json_area
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(json_area.len());
    let root: Value = serde_json::from_slice(&json_area[..json_end])
        .map_err(|error| Error::corrupt(format!("LUKS2 JSON metadata is invalid: {error}")))?;
    if !root.is_object() {
        return Err(Error::corrupt("LUKS2 JSON metadata is not an object"));
    }
    Ok(root)
}

fn parse_luks2_digests(root: &Value) -> Result<Vec<Luks2Digest>> {
    let digests = root
        .get("digests")
        .ok_or_else(|| Error::corrupt("LUKS2 metadata has no digests"))?
        .as_object()
        .ok_or_else(|| Error::corrupt("LUKS2 digests is not an object"))?;
    let mut parsed = Vec::new();
    for (name, value) in digests {
        let object = as_object(value, &format!("digest {name}"))?;
        let digest_type = object
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if digest_type != "pbkdf2" {
            continue;
        }
        let keyslots = object
            .get("keyslots")
            .and_then(Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let segments = object
            .get("segments")
            .and_then(Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let hash = HashAlg::parse(as_string(
            required(object, "hash", &format!("digest {name}"))?,
            "digest hash",
        )?)?;
        let iterations = as_u64(
            required(object, "iterations", &format!("digest {name}"))?,
            "digest iterations",
        )?;
        let salt = as_base64(
            required(object, "salt", &format!("digest {name}"))?,
            "digest salt",
        )?;
        let digest = as_base64(
            required(object, "digest", &format!("digest {name}"))?,
            "digest value",
        )?;
        if digest.is_empty() || digest.len() > 128 {
            return Err(Error::corrupt("LUKS2 digest length is invalid"));
        }
        parsed.push(Luks2Digest {
            keyslots,
            segments,
            hash,
            iterations,
            salt,
            digest,
        });
    }
    if parsed.is_empty() {
        return Err(Error::unsupported(
            "LUKS2 volume has no supported PBKDF2 digest; refusing an unverified unlock",
        ));
    }
    Ok(parsed)
}

fn parse_luks2_segments(root: &Value, matched_digest: &Luks2Digest) -> Result<Luks2Segment> {
    let segments = root
        .get("segments")
        .ok_or_else(|| Error::corrupt("LUKS2 metadata has no segments"))?
        .as_object()
        .ok_or_else(|| Error::corrupt("LUKS2 segments is not an object"))?;
    let mut crypt_segments = Vec::new();
    for (name, value) in segments {
        let object = as_object(value, &format!("segment {name}"))?;
        let segment_type = object
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::corrupt("LUKS2 segment has no type"))?;
        if segment_type != "crypt" {
            return Err(Error::unsupported(format!(
                "LUKS2 segment type {segment_type:?} is not supported"
            )));
        }
        crypt_segments.push((name, object));
    }
    if crypt_segments.len() != 1 {
        return Err(Error::unsupported(
            "LUKS2 volumes with zero or multiple data segments are not supported",
        ));
    }
    let (name, object) = crypt_segments[0];
    if object
        .get("integrity")
        .is_some_and(|value| !value.is_null())
    {
        return Err(Error::unsupported(
            "LUKS2 authenticated/integrity segments are not supported",
        ));
    }
    if !matched_digest.segments.is_empty()
        && !matched_digest.segments.iter().any(|item| item == name)
    {
        return Err(Error::corrupt(
            "LUKS2 digest is not assigned to the crypt segment",
        ));
    }
    let offset = as_u64(
        required(object, "offset", "data segment")?,
        "segment offset",
    )?;
    let size = object
        .get("size")
        .map(|value| as_u64(value, "segment size"))
        .transpose()?
        .unwrap_or(0);
    let cipher = as_string(
        required(object, "encryption", "data segment")?,
        "segment encryption",
    )?
    .trim()
    .to_ascii_lowercase();
    XtsMode::parse(&cipher)?;
    let sector_size = object
        .get("sector_size")
        .map(|value| as_u64(value, "segment sector_size"))
        .transpose()?
        .unwrap_or(512);
    let sector_size = u32::try_from(sector_size)
        .map_err(|_| Error::corrupt("LUKS2 segment sector size is too large"))?;
    if !matches!(sector_size, 512 | 1024 | 2048 | 4096) {
        return Err(Error::unsupported(format!(
            "LUKS2 sector size {sector_size} is not supported"
        )));
    }
    let iv_tweak = object
        .get("iv_tweak")
        .map(|value| as_u64(value, "segment iv_tweak"))
        .transpose()?
        .unwrap_or(0);
    Ok(Luks2Segment {
        offset,
        size,
        cipher,
        sector_size,
        iv_tweak,
    })
}

fn try_luks2_keyslot(
    source: &dyn ReadOnlySource,
    volume_offset: u64,
    secret: &[u8],
    slot_name: &str,
    slot: &Value,
    digests: &[Luks2Digest],
    root: &Value,
) -> Result<Option<UnlockedLuksVolume>> {
    let slot_object = as_object(slot, &format!("key slot {slot_name}"))?;
    let key_size = usize::try_from(as_u64(
        required(slot_object, "key_size", "key slot")?,
        "key slot key_size",
    )?)
    .map_err(|_| Error::corrupt("LUKS2 key size is too large"))?;
    if key_size != 32 && key_size != 64 {
        return Err(Error::unsupported(format!(
            "LUKS2 volume key size {key_size} bytes is not supported for AES-XTS"
        )));
    }

    let af_object = as_object(required(slot_object, "af", "key slot")?, "key slot af")?;
    let af_type = as_string(required(af_object, "type", "key slot af")?, "af type")?;
    if af_type != "luks1" {
        return Err(Error::unsupported(format!(
            "LUKS2 AF type {af_type:?} is not supported"
        )));
    }
    let stripes = u32::try_from(as_u64(
        required(af_object, "stripes", "key slot af")?,
        "af stripes",
    )?)
    .map_err(|_| Error::corrupt("LUKS2 AF stripe count is too large"))?;
    let af_hash = HashAlg::parse(as_string(
        af_object
            .get("hash")
            .unwrap_or(&Value::String("sha256".into())),
        "af hash",
    )?)?;

    let area_object = as_object(required(slot_object, "area", "key slot")?, "key slot area")?;
    let area_type = as_string(required(area_object, "type", "key slot area")?, "area type")?;
    if area_type != "raw" {
        return Err(Error::unsupported(format!(
            "LUKS2 key slot area type {area_type:?} is not supported"
        )));
    }
    let area_offset = as_u64(
        required(area_object, "offset", "key slot area")?,
        "area offset",
    )?;
    let area_size = as_u64(required(area_object, "size", "key slot area")?, "area size")?;
    let area_cipher = as_string(
        required(area_object, "encryption", "key slot area")?,
        "area encryption",
    )?
    .trim()
    .to_ascii_lowercase();
    let area_mode = XtsMode::parse(&area_cipher)?;
    let area_key_size = as_u64(
        required(area_object, "key_size", "key slot area")?,
        "area key_size",
    )? as usize;
    if area_key_size != 32 && area_key_size != 64 {
        return Err(Error::unsupported(format!(
            "LUKS2 key slot area key size {area_key_size} bytes is not supported"
        )));
    }

    let kdf_object = as_object(required(slot_object, "kdf", "key slot")?, "key slot kdf")?;
    let kdf_type = as_string(required(kdf_object, "type", "key slot kdf")?, "kdf type")?;
    let kdf_salt = as_base64(required(kdf_object, "salt", "key slot kdf")?, "kdf salt")?;
    if kdf_salt.len() < 4 {
        return Err(Error::corrupt("LUKS2 KDF salt is too short"));
    }
    let (derived, kdf_label): (Zeroizing<Vec<u8>>, String) = match kdf_type {
        "pbkdf2" => {
            let hash = HashAlg::parse(as_string(
                required(kdf_object, "hash", "key slot kdf")?,
                "kdf hash",
            )?)?;
            let iterations = as_u64(
                required(kdf_object, "iterations", "key slot kdf")?,
                "kdf iterations",
            )?;
            (
                hash.pbkdf2(secret, &kdf_salt, iterations, area_key_size)?,
                format!("pbkdf2-{}", hash.name()),
            )
        }
        "argon2id" | "argon2i" => {
            let algorithm = if kdf_type == "argon2id" {
                Algorithm::Argon2id
            } else {
                Algorithm::Argon2i
            };
            let time_cost = u32::try_from(as_u64(
                required(kdf_object, "time", "key slot kdf")?,
                "kdf time",
            )?)
            .map_err(|_| Error::corrupt("LUKS2 Argon2 time cost is too large"))?;
            let memory_kib = u32::try_from(as_u64(
                required(kdf_object, "memory", "key slot kdf")?,
                "kdf memory",
            )?)
            .map_err(|_| Error::corrupt("LUKS2 Argon2 memory is too large"))?;
            let cpus = u32::try_from(as_u64(
                required(kdf_object, "cpus", "key slot kdf")?,
                "kdf cpus",
            )?)
            .map_err(|_| Error::corrupt("LUKS2 Argon2 parallelism is too large"))?;
            (
                argon2_derive(
                    algorithm,
                    secret,
                    &kdf_salt,
                    time_cost,
                    memory_kib,
                    cpus,
                    area_key_size,
                )?,
                kdf_type.to_string(),
            )
        }
        other => {
            return Err(Error::unsupported(format!(
                "LUKS2 KDF {other:?} is not supported"
            )));
        }
    };

    let af_len = af_material_len(key_size, stripes)?;
    if area_size < af_len as u64 {
        return Err(Error::corrupt(
            "LUKS2 key slot area is smaller than its AF-split material",
        ));
    }
    let material_absolute = volume_offset
        .checked_add(area_offset)
        .ok_or_else(|| Error::corrupt("LUKS2 key slot area offset overflow"))?;
    if material_absolute
        .checked_add(af_len as u64)
        .is_none_or(|end| end > source.len())
    {
        return Err(Error::corrupt(
            "LUKS2 key slot area extends past the end of the source",
        ));
    }
    let area_cipher = XtsCipher::new(&derived, area_mode)?;
    let mut material = Zeroizing::new(vec![0u8; af_len]);
    read_exact_at(source, material_absolute, &mut material)?;
    for (index, chunk) in material.chunks_mut(LUKS1_SECTOR_SIZE).enumerate() {
        area_cipher.crypt_sector(index as u64, chunk, true)?;
    }
    let volume_key = af_merge(&material[..], key_size, stripes, af_hash)?;

    let assigned: Vec<&Luks2Digest> = digests
        .iter()
        .filter(|digest| digest.keyslots.iter().any(|name| name == slot_name))
        .collect();
    if assigned.is_empty() {
        return Err(Error::corrupt(
            "LUKS2 key slot has no assigned digest; refusing an unverified key",
        ));
    }
    let mut matching_digest: Option<&Luks2Digest> = None;
    for digest in &assigned {
        let check = digest.hash.pbkdf2(
            &volume_key[..],
            &digest.salt,
            digest.iterations,
            digest.digest.len(),
        )?;
        if constant_time_eq(&check[..], &digest.digest) {
            matching_digest = Some(digest);
            break;
        }
    }
    let Some(matching_digest) = matching_digest else {
        return Ok(None);
    };

    let segment = parse_luks2_segments(root, matching_digest)?;
    if segment.offset < LUKS2_BINARY_HEADER_SIZE as u64 {
        return Err(Error::corrupt(
            "LUKS2 data segment overlaps the metadata area",
        ));
    }
    let payload_absolute = volume_offset
        .checked_add(segment.offset)
        .ok_or_else(|| Error::corrupt("LUKS2 data segment offset overflow"))?;
    let remaining = source
        .len()
        .checked_sub(payload_absolute)
        .ok_or_else(|| Error::corrupt("LUKS2 data segment offset is outside the source"))?;
    let raw_size = if segment.size > 0 {
        segment.size.min(remaining)
    } else {
        remaining
    };
    let sector_size = u64::from(segment.sector_size);
    let data_size = raw_size - raw_size % sector_size;
    if data_size == 0 {
        return Err(Error::corrupt("LUKS2 data segment is empty"));
    }
    Ok(Some(UnlockedLuksVolume {
        info: LuksUnlockInfo {
            version: 2,
            cipher: segment.cipher,
            key_bits: (key_size * 8) as u32,
            data_offset: segment.offset,
            data_size,
            sector_size: segment.sector_size,
            iv_tweak: segment.iv_tweak,
            volume_offset,
            keyslot: slot_name.to_string(),
            kdf: kdf_label,
        },
        volume_key,
    }))
}

fn unlock_luks2(
    source: &dyn ReadOnlySource,
    volume_offset: u64,
    secret: &[u8],
) -> Result<UnlockedLuksVolume> {
    let root = parse_luks2_header(source, volume_offset)?;
    let digests = parse_luks2_digests(&root)?;
    let keyslots = root
        .get("keyslots")
        .ok_or_else(|| Error::corrupt("LUKS2 metadata has no keyslots"))?
        .as_object()
        .ok_or_else(|| Error::corrupt("LUKS2 keyslots is not an object"))?;
    if keyslots.is_empty() {
        return Err(Error::invalid("LUKS2 header has no key slots"));
    }
    let mut names: Vec<&String> = keyslots.keys().collect();
    names.sort();
    let mut credential_rejected = false;
    let mut last_error: Option<Error> = None;
    for name in names {
        match try_luks2_keyslot(
            source,
            volume_offset,
            secret,
            name,
            &keyslots[name],
            &digests,
            &root,
        ) {
            Ok(Some(unlocked)) => return Ok(unlocked),
            Ok(None) => credential_rejected = true,
            Err(error) => {
                if matches!(error, Error::InvalidSource(_)) {
                    credential_rejected = true;
                }
                last_error = Some(error);
            }
        }
    }
    if credential_rejected {
        Err(Error::invalid(
            "no LUKS2 key slot accepted the credential; check the passphrase or keyfile",
        ))
    } else {
        Err(last_error.unwrap_or_else(|| Error::invalid("no LUKS2 key slot opened")))
    }
}

/// Unlock a LUKS1 or LUKS2 volume at `volume_offset` with a passphrase or
/// keyfile (both supplied as raw credential bytes). Returns the verified
/// volume key and payload metadata. The caller wraps the source in
/// [`LuksDecryptedSource`] to read plaintext.
pub fn unlock_luks(
    source: &dyn ReadOnlySource,
    volume_offset: u64,
    secret: &[u8],
) -> Result<UnlockedLuksVolume> {
    let mut head = [0u8; 8];
    read_exact_at(source, volume_offset, &mut head)?;
    if &head[..6] != LUKS_MAGIC {
        return Err(Error::invalid(
            "source does not contain a LUKS header at the requested offset",
        ));
    }
    let version = u16::from_be_bytes([head[6], head[7]]);
    match version {
        1 => unlock_luks1(source, volume_offset, secret),
        2 => unlock_luks2(source, volume_offset, secret),
        other => Err(Error::unsupported(format!(
            "LUKS version {other} is not supported"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    fn decode_hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text
            .bytes()
            .filter(|byte| byte.is_ascii_hexdigit())
            .collect();
        digits
            .chunks(2)
            .map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).expect("hex digits"), 16)
                    .expect("valid hex")
            })
            .collect()
    }

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|index| {
                seed.wrapping_add((index as u8).wrapping_mul(37))
                    .wrapping_add(((index >> 8) & 0xff) as u8)
            })
            .collect()
    }

    fn af_split_for_test(key: &[u8], stripes: u32, alg: HashAlg) -> Vec<u8> {
        let key_len = key.len();
        let mut material = vec![0u8; key_len * stripes as usize];
        let mut accumulator = vec![0u8; key_len];
        for stripe_index in 0..stripes as usize - 1 {
            let stripe = pattern(
                key_len,
                (stripe_index as u8).wrapping_mul(19).wrapping_add(3),
            );
            material[stripe_index * key_len..(stripe_index + 1) * key_len].copy_from_slice(&stripe);
            for (acc, byte) in accumulator.iter_mut().zip(stripe.iter()) {
                *acc ^= *byte;
            }
            accumulator = af_diffuse(alg, &accumulator);
        }
        let last = (stripes as usize - 1) * key_len;
        for index in 0..key_len {
            material[last + index] = accumulator[index] ^ key[index];
        }
        material
    }

    #[test]
    fn xts_matches_ieee_1619_vectors() {
        let cases: [(&str, &str, u64, &str); 3] = [
            (
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                0,
                "917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e",
            ),
            (
                "1111111111111111111111111111111122222222222222222222222222222222",
                "4444444444444444444444444444444444444444444444444444444444444444",
                0x3333333333,
                "c454185e6a16936e39334038acef838bfb186fff7480adc4289382ecd6d394f0",
            ),
            (
                "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f022222222222222222222222222222222",
                "4444444444444444444444444444444444444444444444444444444444444444",
                0x3333333333,
                "af85336b597afc1a900b2eb21ec949d292df4c047e0b21532186a5971a227a89",
            ),
        ];
        for (key_hex, plain_hex, unit, expected_hex) in cases {
            let key = decode_hex(key_hex);
            let plain = decode_hex(plain_hex);
            let expected = decode_hex(expected_hex);
            let cipher = XtsCipher::new(&key, XtsMode::Plain64).unwrap();
            let mut data = plain.clone();
            cipher.crypt_sector(unit, &mut data, false).unwrap();
            assert_eq!(data, expected);
            cipher.crypt_sector(unit, &mut data, true).unwrap();
            assert_eq!(data, plain);
        }

        // IEEE 1619 Vector 10: AES-256-XTS, data unit 0xff. The first two
        // blocks of the 512-byte data unit are checked.
        let key = decode_hex(
            "2718281828459045235360287471352662497757247093699959574966967627\
             3141592653589793238462643383279502884197169399375105820974944592",
        );
        let plain = decode_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let expected =
            decode_hex("1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b");
        let cipher = XtsCipher::new(&key, XtsMode::Plain64).unwrap();
        let mut data = plain.clone();
        cipher.crypt_sector(0xff, &mut data, false).unwrap();
        assert_eq!(data, expected);
        cipher.crypt_sector(0xff, &mut data, true).unwrap();
        assert_eq!(data, plain);
    }

    #[test]
    fn af_split_merge_roundtrips_for_supported_hashes() {
        for hash in [HashAlg::Sha1, HashAlg::Sha256, HashAlg::Sha512] {
            let key = pattern(64, 0x11);
            let stripes = 9u32;
            let material = af_split_for_test(&key, stripes, hash);
            let merged = af_merge(&material, key.len(), stripes, hash).unwrap();
            assert_eq!(&merged[..], &key[..]);
        }
    }

    fn build_luks1(
        secret: &[u8],
        volume_key: &[u8],
        payload: &[u8],
        hash: HashAlg,
        stripes: u32,
    ) -> Vec<u8> {
        assert_eq!(volume_key.len(), 64);
        assert_eq!(payload.len() % LUKS1_SECTOR_SIZE, 0);
        let key_bytes = volume_key.len();
        let material_offset_sectors = 8u64;
        let af_len = af_material_len(key_bytes, stripes).unwrap();
        let payload_offset_sectors =
            material_offset_sectors + (af_len / LUKS1_SECTOR_SIZE) as u64 + 1;
        let payload_offset = payload_offset_sectors * LUKS1_SECTOR_SIZE as u64;
        let mut image = vec![0u8; payload_offset as usize + payload.len()];
        image[..6].copy_from_slice(LUKS_MAGIC);
        image[6..8].copy_from_slice(&1u16.to_be_bytes());
        image[8..11].copy_from_slice(b"aes");
        image[40..51].copy_from_slice(b"xts-plain64");
        let hash_name = hash.name().as_bytes();
        image[72..72 + hash_name.len()].copy_from_slice(hash_name);
        image[104..108].copy_from_slice(&(payload_offset_sectors as u32).to_be_bytes());
        image[108..112].copy_from_slice(&(key_bytes as u32).to_be_bytes());
        let mk_salt = [0x22u8; 32];
        let mk_iterations = 5u32;
        let digest = hash
            .pbkdf2(
                volume_key,
                &mk_salt,
                u64::from(mk_iterations),
                LUKS1_DIGEST_LEN,
            )
            .unwrap();
        image[112..132].copy_from_slice(&digest[..]);
        image[132..164].copy_from_slice(&mk_salt);
        image[164..168].copy_from_slice(&mk_iterations.to_be_bytes());
        image[168..176].copy_from_slice(b"relift00");

        let salt = [0x33u8; 32];
        let slot_iterations = 9u32;
        let base = LUKS1_KEYSLOT_OFFSET;
        image[base..base + 4].copy_from_slice(&LUKS1_KEY_ENABLED.to_be_bytes());
        image[base + 4..base + 8].copy_from_slice(&slot_iterations.to_be_bytes());
        image[base + 8..base + 40].copy_from_slice(&salt);
        image[base + 40..base + 44]
            .copy_from_slice(&(material_offset_sectors as u32).to_be_bytes());
        image[base + 44..base + 48].copy_from_slice(&stripes.to_be_bytes());

        let derived = hash
            .pbkdf2(secret, &salt, u64::from(slot_iterations), key_bytes)
            .unwrap();
        let area_cipher = XtsCipher::new(&derived, XtsMode::Plain64).unwrap();
        let mut material = af_split_for_test(volume_key, stripes, hash);
        material.resize(af_len, 0);
        for (index, chunk) in material.chunks_mut(LUKS1_SECTOR_SIZE).enumerate() {
            area_cipher
                .crypt_sector(index as u64, chunk, false)
                .unwrap();
        }
        let material_at = material_offset_sectors as usize * LUKS1_SECTOR_SIZE;
        image[material_at..material_at + af_len].copy_from_slice(&material);

        let payload_cipher = XtsCipher::new(volume_key, XtsMode::Plain64).unwrap();
        let mut ciphertext = payload.to_vec();
        for (index, chunk) in ciphertext.chunks_mut(LUKS1_SECTOR_SIZE).enumerate() {
            payload_cipher
                .crypt_sector(index as u64, chunk, false)
                .unwrap();
        }
        image[payload_offset as usize..].copy_from_slice(&ciphertext);
        image
    }

    enum TestKdf {
        Argon2id,
        Pbkdf2,
    }

    fn build_luks2(
        secret: &[u8],
        volume_key: &[u8],
        payload: &[u8],
        kdf: &TestKdf,
        stripes: u32,
    ) -> Vec<u8> {
        assert_eq!(volume_key.len(), 64);
        assert_eq!(payload.len() % 512, 0);
        let header_size = 16384u64;
        let area_offset = 32768u64;
        let area_size = 4096u64;
        let payload_offset = 65536u64;
        let key_size = volume_key.len();
        let af_len = af_material_len(key_size, stripes).unwrap();
        assert!(af_len as u64 <= area_size);
        let kdf_salt = pattern(32, 0x44);
        let kdf_salt_b64 = base64::engine::general_purpose::STANDARD.encode(&kdf_salt);
        let derived = match kdf {
            TestKdf::Pbkdf2 => HashAlg::Sha256
                .pbkdf2(secret, &kdf_salt, 9, key_size)
                .unwrap(),
            TestKdf::Argon2id => {
                argon2_derive(Algorithm::Argon2id, secret, &kdf_salt, 1, 64, 1, key_size).unwrap()
            }
        };
        let area_cipher = XtsCipher::new(&derived, XtsMode::Plain64).unwrap();
        let mut material = af_split_for_test(volume_key, stripes, HashAlg::Sha256);
        material.resize(af_len, 0);
        for (index, chunk) in material.chunks_mut(LUKS1_SECTOR_SIZE).enumerate() {
            area_cipher
                .crypt_sector(index as u64, chunk, false)
                .unwrap();
        }
        let payload_cipher = XtsCipher::new(volume_key, XtsMode::Plain64).unwrap();
        let mut ciphertext = payload.to_vec();
        for (index, chunk) in ciphertext.chunks_mut(512).enumerate() {
            payload_cipher
                .crypt_sector(index as u64, chunk, false)
                .unwrap();
        }
        let digest_salt = pattern(32, 0x55);
        let digest_iterations = 7u64;
        let digest_value = HashAlg::Sha256
            .pbkdf2(volume_key, &digest_salt, digest_iterations, 32)
            .unwrap();
        let kdf_json = match kdf {
            TestKdf::Pbkdf2 => serde_json::json!({
                "type": "pbkdf2",
                "hash": "sha256",
                "iterations": 9,
                "salt": kdf_salt_b64
            }),
            TestKdf::Argon2id => serde_json::json!({
                "type": "argon2id",
                "time": 1,
                "memory": 64,
                "cpus": 1,
                "salt": kdf_salt_b64
            }),
        };
        let metadata = serde_json::json!({
            "keyslots": {
                "0": {
                    "type": "luks2",
                    "key_size": key_size,
                    "af": {"type": "luks1", "stripes": stripes, "hash": "sha256"},
                    "area": {
                        "type": "raw",
                        "offset": area_offset.to_string(),
                        "size": area_size.to_string(),
                        "encryption": "aes-xts-plain64",
                        "key_size": key_size
                    },
                    "kdf": kdf_json,
                    "priority": 1
                }
            },
            "tokens": {},
            "segments": {
                "0": {
                    "type": "crypt",
                    "offset": payload_offset.to_string(),
                    "size": payload.len().to_string(),
                    "encryption": "aes-xts-plain64",
                    "iv_tweak": "0",
                    "sector_size": 512
                }
            },
            "digests": {
                "0": {
                    "type": "pbkdf2",
                    "keyslots": ["0"],
                    "segments": ["0"],
                    "hash": "sha256",
                    "iterations": digest_iterations,
                    "salt": base64::engine::general_purpose::STANDARD.encode(&digest_salt),
                    "digest": base64::engine::general_purpose::STANDARD.encode(&digest_value[..])
                }
            },
            "config": {"json_size": "12288", "keyslots_size": "32768"}
        });
        let json_bytes = serde_json::to_vec(&metadata).unwrap();
        assert!(json_bytes.len() < header_size as usize - 4096);
        let mut image = vec![0u8; payload_offset as usize + ciphertext.len()];
        {
            let header = &mut image[..header_size as usize];
            header[..6].copy_from_slice(LUKS_MAGIC);
            header[6..8].copy_from_slice(&2u16.to_be_bytes());
            header[8..16].copy_from_slice(&header_size.to_be_bytes());
            header[16..24].copy_from_slice(&1u64.to_be_bytes());
            header[72..78].copy_from_slice(b"sha256");
            header[256..264].copy_from_slice(&0u64.to_be_bytes());
            header[4096..4096 + json_bytes.len()].copy_from_slice(&json_bytes);
            let checksum = HashAlg::Sha256.hash(&header[..]);
            header[448..480].copy_from_slice(&checksum[..]);
        }
        image[area_offset as usize..area_offset as usize + af_len].copy_from_slice(&material);
        image[payload_offset as usize..].copy_from_slice(&ciphertext);
        image
    }

    #[test]
    fn luks1_roundtrip_unaligned_reads_and_fail_closed() {
        let secret = b"correct horse battery staple";
        let volume_key = pattern(64, 0x21);
        let payload = pattern(512 * 5, 0x77);
        let image = build_luks1(secret, &volume_key, &payload, HashAlg::Sha256, 9);
        let source = BufferSource::new(image.clone());
        let unlocked = unlock_luks(&source, 0, secret).unwrap();
        assert_eq!(unlocked.info.version, 1);
        assert_eq!(unlocked.info.keyslot, "0");
        assert_eq!(unlocked.info.kdf, "pbkdf2-sha256");
        assert_eq!(unlocked.info.data_size, payload.len() as u64);
        assert_eq!(&unlocked.volume_key[..], &volume_key[..]);

        let decrypted = LuksDecryptedSource::new(
            Box::new(BufferSource::new(image.clone())),
            &unlocked.volume_key[..],
            &unlocked.info,
        )
        .unwrap();
        assert_eq!(decrypted.len(), payload.len() as u64);
        let full = decrypted.read_vec(0, payload.len() as u64).unwrap();
        assert_eq!(full, payload);
        let mut slice = vec![0u8; 1000];
        let read = decrypted.read_at(37, &mut slice).unwrap();
        assert_eq!(read, 1000);
        assert_eq!(&slice[..], &payload[37..1037]);

        let wrong = unlock_luks(&source, 0, b"wrong passphrase").unwrap_err();
        assert!(matches!(wrong, Error::InvalidSource(_)));

        let mut tampered = image.clone();
        tampered[112] ^= 0x01;
        let tampered = BufferSource::new(tampered);
        assert!(unlock_luks(&tampered, 0, secret).is_err());

        let mut wrapped = vec![0xAAu8; 4096];
        wrapped.extend_from_slice(&image);
        let source = BufferSource::new(wrapped);
        let unlocked = unlock_luks(&source, 4096, secret).unwrap();
        assert_eq!(unlocked.info.volume_offset, 4096);
        let decrypted = LuksDecryptedSource::new(
            Box::new(BufferSource::new({
                let mut value = vec![0xAAu8; 4096];
                value.extend_from_slice(&image);
                value
            })),
            &unlocked.volume_key[..],
            &unlocked.info,
        )
        .unwrap();
        let mut check = vec![0u8; 512];
        assert_eq!(decrypted.read_at(512, &mut check).unwrap(), 512);
        assert_eq!(&check[..], &payload[512..1024]);
    }

    #[test]
    fn luks1_supports_sha1_hash() {
        let secret = b"legacy passphrase";
        let volume_key = pattern(64, 0x29);
        let payload = pattern(512, 0x66);
        let image = build_luks1(secret, &volume_key, &payload, HashAlg::Sha1, 9);
        let source = BufferSource::new(image);
        let unlocked = unlock_luks(&source, 0, secret).unwrap();
        assert_eq!(unlocked.info.kdf, "pbkdf2-sha1");
        assert_eq!(&unlocked.volume_key[..], &volume_key[..]);
    }

    #[test]
    fn luks2_argon2id_roundtrip_and_wrong_credential() {
        let secret = b"luks2 argon passphrase";
        let volume_key = pattern(64, 0x35);
        let payload = pattern(512 * 3, 0x19);
        let image = build_luks2(secret, &volume_key, &payload, &TestKdf::Argon2id, 9);
        let source = BufferSource::new(image.clone());
        let unlocked = unlock_luks(&source, 0, secret).unwrap();
        assert_eq!(unlocked.info.version, 2);
        assert_eq!(unlocked.info.keyslot, "0");
        assert_eq!(unlocked.info.kdf, "argon2id");
        assert_eq!(unlocked.info.sector_size, 512);
        assert_eq!(unlocked.info.data_offset, 65536);
        assert_eq!(&unlocked.volume_key[..], &volume_key[..]);

        let decrypted = LuksDecryptedSource::new(
            Box::new(BufferSource::new(image)),
            &unlocked.volume_key[..],
            &unlocked.info,
        )
        .unwrap();
        let mut buffer = vec![0u8; payload.len()];
        assert_eq!(decrypted.read_at(0, &mut buffer).unwrap(), payload.len());
        assert_eq!(buffer, payload);

        assert!(matches!(
            unlock_luks(
                &BufferSource::new(build_luks2(
                    secret,
                    &volume_key,
                    &payload,
                    &TestKdf::Argon2id,
                    9
                )),
                0,
                b"wrong"
            ),
            Err(Error::InvalidSource(_))
        ));
    }

    #[test]
    fn luks2_pbkdf2_roundtrip_and_header_checksum_check() {
        let secret = b"luks2 pbkdf2 passphrase";
        let volume_key = pattern(64, 0x47);
        let payload = pattern(512 * 2, 0x5c);
        let image = build_luks2(secret, &volume_key, &payload, &TestKdf::Pbkdf2, 9);
        let source = BufferSource::new(image.clone());
        let unlocked = unlock_luks(&source, 0, secret).unwrap();
        assert_eq!(unlocked.info.kdf, "pbkdf2-sha256");
        assert_eq!(&unlocked.volume_key[..], &volume_key[..]);

        let mut tampered = image;
        tampered[4200] ^= 0x01;
        let error = unlock_luks(&BufferSource::new(tampered), 0, secret).unwrap_err();
        assert!(matches!(error, Error::Corrupt(_)));
    }

    #[test]
    fn rejects_unsupported_ciphers_and_excessive_kdf_parameters() {
        assert!(matches!(
            XtsMode::parse("aes-cbc-essiv:sha256"),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            XtsMode::parse("serpent-xts-plain64"),
            Err(Error::Unsupported(_))
        ));
        assert!(HashAlg::Sha256.pbkdf2(b"x", b"salt", 0, 32).is_err());
        assert!(HashAlg::Sha256
            .pbkdf2(b"x", b"salt", MAX_PBKDF2_ITERATIONS + 1, 32)
            .is_err());
        assert!(argon2_derive(
            Algorithm::Argon2id,
            b"x",
            b"saltsalt",
            1,
            MAX_ARGON2_MEMORY_KIB + 1,
            1,
            32
        )
        .is_err());
        assert!(argon2_derive(
            Algorithm::Argon2id,
            b"x",
            b"saltsalt",
            MAX_ARGON2_TIME + 1,
            64,
            1,
            32
        )
        .is_err());
        assert!(af_material_len(64, 0).is_err());
        assert!(af_material_len(64, MAX_STRIPES + 1).is_err());
    }

    #[test]
    fn pbkdf2_matches_rfc_6070_vector() {
        // RFC 6070: PBKDF2-HMAC-SHA1, P="password", S="salt", c=1, dkLen=20
        let derived = HashAlg::Sha1.pbkdf2(b"password", b"salt", 1, 20).unwrap();
        assert_eq!(
            decode_hex("0c60c80f961f0e71f3a9b524af6012062fe037a6"),
            &derived[..]
        );
        // RFC 6070 c=2
        let derived = HashAlg::Sha1.pbkdf2(b"password", b"salt", 2, 20).unwrap();
        assert_eq!(
            decode_hex("ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
            &derived[..]
        );
        // HMAC-SHA-256 (RFC 4231 test case 1)
        let mac = HashAlg::Sha256.hmac(&[0x0b; 20], b"Hi There");
        assert_eq!(
            decode_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            mac
        );
    }
}
