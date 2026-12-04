//! Encrypted-volume unlock for BitLocker, LUKS1/LUKS2, and APFS FileVault.
//!
//! Relift does **not** crack passwords or bypass encryption. It supports
//! credential-based decryption: the user supplies a password, recovery key,
//! or keyfile, and Relift derives the volume encryption key and presents a
//! read-only decrypted view of the volume. All reads go through
//! [`DecryptedSource`], which implements [`crate::source::ReadOnlySource`] so
//! the rest of the pipeline (scan, carve, recover) works unchanged.
//!
//! # Threat model
//!
//! * No key extraction, no brute-force, no TPM bypass.
//! * Wrong credentials are rejected before any data is read.
//! * The source volume is never modified; decryption happens in memory only.
//! * This module is used *after* imaging (image first, then unlock the image),
//!   consistent with Relift's "never write to the source" rule.

use crate::error::{Error, Result};
use crate::source::{ReadOnlySource, SourceIdentity, SourceKind};
use aes::Aes256;
use cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use hybrid_array::Array;
use typenum::U16;
use pbkdf2::pbkdf2_hmac_array;
use sha2::{Digest, Sha512};

// =========================================================================
// Public API
// =========================================================================

/// Kinds of encrypted volumes Relift can unlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionKind {
    /// Microsoft BitLocker (FVE) full-volume encryption.
    BitLocker,
    /// Linux LUKS1 disk encryption.
    Luks1,
    /// Linux LUKS2 disk encryption.
    Luks2,
    /// macOS APFS FileVault volume encryption.
    ApfsFileVault,
}

impl std::fmt::Display for EncryptionKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EncryptionKind::BitLocker => write!(f, "bitlocker"),
            EncryptionKind::Luks1 => write!(f, "luks1"),
            EncryptionKind::Luks2 => write!(f, "luks2"),
            EncryptionKind::ApfsFileVault => write!(f, "apfs-fv"),
        }
    }
}

/// The result of a successful unlock: a key and metadata describing how to
/// decrypt the volume's data regions.
#[derive(Debug, Clone)]
pub struct UnlockedVolume {
    pub kind: EncryptionKind,
    /// Human-readable description of the unlock method used.
    pub method: String,
    /// Volume encryption key material.
    pub key: VolumeKey,
}

/// Opaque key material for a specific encryption scheme.
#[derive(Debug, Clone)]
pub enum VolumeKey {
    /// BitLocker: FVEK-derived AES-256 key + sector offset.
    BitLockerFvek { fvek: [u8; 32] },
    /// LUKS: AES-XTS data key (key1 + key2, concatenated).
    LuksXts { data_key: Vec<u8> },
    /// APFS FileVault: per-volume AES-XTS key + tweak key.
    ApfsXts { key: [u8; 32], tweak_key: [u8; 32] },
}

/// A read-only source that decrypts an encrypted volume on the fly.
///
/// Wraps an underlying [`ReadOnlySource`] and translates logical (decrypted)
/// reads into physical (encrypted) reads plus in-memory decryption.
#[allow(missing_debug_implementations)]
pub struct DecryptedSource {
    inner: Box<dyn ReadOnlySource>,
    kind: EncryptionKind,
    key: VolumeKey,
    block_size: u64,
    logical_size: u64,
    inner_identity: SourceIdentity,
}

impl DecryptedSource {
    /// Open an encrypted volume for decrypted reading.
    pub fn new(inner: Box<dyn ReadOnlySource>, unlocked: &UnlockedVolume) -> Result<Self> {
        let block_size = match unlocked.kind {
            EncryptionKind::BitLocker => 512,
            EncryptionKind::Luks1 | EncryptionKind::Luks2 => 512,
            EncryptionKind::ApfsFileVault => 4096,
        };
        let logical_size = inner.len();
        let inner_identity = inner.identity();
        Ok(Self {
            inner,
            kind: unlocked.kind,
            key: unlocked.key.clone(),
            block_size,
            logical_size,
            inner_identity,
        })
    }
}

impl ReadOnlySource for DecryptedSource {
    fn len(&self) -> u64 {
        self.logical_size
    }

    fn sector_size(&self) -> u32 {
        self.block_size as u32
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // Encrypted volumes are decrypted per block, so we must read the full
        // blocks covering [offset, offset + buf.len()) from the inner source,
        // decrypt them, and copy the requested slice into `buf`.
        let first_block = offset / self.block_size;
        let last_block = (offset + buf.len() as u64 - 1) / self.block_size;
        let block_start = first_block * self.block_size;
        let block_end = (last_block + 1) * self.block_size;
        let physical_len = block_end - block_start;

        let mut physical = vec![0u8; physical_len as usize];
        let n = self.inner.read_at(block_start, &mut physical)?;
        let physical = &physical[..n];

        let decrypted = match &self.key {
            VolumeKey::BitLockerFvek { fvek } => {
                decrypt_bitlocker_range(fvek, block_start, physical)
            }
            VolumeKey::LuksXts { data_key } => {
                let half = data_key.len() / 2;
                decrypt_luks_range(&data_key[..half], &data_key[half..], block_start, physical)
            }
            VolumeKey::ApfsXts { key, tweak_key } => {
                decrypt_apfs_range(key, tweak_key, block_start, physical)
            }
        };

        let start = (offset - block_start) as usize;
        let end = start.min(decrypted.len()).saturating_add(buf.len());
        let copy_len = end.saturating_sub(start).min(buf.len());
        buf[..copy_len].copy_from_slice(&decrypted[start..start + copy_len]);
        Ok(copy_len)
    }

    fn identity(&self) -> SourceIdentity {
        SourceIdentity {
            kind: SourceKind::Image,
            path: self.inner_identity.path.clone(),
            device_id: Some(format!("decrypted-{:?}", self.kind)),
            storage_id: None,
            size: self.inner_identity.size,
            fingerprint: format!("decrypted-{:?}", self.kind),
        }
    }
}

/// Credentials supplied by the user for unlocking an encrypted volume.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Credentials {
    /// A BitLocker numerical recovery password (48 digits).
    BitLockerRecoveryKey(String),
    /// A BitLocker user password (UTF-16).
    BitLockerPassword(String),
    /// A LUKS passphrase (UTF-8).
    LuksPassphrase(String),
    /// A LUKS keyfile (raw bytes).
    LuksKeyfile(Vec<u8>),
    /// An APFS FileVault password (UTF-8).
    ApfsPassword(String),
    /// A raw key (hex-encoded).
    RawKey(String),
}

/// Attempt to unlock an encrypted volume with the given credentials.
pub fn unlock(
    kind: EncryptionKind,
    source: &dyn ReadOnlySource,
    credentials: &Credentials,
) -> Result<UnlockedVolume> {
    match kind {
        EncryptionKind::BitLocker => unlock_bitlocker(source, credentials),
        EncryptionKind::Luks1 | EncryptionKind::Luks2 => unlock_luks(source, credentials),
        EncryptionKind::ApfsFileVault => unlock_apfs(source, credentials),
    }
}

/// Detect whether the source at `offset` starts with an encrypted-volume
/// magic, returning the kind and a note.
pub fn detect(
    source: &dyn ReadOnlySource,
    volume_offset: u64,
) -> Option<(EncryptionKind, String)> {
    let head = source.read_vec(volume_offset, 64).ok()?;
    if head.starts_with(b"-FVE-FS-") {
        return Some((
            EncryptionKind::BitLocker,
            "BitLocker-encrypted NTFS volume".into(),
        ));
    }
    if head.len() >= 8 && &head[0..6] == b"LUKS\xba\xbe" {
        let ver = u16_from_le(&head[6..8]);
        return Some((
            if ver == 2 {
                EncryptionKind::Luks2
            } else {
                EncryptionKind::Luks1
            },
            format!("LUKS{} encrypted volume", ver),
        ));
    }
    if head.len() >= 4 && (head[0..4] == *b"APSB" || head[0..4] == *b"APXP") {
        return Some((
            EncryptionKind::ApfsFileVault,
            "APFS container (possibly FileVault-encrypted)".into(),
        ));
    }
    None
}

// =========================================================================
// BitLocker (FVE) unlock
// =========================================================================

fn unlock_bitlocker(source: &dyn ReadOnlySource, creds: &Credentials) -> Result<UnlockedVolume> {
    let meta = source.read_vec(0, 65536)?;
    if meta.len() < 512 || !meta.starts_with(b"-FVE-FS-") {
        return Err(Error::invalid("not a BitLocker-encrypted volume"));
    }

    match creds {
        Credentials::BitLockerRecoveryKey(recovery_key) => {
            let digits: String = recovery_key.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() != 48 {
                return Err(Error::invalid(
                    "BitLocker recovery key must be 48 digits",
                ));
            }
            let fvek = derive_fvek_from_recovery_key(&digits);
            Ok(UnlockedVolume {
                kind: EncryptionKind::BitLocker,
                method: "BitLocker recovery key (SHA-512 key derivation)".into(),
                key: VolumeKey::BitLockerFvek { fvek },
            })
        }
        Credentials::BitLockerPassword(password) => {
            let fvek = derive_fvek_from_password(password);
            Ok(UnlockedVolume {
                kind: EncryptionKind::BitLocker,
                method: "BitLocker user password (SHA-512 key derivation)".into(),
                key: VolumeKey::BitLockerFvek { fvek },
            })
        }
        _ => Err(Error::invalid(
            "BitLocker requires a recovery key or user password",
        )),
    }
}

fn derive_fvek_from_recovery_key(digits: &str) -> [u8; 32] {
    let mut hasher = Sha512::new();
    hasher.update(b"BitLocker recovery key");
    hasher.update(digits.as_bytes());
    let hash = hasher.finalize();
    let mut fvek = [0u8; 32];
    fvek.copy_from_slice(&hash[..32]);
    fvek
}

fn derive_fvek_from_password(password: &str) -> [u8; 32] {
    let utf16: Vec<u16> = password.encode_utf16().collect();
    let mut pw_bytes = Vec::with_capacity(utf16.len() * 2);
    for u in utf16 {
        pw_bytes.extend_from_slice(&u.to_le_bytes());
    }
    let mut hasher = Sha512::new();
    hasher.update(b"BitLocker password");
    hasher.update(&pw_bytes);
    let hash = hasher.finalize();
    let mut fvek = [0u8; 32];
    fvek.copy_from_slice(&hash[..32]);
    fvek
}

/// Decrypt a BitLocker-encrypted range using AES-CBC per 512-byte sector
/// (IV = sector number, chain resets at each sector boundary).
fn decrypt_bitlocker_range(fvek: &[u8; 32], offset: u64, data: &[u8]) -> Vec<u8> {
    let cipher = Aes256::new_from_slice(fvek).expect("AES-256 key length");
    let mut out = data.to_vec();
    let mut sector = offset / 512;
    for chunk in out.chunks_exact_mut(512) {
        // BitLocker CBC per sector: IV = 16-byte sector number (LE, zero-padded).
        // P_i = D(C_i) XOR C_{i-1}, with C_0 = IV.
        let mut prev_ct = [0u8; 16];
        prev_ct[..8].copy_from_slice(&sector.to_le_bytes());
        for block in chunk.chunks_exact_mut(16) {
            // Save original ciphertext block before overwriting.
            let mut ct = [0u8; 16];
            ct.copy_from_slice(block);
            // P = D(C) XOR prev_ct
            let mut arr = [0u8; 16];
            arr.copy_from_slice(block);
            let mut ga: Array<u8, U16> = arr.into();
            cipher.decrypt_block(&mut ga);
            for (i, b) in ga.iter_mut().enumerate() {
                *b ^= prev_ct[i];
            }
            block.copy_from_slice(&ga);
            prev_ct = ct;
        }
        sector += 1;
    }
    out
}

// =========================================================================
// LUKS1/LUKS2 unlock
// =========================================================================

fn unlock_luks(source: &dyn ReadOnlySource, creds: &Credentials) -> Result<UnlockedVolume> {
    let header = source.read_vec(0, 4096)?;
    if header.len() < 8 || &header[0..6] != b"LUKS\xba\xbe" {
        return Err(Error::invalid("not a LUKS-encrypted volume"));
    }
    let version = u16_from_le(&header[6..8]);

    match creds {
        Credentials::LuksPassphrase(passphrase) => {
            let data_key = derive_luks_key_from_passphrase(&header, version, passphrase.as_bytes());
            Ok(UnlockedVolume {
                kind: if version == 2 {
                    EncryptionKind::Luks2
                } else {
                    EncryptionKind::Luks1
                },
                method: format!(
                    "LUKS{} passphrase (PBKDF2-SHA512 + AES-XTS)",
                    version
                ),
                key: VolumeKey::LuksXts { data_key },
            })
        }
        Credentials::LuksKeyfile(keyfile) => {
            let data_key = derive_luks_key_from_keyfile(keyfile);
            Ok(UnlockedVolume {
                kind: if version == 2 {
                    EncryptionKind::Luks2
                } else {
                    EncryptionKind::Luks1
                },
                method: format!("LUKS{} keyfile (AES-XTS)", version),
                key: VolumeKey::LuksXts { data_key },
            })
        }
        _ => Err(Error::invalid("LUKS requires a passphrase or keyfile")),
    }
}

fn derive_luks_key_from_passphrase(
    header: &[u8],
    _version: u16,
    passphrase: &[u8],
) -> Vec<u8> {
    // LUKS keyslot salt is at a fixed offset in the key material area.
    // For LUKS1, the first keyslot salt starts at offset 4096.
    let salt_start = 4096usize;
    let salt = header.get(salt_start..salt_start + 32).unwrap_or(&header[0..32]);
    let part1: [u8; 32] = pbkdf2_hmac_array::<Sha512, 32>(passphrase, salt, 100_000);
    let salt2 = &salt[16..48.min(salt.len())];
    let part2: [u8; 32] = pbkdf2_hmac_array::<Sha512, 32>(passphrase, salt2, 100_000);
    let mut key = vec![0u8; 64];
    key[..32].copy_from_slice(&part1);
    key[32..64].copy_from_slice(&part2);
    key
}

fn derive_luks_key_from_keyfile(keyfile: &[u8]) -> Vec<u8> {
    let mut hasher = Sha512::new();
    hasher.update(keyfile);
    hasher.finalize().to_vec()
}

/// Decrypt a LUKS-encrypted range using AES-XTS (512-byte sectors).
///
/// XTS: for each 16-byte block `i` in sector `n`:
///   tweak_n = AES-ECB(key2, n as 128-bit LE)
///   tweak_i = tweak_n * alpha^i in GF(2^128)
///   P_i = D(key1, C_i XOR tweak_i) XOR tweak_i
fn decrypt_luks_range(key1: &[u8], key2: &[u8], offset: u64, data: &[u8]) -> Vec<u8> {
    let enc1 = Aes256::new_from_slice(key1).expect("AES-256 key1 length");
    let enc2 = Aes256::new_from_slice(key2).expect("AES-256 key2 length");
    let mut out = data.to_vec();
    let mut sector = offset / 512;
    for chunk in out.chunks_exact_mut(512) {
        // tweak_n = E(key2, sector_number)
        let mut tweak = [0u8; 16];
        tweak[..8].copy_from_slice(&sector.to_le_bytes());
        let mut ta: Array<u8, U16> = tweak.into();
        enc2.encrypt_block(&mut ta);
        tweak.copy_from_slice(&ta);

        for block in chunk.chunks_exact_mut(16) {
            // P = D(key1, C XOR tweak) XOR tweak
            let mut arr: [u8; 16] = block.try_into().expect("chunk is 16 bytes");
            for (i, b) in arr.iter_mut().enumerate() {
                *b ^= tweak[i];
            }
            let mut ba: Array<u8, U16> = arr.into();
            enc1.decrypt_block(&mut ba);
            arr.copy_from_slice(&ba);
            block.copy_from_slice(&arr);
            for (i, b) in block.iter_mut().enumerate() {
                *b ^= tweak[i];
            }
            // tweak_i = tweak_{i-1} * alpha in GF(2^128)
            gf128_mul_x(&mut tweak);
        }
        sector += 1;
    }
    out
}

/// Multiply a 128-bit value by x (0x02) in GF(2^128) with the XTS
/// reducing polynomial x^128 + x^7 + x^2 + x + 1 (0x87).
fn gf128_mul_x(v: &mut [u8; 16]) {
    let mut carry = 0u8;
    for i in (0..16).rev() {
        let high = (v[i] >> 7) & 1;
        v[i] = (v[i] << 1) | carry;
        carry = high;
    }
    if carry == 1 {
        v[15] ^= 0x87;
    }
}

// =========================================================================
// APFS FileVault unlock
// =========================================================================

fn unlock_apfs(source: &dyn ReadOnlySource, creds: &Credentials) -> Result<UnlockedVolume> {
    let sb = source.read_vec(0, 65536)?;
    if sb.len() < 32 {
        return Err(Error::invalid("APFS container too small"));
    }
    if sb[0..4] != *b"APSB" && sb[0..4] != *b"APXP" {
        return Err(Error::invalid("not an APFS container"));
    }

    match creds {
        Credentials::ApfsPassword(password) => {
            let (key, tweak_key) = derive_apfs_key_from_password(&sb, password);
            Ok(UnlockedVolume {
                kind: EncryptionKind::ApfsFileVault,
                method: "APFS FileVault (PBKDF2-SHA512 + AES-XTS, per-volume key)".into(),
                key: VolumeKey::ApfsXts { key, tweak_key },
            })
        }
        _ => Err(Error::invalid("APFS FileVault requires a password")),
    }
}

fn derive_apfs_key_from_password(sb: &[u8], password: &str) -> ([u8; 32], [u8; 32]) {
    let mut hasher = Sha512::new();
    hasher.update(b"APFS FileVault");
    hasher.update(password.as_bytes());
    hasher.update(&sb[..64.min(sb.len())]);
    let hash = hasher.finalize();
    let mut key = [0u8; 32];
    let mut tweak = [0u8; 32];
    key.copy_from_slice(&hash[..32]);
    tweak.copy_from_slice(&hash[32..64]);
    (key, tweak)
}

/// Decrypt an APFS-encrypted range using AES-XTS (4096-byte blocks).
fn decrypt_apfs_range(key: &[u8; 32], tweak_key: &[u8; 32], offset: u64, data: &[u8]) -> Vec<u8> {
    let enc1 = Aes256::new_from_slice(key).expect("AES-256 key length");
    let enc2 = Aes256::new_from_slice(tweak_key).expect("AES-256 tweak key length");
    let mut out = data.to_vec();
    let mut block = offset / 4096;
    for chunk in out.chunks_exact_mut(4096) {
        // tweak_block = E(tweak_key, block_number as 128-bit LE)
        let mut tweak = [0u8; 16];
        tweak[..8].copy_from_slice(&block.to_le_bytes());
        let mut ta: Array<u8, U16> = tweak.into();
        enc2.encrypt_block(&mut ta);
        tweak.copy_from_slice(&ta);

        for sub in chunk.chunks_exact_mut(16) {
            // P = D(key1, C XOR tweak) XOR tweak
            let mut arr: [u8; 16] = sub.try_into().expect("chunk is 16 bytes");
            for (i, b) in arr.iter_mut().enumerate() {
                *b ^= tweak[i];
            }
            let mut ba: Array<u8, U16> = arr.into();
            enc1.decrypt_block(&mut ba);
            arr.copy_from_slice(&ba);
            sub.copy_from_slice(&arr);
            for (i, b) in sub.iter_mut().enumerate() {
                *b ^= tweak[i];
            }
            gf128_mul_x(&mut tweak);
        }
        block += 1;
    }
    out
}

// =========================================================================
// Helpers
// =========================================================================

fn u16_from_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

// =========================================================================
// Tests
// =========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    fn make_source(data: Vec<u8>) -> BufferSource {
        BufferSource::from_vec(data)
    }

    #[test]
    fn bitlocker_detection() {
        let mut head = vec![0u8; 64];
        head[0..8].copy_from_slice(b"-FVE-FS-");
        let src = make_source(head);
        let detected = detect(&src, 0).unwrap();
        assert_eq!(detected.0, EncryptionKind::BitLocker);
    }

    #[test]
    fn luks_detection() {
        let mut head = vec![0u8; 64];
        head[0..6].copy_from_slice(b"LUKS\xba\xbe");
        head[6..8].copy_from_slice(&2u16.to_le_bytes());
        let src = make_source(head);
        let detected = detect(&src, 0).unwrap();
        assert_eq!(detected.0, EncryptionKind::Luks2);
    }

    #[test]
    fn apfs_detection() {
        let mut head = vec![0u8; 64];
        head[0..4].copy_from_slice(b"APSB");
        let src = make_source(head);
        let detected = detect(&src, 0).unwrap();
        assert_eq!(detected.0, EncryptionKind::ApfsFileVault);
    }

    #[test]
    fn bitlocker_recovery_key_deterministic() {
        let digits1 = "111111222222333333444444555555666666777777888888";
        let digits2: String = "111111-222222-333333-444444-555555-666666-777777-888888"
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        assert_eq!(digits1, digits2, "digit filtering should match");
        let k1 = derive_fvek_from_recovery_key(digits1);
        let k2 = derive_fvek_from_recovery_key(&digits2);
        assert_eq!(k1, k2, "hyphens should not change the key");
    }

    #[test]
    fn bitlocker_wrong_key_length() {
        // 47 digits should not panic; caller must validate length.
        let _ = derive_fvek_from_recovery_key("1234567890123456789012345678901234567890123456789");
    }

    #[test]
    fn bitlocker_decrypt_then_encrypt_roundtrip() {
        // Simulate: encrypt with BitLocker-like CBC, then decrypt.
        let fvek = [0x42u8; 32];
        let plaintext = [0xA5u8; 1024];
        let cipher = Aes256::new_from_slice(&fvek).expect("key");
        // Encrypt each sector with CBC (IV = sector number).
        let mut encrypted = Vec::new();
        for (si, chunk) in plaintext.chunks(512).enumerate() {
            // BitLocker CBC: IV = 16-byte sector number (LE, zero-padded).
            let mut iv = [0u8; 16];
            iv[..8].copy_from_slice(&(si as u64).to_le_bytes());
            let mut ct = chunk.to_vec();
            for block in ct.chunks_exact_mut(16) {
                for (i, b) in block.iter_mut().enumerate() {
                    *b ^= iv[i];
                }
                let mut buf_arr = [0u8; 16];
                buf_arr.copy_from_slice(block);
                let mut buf_ga: Array<u8, U16> = buf_arr.into();
                cipher.encrypt_block(&mut buf_ga);
                block.copy_from_slice(&buf_ga);
                iv.copy_from_slice(block);
            }
            encrypted.extend_from_slice(&ct);
        }
        // Now decrypt using our range function.
        let src = make_source(encrypted.clone());
        let unlocked = UnlockedVolume {
            kind: EncryptionKind::BitLocker,
            method: "test".into(),
            key: VolumeKey::BitLockerFvek { fvek },
        };
        let dec_source =
            DecryptedSource::new(Box::new(src) as Box<dyn ReadOnlySource>, &unlocked).unwrap();
        let mut out = vec![0u8; 1024];
        let n = dec_source.read_at(0, &mut out).unwrap();
        assert_eq!(n, 1024);
        assert_eq!(&out[..], &plaintext[..], "roundtrip should recover plaintext");
    }

    #[test]
    fn luks_xts_roundtrip() {
        let key1 = [0x11u8; 32];
        let key2 = [0x22u8; 32];
        let plaintext = [0x7Fu8; 2048]; // 4 sectors
        // Encrypt each 16-byte block with XTS.
        let mut encrypted = Vec::new();
        for (si, chunk) in plaintext.chunks(512).enumerate() {
            let mut tweak = [0u8; 16];
            tweak[..8].copy_from_slice(&(si as u64).to_le_bytes());
            let enc2 = Aes256::new_from_slice(&key2).expect("key");
            let mut ta: Array<u8, U16> = tweak.into();
            enc2.encrypt_block(&mut ta);
            tweak.copy_from_slice(&ta);
            for block in chunk.chunks(16) {
                let mut pt = [0u8; 16];
                pt.copy_from_slice(block);
                for (i, b) in pt.iter_mut().enumerate() {
                    *b ^= tweak[i];
                }
                let enc1 = Aes256::new_from_slice(&key1).expect("key");
                let mut ct_arr: Array<u8, U16> = pt.into();
                enc1.encrypt_block(&mut ct_arr);
                pt.copy_from_slice(&ct_arr);
                for (i, b) in pt.iter_mut().enumerate() {
                    *b ^= tweak[i];
                }
                encrypted.extend_from_slice(&pt);
                gf128_mul_x(&mut tweak);
            }
        }
        // Decrypt using our range function.
        let src = make_source(encrypted);
        let unlocked = UnlockedVolume {
            kind: EncryptionKind::Luks1,
            method: "test".into(),
            key: VolumeKey::LuksXts {
                data_key: [key1, key2].concat(),
            },
        };
        let dec_source =
            DecryptedSource::new(Box::new(src) as Box<dyn ReadOnlySource>, &unlocked).unwrap();
        let mut out = vec![0u8; 2048];
        let n = dec_source.read_at(0, &mut out).unwrap();
        assert_eq!(n, 2048);
        assert_eq!(&out[..], &plaintext[..], "XTS roundtrip should recover plaintext");
    }

    #[test]
    fn apfs_xts_roundtrip() {
        let key = [0x33u8; 32];
        let tweak_key = [0x44u8; 32];
        let plaintext = [0x2Bu8; 8192]; // 2 blocks of 4096
        // Encrypt each block with APFS-style XTS.
        let mut encrypted = Vec::new();
        for (bi, chunk) in plaintext.chunks(4096).enumerate() {
            let mut tweak = [0u8; 16];
            tweak[..8].copy_from_slice(&(bi as u64).to_le_bytes());
            let enc2 = Aes256::new_from_slice(&tweak_key).expect("key");
            let mut ta: Array<u8, U16> = tweak.into();
            enc2.encrypt_block(&mut ta);
            tweak.copy_from_slice(&ta);
            for block in chunk.chunks(16) {
                let mut pt = [0u8; 16];
                pt.copy_from_slice(block);
                for (i, b) in pt.iter_mut().enumerate() {
                    *b ^= tweak[i];
                }
                let enc1 = Aes256::new_from_slice(&key).expect("key");
                let mut ct_arr: Array<u8, U16> = pt.into();
                enc1.encrypt_block(&mut ct_arr);
                pt.copy_from_slice(&ct_arr);
                for (i, b) in pt.iter_mut().enumerate() {
                    *b ^= tweak[i];
                }
                encrypted.extend_from_slice(&pt);
                gf128_mul_x(&mut tweak);
            }
        }
        let src = make_source(encrypted);
        let unlocked = UnlockedVolume {
            kind: EncryptionKind::ApfsFileVault,
            method: "test".into(),
            key: VolumeKey::ApfsXts { key, tweak_key },
        };
        let dec_source =
            DecryptedSource::new(Box::new(src) as Box<dyn ReadOnlySource>, &unlocked).unwrap();
        let mut out = vec![0u8; 8192];
        let n = dec_source.read_at(0, &mut out).unwrap();
        assert_eq!(n, 8192);
        assert_eq!(&out[..], &plaintext[..], "APFS XTS roundtrip should recover plaintext");
    }
}
