//! Encrypted-volume detection and the read-only decrypted-source boundary.
//!
//! Credential-based BitLocker, LUKS and FileVault unlock is **not currently
//! supported**. The previous experimental key derivation did not validate the
//! formats' key metadata and therefore could accept arbitrary credentials. The
//! public [`unlock`] entry point now fails closed until independent, OS-produced
//! known-answer fixtures establish real interoperability.
//!
//! Relift never cracks passwords, bypasses encryption, or modifies the source.

use crate::error::{Error, Result};
use crate::source::{ReadOnlySource, SourceIdentity};
use aes::Aes256;
use cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use hybrid_array::Array;
use typenum::U16;

// =========================================================================
// Public API
// =========================================================================

/// Kinds of encrypted volumes Relift can detect.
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

/// Key material and metadata for constructing a [`DecryptedSource`].
///
/// Relift's public [`unlock`] path is fail-closed; this type is only populated
/// when a caller already has validated key material from another source.
#[derive(Debug, Clone)]
pub struct UnlockedVolume {
    pub kind: EncryptionKind,
    /// Human-readable description of how the key material was obtained.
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
        if buf.is_empty() || offset >= self.logical_size {
            return Ok(0);
        }
        let requested = buf
            .len()
            .min((self.logical_size - offset).min(usize::MAX as u64) as usize);
        // Read complete encrypted blocks covering the requested logical range.
        let first_block = offset / self.block_size;
        let last_block = (offset + requested as u64 - 1) / self.block_size;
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
        if start >= decrypted.len() {
            return Ok(0);
        }
        let copy_len = requested.min(decrypted.len() - start);
        buf[..copy_len].copy_from_slice(&decrypted[start..start + copy_len]);
        Ok(copy_len)
    }

    fn identity(&self) -> SourceIdentity {
        // Sessions must remain bound to the underlying evidence, its host
        // storage, and its sampled content fingerprint. A decrypted view does
        // not justify discarding raw-device identity or destination checks.
        self.inner_identity.clone()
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

/// Encrypted-volume credential unlock is disabled until it can be validated
/// against independent, OS-produced media and wrong-credential fixtures.
pub fn unlock(
    kind: EncryptionKind,
    _source: &dyn ReadOnlySource,
    _credentials: &Credentials,
) -> Result<UnlockedVolume> {
    Err(Error::not_implemented(format!(
        "{kind} credential unlock is not supported; convert or unlock a copy with a validated external tool first"
    )))
}

/// Detect whether the source at `offset` starts with an encrypted-volume
/// magic, returning the kind and a note.
pub fn detect(source: &dyn ReadOnlySource, volume_offset: u64) -> Option<(EncryptionKind, String)> {
    let head = source.read_vec(volume_offset, 64).ok()?;
    if head.get(3..11) == Some(b"-FVE-FS-") {
        return Some((
            EncryptionKind::BitLocker,
            "BitLocker-encrypted volume".into(),
        ));
    }
    if head.len() >= 8 && &head[0..6] == b"LUKS\xba\xbe" {
        // LUKS stores the header version in network (big-endian) byte order.
        let ver = u16::from_be_bytes([head[6], head[7]]);
        if matches!(ver, 1 | 2) {
            return Some((
                if ver == 2 {
                    EncryptionKind::Luks2
                } else {
                    EncryptionKind::Luks1
                },
                format!("LUKS{ver} encrypted volume"),
            ));
        }
    }
    // APSB/APXP/NXSB identify APFS structures, not FileVault encryption. Do
    // not refuse an unencrypted APFS scan based on magic bytes alone.
    None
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
        head[3..11].copy_from_slice(b"-FVE-FS-");
        let src = make_source(head);
        let detected = detect(&src, 0).unwrap();
        assert_eq!(detected.0, EncryptionKind::BitLocker);
    }

    #[test]
    fn luks_detection() {
        let mut head = vec![0u8; 64];
        head[0..6].copy_from_slice(b"LUKS\xba\xbe");
        head[6..8].copy_from_slice(&2u16.to_be_bytes());
        let src = make_source(head);
        let detected = detect(&src, 0).unwrap();
        assert_eq!(detected.0, EncryptionKind::Luks2);
    }

    #[test]
    fn apfs_magic_alone_is_not_encryption_evidence() {
        let mut head = vec![0u8; 64];
        head[0..4].copy_from_slice(b"APSB");
        let src = make_source(head);
        assert!(detect(&src, 0).is_none());
    }

    #[test]
    fn public_unlock_fails_closed() {
        let source = make_source(vec![0u8; 64]);
        for kind in [
            EncryptionKind::BitLocker,
            EncryptionKind::Luks1,
            EncryptionKind::Luks2,
            EncryptionKind::ApfsFileVault,
        ] {
            let error = unlock(kind, &source, &Credentials::RawKey("00".into())).unwrap_err();
            assert!(matches!(error, Error::NotImplemented(_)));
        }
    }

    #[test]
    fn decrypted_source_preserves_identity_and_bounds_short_reads() {
        let source = make_source(vec![0x5A; 100]);
        let expected_identity = source.identity();
        let unlocked = UnlockedVolume {
            kind: EncryptionKind::BitLocker,
            method: "test".into(),
            key: VolumeKey::BitLockerFvek { fvek: [0x42; 32] },
        };
        let decrypted =
            DecryptedSource::new(Box::new(source) as Box<dyn ReadOnlySource>, &unlocked).unwrap();
        assert_eq!(
            decrypted.identity().fingerprint,
            expected_identity.fingerprint
        );
        assert_eq!(
            decrypted.identity().storage_id,
            expected_identity.storage_id
        );
        let mut output = [0u8; 512];
        let read = decrypted.read_at(0, &mut output).unwrap();
        assert_eq!(read, 100);
        assert_eq!(decrypted.read_at(100, &mut output).unwrap(), 0);
        assert_eq!(decrypted.read_at(101, &mut output).unwrap(), 0);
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
        assert_eq!(
            &out[..],
            &plaintext[..],
            "roundtrip should recover plaintext"
        );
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
        assert_eq!(
            &out[..],
            &plaintext[..],
            "XTS roundtrip should recover plaintext"
        );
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
        assert_eq!(
            &out[..],
            &plaintext[..],
            "APFS XTS roundtrip should recover plaintext"
        );
    }
}
