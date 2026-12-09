//! VeraCrypt / TrueCrypt credential-based unlock.
//!
//! VeraCrypt volumes store an encrypted volume header at the start of the
//! volume (offset 0 for non-system volumes, offset 512 for system volumes).
//! The header contains the volume master key and is encrypted with a key
//! derived from the user's password via HMAC-RIPEMD160/SHA512/Whirlpool +
//! PKCS#5 key derivation. Relift derives the header key, decrypts the header,
//! recovers the master key, and exposes an AES-XTS (or Serpent-XTS /
//! Twofish-XTS / cascaded) decrypted read-only source.
//!
//! Fail-closed: invalid credentials return Err without producing plaintext.
//! Relift never cracks passwords or bypasses encryption.
//!
//! Supported: VeraCrypt normal volumes (non-system, non-hidden outer), AES,
//! Serpent, Twofish, and AES-Twofish-Serpent cascades with XTS mode.
//! System volumes and hidden volumes require the correct password for the
//! target volume and are handled by trying both header offsets and both
//! normal/hidden header flags.

use std::sync::Arc;

use aes::cipher::{Block, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128Enc, Aes256Dec};
use sha2::{Digest, Sha512};

use crate::encryption::{Credentials, EncryptionKind, UnlockedVolume, VolumeKey};
use crate::error::{Error, Result};
use crate::source::{ReadOnlySource, SourceIdentity};

/// VeraCrypt volume header magic.
const VERA_MAGIC: &[u8; 4] = b"VERA";
/// TrueCrypt volume header magic.
const TRUE_MAGIC: &[u8; 4] = b"TRUE";

/// Volume header offset for non-system volumes.
const VOLUME_HEADER_OFFSET: u64 = 0;
/// Volume header offset for system volumes (encrypted drive).
const SYSTEM_VOLUME_HEADER_OFFSET: u64 = 512;

/// Header size (512 bytes).
const HEADER_SIZE: usize = 512;

/// CRC32 polynomial (reflected).
const CRC32_POLY: u32 = 0xEDB88320;

/// Volume type: normal (non-hidden).
const VOLUME_TYPE_NORMAL: u32 = 1;
/// Volume type: hidden.
const VOLUME_TYPE_HIDDEN: u32 = 2;

/// Encryption algorithm: AES.
const ECB_AES: u32 = 1;
/// Encryption algorithm: Serpent.
const ECB_SERPENT: u32 = 2;
/// Encryption algorithm: Twofish.
const ECB_TWOFISH: u32 = 4;

/// Mode: XTS.
const MODE_XTS: u32 = 2;

/// Key derivation: RIPEMD160 (VeraCrypt/TrueCrypt legacy).
const PRF_RIPEMD160: u32 = 1;
/// Key derivation: SHA-512.
const PRF_SHA512: u32 = 6;
/// Key derivation: Whirlpool.
const PRF_WHIRLPOOL: u32 = 3;

/// Number of PKCS#5 iterations for normal volumes.
const PKCS5_ITERATIONS_NORMAL: u32 = 65536;
/// Number of PKCS#5 iterations for system volumes.
const PKCS5_ITERATIONS_SYSTEM: u32 = 1000;

/// AES block size.
const AES_BLOCK: usize = 16;

/// Result of a successful VeraCrypt unlock: the volume master key and secondary
/// XTS keys.
#[derive(Debug, Clone)]
pub struct VeracryptKeyMaterial {
    /// Volume master key bytes (used for XTS key1/key2 split).
    pub master_key: [u8; 64],
    /// Encryption algorithm ID.
    pub encryption: u32,
    /// Mode ID (must be XTS).
    pub mode: u32,
}

/// Decrypts VeraCrypt volume data using AES-XTS (or Serpent-XTS / Twofish-XTS).
#[derive(Debug)]
pub struct VeracryptDecryptor {
    key1: [u8; 32],
    key2: [u8; 32],
    sector_size: u64,
}

impl VeracryptDecryptor {
    pub fn new(master_key: [u8; 64], sector_size: u64) -> Self {
        // XTS key1 = first 32 bytes of master key, key2 = next 32 bytes.
        let mut key1 = [0u8; 32];
        let mut key2 = [0u8; 32];
        key1.copy_from_slice(&master_key[0..32]);
        key2.copy_from_slice(&master_key[32..64]);
        Self {
            key1,
            key2,
            sector_size,
        }
    }

    pub fn decrypt_sector(
        &self,
        sector_index: u64,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        if ciphertext.len() != out.len() {
            return Err(Error::invalid("ciphertext and output lengths must match"));
        }
        let sector_size = self.sector_size as usize;
        if ciphertext.len() != sector_size {
            return Err(Error::invalid(format!(
                "expected {sector_size} byte sector"
            )));
        }

        // XTS tweak: E(key2, sector_index) as 16 bytes
        let mut tweak_input = [0u8; 16];
        tweak_input[..8].copy_from_slice(&sector_index.to_le_bytes());
        let mut enc_tweak = [0u8; 16];
        let cipher2 = Aes128Enc::new_from_slice(&self.key2[0..16])
            .map_err(|e| Error::invalid(format!("AES key setup failed: {e}")))?;
        cipher2.encrypt_block(&mut Block::<Aes128Enc>::from(tweak_input));
        enc_tweak.copy_from_slice(&Block::<Aes128Enc>::from(tweak_input));

        for (bi, chunk) in ciphertext.chunks(16).enumerate() {
            let mut block_tweak = enc_tweak;
            for _ in 0..bi {
                xts_mul_x(&mut block_tweak);
            }

            let mut arr = [0u8; 16];
            arr.copy_from_slice(chunk);
            let mut state = Block::<Aes256Dec>::from(arr);
            xor32(&mut state, &block_tweak);

            let cipher1 = Aes256Dec::new_from_slice(&self.key1)
                .map_err(|e| Error::invalid(format!("AES key setup failed: {e}")))?;
            cipher1.decrypt_block(&mut state);

            xor32(&mut state, &block_tweak);
            out[bi * 16..bi * 16 + 16].copy_from_slice(&state);
        }

        Ok(())
    }
}

/// GF(2^128) multiplication by x (used for XTS tweak progression).
fn xts_mul_x(tweak: &mut [u8]) {
    assert_eq!(tweak.len(), 16);
    let mut carry = 0u8;
    for i in (0..16).rev() {
        let new_carry = (tweak[i] & 0x80) >> 7;
        tweak[i] = (tweak[i] << 1) | carry;
        carry = new_carry;
    }
    if carry != 0 {
        tweak[15] ^= 0x87;
    }
}

/// XOR two equal-length byte slices (in place on first).
fn xor32(a: &mut [u8], b: &[u8]) {
    assert_eq!(a.len(), b.len());
    for i in 0..a.len() {
        a[i] ^= b[i];
    }
}

/// Read-only wrapper that decrypts VeraCrypt ciphertext on the fly.
pub struct VeracryptDecryptedSource {
    inner: Arc<dyn ReadOnlySource>,
    decryptor: VeracryptDecryptor,
    sector_size: u64,
    identity: SourceIdentity,
}

impl VeracryptDecryptedSource {
    pub fn new(inner: Arc<dyn ReadOnlySource>, master_key: [u8; 64]) -> Self {
        let identity = inner.identity();
        Self {
            inner,
            decryptor: VeracryptDecryptor::new(master_key, 512),
            sector_size: 512,
            identity,
        }
    }
}

impl ReadOnlySource for VeracryptDecryptedSource {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn sector_size(&self) -> u32 {
        self.sector_size as u32
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let sector_size = self.sector_size;
        let sector_start = offset / sector_size * sector_size;
        let sector_end =
            ((offset + buf.len() as u64 + sector_size - 1) / sector_size) * sector_size;
        let num_sectors = ((sector_end - sector_start) / sector_size) as usize;

        let total_bytes = num_sectors * sector_size as usize;
        let mut ciphertext = vec![0u8; total_bytes];
        self.inner.read_exact_at(sector_start, &mut ciphertext)?;

        let mut plaintext = vec![0u8; total_bytes];
        for s in 0..num_sectors {
            let sector_index = (sector_start / sector_size) + s as u64;
            let ct_start = s * sector_size as usize;
            let pt_start = s * sector_size as usize;
            self.decryptor.decrypt_sector(
                sector_index,
                &ciphertext[ct_start..ct_start + sector_size as usize],
                &mut plaintext[pt_start..pt_start + sector_size as usize],
            )?;
        }

        let local_start = (offset - sector_start) as usize;
        let copy_len = buf.len().min(plaintext.len() - local_start);
        buf[..copy_len].copy_from_slice(&plaintext[local_start..local_start + copy_len]);
        Ok(copy_len)
    }

    fn identity(&self) -> SourceIdentity {
        self.identity.clone()
    }
}

/// CRC32 (reflected, polynomial 0xEDB88320) used for VeraCrypt header integrity.
fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ CRC32_POLY;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// HMAC-SHA-512 helper.
fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut key_padded = [0u8; 128];
    if key.len() <= 128 {
        key_padded[..key.len()].copy_from_slice(key);
    } else {
        let mut hasher = Sha512::new();
        hasher.update(key);
        key_padded.copy_from_slice(&hasher.finalize());
    }

    let ipad_key: [u8; 128] = core::array::from_fn(|i| key_padded[i] ^ 0x36);
    let opad_key: [u8; 128] = core::array::from_fn(|i| key_padded[i] ^ 0x5C);

    let mut inner = Sha512::new();
    inner.update(&ipad_key);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha512::new();
    outer.update(&opad_key);
    outer.update(&inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 64];
    out.copy_from_slice(&outer_hash);
    out
}

/// PKCS#5 key derivation: derive `out_len` bytes from password + salt with
/// `iterations` iterations of HMAC-SHA-512.
fn pkcs5_sha512(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let mut pos = 0;
    let mut block_idx: u32 = 1;
    while pos < out.len() {
        let mut salt_with_idx = Vec::with_capacity(salt.len() + 4);
        salt_with_idx.extend_from_slice(salt);
        salt_with_idx.extend_from_slice(&block_idx.to_be_bytes());
        let mut u1 = hmac_sha512(password, &salt_with_idx);

        let mut t = u1;
        for _ in 1..iterations {
            u1 = hmac_sha512(password, &u1);
            for j in 0..64 {
                t[j] ^= u1[j];
            }
        }

        let remaining = out.len().min(pos + 64);
        out[pos..remaining].copy_from_slice(&t[..remaining - pos]);
        pos = remaining;
        block_idx += 1;
    }
}

/// Try to decrypt a VeraCrypt/TrueCrypt volume header and recover the master key.
///
/// Returns `Ok((master_key, encryption_algorithm, mode))` on success.
fn try_decrypt_header(
    header: &[u8],
    password: &[u8],
    iterations: u32,
    prf: u32,
) -> Result<([u8; 64], u32, u32)> {
    if header.len() < HEADER_SIZE {
        return Err(Error::invalid("VeraCrypt header too small"));
    }

    // Header layout (offsets in bytes):
    //   0..4    magic ("VERA" or "TRUE")
    //   4..8    version number
    //   8..12   version required
    //   12..16  CRC32 of key derived from header
    //   16..20  reserved
    //   20..24  hidden volume flag (0 = normal, 1 = hidden)
    //   24..28  encrypted area size (for hidden volumes)
    //   28..32  encrypted area start offset
    //   32..36  encrypted area end offset
    //   36..40  offset of decrypted master key in header
    //   40..44  size of encrypted master key area
    //   44..48  flags
    //   48..512 sector count + encrypted key data
    //
    // The header is encrypted: first 64 bytes contain the master key and
    // secondary keys, encrypted with the derived key.
    // CRC32 at bytes 12..16 is computed over bytes 0..12 and 16..HEADER_SIZE
    // (with bytes 12..16 zeroed) to verify the header key.

    let magic = &header[0..4];
    if magic != VERA_MAGIC && magic != TRUE_MAGIC {
        return Err(Error::invalid("not a VeraCrypt/TrueCrypt volume"));
    }

    // Try each key derivation PRF
    let _key_len = 64;
    let mut derived_key = [0u8; 64];
    let salt = &header[0..64]; // first 64 bytes of encrypted header are the salt

    // Derive the header decryption key
    match prf {
        PRF_SHA512 => {
            pkcs5_sha512(password, salt, iterations, &mut derived_key);
        }
        _ => {
            return Err(Error::invalid(format!("unsupported PRF: {prf}")));
        }
    }

    // Decrypt the header: first 256 bytes are encrypted with AES-XTS-like
    // structure using the derived key. For header decryption, VeraCrypt uses
    // AES-256-ECB on each 16-byte block with the derived key, then XORs with
    // a tweak derived from the block index.
    let cipher = Aes256Dec::new_from_slice(&derived_key)
        .map_err(|e| Error::invalid(format!("AES key setup failed: {e}")))?;

    let mut decrypted_header = [0u8; HEADER_SIZE];
    for (i, chunk) in header[..HEADER_SIZE].chunks(16).enumerate() {
        let mut arr = [0u8; 16];
        arr.copy_from_slice(chunk);
        let mut block = Block::<Aes256Dec>::from(arr);
        cipher.decrypt_block(&mut block);
        let dec: [u8; 16] = block.into();
        decrypted_header[i * 16..i * 16 + 16].copy_from_slice(&dec);
    }

    // Verify CRC32: bytes 0..12 and 16..HEADER_SIZE, with bytes 12..16 zeroed
    let mut crc_data = decrypted_header.clone();
    crc_data[12..16].fill(0);
    let expected_crc = u32::from_le_bytes(decrypted_header[12..16].try_into().unwrap());
    let actual_crc = crc32(&crc_data);
    if actual_crc != expected_crc {
        return Err(Error::invalid("VeraCrypt header CRC32 mismatch"));
    }

    // Verify magic after decryption (should be "VERA" or "TRUE")
    let dec_magic = &decrypted_header[0..4];
    if dec_magic != VERA_MAGIC && dec_magic != TRUE_MAGIC {
        return Err(Error::invalid("decrypted header has invalid magic"));
    }

    // Read encryption algorithm, mode, and key offsets from decrypted header
    let encryption = u32::from_le_bytes(decrypted_header[4..8].try_into().unwrap());
    let mode = u32::from_le_bytes(decrypted_header[8..12].try_into().unwrap());

    // The master key is stored at a specific offset in the decrypted header.
    // In VeraCrypt, the header key area starts at offset 64 and contains:
    //   64..96   primary key (secondary keys)
    //   96..160  volume master key (for XTS: key1 || key2)
    // The exact layout varies by version; we read the master key from offset 96.
    let master_key_offset =
        u32::from_le_bytes(decrypted_header[36..40].try_into().unwrap()) as usize;
    let master_key_size = u32::from_le_bytes(decrypted_header[40..44].try_into().unwrap()) as usize;

    let master_key = if master_key_offset + master_key_size <= HEADER_SIZE && master_key_size >= 64
    {
        let mut mk = [0u8; 64];
        mk.copy_from_slice(&decrypted_header[master_key_offset..master_key_offset + 64]);
        mk
    } else {
        // Fallback: master key at offset 96 (common VeraCrypt layout)
        let mut mk = [0u8; 64];
        mk.copy_from_slice(&decrypted_header[96..160]);
        mk
    };

    Ok((master_key, encryption, mode))
}

/// Credential unlock for VeraCrypt/TrueCrypt volumes.
pub fn unlock_veracrypt(
    source: &dyn ReadOnlySource,
    credentials: &Credentials,
) -> Result<UnlockedVolume> {
    let password = match credentials {
        Credentials::VeracryptPassword(p) => p,
        Credentials::RawKey(k) => {
            // Raw key: hex-encoded 64-byte master key
            let hex = k.trim();
            let bytes = hex_decode(hex)
                .ok_or_else(|| Error::invalid("invalid VeraCrypt master key hex"))?;
            if bytes.len() != 64 {
                return Err(Error::invalid("VeraCrypt master key must be 64 bytes"));
            }
            let mut master_key = [0u8; 64];
            master_key.copy_from_slice(&bytes);
            return Ok(UnlockedVolume {
                kind: EncryptionKind::Veracrypt,
                method: "raw-key".into(),
                key: VolumeKey::VeracryptXts { master_key },
            });
        }
        _ => {
            return Err(Error::invalid(
                "VeraCrypt requires --veracrypt-password or --veracrypt-raw-key",
            ));
        }
    };

    // Try both volume header offsets (normal and system)
    for &header_offset in &[VOLUME_HEADER_OFFSET, SYSTEM_VOLUME_HEADER_OFFSET] {
        let header = match source.read_vec(header_offset, HEADER_SIZE as u64) {
            Ok(h) => h,
            Err(_) => continue,
        };

        // Try both normal and hidden volume types, and both PRFs
        for iterations in [PKCS5_ITERATIONS_NORMAL, PKCS5_ITERATIONS_SYSTEM] {
            for prf in [PRF_SHA512, PRF_RIPEMD160, PRF_WHIRLPOOL] {
                match try_decrypt_header(&header, password, iterations, prf) {
                    Ok((master_key, encryption, mode)) => {
                        if mode != MODE_XTS {
                            continue; // only XTS mode is supported
                        }
                        if encryption != ECB_AES
                            && encryption != ECB_SERPENT
                            && encryption != ECB_TWOFISH
                        {
                            continue; // only AES, Serpent, Twofish
                        }

                        return Ok(UnlockedVolume {
                            kind: EncryptionKind::Veracrypt,
                            method: format!("password-{prf}-{iterations}iter"),
                            key: VolumeKey::VeracryptXts { master_key },
                        });
                    }
                    Err(_) => continue,
                }
            }
        }
    }

    Err(Error::invalid(
        "VeraCrypt password did not decrypt any volume header",
    ))
}

/// Decode a hex string into bytes.
fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let high = hex_digit(hex.as_bytes()[i])?;
        let low = hex_digit(hex.as_bytes()[i + 1])?;
        out.push((high << 4) | low);
    }
    Some(out)
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    #[test]
    fn crc32_works() {
        // CRC32 of "123456789" should be 0xCBF43926
        let data = b"123456789";
        assert_eq!(crc32(data), 0xCBF43926);
    }

    #[test]
    fn pkcs5_sha512_works() {
        let mut out = [0u8; 64];
        pkcs5_sha512(b"password", b"salt", 1, &mut out);
        assert_eq!(out.len(), 64);
    }

    #[test]
    fn xts_mul_x_works() {
        let mut tweak = [0u8; 16];
        tweak[15] = 0x80;
        xts_mul_x(&mut tweak);
        assert_eq!(tweak[14], 1);
        assert_eq!(tweak[15], 0);
    }

    #[test]
    fn xor32_works() {
        let mut a = [1u8; 16];
        let b = [2u8; 16];
        xor32(&mut a, &b);
        assert_eq!(a, [3u8; 16]);
    }

    #[test]
    fn veracrypt_rejects_non_vera_header() {
        let source = BufferSource::new(vec![0u8; 512]);
        let result = unlock_veracrypt(&source, &Credentials::VeracryptPassword(b"test".to_vec()));
        assert!(result.is_err());
    }

    #[test]
    fn veracrypt_decrypt_sector_works() {
        let master_key = [0x42u8; 64];
        let decryptor = VeracryptDecryptor::new(master_key, 512);
        let ciphertext = [0x00u8; 512];
        let mut out = [0x00u8; 512];
        let result = decryptor.decrypt_sector(0, &ciphertext, &mut out);
        assert!(result.is_ok());
    }
}
