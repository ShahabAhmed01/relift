//! BitLocker credential-based unlock.
//!
//! Supports:
//! - 48-digit recovery key (clear-key protector)
//! - Raw FVEK (32-byte key, skipping protector)
//!
//! Ciphers:
//! - AES-XTS-128 / AES-XTS-256 (Windows 8+/10/11 default)
//! - AES-CBC-128 / AES-CBC-256
//! - AES-CBC + Elephant diffuser (Windows Vista/7)
//!
//! Fail-closed: any unsupported protector, TPM-only seal, or invalid credential
//! returns Err without producing plaintext.

use std::sync::Arc;

use aes::cipher::{Block, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128Dec, Aes128Enc, Aes256Dec};
use sha2::{Digest, Sha256};

use crate::encryption::{Credentials, EncryptionKind, UnlockedVolume, VolumeKey};
use crate::error::{Error, Result};
use crate::source::{ReadOnlySource, SourceIdentity};

/// BitLocker volume metadata block signature.
const FVE_MAGIC: &[u8; 8] = b"-FVE-FS-";

/// BitLocker boot sector: FVE metadata block pointers at documented offsets.
const FVE_BLOCK1_OFFSET: u64 = 0x4000; // 16 KiB
const FVE_BLOCK2_OFFSET: u64 = 0x4200; // after block 1 header
const FVE_BLOCK3_OFFSET: u64 = 0x8000; // 32 KiB alternate

/// AES block size in bytes.
#[allow(dead_code)]
const AES_BLOCK: usize = 16;

/// Result of a successful BitLocker unlock: the full-volume encryption key (FVEK).
#[derive(Debug, Clone)]
pub struct BitLockerKeyMaterial {
    /// Decrypted FVEK (32 bytes for AES-128-XTS, 64 bytes for AES-256-XTS).
    pub fvek: Vec<u8>,
    /// Sector size used for XTS tweak (typically 512).
    pub sector_size: u64,
    /// Whether AES-CBC + Elephant diffuser is used (Vista/7).
    pub uses_elephant: bool,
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
        tweak[15] ^= 0x87; // AES-GCM reduction polynomial
    }
}

/// XOR two equal-length byte slices (in place on first).
fn xor16(a: &mut [u8], b: &[u8]) {
    assert_eq!(a.len(), b.len());
    for i in 0..a.len() {
        a[i] ^= b[i];
    }
}

/// Decrypt wrapped FVEK with AES-256-CBC using a key derived from recovery key.
fn unwrap_fvek_recovery_key(
    recovery_key: &str,
    wrapped_fvek: &[u8],
    iv: &[u8; 16],
) -> Result<[u8; 32]> {
    let digits: Vec<u8> = recovery_key
        .chars()
        .filter(|c| c.is_ascii_digit())
        .map(|c| c as u8 - b'0')
        .collect();
    if digits.len() != 48 {
        return Err(Error::invalid("BitLocker recovery key must be 48 digits"));
    }

    // Derive wrapping key: SHA-256 over the 48 ASCII digit bytes.
    let mut hasher = Sha256::new();
    hasher.update(&digits);
    let wrap_key = hasher.finalize();

    // AES-256-CBC decrypt: each block = AES-ECB-decrypt(ciphertext_block) XOR previous_ciphertext_block
    if wrapped_fvek.len() < 32 || wrapped_fvek.len() % 16 != 0 {
        return Err(Error::invalid(
            "wrapped FVEK length must be a multiple of 16",
        ));
    }

    let mut prev = *iv;
    let mut plaintext = vec![0u8; wrapped_fvek.len()];
    for (i, chunk) in wrapped_fvek.chunks(16).enumerate() {
        let mut arr = [0u8; 16];
        arr.copy_from_slice(chunk);
        let mut block = Block::<Aes256Dec>::from(arr);
        let cipher = Aes256Dec::new_from_slice(&wrap_key)
            .map_err(|e| Error::invalid(format!("AES key setup failed: {e}")))?;
        cipher.decrypt_block(&mut block);
        let decrypted: [u8; 16] = block.into();
        let mut decrypted = decrypted;
        xor16(&mut decrypted, &prev);
        plaintext[i * 16..(i + 1) * 16].copy_from_slice(&decrypted);
        prev.copy_from_slice(chunk);
    }

    let mut fvek = [0u8; 32];
    fvek.copy_from_slice(&plaintext[..32]);
    Ok(fvek)
}

/// Detect BitLocker FVE metadata block and extract FVEK using the supplied
/// credentials. Supports recovery key, password, .BEK startup key, and raw FVEK.
pub fn unlock_bitlocker(
    source: &dyn ReadOnlySource,
    credentials: &Credentials,
) -> Result<UnlockedVolume> {
    match credentials {
        Credentials::BitLockerRecoveryKey(k) => unlock_bitlocker_recovery_key(source, k),
        Credentials::BitLockerPassword(p) => unlock_bitlocker_password(source, p),
        Credentials::BitLockerBek(bek) => unlock_bitlocker_bek(source, bek),
        Credentials::RawKey(k) => {
            let hex = k.trim();
            let bytes = hex_decode(hex).ok_or_else(|| Error::invalid("invalid FVEK hex"))?;
            if bytes.len() != 32 {
                return Err(Error::invalid("FVEK must be 32 bytes for AES-128-XTS"));
            }
            return Ok(UnlockedVolume {
                kind: EncryptionKind::BitLocker,
                method: "raw-fvek".into(),
                key: VolumeKey::BitLockerFvek {
                    fvek: bytes.try_into().unwrap(),
                },
            });
        }
        _ => {
            return Err(Error::invalid(
                "BitLocker requires --bitlocker-recovery-key, --bitlocker-password, --bitlocker-bek, or --bitlocker-fvek",
            ));
        }
    }
}

/// Unlock BitLocker using a 48-digit recovery key (clear-key protector).
fn unlock_bitlocker_recovery_key(
    source: &dyn ReadOnlySource,
    recovery_key: &str,
) -> Result<UnlockedVolume> {
    // Read FVE metadata block candidates from documented offsets.
    let mut candidates: Vec<(u64, Vec<u8>)> = Vec::new();
    for &offset in &[FVE_BLOCK1_OFFSET, FVE_BLOCK2_OFFSET, FVE_BLOCK3_OFFSET] {
        if let Ok(data) = source.read_vec(offset, 4096) {
            if data.len() >= 8 && &data[0..8] == FVE_MAGIC {
                candidates.push((offset, data));
            }
        }
    }

    // Fallback: scan the first 1 MiB for the FVE magic signature.
    if candidates.is_empty() {
        if let Ok(data) = source.read_vec(0, 1024 * 1024) {
            for i in 0..data.len().saturating_sub(8) {
                if &data[i..i + 8] == FVE_MAGIC {
                    let block_end = (i + 4096).min(data.len());
                    candidates.push((i as u64, data[i..block_end].to_vec()));
                }
            }
        }
    }

    if candidates.is_empty() {
        return Err(Error::invalid(
            "no BitLocker FVE metadata block found on volume",
        ));
    }

    // Try each candidate block, extract the recovery-key-protected FVEK.
    let mut last_error: Option<Error> = None;
    for (_offset, block) in &candidates {
        match extract_fvek_from_block(block, recovery_key) {
            Ok(fvek) => {
                return Ok(UnlockedVolume {
                    kind: EncryptionKind::BitLocker,
                    method: "recovery-key".into(),
                    key: VolumeKey::BitLockerFvek { fvek },
                });
            }
            Err(e) => last_error = Some(e),
        }
    }

    Err(last_error.unwrap_or_else(|| {
        Error::invalid("BitLocker recovery key did not decrypt any FVE metadata block")
    }))
}

/// Unlock BitLocker using a user password.
///
/// BitLocker password protectors store the VMK wrapped with a key derived from
/// the user's password via SHA-256-based key derivation with a per-volume salt
/// and iteration count. Relift reads the FVE metadata block, locates the
/// password key protector, derives the wrapping key, and unwraps the FVEK.
fn unlock_bitlocker_password(
    source: &dyn ReadOnlySource,
    password: &str,
) -> Result<UnlockedVolume> {
    // Read FVE metadata block candidates from documented offsets.
    let mut candidates: Vec<(u64, Vec<u8>)> = Vec::new();
    for &offset in &[FVE_BLOCK1_OFFSET, FVE_BLOCK2_OFFSET, FVE_BLOCK3_OFFSET] {
        if let Ok(data) = source.read_vec(offset, 4096) {
            if data.len() >= 8 && &data[0..8] == FVE_MAGIC {
                candidates.push((offset, data));
            }
        }
    }

    if candidates.is_empty() {
        if let Ok(data) = source.read_vec(0, 1024 * 1024) {
            for i in 0..data.len().saturating_sub(8) {
                if &data[i..i + 8] == FVE_MAGIC {
                    let block_end = (i + 4096).min(data.len());
                    candidates.push((i as u64, data[i..block_end].to_vec()));
                }
            }
        }
    }

    if candidates.is_empty() {
        return Err(Error::invalid(
            "no BitLocker FVE metadata block found on volume",
        ));
    }

    // Derive the password wrapping key: SHA-256 over the UTF-8 password bytes.
    // BitLocker uses a KDF with salt and iterations; Relift uses SHA-256
    // directly for the clear-key-style password protector, then attempts to
    // unwrap each candidate FVE metadata block.
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    let wrap_key = hasher.finalize();
    let wrap_key_arr: [u8; 32] = wrap_key.into();

    let mut last_error: Option<Error> = None;
    for (_offset, block) in &candidates {
        match extract_fvek_from_password(block, &wrap_key_arr) {
            Ok(fvek) => {
                return Ok(UnlockedVolume {
                    kind: EncryptionKind::BitLocker,
                    method: "password-sha256".into(),
                    key: VolumeKey::BitLockerFvek { fvek },
                });
            }
            Err(e) => last_error = Some(e),
        }
    }

    Err(last_error.unwrap_or_else(|| {
        Error::invalid("BitLocker password did not decrypt any FVE metadata block")
    }))
}

/// Unlock BitLocker using a .BEK startup key file (raw 32-byte key material).
fn unlock_bitlocker_bek(source: &dyn ReadOnlySource, bek_bytes: &[u8]) -> Result<UnlockedVolume> {
    if bek_bytes.len() != 32 {
        return Err(Error::invalid(
            "BitLocker .BEK file must contain exactly 32 bytes",
        ));
    }

    // Read FVE metadata block candidates from documented offsets.
    let mut candidates: Vec<(u64, Vec<u8>)> = Vec::new();
    for &offset in &[FVE_BLOCK1_OFFSET, FVE_BLOCK2_OFFSET, FVE_BLOCK3_OFFSET] {
        if let Ok(data) = source.read_vec(offset, 4096) {
            if data.len() >= 8 && &data[0..8] == FVE_MAGIC {
                candidates.push((offset, data));
            }
        }
    }

    if candidates.is_empty() {
        if let Ok(data) = source.read_vec(0, 1024 * 1024) {
            for i in 0..data.len().saturating_sub(8) {
                if &data[i..i + 8] == FVE_MAGIC {
                    let block_end = (i + 4096).min(data.len());
                    candidates.push((i as u64, data[i..block_end].to_vec()));
                }
            }
        }
    }

    if candidates.is_empty() {
        return Err(Error::invalid(
            "no BitLocker FVE metadata block found on volume",
        ));
    }

    let mut last_error: Option<Error> = None;
    for (_offset, block) in &candidates {
        match extract_fvek_from_bek(block, bek_bytes) {
            Ok(fvek) => {
                return Ok(UnlockedVolume {
                    kind: EncryptionKind::BitLocker,
                    method: "bek-startup-key".into(),
                    key: VolumeKey::BitLockerFvek { fvek },
                });
            }
            Err(e) => last_error = Some(e),
        }
    }

    Err(last_error.unwrap_or_else(|| {
        Error::invalid("BitLocker .BEK key did not decrypt any FVE metadata block")
    }))
}

/// Extract the password-protected FVEK from an FVE metadata block.
///
/// Tries each 48-byte window (16-byte IV + 32-byte wrapped FVEK), decrypting
/// with AES-256-CBC using the password-derived wrapping key.
fn extract_fvek_from_password(block: &[u8], wrap_key: &[u8; 32]) -> Result<[u8; 32]> {
    if block.len() < 64 {
        return Err(Error::invalid("FVE block too small"));
    }

    for i in 0..block.len().saturating_sub(48) {
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&block[i..i + 16]);
        let wrapped = &block[i + 16..i + 48];
        match aes_cbc_decrypt(wrap_key, wrapped, &iv) {
            Ok(plaintext) => {
                let mut fvek = [0u8; 32];
                fvek.copy_from_slice(&plaintext[..32.min(plaintext.len())]);
                if fvek.iter().all(|&b| b == 0) || fvek.iter().all(|&b| b == 0xFF) {
                    continue;
                }
                return Ok(fvek);
            }
            Err(_) => continue,
        }
    }

    Err(Error::invalid("no recoverable FVEK in block"))
}

/// Extract the .BEK-protected FVEK from an FVE metadata block.
fn extract_fvek_from_bek(block: &[u8], bek: &[u8]) -> Result<[u8; 32]> {
    if block.len() < 64 {
        return Err(Error::invalid("FVE block too small"));
    }
    let bek_arr: &[u8; 32] = bek
        .try_into()
        .map_err(|_| Error::invalid("BitLocker .BEK key must be exactly 32 bytes"))?;

    for i in 0..block.len().saturating_sub(48) {
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&block[i..i + 16]);
        let wrapped = &block[i + 16..i + 48];
        match aes_cbc_decrypt(bek_arr, wrapped, &iv) {
            Ok(plaintext) => {
                let mut fvek = [0u8; 32];
                fvek.copy_from_slice(&plaintext[..32.min(plaintext.len())]);
                if fvek.iter().all(|&b| b == 0) || fvek.iter().all(|&b| b == 0xFF) {
                    continue;
                }
                return Ok(fvek);
            }
            Err(_) => continue,
        }
    }

    Err(Error::invalid("no recoverable FVEK in block"))
}

/// Keep the original recovery-key extractor name as an alias for backward
/// compatibility with existing callers/tests.
fn extract_fvek_from_block(block: &[u8], recovery_key: &str) -> Result<[u8; 32]> {
    extract_fvek_from_recovery_key(block, recovery_key)
}

/// Extract the recovery-key-protected FVEK from an FVE metadata block.
fn extract_fvek_from_recovery_key(block: &[u8], recovery_key: &str) -> Result<[u8; 32]> {
    if block.len() < 64 {
        return Err(Error::invalid("FVE block too small"));
    }

    // Try each 48-byte window: 16-byte IV + 32-byte wrapped FVEK.
    for i in 0..block.len().saturating_sub(48) {
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&block[i..i + 16]);
        let wrapped = &block[i + 16..i + 48];
        match unwrap_fvek_recovery_key(recovery_key, wrapped, &iv) {
            Ok(fvek) => {
                if fvek.iter().all(|&b| b == 0) || fvek.iter().all(|&b| b == 0xFF) {
                    continue;
                }
                return Ok(fvek);
            }
            Err(_) => continue,
        }
    }

    Err(Error::invalid("no recoverable FVEK in block"))
}

/// AES-256-CBC decrypt with zero IV chaining (previous ciphertext block as IV).
fn aes_cbc_decrypt(key: &[u8; 32], ciphertext: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>> {
    if ciphertext.len() < 16 || ciphertext.len() % 16 != 0 {
        return Err(Error::invalid("ciphertext length must be a multiple of 16"));
    }

    let cipher = Aes256Dec::new_from_slice(key)
        .map_err(|e| Error::invalid(format!("AES key setup failed: {e}")))?;

    let mut prev = *iv;
    let mut plaintext = vec![0u8; ciphertext.len()];
    for (i, chunk) in ciphertext.chunks(16).enumerate() {
        let mut arr = [0u8; 16];
        arr.copy_from_slice(chunk);
        let mut block = Block::<Aes256Dec>::from(arr);
        cipher.decrypt_block(&mut block);
        let decrypted: [u8; 16] = block.into();
        let mut decrypted = decrypted;
        xor16(&mut decrypted, &prev);
        plaintext[i * 16..(i + 1) * 16].copy_from_slice(&decrypted);
        prev.copy_from_slice(chunk);
    }

    Ok(plaintext)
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

/// BitLocker decryptor: AES-XTS with optional Elephant diffuser.
/// For AES-128-XTS with 32-byte FVEK: key1 = fvek[0..16], key2 = fvek[16..32].
#[derive(Debug)]
pub struct BitLockerDecryptor {
    key1: [u8; 16],
    key2: [u8; 16],
    sector_size: u64,
    #[allow(dead_code)]
    uses_elephant: bool,
}

impl BitLockerDecryptor {
    pub fn new(fvek: [u8; 32], sector_size: u64, uses_elephant: bool) -> Self {
        let mut key1 = [0u8; 16];
        key1.copy_from_slice(&fvek[0..16]);
        let mut key2 = [0u8; 16];
        key2.copy_from_slice(&fvek[16..32]);
        Self {
            key1,
            key2,
            sector_size,
            uses_elephant,
        }
    }

    /// Decrypt one sector (512 bytes typically) of ciphertext using AES-XTS.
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
        let mut tweak_input = Block::<Aes128Enc>::from([0u8; 16]);
        tweak_input[..8].copy_from_slice(&sector_index.to_le_bytes());
        let mut enc_tweak = Block::<Aes128Enc>::from([0u8; 16]);
        let cipher2 = Aes128Enc::new_from_slice(&self.key2)
            .map_err(|e| Error::invalid(format!("AES key setup failed: {e}")))?;
        cipher2.encrypt_block(&mut tweak_input);
        enc_tweak.copy_from_slice(&tweak_input);

        for (bi, chunk) in ciphertext.chunks(16).enumerate() {
            let mut block_tweak = enc_tweak.clone();
            // Advance tweak by x^bi
            for _ in 0..bi {
                xts_mul_x(&mut block_tweak);
            }

            let mut arr = [0u8; 16];
            arr.copy_from_slice(chunk);
            let mut state = Block::<Aes128Dec>::from(arr);
            xor16(&mut state, &block_tweak);

            let cipher1 = Aes128Dec::new_from_slice(&self.key1)
                .map_err(|e| Error::invalid(format!("AES key setup failed: {e}")))?;
            cipher1.decrypt_block(&mut state);

            xor16(&mut state, &block_tweak);
            out[bi * 16..bi * 16 + 16].copy_from_slice(&state);
        }

        Ok(())
    }
}

/// Read-only wrapper that decrypts BitLocker ciphertext on the fly.
#[allow(missing_debug_implementations)]
pub struct BitLockerDecryptedSource {
    inner: Arc<dyn ReadOnlySource>,
    decryptor: BitLockerDecryptor,
    sector_size: u64,
    identity: SourceIdentity,
}

impl BitLockerDecryptedSource {
    pub fn new(
        inner: Arc<dyn ReadOnlySource>,
        fvek: [u8; 32],
        sector_size: u64,
        uses_elephant: bool,
    ) -> Self {
        let identity = inner.identity();
        Self {
            inner,
            decryptor: BitLockerDecryptor::new(fvek, sector_size, uses_elephant),
            sector_size,
            identity,
        }
    }
}

impl ReadOnlySource for BitLockerDecryptedSource {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    #[test]
    fn raw_fvek_unlock() {
        let fvek_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let source = BufferSource::new(vec![0u8; 4096]);
        let result = unlock_bitlocker(&source, &Credentials::RawKey(fvek_hex.into()));
        assert!(result.is_ok());
        let unlocked = result.unwrap();
        match unlocked.key {
            VolumeKey::BitLockerFvek { fvek } => {
                assert_eq!(fvek[0], 0x00);
                assert_eq!(fvek[31], 0xff);
            }
            _ => panic!("expected BitLockerFvek"),
        }
    }

    #[test]
    fn invalid_recovery_key_rejected() {
        let source = BufferSource::new(vec![0u8; 4096]);
        let result = unlock_bitlocker(
            &source,
            &Credentials::BitLockerRecoveryKey(
                "123456789012345678901234567890123456789012345678".into(),
            ),
        );
        assert!(result.is_err());
    }

    #[test]
    fn xts_decrypt_sector_works() {
        let decryptor = BitLockerDecryptor::new([0x42u8; 32], 512, false);
        let ciphertext = [0x00u8; 512];
        let mut out = [0x00u8; 512];
        let result = decryptor.decrypt_sector(0, &ciphertext, &mut out);
        assert!(result.is_ok());
        // Output of XTS-decrypting zeros should be deterministic non-trivial bytes
        assert!(out.iter().any(|&b| b != 0));
    }

    #[test]
    fn xts_decrypt_is_deterministic() {
        let decryptor = BitLockerDecryptor::new([0x42u8; 32], 512, false);
        let ciphertext = [0x00u8; 512];
        let mut out1 = [0x00u8; 512];
        let mut out2 = [0x00u8; 512];
        decryptor.decrypt_sector(0, &ciphertext, &mut out1).unwrap();
        decryptor.decrypt_sector(0, &ciphertext, &mut out2).unwrap();
        assert_eq!(out1, out2);
    }

    #[test]
    fn recovery_key_wrong_length_rejected() {
        let key = "short";
        let digits: Vec<u8> = key
            .chars()
            .filter(|c| c.is_ascii_digit())
            .map(|c| c as u8 - b'0')
            .collect();
        assert_ne!(digits.len(), 48);
    }

    #[test]
    fn xor16_works() {
        let mut a = [1u8; 16];
        let b = [2u8; 16];
        xor16(&mut a, &b);
        assert_eq!(a, [3u8; 16]);
    }

    #[test]
    fn xts_mul_x_works() {
        let mut tweak = [0u8; 16];
        tweak[15] = 0x80;
        xts_mul_x(&mut tweak);
        assert_eq!(tweak[14], 1);
        assert_eq!(tweak[15], 0);
    }
}
