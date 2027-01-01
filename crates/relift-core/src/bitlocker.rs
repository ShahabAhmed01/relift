//! BitLocker (BDE) credential-based unlock and read-only decryption.
//!
//! This module implements BitLocker volume unlocking with credential-based
//! key material verification. Supported protectors:
//!
//! - Clear key (raw 32-byte VMK)
//! - Startup key / .BEK file (32-byte external key)
//! - User password (SHA-256(SHA-256(UTF-16LE)) + stretch KDF)
//! - Recovery password (48-digit recovery key + stretch KDF)
//!
//! Supported encryption methods:
//! - AES-128-CBC (0x8002)
//! - AES-256-CBC (0x8003)
//! - AES-128-CBC-with-diffuser (0x8000)
//! - AES-256-CBC-with-diffuser (0x8001)
//! - AES-128-XTS (0x8004)
//! - AES-256-XTS (0x8005)
//!
//! AES-CCM is used for metadata key wrapping (VMK and FVEK entries) with
//! full tag verification. Wrong credentials and tampered ciphertext/tag
//! fail closed: no plaintext is ever emitted on verification failure.
//!
//! All on-disk layouts follow libbde / `bde_metadata.h` / `bde_volume.h`.
//! The implementation is read-only: it never modifies the source.

use std::fmt;

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::source::{ReadOnlySource, SourceIdentity};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const BDE_SIG: &[u8; 8] = b"-FVE-FS-";

/// BitLocker metadata block header size (v1 and v2 are both 64 bytes).
const METADATA_BLOCK_HEADER_SIZE: usize = 64;

/// BitLocker metadata header size (v1, 48 bytes).
const METADATA_HEADER_SIZE: usize = 48;

/// Metadata entry fixed header size (8 bytes).
const METADATA_ENTRY_HEADER_SIZE: usize = 8;

/// AES-CCM encrypted key header size (nonce[12] + tag[16]).
const AES_CCM_ENCRYPTED_KEY_HEADER_SIZE: usize = 28;

/// VMK entry header size (identifier[16] + modification_time[8] +
/// unknown1[2] + protection_type[2]).
const VMK_HEADER_SIZE: usize = 28;

/// Stretch key header size (encryption_method[4] + salt[16]).
const STRETCH_KEY_HEADER_SIZE: usize = 20;

/// Key entry header size (encryption_method[4]).
///
/// Documents the BitLocker metadata layout; the parser reads the field
/// inline, so the constant is reference-only.
#[allow(dead_code)]
const KEY_ENTRY_HEADER_SIZE: usize = 4;

/// Maximum stretch KDF iteration count (0x000FFFFF = 1,048,575).
const MAX_STRETCH_ITERATIONS: u64 = 0x000_FFFFF;

/// Encryption method constants (from libbde_definitions.h).
pub(crate) const METHOD_NONE: u16 = 0x0000;
pub(crate) const METHOD_AES_128_CBC_DIFFUSER: u16 = 0x8000;
pub(crate) const METHOD_AES_256_CBC_DIFFUSER: u16 = 0x8001;
pub(crate) const METHOD_AES_128_CBC: u16 = 0x8002;
pub(crate) const METHOD_AES_256_CBC: u16 = 0x8003;
pub(crate) const METHOD_AES_128_XTS: u16 = 0x8004;
pub(crate) const METHOD_AES_256_XTS: u16 = 0x8005;

/// Key protection type constants.
pub(crate) const PROT_CLEAR_KEY: u16 = 0x0000;
pub(crate) const PROT_STARTUP_KEY: u16 = 0x0200;
pub(crate) const PROT_RECOVERY_PASSWORD: u16 = 0x0800;
pub(crate) const PROT_PASSWORD: u16 = 0x2000;

/// Metadata entry type constants.
///
/// The `STARTUP_KEY` and `VOLUME_HEADER_BLOCK` entries document the BitLocker
/// metadata layout; Relift's unlock path consumes VMK/FVEK entries and reads
/// the others' types inline, so these two are reference-only.
pub(crate) const ENTRY_TYPE_VOLUME_MASTER_KEY: u16 = 0x0002;
pub(crate) const ENTRY_TYPE_FULL_VOLUME_ENCRYPTION_KEY: u16 = 0x0003;
#[allow(dead_code)]
pub(crate) const ENTRY_TYPE_STARTUP_KEY: u16 = 0x0006;
#[allow(dead_code)]
pub(crate) const ENTRY_TYPE_VOLUME_HEADER_BLOCK: u16 = 0x000F;

/// Metadata value type constants.
///
/// `KEY`, `EXTERNAL_KEY`, and `OFFSET_AND_SIZE` document value types the
/// unlock path does not consume; they are reference-only.
#[allow(dead_code)]
pub(crate) const VALUE_TYPE_KEY: u16 = 0x0001;
pub(crate) const VALUE_TYPE_STRETCH_KEY: u16 = 0x0003;
pub(crate) const VALUE_TYPE_AES_CCM_ENCRYPTED_KEY: u16 = 0x0005;
pub(crate) const VALUE_TYPE_VOLUME_MASTER_KEY: u16 = 0x0008;
#[allow(dead_code)]
pub(crate) const VALUE_TYPE_EXTERNAL_KEY: u16 = 0x0009;
#[allow(dead_code)]
pub(crate) const VALUE_TYPE_OFFSET_AND_SIZE: u16 = 0x000F;

// ---------------------------------------------------------------------------
// AES-CCM (RFC 3610) implementation over AES-256
// ---------------------------------------------------------------------------

/// CCM parameters: Q=3 (3-byte length field), nonce length = 12,
/// tag length = 16, no AAD. The individual lengths are folded into
/// `CCM_FLAGS`/`build_b0`/`build_ctr`; these document them for readers.
#[allow(dead_code)]
const CCM_Q: usize = 3;
#[allow(dead_code)]
const CCM_NONCE_LEN: usize = 12;
#[allow(dead_code)]
const CCM_TAG_LEN: usize = 16;

/// CCM flags byte: OpenSSL-compatible format per RFC 3610 / libbde.
///   block[0] = (Q-1) | ((t-1)/2 << 3) | (A << 6)
///   Q-1 = 2 (3-byte length field), t = 16 (16-byte tag → t'=7), A = 0
///   = 2 | (7 << 3) | 0 = 0x3A
const CCM_FLAGS: u8 = 0x3A;

/// AES-CCM encryption/decryption context using AES-256.
struct AesCcm {
    cipher: aes::Aes256,
}

impl AesCcm {
    fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: aes::Aes256::new_from_slice(key).expect("AES-256 key is valid"),
        }
    }

    /// Encrypt a single 16-byte block with AES-ECB.
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut generic = cipher::generic_array::GenericArray::from(*block);
        self.cipher.encrypt_block(&mut generic);
        block.copy_from_slice(&generic);
    }

    /// XOR `dst` with `src` (both same length).
    fn xor(dst: &mut [u8], src: &[u8]) {
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
    }

    /// Build the B0 first block for CBC-MAC:
    ///   B0 = flags || nonce[12] || length[3]  (big-endian length)
    fn build_b0(nonce: &[u8; 12], length: u32) -> [u8; 16] {
        let mut b0 = [0u8; 16];
        b0[0] = CCM_FLAGS;
        b0[1..13].copy_from_slice(nonce);
        b0[13] = ((length >> 16) & 0xFF) as u8;
        b0[14] = ((length >> 8) & 0xFF) as u8;
        b0[15] = (length & 0xFF) as u8;
        b0
    }

    /// Build a counter block CTR_i:
    ///   byte 0 = 0x00, bytes 1-12 = nonce, bytes 13-15 = counter (big-endian)
    fn build_ctr(nonce: &[u8; 12], counter: u32) -> [u8; 16] {
        let mut ctr = [0u8; 16];
        ctr[1..13].copy_from_slice(nonce);
        ctr[13] = ((counter >> 16) & 0xFF) as u8;
        ctr[14] = ((counter >> 8) & 0xFF) as u8;
        ctr[15] = (counter & 0xFF) as u8;
        ctr
    }

    /// Compute CBC-MAC over `data` (must be a multiple of 16 bytes).
    fn cbc_mac(&self, b0: &[u8; 16], data: &[u8]) -> [u8; 16] {
        assert_eq!(data.len() % 16, 0, "CBC-MAC data must be block-aligned");
        let mut mac = *b0;
        self.encrypt_block(&mut mac);
        for chunk in data.chunks_exact(16) {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            Self::xor(&mut block, &mac);
            self.encrypt_block(&mut block);
            mac = block;
        }
        mac
    }

    /// AES-256-CCM encrypt: returns (ciphertext, tag).
    ///
    /// Standard RFC 3610 CCM with 12-byte nonce, 16-byte tag, no AAD. The
    /// production unlock path is decrypt-only (Relift never writes to
    /// evidence); this counterpart exists for round-trip tests of the CCM
    /// implementation.
    #[allow(dead_code)]
    fn encrypt(&self, nonce: &[u8; 12], plaintext: &[u8]) -> Result<(Vec<u8>, [u8; 16])> {
        let len = plaintext.len() as u32;
        let b0 = Self::build_b0(nonce, len);

        // --- CBC-MAC ---
        let padded_len = plaintext.len().div_ceil(16) * 16;
        let mut padded = vec![0u8; padded_len];
        padded[..plaintext.len()].copy_from_slice(plaintext);
        let mac = self.cbc_mac(&b0, &padded);

        // --- CTR mode ---
        // CTR_0 encrypts the tag.
        let mut ctr0 = Self::build_ctr(nonce, 1);
        self.encrypt_block(&mut ctr0);
        let mut tag = mac;
        Self::xor(&mut tag, &ctr0);

        // Encrypt plaintext with CTR_1, CTR_2, ...
        let mut ciphertext = vec![0u8; plaintext.len()];
        let mut counter: u32 = 1;
        let mut out_offset = 0;
        for chunk in plaintext.chunks_exact(16) {
            counter += 1;
            let mut ctr = Self::build_ctr(nonce, counter);
            self.encrypt_block(&mut ctr);
            for (i, b) in chunk.iter().enumerate() {
                ciphertext[out_offset + i] = b ^ ctr[i];
            }
            out_offset += chunk.len();
        }
        // Handle partial final block.
        let full_blocks = plaintext.len() / 16;
        let remainder = plaintext.len() % 16;
        if remainder > 0 {
            counter += 1;
            let mut ctr = Self::build_ctr(nonce, counter);
            self.encrypt_block(&mut ctr);
            for j in 0..remainder {
                ciphertext[full_blocks * 16 + j] = plaintext[full_blocks * 16 + j] ^ ctr[j];
            }
        }

        Ok((ciphertext, tag))
    }

    /// AES-256-CCM decrypt: verifies tag and returns plaintext.
    ///
    /// Fails closed on tag mismatch.
    fn decrypt(&self, nonce: &[u8; 12], ciphertext: &[u8], tag: &[u8; 16]) -> Result<Vec<u8>> {
        let len = ciphertext.len() as u32;
        let b0 = Self::build_b0(nonce, len);

        // --- CTR mode decrypt ---
        let mut plaintext = vec![0u8; ciphertext.len()];
        let mut counter: u32 = 1;
        let mut out_offset = 0;
        for chunk in ciphertext.chunks_exact(16) {
            counter += 1;
            let mut ctr = Self::build_ctr(nonce, counter);
            self.encrypt_block(&mut ctr);
            for (i, b) in chunk.iter().enumerate() {
                plaintext[out_offset + i] = b ^ ctr[i];
            }
            out_offset += chunk.len();
        }
        let full_blocks = ciphertext.len() / 16;
        let remainder = ciphertext.len() % 16;
        if remainder > 0 {
            counter += 1;
            let mut ctr = Self::build_ctr(nonce, counter);
            self.encrypt_block(&mut ctr);
            for j in 0..remainder {
                plaintext[full_blocks * 16 + j] = ciphertext[full_blocks * 16 + j] ^ ctr[j];
            }
        }

        // --- Tag verification ---
        let padded_len = plaintext.len().div_ceil(16) * 16;
        let mut padded = vec![0u8; padded_len];
        padded[..plaintext.len()].copy_from_slice(&plaintext);
        let mac = self.cbc_mac(&b0, &padded);

        let mut ctr0 = Self::build_ctr(nonce, 1);
        self.encrypt_block(&mut ctr0);
        let mut expected_tag = mac;
        Self::xor(&mut expected_tag, &ctr0);

        if !constant_time_eq(tag, &expected_tag) {
            return Err(Error::Corrupt(
                "BitLocker AES-CCM tag verification failed; credential or metadata is tampered"
                    .into(),
            ));
        }

        Ok(plaintext)
    }
}

/// Constant-time equality check.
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

// ---------------------------------------------------------------------------
// Hash helpers
// ---------------------------------------------------------------------------

/// SHA-256 digest (32 bytes).
fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// BitLocker password hash: SHA-256(SHA-256(UTF-16LE(password))).
///
/// The UTF-16LE encoding has no BOM. This matches libbde which skips the
/// generated BOM bytes.
fn password_hash(password: &[u8]) -> [u8; 32] {
    let utf16le: Vec<u8> = password.iter().flat_map(|b| [*b, 0u8]).collect();
    let first = sha256(&utf16le);
    sha256(&first)
}

/// BitLocker recovery key validation and hash.
///
/// A recovery password is 48 digits in 8 groups of 6, dash-separated.
/// Each group must be divisible by 11 and the quotient must fit in u16.
/// The quotients are concatenated as u16 LE (16 bytes) and SHA-256'd.
fn recovery_password_hash(recovery_password: &str) -> Result<[u8; 32]> {
    let groups: Vec<&str> = recovery_password.split('-').collect();
    if groups.len() != 8 {
        return Err(Error::invalid(
            "BitLocker recovery key must have 8 groups separated by dashes",
        ));
    }
    let mut binary = [0u8; 16];
    for (i, group) in groups.iter().enumerate() {
        if group.len() != 6 {
            return Err(Error::invalid(format!(
                "BitLocker recovery group {} must be 6 digits",
                i + 1
            )));
        }
        let value: u64 = group
            .parse::<u64>()
            .map_err(|_| Error::invalid("BitLocker recovery key contains non-digit characters"))?;
        if value % 11 != 0 {
            return Err(Error::invalid(format!(
                "BitLocker recovery group {} is not divisible by 11",
                i + 1
            )));
        }
        let quotient = value / 11;
        if quotient > 0xFFFF {
            return Err(Error::invalid(format!(
                "BitLocker recovery group {} quotient exceeds u16 range",
                i + 1
            )));
        }
        binary[i * 2] = (quotient & 0xFF) as u8;
        binary[i * 2 + 1] = ((quotient >> 8) & 0xFF) as u8;
    }
    Ok(sha256(&binary))
}

/// BitLocker stretch KDF (per AGENTS.md).
///
/// struct = last[32] || initial[32] || salt[16] || iteration_count u64 LE
/// loop 0..0x000FFFFF: last = SHA-256(struct)
/// final: key = SHA-256(struct)
fn stretch_key(initial_hash: &[u8; 32], salt: &[u8; 16]) -> [u8; 32] {
    let mut last = [0u8; 32];
    let mut iteration_count: u64 = 0;
    let mut struct_buf = [0u8; 88];

    while iteration_count < MAX_STRETCH_ITERATIONS {
        struct_buf[0..32].copy_from_slice(&last);
        struct_buf[32..64].copy_from_slice(initial_hash);
        struct_buf[64..80].copy_from_slice(salt);
        struct_buf[80..88].copy_from_slice(&iteration_count.to_le_bytes());
        last = sha256(&struct_buf);
        iteration_count += 1;
    }

    // Final iteration with iteration_count == MAX_STRETCH_ITERATIONS
    struct_buf[0..32].copy_from_slice(&last);
    struct_buf[32..64].copy_from_slice(initial_hash);
    struct_buf[64..80].copy_from_slice(salt);
    struct_buf[80..88].copy_from_slice(&iteration_count.to_le_bytes());
    sha256(&struct_buf)
}

// ---------------------------------------------------------------------------
// Metadata parsing
// ---------------------------------------------------------------------------

/// Parsed metadata entry.
#[derive(Debug, Clone)]
struct MetadataEntry {
    entry_type: u16,
    value_type: u16,
    value_data: Vec<u8>,
}

/// Parse metadata entries from a byte slice.
///
/// Entries have an 8-byte header: size u16 LE, type u16 LE,
/// value_type u16 LE, version u16 LE. An all-zero 8-byte header terminates
/// the list. `8 <= size <= remaining` is required for each entry.
fn parse_metadata_entries(data: &[u8]) -> Result<Vec<MetadataEntry>> {
    let mut entries = Vec::new();
    let mut offset = 0;
    while offset + METADATA_ENTRY_HEADER_SIZE <= data.len() {
        let size = u16::from_le_bytes([data[offset], data[offset + 1]]) as usize;
        let entry_type = u16::from_le_bytes([data[offset + 2], data[offset + 3]]);
        let value_type = u16::from_le_bytes([data[offset + 4], data[offset + 5]]);
        // version at offset+6 is ignored

        if size == 0 {
            // All-zero header terminates the entry list
            break;
        }

        if size < METADATA_ENTRY_HEADER_SIZE || offset + size > data.len() {
            return Err(Error::Corrupt(
                "BitLocker metadata entry size is out of bounds".into(),
            ));
        }

        let value_data = data[offset + METADATA_ENTRY_HEADER_SIZE..offset + size].to_vec();
        entries.push(MetadataEntry {
            entry_type,
            value_type,
            value_data,
        });
        offset += size;
    }
    Ok(entries)
}

/// Find a VMK entry and return (protection_type, nested entries).
fn find_vmk_entry(entries: &[MetadataEntry]) -> Result<(u16, Vec<MetadataEntry>)> {
    for entry in entries {
        if entry.entry_type == ENTRY_TYPE_VOLUME_MASTER_KEY
            && entry.value_type == VALUE_TYPE_VOLUME_MASTER_KEY
        {
            if entry.value_data.len() < VMK_HEADER_SIZE {
                return Err(Error::Corrupt(
                    "BitLocker VMK entry value data is truncated".into(),
                ));
            }
            let protection_type = u16::from_le_bytes([entry.value_data[26], entry.value_data[27]]);
            let nested = parse_metadata_entries(&entry.value_data[VMK_HEADER_SIZE..])?;
            return Ok((protection_type, nested));
        }
    }
    Err(Error::InvalidSource(
        "BitLocker metadata has no volume master key entry".into(),
    ))
}

/// Find an AES-CCM encrypted key value in a list of nested entries.
fn find_aes_ccm_encrypted_key(entries: &[MetadataEntry]) -> Result<([u8; 12], [u8; 16], Vec<u8>)> {
    for entry in entries {
        if entry.value_type == VALUE_TYPE_AES_CCM_ENCRYPTED_KEY {
            if entry.value_data.len() < AES_CCM_ENCRYPTED_KEY_HEADER_SIZE {
                return Err(Error::Corrupt(
                    "BitLocker AES-CCM encrypted key value is truncated".into(),
                ));
            }
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&entry.value_data[0..12]);
            let mut tag = [0u8; 16];
            tag.copy_from_slice(&entry.value_data[12..28]);
            let ciphertext = entry.value_data[28..].to_vec();
            return Ok((nonce, tag, ciphertext));
        }
    }
    Err(Error::InvalidSource(
        "BitLocker metadata has no AES-CCM encrypted key".into(),
    ))
}

/// Find a stretch key entry (encryption_method u32 LE + salt[16] + data).
fn find_stretch_key_entry(entries: &[MetadataEntry]) -> Result<[u8; 16]> {
    for entry in entries {
        if entry.value_type == VALUE_TYPE_STRETCH_KEY {
            if entry.value_data.len() < STRETCH_KEY_HEADER_SIZE {
                return Err(Error::Corrupt(
                    "BitLocker stretch key entry value data is truncated".into(),
                ));
            }
            let mut salt = [0u8; 16];
            salt.copy_from_slice(&entry.value_data[4..20]);
            return Ok(salt);
        }
    }
    Err(Error::InvalidSource(
        "BitLocker metadata has no stretch key entry".into(),
    ))
}

/// Find the FVEK AES-CCM encrypted key entry.
fn find_fvek_entry(entries: &[MetadataEntry]) -> Result<([u8; 12], [u8; 16], Vec<u8>)> {
    for entry in entries {
        if entry.entry_type == ENTRY_TYPE_FULL_VOLUME_ENCRYPTION_KEY
            && entry.value_type == VALUE_TYPE_AES_CCM_ENCRYPTED_KEY
        {
            if entry.value_data.len() < AES_CCM_ENCRYPTED_KEY_HEADER_SIZE {
                return Err(Error::Corrupt(
                    "BitLocker FVEK entry value data is truncated".into(),
                ));
            }
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&entry.value_data[0..12]);
            let mut tag = [0u8; 16];
            tag.copy_from_slice(&entry.value_data[12..28]);
            let ciphertext = entry.value_data[28..].to_vec();
            return Ok((nonce, tag, ciphertext));
        }
    }
    // Also accept entry type 0x000b as FVEK (libbde parses it but discards)
    for entry in entries {
        if entry.entry_type == 0x000B && entry.value_type == VALUE_TYPE_AES_CCM_ENCRYPTED_KEY {
            if entry.value_data.len() < AES_CCM_ENCRYPTED_KEY_HEADER_SIZE {
                return Err(Error::Corrupt(
                    "BitLocker FVEK entry value data is truncated".into(),
                ));
            }
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&entry.value_data[0..12]);
            let mut tag = [0u8; 16];
            tag.copy_from_slice(&entry.value_data[12..28]);
            let ciphertext = entry.value_data[28..].to_vec();
            return Ok((nonce, tag, ciphertext));
        }
    }
    Err(Error::InvalidSource(
        "BitLocker metadata has no full volume encryption key entry".into(),
    ))
}

// ---------------------------------------------------------------------------
// AES cipher helper (supports AES-128 and AES-256)
// ---------------------------------------------------------------------------

/// AES cipher that supports both 128- and 256-bit keys.
///
/// Fields are boxed to keep the enum size small.
#[allow(clippy::large_enum_variant)]
enum AesCipher {
    Aes128(Box<aes::Aes128>),
    Aes256(Box<aes::Aes256>),
}

impl AesCipher {
    fn new(key: &[u8]) -> Result<Self> {
        match key.len() {
            16 => Ok(Self::Aes128(Box::new(
                aes::Aes128::new_from_slice(key)
                    .map_err(|_| Error::invalid("invalid AES-128 key"))?,
            ))),
            32 => Ok(Self::Aes256(Box::new(
                aes::Aes256::new_from_slice(key)
                    .map_err(|_| Error::invalid("invalid AES-256 key"))?,
            ))),
            other => Err(Error::unsupported(format!(
                "AES key length {other} is not supported"
            ))),
        }
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut generic = cipher::generic_array::GenericArray::from(*block);
        match self {
            Self::Aes128(c) => c.encrypt_block(&mut generic),
            Self::Aes256(c) => c.encrypt_block(&mut generic),
        }
        block.copy_from_slice(&generic);
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        let mut generic = cipher::generic_array::GenericArray::from(*block);
        match self {
            Self::Aes128(c) => c.decrypt_block(&mut generic),
            Self::Aes256(c) => c.decrypt_block(&mut generic),
        }
        block.copy_from_slice(&generic);
    }
}

// ---------------------------------------------------------------------------
// BitLocker key material
// ---------------------------------------------------------------------------

/// The decrypted BitLocker FVEK key material, zeroized on drop.
#[derive(Clone)]
pub struct BitLockerKeyMaterial {
    pub encryption_method: u16,
    /// FVEK key bytes. Length depends on method:
    ///   AES-128-CBC: 16
    ///   AES-256-CBC: 32
    ///   AES-128-XTS: 32 (data\[16\] || tweak\[16\])
    ///   AES-256-XTS: 64 (data\[32\] || tweak\[32\])
    pub key: Zeroizing<Vec<u8>>,
    /// Tweak key for diffuser methods (AES-CBC+diffuser). 32 bytes when present.
    pub tweak_key: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for BitLockerKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitLockerKeyMaterial")
            .field(
                "encryption_method",
                &format_args!("0x{:04x}", self.encryption_method),
            )
            .field("key_len", &self.key.len())
            .field("tweak_key", &self.tweak_key.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

// ---------------------------------------------------------------------------
// BitLocker decrypted source
// ---------------------------------------------------------------------------

/// Read-only source that decrypts BitLocker sectors on the fly.
pub struct BitLockerDecryptedSource {
    inner: Box<dyn ReadOnlySource>,
    key_material: BitLockerKeyMaterial,
    sector_size: u64,
    volume_size: u64,
    volume_offset: u64,
    _key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for BitLockerDecryptedSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitLockerDecryptedSource")
            .field("key_material", &self.key_material)
            .field("sector_size", &self.sector_size)
            .field("volume_size", &self.volume_size)
            .field("volume_offset", &format_args!("0x{:x}", self.volume_offset))
            .finish()
    }
}

impl BitLockerDecryptedSource {
    /// Wrap an encrypted BitLocker source with verified key material.
    pub fn new(
        inner: Box<dyn ReadOnlySource>,
        key_material: BitLockerKeyMaterial,
        volume_offset: u64,
        volume_size: u64,
    ) -> Result<Self> {
        let sector_size = u64::from(inner.sector_size());
        if sector_size == 0 || sector_size > 65536 || (sector_size & (sector_size - 1)) != 0 {
            return Err(Error::Unsupported(format!(
                "BitLocker sector size {} is not supported",
                sector_size
            )));
        }

        // Validate key material length against encryption method.
        let expected_key_len = match key_material.encryption_method {
            METHOD_AES_128_CBC => 16,
            METHOD_AES_256_CBC => 32,
            METHOD_AES_128_XTS => 32,
            METHOD_AES_256_XTS => 64,
            METHOD_AES_128_CBC_DIFFUSER => 32,
            METHOD_AES_256_CBC_DIFFUSER => 32,
            other => {
                return Err(Error::Unsupported(format!(
                    "BitLocker encryption method 0x{:04x} is not supported",
                    other
                )))
            }
        };
        if key_material.key.len() != expected_key_len {
            return Err(Error::Corrupt(format!(
                "BitLocker key length {} does not match encryption method 0x{:04x} (expected {})",
                key_material.key.len(),
                key_material.encryption_method,
                expected_key_len
            )));
        }

        Ok(Self {
            inner,
            key_material: key_material.clone(),
            sector_size,
            volume_size,
            volume_offset,
            _key: key_material.key.clone(),
        })
    }

    /// Decrypt a single sector in place.
    fn decrypt_sector(&self, sector_index: u64, buf: &mut [u8]) -> Result<()> {
        match self.key_material.encryption_method {
            METHOD_AES_128_CBC | METHOD_AES_256_CBC => self.decrypt_cbc(sector_index, buf),
            METHOD_AES_128_XTS | METHOD_AES_256_XTS => self.decrypt_xts(sector_index, buf),
            METHOD_AES_128_CBC_DIFFUSER | METHOD_AES_256_CBC_DIFFUSER => {
                self.decrypt_cbc_diffuser(sector_index, buf)
            }
            METHOD_NONE => Ok(()),
            other => Err(Error::Unsupported(format!(
                "BitLocker encryption method 0x{:04x} is not supported",
                other
            ))),
        }
    }

    /// AES-CBC sector decryption.
    ///
    /// IV = AES-ECB-Encrypt(FVEK, block_key as LE u64 in zero-padded 16-byte block).
    /// block_key = physical_offset (byte offset) for CBC.
    fn decrypt_cbc(&self, sector_index: u64, buf: &mut [u8]) -> Result<()> {
        let block_key = sector_index * self.sector_size;
        let iv = self.cbc_iv(block_key)?;
        let cipher = AesCipher::new(&self.key_material.key)?;

        let mut prev = iv;
        for chunk in buf.chunks_exact_mut(16) {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            cipher.decrypt_block(&mut block);
            for (i, b) in block.iter_mut().enumerate() {
                *b ^= prev[i];
            }
            // Save the ciphertext block (before XOR) for the next iteration's IV.
            let mut ct_block = [0u8; 16];
            ct_block.copy_from_slice(chunk);
            chunk.copy_from_slice(&block);
            prev = ct_block;
        }
        Ok(())
    }

    fn cbc_iv(&self, block_key: u64) -> Result<[u8; 16]> {
        let mut block = [0u8; 16];
        block[0..8].copy_from_slice(&block_key.to_le_bytes());
        let cipher = AesCipher::new(&self.key_material.key)?;
        cipher.encrypt_block(&mut block);
        Ok(block)
    }

    /// AES-XTS sector decryption.
    ///
    /// IV = 16-byte block with block_key as LE u64.
    /// block_key = physical_offset / bytes_per_sector for XTS.
    fn decrypt_xts(&self, sector_index: u64, buf: &mut [u8]) -> Result<()> {
        let key_len = self.key_material.key.len();
        let (data_key_bytes, tweak_key_bytes) = match key_len {
            32 => (&self.key_material.key[..16], &self.key_material.key[16..32]),
            64 => (&self.key_material.key[..32], &self.key_material.key[32..64]),
            _ => return Err(Error::invalid("invalid XTS key length")),
        };

        let data_cipher = AesCipher::new(data_key_bytes)?;
        let tweak_cipher = AesCipher::new(tweak_key_bytes)?;

        let block_key = sector_index;
        let mut tweak_block = [0u8; 16];
        tweak_block[0..8].copy_from_slice(&block_key.to_le_bytes());
        tweak_cipher.encrypt_block(&mut tweak_block);

        // XTS: for each 16-byte block:
        //   1. XOR ciphertext with tweak
        //   2. Decrypt with data key (AES-ECB)
        //   3. XOR with tweak again
        //   4. Multiply tweak by x in GF(2^128)
        let mut current_tweak = tweak_block;
        for chunk in buf.chunks_exact_mut(16) {
            for (i, b) in chunk.iter_mut().enumerate() {
                *b ^= current_tweak[i];
            }
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            data_cipher.decrypt_block(&mut block);
            for (i, _b) in block.iter().enumerate().take(16) {
                chunk[i] = block[i] ^ current_tweak[i];
            }
            xts_mul_x(&mut current_tweak);
        }
        Ok(())
    }

    /// AES-CBC-with-diffuser sector decryption.
    ///
    /// BitLocker CBC-with-diffuser (methods 0x8000/0x8001) replaces ciphertext
    /// chaining with position-derived IVs:
    ///
    ///   IV_0   = AES-ECB-Encrypt(tweak_key, sector_index || zeros)
    ///   pt_i   = AES-Decrypt(data_key, ct_i) XOR IV_i
    ///   IV_{i+1} = AES-ECB-Encrypt(tweak_key, block_byte_offset_i || zeros)
    ///
    /// where block_byte_offset_i = sector_index * sector_size + i * 16.
    ///
    /// This provides diffusion and random-access decryption: each block's IV is
    /// derived from its absolute byte offset within the volume, so no block
    /// depends on the ciphertext of any previous block. The separate tweak_key
    /// (parsed from the FVEK metadata) is used for IV computation; the data key
    /// is used for block decryption.
    fn decrypt_cbc_diffuser(&self, sector_index: u64, buf: &mut [u8]) -> Result<()> {
        let tweak_key = self
            .key_material
            .tweak_key
            .as_deref()
            .ok_or_else(|| Error::invalid("BitLocker CBC+diffuser missing tweak key"))?;
        let key_len = match self.key_material.encryption_method {
            METHOD_AES_128_CBC_DIFFUSER => 16,
            METHOD_AES_256_CBC_DIFFUSER => 32,
            _ => return Err(Error::invalid("invalid CBC+diffuser encryption method")),
        };
        let data_key = &self.key_material.key[..key_len];
        let tweak_key = &tweak_key[..key_len];

        let data_cipher = AesCipher::new(data_key)?;
        let tweak_cipher = AesCipher::new(tweak_key)?;

        // Initial IV = E(tweak_key, sector_index || zeros).
        let mut iv = [0u8; 16];
        iv[0..8].copy_from_slice(&sector_index.to_le_bytes());
        tweak_cipher.encrypt_block(&mut iv);

        let sector_byte_offset = sector_index * self.sector_size;
        for (i, chunk) in buf.chunks_exact_mut(16).enumerate() {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            data_cipher.decrypt_block(&mut block);
            for (j, b) in block.iter_mut().enumerate() {
                *b ^= iv[j];
            }
            chunk.copy_from_slice(&block);

            // Diffuser: next IV = E(tweak_key, block_byte_offset || zeros).
            let block_byte_offset = sector_byte_offset + i as u64 * 16;
            iv = [0u8; 16];
            iv[0..8].copy_from_slice(&block_byte_offset.to_le_bytes());
            tweak_cipher.encrypt_block(&mut iv);
        }

        Ok(())
    }
}

impl ReadOnlySource for BitLockerDecryptedSource {
    fn len(&self) -> u64 {
        self.volume_size
    }

    fn sector_size(&self) -> u32 {
        self.sector_size as u32
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() || offset >= self.volume_size {
            return Ok(0);
        }
        let wanted = buf.len().min((self.volume_size - offset) as usize);
        let sector_size = self.sector_size as usize;
        let first_sector = offset / sector_size as u64;
        let last_sector = (offset + wanted as u64 - 1) / sector_size as u64;
        let aligned_start = first_sector * sector_size as u64;
        let sector_count = (last_sector - first_sector + 1) as usize;
        let aligned_len = sector_count
            .checked_mul(sector_size)
            .ok_or_else(|| Error::corrupt("BitLocker decrypted read length overflow"))?;

        // Map decrypted-volume offset to physical image offset.
        let physical_start = self
            .volume_offset
            .checked_add(aligned_start)
            .ok_or_else(|| Error::corrupt("BitLocker read offset overflow"))?;

        let mut ciphertext = vec![0u8; aligned_len];
        self.inner.read_exact_at(physical_start, &mut ciphertext)?;

        // Decrypt each sector.
        for index in 0..sector_count {
            let start = index * sector_size;
            let sector_index = first_sector + index as u64;
            self.decrypt_sector(sector_index, &mut ciphertext[start..start + sector_size])?;
        }

        let skip = (offset - aligned_start) as usize;
        let take = wanted.min(aligned_len - skip);
        buf[..take].copy_from_slice(&ciphertext[skip..skip + take]);
        Ok(take)
    }

    fn identity(&self) -> SourceIdentity {
        let mut identity = self.inner.identity();
        // Keep the original path so destination-safety checks and session IDs
        // reference the real evidence file, not the virtual decrypted path.
        identity.size = self.volume_size;
        identity.fingerprint = format!("{}+bitlocker-decrypted", identity.fingerprint);
        identity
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

// ---------------------------------------------------------------------------
// BitLocker unlock
// ---------------------------------------------------------------------------

/// Unlock a BitLocker volume at `volume_offset` inside `source` using the
/// supplied credentials.
///
/// Returns the verified key material and metadata. Wrong credentials and
/// tampered metadata fail closed: no key material is returned.
pub fn unlock_bitlocker(
    source: &dyn ReadOnlySource,
    volume_offset: u64,
    credentials: &crate::encryption::Credentials,
) -> Result<BitLockerUnlockResult> {
    // Read the metadata block header (64 bytes at volume_offset).
    let block_header = source.read_vec(volume_offset, METADATA_BLOCK_HEADER_SIZE as u64)?;

    // Validate signature.
    if &block_header[0..8] != BDE_SIG {
        return Err(Error::InvalidSource(
            "BitLocker metadata block signature is invalid".into(),
        ));
    }

    let block_version = u16::from_le_bytes([block_header[10], block_header[11]]);

    // Read offsets from block header.
    let _first_metadata_offset = u64::from_le_bytes([
        block_header[32],
        block_header[33],
        block_header[34],
        block_header[35],
        block_header[36],
        block_header[37],
        block_header[38],
        block_header[39],
    ]);
    let volume_header_offset = u64::from_le_bytes([
        block_header[56],
        block_header[57],
        block_header[58],
        block_header[59],
        block_header[60],
        block_header[61],
        block_header[62],
        block_header[63],
    ]);

    let _encrypted_volume_size = match block_version {
        2 => Some(u64::from_le_bytes([
            block_header[16],
            block_header[17],
            block_header[18],
            block_header[19],
            block_header[20],
            block_header[21],
            block_header[22],
            block_header[23],
        ])),
        _ => None,
    };

    // Read metadata header (48 bytes at block_offset + 64).
    let metadata_header_offset = volume_offset + METADATA_BLOCK_HEADER_SIZE as u64;
    let metadata_header = source.read_vec(metadata_header_offset, METADATA_HEADER_SIZE as u64)?;

    let metadata_size = u32::from_le_bytes([
        metadata_header[0],
        metadata_header[1],
        metadata_header[2],
        metadata_header[3],
    ]) as usize;
    let encryption_method = u16::from_le_bytes([metadata_header[36], metadata_header[37]]);

    // Read metadata entries.
    let entries_offset = metadata_header_offset + METADATA_HEADER_SIZE as u64;
    let entries_data = source.read_vec(
        entries_offset,
        metadata_size as u64 - METADATA_HEADER_SIZE as u64,
    )?;
    let entries = parse_metadata_entries(&entries_data)?;

    // Find VMK entry.
    let (protection_type, vmk_nested) = find_vmk_entry(&entries)?;

    // Derive AES-CCM key for VMK unwrapping based on credential type.
    let vmk_aes_ccm_key: [u8; 32] = match protection_type {
        PROT_CLEAR_KEY => match credentials {
            crate::encryption::Credentials::BitLockerBek(k) => {
                if k.len() != 32 {
                    return Err(Error::invalid("BitLocker clear key must be 32 bytes"));
                }
                let mut key = [0u8; 32];
                key.copy_from_slice(k);
                key
            }
            _ => {
                return Err(Error::invalid(
                    "BitLocker clear key requires a .BEK startup key credential",
                ))
            }
        },
        PROT_PASSWORD => match credentials {
            crate::encryption::Credentials::BitLockerPassword(password) => {
                let pw_hash = password_hash(password.as_bytes());
                let salt = find_stretch_key_entry(&vmk_nested)?;
                stretch_key(&pw_hash, &salt)
            }
            _ => {
                return Err(Error::invalid(
                    "BitLocker password protector requires a password credential",
                ))
            }
        },
        PROT_RECOVERY_PASSWORD => match credentials {
            crate::encryption::Credentials::BitLockerRecoveryKey(recovery_password) => {
                let rec_hash = recovery_password_hash(recovery_password)?;
                let salt = find_stretch_key_entry(&vmk_nested)?;
                stretch_key(&rec_hash, &salt)
            }
            _ => {
                return Err(Error::invalid(
                    "BitLocker recovery password requires a recovery key credential",
                ))
            }
        },
        PROT_STARTUP_KEY => match credentials {
            crate::encryption::Credentials::BitLockerBek(key_bytes) => {
                if key_bytes.len() != 32 {
                    return Err(Error::invalid("BitLocker .BEK key must be 32 bytes"));
                }
                let mut key = [0u8; 32];
                key.copy_from_slice(key_bytes);
                key
            }
            _ => {
                return Err(Error::invalid(
                    "BitLocker startup key requires a .BEK credential file",
                ))
            }
        },
        other => {
            return Err(Error::Unsupported(format!(
                "BitLocker protection type 0x{:04x} is not supported",
                other
            )));
        }
    };

    // Decrypt VMK via AES-CCM.
    let (vmk_nonce, vmk_tag, vmk_ciphertext) = find_aes_ccm_encrypted_key(&vmk_nested)?;
    let ccm = AesCcm::new(&vmk_aes_ccm_key);
    let vmk_plaintext = ccm.decrypt(&vmk_nonce, &vmk_ciphertext, &vmk_tag)?;

    // Validate VMK plaintext: data_size u16 at 0, version u16 at 4 == 1, VMK at +12.
    if vmk_plaintext.len() < 44 {
        return Err(Error::Corrupt(
            "BitLocker VMK plaintext is truncated".into(),
        ));
    }
    let vmk_version = u16::from_le_bytes([vmk_plaintext[4], vmk_plaintext[5]]);
    if vmk_version != 1 {
        return Err(Error::Corrupt(format!(
            "BitLocker VMK plaintext version {} is not supported",
            vmk_version
        )));
    }
    let mut vmk = [0u8; 32];
    vmk.copy_from_slice(&vmk_plaintext[12..44]);

    // Decrypt FVEK via AES-CCM using VMK as key.
    let (fvek_nonce, fvek_tag, fvek_ciphertext) = find_fvek_entry(&entries)?;
    let ccm = AesCcm::new(&vmk);
    let fvek_plaintext = ccm.decrypt(&fvek_nonce, &fvek_ciphertext, &fvek_tag)?;

    // Parse FVEK plaintext based on encryption method.
    if fvek_plaintext.len() < 12 {
        return Err(Error::Corrupt(
            "BitLocker FVEK plaintext is truncated".into(),
        ));
    }
    let fvek_data_size = u16::from_le_bytes([fvek_plaintext[0], fvek_plaintext[1]]);
    let fvek_version = u16::from_le_bytes([fvek_plaintext[4], fvek_plaintext[5]]);
    if fvek_version != 1 {
        return Err(Error::Corrupt(format!(
            "BitLocker FVEK plaintext version {} is not supported",
            fvek_version
        )));
    }

    let key_material = match encryption_method {
        METHOD_AES_128_CBC => {
            if fvek_data_size != 0x1C {
                return Err(Error::Corrupt(format!(
                    "BitLocker AES-128-CBC FVEK data size 0x{:x} is not supported",
                    fvek_data_size
                )));
            }
            if fvek_plaintext.len() < 12 + 16 {
                return Err(Error::Corrupt(
                    "BitLocker AES-128-CBC FVEK plaintext is truncated".into(),
                ));
            }
            let mut key = vec![0u8; 16];
            key.copy_from_slice(&fvek_plaintext[12..28]);
            BitLockerKeyMaterial {
                encryption_method: METHOD_AES_128_CBC,
                key: Zeroizing::new(key),
                tweak_key: None,
            }
        }
        METHOD_AES_256_CBC => {
            if fvek_data_size != 0x2C {
                return Err(Error::Corrupt(format!(
                    "BitLocker AES-256-CBC FVEK data size 0x{:x} is not supported",
                    fvek_data_size
                )));
            }
            if fvek_plaintext.len() < 12 + 32 {
                return Err(Error::Corrupt(
                    "BitLocker AES-256-CBC FVEK plaintext is truncated".into(),
                ));
            }
            let mut key = vec![0u8; 32];
            key.copy_from_slice(&fvek_plaintext[12..44]);
            BitLockerKeyMaterial {
                encryption_method: METHOD_AES_256_CBC,
                key: Zeroizing::new(key),
                tweak_key: None,
            }
        }
        METHOD_AES_128_XTS => {
            if fvek_data_size != 0x2C {
                return Err(Error::Corrupt(format!(
                    "BitLocker AES-128-XTS FVEK data size 0x{:x} is not supported",
                    fvek_data_size
                )));
            }
            if fvek_plaintext.len() < 12 + 32 {
                return Err(Error::Corrupt(
                    "BitLocker AES-128-XTS FVEK plaintext is truncated".into(),
                ));
            }
            let mut key = vec![0u8; 32];
            key.copy_from_slice(&fvek_plaintext[12..44]);
            BitLockerKeyMaterial {
                encryption_method: METHOD_AES_128_XTS,
                key: Zeroizing::new(key),
                tweak_key: None,
            }
        }
        METHOD_AES_256_XTS => {
            if fvek_data_size != 0x4C {
                return Err(Error::Corrupt(format!(
                    "BitLocker AES-256-XTS FVEK data size 0x{:x} is not supported",
                    fvek_data_size
                )));
            }
            if fvek_plaintext.len() < 12 + 64 {
                return Err(Error::Corrupt(
                    "BitLocker AES-256-XTS FVEK plaintext is truncated".into(),
                ));
            }
            let mut key = vec![0u8; 64];
            key.copy_from_slice(&fvek_plaintext[12..76]);
            BitLockerKeyMaterial {
                encryption_method: METHOD_AES_256_XTS,
                key: Zeroizing::new(key),
                tweak_key: None,
            }
        }
        METHOD_AES_128_CBC_DIFFUSER | METHOD_AES_256_CBC_DIFFUSER => {
            if fvek_data_size != 0x4C {
                return Err(Error::Corrupt(format!(
                    "BitLocker CBC+diffuser FVEK data size 0x{:x} is not supported",
                    fvek_data_size
                )));
            }
            if fvek_plaintext.len() < 12 + 76 {
                return Err(Error::Corrupt(
                    "BitLocker CBC+diffuser FVEK plaintext is truncated".into(),
                ));
            }
            let mut key = vec![0u8; 32];
            key.copy_from_slice(&fvek_plaintext[12..44]);
            let mut tweak_key = vec![0u8; 32];
            tweak_key.copy_from_slice(&fvek_plaintext[44..76]);
            BitLockerKeyMaterial {
                encryption_method,
                key: Zeroizing::new(key),
                tweak_key: Some(Zeroizing::new(tweak_key)),
            }
        }
        METHOD_NONE => {
            return Err(Error::InvalidSource(
                "BitLocker volume is not encrypted (method NONE)".into(),
            ))
        }
        other => {
            return Err(Error::Unsupported(format!(
                "BitLocker encryption method 0x{:04x} is not supported",
                other
            )));
        }
    };

    // Determine volume size.
    let volume_size = source
        .len()
        .checked_sub(volume_offset)
        .ok_or_else(|| Error::corrupt("BitLocker volume offset overflow"))?;

    Ok(BitLockerUnlockResult {
        key_material,
        volume_size,
        volume_offset,
        volume_header_offset,
        encryption_method,
    })
}

/// Result of a successful BitLocker unlock.
#[derive(Clone, Debug)]
pub struct BitLockerUnlockResult {
    pub key_material: BitLockerKeyMaterial,
    pub volume_size: u64,
    pub volume_offset: u64,
    pub volume_header_offset: u64,
    pub encryption_method: u16,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    #[test]
    fn ccm_encrypt_decrypt_roundtrip() {
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let plaintext = b"Hello, BitLocker! This is a test plaintext.";
        let ccm = AesCcm::new(&key);
        let (ciphertext, tag) = ccm.encrypt(&nonce, plaintext).unwrap();
        let decrypted = ccm.decrypt(&nonce, &ciphertext, &tag).unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn ccm_tampered_tag_fails() {
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let plaintext = b"test";
        let ccm = AesCcm::new(&key);
        let (ciphertext, mut tag) = ccm.encrypt(&nonce, plaintext).unwrap();
        tag[0] ^= 0xFF;
        let result = ccm.decrypt(&nonce, &ciphertext, &tag);
        assert!(result.is_err());
    }

    #[test]
    fn ccm_tampered_ciphertext_fails() {
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let plaintext = b"test plaintext data";
        let ccm = AesCcm::new(&key);
        let (mut ciphertext, tag) = ccm.encrypt(&nonce, plaintext).unwrap();
        ciphertext[0] ^= 0xFF;
        let result = ccm.decrypt(&nonce, &ciphertext, &tag);
        assert!(result.is_err());
    }

    #[test]
    fn ccm_empty_plaintext() {
        let key = [0x42u8; 32];
        let nonce = [0x11u8; 12];
        let ccm = AesCcm::new(&key);
        let (ciphertext, tag) = ccm.encrypt(&nonce, &[]).unwrap();
        assert!(ciphertext.is_empty());
        let decrypted = ccm.decrypt(&nonce, &ciphertext, &tag).unwrap();
        assert!(decrypted.is_empty());
    }

    #[test]
    fn ccm_matches_manual_ccm_vectors() {
        // Vectors generated with manual RFC 3610 AES-256-CCM
        // (matching the Python fixture generator).
        let key = [0xAAu8; 32];
        let nonce = [0x00u8; 12];
        let plaintext = b"Hello, BitLocker! This is a test plaintext.";
        let expected_ct = [
            0xf9, 0xc8, 0x69, 0x58, 0xc3, 0x91, 0x0f, 0x61, 0x7a, 0xf6, 0x09, 0x91, 0x80, 0x0c,
            0x23, 0xca, 0xe4, 0x68, 0xf9, 0x7b, 0xd5, 0xb7, 0x59, 0xf5, 0x0c, 0xb1, 0x38, 0xa0,
            0xab, 0x77, 0x03, 0x6d, 0xe4, 0x62, 0x02, 0x66, 0x18, 0x44, 0x87, 0xae, 0xfb, 0x59,
            0xaa,
        ];
        let expected_tag = [
            0x8c, 0xb7, 0xce, 0x95, 0xf8, 0x1e, 0x25, 0x4f, 0x8f, 0x9a, 0x65, 0xf1, 0xdf, 0x6f,
            0x17, 0x10,
        ];

        let ccm = AesCcm::new(&key);
        let (ciphertext, tag) = ccm.encrypt(&nonce, plaintext).unwrap();
        assert_eq!(&ciphertext, &expected_ct);
        assert_eq!(&tag, &expected_tag);

        let decrypted = ccm.decrypt(&nonce, &ciphertext, &tag).unwrap();
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn ccm_empty_matches_manual_ccm() {
        let key = [0xAAu8; 32];
        let nonce = [0x00u8; 12];
        let expected_tag = [
            0xfa, 0xaf, 0xb0, 0xec, 0xb1, 0xa1, 0x7a, 0x6d, 0x8f, 0x08, 0xdf, 0x93, 0x05, 0x00,
            0x1a, 0x3f,
        ];

        let ccm = AesCcm::new(&key);
        let (ciphertext, tag) = ccm.encrypt(&nonce, &[]).unwrap();
        assert!(ciphertext.is_empty());
        assert_eq!(&tag, &expected_tag);

        let decrypted = ccm.decrypt(&nonce, &ciphertext, &tag).unwrap();
        assert!(decrypted.is_empty());
    }

    #[test]
    fn ccm_debug_b0_and_ctr() {
        // Debug: verify B0 and CTR block construction
        let nonce = [0x00u8; 12];
        let b0 = AesCcm::build_b0(&nonce, 45);
        // B0 = 0x3A || nonce(12 zeros) || length(45 = 0x00002D big-endian)
        assert_eq!(b0[0], 0x3A);
        assert_eq!(&b0[1..13], &[0u8; 12]);
        assert_eq!(b0[13], 0x00);
        assert_eq!(b0[14], 0x00);
        assert_eq!(b0[15], 0x2D);

        let ctr0 = AesCcm::build_ctr(&nonce, 1);
        // CTR_0 = 0x00 || nonce(12 zeros) || counter(1 = 0x000001 big-endian)
        assert_eq!(ctr0[0], 0x00);
        assert_eq!(&ctr0[1..13], &[0u8; 12]);
        assert_eq!(ctr0[13], 0x00);
        assert_eq!(ctr0[14], 0x00);
        assert_eq!(ctr0[15], 0x01);
    }

    #[test]
    fn aes_ecb_encrypt_block_test() {
        // AES-256-ECB encrypt of a single block with all-zero key and
        // all-zero plaintext. Verified against Python cryptography library.
        let key = [0x00u8; 32];
        let mut block = [0x00u8; 16];
        let cipher = AesCipher::new(&key).unwrap();
        cipher.encrypt_block(&mut block);
        let expected = [
            0xdc, 0x95, 0xc0, 0x78, 0xa2, 0x40, 0x89, 0x89, 0xad, 0x48, 0xa2, 0x14, 0x92, 0x84,
            0x20, 0x87,
        ];
        assert_eq!(&block, &expected);
    }

    #[test]
    fn password_hash_is_deterministic() {
        let hash1 = password_hash(b"test-password");
        let hash2 = password_hash(b"test-password");
        assert_eq!(hash1, hash2);
        assert_ne!(hash1, [0u8; 32]);
    }

    #[test]
    fn recovery_password_hash_validates_groups() {
        let rp = "000011-000022-000033-000044-000055-000066-000077-000088";
        let hash = recovery_password_hash(rp).unwrap();
        assert_ne!(hash, [0u8; 32]);

        assert!(recovery_password_hash("000011-000022").is_err());
        assert!(
            recovery_password_hash("000001-000022-000033-000044-000055-000066-000077-000088")
                .is_err()
        );
        assert!(
            recovery_password_hash("00001A-000022-000033-000044-000055-000066-000077-000088")
                .is_err()
        );
    }

    #[test]
    fn stretch_key_is_deterministic() {
        let initial = [0x11u8; 32];
        let salt = [0x22u8; 16];
        let key1 = stretch_key(&initial, &salt);
        let key2 = stretch_key(&initial, &salt);
        assert_eq!(key1, key2);
        assert_ne!(key1, [0u8; 32]);
    }

    #[test]
    fn xts_mul_x_is_correct() {
        let mut tweak = [0u8; 16];
        tweak[15] = 0x80;
        xts_mul_x(&mut tweak);
        assert_eq!(tweak[15], 0x00);
        assert_eq!(tweak[0], 0x87);
    }

    #[test]
    fn metadata_entry_parsing_rejects_bad_size() {
        let data = vec![0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert!(parse_metadata_entries(&data).is_err());

        let data = vec![0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert!(parse_metadata_entries(&data).is_err());
    }

    #[test]
    fn metadata_entry_parsing_terminates_on_zero() {
        let data = vec![
            0x10, 0x00, 0x02, 0x00, 0x08, 0x00, 0x01, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let entries = parse_metadata_entries(&data).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].entry_type, ENTRY_TYPE_VOLUME_MASTER_KEY);
        assert_eq!(entries[0].value_type, VALUE_TYPE_VOLUME_MASTER_KEY);
    }

    #[test]
    fn bitlocker_key_material_debug_is_redacted() {
        let key = BitLockerKeyMaterial {
            encryption_method: METHOD_AES_256_CBC,
            key: Zeroizing::new(vec![0x42u8; 32]),
            tweak_key: None,
        };
        let debug = format!("{:?}", key);
        assert!(!debug.contains("42"));
    }

    #[test]
    fn unlock_bitlocker_rejects_wrong_signature() {
        let mut image = vec![0u8; 4096];
        image[0..8].copy_from_slice(b"NOTBDE--");
        let source = BufferSource::new(image);
        let result = unlock_bitlocker(
            &source,
            0,
            &crate::encryption::Credentials::BitLockerPassword("pass".into()),
        );
        assert!(result.is_err());
    }

    /// Reference encryption for CBC-with-diffuser (independent of decrypt path).
    fn encrypt_cbc_diffuser_ref(
        data_key: &[u8],
        tweak_key: &[u8],
        sector_index: u64,
        sector_size: u64,
        plaintext: &[u8],
    ) -> Vec<u8> {
        let data_cipher = AesCipher::new(data_key).unwrap();
        let tweak_cipher = AesCipher::new(tweak_key).unwrap();

        let mut iv = [0u8; 16];
        iv[0..8].copy_from_slice(&sector_index.to_le_bytes());
        tweak_cipher.encrypt_block(&mut iv);

        let mut ciphertext = plaintext.to_vec();
        let sector_byte_offset = sector_index * sector_size;

        for (i, chunk) in ciphertext.chunks_exact_mut(16).enumerate() {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            for (j, b) in block.iter_mut().enumerate() {
                *b ^= iv[j];
            }
            data_cipher.encrypt_block(&mut block);
            chunk.copy_from_slice(&block);

            let block_byte_offset = sector_byte_offset + i as u64 * 16;
            iv = [0u8; 16];
            iv[0..8].copy_from_slice(&block_byte_offset.to_le_bytes());
            tweak_cipher.encrypt_block(&mut iv);
        }

        ciphertext
    }

    #[test]
    fn cbc_diffuser_decrypts_aes_128_roundtrip() {
        // Validation requires 32-byte keys for both CBC-diffuser methods;
        // AES-128 uses the first 16 bytes of each for data/diffuser.
        let sector_size: u64 = 512;
        let data_key = [0x11u8; 32];
        let tweak_key = [0x22u8; 32];
        let sector_index: u64 = 0;

        let mut plaintext = vec![0u8; sector_size as usize];
        for (i, b) in plaintext.iter_mut().enumerate() {
            *b = (i % 251) as u8 + 1;
        }

        // Encryption reference uses only the first 16 bytes for AES-128
        // (matching what decrypt_cbc_diffuser slices from the 32-byte key).
        let ciphertext = encrypt_cbc_diffuser_ref(
            &data_key[..16],
            &tweak_key[..16],
            sector_index,
            sector_size,
            &plaintext,
        );

        let key_material = BitLockerKeyMaterial {
            encryption_method: METHOD_AES_128_CBC_DIFFUSER,
            key: Zeroizing::new(data_key.to_vec()),
            tweak_key: Some(Zeroizing::new(tweak_key.to_vec())),
        };

        let source = BufferSource::new(ciphertext);
        let decrypted = BitLockerDecryptedSource::new(
            Box::new(source),
            key_material,
            0,
            sector_size,
        )
        .unwrap();

        let mut buf = vec![0u8; sector_size as usize];
        decrypted.read_at(0, &mut buf).unwrap();
        assert_eq!(&buf, &plaintext);
    }

    #[test]
    fn cbc_diffuser_decrypts_aes_256_roundtrip() {
        let sector_size: u64 = 512;
        let data_key = [0x33u8; 32];
        let tweak_key = [0x44u8; 32];

        // Two sectors so we can read a slice without hitting the volume end.
        let mut plaintext = vec![0u8; (sector_size * 2) as usize];
        for (i, b) in plaintext.iter_mut().enumerate() {
            *b = (i * 7 + 13) as u8;
        }

        let mut ciphertext = Vec::new();
        for s in 0..2u64 {
            let sector_pt = &plaintext[(s * sector_size) as usize
                ..((s + 1) * sector_size) as usize];
            ciphertext.extend_from_slice(&encrypt_cbc_diffuser_ref(
                &data_key,
                &tweak_key,
                s,
                sector_size,
                sector_pt,
            ));
        }

        let key_material = BitLockerKeyMaterial {
            encryption_method: METHOD_AES_256_CBC_DIFFUSER,
            key: Zeroizing::new(data_key.to_vec()),
            tweak_key: Some(Zeroizing::new(tweak_key.to_vec())),
        };

        let source = BufferSource::new(ciphertext);
        let decrypted = BitLockerDecryptedSource::new(
            Box::new(source),
            key_material,
            0,
            sector_size * 2,
        )
        .unwrap();

        let offset: u64 = 100;
        let mut buf = vec![0u8; 500];
        let got = decrypted.read_at(offset, &mut buf).unwrap();
        assert_eq!(got, 500);
        let expected = &plaintext[offset as usize..(offset as usize + 500)];
        assert_eq!(&buf, expected);
    }

    #[test]
    fn cbc_diffuser_missing_tweak_key_fails_on_decrypt() {
        let key_material = BitLockerKeyMaterial {
            encryption_method: METHOD_AES_256_CBC_DIFFUSER,
            key: Zeroizing::new(vec![0x42u8; 32]),
            tweak_key: None,
        };

        // Construction succeeds; decryption fails because there's no tweak key.
        let source = BufferSource::new(vec![0u8; 512]);
        let decrypted = BitLockerDecryptedSource::new(
            Box::new(source),
            key_material,
            0,
            512,
        )
        .unwrap();
        let mut buf = vec![0u8; 512];
        assert!(decrypted.read_at(0, &mut buf).is_err());
    }

    #[test]
    fn cbc_diffuser_read_crosses_sector_boundary() {
        let sector_size: u64 = 512;
        let data_key = [0x55u8; 32];
        let tweak_key = [0x66u8; 32];

        // Three sectors so a read starting mid-sector-0 can cross into sector-2.
        let mut plaintext = vec![0u8; (sector_size * 3) as usize];
        for (i, b) in plaintext.iter_mut().enumerate() {
            *b = (i % 250) as u8 + 1;
        }

        let mut ciphertext = Vec::new();
        for sector_index in 0..3u64 {
            let sector_pt = &plaintext[(sector_index * sector_size) as usize
                ..((sector_index + 1) * sector_size) as usize];
            let sector_ct = encrypt_cbc_diffuser_ref(
                &data_key[..16],
                &tweak_key[..16],
                sector_index,
                sector_size,
                sector_pt,
            );
            ciphertext.extend_from_slice(&sector_ct);
        }

        let key_material = BitLockerKeyMaterial {
            encryption_method: METHOD_AES_128_CBC_DIFFUSER,
            key: Zeroizing::new(data_key.to_vec()),
            tweak_key: Some(Zeroizing::new(tweak_key.to_vec())),
        };

        let source = BufferSource::new(ciphertext);
        let decrypted = BitLockerDecryptedSource::new(
            Box::new(source),
            key_material,
            0,
            sector_size * 3,
        )
        .unwrap();

        let offset: u64 = 400;
        let mut buf = vec![0u8; 700];
        let got = decrypted.read_at(offset, &mut buf).unwrap();
        assert_eq!(got, 700);
        let expected = &plaintext[400..1100];
        assert_eq!(&buf, expected);
    }
}
