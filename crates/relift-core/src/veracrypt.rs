//! VeraCrypt credential-based unlock and read-only payload decryption.
//!
//! This module implements VeraCrypt volume unlock for non-system, file-based
//! volumes. The recovered volume key is verified against on-disk CRC32
//! digests before any plaintext is exposed; wrong credentials fail closed.
//!
//! Supported layouts:
//! - VeraCrypt V2 normal volumes (header at offset 0, backup at end - 128 KiB)
//! - VeraCrypt V2 hidden volumes (header at offset 64 KiB, backup at end - 64 KiB)
//! - V1 normal volumes (reclassified when `RequiredMinProgramVersion < 0x10b`)
//!
//! System-encrypted volumes (drive headers, `HasDriveHeader()`) are out of
//! scope and fail closed.
//!
//! Supported ciphers: AES, Serpent, Twofish, Camellia, Kuznyechik, and all
//! registered cascades. Supported PRFs: HMAC-SHA-512, HMAC-SHA-256,
//! HMAC-BLAKE2s-256, HMAC-Whirlpool, HMAC-Streebog, Argon2id.
//! Mode: XTS only.
//!
//! Relift never cracks passwords, never writes to the source, and never logs
//! key material.

use std::fmt;

use aes::Aes256;
use blake2::Blake2s256;
use camellia::Camellia256;
use cipher::{generic_array::GenericArray, KeyInit};
use hmac::SimpleHmac;
use kuznyechik::Kuznyechik;
use pbkdf2::pbkdf2;
use serpent::Serpent;
use sha2::{Sha256, Sha512};
use streebog::Streebog512;
use twofish::Twofish;
use whirlpool::Whirlpool;
use zeroize::Zeroizing;

use crate::encryption::{Credentials, EncryptionKind, UnlockedVolume, VolumeKey};
use crate::error::{Error, Result};
use crate::source::{ReadOnlySource, SourceIdentity};
use crate::util::checked_range;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// VeraCrypt magic in the decrypted header.
const MAGIC_VERA: &[u8; 4] = b"VERA";

/// Salt offset and size within the header sector.
const SALT_OFFSET: usize = 0;
const SALT_SIZE: usize = 64;

/// Encrypted header data starts after the salt.
const ENCRYPTED_HEADER_DATA_OFFSET: usize = SALT_OFFSET + SALT_SIZE; // 64
/// Encrypted header data size for a 512-byte header sector.
const ENCRYPTED_HEADER_DATA_SIZE: usize = 448; // 512 - 64

/// Key-area offset and max size within the decrypted header data.
const DATA_AREA_KEY_OFFSET: usize = 192; // 256 - 64
const DATA_KEY_AREA_MAX_SIZE: usize = 256;

/// Header key derivation size for all PRFs (192 bytes).
const HEADER_KEY_DERIVATION_SIZE: usize = 192;

/// XTS block size and blocks per data unit (512-byte sector).
const XTS_BLOCK_SIZE: usize = 16;
const DATA_UNIT_SIZE: u64 = 512;

/// Sector size limits.
const SECTOR_SIZE_LEGACY: u32 = 512;
const SECTOR_SIZE_MIN: u32 = 512;
const SECTOR_SIZE_MAX: u32 = 4096;

/// Header version limits.
const MIN_HEADER_VERSION: u16 = 1;
const CURRENT_HEADER_VERSION: u16 = 5;
const VERSION_NUM: u16 = 0x0127;

/// Layout offsets (VeraCrypt constants).
const TC_VOLUME_HEADER_SIZE_LEGACY: u64 = 512;
const TC_VOLUME_HEADER_GROUP_SIZE: u64 = 131072;
const TC_HIDDEN_VOLUME_HEADER_OFFSET: u64 = 65536;

/// Default PIM (Personal Iteration Multiplier). PIM 0 maps to effective 12.
const DEFAULT_PIM: i32 = 0;
const DEFAULT_PIM_EFFECTIVE: i32 = 12;

// ---------------------------------------------------------------------------
// PRF (key derivation)
// ---------------------------------------------------------------------------

/// Supported VeraCrypt PRFs (key derivation functions).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Prf {
    Sha512,
    Sha256,
    Blake2s,
    Whirlpool,
    Streebog,
    Argon2,
}

impl Prf {
    fn name(self) -> &'static str {
        match self {
            Prf::Sha512 => "HMAC-SHA-512",
            Prf::Sha256 => "HMAC-SHA-256",
            Prf::Blake2s => "HMAC-BLAKE2s-256",
            Prf::Whirlpool => "HMAC-Whirlpool",
            Prf::Streebog => "HMAC-Streebog",
            Prf::Argon2 => "Argon2id",
        }
    }

    /// Derive the 192-byte header key from password + salt using `cost`.
    fn derive_header_key(
        self,
        password: &[u8],
        salt: &[u8],
        cost: &KdfCost,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = vec![0u8; HEADER_KEY_DERIVATION_SIZE];
        match self {
            Prf::Argon2 => {
                argon2_derive(
                    password,
                    salt,
                    cost.argon2_t_cost,
                    cost.argon2_m_kib,
                    1,
                    &mut out,
                )?;
            }
            Prf::Sha512 => {
                pbkdf2::<SimpleHmac<Sha512>>(password, salt, cost.pbkdf2_iterations, &mut out)
                    .map_err(|_| Error::invalid("PBKDF2-HMAC-SHA-512 key derivation failed"))?;
            }
            Prf::Sha256 => {
                pbkdf2::<SimpleHmac<Sha256>>(password, salt, cost.pbkdf2_iterations, &mut out)
                    .map_err(|_| Error::invalid("PBKDF2-HMAC-SHA-256 key derivation failed"))?;
            }
            Prf::Blake2s => {
                pbkdf2::<SimpleHmac<Blake2s256>>(password, salt, cost.pbkdf2_iterations, &mut out)
                    .map_err(|_| Error::invalid("PBKDF2-HMAC-BLAKE2s-256 key derivation failed"))?;
            }
            Prf::Whirlpool => {
                pbkdf2::<SimpleHmac<Whirlpool>>(password, salt, cost.pbkdf2_iterations, &mut out)
                    .map_err(|_| Error::invalid("PBKDF2-HMAC-Whirlpool key derivation failed"))?;
            }
            Prf::Streebog => {
                pbkdf2::<SimpleHmac<Streebog512>>(password, salt, cost.pbkdf2_iterations, &mut out)
                    .map_err(|_| Error::invalid("PBKDF2-HMAC-Streebog key derivation failed"))?;
            }
        }
        Ok(Zeroizing::new(out))
    }
}

/// Cost parameters for the VeraCrypt header key-derivation functions.
///
/// Production unlocks always use [`KdfCost::production`]: 500,000 PBKDF2
/// iterations and VeraCrypt's PIM-derived Argon2id parameters. Unit tests use
/// [`KdfCost::fast_for_tests`] so the complete PRF/cascade/layout rejection
/// path can run without spending tens of minutes on key stretching; the
/// production parameters themselves are asserted by the `argon2_params_*` and
/// `production_kdf_cost_matches_veracrypt_defaults` tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KdfCost {
    pbkdf2_iterations: u32,
    argon2_t_cost: u32,
    argon2_m_kib: u32,
}

impl KdfCost {
    fn production(pim: i32) -> Self {
        let (argon2_t_cost, argon2_m_kib) = argon2_params(pim);
        Self {
            pbkdf2_iterations: 500_000,
            argon2_t_cost,
            argon2_m_kib,
        }
    }

    #[cfg(test)]
    fn fast_for_tests() -> Self {
        Self {
            pbkdf2_iterations: 2,
            argon2_t_cost: 1,
            argon2_m_kib: 8,
        }
    }
}

/// Argon2id parameters for a given PIM (VeraCrypt `get_argon2_params`).
/// PIM < 0 clamps to 0; PIM 0 => effective 12.
fn argon2_params(pim: i32) -> (u32, u32) {
    let pim = if pim < 0 { 0 } else { pim };
    let pim = if pim == 0 { DEFAULT_PIM_EFFECTIVE } else { pim };

    let m_cost_mib = (64 + (pim - 1) * 32).min(1024);
    let m_cost_kib = m_cost_mib * 1024;

    let t_cost = if pim <= 31 {
        3 + (pim - 1) / 3
    } else {
        13 + (pim - 31)
    };

    (t_cost as u32, m_cost_kib as u32)
}

/// Argon2id key derivation (v0x13, p=1, output `out_len` bytes).
fn argon2_derive(
    password: &[u8],
    salt: &[u8],
    t_cost: u32,
    m_cost_kib: u32,
    cpus: u32,
    out: &mut [u8],
) -> Result<()> {
    if t_cost == 0 || t_cost > 64 {
        return Err(Error::corrupt(format!(
            "Argon2 time cost {t_cost} is outside the supported range"
        )));
    }
    if m_cost_kib == 0 || m_cost_kib > 4 * 1024 * 1024 {
        return Err(Error::corrupt(format!(
            "Argon2 memory {m_cost_kib} KiB is outside the supported range"
        )));
    }
    if cpus == 0 || cpus > 64 {
        return Err(Error::corrupt(format!(
            "Argon2 parallelism {cpus} is outside the supported range"
        )));
    }
    if out.is_empty() {
        return Err(Error::corrupt("Argon2 output length is invalid"));
    }

    let params = argon2::Params::new(m_cost_kib, t_cost, cpus, Some(out.len()))
        .map_err(|error| Error::corrupt(format!("invalid Argon2 parameters: {error}")))?;
    let hasher = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    hasher
        .hash_password_into(password, salt, out)
        .map_err(|error| Error::corrupt(format!("Argon2 key derivation failed: {error}")))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// CRC32
// ---------------------------------------------------------------------------

fn crc32(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

// ---------------------------------------------------------------------------
// 16-byte block cipher implementations (enum instead of trait objects for
// dyn compatibility)
// ---------------------------------------------------------------------------

/// A single 128-bit block cipher instance with a 32-byte key. The payloads
/// are boxed so the enum stays pointer-sized regardless of which cipher's
/// key schedule is largest (clippy::large_enum_variant).
#[derive(Clone, Debug)]
enum CipherImpl {
    Aes(Box<Aes256>),
    Serpent(Box<Serpent>),
    Twofish(Box<Twofish>),
    Camellia(Box<Camellia256>),
    Kuznyechik(Box<Kuznyechik>),
}

impl CipherImpl {
    fn new(name: &'static str, key: &[u8]) -> Result<Self> {
        if key.len() != 32 {
            return Err(Error::invalid(format!(
                "{name} key must be 32 bytes, got {}",
                key.len()
            )));
        }
        Ok(match name {
            "AES" => Self::Aes(Box::new(
                Aes256::new_from_slice(key).map_err(|_| Error::invalid("invalid AES key"))?,
            )),
            "Serpent" => Self::Serpent(Box::new(
                Serpent::new_from_slice(key).map_err(|_| Error::invalid("invalid Serpent key"))?,
            )),
            "Twofish" => Self::Twofish(Box::new(
                Twofish::new_from_slice(key).map_err(|_| Error::invalid("invalid Twofish key"))?,
            )),
            "Camellia" => Self::Camellia(Box::new(
                Camellia256::new_from_slice(key)
                    .map_err(|_| Error::invalid("invalid Camellia key"))?,
            )),
            "Kuznyechik" => Self::Kuznyechik(Box::new(
                Kuznyechik::new_from_slice(key)
                    .map_err(|_| Error::invalid("invalid Kuznyechik key"))?,
            )),
            other => return Err(Error::invalid(format!("unknown cipher {other}"))),
        })
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        use cipher::BlockEncrypt as _;
        let mut ga = GenericArray::from(*block);
        match self {
            Self::Aes(c) => c.encrypt_block(&mut ga),
            Self::Serpent(c) => c.encrypt_block(&mut ga),
            Self::Twofish(c) => c.encrypt_block(&mut ga),
            Self::Camellia(c) => c.encrypt_block(&mut ga),
            Self::Kuznyechik(c) => c.encrypt_block(&mut ga),
        }
        block.copy_from_slice(&ga);
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        use cipher::BlockDecrypt as _;
        let mut ga = GenericArray::from(*block);
        match self {
            Self::Aes(c) => c.decrypt_block(&mut ga),
            Self::Serpent(c) => c.decrypt_block(&mut ga),
            Self::Twofish(c) => c.decrypt_block(&mut ga),
            Self::Camellia(c) => c.decrypt_block(&mut ga),
            Self::Kuznyechik(c) => c.decrypt_block(&mut ga),
        }
        block.copy_from_slice(&ga);
    }
}

// ---------------------------------------------------------------------------
// Cascade definitions
// ---------------------------------------------------------------------------

/// One cipher layer in a cascade (encryption order).
pub(crate) struct CipherLayer {
    create: fn(&[u8]) -> Result<CipherImpl>,
}

/// A cipher cascade: ordered list of layers (encryption order).
/// For decryption, layers are iterated in reverse.
pub(crate) struct Cascade {
    name: &'static str,
    layers: &'static [CipherLayer],
}

impl Cascade {
    pub(crate) fn total_key_size(&self) -> usize {
        self.layers.len() * 32
    }
}

const CASCADES: &[Cascade] = &[
    Cascade {
        name: "AES",
        layers: &[CipherLayer {
            create: |key| CipherImpl::new("AES", key),
        }],
    },
    Cascade {
        name: "Serpent",
        layers: &[CipherLayer {
            create: |key| CipherImpl::new("Serpent", key),
        }],
    },
    Cascade {
        name: "Twofish",
        layers: &[CipherLayer {
            create: |key| CipherImpl::new("Twofish", key),
        }],
    },
    Cascade {
        name: "Camellia",
        layers: &[CipherLayer {
            create: |key| CipherImpl::new("Camellia", key),
        }],
    },
    Cascade {
        name: "Kuznyechik",
        layers: &[CipherLayer {
            create: |key| CipherImpl::new("Kuznyechik", key),
        }],
    },
    // AES-Twofish: encryption order [Twofish, AES]
    Cascade {
        name: "AES-Twofish",
        layers: &[
            CipherLayer {
                create: |key| CipherImpl::new("Twofish", key),
            },
            CipherLayer {
                create: |key| CipherImpl::new("AES", key),
            },
        ],
    },
    // AES-Twofish-Serpent: encryption order [Serpent, Twofish, AES]
    Cascade {
        name: "AES-Twofish-Serpent",
        layers: &[
            CipherLayer {
                create: |key| CipherImpl::new("Serpent", key),
            },
            CipherLayer {
                create: |key| CipherImpl::new("Twofish", key),
            },
            CipherLayer {
                create: |key| CipherImpl::new("AES", key),
            },
        ],
    },
    // Serpent-AES: encryption order [AES, Serpent]
    Cascade {
        name: "Serpent-AES",
        layers: &[
            CipherLayer {
                create: |key| CipherImpl::new("AES", key),
            },
            CipherLayer {
                create: |key| CipherImpl::new("Serpent", key),
            },
        ],
    },
    // Twofish-Serpent: encryption order [Serpent, Twofish]
    Cascade {
        name: "Twofish-Serpent",
        layers: &[
            CipherLayer {
                create: |key| CipherImpl::new("Serpent", key),
            },
            CipherLayer {
                create: |key| CipherImpl::new("Twofish", key),
            },
        ],
    },
    // Serpent-Twofish-AES: encryption order [AES, Twofish, Serpent]
    Cascade {
        name: "Serpent-Twofish-AES",
        layers: &[
            CipherLayer {
                create: |key| CipherImpl::new("AES", key),
            },
            CipherLayer {
                create: |key| CipherImpl::new("Twofish", key),
            },
            CipherLayer {
                create: |key| CipherImpl::new("Serpent", key),
            },
        ],
    },
    // Kuznyechik-Twofish: encryption order [Twofish, Kuznyechik]
    Cascade {
        name: "Kuznyechik-Twofish",
        layers: &[
            CipherLayer {
                create: |key| CipherImpl::new("Twofish", key),
            },
            CipherLayer {
                create: |key| CipherImpl::new("Kuznyechik", key),
            },
        ],
    },
    // Kuznyechik-AES: encryption order [AES, Kuznyechik]
    Cascade {
        name: "Kuznyechik-AES",
        layers: &[
            CipherLayer {
                create: |key| CipherImpl::new("AES", key),
            },
            CipherLayer {
                create: |key| CipherImpl::new("Kuznyechik", key),
            },
        ],
    },
    // Kuznyechik-Serpent-Camellia: encryption order [Camellia, Serpent, Kuznyechik]
    Cascade {
        name: "Kuznyechik-Serpent-Camellia",
        layers: &[
            CipherLayer {
                create: |key| CipherImpl::new("Camellia", key),
            },
            CipherLayer {
                create: |key| CipherImpl::new("Serpent", key),
            },
            CipherLayer {
                create: |key| CipherImpl::new("Kuznyechik", key),
            },
        ],
    },
    // Camellia-Kuznyechik: encryption order [Kuznyechik, Camellia]
    Cascade {
        name: "Camellia-Kuznyechik",
        layers: &[
            CipherLayer {
                create: |key| CipherImpl::new("Kuznyechik", key),
            },
            CipherLayer {
                create: |key| CipherImpl::new("Camellia", key),
            },
        ],
    },
    // Camellia-Serpent: encryption order [Serpent, Camellia]
    Cascade {
        name: "Camellia-Serpent",
        layers: &[
            CipherLayer {
                create: |key| CipherImpl::new("Serpent", key),
            },
            CipherLayer {
                create: |key| CipherImpl::new("Camellia", key),
            },
        ],
    },
];

/// Look up a cascade by name (e.g. "AES", "AES-Twofish", "Serpent-Twofish-AES").
pub(crate) fn find_cascade(name: &str) -> Option<&'static Cascade> {
    CASCADES.iter().find(|c| c.name.eq_ignore_ascii_case(name))
}

// ---------------------------------------------------------------------------
// XTS mode
// ---------------------------------------------------------------------------

/// Multiply a 16-byte XTS tweak by x in GF(2^128) (little-endian byte order,
/// byte 0 = least significant). Reduction polynomial: x^128 + x^7 + x^2 + x + 1.
fn xts_mul_x(tweak: &mut [u8; 16]) {
    let carry = (tweak[15] >> 7) & 1;
    for index in (1..16).rev() {
        tweak[index] = (tweak[index] << 1) | (tweak[index - 1] >> 7);
    }
    tweak[0] = (tweak[0] << 1) ^ if carry != 0 { 0x87 } else { 0 };
}

/// Generate `num_blocks` XTS whitening values for `data_unit_no` using the
/// tweak cipher. The first value is `E_tweak(LE64(data_unit_no) || 0)`.
fn generate_whitening(
    tweak_cipher: &CipherImpl,
    data_unit_no: u64,
    num_blocks: usize,
) -> Vec<[u8; 16]> {
    let mut tweak = [0u8; XTS_BLOCK_SIZE];
    tweak[..8].copy_from_slice(&data_unit_no.to_le_bytes());
    tweak_cipher.encrypt_block(&mut tweak);

    let mut values = Vec::with_capacity(num_blocks);
    let mut current = tweak;
    for _ in 0..num_blocks {
        values.push(current);
        xts_mul_x(&mut current);
    }
    values
}

/// XTS decryptor for a cipher cascade. Holds primary (data) and tweak
/// (whitening) ciphers in decryption order (reverse of encryption order).
struct XtsDecryptor {
    primary_ciphers: Vec<CipherImpl>,
    tweak_ciphers: Vec<CipherImpl>,
}

impl XtsDecryptor {
    /// Create an XTS decryptor for a cascade. `primary_key` and `tweak_key`
    /// are each `total_key_size` bytes, split into 32-byte chunks per layer
    /// in encryption order. The resulting cipher lists are reversed for
    /// decryption.
    fn new(cascade: &Cascade, primary_key: &[u8], tweak_key: &[u8]) -> Result<Self> {
        let total = cascade.total_key_size();
        if primary_key.len() != total || tweak_key.len() != total {
            return Err(Error::invalid(format!(
                "XTS key length mismatch: expected {} bytes per key, got primary={} tweak={}",
                total,
                primary_key.len(),
                tweak_key.len()
            )));
        }

        let mut primary_ciphers = Vec::with_capacity(cascade.layers.len());
        let mut tweak_ciphers = Vec::with_capacity(cascade.layers.len());
        for (i, layer) in cascade.layers.iter().enumerate() {
            let start = i * 32;
            let end = start + 32;
            primary_ciphers.push((layer.create)(&primary_key[start..end])?);
            tweak_ciphers.push((layer.create)(&tweak_key[start..end])?);
        }

        // Decryption iterates ciphers in reverse of encryption order.
        primary_ciphers.reverse();
        tweak_ciphers.reverse();

        Ok(Self {
            primary_ciphers,
            tweak_ciphers,
        })
    }

    /// Decrypt `buf` (must be a multiple of 16 bytes) at `data_unit_no`.
    /// All layers are applied in decryption order; each layer does:
    ///   block ^= whitening[i]; cipher.decrypt(block); block ^= whitening[i]
    fn decrypt(&self, data_unit_no: u64, buf: &mut [u8]) -> Result<()> {
        if buf.len() % XTS_BLOCK_SIZE != 0 {
            return Err(Error::corrupt(
                "XTS buffer length is not a multiple of the block size",
            ));
        }
        let num_blocks = buf.len() / XTS_BLOCK_SIZE;

        for (primary, tweak) in self.primary_ciphers.iter().zip(self.tweak_ciphers.iter()) {
            let whitening = generate_whitening(tweak, data_unit_no, num_blocks);
            for (i, chunk) in buf.chunks_exact_mut(16).enumerate() {
                let mut block = [0u8; XTS_BLOCK_SIZE];
                block.copy_from_slice(chunk);
                // Pre-whitening
                for (b, w) in block.iter_mut().zip(whitening[i].iter()) {
                    *b ^= w;
                }
                primary.decrypt_block(&mut block);
                // Post-whitening
                for (b, w) in block.iter_mut().zip(whitening[i].iter()) {
                    *b ^= w;
                }
                chunk.copy_from_slice(&block);
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Header parsing
// ---------------------------------------------------------------------------

/// Fields parsed from a decrypted VeraCrypt volume header.
///
/// Decrypted header layout (relative to start of decrypted data, absolute
/// offset +64 from the header sector):
///   0..4     magic "VERA"
//   4..6     headerVersion (u16 BE)
//   6..8     requiredMinProgramVersion (u16 BE)
//   8..12    VolumeKeyAreaCrc32 (u32 BE)
//   12..20   VolumeCreationTime (u64 BE)
//   20..28   HeaderCreationTime (u64 BE)
//   28..36   HiddenVolumeDataSize (u64 BE)
//   36..44   VolumeDataSize (u64 BE)
//   44..52   EncryptedAreaStart (u64 BE)
//   52..60   EncryptedAreaLength (u64 BE)
//   60..64   Flags (u32 BE)
//   64..68   SectorSize (u32 BE)
//   68..188  reserved
//   188..192 header CRC32 (u32 BE, versions >= 4 only)
//   192..448 DataAreaKey (256 bytes)
#[derive(Clone)]
struct HeaderFields {
    header_version: u16,
    required_min_program_version: u16,
    volume_creation_time: u64,
    header_creation_time: u64,
    hidden_volume_data_size: u64,
    volume_data_size: u64,
    encrypted_area_start: u64,
    encrypted_area_length: u64,
    flags: u32,
    sector_size: u32,
    data_area_key: [u8; DATA_KEY_AREA_MAX_SIZE],
}

impl fmt::Debug for HeaderFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeaderFields")
            .field("header_version", &self.header_version)
            .field(
                "required_min_program_version",
                &self.required_min_program_version,
            )
            .field("volume_creation_time", &self.volume_creation_time)
            .field("header_creation_time", &self.header_creation_time)
            .field("hidden_volume_data_size", &self.hidden_volume_data_size)
            .field("volume_data_size", &self.volume_data_size)
            .field("encrypted_area_start", &self.encrypted_area_start)
            .field("encrypted_area_length", &self.encrypted_area_length)
            .field("flags", &self.flags)
            .field("sector_size", &self.sector_size)
            .field("data_area_key", &"[redacted]")
            .finish()
    }
}

fn be_u16(buf: &[u8], offset: usize) -> Result<u16> {
    let bytes = buf
        .get(offset..offset + 2)
        .ok_or_else(|| Error::corrupt("header is truncated reading u16"))?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn be_u32(buf: &[u8], offset: usize) -> Result<u32> {
    let bytes = buf
        .get(offset..offset + 4)
        .ok_or_else(|| Error::corrupt("header is truncated reading u32"))?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn be_u64(buf: &[u8], offset: usize) -> Result<u64> {
    let bytes = buf
        .get(offset..offset + 8)
        .ok_or_else(|| Error::corrupt("header is truncated reading u64"))?;
    Ok(u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

/// Parse and validate a decrypted VeraCrypt header (448 bytes of structured
/// data following the 64-byte salt).
fn parse_header(decrypted: &[u8]) -> Result<HeaderFields> {
    if decrypted.len() != ENCRYPTED_HEADER_DATA_SIZE {
        return Err(Error::corrupt(format!(
            "decrypted header data is {} bytes, expected {}",
            decrypted.len(),
            ENCRYPTED_HEADER_DATA_SIZE
        )));
    }

    // Magic: VERA at offset 0 of decrypted data (absolute 64)
    if &decrypted[0..4] != MAGIC_VERA {
        return Err(Error::corrupt("not a VeraCrypt header (bad magic)"));
    }

    let header_version = be_u16(decrypted, 4)?;
    if header_version < MIN_HEADER_VERSION {
        return Err(Error::corrupt(format!(
            "VeraCrypt header version {header_version} is below minimum {MIN_HEADER_VERSION}"
        )));
    }
    if header_version > CURRENT_HEADER_VERSION {
        return Err(Error::unsupported(format!(
            "VeraCrypt header version {header_version} is newer than supported {CURRENT_HEADER_VERSION}"
        )));
    }

    // Header CRC (versions >= 4): CRC32 of decrypted[0..188] stored at decrypted[188..192]
    if header_version >= 4 {
        let stored_crc = be_u32(decrypted, 188)?;
        let computed_crc = crc32(&decrypted[0..188]);
        if computed_crc != stored_crc {
            return Err(Error::corrupt("VeraCrypt header CRC32 mismatch"));
        }
    }

    let required_min_program_version = be_u16(decrypted, 6)?;
    if required_min_program_version > VERSION_NUM {
        return Err(Error::unsupported(format!(
            "VeraCrypt requires program version 0x{:04x}, which is newer than supported 0x{:04x}",
            required_min_program_version, VERSION_NUM
        )));
    }

    let volume_creation_time = be_u64(decrypted, 12)?;
    let header_creation_time = be_u64(decrypted, 20)?;
    let hidden_volume_data_size = be_u64(decrypted, 28)?;
    let volume_data_size = be_u64(decrypted, 36)?;
    let encrypted_area_start = be_u64(decrypted, 44)?;
    let encrypted_area_length = be_u64(decrypted, 52)?;
    let flags = be_u32(decrypted, 60)?;
    let sector_size = be_u32(decrypted, 64)?;

    // Header version < 5 forces sector size to 512 (legacy).
    let sector_size = if header_version < 5 {
        SECTOR_SIZE_LEGACY
    } else {
        sector_size
    };

    if sector_size < SECTOR_SIZE_MIN
        || sector_size > SECTOR_SIZE_MAX
        || sector_size % DATA_UNIT_SIZE as u32 != 0
    {
        return Err(Error::corrupt(format!(
            "VeraCrypt sector size {sector_size} is invalid (must be 512-4096, multiple of 512)"
        )));
    }

    // Key-area CRC32: CRC32 of decrypted[192..448] (256 bytes)
    let stored_key_crc = be_u32(decrypted, 8)?;
    let computed_key_crc =
        crc32(&decrypted[DATA_AREA_KEY_OFFSET..DATA_AREA_KEY_OFFSET + DATA_KEY_AREA_MAX_SIZE]);
    if computed_key_crc != stored_key_crc {
        return Err(Error::corrupt("VeraCrypt key-area CRC32 mismatch"));
    }

    let mut data_area_key = [0u8; DATA_KEY_AREA_MAX_SIZE];
    data_area_key.copy_from_slice(
        &decrypted[DATA_AREA_KEY_OFFSET..DATA_AREA_KEY_OFFSET + DATA_KEY_AREA_MAX_SIZE],
    );

    Ok(HeaderFields {
        header_version,
        required_min_program_version,
        volume_creation_time,
        header_creation_time,
        hidden_volume_data_size,
        volume_data_size,
        encrypted_area_start,
        encrypted_area_length,
        flags,
        sector_size,
        data_area_key,
    })
}

// ---------------------------------------------------------------------------
// Layout resolution
// ---------------------------------------------------------------------------

/// Resolved volume layout after a successful header decrypt.
#[derive(Debug, Clone)]
enum Layout {
    /// V2 normal: data at EncryptedAreaStart, length VolumeDataSize.
    V2Normal {
        data_offset: u64,
        data_size: u64,
        sector_size: u32,
    },
    /// V2 hidden: data at EncryptedAreaStart, length VolumeDataSize.
    V2Hidden {
        data_offset: u64,
        data_size: u64,
        sector_size: u32,
    },
    /// V1 normal (reclassified from V2Normal with RMPV < 0x10b): data at 512,
    /// length host_size - 512, sector size 512.
    V1Normal {
        data_offset: u64,
        data_size: u64,
        sector_size: u32,
    },
}

impl Layout {
    fn data_end(&self) -> u64 {
        match self {
            Layout::V2Normal {
                data_offset,
                data_size,
                ..
            }
            | Layout::V2Hidden {
                data_offset,
                data_size,
                ..
            }
            | Layout::V1Normal {
                data_offset,
                data_size,
                ..
            } => data_offset.saturating_add(*data_size),
        }
    }
}

/// Result of trying to decrypt a header: the parsed fields plus the
/// successful PRF and cascade.
struct HeaderAttempt {
    fields: HeaderFields,
    prf: Prf,
    cascade: &'static Cascade,
}

/// Attempt to decrypt and validate a header at `header_offset` within `source`.
/// Returns the parsed header fields plus the successful PRF/cascade if a valid
/// VeraCrypt header is found.
fn try_decrypt_header(
    source: &dyn ReadOnlySource,
    header_offset: u64,
    password: &[u8],
    cost: &KdfCost,
) -> Result<HeaderAttempt> {
    let host_size = source.len();

    // Bounds: need at least 512 bytes at header_offset.
    checked_range(
        header_offset,
        ENCRYPTED_HEADER_DATA_OFFSET as u64 + ENCRYPTED_HEADER_DATA_SIZE as u64,
        host_size,
    )?;

    let mut header_buf = vec![0u8; ENCRYPTED_HEADER_DATA_OFFSET + ENCRYPTED_HEADER_DATA_SIZE];
    let read = source.read_at(header_offset, &mut header_buf)?;
    if read != header_buf.len() {
        return Err(Error::UnexpectedEof {
            offset: header_offset,
            wanted: header_buf.len(),
            got: read,
        });
    }

    let salt = &header_buf[SALT_OFFSET..SALT_OFFSET + SALT_SIZE];
    let encrypted = &header_buf
        [ENCRYPTED_HEADER_DATA_OFFSET..ENCRYPTED_HEADER_DATA_OFFSET + ENCRYPTED_HEADER_DATA_SIZE];

    // Try every PRF × cascade combination.
    for prf in [
        Prf::Sha512,
        Prf::Sha256,
        Prf::Blake2s,
        Prf::Whirlpool,
        Prf::Streebog,
        Prf::Argon2,
    ] {
        let header_key = prf.derive_header_key(password, salt, cost)?;
        let header_key = header_key.as_slice();

        for cascade in CASCADES {
            let total = cascade.total_key_size();
            if header_key.len() < total * 2 {
                continue;
            }
            let primary_key = &header_key[..total];
            let tweak_key = &header_key[total..total * 2];

            let xts = XtsDecryptor::new(cascade, primary_key, tweak_key)?;
            let mut decrypted = encrypted.to_vec();
            xts.decrypt(0, &mut decrypted)?;

            match parse_header(&decrypted) {
                Ok(fields) => {
                    return Ok(HeaderAttempt {
                        fields,
                        prf,
                        cascade,
                    })
                }
                Err(_) => continue,
            }
        }
    }

    Err(Error::corrupt(
        "no valid VeraCrypt header found for any PRF/cascade combination",
    ))
}

/// Try all VeraCrypt layouts at `volume_offset` within `source`.
///
/// Order: V2Normal primary, V2Normal backup, V2Hidden primary, V2Hidden backup.
/// If V2Normal decrypts with RMPV < 0x10b, reclassify as V1Normal.
fn try_layouts(
    source: &dyn ReadOnlySource,
    volume_offset: u64,
    password: &[u8],
    cost: &KdfCost,
) -> Result<(Layout, HeaderAttempt)> {
    let host_size = source.len();

    // Helper: try a single header at an absolute offset.
    let try_at = |abs_offset: u64| -> Result<(Layout, HeaderAttempt)> {
        let attempt = try_decrypt_header(source, abs_offset, password, cost)?;
        let fields = &attempt.fields;
        let layout = if fields.required_min_program_version < VERSION_NUM {
            // V1Normal reclassification: header is 512 bytes, data starts at 512.
            Layout::V1Normal {
                data_offset: TC_VOLUME_HEADER_SIZE_LEGACY,
                data_size: host_size.saturating_sub(TC_VOLUME_HEADER_SIZE_LEGACY),
                sector_size: fields.sector_size,
            }
        } else {
            // V2Normal: data at EncryptedAreaStart.
            Layout::V2Normal {
                data_offset: fields.encrypted_area_start,
                data_size: fields.volume_data_size,
                sector_size: fields.sector_size,
            }
        };
        Ok((layout, attempt))
    };

    // 1. V2Normal primary header (offset 0 within volume).
    if let Ok(result) = try_at(volume_offset) {
        return Ok(result);
    }

    // 2. V2Normal backup header (offset -TC_VOLUME_HEADER_GROUP_SIZE from end of host).
    if let Some(bo) = host_size.checked_sub(TC_VOLUME_HEADER_GROUP_SIZE) {
        if let Ok(result) = try_at(bo) {
            return Ok(result);
        }
    }

    // 3. V2Hidden primary header (offset TC_HIDDEN_VOLUME_HEADER_OFFSET within volume).
    let hidden_offset = volume_offset + TC_HIDDEN_VOLUME_HEADER_OFFSET;
    if let Ok(result) = try_at(hidden_offset) {
        let attempt = result.1;
        let layout = Layout::V2Hidden {
            data_offset: attempt.fields.encrypted_area_start,
            data_size: attempt.fields.volume_data_size,
            sector_size: attempt.fields.sector_size,
        };
        return Ok((layout, attempt));
    }

    // 4. V2Hidden backup header (offset -TC_HIDDEN_VOLUME_HEADER_OFFSET from end of host).
    if let Some(hbo) = host_size.checked_sub(TC_HIDDEN_VOLUME_HEADER_OFFSET) {
        if let Ok(result) = try_at(hbo) {
            let attempt = result.1;
            let layout = Layout::V2Hidden {
                data_offset: attempt.fields.encrypted_area_start,
                data_size: attempt.fields.volume_data_size,
                sector_size: attempt.fields.sector_size,
            };
            return Ok((layout, attempt));
        }
    }

    Err(Error::corrupt(
        "no valid VeraCrypt layout found (wrong password or not a VeraCrypt volume)",
    ))
}

// ---------------------------------------------------------------------------
// Public unlock API
// ---------------------------------------------------------------------------

/// Information about an unlocked VeraCrypt volume (no key material).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VeracryptUnlockInfo {
    pub layout_type: String,
    pub cascade: String,
    pub prf: String,
    pub sector_size: u32,
    /// Offset of the encrypted data area, relative to the volume start.
    pub data_offset: u64,
    /// Decrypted payload length in bytes.
    pub data_size: u64,
    /// Offset of the VeraCrypt volume inside the opened source.
    pub volume_offset: u64,
}

/// Result of a verified VeraCrypt unlock.
pub struct VeracryptUnlockResult {
    pub info: VeracryptUnlockInfo,
    pub master_key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for VeracryptUnlockResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VeracryptUnlockResult")
            .field("info", &self.info)
            .field("master_key", &"[redacted]")
            .finish()
    }
}

/// Unlock a VeraCrypt volume at `volume_offset` inside `source` with a
/// password credential. The recovered volume key is verified against the
/// on-disk CRC32 digests; wrong credentials fail closed.
pub fn unlock_veracrypt(
    source: &dyn ReadOnlySource,
    volume_offset: u64,
    password: &[u8],
) -> Result<VeracryptUnlockResult> {
    let cost = KdfCost::production(DEFAULT_PIM);
    unlock_veracrypt_with_cost(source, volume_offset, password, &cost)
}

/// Unlock using explicit KDF cost parameters. Production callers always pass
/// [`KdfCost::production`]; unit tests pass [`KdfCost::fast_for_tests`] so the
/// full wrong-password rejection sweep completes in milliseconds.
fn unlock_veracrypt_with_cost(
    source: &dyn ReadOnlySource,
    volume_offset: u64,
    password: &[u8],
    cost: &KdfCost,
) -> Result<VeracryptUnlockResult> {
    if password.is_empty() {
        return Err(Error::invalid("VeraCrypt password is empty"));
    }

    let (layout, attempt) = try_layouts(source, volume_offset, password, cost)?;
    let fields = attempt.fields;

    // Validate data area bounds: data_offset + data_size must be inside host.
    let host_size = source.len();
    if layout.data_end() > host_size {
        return Err(Error::corrupt(format!(
            "VeraCrypt data area extends beyond source (end {} > host size {})",
            layout.data_end(),
            host_size
        )));
    }

    // The master key is the full data area key (256 bytes). XTS splits it
    // into primary (first N bytes) and tweak (next N bytes) per cascade.
    let master_key = Zeroizing::new(fields.data_area_key.to_vec());

    let info = VeracryptUnlockInfo {
        layout_type: match &layout {
            Layout::V2Normal { .. } => "V2Normal".into(),
            Layout::V2Hidden { .. } => "V2Hidden".into(),
            Layout::V1Normal { .. } => "V1Normal".into(),
        },
        cascade: attempt.cascade.name.to_string(),
        prf: attempt.prf.name().to_string(),
        sector_size: match &layout {
            Layout::V2Normal { sector_size, .. }
            | Layout::V2Hidden { sector_size, .. }
            | Layout::V1Normal { sector_size, .. } => *sector_size,
        },
        data_offset: match &layout {
            Layout::V2Normal { data_offset, .. }
            | Layout::V2Hidden { data_offset, .. }
            | Layout::V1Normal { data_offset, .. } => *data_offset,
        },
        data_size: match &layout {
            Layout::V2Normal { data_size, .. }
            | Layout::V2Hidden { data_size, .. }
            | Layout::V1Normal { data_size, .. } => *data_size,
        },
        volume_offset,
    };

    Ok(VeracryptUnlockResult { info, master_key })
}

// ---------------------------------------------------------------------------
// Read-only decrypted source
// ---------------------------------------------------------------------------

/// Read-only source that decrypts VeraCrypt payload sectors on the fly.
pub struct VeracryptDecryptedSource {
    inner: Box<dyn ReadOnlySource>,
    xts: XtsDecryptor,
    info: VeracryptUnlockInfo,
    sector_size: u64,
    _key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for VeracryptDecryptedSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VeracryptDecryptedSource")
            .field("info", &self.info)
            .finish()
    }
}

impl VeracryptDecryptedSource {
    /// Wrap an encrypted source with a verified unlock result and cascade.
    pub(crate) fn new(
        inner: Box<dyn ReadOnlySource>,
        result: &VeracryptUnlockResult,
        cascade: &Cascade,
    ) -> Result<Self> {
        let total = cascade.total_key_size();
        if result.master_key.len() < total * 2 {
            return Err(Error::invalid(
                "VeraCrypt master key is too short for the selected cascade",
            ));
        }
        let primary_key = &result.master_key[..total];
        let tweak_key = &result.master_key[total..total * 2];

        let xts = XtsDecryptor::new(cascade, primary_key, tweak_key)?;
        let sector_size = result.info.sector_size as u64;

        Ok(Self {
            inner,
            xts,
            info: result.info.clone(),
            sector_size,
            _key: result.master_key.clone(),
        })
    }

    /// Decrypt a sector-aligned buffer at `host_offset` (absolute offset in
    /// the opened source). `buf.len()` must be a multiple of `sector_size`.
    fn decrypt_at(&self, host_offset: u64, buf: &mut [u8]) -> Result<()> {
        if buf.len() % self.sector_size as usize != 0 {
            return Err(Error::corrupt(
                "VeraCrypt read length is not a multiple of the sector size",
            ));
        }
        if host_offset % self.sector_size as u64 != 0 {
            return Err(Error::corrupt(
                "VeraCrypt read offset is not aligned to the sector size",
            ));
        }

        // Read encrypted data from the inner source.
        let read = self.inner.read_at(host_offset, buf)?;
        if read != buf.len() {
            return Err(Error::UnexpectedEof {
                offset: host_offset,
                wanted: buf.len(),
                got: read,
            });
        }

        // XTS data unit number = absolute host offset / 512.
        let data_unit_no = host_offset / DATA_UNIT_SIZE;
        self.xts.decrypt(data_unit_no, buf)?;
        Ok(())
    }
}

impl ReadOnlySource for VeracryptDecryptedSource {
    fn len(&self) -> u64 {
        self.info.data_size
    }

    fn sector_size(&self) -> u32 {
        self.info.sector_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.info.data_size {
            return Ok(0);
        }
        let max = (self.info.data_size - offset) as usize;
        let want = buf.len().min(max);
        // Round down to sector alignment.
        let want = want - (want % self.sector_size as usize);
        if want == 0 {
            return Ok(0);
        }
        let mut decrypted = vec![0u8; want];
        let host_offset = self.info.data_offset + offset;
        self.decrypt_at(host_offset, &mut decrypted)?;
        buf[..want].copy_from_slice(&decrypted);
        Ok(want)
    }

    fn identity(&self) -> SourceIdentity {
        self.inner.identity()
    }
}

// ---------------------------------------------------------------------------
// Integration with encryption.rs
// ---------------------------------------------------------------------------

/// Unlock a VeraCrypt volume at `volume_offset` inside `source` using
/// `Credentials::VeracryptPassword`. Returns an `UnlockedVolume` with
/// `VolumeKey::VeracryptXts` holding the verified master key.
///
/// This is the entry point used by `encryption::unlock_at` and
/// `DecryptedSource::new` for `EncryptionKind::Veracrypt`.
pub fn unlock_veracrypt_volume(
    source: &dyn ReadOnlySource,
    volume_offset: u64,
    credentials: &Credentials,
) -> Result<UnlockedVolume> {
    let password = match credentials {
        Credentials::VeracryptPassword(p) => p.as_slice(),
        _ => {
            return Err(Error::invalid(
                "VeraCrypt unlock requires a VeracryptPassword credential",
            ))
        }
    };

    let result = unlock_veracrypt(source, volume_offset, password)?;

    let method = format!(
        "veracrypt credentialed unlock ({})",
        result.info.layout_type
    );

    Ok(UnlockedVolume {
        kind: EncryptionKind::Veracrypt,
        method,
        key: VolumeKey::VeracryptXts {
            master_key: result.master_key,
        },
        luks: None,
        bitlocker: None,
        veracrypt: Some(result.info),
        apfs: None,
        volume_offset,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    // --- Cipher test vectors from VeraCrypt EncryptionTest.cpp ---

    #[test]
    fn aes_256_encrypt_block_matches_test_vector() {
        // Key: 000102...1f, PT: 001122...ff -> CT: 8ea2b7ca516745bfeafc49904b496089
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let pt = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected_ct = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];

        let cipher = CipherImpl::new("AES", &key).unwrap();
        let mut block = pt;
        cipher.encrypt_block(&mut block);
        assert_eq!(block, expected_ct);
    }

    #[test]
    fn serpent_256_encrypt_block_matches_test_vector() {
        // Key: 000102...1f, PT: 000102...0f -> CT: de269ff833e432b85b2e88d2701ce75c
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let pt = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let expected_ct = [
            0xde, 0x26, 0x9f, 0xf8, 0x33, 0xe4, 0x32, 0xb8, 0x5b, 0x2e, 0x88, 0xd2, 0x70, 0x1c,
            0xe7, 0x5c,
        ];

        let cipher = CipherImpl::new("Serpent", &key).unwrap();
        let mut block = pt;
        cipher.encrypt_block(&mut block);
        assert_eq!(block, expected_ct);
    }

    #[test]
    fn twofish_256_encrypt_block_matches_test_vector() {
        // Key: d43bb755..., PT: 90afe91b... -> CT: 6cb4561c40bf0a9705931cb6d408e7fa
        let key = [
            0xd4, 0x3b, 0xb7, 0x55, 0x6e, 0xa3, 0x2e, 0x46, 0xf2, 0xa2, 0x82, 0xb7, 0xd4, 0x5b,
            0x4e, 0x0d, 0x57, 0xff, 0x73, 0x9d, 0x4d, 0xc9, 0x2c, 0x1b, 0xd7, 0xfc, 0x01, 0x70,
            0x0c, 0xc8, 0x21, 0x6f,
        ];
        let pt = [
            0x90, 0xaf, 0xe9, 0x1b, 0xb2, 0x88, 0x54, 0x4f, 0x2c, 0x32, 0xdc, 0x23, 0x9b, 0x26,
            0x35, 0xe6,
        ];
        let expected_ct = [
            0x6c, 0xb4, 0x56, 0x1c, 0x40, 0xbf, 0x0a, 0x97, 0x05, 0x93, 0x1c, 0xb6, 0xd4, 0x08,
            0xe7, 0xfa,
        ];

        let cipher = CipherImpl::new("Twofish", &key).unwrap();
        let mut block = pt;
        cipher.encrypt_block(&mut block);
        assert_eq!(block, expected_ct);
    }

    // --- XTS ---

    #[test]
    fn xts_mul_x_produces_expected_sequence() {
        // GF(2^128) doubling: bit 127 is bit 7 of byte 15 (little-endian).
        // When byte 15 = 0x80, carry=1 and after left-shift XOR 0x87 into byte 0.
        let mut t = [0u8; 16];
        t[15] = 0x80;
        xts_mul_x(&mut t);
        assert_eq!(t, [0x87, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

        // When byte 0 = 0x01, no carry from byte 15, just a left shift.
        let mut t = [0u8; 16];
        t[0] = 0x01;
        xts_mul_x(&mut t);
        assert_eq!(t, [0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn xts_decrypt_is_deterministic() {
        let cascade = &CASCADES[0]; // AES
        let primary_key = [0x42u8; 32];
        let tweak_key = [0x43u8; 32];
        let xts = XtsDecryptor::new(cascade, &primary_key, &tweak_key).unwrap();

        let mut buf = [0x5au8; 512];
        xts.decrypt(0, &mut buf).unwrap();

        let mut buf2 = [0x5au8; 512];
        xts.decrypt(0, &mut buf2).unwrap();
        assert_eq!(buf, buf2);

        // Different data unit => different output.
        let mut buf3 = [0x5au8; 512];
        xts.decrypt(1, &mut buf3).unwrap();
        assert_ne!(buf, buf3);
    }

    #[test]
    fn xts_cascade_decrypt_applies_layers_in_reverse() {
        let cascade = &CASCADES[5]; // AES-Twofish: [Twofish, AES] encryption
        let primary_key = [0x42u8; 64];
        let tweak_key = [0x43u8; 64];
        let xts = XtsDecryptor::new(cascade, &primary_key, &tweak_key).unwrap();
        assert_eq!(xts.primary_ciphers.len(), 2);
        assert_eq!(xts.tweak_ciphers.len(), 2);

        let mut buf = [0x5au8; 512];
        xts.decrypt(0, &mut buf).unwrap();
        let mut buf2 = [0x5au8; 512];
        xts.decrypt(0, &mut buf2).unwrap();
        assert_eq!(buf, buf2);
    }

    // --- Header CRC32 ---

    #[test]
    fn crc32_matches_known_value() {
        // CRC32 of "123456789" is 0xCBF43926 (standard CRC-32/IEEE).
        assert_eq!(crc32(b"123456789"), 0xCBF43926);
    }

    // --- Argon2 parameters ---

    #[test]
    fn argon2_params_default_pim() {
        let (t, m) = argon2_params(0);
        // PIM 0 => effective 12 => t=6, m=416 MiB = 425984 KiB
        assert_eq!(t, 6);
        assert_eq!(m, 416 * 1024);
    }

    #[test]
    fn argon2_params_pim_31() {
        let (t, m) = argon2_params(31);
        assert_eq!(t, 13);
        assert_eq!(m, 1024 * 1024); // capped at 1024 MiB
    }

    #[test]
    fn argon2_params_pim_32() {
        let (t, m) = argon2_params(32);
        assert_eq!(t, 14);
        assert_eq!(m, 1024 * 1024);
    }

    #[test]
    fn argon2_params_negative_clamped() {
        let (t, m) = argon2_params(-5);
        assert_eq!(t, 6);
        assert_eq!(m, 416 * 1024);
    }

    // --- Header parse validation ---

    #[test]
    fn parse_header_rejects_bad_magic() {
        let mut buf = [0u8; ENCRYPTED_HEADER_DATA_SIZE];
        buf[0..4].copy_from_slice(b"FALS");
        let result = parse_header(&buf);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("bad magic"));
    }

    #[test]
    fn parse_header_rejects_wrong_key_area_crc() {
        // Build a header with correct magic but wrong key-area CRC.
        let mut buf = [0u8; ENCRYPTED_HEADER_DATA_SIZE];
        buf[0..4].copy_from_slice(b"VERA");
        buf[4..6].copy_from_slice(&5u16.to_be_bytes()); // header version 5
                                                        // RMPV at 6..8: 0x0127
        buf[6..8].copy_from_slice(&0x0127u16.to_be_bytes());
        // Key-area CRC at 8..12: set a wrong value BEFORE computing header CRC
        // (header CRC covers [0..188] which includes this field)
        let wrong_crc: u32 = 0xDEADBEEF;
        buf[8..12].copy_from_slice(&wrong_crc.to_be_bytes());
        // Sector size at 64..68: 512 (valid)
        buf[64..68].copy_from_slice(&512u32.to_be_bytes());
        // Header CRC at 188..192: CRC32 of [0..188] (now includes wrong key-area CRC)
        let crc = crc32(&buf[0..188]);
        buf[188..192].copy_from_slice(&crc.to_be_bytes());
        // Data area key at 192..448: leave zeroed
        // The computed CRC of the zeroed key area won't match 0xDEADBEEF
        let result = parse_header(&buf);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("key-area CRC32 mismatch"));
    }

    #[test]
    fn parse_header_rejects_bad_header_version() {
        let mut buf = [0u8; ENCRYPTED_HEADER_DATA_SIZE];
        buf[0..4].copy_from_slice(b"VERA");
        buf[4..6].copy_from_slice(&999u16.to_be_bytes()); // unsupported version
        let result = parse_header(&buf);
        assert!(result.is_err());
    }

    #[test]
    fn layout_data_end_is_sum() {
        let layout = Layout::V2Normal {
            data_offset: 131072,
            data_size: 262144,
            sector_size: 512,
        };
        assert_eq!(layout.data_end(), 393216);
    }

    // --- Integration: header unlock, wrong password fails closed ---

    /// Large enough that `try_layouts` reaches all four header offsets
    /// (primary, backup, hidden primary, hidden backup).
    const TEST_HOST_SIZE: usize = 262_144;
    const TEST_DATA_OFFSET: u64 = 512;
    const TEST_DATA_SIZE: u64 = 1024;

    /// Encrypt `buf` in place with the same XTS construction (data unit 0)
    /// used for header sectors, so tests can build a real VeraCrypt header
    /// without external tools or fixtures.
    fn xts_encrypt_header(cascade: &Cascade, primary_key: &[u8], tweak_key: &[u8], buf: &mut [u8]) {
        for (index, layer) in cascade.layers.iter().enumerate() {
            let key_range = index * 32..(index + 1) * 32;
            let primary = (layer.create)(&primary_key[key_range.clone()]).unwrap();
            let tweak = (layer.create)(&tweak_key[key_range]).unwrap();
            let whitening = generate_whitening(&tweak, 0, buf.len() / XTS_BLOCK_SIZE);
            for (chunk, w) in buf.chunks_exact_mut(XTS_BLOCK_SIZE).zip(whitening.iter()) {
                let mut block = [0u8; XTS_BLOCK_SIZE];
                block.copy_from_slice(chunk);
                for (b, wb) in block.iter_mut().zip(w.iter()) {
                    *b ^= wb;
                }
                primary.encrypt_block(&mut block);
                for (b, wb) in block.iter_mut().zip(w.iter()) {
                    *b ^= wb;
                }
                chunk.copy_from_slice(&block);
            }
        }
    }

    /// Build a valid V2-normal volume image whose primary header is encrypted
    /// under `password` with `Prf::Sha256` + the AES cascade using `cost`.
    fn build_v2_normal_test_volume(password: &[u8], cost: &KdfCost) -> Vec<u8> {
        let mut plain = [0u8; ENCRYPTED_HEADER_DATA_SIZE];
        plain[0..4].copy_from_slice(MAGIC_VERA);
        plain[4..6].copy_from_slice(&CURRENT_HEADER_VERSION.to_be_bytes());
        plain[6..8].copy_from_slice(&VERSION_NUM.to_be_bytes());
        plain[36..44].copy_from_slice(&TEST_DATA_SIZE.to_be_bytes());
        plain[44..52].copy_from_slice(&TEST_DATA_OFFSET.to_be_bytes());
        plain[64..68].copy_from_slice(&SECTOR_SIZE_LEGACY.to_be_bytes());
        let data_key = [0x42u8; DATA_KEY_AREA_MAX_SIZE];
        let key_area =
            &mut plain[DATA_AREA_KEY_OFFSET..DATA_AREA_KEY_OFFSET + DATA_KEY_AREA_MAX_SIZE];
        key_area.copy_from_slice(&data_key);
        let key_crc = crc32(key_area);
        plain[8..12].copy_from_slice(&key_crc.to_be_bytes());
        let header_crc = crc32(&plain[0..188]);
        plain[188..192].copy_from_slice(&header_crc.to_be_bytes());

        let salt = [0x11u8; SALT_SIZE];
        let cascade = &CASCADES[0]; // AES
        let header_key = Prf::Sha256
            .derive_header_key(password, &salt, cost)
            .unwrap();
        let total = cascade.total_key_size();
        let primary_key = &header_key[..total];
        let tweak_key = &header_key[total..total * 2];
        let mut encrypted = plain;
        xts_encrypt_header(cascade, primary_key, tweak_key, &mut encrypted);

        let mut volume = vec![0u8; TEST_HOST_SIZE];
        volume[0..SALT_SIZE].copy_from_slice(&salt);
        volume[SALT_SIZE..SALT_SIZE + ENCRYPTED_HEADER_DATA_SIZE].copy_from_slice(&encrypted);
        volume
    }

    #[test]
    fn production_kdf_cost_matches_veracrypt_defaults() {
        let cost = KdfCost::production(DEFAULT_PIM);
        assert_eq!(cost.pbkdf2_iterations, 500_000);
        assert_eq!(cost.argon2_t_cost, 6);
        assert_eq!(cost.argon2_m_kib, 416 * 1024);
    }

    #[test]
    fn unlock_veracrypt_accepts_valid_header() {
        let cost = KdfCost::fast_for_tests();
        let volume = build_v2_normal_test_volume(b"correct-password", &cost);
        let source = BufferSource::new(volume);
        let result = unlock_veracrypt_with_cost(&source, 0, b"correct-password", &cost).unwrap();
        assert_eq!(result.info.layout_type, "V2Normal");
        assert_eq!(result.info.cascade, "AES");
        assert_eq!(result.info.prf, "HMAC-SHA-256");
        assert_eq!(result.info.sector_size, 512);
        assert_eq!(result.info.data_offset, TEST_DATA_OFFSET);
        assert_eq!(result.info.data_size, TEST_DATA_SIZE);
        assert_eq!(result.info.volume_offset, 0);
        assert_eq!(
            result.master_key.as_slice(),
            &[0x42u8; DATA_KEY_AREA_MAX_SIZE][..]
        );
    }

    #[test]
    fn unlock_veracrypt_rejects_wrong_password() {
        // The header is encryptable only with "correct-password"; every other
        // credential must fail after trying all PRF x cascade x layout
        // combinations. The fast KDF cost keeps the sweep near-instant while
        // still exercising the complete rejection path.
        let cost = KdfCost::fast_for_tests();
        let volume = build_v2_normal_test_volume(b"correct-password", &cost);
        let source = BufferSource::new(volume);
        let result = unlock_veracrypt_with_cost(&source, 0, b"wrong-password", &cost);
        let Err(error) = result else {
            panic!("wrong password must fail closed");
        };
        assert!(error
            .to_string()
            .contains("no valid VeraCrypt layout found"));
    }

    #[test]
    fn unlock_veracrypt_rejects_non_veracrypt_data() {
        let cost = KdfCost::fast_for_tests();
        let source = BufferSource::new(vec![0u8; TEST_HOST_SIZE]);
        let result = unlock_veracrypt_with_cost(&source, 0, b"wrong-password", &cost);
        assert!(result.is_err());
        assert!(!matches!(result, Err(Error::NotImplemented(_))));
    }

    #[test]
    fn unlock_veracrypt_rejects_empty_password() {
        let source = BufferSource::new(vec![0u8; 4096]);
        let result = unlock_veracrypt(&source, 0, b"");
        assert!(matches!(result, Err(Error::InvalidSource(_))));
    }
}
