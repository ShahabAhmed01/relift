//! Encrypted-volume detection and credential-based unlock.
//!
//! LUKS1 and LUKS2 volumes can be verified and decrypted read-only with a
//! passphrase or keyfile ([`unlock`], [`DecryptedSource`]). The recovered
//! volume key is checked against the on-disk digest, and wrong credentials
//! fail closed.
//!
//! BitLocker credential-based unlock is implemented for clear-key, startup
//! key (.BEK), user password, and recovery password protectors. AES-CCM tag
//! verification is enforced on all key wrapping; wrong credentials and
//! tampered metadata fail closed.
//!
//! VeraCrypt credential-based unlock is implemented for non-system,
//! file-based volumes (V1/V2 normal and hidden layouts, XTS mode, all
//! registered ciphers and cascades, HMAC and Argon2id PRFs). The recovered
//! volume key is verified against on-disk CRC32 digests; wrong credentials
//! fail closed.
//!
//! APFS/FileVault credential-based unlock is implemented using PBKDF2-HMAC-SHA512
//! key derivation and RFC 3394 AES key wrapping. The recovered volume key is
//! verified against on-disk digests before plaintext is exposed; wrong
//! credentials fail closed. Relift never cracks passwords, bypasses encryption,
//! or modifies the source.

use std::fmt;

use zeroize::Zeroizing;

use crate::apfs_unlock::ApfsDecryptedSource;
use crate::bitlocker::{unlock_bitlocker, BitLockerDecryptedSource, BitLockerKeyMaterial};
use crate::error::{Error, Result};
use crate::luks::{unlock_luks, LuksDecryptedSource, LuksUnlockInfo};
use crate::source::{ReadOnlySource, SourceIdentity};
use crate::veracrypt::{unlock_veracrypt_volume, VeracryptDecryptedSource, VeracryptUnlockInfo};

pub const UNLOCK_UNAVAILABLE: &str = "credential-based unlock is not implemented for this encryption scheme; LUKS1/LUKS2 can be unlocked with a passphrase or keyfile using `relift unlock`";

/// Kinds of encrypted volumes Relift can identify. Only LUKS1 and LUKS2 have
/// a credential-based unlock implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionKind {
    BitLocker,
    Luks1,
    Luks2,
    ApfsFileVault,
    Veracrypt,
}

impl fmt::Display for EncryptionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EncryptionKind::BitLocker => write!(f, "bitlocker"),
            EncryptionKind::Luks1 => write!(f, "luks1"),
            EncryptionKind::Luks2 => write!(f, "luks2"),
            EncryptionKind::ApfsFileVault => write!(f, "apfs-fv"),
            EncryptionKind::Veracrypt => write!(f, "veracrypt"),
        }
    }
}

/// Credential variants accepted by [`unlock`]. Only the LUKS passphrase and
/// keyfile variants are used by the implemented unlock path. Their `Debug`
/// output is deliberately redacted.
#[derive(Clone)]
#[non_exhaustive]
pub enum Credentials {
    BitLockerRecoveryKey(String),
    BitLockerPassword(String),
    BitLockerBek(Vec<u8>),
    LuksPassphrase(String),
    LuksKeyfile(Vec<u8>),
    ApfsPassword(String),
    VeracryptPassword(Vec<u8>),
    RawKey(String),
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BitLockerRecoveryKey(_) => "BitLockerRecoveryKey([redacted])",
            Self::BitLockerPassword(_) => "BitLockerPassword([redacted])",
            Self::BitLockerBek(_) => "BitLockerBek([redacted])",
            Self::LuksPassphrase(_) => "LuksPassphrase([redacted])",
            Self::LuksKeyfile(_) => "LuksKeyfile([redacted])",
            Self::ApfsPassword(_) => "ApfsPassword([redacted])",
            Self::VeracryptPassword(_) => "VeracryptPassword([redacted])",
            Self::RawKey(_) => "RawKey([redacted])",
        })
    }
}

/// Verified key material returned by [`unlock`]. `Debug` never prints key
/// bytes.
#[derive(Clone)]
pub enum VolumeKey {
    /// BitLocker FVEK key material. Supports 16/32/64-byte keys plus an
    /// optional tweak key for diffuser methods.
    BitLocker {
        key_material: BitLockerKeyMaterial,
    },
    /// Full AES-XTS key material (32 or 64 bytes: data key || tweak key).
    LuksXts {
        key: Zeroizing<Vec<u8>>,
    },
    ApfsXts {
        key: [u8; 32],
        tweak_key: [u8; 32],
    },
    /// Full AES-XTS key material (32, 64, or up to 192 bytes: primary key
    /// || tweak key, split per cipher in a cascade).
    VeracryptXts {
        master_key: Zeroizing<Vec<u8>>,
    },
}

impl fmt::Debug for VolumeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BitLocker { .. } => "BitLocker([redacted])",
            Self::LuksXts { .. } => "LuksXts([redacted])",
            Self::ApfsXts { .. } => "ApfsXts([redacted])",
            Self::VeracryptXts { .. } => "VeracryptXts([redacted])",
        })
    }
}

/// Result of a verified unlock.
#[derive(Clone)]
pub struct UnlockedVolume {
    pub kind: EncryptionKind,
    pub method: String,
    pub key: VolumeKey,
    /// Byte offset of the encrypted volume within the source (used for XTS tweak calculation).
    pub volume_offset: u64,
    /// Present for LUKS1/LUKS2 volumes; used by [`DecryptedSource::new`].
    pub luks: Option<LuksUnlockInfo>,
    /// Present for BitLocker volumes; used by [`DecryptedSource::new`].
    pub bitlocker: Option<crate::bitlocker::BitLockerUnlockResult>,
    /// Present for VeraCrypt volumes; used by [`DecryptedSource::new`].
    pub veracrypt: Option<VeracryptUnlockInfo>,
    /// Present for APFS FileVault volumes; used by [`DecryptedSource::new`].
    pub apfs: Option<crate::apfs_unlock::ApfsUnlockResult>,
}

impl fmt::Debug for UnlockedVolume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedVolume")
            .field("kind", &self.kind)
            .field("method", &self.method)
            .field("key", &self.key)
            .field("volume_offset", &self.volume_offset)
            .field("luks", &self.luks)
            .field("bitlocker", &self.bitlocker)
            .field("veracrypt", &self.veracrypt)
            .field("apfs", &self.apfs)
            .finish()
    }
}

/// A read-only decrypted view over an encrypted source. LUKS1/LUKS2 and
/// BitLocker volumes are accepted; other schemes fail closed at construction.
#[allow(missing_debug_implementations)]
pub struct DecryptedSource {
    inner: Box<dyn ReadOnlySource>,
}

impl DecryptedSource {
    /// Wrap an encrypted source with the result of [`unlock`].
    pub fn new(inner: Box<dyn ReadOnlySource>, unlocked: &UnlockedVolume) -> Result<Self> {
        match unlocked.kind {
            EncryptionKind::Luks1 | EncryptionKind::Luks2 => {
                let info = unlocked.luks.as_ref().ok_or_else(|| {
                    Error::InvalidSource(
                        "unlocked LUKS volume is missing decryption metadata".into(),
                    )
                })?;
                let key = match &unlocked.key {
                    VolumeKey::LuksXts { key } => key.as_slice(),
                    _ => {
                        return Err(Error::InvalidSource(
                            "unlocked LUKS volume key has the wrong type".into(),
                        ))
                    }
                };
                Ok(Self {
                    inner: Box::new(LuksDecryptedSource::new(inner, key, info)?),
                })
            }
            EncryptionKind::BitLocker => {
                let result = unlocked.bitlocker.as_ref().ok_or_else(|| {
                    Error::InvalidSource(
                        "unlocked BitLocker volume is missing decryption metadata".into(),
                    )
                })?;
                let key_material = match &unlocked.key {
                    VolumeKey::BitLocker { key_material } => key_material.clone(),
                    _ => {
                        return Err(Error::InvalidSource(
                            "unlocked BitLocker volume key has the wrong type".into(),
                        ))
                    }
                };
                Ok(Self {
                    inner: Box::new(BitLockerDecryptedSource::new(
                        inner,
                        key_material,
                        result.volume_offset,
                        result.volume_size,
                    )?),
                })
            }
            EncryptionKind::ApfsFileVault => {
                let result = unlocked.apfs.as_ref().ok_or_else(|| {
                    Error::InvalidSource(
                        "unlocked APFS FileVault volume is missing decryption metadata".into(),
                    )
                })?;
                let key = match &unlocked.key {
                    VolumeKey::ApfsXts { key, tweak_key } => (*key, *tweak_key),
                    _ => {
                        return Err(Error::InvalidSource(
                            "unlocked APFS FileVault volume key has the wrong type".into(),
                        ))
                    }
                };
                Ok(Self {
                    inner: Box::new(ApfsDecryptedSource::new(
                        inner,
                        key.0,
                        key.1,
                        unlocked.volume_offset,
                    )?),
                })
            }
            EncryptionKind::Veracrypt => {
                let info = unlocked.veracrypt.as_ref().ok_or_else(|| {
                    Error::InvalidSource(
                        "unlocked VeraCrypt volume is missing decryption metadata".into(),
                    )
                })?;
                let master_key = match &unlocked.key {
                    VolumeKey::VeracryptXts { master_key } => master_key.as_slice(),
                    _ => {
                        return Err(Error::InvalidSource(
                            "unlocked VeraCrypt volume key has the wrong type".into(),
                        ))
                    }
                };
                let cascade = crate::veracrypt::find_cascade(&info.cascade).ok_or_else(|| {
                    Error::invalid(format!(
                        "unknown VeraCrypt cascade {} in unlock metadata",
                        info.cascade
                    ))
                })?;
                let total = cascade.total_key_size();
                if master_key.len() < total * 2 {
                    return Err(Error::invalid(
                        "VeraCrypt master key is too short for the recorded cascade",
                    ));
                }
                let result = crate::veracrypt::VeracryptUnlockResult {
                    info: info.clone(),
                    master_key: Zeroizing::new(master_key.to_vec()),
                };
                Ok(Self {
                    inner: Box::new(VeracryptDecryptedSource::new(
                        inner,
                        &result,
                        cascade,
                    )?),
                })
            }
        }
    }
}

impl ReadOnlySource for DecryptedSource {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn identity(&self) -> SourceIdentity {
        self.inner.identity()
    }
}

/// Unlock a LUKS1/LUKS2 volume at a byte offset inside `source`.
///
/// The recovered volume key is verified against the on-disk digest before
/// any plaintext is exposed. Wrong credentials and unsupported schemes fail
/// closed with an explicit error.
pub fn unlock_at(
    kind: EncryptionKind,
    source: &dyn ReadOnlySource,
    volume_offset: u64,
    credentials: &Credentials,
) -> Result<UnlockedVolume> {
    match kind {
        EncryptionKind::Luks1 | EncryptionKind::Luks2 => {
            let secret: Zeroizing<Vec<u8>> = match credentials {
                Credentials::LuksPassphrase(passphrase) => {
                    Zeroizing::new(passphrase.as_bytes().to_vec())
                }
                Credentials::LuksKeyfile(keyfile) => {
                    if keyfile.is_empty() {
                        return Err(Error::invalid("LUKS keyfile is empty"));
                    }
                    Zeroizing::new(keyfile.clone())
                }
                _ => {
                    return Err(Error::invalid(
                        "LUKS requires a LUKS passphrase or keyfile credential",
                    ))
                }
            };
            let unlocked = unlock_luks(source, volume_offset, &secret)?;
            let expected = match kind {
                EncryptionKind::Luks1 => 1u8,
                EncryptionKind::Luks2 => 2u8,
                _ => unreachable!("outer match restricts this arm to LUKS"),
            };
            if unlocked.info.version != expected {
                return Err(Error::invalid(format!(
                    "source is LUKS{}, but {kind} was requested",
                    unlocked.info.version
                )));
            }
            let method = format!("luks{} credentialed unlock", unlocked.info.version);
            Ok(UnlockedVolume {
                kind,
                method,
                key: VolumeKey::LuksXts {
                    key: unlocked.volume_key,
                },
                luks: Some(unlocked.info),
                bitlocker: None,
                veracrypt: None,
                apfs: None,
                volume_offset,
            })
        }
        EncryptionKind::BitLocker => {
            let result = unlock_bitlocker(source, volume_offset, credentials)?;
            let method = format!("bitlocker credentialed unlock (0x{:04x})", result.encryption_method);
            let key_material = result.key_material.clone();
            Ok(UnlockedVolume {
                kind,
                method,
                key: VolumeKey::BitLocker {
                    key_material,
                },
                luks: None,
                bitlocker: Some(result),
                veracrypt: None,
                apfs: None,
                volume_offset,
            })
        }
        EncryptionKind::ApfsFileVault => {
            let password = match credentials {
                Credentials::ApfsPassword(password) => password.clone(),
                _ => {
                    return Err(Error::invalid(
                        "APFS FileVault requires an ApfsPassword credential (use --unlock-cred-type password)",
                    ))
                }
            };
            let result = crate::apfs_unlock::unlock_apfs_filevault(source, volume_offset, &password)?;
            Ok(UnlockedVolume {
                kind,
                method: result.method.clone(),
                key: VolumeKey::ApfsXts {
                    key: result.key[0..32].try_into().map_err(|_| {
                        Error::InvalidSource("APFS data key is not 32 bytes".into())
                    })?,
                    tweak_key: result.key[32..64].try_into().map_err(|_| {
                        Error::InvalidSource("APFS tweak key is not 32 bytes".into())
                    })?,
                },
                luks: None,
                bitlocker: None,
                veracrypt: None,
                apfs: Some(result),
                volume_offset,
            })
        }
        EncryptionKind::Veracrypt => {
            unlock_veracrypt_volume(source, volume_offset, credentials)
        }
    }
}

/// Unlock a LUKS1/LUKS2 volume at offset 0 with a passphrase or keyfile.
/// Other encryption schemes fail closed.
pub fn unlock(
    kind: EncryptionKind,
    source: &dyn ReadOnlySource,
    credentials: &Credentials,
) -> Result<UnlockedVolume> {
    unlock_at(kind, source, 0, credentials)
}

/// Legacy APFS entry point; credential unlock is not implemented.
pub fn unlock_apfs_filevault(
    source: &dyn ReadOnlySource,
    credentials: &Credentials,
) -> Result<UnlockedVolume> {
    let password = match credentials {
        Credentials::ApfsPassword(password) => password.clone(),
        _ => {
            return Err(Error::invalid(
                "APFS FileVault requires an ApfsPassword credential",
            ))
        }
    };
    let result = crate::apfs_unlock::unlock_apfs_filevault(source, 0, &password)?;
    Ok(UnlockedVolume {
        kind: EncryptionKind::ApfsFileVault,
        method: result.method.clone(),
        key: VolumeKey::ApfsXts {
            key: result.key[0..32].try_into().map_err(|_| {
                Error::InvalidSource("APFS data key is not 32 bytes".into())
            })?,
            tweak_key: result.key[32..64].try_into().map_err(|_| {
                Error::InvalidSource("APFS tweak key is not 32 bytes".into())
            })?,
        },
        luks: None,
        bitlocker: None,
        veracrypt: None,
        apfs: Some(result),
        volume_offset: 0,
    })
}

/// Legacy VeraCrypt entry point; delegates to [`unlock_veracrypt_volume`] at offset 0.
pub fn unlock_veracrypt(
    source: &dyn ReadOnlySource,
    credentials: &Credentials,
) -> Result<UnlockedVolume> {
    unlock_veracrypt_volume(source, 0, credentials)
}

/// Detect a documented BitLocker or LUKS signature at `volume_offset`.
///
/// APFS container magic alone is not evidence of FileVault. VeraCrypt and
/// TrueCrypt headers do not expose a reliable plaintext magic and are therefore
/// not guessed from short markers.
pub fn detect(source: &dyn ReadOnlySource, volume_offset: u64) -> Option<(EncryptionKind, String)> {
    let head = source.read_vec(volume_offset, 64).ok()?;
    if head.get(3..11) == Some(b"-FVE-FS-") {
        return Some((
            EncryptionKind::BitLocker,
            "BitLocker-encrypted volume".into(),
        ));
    }
    if head.len() >= 8 && &head[0..6] == b"LUKS\xba\xbe" {
        let version = u16::from_be_bytes([head[6], head[7]]);
        if matches!(version, 1 | 2) {
            return Some((
                if version == 2 {
                    EncryptionKind::Luks2
                } else {
                    EncryptionKind::Luks1
                },
                format!("LUKS{version} encrypted volume"),
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    #[test]
    fn detects_bitlocker_signature() {
        let mut head = vec![0u8; 64];
        head[3..11].copy_from_slice(b"-FVE-FS-");
        let source = BufferSource::new(head);
        assert_eq!(detect(&source, 0).unwrap().0, EncryptionKind::BitLocker);
    }

    #[test]
    fn luks_detection_uses_big_endian_version() {
        for (version, expected) in [(1u16, EncryptionKind::Luks1), (2u16, EncryptionKind::Luks2)] {
            let mut head = vec![0u8; 64];
            head[0..6].copy_from_slice(b"LUKS\xba\xbe");
            head[6..8].copy_from_slice(&version.to_be_bytes());
            let source = BufferSource::new(head);
            assert_eq!(detect(&source, 0).unwrap().0, expected);
        }
    }

    #[test]
    fn apfs_and_short_veracrypt_markers_are_not_encryption_evidence() {
        let mut apfs = vec![0u8; 64];
        apfs[0..4].copy_from_slice(b"APSB");
        assert!(detect(&BufferSource::new(apfs), 0).is_none());

        let mut vera = vec![0u8; 64];
        vera[0..4].copy_from_slice(b"VERA");
        assert!(detect(&BufferSource::new(vera), 0).is_none());
    }

    #[test]
    fn unvalidated_unlock_is_quarantined_instead_of_accepting_random_key_material() {
        // A metadata signature plus zero-filled ciphertext is not evidence that
        // a password unlocked anything.
        let mut image = vec![0u8; 0x5000];
        image[0x4000..0x4008].copy_from_slice(b"-FVE-FS-");
        let source = BufferSource::new(image);
        let result = unlock(
            EncryptionKind::BitLocker,
            &source,
            &Credentials::BitLockerPassword("definitely-not-the-password".into()),
        );
        assert!(
            result.is_err(),
            "unvalidated credential recovery must fail closed: {result:?}"
        );
        assert!(
            !matches!(result, Err(Error::NotImplemented(_))),
            "BitLocker unlock must not be NotImplemented"
        );
    }

    #[test]
    fn unvalidated_decrypted_sources_cannot_be_constructed() {
        let source = BufferSource::new(vec![0u8; 4096]);
        let unlocked = UnlockedVolume {
            kind: EncryptionKind::BitLocker,
            method: "test-only-key-material".into(),
            key: VolumeKey::BitLocker {
                key_material: crate::bitlocker::BitLockerKeyMaterial {
                    encryption_method: crate::bitlocker::METHOD_AES_256_CBC,
                    key: zeroize::Zeroizing::new(vec![0x42u8; 32]),
                    tweak_key: None,
                },
            },
            luks: None,
            bitlocker: None,
            veracrypt: None,
            apfs: None,
            volume_offset: 0,
        };
        let result = DecryptedSource::new(Box::new(source), &unlocked);
        assert!(
            result.is_err(),
            "raw key bytes alone do not establish a valid encrypted-volume layout"
        );
    }

    #[test]
    fn luks_unlock_requires_the_requested_version_and_a_valid_header() {
        let mut header = vec![0u8; 4096];
        header[0..6].copy_from_slice(b"LUKS\xba\xbe");
        header[6..8].copy_from_slice(&1u16.to_be_bytes());
        let source = BufferSource::new(header);
        for kind in [EncryptionKind::Luks1, EncryptionKind::Luks2] {
            let error = unlock(
                kind,
                &source,
                &Credentials::LuksPassphrase("passphrase".into()),
            )
            .unwrap_err();
            assert!(
                matches!(
                    error,
                    Error::InvalidSource(_) | Error::Corrupt(_) | Error::Unsupported(_)
                ),
                "zeroed LUKS header must fail closed, got {error:?}"
            );
        }

        let error = unlock(
            EncryptionKind::Luks1,
            &source,
            &Credentials::LuksKeyfile(Vec::new()),
        )
        .unwrap_err();
        assert!(matches!(error, Error::InvalidSource(_)));
        assert!(error.to_string().contains("empty"));
    }

    #[test]
    fn credential_and_key_debug_output_is_redacted() {
        let credential = Credentials::BitLockerPassword("secret-password".into());
        assert!(!format!("{credential:?}").contains("secret-password"));
        let luks = Credentials::LuksPassphrase("secret-passphrase".into());
        assert!(!format!("{luks:?}").contains("secret-passphrase"));
        let keyfile = Credentials::LuksKeyfile(vec![1, 2, 3, 4]);
        assert!(!format!("{keyfile:?}").contains("1, 2, 3, 4"));
        let key = VolumeKey::BitLocker {
            key_material: crate::bitlocker::BitLockerKeyMaterial {
                encryption_method: crate::bitlocker::METHOD_AES_256_CBC,
                key: zeroize::Zeroizing::new(vec![0x42u8; 32]),
                tweak_key: None,
            },
        };
        assert!(!format!("{key:?}").contains("66"));
        let luks_key = VolumeKey::LuksXts {
            key: Zeroizing::new(vec![0x42; 64]),
        };
        assert!(!format!("{luks_key:?}").contains("66"));
    }
}
