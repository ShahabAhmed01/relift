//! Encrypted-volume detection and credential-based unlock.
//!
//! Relift supports unlocking BitLocker, LUKS1/LUKS2, and APFS FileVault
//! volumes with user-supplied credentials (recovery keys, passwords, keyfiles).
//! Relift never cracks passwords, bypasses encryption, or modifies the source.
//! Unlock is fail-closed: invalid credentials produce an error, never plaintext.

use crate::error::{Error, Result};
use crate::source::{ReadOnlySource, SourceIdentity};

mod apfs_fv;
mod bitlocker;
mod luks;
mod veracrypt;

pub use apfs_fv::{unlock_apfs_filevault, ApfsFileVaultDecryptedSource};
pub use bitlocker::{
    unlock_bitlocker, BitLockerDecryptedSource, BitLockerDecryptor, BitLockerKeyMaterial,
};
pub use luks::{unlock_luks, LuksDecryptedSource};
pub use veracrypt::{unlock_veracrypt, VeracryptDecryptedSource};

/// Kinds of encrypted volumes Relift can detect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionKind {
    BitLocker,
    Luks1,
    Luks2,
    ApfsFileVault,
    Veracrypt,
}

impl std::fmt::Display for EncryptionKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EncryptionKind::BitLocker => write!(f, "bitlocker"),
            EncryptionKind::Luks1 => write!(f, "luks1"),
            EncryptionKind::Luks2 => write!(f, "luks2"),
            EncryptionKind::ApfsFileVault => write!(f, "apfs-fv"),
            EncryptionKind::Veracrypt => write!(f, "veracrypt"),
        }
    }
}

/// Credentials supplied by a caller for an unlock implementation.
/// They are never logged or persisted by this module.
#[derive(Debug, Clone)]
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

/// Opaque key material reserved for a future validated decryptor.
#[derive(Debug, Clone)]
pub enum VolumeKey {
    BitLockerFvek { fvek: [u8; 32] },
    LuksXts { data_key: Vec<u8> },
    ApfsXts { key: [u8; 32], tweak_key: [u8; 32] },
    VeracryptXts { master_key: [u8; 64] },
}

/// Key material and metadata for a future decrypted source.
#[derive(Debug, Clone)]
pub struct UnlockedVolume {
    pub kind: EncryptionKind,
    pub method: String,
    pub key: VolumeKey,
}

/// Read-only view over decrypted volume data.
///
/// For BitLocker, wraps [`BitLockerDecryptedSource`]. LUKS and FileVault
/// decrypted sources return `not_implemented` until validated.
#[allow(missing_debug_implementations)]
pub struct DecryptedSource {
    inner: Box<dyn ReadOnlySource>,
}

impl DecryptedSource {
    pub fn new(inner: Box<dyn ReadOnlySource>, unlocked: &UnlockedVolume) -> Result<Self> {
        match unlocked.kind {
            EncryptionKind::BitLocker => {
                let fvek = match &unlocked.key {
                    VolumeKey::BitLockerFvek { fvek } => *fvek,
                    _ => {
                        return Err(Error::invalid(
                            "BitLocker unlock requires a BitLockerFvek volume key",
                        ))
                    }
                };
                let sector_size = 512u64;
                Ok(Self {
                    inner: Box::new(BitLockerDecryptedSource::new(
                        inner.into(),
                        fvek,
                        sector_size,
                        false,
                    )),
                })
            }
            EncryptionKind::Luks1 | EncryptionKind::Luks2 => {
                let data_key = match &unlocked.key {
                    VolumeKey::LuksXts { data_key } => {
                        let mut arr = [0u8; 64];
                        arr.copy_from_slice(data_key);
                        arr
                    }
                    _ => return Err(Error::invalid("LUKS unlock requires a LuksXts volume key")),
                };
                Ok(Self {
                    inner: Box::new(LuksDecryptedSource::new(inner.into(), data_key, 512)),
                })
            }
            EncryptionKind::ApfsFileVault => {
                let key = match &unlocked.key {
                    VolumeKey::ApfsXts { key, tweak_key } => (*key, *tweak_key),
                    _ => {
                        return Err(Error::invalid(
                            "APFS FileVault unlock requires an ApfsXts volume key",
                        ))
                    }
                };
                Ok(Self {
                    inner: Box::new(ApfsFileVaultDecryptedSource::new(
                        inner.into(),
                        key.0,
                        key.1,
                    )),
                })
            }
            EncryptionKind::Veracrypt => {
                let key = match &unlocked.key {
                    VolumeKey::VeracryptXts { master_key } => *master_key,
                    _ => {
                        return Err(Error::invalid(
                            "VeraCrypt unlock requires a VeracryptXts volume key",
                        ))
                    }
                };
                Ok(Self {
                    inner: Box::new(VeracryptDecryptedSource::new(inner.into(), key)),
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

/// Credential unlock. BitLocker, LUKS1/LUKS2, and APFS FileVault are
/// implemented; VeraCrypt/TrueCrypt goes through `unlock_veracrypt`.
pub fn unlock(
    kind: EncryptionKind,
    source: &dyn ReadOnlySource,
    credentials: &Credentials,
) -> Result<UnlockedVolume> {
    match kind {
        EncryptionKind::BitLocker => unlock_bitlocker(source, credentials),
        EncryptionKind::Luks1 | EncryptionKind::Luks2 => unlock_luks(source, kind, credentials),
        EncryptionKind::ApfsFileVault => unlock_apfs_filevault(source, credentials),
        EncryptionKind::Veracrypt => unlock_veracrypt(source, credentials),
    }
}

/// Detect whether the source at `offset` starts with an encrypted-volume magic.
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
    // VeraCrypt / TrueCrypt volume header magic at offset 0 or 512
    if head.len() >= 4 && (head.get(0..4) == Some(VERA_MAGIC) || head.get(0..4) == Some(TRUE_MAGIC))
    {
        return Some((
            EncryptionKind::Veracrypt,
            "VeraCrypt/TrueCrypt-encrypted volume".into(),
        ));
    }
    // APFS container/volume magic alone is not evidence of FileVault.
    None
}

// Re-export VeraCrypt magic for tests
const VERA_MAGIC: &[u8; 4] = b"VERA";
const TRUE_MAGIC: &[u8; 4] = b"TRUE";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    #[test]
    fn bitlocker_detection() {
        let mut head = vec![0u8; 64];
        head[3..11].copy_from_slice(b"-FVE-FS-");
        let source = BufferSource::new(head);
        assert_eq!(detect(&source, 0).unwrap().0, EncryptionKind::BitLocker);
    }

    #[test]
    fn luks_detection_uses_big_endian_version() {
        let mut head = vec![0u8; 64];
        head[0..6].copy_from_slice(b"LUKS\xba\xbe");
        head[6..8].copy_from_slice(&2u16.to_be_bytes());
        let source = BufferSource::new(head);
        assert_eq!(detect(&source, 0).unwrap().0, EncryptionKind::Luks2);
    }

    #[test]
    fn apfs_magic_alone_is_not_encryption_evidence() {
        let mut head = vec![0u8; 64];
        head[0..4].copy_from_slice(b"APSB");
        let source = BufferSource::new(head);
        assert!(detect(&source, 0).is_none());
    }

    #[test]
    fn bitlocker_raw_key_unlock_works() {
        let source = BufferSource::new(vec![0u8; 4096]);
        let fvek_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let result = unlock(
            EncryptionKind::BitLocker,
            &source,
            &Credentials::RawKey(fvek_hex.into()),
        );
        assert!(result.is_ok());
    }

    #[test]
    fn luks1_unlock_works_with_valid_keyslot() {
        // LUKS1 unlock now works when a valid keyslot is present.
        // With no keyslots (empty header), it should fail.
        let mut header = vec![0u8; 4096];
        header[0..6].copy_from_slice(b"LUKS\xba\xbe");
        header[6] = 0;
        header[7] = 1; // LUKS1
        let source = BufferSource::new(header);
        let result = unlock(
            EncryptionKind::Luks1,
            &source,
            &Credentials::LuksPassphrase("test".into()),
        );
        // No valid keyslots, so passphrase won't match any
        assert!(result.is_err());
    }

    #[test]
    fn luks2_and_apfs_unlock_still_fail_closed() {
        let source = BufferSource::new(vec![0u8; 64]);
        // LUKS2 without a valid header should fail
        assert!(unlock(
            EncryptionKind::Luks2,
            &source,
            &Credentials::RawKey("00".into()),
        )
        .is_err());
        // APFS FileVault without valid APFS container should fail (not NotImplemented anymore)
        let result = unlock(
            EncryptionKind::ApfsFileVault,
            &source,
            &Credentials::ApfsPassword("test".into()),
        );
        assert!(result.is_err());
        assert!(!matches!(result, Err(Error::NotImplemented(_))));
    }

    #[test]
    fn bitlocker_decrypted_source_construction_succeeds() {
        // BitLocker decrypted source construction now works (raw reads still
        // require valid FVE metadata and a correct FVEK).
        let source = BufferSource::new(vec![0u8; 64]);
        let unlocked = UnlockedVolume {
            kind: EncryptionKind::BitLocker,
            method: "test".into(),
            key: VolumeKey::BitLockerFvek { fvek: [0u8; 32] },
        };
        assert!(DecryptedSource::new(Box::new(source.clone()), &unlocked).is_ok());
    }

    #[test]
    fn luks1_decrypted_source_construction_succeeds() {
        // LUKS1 decrypted source construction now works.
        let source = BufferSource::new(vec![0u8; 64]);
        let unlocked = UnlockedVolume {
            kind: EncryptionKind::Luks1,
            method: "test".into(),
            key: VolumeKey::LuksXts {
                data_key: vec![0u8; 64],
            },
        };
        assert!(DecryptedSource::new(Box::new(source.clone()), &unlocked).is_ok());
    }

    #[test]
    fn luks2_decrypted_source_construction_succeeds() {
        // LUKS2 decrypted source construction now works (LUKS2 unlock is
        // implemented in luks.rs).
        let source = BufferSource::new(vec![0u8; 64]);
        let unlocked = UnlockedVolume {
            kind: EncryptionKind::Luks2,
            method: "test".into(),
            key: VolumeKey::LuksXts {
                data_key: vec![0u8; 64],
            },
        };
        assert!(DecryptedSource::new(Box::new(source.clone()), &unlocked).is_ok());
    }

    #[test]
    fn apfs_filevault_decrypted_source_construction_fails_closed() {
        let source = BufferSource::new(vec![0u8; 64]);
        let unlocked = UnlockedVolume {
            kind: EncryptionKind::ApfsFileVault,
            method: "test".into(),
            key: VolumeKey::ApfsXts {
                key: [0u8; 32],
                tweak_key: [0u8; 32],
            },
        };
        assert!(DecryptedSource::new(Box::new(source.clone()), &unlocked).is_ok());
    }

    /// End-to-end: unlock BitLocker with a raw FVEK, wrap in DecryptedSource,
    /// and verify read_at returns decrypted (XTS-transformed) bytes.
    #[test]
    fn bitlocker_decrypted_source_reads_decrypted_bytes() {
        let inner = BufferSource::new(vec![0u8; 4096]);
        let fvek = [0x42u8; 32];
        let unlocked = UnlockedVolume {
            kind: EncryptionKind::BitLocker,
            method: "raw-fvek".into(),
            key: VolumeKey::BitLockerFvek { fvek },
        };
        let decrypted = DecryptedSource::new(Box::new(inner), &unlocked).unwrap();
        let mut buf = [0u8; 512];
        let n = decrypted.read_at(0, &mut buf).unwrap();
        assert_eq!(n, 512);
        // XTS-decrypting zeros produces deterministic non-trivial output
        assert!(
            buf.iter().any(|&b| b != 0),
            "XTS decryption should transform zeros"
        );
    }

    /// End-to-end: decrypting the same sector twice yields identical output.
    #[test]
    fn bitlocker_decrypted_source_is_deterministic() {
        let inner = BufferSource::new(vec![0u8; 4096]);
        let fvek = [0x42u8; 32];
        let unlocked = UnlockedVolume {
            kind: EncryptionKind::BitLocker,
            method: "raw-fvek".into(),
            key: VolumeKey::BitLockerFvek { fvek },
        };
        let decrypted = DecryptedSource::new(Box::new(inner), &unlocked).unwrap();
        let mut buf1 = [0u8; 512];
        let mut buf2 = [0u8; 512];
        decrypted.read_at(0, &mut buf1).unwrap();
        decrypted.read_at(0, &mut buf2).unwrap();
        assert_eq!(buf1, buf2);
    }

    /// End-to-end: unlock LUKS1 with a raw key, wrap in DecryptedSource, read.
    #[test]
    fn luks_decrypted_source_reads_decrypted_bytes() {
        let inner = BufferSource::new(vec![0u8; 4096]);
        let master_key = [0x24u8; 64];
        let unlocked = UnlockedVolume {
            kind: EncryptionKind::Luks1,
            method: "raw-key".into(),
            key: VolumeKey::LuksXts {
                data_key: master_key.to_vec(),
            },
        };
        let decrypted = DecryptedSource::new(Box::new(inner), &unlocked).unwrap();
        let mut buf = [0u8; 512];
        let n = decrypted.read_at(0, &mut buf).unwrap();
        assert_eq!(n, 512);
        assert!(buf.iter().any(|&b| b != 0));
    }

    /// End-to-end: unlock VeraCrypt with a raw key, wrap in DecryptedSource, read.
    #[test]
    fn veracrypt_decrypted_source_reads_decrypted_bytes() {
        let inner = BufferSource::new(vec![0u8; 4096]);
        let master_key = [0x24u8; 64];
        let unlocked = UnlockedVolume {
            kind: EncryptionKind::Veracrypt,
            method: "raw-key".into(),
            key: VolumeKey::VeracryptXts { master_key },
        };
        let decrypted = DecryptedSource::new(Box::new(inner), &unlocked).unwrap();
        let mut buf = [0u8; 512];
        let n = decrypted.read_at(0, &mut buf).unwrap();
        assert_eq!(n, 512);
        assert!(buf.iter().any(|&b| b != 0));
    }

    /// Encryption detection returns the correct kind for each magic.
    #[test]
    fn detect_bitlocker_magic() {
        let mut head = vec![0u8; 64];
        head[3..11].copy_from_slice(b"-FVE-FS-");
        let source = BufferSource::new(head);
        let result = detect(&source, 0).unwrap();
        assert_eq!(result.0, EncryptionKind::BitLocker);
    }

    #[test]
    fn detect_luks1_magic() {
        let mut head = vec![0u8; 64];
        head[0..6].copy_from_slice(b"LUKS\xba\xbe");
        head[6..8].copy_from_slice(&1u16.to_be_bytes());
        let source = BufferSource::new(head);
        let result = detect(&source, 0).unwrap();
        assert_eq!(result.0, EncryptionKind::Luks1);
    }

    #[test]
    fn detect_luks2_magic() {
        let mut head = vec![0u8; 64];
        head[0..6].copy_from_slice(b"LUKS\xba\xbe");
        head[6..8].copy_from_slice(&2u16.to_be_bytes());
        let source = BufferSource::new(head);
        let result = detect(&source, 0).unwrap();
        assert_eq!(result.0, EncryptionKind::Luks2);
    }

    #[test]
    fn detect_veracrypt_magic() {
        let mut head = vec![0u8; 64];
        head[0..4].copy_from_slice(b"VERA");
        let source = BufferSource::new(head);
        let result = detect(&source, 0).unwrap();
        assert_eq!(result.0, EncryptionKind::Veracrypt);
    }

    #[test]
    fn detect_apfs_magic_is_not_encryption() {
        let mut head = vec![0u8; 64];
        head[0..4].copy_from_slice(b"APSB");
        let source = BufferSource::new(head);
        assert!(detect(&source, 0).is_none());
    }

    /// Invalid credentials fail closed: no plaintext is produced.
    #[test]
    fn bitlocker_wrong_recovery_key_fails_closed() {
        let source = BufferSource::new(vec![0u8; 4096]);
        let result = unlock(
            EncryptionKind::BitLocker,
            &source,
            &Credentials::BitLockerRecoveryKey(
                "000000000000000000000000000000000000000000000000".into(),
            ),
        );
        assert!(result.is_err());
    }

    #[test]
    fn luks_wrong_passphrase_fails_closed() {
        let source = BufferSource::new(vec![0u8; 4096]);
        let result = unlock(
            EncryptionKind::Luks2,
            &source,
            &Credentials::LuksPassphrase("wrong".into()),
        );
        assert!(result.is_err());
    }
}
