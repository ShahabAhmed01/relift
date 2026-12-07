//! Encrypted-volume detection and the fail-closed decrypted-source boundary.
//!
//! Credential-based BitLocker, LUKS and FileVault unlock is **not currently
//! supported**. Relift does not ship speculative decryption implementations:
//! BitLocker's diffuser/key-metadata rules and XTS variants require independent
//! OS-produced known-answer fixtures before any decrypted bytes can be trusted.
//!
//! Relift never cracks passwords, bypasses encryption, or modifies the source.

use crate::error::{Error, Result};
use crate::source::{ReadOnlySource, SourceIdentity};

/// Kinds of encrypted volumes Relift can detect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionKind {
    BitLocker,
    Luks1,
    Luks2,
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

/// Credentials supplied by a caller for a future, independently validated
/// unlock implementation. They are never logged or persisted by this module.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Credentials {
    BitLockerRecoveryKey(String),
    BitLockerPassword(String),
    LuksPassphrase(String),
    LuksKeyfile(Vec<u8>),
    ApfsPassword(String),
    RawKey(String),
}

/// Opaque key material reserved for a future validated decryptor.
#[derive(Debug, Clone)]
pub enum VolumeKey {
    BitLockerFvek { fvek: [u8; 32] },
    LuksXts { data_key: Vec<u8> },
    ApfsXts { key: [u8; 32], tweak_key: [u8; 32] },
}

/// Key material and metadata for a future decrypted source.
#[derive(Debug, Clone)]
pub struct UnlockedVolume {
    pub kind: EncryptionKind,
    pub method: String,
    pub key: VolumeKey,
}

/// Placeholder for a future validated read-only decrypted view.
///
/// Construction and reads currently fail closed. Keeping this boundary explicit
/// prevents callers from mistaking speculative cipher round-trips for BitLocker,
/// LUKS, or FileVault interoperability.
#[allow(missing_debug_implementations)]
pub struct DecryptedSource {
    inner_identity: SourceIdentity,
}

impl DecryptedSource {
    pub fn new(_inner: Box<dyn ReadOnlySource>, unlocked: &UnlockedVolume) -> Result<Self> {
        Err(Error::not_implemented(format!(
            "{} decrypted reads are disabled pending independent known-answer media validation",
            unlocked.kind
        )))
    }
}

impl ReadOnlySource for DecryptedSource {
    fn len(&self) -> u64 {
        self.inner_identity.size
    }

    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize> {
        Err(Error::not_implemented(
            "decrypted reads are disabled pending independent known-answer media validation",
        ))
    }

    fn identity(&self) -> SourceIdentity {
        self.inner_identity.clone()
    }
}

/// Credential unlock always fails closed until valid and invalid OS-produced
/// fixtures establish complete key-metadata and sector-decryption correctness.
pub fn unlock(
    kind: EncryptionKind,
    _source: &dyn ReadOnlySource,
    _credentials: &Credentials,
) -> Result<UnlockedVolume> {
    Err(Error::not_implemented(format!(
        "{kind} credential unlock is not supported; convert or unlock a copy with a validated external tool first"
    )))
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
    // APFS container/volume magic alone is not evidence of FileVault.
    None
}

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
    fn every_unlock_and_decrypted_source_construction_fails_closed() {
        let source = BufferSource::new(vec![0u8; 64]);
        for kind in [
            EncryptionKind::BitLocker,
            EncryptionKind::Luks1,
            EncryptionKind::Luks2,
            EncryptionKind::ApfsFileVault,
        ] {
            assert!(matches!(
                unlock(kind, &source, &Credentials::RawKey("00".into())),
                Err(Error::NotImplemented(_))
            ));
            let unlocked = UnlockedVolume {
                kind,
                method: "unvalidated test input".into(),
                key: VolumeKey::LuksXts {
                    data_key: vec![0; 64],
                },
            };
            assert!(matches!(
                DecryptedSource::new(Box::new(source.clone()), &unlocked),
                Err(Error::NotImplemented(_))
            ));
        }
    }
}
