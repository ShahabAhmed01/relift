//! Encrypted-volume signature detection.
//!
//! Credential-based unlock and plaintext recovery are **not implemented**. An
//! earlier experimental implementation accepted unauthenticated key material
//! and did not model the real payload layouts. It has been removed from the
//! compiled recovery path rather than allowed to return plausible-looking but
//! incorrect plaintext. Unlock or convert a separate copy with a validated
//! external tool, then scan that plaintext copy.
//!
//! Relift never cracks passwords, bypasses encryption, or modifies the source.

use std::fmt;

use crate::error::{Error, Result};
use crate::source::{ReadOnlySource, SourceIdentity};

pub const UNLOCK_UNAVAILABLE: &str = "encrypted-volume unlock/decryption is not implemented; unlock or convert a separate copy with a validated external tool, then scan the plaintext copy";

/// Kinds of encrypted volumes Relift can identify or accept as a legacy API
/// selector. A selector is not a claim that decryption is available.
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

/// Credential variants retained so existing callers receive an explicit
/// unsupported error instead of silently changing CLI shape. Their `Debug`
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

/// Legacy key-material DTO. No key variant is accepted for recovery by this
/// build. `Debug` never prints key bytes.
#[derive(Clone)]
pub enum VolumeKey {
    BitLockerFvek { fvek: [u8; 32] },
    LuksXts { data_key: Vec<u8> },
    ApfsXts { key: [u8; 32], tweak_key: [u8; 32] },
    VeracryptXts { master_key: [u8; 64] },
}

impl fmt::Debug for VolumeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BitLockerFvek { .. } => "BitLockerFvek([redacted])",
            Self::LuksXts { .. } => "LuksXts([redacted])",
            Self::ApfsXts { .. } => "ApfsXts([redacted])",
            Self::VeracryptXts { .. } => "VeracryptXts([redacted])",
        })
    }
}

/// Legacy result DTO retained for source compatibility. The public unlock
/// entry points below cannot construct it in this build.
#[derive(Clone)]
pub struct UnlockedVolume {
    pub kind: EncryptionKind,
    pub method: String,
    pub key: VolumeKey,
}

impl fmt::Debug for UnlockedVolume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedVolume")
            .field("kind", &self.kind)
            .field("method", &self.method)
            .field("key", &self.key)
            .finish()
    }
}

/// Fail-closed placeholder for the former decrypted source adapter.
///
/// The type remains so downstream code gets a useful error at the construction
/// boundary. It cannot be constructed through the public API in this build.
#[allow(missing_debug_implementations)]
pub struct DecryptedSource {
    inner: Box<dyn ReadOnlySource>,
}

impl DecryptedSource {
    pub fn new(_inner: Box<dyn ReadOnlySource>, _unlocked: &UnlockedVolume) -> Result<Self> {
        Err(Error::NotImplemented(UNLOCK_UNAVAILABLE.into()))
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

/// Encrypted-volume unlock is unavailable. This function never inspects or
/// returns credentials and cannot report success from unauthenticated bytes.
pub fn unlock(
    _kind: EncryptionKind,
    _source: &dyn ReadOnlySource,
    _credentials: &Credentials,
) -> Result<UnlockedVolume> {
    Err(Error::NotImplemented(UNLOCK_UNAVAILABLE.into()))
}

/// Legacy APFS entry point, disabled for the same reason as [`unlock`].
pub fn unlock_apfs_filevault(
    _source: &dyn ReadOnlySource,
    _credentials: &Credentials,
) -> Result<UnlockedVolume> {
    Err(Error::NotImplemented(UNLOCK_UNAVAILABLE.into()))
}

/// Legacy VeraCrypt entry point, disabled for the same reason as [`unlock`].
pub fn unlock_veracrypt(
    _source: &dyn ReadOnlySource,
    _credentials: &Credentials,
) -> Result<UnlockedVolume> {
    Err(Error::NotImplemented(UNLOCK_UNAVAILABLE.into()))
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
        // a password unlocked anything. The former sliding-window decryptor
        // accepted the first non-zero random plaintext as an FVEK here.
        let mut image = vec![0u8; 0x5000];
        image[0x4000..0x4008].copy_from_slice(b"-FVE-FS-");
        let source = BufferSource::new(image);
        let result = unlock(
            EncryptionKind::BitLocker,
            &source,
            &Credentials::BitLockerPassword("definitely-not-the-password".into()),
        );
        assert!(
            matches!(result, Err(Error::NotImplemented(_))),
            "unvalidated credential recovery must remain disabled: {result:?}"
        );
    }

    #[test]
    fn unvalidated_decrypted_sources_cannot_be_constructed() {
        let source = BufferSource::new(vec![0u8; 4096]);
        let unlocked = UnlockedVolume {
            kind: EncryptionKind::BitLocker,
            method: "test-only-key-material".into(),
            key: VolumeKey::BitLockerFvek { fvek: [0x42; 32] },
        };
        let result = DecryptedSource::new(Box::new(source), &unlocked);
        assert!(
            matches!(result, Err(Error::NotImplemented(_))),
            "raw key bytes alone do not establish a valid encrypted-volume layout"
        );
    }

    #[test]
    fn credential_and_key_debug_output_is_redacted() {
        let credential = Credentials::BitLockerPassword("secret-password".into());
        assert!(!format!("{credential:?}").contains("secret-password"));
        let key = VolumeKey::BitLockerFvek { fvek: [0x42; 32] };
        assert!(!format!("{key:?}").contains("66"));
    }
}
