//! Read-only ATA/SMART TRIM capability reporting.
//!
//! TRIM (ATA DATA SET MANAGEMENT) lets an operating system tell a drive that
//! blocks no longer hold live data. A drive that honours TRIM may erase or
//! return zeroes for those blocks at any time, which is often fatal for deleted
//! file recovery on solid-state media. This module reports what the **drive**
//! advertises, parsed from either:
//!
//! * the optional `trim` object in `smartctl --json` output, and
//! * a raw 512-byte ATA IDENTIFY DEVICE block (used by unit tests and callers
//!   that already have IDENTIFY data).
//!
//! It never issues a TRIM command, never opens a device, and never invents
//! state. Capability is not the same as OS enablement or per-block history:
//! [`TrimCapability::recovery_note`] states that distinction explicitly so
//! reports cannot imply that deleted content was or was not actually trimmed.
//!
//! ATA field references (ATA8-ACS):
//!
//! * word 69 bit 14 - deterministic data in trimmed LBA range (DRAT)
//! * word 69 bit 5  - trimmed LBA range(s) return zeroed data when read (RZAT)
//! * word 169 bit 0 - Trim bit in DATA SET MANAGEMENT command supported
//! * word 217      - nominal media rotation rate (`1` = solid state, RPM otherwise)

use serde::{Deserialize, Serialize};

/// TRIM support reported by the drive itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrimSupport {
    /// The drive reports TRIM command support.
    Supported,
    /// The drive reports that TRIM is not supported.
    NotSupported,
    /// The available source did not report TRIM capability.
    NotReported,
}

impl TrimSupport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::NotSupported => "not_supported",
            Self::NotReported => "not_reported",
        }
    }
}

/// Drive-reported TRIM capability.
///
/// This records capability only. It does not establish whether the host OS
/// issues TRIM/discard to the device or whether any specific block was trimmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrimCapability {
    pub support: TrimSupport,
    /// Deterministic read after TRIM (DRAT): every read of a trimmed LBA returns
    /// the same value, though that value is not necessarily zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deterministic_read_after_trim: Option<bool>,
    /// Trimmed ranges read back as zeroes (RZAT/DZAT) when deterministic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reads_zero_after_trim: Option<bool>,
    /// Where the capability was read from (`smartctl`, `ata_identify`, ...).
    pub source: String,
    /// Short human-readable capability summary.
    pub summary: String,
}

impl TrimCapability {
    /// Build a capability record, deriving a consistent summary.
    pub fn new(
        support: TrimSupport,
        deterministic_read_after_trim: Option<bool>,
        reads_zero_after_trim: Option<bool>,
        source: impl Into<String>,
    ) -> Self {
        let source = source.into();
        let mut summary = match support {
            TrimSupport::Supported => "Drive reports TRIM command support".to_string(),
            TrimSupport::NotSupported => "Drive reports TRIM command not supported".to_string(),
            TrimSupport::NotReported => "Drive did not report TRIM capability".to_string(),
        };
        if support == TrimSupport::Supported {
            if deterministic_read_after_trim == Some(true) {
                summary.push_str(", deterministic read after trim (DRAT)");
                if reads_zero_after_trim == Some(true) {
                    summary.push_str(", trimmed blocks read as zeroes (RZAT)");
                } else if reads_zero_after_trim == Some(false) {
                    summary.push_str(", trimmed blocks are not guaranteed zeroed");
                }
            } else if deterministic_read_after_trim == Some(false) {
                summary.push_str(", non-deterministic read after trim");
            }
        }
        summary.push_str(&format!(" [source: {source}]"));
        Self {
            support,
            deterministic_read_after_trim,
            reads_zero_after_trim,
            source,
            summary,
        }
    }

    /// A capability record that says the source did not report TRIM state.
    pub fn not_reported(source: impl Into<String>) -> Self {
        Self::new(TrimSupport::NotReported, None, None, source)
    }

    /// Parse the `trim` object emitted by `smartctl --json` (smartmontools 7+):
    ///
    /// ```json
    /// { "trim": { "supported": true, "deterministic": true, "zeroed": true } }
    /// ```
    ///
    /// Returns `None` when the output has no `trim` object or it carries no
    /// usable boolean, because absence of the object is not evidence that TRIM
    /// is unsupported (NVMe and some USB bridges do not report it).
    pub fn from_smartctl_json(value: &serde_json::Value) -> Option<Self> {
        let trim = value.get("trim")?;
        let supported = trim.get("supported").and_then(|v| v.as_bool());
        let deterministic = trim.get("deterministic").and_then(|v| v.as_bool());
        let zeroed = trim.get("zeroed").and_then(|v| v.as_bool());
        if supported.is_none() && deterministic.is_none() && zeroed.is_none() {
            return None;
        }
        let support = match supported {
            Some(true) => TrimSupport::Supported,
            Some(false) => TrimSupport::NotSupported,
            None => TrimSupport::NotReported,
        };
        // smartctl computes deterministic/zeroed from the TRIM-supported bits;
        // do not repeat them as capability claims when TRIM is not supported.
        let (deterministic, zeroed) = if support == TrimSupport::Supported {
            (deterministic, zeroed)
        } else {
            (None, None)
        };
        Some(Self::new(support, deterministic, zeroed, "smartctl"))
    }

    /// Derive a capability record from a parsed ATA IDENTIFY DEVICE block.
    ///
    /// DRAT and RZAT are only meaningful together with TRIM support, so they
    /// are omitted when TRIM itself is not supported.
    pub fn from_identify(info: &AtaIdentifyInfo) -> Self {
        if info.trim_supported {
            let deterministic = info.deterministic_read_after_trim;
            let zeroed = deterministic && info.reads_zero_after_trim;
            Self::new(
                TrimSupport::Supported,
                Some(deterministic),
                Some(zeroed),
                "ata_identify",
            )
        } else {
            Self::new(TrimSupport::NotSupported, None, None, "ata_identify")
        }
    }

    /// Guidance for recovery planning. States capability and uncertainty; it
    /// never asserts that TRIM is enabled or that content was erased.
    pub fn recovery_note(&self, is_solid_state: Option<bool>) -> String {
        match (self.support, is_solid_state) {
            (TrimSupport::Supported, Some(false)) => {
                "Drive reports TRIM command support on rotational or bridge-translated media. \
                 If the host issues TRIM/discard, deleted blocks may be erased; image the drive \
                 before further use."
                    .into()
            }
            (TrimSupport::Supported, _) => {
                "Drive reports TRIM command support. If the host OS issues TRIM/discard to this \
                 device, deleted content may be erased or read back as zeroes without warning. \
                 Image the drive first and treat deleted content as at risk. This readout does \
                 not prove that TRIM is enabled or that any block was trimmed."
                    .into()
            }
            (TrimSupport::NotSupported, Some(true)) => {
                "Drive is solid-state but reports no TRIM command support. Deleted-data recovery \
                 may still succeed, though SSD wear-levelling and garbage collection can erase \
                 freed blocks independently of TRIM."
                    .into()
            }
            (TrimSupport::NotSupported, _) => {
                "Drive reports no TRIM command support; deleted data is not erased through the \
                 ATA TRIM command. Image the drive before further use."
                    .into()
            }
            (TrimSupport::NotReported, Some(true)) => {
                "Drive type is solid-state but TRIM capability was not reported. Deleted content \
                 may be erased by TRIM if the host issues it; treat TRIM state as unknown and \
                 image the drive before recovery attempts."
                    .into()
            }
            (TrimSupport::NotReported, _) => {
                "TRIM capability was not reported. Treat TRIM state as unknown; image the drive \
                 before recovery attempts."
                    .into()
            }
        }
    }
}

/// Result of parsing `rotation_rate` and device type from `smartctl --json`.
///
/// Returns `Some(true)` for solid-state media (`rotation_rate == 0` or an NVMe
/// device), `Some(false)` for a reported rotational speed, and `None` when the
/// output does not establish either.
pub fn solid_state_from_smartctl(value: &serde_json::Value) -> Option<bool> {
    if let Some(rate) = value.get("rotation_rate").and_then(|v| v.as_f64()) {
        if rate == 0.0 {
            return Some(true);
        }
        if rate > 0.0 {
            return Some(false);
        }
    }
    let device = value.get("device");
    let type_or_protocol = [
        device.and_then(|device| device.get("type")),
        device.and_then(|device| device.get("protocol")),
        value.get("device_type"),
    ];
    for kind in type_or_protocol
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str())
    {
        if kind.to_ascii_lowercase().contains("nvme") {
            return Some(true);
        }
    }
    None
}

/// Fields parsed from a 512-byte ATA IDENTIFY DEVICE block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtaIdentifyInfo {
    pub model: String,
    pub serial_number: String,
    pub firmware_revision: String,
    /// `Some(1)` identifies solid-state media; values above 1 are RPM; `None`
    /// when word 217 is zero or reserved.
    pub rotation_rate_raw: Option<u16>,
    /// Total addressable sectors, preferring the 48-bit words (100-103).
    pub total_sectors: u64,
    /// Word 169 bit 0: Trim bit in DATA SET MANAGEMENT command supported.
    pub trim_supported: bool,
    /// Word 69 bit 14: deterministic data in trimmed LBA range.
    pub deterministic_read_after_trim: bool,
    /// Word 69 bit 5: trimmed LBA ranges return zeroed data when read.
    pub reads_zero_after_trim: bool,
}

impl AtaIdentifyInfo {
    /// Interpret the rotation-rate word: `Some(true)` for solid-state media,
    /// `Some(false)` for a reported rotational speed, `None` if not reported.
    pub fn is_solid_state(&self) -> Option<bool> {
        match self.rotation_rate_raw {
            Some(1) => Some(true),
            Some(rpm) if rpm > 1 => Some(false),
            _ => None,
        }
    }
}

fn u16_le(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

/// Decode an ATA string field, where each 16-bit word is stored byte-swapped.
fn ata_string(data: &[u8], offset: usize, len: usize) -> String {
    let Some(bytes) = data.get(offset..offset.saturating_add(len)) else {
        return String::new();
    };
    let swapped: Vec<u8> = bytes
        .chunks_exact(2)
        .flat_map(|pair| [pair[1], pair[0]])
        .collect();
    let end = swapped
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(swapped.len());
    String::from_utf8_lossy(&swapped[..end]).trim().to_string()
}

/// Parse a raw 512-byte ATA IDENTIFY DEVICE block.
///
/// Returns `None` for short buffers, ATAPI packet devices (word 0 bit 15 set),
/// or all-zero buffers. Bounds are checked; arbitrary bytes cannot panic.
pub fn parse_identify_device(data: &[u8]) -> Option<AtaIdentifyInfo> {
    if data.len() < 512 || data[..512].iter().all(|&b| b == 0) {
        return None;
    }
    let general_config = u16_le(data, 0)?;
    if general_config & 0x8000 != 0 {
        // Bit 15 set indicates an ATAPI packet device rather than ATA.
        return None;
    }

    let serial_number = ata_string(data, 20, 20); // words 10-19
    let firmware_revision = ata_string(data, 46, 8); // words 23-26
    let model = ata_string(data, 54, 40); // words 27-46

    let additional_support = u16_le(data, 69 * 2)?;
    let deterministic_read_after_trim = additional_support & (1 << 14) != 0;
    let reads_zero_after_trim = additional_support & (1 << 5) != 0;

    let trim_supported = u16_le(data, 169 * 2)? & 0x0001 != 0;

    let rotation_word = u16_le(data, 217 * 2)?;
    let rotation_rate_raw = match rotation_word {
        0 => None,
        1 => Some(1),
        0x0401..=0xFFFE => Some(rotation_word),
        _ => None,
    };

    // Words 100-103: 48-bit total user addressable sectors.
    let lba48 = u64::from(u16_le(data, 100 * 2)?)
        | (u64::from(u16_le(data, 101 * 2)?) << 16)
        | (u64::from(u16_le(data, 102 * 2)?) << 32)
        | (u64::from(u16_le(data, 103 * 2)?) << 48);
    let lba28 = if lba48 != 0 {
        lba48
    } else {
        let low = u64::from(u16_le(data, 60 * 2)?);
        let high = u64::from(u16_le(data, 61 * 2)?);
        (high << 16) | low
    };

    Some(AtaIdentifyInfo {
        model,
        serial_number,
        firmware_revision,
        rotation_rate_raw,
        total_sectors: lba28,
        trim_supported,
        deterministic_read_after_trim,
        reads_zero_after_trim,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_ata_string(data: &mut [u8], offset: usize, len: usize, text: &str) {
        let mut padded = text.as_bytes().to_vec();
        padded.resize(len, b' ');
        for (i, pair) in padded.chunks_exact(2).enumerate() {
            data[offset + i * 2] = pair[1];
            data[offset + i * 2 + 1] = pair[0];
        }
    }

    fn identify_fixture(
        model: &str,
        trim: bool,
        drat: bool,
        rzat: bool,
        rotation: u16,
        sectors: u64,
    ) -> Vec<u8> {
        let mut data = vec![0u8; 512];
        data[0..2].copy_from_slice(&0x0040u16.to_le_bytes());
        set_ata_string(&mut data, 20, 20, "SN123456");
        set_ata_string(&mut data, 46, 8, "FW1.0");
        set_ata_string(&mut data, 54, 40, model);
        let mut word69 = 0u16;
        if drat {
            word69 |= 1 << 14;
        }
        if rzat {
            word69 |= 1 << 5;
        }
        data[138..140].copy_from_slice(&word69.to_le_bytes());
        let word169: u16 = if trim { 0x0001 } else { 0x0000 };
        data[338..340].copy_from_slice(&word169.to_le_bytes());
        data[434..436].copy_from_slice(&rotation.to_le_bytes());
        data[200..202].copy_from_slice(&(sectors as u16).to_le_bytes());
        data[202..204].copy_from_slice(&((sectors >> 16) as u16).to_le_bytes());
        data[204..206].copy_from_slice(&((sectors >> 32) as u16).to_le_bytes());
        data[206..208].copy_from_slice(&((sectors >> 48) as u16).to_le_bytes());
        data
    }

    #[test]
    fn parses_identify_strings_trim_bits_and_rotation() {
        let data = identify_fixture(
            "Relift Test SSD",
            true,
            true,
            true,
            1,
            0x0000_1234_5678_9ABC,
        );
        let info = parse_identify_device(&data).expect("valid identify");
        assert_eq!(info.model, "Relift Test SSD");
        assert_eq!(info.serial_number, "SN123456");
        assert_eq!(info.firmware_revision, "FW1.0");
        assert!(info.trim_supported);
        assert!(info.deterministic_read_after_trim);
        assert!(info.reads_zero_after_trim);
        assert_eq!(info.total_sectors, 0x0000_1234_5678_9ABC);
        assert_eq!(info.is_solid_state(), Some(true));

        let trim = TrimCapability::from_identify(&info);
        assert_eq!(trim.support, TrimSupport::Supported);
        assert_eq!(trim.deterministic_read_after_trim, Some(true));
        assert_eq!(trim.reads_zero_after_trim, Some(true));
        assert!(trim.summary.contains("RZAT"));
        assert_eq!(trim.source, "ata_identify");
    }

    #[test]
    fn identify_reports_non_trim_rotational_drive() {
        let data = identify_fixture("Spinning Disk", false, true, true, 7200, 0);
        let info = parse_identify_device(&data).expect("valid identify");
        assert!(!info.trim_supported);
        assert_eq!(info.is_solid_state(), Some(false));
        let cap = TrimCapability::from_identify(&info);
        assert_eq!(cap.support, TrimSupport::NotSupported);
        assert_eq!(cap.deterministic_read_after_trim, None);
        assert_eq!(cap.reads_zero_after_trim, None);
        assert!(cap.recovery_note(Some(false)).contains("no TRIM"));
        assert!(!cap
            .recovery_note(Some(false))
            .contains("may be erased by TRIM"));
    }

    #[test]
    fn identify_falls_back_to_lba28_and_rejects_invalid_blocks() {
        let mut data = identify_fixture("Legacy Disk", false, false, false, 0, 0);
        let sectors: u32 = 4_194_304;
        data[120..122].copy_from_slice(&(sectors as u16).to_le_bytes());
        data[122..124].copy_from_slice(&((sectors >> 16) as u16).to_le_bytes());
        let info = parse_identify_device(&data).expect("valid identify");
        assert_eq!(info.total_sectors, u64::from(sectors));
        assert_eq!(info.is_solid_state(), None);

        assert!(parse_identify_device(&[0u8; 256]).is_none());
        assert!(parse_identify_device(&[0u8; 512]).is_none());
        let mut atapi = identify_fixture("ATAPI", false, false, false, 0, 0);
        atapi[1] = 0x80; // word 0 bit 15
        assert!(parse_identify_device(&atapi).is_none());
    }

    #[test]
    fn parses_smartctl_trim_object() {
        let supported = serde_json::json!({
            "trim": { "supported": true, "deterministic": true, "zeroed": true }
        });
        let cap = TrimCapability::from_smartctl_json(&supported).expect("trim object");
        assert_eq!(cap.support, TrimSupport::Supported);
        assert_eq!(cap.deterministic_read_after_trim, Some(true));
        assert_eq!(cap.reads_zero_after_trim, Some(true));
        assert!(cap.summary.contains("deterministic"));
        assert!(cap.summary.contains("zeroes"));

        let non_deterministic = serde_json::json!({
            "trim": { "supported": true, "deterministic": false, "zeroed": false }
        });
        let cap = TrimCapability::from_smartctl_json(&non_deterministic).unwrap();
        assert_eq!(cap.deterministic_read_after_trim, Some(false));
        assert_eq!(cap.reads_zero_after_trim, Some(false));
        assert!(cap.summary.contains("non-deterministic"));

        let unsupported = serde_json::json!({
            "trim": { "supported": false, "deterministic": true, "zeroed": true }
        });
        let cap = TrimCapability::from_smartctl_json(&unsupported).unwrap();
        assert_eq!(cap.support, TrimSupport::NotSupported);
        assert_eq!(cap.deterministic_read_after_trim, None);
        assert_eq!(cap.reads_zero_after_trim, None);

        assert!(TrimCapability::from_smartctl_json(&serde_json::json!({})).is_none());
        assert!(TrimCapability::from_smartctl_json(&serde_json::json!({ "trim": {} })).is_none());
    }

    #[test]
    fn detects_solid_state_from_smartctl() {
        assert_eq!(
            solid_state_from_smartctl(&serde_json::json!({ "rotation_rate": 0 })),
            Some(true)
        );
        assert_eq!(
            solid_state_from_smartctl(&serde_json::json!({ "rotation_rate": 7200 })),
            Some(false)
        );
        assert_eq!(
            solid_state_from_smartctl(&serde_json::json!({ "device": { "type": "nvme" } })),
            Some(true)
        );
        assert_eq!(
            solid_state_from_smartctl(&serde_json::json!({ "device": { "type": "sat" } })),
            None
        );
    }

    #[test]
    fn recovery_note_is_explicitly_about_capability_not_observed_trim() {
        let cap = TrimCapability::new(TrimSupport::Supported, Some(true), Some(true), "test");
        let note = cap.recovery_note(Some(true));
        assert!(note.contains("does not prove"));
        assert!(note.contains("at risk"));
        let unknown = TrimCapability::not_reported("test").recovery_note(None);
        assert!(unknown.contains("unknown"));
        assert!(!unknown.contains("not trimmed"));
    }
}
