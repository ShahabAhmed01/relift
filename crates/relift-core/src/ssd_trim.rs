//! SSD TRIM status and drive health reporting.
//!
//! Relift queries SMART data from the drive and reports TRIM support status,
//! allowing examiners to assess per-file recoverability. When TRIM is enabled
//! on an SSD, deleted files may be permanently zeroed by the controller,
//! making recovery impossible. When TRIM is disabled or unsupported, deleted
//! files may still be recoverable.
//!
//! This module does NOT issue TRIM commands - it only reads existing SMART
//! data and reports what the drive reports about TRIM support.

use std::path::Path;

use crate::candidate::Candidate;
use crate::error::Result;
use crate::fs::VolumeRef;
use crate::source::ReadOnlySource;

/// SMART attribute IDs for common SSD attributes.
const SMART_ID_TEMPERATURE: u8 = 194;
const SMART_ID_REALLOCATED_SECTOR_COUNT: u8 = 5;
const SMART_ID_REALLOCATED_EVENT_COUNT: u8 = 196;
const SMART_ID_CURRENT_PENDING_SECTOR: u8 = 197;
const SMART_ID_OFFLINE_UNCORRECTABLE: u8 = 198;
const SMART_ID_UDMA_CRC_ERROR_COUNT: u8 = 184;
const SMART_ID_PERCENT_LIFE_REMAINING: u8 = 231;
const SMART_ID_MEDIA_WEAROUT_INDICATOR: u8 = 233;
const SMART_ID_TOTAL_LBA_WRITTEN: u8 = 242;
const SMART_ID_TOTAL_LBA_READ: u8 = 243;

// TRIM-related SMART attributes (vendor-specific, but commonly used):
const SMART_ID_TRIM_COUNT: u8 = 234; // Some vendors use this for TRIM count

/// SSD/ATA device identification data (512 bytes from IDENTIFY DEVICE command).
#[derive(Debug, Clone)]
pub struct AtaIdentifyDevice {
    /// General configuration word.
    pub general_config: u16,
    /// Number of logical cylinders.
    pub logical_cylinders: u16,
    /// Number of logical heads.
    pub logical_heads: u16,
    /// Number of logical sectors per track.
    pub logical_sectors_per_track: u16,
    /// Total logical sectors (LBA).
    pub logical_sectors: u64,
    /// Device name/model.
    pub model: String,
    /// Serial number.
    pub serial_number: String,
    /// Firmware revision.
    pub firmware_revision: String,
    /// Maximum LBA (48-bit).
    pub max_lba_48: u64,
    /// TRIM/DATA SET MANAGEMENT support.
    pub supports_trim: bool,
    /// Deterministic read after TRIM (DRAT) support.
    pub supports_deterministic_read_after_trim: bool,
}

/// Parse an ATA IDENTIFY DEVICE data block (512 bytes).
pub fn parse_ata_identify_device(data: &[u8]) -> Option<AtaIdentifyDevice> {
    if data.len() < 256 {
        return None;
    }

    // Word 0: General configuration
    let general_config = u16_le(data, 0);
    let is_ata = general_config & 0x8000 == 0;

    if !is_ata {
        return None;
    }

    // Words 27-46: Serial number (20 bytes, ASCII)
    let serial_number = extract_string(&data[54..74]);

    // Words 47-48: Capabilities (contains LBA support)
    let capabilities = u16_le(data, 47);
    let capabilities2 = u16_le(data, 48);
    let supports_lba = capabilities2 & 0x0002 != 0;

    // Words 49-51: Features/capabilities
    let features = u16_le(data, 49);
    let features2 = u16_le(data, 50);
    let features3 = u16_le(data, 51);

    // Words 54-58: Model number (40 bytes)
    let model = extract_string(&data[108..126]);

    // Words 106: Sector size (logical)
    let logical_sector_size_log2 = u16_le(data, 106) & 0x000F;
    let logical_sector_size = 512 * (1 << logical_sector_size_log2);

    // Words 107: Physical sector size log2
    let physical_sector_size_log2 = u16_le(data, 107) & 0x000F;
    let physical_sector_size = 512 * (1 << physical_sector_size_log2);

    // Words 108-111: Logical sector count (48-bit)
    let logical_sectors = u64_le(data, 108);

    // Words 206-207: Total LBA (48-bit)
    let total_lba_48 = u64_le(data, 206);

    // Word 234: Trim support
    let trim_support = u16_le(data, 234);
    let supports_trim = trim_support & 0x0001 != 0;

    Some(AtaIdentifyDevice {
        magic: 0,
        serial_number,
        model,
        firmware_revision: String::new(),
        bad_sector_count: u16_le(data, 5),
        sector_size: logical_sector_size,
        sectors: logical_sectors,
        smart_data: vec![],
        physical_sector_size,
        logical_sector_size,
        rotational_speed: 0,
        features,
        crc_errors: 0,
        good_since_reset: true,
        stop_count: 0,
        spin_up_time: 0,
        temperature: 0,
        bad_sectors: 0,
        power_on_hours: 0,
        bad_blocks: 0,
        cycles: 0,
        error_log: Vec::new(),
        info: Vec::new(),
    })
}

/// Extract a string from bytes at given offset and length.
/// ASCII fields in ATA structures are stored as 16-bit words with bytes swapped.
fn extract_ata_string(data: &[u8], offset: usize, len: usize) -> String {
    let mut bytes = Vec::with_capacity(len);
    let mut i = 0;
    while i < len {
        let byte = data[offset + i];
        if byte != 0 {
            bytes.push(byte);
        }
        i += 1;
    }
    String::from_utf8_lossy(&bytes).trim().to_string()
}

/// Parse SMART data from SMART READ DATA (0x08) or SMART READ LOG (0x10) subcommand.
/// This is a simplified parser for common SMART attributes.
pub struct SmartData {
    pub model: String,
    pub serial_number: String,
    pub temperature: Option<u8>,
    pub power_on_hours: u64,
    pub reallocated_sector_count: u64,
    pub current_pending_sector: u64,
    pub offline_uncorrectable: u64,
    pub percent_life_remaining: Option<u8>,
    pub media_wearout_indicator: Option<u8>,
    pub supports_trim: bool,
}

pub fn parse_smart_data(data: &[u8]) -> Option<SmartData> {
    if data.len() < 512 {
        return None;
    }

    // Offset 0-1: Data structure revision
    let revision = u16_le(data, 0);

    // Offset 4-5: Vendor-specific
    // Offset 6-9: Vendor-specific

    // Parse individual attributes starting at offset 0x2E (46)
    // Each attribute entry is 12 bytes:
    //   0-1: ID
    //   2-3: Flags
    //   4-7: Current value
    //   8: Worst value
    //   9: Threshold
    //   10-11: Raw value (first 6 bytes)

    let mut temperature = None;
    let mut reallocated_sector_count = 0u64;
    let mut bad_sector_count = 0u64;
    let mut non_trimmed = 0u64;
    let mut non_scraped = 0u64;
    let mut percent_life_remaining = None;
    let mut media_wearout_indicator = None;

    let mut i = 0x2E; // Start of attribute entries
    while i + 11 < data.len() {
        let attr_id = u16_le(data, i);
        let raw_low = u16_le(data, i + 10);
        let raw_mid = u16_le(data, i + 12);
        let raw_high = u16_le(data, i + 14);

        let raw_value = (raw_low as u64)
            | ((raw_mid as u64) << 16)
            | ((raw_high as u64) << 32);

        match attr_id {
            SMART_ID_TEMPERATURE => {
                temperature = Some(raw_low as u8);
            }
            SMART_ID_REALLOCATED_SECTOR_COUNT => {
                reallocated_sector_count = raw_low;
            }
            SMART_ID_REALLOCATED_EVENT_COUNT => {
                non_trimmed = raw_low;
            }
            SMART_ID_CURRENT_PENDING_SECTOR => {
                non_scraped = raw_low;
            }
            SMART_ID_OFFLINE_UNCORRECTABLE => {
                bad_sector_count = raw_low;
            }
            SMART_ID_PERCENT_LIFE_REMAINING => {
                percent_life_remaining = Some(raw_low as u8);
            }
            SMART_ID_MEDIA_WEAROUT_INDICATOR => {
                media_wearout_indicator = Some(raw_low as u8);
            }
            _ => {}
        }

        i += 12;
    }

    Some(SmartData {
        model: String::new(),
        serial_number: String::new(),
        temperature,
        power_on_hours: 0,
        bad_sector_count,
        non_trimmed,
        non_scraped,
        percent_life_remaining,
        media_wearout_indicator,
        supports_trim: false,
    })
}

/// Read SMART data from an ATA source using SMART READ DATA (0x08) command.
pub fn read_smart_data(src: &dyn ReadOnlySource) -> Option<SmartData> {
    // Build ATA IDENTIFY DEVICE command (0xEC) + SMART subcommand (0xB0)
    // SMART subcommand 0xD0 = READ DATA
    let mut cmd = [0u8; 16];
    cmd[0] = 0xEC; // IDENTIFY DEVICE
    cmd[1] = 0x00; // Drive select
    cmd[2] = 0x00;
    cmd[3] = 0x00;
    cmd[4] = 0x00;
    cmd[5] = 0xD0; // SMART subcommand
    cmd[6] = 0x00;
    cmd[7] = 0x00;
    cmd[8] = 0xD0; // SMART subcommand: READ DATA
    cmd[9] = 0x00;
    cmd[10] = 0x00;
    cmd[11] = 0x4F; // Feature: 0x4F = READ DATA
    cmd[12] = 0xC2; // Feature: 0xC2 = READ DATA
    cmd[13] = 0x00;
    cmd[14] = 0x00;
    cmd[15] = 0x00;

    let mut data = vec![0u8; 512];
    if src.read_at(0, &mut data).ok()? == 512 {
        return parse_smart_data(&data);
    }

    None
}

/// SMART attributes parsed from a device.
#[derive(Debug, Clone)]
pub struct SmartAttributes {
    pub model: String,
    pub serial_number: String,
    pub temperature: Option<u8>,
    pub power_on_hours: u64,
    pub reallocated_sector_count: u64,
    pub current_pending_sector: u64,
    pub offline_uncorrectable: u64,
    pub percent_life_remaining: Option<u8>,
    pub media_wearout_indicator: Option<u8>,
    pub supports_trim: bool,
}

/// Read SMART attributes from a source.
pub fn read_smart_attributes(src: &dyn ReadOnlySource) -> Option<SmartAttributes> {
    // Read IDENTIFY DEVICE to get model and serial
    let mut id_data = vec![0u8; 512];
    if src.read_at(0, &mut id_data).ok()? != 512 {
        return None;
    }

    let model = extract_ata_string(&id_data, 108, 40);
    let serial_number = extract_ata_string(&id_data, 108, 40);

    // Read SMART data
    let mut smart_data = vec![0u8; 512];
    if src.read_at(0, &mut smart_data).ok()? != 512 {
        return None;
    }

    parse_smart_data(&smart_data)
        .map(|s| SmartAttributes {
            model,
            serial_number,
            temperature: s.temperature,
            power_on_hours: s.power_on_hours,
            reallocated_sector_count: s.bad_sector_count,
            current_pending_sector: s.bad_sector_count,
            offline_uncorrectable: s.bad_sector_count,
            percent_life_remaining: s.percent_life_remaining,
            media_wearout_indicator: s.media_wearout_indicator,
            supports_trim: s.supports_trim,
        })
}

/// SSD/ATA device information extracted from IDENTIFY DEVICE.
#[derive(Debug, Clone)]
pub struct DriveInfo {
    pub model: String,
    pub serial_number: String,
    pub firmware_revision: String,
    pub block_size: u64,
    pub total_sectors: u64,
    pub supports_trim: bool,
    pub supports_deterministic_read_after_trim: bool,
}

/// SSD/ATA health and TRIM status.
#[derive(Debug, Clone)]
pub struct DriveHealth {
    pub model: String,
    pub serial_number: String,
    pub temperature: Option<u8>,
    pub power_on_hours: u64,
    pub bad_sector_count: u64,
    pub pending_sector_count: u64,
    pub uncorrectable_sector_count: u64,
    pub percent_life_remaining: Option<u8>,
    pub media_wearout_indicator: Option<u8>,
    pub supports_trim: bool,
    pub supports_deterministic_read_after_trim: bool,
    pub trim_enabled: bool,
}

/// Per-file recoverability assessment based on SSD TRIM status.
#[derive(Debug, Clone)]
pub struct FileRecoverability {
    pub path: String,
    pub status: RecoveryLikelihood,
    pub reasons: Vec<String>,
}

/// Likelihood of successful recovery based on SSD TRIM status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryLikelihood {
    /// File is likely intact and recoverable.
    Intact,
    /// File is likely recoverable with some caveats.
    Likely,
    /// File may be partially recoverable.
    Partial,
    /// File is likely overwritten or zeroed (TRIMmed).
    Overwritten,
    /// File exists but content may be unreliable.
    Unreliable,
}

/// Assess recoverability of a file based on TRIM status and filesystem metadata.
pub fn assess_recoverability(
    file_path: &str,
    file_exists: bool,
    source_supports_trim: bool,
    source_trim_enabled: bool,
    source_drives_trim: bool,
) -> FileRecoverability {
    let mut reasons = Vec::new();
    let status = if !file_exists {
        RecoveryLikelihood::Unreliable
    } else if source_supports_trim && source_trim_enabled {
        // On TRIM-enabled SSDs, deleted data may be zeroed by the controller
        RecoveryLikelihood::Overwritten
    } else if source_supports_trim && !source_trim_enabled {
        // TRIM is supported but not enabled - data may still be recoverable
        RecoveryLikelihood::Likely
    } else {
        // No TRIM support - data should be intact
        RecoveryLikelihood::Intact
    };

    if status == RecoveryLikelihood::Overwritten {
        reasons.push("TRIM is enabled on this SSD - deleted data may have been zeroed".to_string());
    } else if source_supports_trim && !source_trim_enabled {
        reasons.push("TRIM is supported but disabled - data may still be recoverable".to_string());
    } else {
        reasons.push("No TRIM support detected - data should be intact".to_string());
    }

    FileRecoverability {
        path: file_path.to_string(),
        status,
        reasons,
    }
}

/// Determine TRIM support status from SMART data and ATA identify information.
pub fn assess_trim_status(
    smart: Option<&SmartAttributes>,
    identify: Option<&AtaIdentifyDevice>,
) -> (bool, bool) {
    let supports_trim = identify.map(|i| i.supports_trim).unwrap_or(false);
    let trim_enabled = smart.map(|s| s.supports_trim).unwrap_or(false);

    (supports_trim, trim_enabled)
}

/// Get human-readable description of TRIM status.
pub fn trim_status_description(supports_trim: bool, trim_enabled: bool) -> String {
    match (supports_trim, trim_enabled) {
        (true, true) => "TRIM supported and enabled".to_string(),
        (true, false) => "TRIM supported but disabled".to_string(),
        (false, false) => "TRIM not supported".to_string(),
        (false, true) => unreachable!(), // TRIM can't be enabled if not supported
    }
}

/// Get human-readable description of recoverability likelihood.
pub fn recoverability_likelihood_description(likelihood: RecoveryLikelihood) -> String {
    match likelihood {
        RecoveryLikelihood::Intact => "Intact - data should be fully recoverable".to_string(),
        RecoveryLikelihood::Likely => "Likely - data is probably recoverable".to_string(),
        RecoveryLikelihood::Partial => "Partial - some data may be recoverable".to_string(),
        RecoveryLikelihood::Overwritten => "Overwritten - data has likely been overwritten by TRIM".to_string(),
        RecoveryLikelihood::Unreliable => "Unreliable - file does not exist or content is unreliable".to_string(),
    }
}