//! Per-file recoverability triage: explicitly unknown TRIM/UNMAP state,
//! SMART/health readout, and honest recoverability hints.
//!
//! Relift never fabricates recovery probabilities. With explicit consent these
//! helpers can gather SMART attributes through smartctl and combine them with
//! filesystem reuse observations. Device TRIM/UNMAP state probing is not
//! implemented: [`query_trim_state`] always returns unknown and performs
//! neither storage commands nor content readback. Separately, a consented
//! smartctl readout reports drive-advertised TRIM *capability* (see
//! [`crate::ssd_trim`]), which is never presented as proof that TRIM is enabled
//! or that any block was trimmed.
//!
//! # Safety
//!
//! The TRIM/UNMAP query stub issues no ATA/NVMe commands and performs no I/O.
//! smartctl calls are read-only diagnostics on a separate copy of smartctl that
//! Relift only locates—it never ships, installs, or runs it automatically on raw
//! media without the caller's explicit consent.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ssd_trim::{solid_state_from_smartctl, TrimCapability, TrimSupport};

/// Storage command associated with TRIM/UNMAP evidence. The built-in query is
/// unimplemented and therefore always reports [`TrimQueryMethod::None`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrimQueryMethod {
    AtaDataSetManagement,
    NvmeDatasetManagement,
    None,
}

/// Result of probing whether a range of the source has been TRIMmed (returning
/// zeros from the device) or is otherwise unavailable for readback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrimState {
    /// Number of bytes in the queried range that read back as all zeros.
    pub zeroed_bytes: u64,
    /// Total bytes probed.
    pub probed_bytes: u64,
    /// Method used, if any.
    pub method: TrimQueryMethod,
    /// True only with positive device-reported unmapped/trimmed evidence. False
    /// also covers unknown and unprobed state; it does not mean "not trimmed".
    pub device_reported_trimmed: bool,
    /// Human-readable summary.
    pub summary: String,
}

impl TrimState {
    pub fn unknown() -> Self {
        Self {
            zeroed_bytes: 0,
            probed_bytes: 0,
            method: TrimQueryMethod::None,
            device_reported_trimmed: false,
            summary: "TRIM/UNMAP state unknown: device queries are not implemented and no bytes were probed".into(),
        }
    }

    /// Zero-readback share for a completed probe. Zero when nothing was probed;
    /// callers must check `probed_bytes` rather than treating that as evidence
    /// that a range is not trimmed.
    pub fn fraction_trimmed(&self) -> f64 {
        if self.probed_bytes == 0 {
            return 0.0;
        }
        self.zeroed_bytes as f64 / self.probed_bytes as f64
    }
}

/// One SMART/NVMe health attribute read from the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthAttribute {
    pub id: u16,
    pub name: String,
    pub value: Option<u8>,
    pub worst: Option<u8>,
    pub threshold: Option<u8>,
    pub raw: Option<String>,
    pub flags: Option<String>,
}

/// Aggregated device health readout. All fields are optional because smartctl
/// or the OS may not expose them, or the operator may not have consented to
/// running it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthReadout {
    pub model: Option<String>,
    pub serial: Option<String>,
    pub firmware: Option<String>,
    pub device_type: Option<String>,
    /// Drive-reported solid-state/rotational classification from smartctl.
    #[serde(default)]
    pub is_solid_state: Option<bool>,
    /// Drive-reported TRIM capability (not OS enablement or per-block state).
    #[serde(default)]
    pub trim: Option<TrimCapability>,
    pub overall_health: Option<OverallHealth>,
    pub temperature_celsius: Option<i32>,
    pub power_on_hours: Option<u64>,
    pub power_cycle_count: Option<u64>,
    pub reallocated_sectors: Option<u64>,
    pub pending_sectors: Option<u64>,
    pub unsafe_shutdowns: Option<u64>,
    pub media_wear_indicator_percent: Option<u8>,
    pub data_units_read_tb: Option<f64>,
    pub data_units_written_tb: Option<f64>,
    pub attributes: Vec<HealthAttribute>,
    pub source: HealthSource,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverallHealth {
    Passed,
    Failed,
    Warning,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthSource {
    None,
    Smartctl,
    OsNative,
}

/// Honest per-file recoverability hint derived from filesystem evidence plus
/// device health context. Never a fabricated probability.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecoverabilityHint {
    /// Candidate id this hint belongs to.
    pub candidate_id: u64,
    /// Best-case recoverability based on allocation/reuse evidence observed by
    /// Relift's own parsers.
    pub best_case: RecoverabilityClass,
    /// Whether any part of the file's logical range reads back as all zeros
    /// (consistent with TRIM or overwriting).
    pub zeroed_ranges_detected: bool,
    /// Fraction (0..=1) of probed content that is zeroed, when sampled.
    pub zeroed_fraction: f64,
    /// Whether the host device reports poor health (pending/reallocated
    /// sectors, failed SMART overall), which lowers confidence for any file on
    /// it.
    pub device_health_degraded: bool,
    /// Human-readable, non-numeric summary.
    pub summary: String,
    /// Suggested recovery priority: high = attempt first, low = expect gaps.
    pub priority: RecoveryPriority,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoverabilityClass {
    /// Original allocation intact, metadata consistent.
    Intact,
    /// Allocation likely intact but chain metadata cleared; contiguous guess.
    Likely,
    /// Known gaps, partial overwrite, or incomplete reconstruction.
    Partial,
    /// Clusters reused or content overwritten; cannot recover original bytes.
    Overwritten,
    /// Source read errors prevent assessment.
    Unreadable,
    /// Not enough evidence to say.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryPriority {
    High,
    Standard,
    Low,
}

/// Locate the smartctl executable on PATH or at common install paths.
fn find_smartctl() -> Option<PathBuf> {
    // Common install locations per platform.
    let candidates: Vec<&str> = if cfg!(windows) {
        vec![
            "C:\\Program Files\\smartmontools\\bin\\smartctl.exe",
            "C:\\Program Files (x86)\\smartmontools\\bin\\smartctl.exe",
        ]
    } else {
        vec![
            "/usr/sbin/smartctl",
            "/usr/bin/smartctl",
            "/usr/local/sbin/smartctl",
            "/usr/local/bin/smartctl",
            "/opt/homebrew/bin/smartctl",
        ]
    };
    for c in &candidates {
        if Path::new(c).exists() {
            return Some(PathBuf::from(c));
        }
    }
    // Fall back to PATH resolution.
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let mut p = dir.join("smartctl");
        if cfg!(windows) && p.extension().is_none() {
            p.set_extension("exe");
        }
        if p.exists() {
            return Some(p);
        }
    }
    None
}

/// Run smartctl and parse the JSON output (`--json`). Returns a readout whose
/// source is `HealthSource::None` when smartctl is not installed or the caller
/// has not consented.
pub fn read_device_health(path: &Path, consent: bool) -> HealthReadout {
    if !consent {
        return HealthReadout {
            source: HealthSource::None,
            summary: "smartctl health readout skipped: no consent to run external diagnostics"
                .into(),
            ..Default::default()
        };
    }
    let Some(smartctl) = find_smartctl() else {
        return HealthReadout {
            source: HealthSource::None,
            summary: "smartctl not found on PATH or common install paths; install smartmontools for device health".into(),
            ..Default::default()
        };
    };
    let output = Command::new(&smartctl)
        .args(["--json", "-a", path.to_string_lossy().as_ref()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();
    let Ok(output) = output else {
        return HealthReadout {
            source: HealthSource::Smartctl,
            summary: format!(
                "failed to execute {}: not runnable on this system",
                smartctl.display()
            ),
            ..Default::default()
        };
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let value: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => {
            return HealthReadout {
                source: HealthSource::Smartctl,
                summary: format!(
                    "smartctl output could not be parsed (exit {}): {}",
                    output
                        .status
                        .code()
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "?".into()),
                    text.lines().next().unwrap_or(&text).trim()
                ),
                ..Default::default()
            };
        }
    };

    let model = value
        .get("model_name")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let serial = value
        .get("serial_number")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let firmware = value
        .get("firmware_version")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let device_type = value
        .get("device_type")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let is_solid_state = solid_state_from_smartctl(&value);
    let trim = TrimCapability::from_smartctl_json(&value);

    let overall_health = value
        .get("smart_status")
        .and_then(|v| v.get("passed")?.as_bool())
        .map(|passed| {
            if passed {
                OverallHealth::Passed
            } else {
                OverallHealth::Failed
            }
        })
        .unwrap_or(OverallHealth::Unknown);

    let temperature_celsius = value
        .get("temperature")
        .and_then(|v| v.as_f64())
        .map(|t| t as i32);

    let mut attributes = Vec::new();
    if let Some(arr) = value
        .get("ata_smart_attributes")
        .and_then(|v| v.get("table"))
    {
        if let Some(rows) = arr.as_array() {
            for row in rows {
                let id = row.get("id").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                let name = row
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let value = row.get("value").and_then(|v| v.as_u64()).map(|v| v as u8);
                let worst = row.get("worst").and_then(|v| v.as_u64()).map(|v| v as u8);
                let thresh = row.get("thresh").and_then(|v| v.as_u64()).map(|v| v as u8);
                let raw = row
                    .get("raw")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let flags = row
                    .get("flags")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                attributes.push(HealthAttribute {
                    id,
                    name,
                    value,
                    worst,
                    threshold: thresh,
                    raw,
                    flags,
                });
            }
        }
    }

    // Pick commonly-mapped attributes by id where present.
    fn attr_by_id(attrs: &[HealthAttribute], id: u16) -> Option<&HealthAttribute> {
        attrs.iter().find(|a| a.id == id)
    }
    let reallocated_sectors = attr_by_id(&attributes, 5)
        .and_then(|a| a.raw.as_ref())
        .and_then(|r| r.split_whitespace().next())
        .and_then(|s| s.parse::<u64>().ok());
    let pending_sectors = attr_by_id(&attributes, 197)
        .and_then(|a| a.raw.as_ref())
        .and_then(|r| r.split_whitespace().next())
        .and_then(|s| s.parse::<u64>().ok());
    let unsafe_shutdowns = attr_by_id(&attributes, 4)
        .and_then(|a| a.raw.as_ref())
        .and_then(|r| r.split_whitespace().next())
        .and_then(|s| s.parse::<u64>().ok());
    let power_on_hours = attr_by_id(&attributes, 9)
        .and_then(|a| a.raw.as_ref())
        .and_then(|r| r.split_whitespace().next())
        .and_then(|s| s.parse::<u64>().ok());
    let power_cycle_count = attr_by_id(&attributes, 12)
        .and_then(|a| a.raw.as_ref())
        .and_then(|r| r.split_whitespace().next())
        .and_then(|s| s.parse::<u64>().ok());

    let media_wear_indicator_percent = attr_by_id(&attributes, 231).and_then(|a| a.value);
    let data_units_read_tb = attr_by_id(&attributes, 241)
        .and_then(|a| a.raw.as_ref())
        .and_then(|r| r.split_whitespace().next())
        .and_then(|s| s.parse::<f64>().ok())
        .map(|v| v / 1_000_000.0);
    let data_units_written_tb = attr_by_id(&attributes, 242)
        .and_then(|a| a.raw.as_ref())
        .and_then(|r| r.split_whitespace().next())
        .and_then(|s| s.parse::<f64>().ok())
        .map(|v| v / 1_000_000.0);

    let degraded = matches!(overall_health, OverallHealth::Failed)
        || reallocated_sectors.map(|v| v > 0).unwrap_or(false)
        || pending_sectors.map(|v| v > 0).unwrap_or(false);

    let mut summary = if degraded {
        "Device health degraded: reallocated or pending sectors, or SMART overall status failed"
            .to_string()
    } else if matches!(overall_health, OverallHealth::Unknown) {
        "SMART overall health was not reported; available attributes do not establish device health"
            .to_string()
    } else {
        "Device health readout available; no obvious reallocated/pending sectors reported"
            .to_string()
    };
    if let Some(capability) = &trim {
        summary.push_str(". ");
        summary.push_str(&capability.summary);
        if capability.support == TrimSupport::Supported {
            summary.push_str("; if the OS issues TRIM/discard, deleted content may be erased");
        }
    }

    HealthReadout {
        model,
        serial,
        firmware,
        device_type,
        is_solid_state,
        trim,
        overall_health: Some(overall_health),
        temperature_celsius,
        power_on_hours,
        power_cycle_count,
        reallocated_sectors,
        pending_sectors,
        unsafe_shutdowns,
        media_wear_indicator_percent,
        data_units_read_tb,
        data_units_written_tb,
        attributes,
        source: HealthSource::Smartctl,
        summary,
    }
}

/// Default readout when health is not available.
impl Default for HealthReadout {
    fn default() -> Self {
        Self {
            model: None,
            serial: None,
            firmware: None,
            device_type: None,
            is_solid_state: None,
            trim: None,
            overall_health: None,
            temperature_celsius: None,
            power_on_hours: None,
            power_cycle_count: None,
            reallocated_sectors: None,
            pending_sectors: None,
            unsafe_shutdowns: None,
            media_wear_indicator_percent: None,
            data_units_read_tb: None,
            data_units_written_tb: None,
            attributes: Vec::new(),
            source: HealthSource::None,
            summary: "Device health not read".into(),
        }
    }
}

/// Report TRIM/UNMAP state for a byte range.
///
/// This is deliberately an unavailable-operation stub: Relift does not
/// implement ATA DATA SET MANAGEMENT, NVMe Dataset Management, or an equivalent
/// OS query. No device command or readback is attempted, the path and range are
/// not inspected, and every call returns [`TrimState::unknown`] with zero probed
/// bytes. The result must not be interpreted as `NotTrimmed` or as evidence that
/// file content survived.
pub fn query_trim_state(_source_path: &Path, _offset: u64, _length: u64) -> TrimState {
    TrimState::unknown()
}

/// Build a recoverability hint for one candidate from filesystem evidence and
/// optional device health context.
pub fn hint_for_candidate(
    candidate_id: u64,
    likelihood: crate::candidate::RecoveryLikelihood,
    _assessment: crate::candidate::AssessmentConfidence,
    zeroed_fraction: f64,
    health: &HealthReadout,
) -> RecoverabilityHint {
    let degraded = matches!(
        health.overall_health,
        Some(OverallHealth::Failed | OverallHealth::Warning)
    ) || health.reallocated_sectors.map(|v| v > 0).unwrap_or(false)
        || health.pending_sectors.map(|v| v > 0).unwrap_or(false);

    let best_case = match likelihood {
        crate::candidate::RecoveryLikelihood::Intact => RecoverabilityClass::Intact,
        crate::candidate::RecoveryLikelihood::Likely => RecoverabilityClass::Likely,
        crate::candidate::RecoveryLikelihood::Partial => RecoverabilityClass::Partial,
        crate::candidate::RecoveryLikelihood::Overwritten => RecoverabilityClass::Overwritten,
        crate::candidate::RecoveryLikelihood::Unreadable => RecoverabilityClass::Unreadable,
        // Confidence in an assessment cannot substitute for missing recovery
        // evidence. In particular, high confidence that content is unlocatable
        // must not become a claim that original bytes are probable.
        crate::candidate::RecoveryLikelihood::Unknown => RecoverabilityClass::Unknown,
    };

    let priority = match best_case {
        RecoverabilityClass::Intact if !degraded => RecoveryPriority::High,
        RecoverabilityClass::Intact => RecoveryPriority::Standard,
        RecoverabilityClass::Likely => RecoveryPriority::Standard,
        RecoverabilityClass::Partial => RecoveryPriority::Low,
        RecoverabilityClass::Overwritten => RecoveryPriority::Low,
        RecoverabilityClass::Unreadable => RecoveryPriority::Low,
        RecoverabilityClass::Unknown => RecoveryPriority::Low,
    };

    let mut summary: String = match best_case {
        RecoverabilityClass::Intact => {
            "Original allocation intact; good recovery prospects".to_string()
        }
        RecoverabilityClass::Likely => {
            "Allocation likely intact; original bytes probable".to_string()
        }
        RecoverabilityClass::Partial => {
            "Partial recovery expected; some gaps or overwrites".to_string()
        }
        RecoverabilityClass::Overwritten => {
            "Clusters appear reused; original bytes unlikely".to_string()
        }
        RecoverabilityClass::Unreadable => "Source read errors prevent recovery".to_string(),
        RecoverabilityClass::Unknown => {
            "Insufficient evidence to assess recoverability".to_string()
        }
    };
    if degraded {
        summary.push_str(". Device health degraded—recovery may fail or produce partial output");
    }
    if zeroed_fraction > 0.0 {
        summary.push_str(&format!(
            " ({:.0}% of sampled content reads as zeros)",
            zeroed_fraction * 100.0
        ));
    }
    if health
        .trim
        .as_ref()
        .is_some_and(|trim| trim.support == TrimSupport::Supported)
    {
        summary.push_str(
            ". Drive reports TRIM capability; if the OS issues TRIM, deleted content may be erased",
        );
    }

    RecoverabilityHint {
        candidate_id,
        best_case,
        zeroed_ranges_detected: zeroed_fraction > 0.0,
        zeroed_fraction,
        device_health_degraded: degraded,
        summary,
        priority,
    }
}

/// Timestamp helper for health readout records.
pub fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::candidate::{AssessmentConfidence, RecoveryLikelihood};

    #[test]
    fn hint_priority_intact_is_high() {
        let health = HealthReadout::default();
        let hint = hint_for_candidate(
            1,
            RecoveryLikelihood::Intact,
            AssessmentConfidence::High,
            0.0,
            &health,
        );
        assert_eq!(hint.best_case, RecoverabilityClass::Intact);
        assert_eq!(hint.priority, RecoveryPriority::High);
    }

    #[test]
    fn hint_degraded_lowers_priority() {
        let mut health = HealthReadout::default();
        health.overall_health = Some(OverallHealth::Failed);
        let hint = hint_for_candidate(
            2,
            RecoveryLikelihood::Intact,
            AssessmentConfidence::High,
            0.0,
            &health,
        );
        assert!(hint.device_health_degraded);
        assert_ne!(hint.priority, RecoveryPriority::High);
    }

    #[test]
    fn trim_fraction_zero_when_nothing_probed() {
        let state = TrimState::unknown();
        assert_eq!(state.fraction_trimmed(), 0.0);
        assert_eq!(state.probed_bytes, 0);
        assert_eq!(state.method, TrimQueryMethod::None);
        assert!(!state.device_reported_trimmed);
    }

    #[test]
    fn trim_query_is_explicitly_unknown_and_does_not_probe() {
        let state = query_trim_state(Path::new("device-not-opened"), 123, 4096);
        assert_eq!(state, TrimState::unknown());
        assert_eq!(state.zeroed_bytes, 0);
        assert_eq!(state.probed_bytes, 0);
        assert_eq!(state.method, TrimQueryMethod::None);
        assert!(!state.device_reported_trimmed);
        assert!(state.summary.contains("unknown"));
        assert!(state.summary.contains("not implemented"));
        assert!(!state.summary.to_ascii_lowercase().contains("not trimmed"));
    }

    #[test]
    fn trim_capability_is_reported_on_hints_only_when_drive_supports_trim() {
        let mut health = HealthReadout::default();
        health.trim = Some(TrimCapability::new(
            TrimSupport::Supported,
            Some(true),
            Some(true),
            "test",
        ));
        let hint = hint_for_candidate(
            4,
            RecoveryLikelihood::Intact,
            AssessmentConfidence::High,
            0.0,
            &health,
        );
        assert!(hint.summary.contains("TRIM capability"));
        assert!(hint.summary.contains("may be erased"));
        assert_eq!(hint.priority, RecoveryPriority::High);

        let mut no_trim = HealthReadout::default();
        no_trim.trim = Some(TrimCapability::new(
            TrimSupport::NotSupported,
            None,
            None,
            "test",
        ));
        let safe = hint_for_candidate(
            5,
            RecoveryLikelihood::Intact,
            AssessmentConfidence::High,
            0.0,
            &no_trim,
        );
        assert!(!safe.summary.contains("TRIM capability"));
    }

    #[test]
    fn unknown_likelihood_is_not_upgraded_by_assessment_confidence() {
        for confidence in [
            AssessmentConfidence::High,
            AssessmentConfidence::Medium,
            AssessmentConfidence::Low,
            AssessmentConfidence::VeryLow,
        ] {
            let hint = hint_for_candidate(
                3,
                RecoveryLikelihood::Unknown,
                confidence,
                0.0,
                &HealthReadout::default(),
            );
            assert_eq!(hint.best_case, RecoverabilityClass::Unknown);
            assert_eq!(hint.priority, RecoveryPriority::Low);
            assert!(hint.summary.contains("Insufficient evidence"));
            assert!(!hint.summary.contains("probable"));
        }
    }
}
