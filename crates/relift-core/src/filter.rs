//! Candidate filter expressions.
//!
//! Filters are intentionally small, explicit and documented. They are used by
//! `relift list` and `relift recover --filter`, so the same expression means the
//! same thing in both places.
//!
//! Supported fields:
//!
//! - `ext:jpg,png,pdf` — match the candidate format or filename extension.
//! - `format:jpeg` — match the recorded candidate format exactly (aliases are
//!   normalised, so `jpg` and `jpeg` are equivalent).
//! - `name:IMG_` — case-insensitive substring of the recovered filename.
//! - `path:DCIM` — case-insensitive substring of the recovered relative path.
//! - `size:>=1M` — byte size with optional comparator (`>`, `>=`, `<`, `<=`,
//!   `=`); suffixes `K`/`M`/`G`/`T` are binary (1024-based). A range
//!   `size:100K-10M` also works.
//! - `entropy:7.0-8.0` — Shannon entropy range of the sampled content prefix
//!   (only candidates that recorded an entropy, i.e. carved ones, match).
//! - `state:deleted|live|carved` — how the candidate was found.
//! - `method:carved|metadata|...` — exact recovery method token.
//! - `modified-after:2026-01-01`, `modified-before:...`, `created-after:...`,
//!   `created-before:...`, `accessed-after:...`, `accessed-before:...` —
//!   ISO-8601 date or datetime (`YYYY-MM-DD[THH:MM:SS]`); comparison is
//!   lexical on the recorded timestamp strings.
//!
//! Multiple expressions are combined with AND; values inside one expression are
//! combined with OR.

use std::path::Path;

use crate::candidate::{Candidate, EntryState, RecoveryMethod};
use crate::error::{Error, Result};

/// A parsed, immutable candidate filter.
#[derive(Debug, Clone, Default)]
pub struct CandidateFilter {
    extensions: Vec<String>,
    formats: Vec<String>,
    names: Vec<String>,
    paths: Vec<String>,
    size: Option<SizePredicate>,
    entropy: Option<(f64, f64)>,
    states: Vec<EntryState>,
    methods: Vec<String>,
    dates: Vec<DatePredicate>,
}

/// `size:>=1M`, `size:100K-10M`, `size:512`.
#[derive(Debug, Clone, Copy, PartialEq)]
enum SizePredicate {
    Eq(u64),
    Gt(u64),
    Ge(u64),
    Lt(u64),
    Le(u64),
    Range(u64, u64),
}

impl SizePredicate {
    fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        if text.is_empty() {
            return Err(Error::invalid("size filter has an empty value"));
        }
        if let Some((lo, hi)) = text.split_once('-') {
            // A range only when both sides parse as sizes; otherwise the `-`
            // belongs to a comparator-less value and will fail below.
            if let (Some(lo), Some(hi)) = (crate::util::parse_size(lo), crate::util::parse_size(hi))
            {
                if lo > hi {
                    return Err(Error::invalid(format!(
                        "size range {text:?} is inverted (min > max)"
                    )));
                }
                return Ok(Self::Range(lo, hi));
            }
        }
        let (op, value) = if let Some(v) = text.strip_prefix(">=") {
            (SizePredicate::Ge as fn(u64) -> Self, v)
        } else if let Some(v) = text.strip_prefix("<=") {
            (SizePredicate::Le as fn(u64) -> Self, v)
        } else if let Some(v) = text.strip_prefix('>') {
            (SizePredicate::Gt as fn(u64) -> Self, v)
        } else if let Some(v) = text.strip_prefix('<') {
            (SizePredicate::Lt as fn(u64) -> Self, v)
        } else if let Some(v) = text.strip_prefix('=') {
            (SizePredicate::Eq as fn(u64) -> Self, v)
        } else {
            (SizePredicate::Eq as fn(u64) -> Self, text)
        };
        let size = crate::util::parse_size(value).ok_or_else(|| {
            Error::invalid(format!(
                "size filter {text:?} is not a byte size (try 512, 4K, 16M, 2G)"
            ))
        })?;
        Ok(op(size))
    }

    fn matches(&self, size: u64) -> bool {
        match *self {
            Self::Eq(v) => size == v,
            Self::Gt(v) => size > v,
            Self::Ge(v) => size >= v,
            Self::Lt(v) => size < v,
            Self::Le(v) => size <= v,
            Self::Range(lo, hi) => size >= lo && size <= hi,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum DateField {
    Modified,
    Created,
    Accessed,
}

#[derive(Debug, Clone, PartialEq)]
struct DatePredicate {
    field: DateField,
    after: bool,
    value: String,
}

impl DatePredicate {
    /// Validate that `value` looks like an ISO-8601 date or datetime prefix so
    /// typos fail loudly instead of silently matching nothing.
    fn parse(field: DateField, after: bool, value: &str) -> Result<Self> {
        let value = value.trim();
        let (date_part, time_part) = match value.split_once('T') {
            Some((d, t)) => (d, Some(t)),
            None => (value, None),
        };
        let digits = |s: &str| s.chars().all(|c| c.is_ascii_digit());
        let valid_date = date_part.len() == 10
            && date_part.as_bytes()[4] == b'-'
            && date_part.as_bytes()[7] == b'-'
            && digits(&date_part[..4])
            && digits(&date_part[5..7])
            && digits(&date_part[8..])
            && (1..=12).contains(&date_part[5..7].parse::<u32>().unwrap_or(0))
            && (1..=31).contains(&date_part[8..].parse::<u32>().unwrap_or(0));
        let valid_time = match time_part {
            None => true,
            Some(t) => {
                let parts: Vec<&str> = t.trim_end_matches('Z').split(':').collect();
                (2..=3).contains(&parts.len())
                    && parts.iter().all(|p| digits(p) && p.len() <= 2)
                    && parts[0].parse::<u32>().unwrap_or(99) < 24
                    && (parts.len() == 2 || parts[1].parse::<u32>().unwrap_or(99) < 60)
                    && (parts.len() <= 2 || parts[2].parse::<u32>().unwrap_or(99) < 60)
            }
        };
        if !valid_date || !valid_time {
            return Err(Error::invalid(format!(
                "date filter {value:?} must be YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS"
            )));
        }
        Ok(Self {
            field,
            after,
            value: value.to_string(),
        })
    }

    fn matches(&self, candidate: &Candidate) -> bool {
        let Some(ts) = (match self.field {
            DateField::Modified => &candidate.modified,
            DateField::Created => &candidate.created,
            DateField::Accessed => &candidate.accessed,
        }) else {
            return false;
        };
        // Lexical comparison works for ISO-8601: a longer timestamp that shares
        // the filter's prefix sorts after the (shorter) filter string.
        if self.after {
            ts.as_str() >= self.value.as_str()
        } else {
            ts.as_str() < self.value.as_str()
        }
    }
}

impl CandidateFilter {
    /// Parse zero or more expressions. An empty slice yields `Ok(None)` so
    /// callers can skip filtering entirely.
    pub fn parse_all(expressions: &[String]) -> Result<Option<Self>> {
        if expressions.is_empty() {
            return Ok(None);
        }
        let mut filter = Self::default();
        for expression in expressions {
            filter.add(expression)?;
        }
        Ok(Some(filter))
    }

    /// Parse one expression such as `ext:jpg,png`.
    pub fn parse(expression: &str) -> Result<Self> {
        let mut filter = Self::default();
        filter.add(expression)?;
        Ok(filter)
    }

    fn add(&mut self, expression: &str) -> Result<()> {
        let (field, value) = expression.split_once(':').ok_or_else(|| {
            Error::invalid(format!(
                "filter {expression:?} is missing a field; use ext:, format:, name:, path:, size:, entropy:, state:, method: or a date field"
            ))
        })?;
        let field = field.trim().to_ascii_lowercase();
        let value = value.trim();
        if value.is_empty() {
            return Err(Error::invalid(format!(
                "filter {expression:?} has an empty value"
            )));
        }
        match field.as_str() {
            "ext" => {
                for item in value.split(',') {
                    let item = normalize_extension(item);
                    if item.is_empty() {
                        return Err(Error::invalid(format!(
                            "filter {expression:?} contains an empty extension"
                        )));
                    }
                    self.extensions.push(item);
                }
            }
            "format" => {
                for item in value.split(',') {
                    let item = normalize_extension(item);
                    if item.is_empty() {
                        return Err(Error::invalid(format!(
                            "filter {expression:?} contains an empty format"
                        )));
                    }
                    self.formats.push(item);
                }
            }
            "name" => self.names.push(value.to_lowercase()),
            "path" => self.paths.push(value.to_lowercase()),
            "size" => {
                let predicate = SizePredicate::parse(value).map_err(|e| {
                    Error::invalid(format!("filter {expression:?}: {e}"))
                })?;
                self.size = Some(match self.size {
                    // A second size expression intersects with the first.
                    Some(existing) => intersect_size(existing, predicate),
                    None => predicate,
                });
            }
            "entropy" => {
                let (lo, hi) = value.split_once('-').ok_or_else(|| {
                    Error::invalid(format!(
                        "filter {expression:?} must be a range like entropy:7.0-8.0"
                    ))
                })?;
                let lo: f64 = lo.trim().parse().map_err(|_| {
                    Error::invalid(format!("entropy range bound {lo:?} is not a number"))
                })?;
                let hi: f64 = hi.trim().parse().map_err(|_| {
                    Error::invalid(format!("entropy range bound {hi:?} is not a number"))
                })?;
                if !(0.0..=8.0).contains(&lo) || !(0.0..=8.0).contains(&hi) || lo > hi {
                    return Err(Error::invalid(format!(
                        "entropy range {value:?} must satisfy 0.0 <= lo <= hi <= 8.0"
                    )));
                }
                self.entropy = Some((lo, hi));
            }
            "state" => {
                let state = match value.to_ascii_lowercase().as_str() {
                    "deleted" => EntryState::Deleted,
                    "live" => EntryState::Live,
                    "carved" => EntryState::Carved,
                    other => {
                        return Err(Error::invalid(format!(
                            "unknown state {other:?}; expected deleted, live or carved"
                        )))
                    }
                };
                if !self.states.contains(&state) {
                    self.states.push(state);
                }
            }
            "method" => {
                let method = value.to_ascii_lowercase();
                // Validate against the known method tokens so typos fail loudly.
                let known = [
                    RecoveryMethod::NtfsMftResident,
                    RecoveryMethod::NtfsMftRuns,
                    RecoveryMethod::FatDirectory,
                    RecoveryMethod::ExfatDirectory,
                    RecoveryMethod::ExtInode,
                    RecoveryMethod::DirectorySlack,
                    RecoveryMethod::Carved,
                    RecoveryMethod::MetadataOnly,
                    RecoveryMethod::Metadata,
                ];
                if !known.iter().any(|m| m.as_str() == method) {
                    return Err(Error::invalid(format!(
                        "unknown method {value:?}; expected one of: {}",
                        known.iter().map(|m| m.as_str()).collect::<Vec<_>>().join(", ")
                    )));
                }
                if !self.methods.iter().any(|m| m == &method) {
                    self.methods.push(method);
                }
            }
            "modified-after" => self
                .dates
                .push(DatePredicate::parse(DateField::Modified, true, value)?),
            "modified-before" => self
                .dates
                .push(DatePredicate::parse(DateField::Modified, false, value)?),
            "created-after" => self
                .dates
                .push(DatePredicate::parse(DateField::Created, true, value)?),
            "created-before" => self
                .dates
                .push(DatePredicate::parse(DateField::Created, false, value)?),
            "accessed-after" => self
                .dates
                .push(DatePredicate::parse(DateField::Accessed, true, value)?),
            "accessed-before" => self
                .dates
                .push(DatePredicate::parse(DateField::Accessed, false, value)?),
            _ => {
                return Err(Error::invalid(format!(
                    "unknown filter field {field:?}; supported fields are ext, format, name, path, size, entropy, state, method, modified-after/before, created-after/before, accessed-after/before"
                )))
            }
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.extensions.is_empty()
            && self.formats.is_empty()
            && self.names.is_empty()
            && self.paths.is_empty()
            && self.size.is_none()
            && self.entropy.is_none()
            && self.states.is_empty()
            && self.methods.is_empty()
            && self.dates.is_empty()
    }

    /// True when the candidate satisfies every populated field.
    pub fn matches(&self, candidate: &Candidate) -> bool {
        if !self.extensions.is_empty() && !self.extension_matches(candidate) {
            return false;
        }
        if !self.formats.is_empty() {
            let format = normalize_extension(&candidate.format);
            if !self
                .formats
                .iter()
                .any(|wanted| equivalent_extension(wanted, &format))
            {
                return false;
            }
        }
        if !self.names.is_empty() {
            let name = candidate.name.to_lowercase();
            if !self.names.iter().any(|needle| name.contains(needle)) {
                return false;
            }
        }
        if !self.paths.is_empty() {
            let path = candidate.display_path().to_lowercase();
            if !self.paths.iter().any(|needle| path.contains(needle)) {
                return false;
            }
        }
        if let Some(size) = &self.size {
            if !size.matches(candidate.size) {
                return false;
            }
        }
        if let Some((lo, hi)) = self.entropy {
            match candidate.entropy {
                Some(e) if e >= lo && e <= hi => {}
                _ => return false,
            }
        }
        if !self.states.is_empty() && !self.states.contains(&candidate.state) {
            return false;
        }
        if !self.methods.is_empty() && !self.methods.iter().any(|m| m == candidate.method.as_str())
        {
            return false;
        }
        if !self.dates.iter().all(|d| d.matches(candidate)) {
            return false;
        }
        true
    }

    fn extension_matches(&self, candidate: &Candidate) -> bool {
        let format = normalize_extension(&candidate.format);
        if self
            .extensions
            .iter()
            .any(|wanted| equivalent_extension(wanted, &format))
        {
            return true;
        }
        if let Some(extension) = Path::new(&candidate.name)
            .extension()
            .and_then(|value| value.to_str())
        {
            let extension = normalize_extension(extension);
            if self
                .extensions
                .iter()
                .any(|wanted| equivalent_extension(wanted, &extension))
            {
                return true;
            }
        }
        false
    }
}

fn normalize_extension(value: &str) -> String {
    value.trim().trim_start_matches('.').to_ascii_lowercase()
}

/// Intersect two size predicates (used when `size:` is given more than once).
fn intersect_size(a: SizePredicate, b: SizePredicate) -> SizePredicate {
    // Compute the effective [min, max] bounds of each predicate, then return
    // the tighter range; unbounded sides use 0 / u64::MAX.
    fn bounds(p: SizePredicate) -> (u64, u64) {
        match p {
            SizePredicate::Eq(v) => (v, v),
            SizePredicate::Gt(v) => (v.saturating_add(1), u64::MAX),
            SizePredicate::Ge(v) => (v, u64::MAX),
            SizePredicate::Lt(v) => (0, v.saturating_sub(1)),
            SizePredicate::Le(v) => (0, v),
            SizePredicate::Range(lo, hi) => (lo, hi),
        }
    }
    let (a_lo, a_hi) = bounds(a);
    let (b_lo, b_hi) = bounds(b);
    let lo = a_lo.max(b_lo);
    let hi = a_hi.min(b_hi);
    if lo > hi {
        // Empty intersection: nothing can match; use an impossible range.
        SizePredicate::Range(1, 0)
    } else {
        SizePredicate::Range(lo, hi)
    }
}

/// Common aliases used by filesystems and carvers. Both sides are normalised
/// before comparison so `ext:jpeg` matches a candidate recorded as `jpg`.
fn canonical_extension(value: &str) -> &str {
    match value {
        "jpeg" => "jpg",
        "tif" => "tiff",
        "htm" => "html",
        "heif" => "heic",
        "gzip" => "gz",
        "zst" => "zstd",
        "mpeg" | "mpg" => "mp4",
        "oga" => "ogg",
        "sqlite3" => "sqlite",
        "yaml" => "yml",
        other => other,
    }
}

fn equivalent_extension(a: &str, b: &str) -> bool {
    a == b || canonical_extension(a) == canonical_extension(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::candidate::{Confidence, DataLocation, RecoveryMethod};

    fn candidate(name: &str, format: &str, path: &str) -> Candidate {
        Candidate::new(
            name,
            10,
            format,
            DataLocation::none(),
            RecoveryMethod::Metadata,
            Confidence::verified(90, "test"),
            "fat32",
        )
        .with_path(path)
    }

    #[test]
    fn empty_expressions_disable_filtering() {
        assert!(CandidateFilter::parse_all(&[]).unwrap().is_none());
    }

    #[test]
    fn extension_filter_matches_format_and_name_and_aliases() {
        let filter = CandidateFilter::parse("ext:jpg,png").unwrap();
        assert!(filter.matches(&candidate("photo.JPEG", "jpeg", "dcim")));
        assert!(filter.matches(&candidate("noext", "jpg", "dcim")));
        assert!(filter.matches(&candidate("shot.png", "png", "dcim")));
        assert!(!filter.matches(&candidate("notes.txt", "txt", "dcim")));
    }

    #[test]
    fn name_and_path_filters_are_case_insensitive() {
        let filter =
            CandidateFilter::parse_all(&["name:img_".to_string(), "path:dcim".to_string()])
                .unwrap()
                .unwrap();
        assert!(filter.matches(&candidate("IMG_001.JPG", "jpg", "DCIM/2024")));
        assert!(!filter.matches(&candidate("IMG_001.JPG", "jpg", "other")));
        assert!(!filter.matches(&candidate("other.jpg", "jpg", "DCIM/2024")));
    }

    #[test]
    fn format_filter_uses_aliases() {
        let filter = CandidateFilter::parse("format:tif").unwrap();
        assert!(filter.matches(&candidate("scan.tiff", "tiff", "")));
        assert!(!filter.matches(&candidate("scan.png", "png", "")));
    }

    #[test]
    fn unknown_field_is_rejected() {
        let error = CandidateFilter::parse("bogus:1").unwrap_err();
        assert!(error.to_string().contains("unknown filter field"));
    }

    #[test]
    fn missing_field_is_rejected() {
        let error = CandidateFilter::parse("jpg").unwrap_err();
        assert!(error.to_string().contains("missing a field"));
    }

    #[test]
    fn size_predicates_cover_comparators_and_ranges() {
        let ge = CandidateFilter::parse("size:>=1K").unwrap();
        assert!(ge.matches(&candidate("a.bin", "bin", "")) == false); // size 10
        let big = CandidateFilter::parse("size:>1K").unwrap();
        assert!(!big.matches(&candidate("a.bin", "bin", "")));
        let range = CandidateFilter::parse("size:5-20").unwrap();
        assert!(range.matches(&candidate("a.bin", "bin", "")));
        let eq = CandidateFilter::parse("size:10").unwrap();
        assert!(eq.matches(&candidate("a.bin", "bin", "")));
        let bad = CandidateFilter::parse("size:banana").unwrap_err();
        assert!(bad.to_string().contains("not a byte size"));
        let inverted = CandidateFilter::parse("size:20-5").unwrap_err();
        assert!(inverted.to_string().contains("inverted"));
    }

    #[test]
    fn entropy_range_only_matches_recorded_entropy() {
        let filter = CandidateFilter::parse("entropy:7.0-8.0").unwrap();
        let mut c = candidate("a.jpg", "jpg", "");
        assert!(!filter.matches(&c)); // no entropy recorded
        c.entropy = Some(7.9);
        assert!(filter.matches(&c));
        c.entropy = Some(3.1);
        assert!(!filter.matches(&c));
        assert!(CandidateFilter::parse("entropy:9-10").is_err());
    }

    #[test]
    fn state_method_and_date_filters_work() {
        let mut c = candidate("IMG_1.JPG", "jpg", "DCIM");
        c.state = EntryState::Deleted;
        c.method = RecoveryMethod::FatDirectory;
        c.modified = Some("2026-05-04T10:00:00".to_string());
        let f = CandidateFilter::parse_all(&[
            "state:deleted".to_string(),
            "method:fat-directory".to_string(),
            "modified-after:2026-01-01".to_string(),
            "modified-before:2026-06-01".to_string(),
        ])
        .unwrap()
        .unwrap();
        assert!(f.matches(&c));
        let f2 = CandidateFilter::parse("modified-after:2026-06-01").unwrap();
        assert!(!f2.matches(&c));
        assert!(CandidateFilter::parse("state:banana").is_err());
        assert!(CandidateFilter::parse("modified-after:2026-13-99").is_err());
    }
}
