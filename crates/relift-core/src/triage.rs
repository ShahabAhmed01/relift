//! Triage over raw sources: printable strings and indicator extraction.
//!
//! This is the equivalent of `strings` and a small `bulk_extractor`: it streams
//! a source (or a byte range inside it) and reports printable ASCII/UTF-16LE
//! text plus high-value indicators such as e-mail addresses, URLs, IP
//! addresses, payment-card numbers and cloud API keys.
//!
//! Extraction is deliberately conservative: card numbers must pass the Luhn
//! check, MAC addresses of all zeros/all ones are dropped, and values are
//! de-duplicated by (kind, value) so a repeated banner does not drown the
//! report. Every hit carries its absolute byte offset in the source, which is
//! what makes a finding actionable in a carving or recovery session.

use std::collections::HashMap;
use std::sync::OnceLock;

use regex::Regex;

use crate::error::{Error, Result};
use crate::source::ReadOnlySource;

/// Size of one streaming read. Large enough that per-block overhead is
/// negligible, small enough that memory use stays flat on terabyte sources.
const SCAN_BLOCK: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringEncoding {
    Ascii,
    Utf16Le,
}

impl StringEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Utf16Le => "utf16le",
        }
    }
}

#[derive(Debug, Clone)]
pub struct StringsOptions {
    pub offset: u64,
    pub length: Option<u64>,
    pub min_length: usize,
    pub max_length: usize,
    pub ascii: bool,
    pub utf16le: bool,
}

impl Default for StringsOptions {
    fn default() -> Self {
        Self {
            offset: 0,
            length: None,
            min_length: 4,
            max_length: 4096,
            ascii: true,
            utf16le: true,
        }
    }
}

impl StringsOptions {
    fn normalized(&self) -> Self {
        let mut options = self.clone();
        options.min_length = options.min_length.max(1);
        options.max_length = options.max_length.max(options.min_length);
        if !options.ascii && !options.utf16le {
            options.ascii = true;
            options.utf16le = true;
        }
        options
    }

    fn range(&self, total: u64) -> (u64, u64) {
        let start = self.offset.min(total);
        let end = match self.length {
            Some(length) => start.saturating_add(length).min(total),
            None => total,
        };
        (start, end)
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct StringHit {
    pub offset: u64,
    pub encoding: &'static str,
    pub text: String,
}

#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct StringsSummary {
    pub hits: u64,
    pub bytes_scanned: u64,
}

/// Stream printable strings from `src`. Hits are emitted in source order.
pub fn scan_strings(
    src: &dyn ReadOnlySource,
    options: &StringsOptions,
    sink: &mut dyn FnMut(StringHit),
) -> Result<StringsSummary> {
    let options = options.normalized();
    let (start, end) = options.range(src.len());
    let mut summary = StringsSummary::default();
    if start >= end {
        return Ok(summary);
    }

    let mut carry: Vec<u8> = Vec::new();
    let mut carry_base = start;
    let mut pos = start;
    while pos < end {
        let want = ((end - pos) as usize).min(SCAN_BLOCK);
        let mut block = vec![0u8; want];
        let read = src.read_at(pos, &mut block)?;
        if read == 0 {
            break;
        }
        block.truncate(read);
        if carry.is_empty() {
            carry_base = pos;
        }
        pos += read as u64;
        summary.bytes_scanned += read as u64;
        carry.extend_from_slice(&block);

        if pos >= end {
            scan_region(&carry, carry_base, true, &options, &mut summary, sink);
            carry.clear();
            break;
        }
        let keep = scan_region(&carry, carry_base, false, &options, &mut summary, sink);
        if keep == 0 {
            carry.clear();
            carry_base = pos;
        } else {
            let drop = keep.min(carry.len());
            carry.drain(..drop);
            carry_base += drop as u64;
        }
    }
    if !carry.is_empty() {
        scan_region(&carry, carry_base, true, &options, &mut summary, sink);
    }
    Ok(summary)
}

/// Scan one buffered region. Returns the index of the first byte that must be
/// kept for the next block because it may be part of a longer string.
fn scan_region(
    buf: &[u8],
    base: u64,
    at_end: bool,
    options: &StringsOptions,
    summary: &mut StringsSummary,
    sink: &mut dyn FnMut(StringHit),
) -> usize {
    let mut unprocessed = buf.len();
    let mut i = 0usize;
    while i < buf.len() {
        if options.utf16le && is_printable(buf[i]) && i + 1 < buf.len() && buf[i + 1] == 0 {
            let start = i;
            let mut j = i;
            while j + 1 < buf.len() && is_printable(buf[j]) && buf[j + 1] == 0 {
                j += 2;
            }
            let dangling_printable = j + 1 == buf.len() && is_printable(buf[j]);
            if !at_end && (j == buf.len() || dangling_printable) {
                let flush_end = j.saturating_sub(options.max_length * 2);
                if flush_end > start {
                    emit_utf16(
                        &buf[start..flush_end],
                        base + start as u64,
                        options,
                        summary,
                        sink,
                    );
                    unprocessed = unprocessed.min(flush_end);
                } else {
                    unprocessed = unprocessed.min(start);
                }
                break;
            }
            emit_utf16(&buf[start..j], base + start as u64, options, summary, sink);
            i = j;
            continue;
        }
        if options.ascii && is_printable(buf[i]) {
            let start = i;
            while i < buf.len() && is_printable(buf[i]) {
                i += 1;
            }
            if i == buf.len() && !at_end {
                // A printable run that reaches the end of this block may
                // continue into the next one. Keep at most one maximum-length
                // string so a file that is one giant run cannot grow the carry
                // buffer without bound.
                let flush_end = i.saturating_sub(options.max_length);
                if flush_end > start {
                    emit_ascii(
                        &buf[start..flush_end],
                        base + start as u64,
                        options,
                        summary,
                        sink,
                    );
                    unprocessed = unprocessed.min(flush_end);
                } else {
                    unprocessed = unprocessed.min(start);
                }
                break;
            }
            emit_ascii(&buf[start..i], base + start as u64, options, summary, sink);
            continue;
        }
        i += 1;
    }
    unprocessed
}

fn emit_ascii(
    run: &[u8],
    base: u64,
    options: &StringsOptions,
    summary: &mut StringsSummary,
    sink: &mut dyn FnMut(StringHit),
) {
    let mut start = 0usize;
    while start < run.len() {
        let end = (start + options.max_length).min(run.len());
        if end - start >= options.min_length {
            summary.hits += 1;
            sink(StringHit {
                offset: base + start as u64,
                encoding: StringEncoding::Ascii.as_str(),
                text: String::from_utf8_lossy(&run[start..end]).into_owned(),
            });
        }
        start = end;
    }
}

fn emit_utf16(
    run: &[u8],
    base: u64,
    options: &StringsOptions,
    summary: &mut StringsSummary,
    sink: &mut dyn FnMut(StringHit),
) {
    let chars: Vec<u8> = run.iter().step_by(2).copied().collect();
    let mut start = 0usize;
    while start < chars.len() {
        let end = (start + options.max_length).min(chars.len());
        if end - start >= options.min_length {
            summary.hits += 1;
            sink(StringHit {
                offset: base + (start * 2) as u64,
                encoding: StringEncoding::Utf16Le.as_str(),
                text: String::from_utf8_lossy(&chars[start..end]).into_owned(),
            });
        }
        start = end;
    }
}

fn is_printable(byte: u8) -> bool {
    (0x20..=0x7E).contains(&byte)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ArtifactKind {
    Email,
    Url,
    Ipv4,
    MacAddress,
    CreditCard,
    BitcoinAddress,
    AwsAccessKey,
    GoogleApiKey,
    PrivateKey,
    Jwt,
}

impl ArtifactKind {
    pub const ALL: [Self; 10] = [
        Self::Email,
        Self::Url,
        Self::Ipv4,
        Self::MacAddress,
        Self::CreditCard,
        Self::BitcoinAddress,
        Self::AwsAccessKey,
        Self::GoogleApiKey,
        Self::PrivateKey,
        Self::Jwt,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Url => "url",
            Self::Ipv4 => "ipv4",
            Self::MacAddress => "mac_address",
            Self::CreditCard => "credit_card",
            Self::BitcoinAddress => "bitcoin_address",
            Self::AwsAccessKey => "aws_access_key",
            Self::GoogleApiKey => "google_api_key",
            Self::PrivateKey => "private_key",
            Self::Jwt => "jwt",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        let normalized = value.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == normalized)
    }

    /// Parse a comma-separated kind list; an empty list selects every kind.
    pub fn parse_list(values: &[String]) -> Result<Vec<Self>> {
        if values.is_empty() {
            return Ok(Self::ALL.to_vec());
        }
        let mut kinds = Vec::new();
        for value in values {
            for item in value.split(',') {
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                let kind = Self::parse(item).ok_or_else(|| {
                    Error::invalid(format!(
                        "unknown artifact kind {item:?}; known kinds: {}",
                        Self::ALL
                            .iter()
                            .map(|kind| kind.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ))
                })?;
                if !kinds.contains(&kind) {
                    kinds.push(kind);
                }
            }
        }
        if kinds.is_empty() {
            return Ok(Self::ALL.to_vec());
        }
        Ok(kinds)
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Artifact {
    pub kind: &'static str,
    pub value: String,
    pub offset: u64,
    pub encoding: &'static str,
    pub count: u64,
}

#[derive(Debug, Clone, Default)]
pub struct ArtifactOptions {
    pub strings: StringsOptions,
    pub kinds: Vec<ArtifactKind>,
    pub limit: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ArtifactsSummary {
    pub artifacts: Vec<Artifact>,
    pub strings_scanned: u64,
    pub bytes_scanned: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy)]
struct Pattern {
    kind: ArtifactKind,
    regex: &'static str,
}

const PATTERN_SPECS: &[Pattern] = &[
    Pattern {
        kind: ArtifactKind::Email,
        regex: r"(?i)[a-z0-9._%+\-]+@[a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.[a-z]{2,24}",
    },
    Pattern {
        kind: ArtifactKind::Url,
        regex: r#"(?i)\b(?:https?|ftp)://[^\s"'<>(){}\[\]]{4,2048}"#,
    },
    Pattern {
        kind: ArtifactKind::Ipv4,
        regex: r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b",
    },
    Pattern {
        kind: ArtifactKind::MacAddress,
        regex: r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b",
    },
    Pattern {
        kind: ArtifactKind::CreditCard,
        regex: r"\b(?:\d[ -]?){12,18}\d\b",
    },
    Pattern {
        kind: ArtifactKind::BitcoinAddress,
        regex: r"\b(?:bc1[ac-hj-np-z02-9]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b",
    },
    Pattern {
        kind: ArtifactKind::AwsAccessKey,
        regex: r"\bAKIA[0-9A-Z]{16}\b",
    },
    Pattern {
        kind: ArtifactKind::GoogleApiKey,
        regex: r"\bAIza[0-9A-Za-z\-_]{35}\b",
    },
    Pattern {
        kind: ArtifactKind::PrivateKey,
        regex: r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
    },
    Pattern {
        kind: ArtifactKind::Jwt,
        regex: r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b",
    },
];

fn compiled_patterns() -> &'static Vec<(ArtifactKind, Regex)> {
    static COMPILED: OnceLock<Vec<(ArtifactKind, Regex)>> = OnceLock::new();
    COMPILED.get_or_init(|| {
        PATTERN_SPECS
            .iter()
            .map(|pattern| {
                let regex = Regex::new(pattern.regex)
                    .unwrap_or_else(|error| panic!("built-in artifact regex is invalid: {error}"));
                (pattern.kind, regex)
            })
            .collect()
    })
}

/// Extract indicators from a source. Results are unique per (kind, value) with
/// the offset of the first occurrence and a total occurrence count.
pub fn scan_artifacts(
    src: &dyn ReadOnlySource,
    options: &ArtifactOptions,
) -> Result<ArtifactsSummary> {
    let kinds = if options.kinds.is_empty() {
        ArtifactKind::ALL.to_vec()
    } else {
        options.kinds.clone()
    };
    let limit = if options.limit == 0 {
        10_000
    } else {
        options.limit
    };
    let patterns = compiled_patterns();
    let mut found: HashMap<(ArtifactKind, String), Artifact> = HashMap::new();
    let mut truncated = false;

    let mut strings_options = options.strings.clone();
    // Very short strings cannot contain any supported indicator.
    strings_options.min_length = strings_options.min_length.max(4);

    let summary = scan_strings(src, &strings_options, &mut |hit| {
        if truncated {
            return;
        }
        let multiplier = if hit.encoding == StringEncoding::Utf16Le.as_str() {
            2u64
        } else {
            1u64
        };
        for (kind, regex) in patterns {
            if !kinds.contains(kind) {
                continue;
            }
            for matched in regex.find_iter(&hit.text) {
                let mut value = matched.as_str().to_string();
                if *kind == ArtifactKind::Url {
                    value = value.trim_end_matches(['.', ',', ';', ':']).to_string();
                }
                if !accept_value(*kind, &value) {
                    continue;
                }
                let offset = hit.offset + (matched.start() as u64) * multiplier;
                match found.get_mut(&(*kind, value.clone())) {
                    Some(artifact) => {
                        artifact.count += 1;
                        if offset < artifact.offset {
                            artifact.offset = offset;
                            artifact.encoding = hit.encoding;
                        }
                    }
                    None => {
                        if found.len() >= limit {
                            truncated = true;
                            return;
                        }
                        found.insert(
                            (*kind, value.clone()),
                            Artifact {
                                kind: kind.as_str(),
                                value,
                                offset,
                                encoding: hit.encoding,
                                count: 1,
                            },
                        );
                    }
                }
            }
        }
    })?;

    let mut artifacts: Vec<Artifact> = found.into_values().collect();
    artifacts.sort_by(|a, b| a.kind.cmp(b.kind).then(a.offset.cmp(&b.offset)));
    Ok(ArtifactsSummary {
        artifacts,
        strings_scanned: summary.hits,
        bytes_scanned: summary.bytes_scanned,
        truncated,
    })
}

fn accept_value(kind: ArtifactKind, value: &str) -> bool {
    match kind {
        ArtifactKind::CreditCard => luhn(value),
        ArtifactKind::Ipv4 => value != "0.0.0.0" && value != "255.255.255.255",
        ArtifactKind::MacAddress => {
            let normalized = value.to_ascii_lowercase();
            normalized != "00:00:00:00:00:00"
                && normalized != "ff:ff:ff:ff:ff:ff"
                && normalized != "00-00-00-00-00-00"
                && normalized != "ff-ff-ff-ff-ff-ff"
        }
        ArtifactKind::Email => value.len() <= 320,
        _ => true,
    }
}

fn luhn(value: &str) -> bool {
    let digits: Vec<u32> = value
        .chars()
        .filter(|ch| ch.is_ascii_digit())
        .filter_map(|ch| ch.to_digit(10))
        .collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum = 0u32;
    let parity = digits.len() % 2;
    for (index, digit) in digits.iter().enumerate() {
        let mut value = *digit;
        if index % 2 == parity {
            value *= 2;
            if value > 9 {
                value -= 9;
            }
        }
        sum += value;
    }
    sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::FileSource;
    use std::io::Write;

    #[test]
    fn strings_are_streamed_with_absolute_offsets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("strings.bin");
        let mut data = vec![0u8; 4096];
        data[100..112].copy_from_slice(b"Hello World!");
        data[2000..2009].copy_from_slice(b"secondhit");
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(&data).unwrap();
        drop(file);

        let source = FileSource::open(&path).unwrap();
        let mut hits = Vec::new();
        let summary = scan_strings(&source, &StringsOptions::default(), &mut |hit| {
            hits.push(hit);
        })
        .unwrap();
        assert_eq!(summary.hits, 2);
        assert_eq!(hits[0].offset, 100);
        assert_eq!(hits[0].text, "Hello World!");
        assert_eq!(hits[1].offset, 2000);
    }

    #[test]
    fn strings_span_block_boundaries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("boundary.bin");
        let marker = b"cross-boundary-marker";
        let mut data = vec![0u8; SCAN_BLOCK + 64];
        let start = SCAN_BLOCK - 10;
        data[start..start + marker.len()].copy_from_slice(marker);
        std::fs::write(&path, &data).unwrap();

        let source = FileSource::open(&path).unwrap();
        let mut found = false;
        scan_strings(&source, &StringsOptions::default(), &mut |hit| {
            if hit.text.contains("cross-boundary-marker") && hit.offset == start as u64 {
                found = true;
            }
        })
        .unwrap();
        assert!(
            found,
            "string straddling the block boundary was not reported"
        );
    }

    #[test]
    fn extracts_unique_indicators() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("artifacts.bin");
        let text = b"contact alice@example.com or alice@example.com\n\
                     visit https://example.com/path?q=1.\n\
                     host 192.168.1.10 mac de:ad:be:ef:00:01\n\
                     card 4111 1111 1111 1111 and bad 4111 1111 1111 1112\n\
                     key AKIAIOSFODNN7EXAMPLE";
        let mut data = vec![0u8; 128];
        data.extend_from_slice(text);
        std::fs::write(&path, &data).unwrap();

        let source = FileSource::open(&path).unwrap();
        let summary = scan_artifacts(&source, &ArtifactOptions::default()).unwrap();
        let kinds: Vec<&str> = summary
            .artifacts
            .iter()
            .map(|artifact| artifact.kind)
            .collect();
        assert!(kinds.contains(&"email"), "{kinds:?}");
        assert!(kinds.contains(&"url"), "{kinds:?}");
        assert!(kinds.contains(&"ipv4"), "{kinds:?}");
        assert!(kinds.contains(&"mac_address"), "{kinds:?}");
        assert!(kinds.contains(&"credit_card"), "{kinds:?}");
        assert!(kinds.contains(&"aws_access_key"), "{kinds:?}");
        let email = summary
            .artifacts
            .iter()
            .find(|artifact| artifact.kind == "email")
            .unwrap();
        assert_eq!(email.count, 2);
        assert_eq!(email.offset, 136);
        assert!(!summary
            .artifacts
            .iter()
            .any(|artifact| artifact.value == "4111 1111 1111 1112"));
    }

    #[test]
    fn luhn_validation() {
        assert!(luhn("4111 1111 1111 1111"));
        assert!(!luhn("4111 1111 1111 1112"));
        assert!(!luhn("1234"));
    }

    #[test]
    fn artifact_kind_parsing() {
        assert_eq!(ArtifactKind::parse("URL"), Some(ArtifactKind::Url));
        assert_eq!(
            ArtifactKind::parse("credit-card"),
            Some(ArtifactKind::CreditCard)
        );
        assert_eq!(ArtifactKind::parse("bogus"), None);
        assert!(ArtifactKind::parse_list(&[]).unwrap().len() == 10);
    }
}
