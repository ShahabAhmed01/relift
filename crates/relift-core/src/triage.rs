//! Triage over raw sources: printable strings and indicator extraction.
//!
//! This is the equivalent of `strings` and a small `bulk_extractor`: it streams
//! a source (or a byte range inside it) and reports printable ASCII/UTF-16LE
//! text plus high-value indicators such as e-mail addresses, URLs, IP
//! addresses, payment-card numbers and cloud API keys.
//!
//! Extraction is deliberately conservative: card numbers must pass the Luhn
//! check, IBANs the mod-97 check, SSNs the area/group/serial rules, MAC
//! addresses of all zeros/all ones are dropped, and values are de-duplicated
//! by (kind, value) so a repeated banner does not drown the report. Every hit
//! carries its absolute byte offset in the source, which is what makes a
//! finding actionable in a carving or recovery session.
//!
//! On top of single indicators this module provides bulk_extractor-style
//! reporting: [`histogram_from`] aggregates an artifact summary into per-kind
//! totals plus the most frequent values, and [`scan_wordlist`] builds a word
//! frequency list over the same streamed strings.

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
    Domain,
    Ipv4,
    MacAddress,
    Phone,
    Ssn,
    Iban,
    CreditCard,
    BitcoinAddress,
    AwsAccessKey,
    GoogleApiKey,
    PrivateKey,
    Jwt,
    Cookie,
    Usb,
    Base64,
    Cve,
}

impl ArtifactKind {
    pub const ALL: [Self; 18] = [
        Self::Email,
        Self::Url,
        Self::Domain,
        Self::Ipv4,
        Self::MacAddress,
        Self::Phone,
        Self::Ssn,
        Self::Iban,
        Self::CreditCard,
        Self::BitcoinAddress,
        Self::AwsAccessKey,
        Self::GoogleApiKey,
        Self::PrivateKey,
        Self::Jwt,
        Self::Cookie,
        Self::Usb,
        Self::Base64,
        Self::Cve,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Url => "url",
            Self::Domain => "domain",
            Self::Ipv4 => "ipv4",
            Self::MacAddress => "mac_address",
            Self::Phone => "phone",
            Self::Ssn => "ssn",
            Self::Iban => "iban",
            Self::CreditCard => "credit_card",
            Self::BitcoinAddress => "bitcoin_address",
            Self::AwsAccessKey => "aws_access_key",
            Self::GoogleApiKey => "google_api_key",
            Self::PrivateKey => "private_key",
            Self::Jwt => "jwt",
            Self::Cookie => "cookie",
            Self::Usb => "usb",
            Self::Base64 => "base64",
            Self::Cve => "cve",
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
        kind: ArtifactKind::Domain,
        regex: r#"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|app|ai|edu|gov|mil|info|biz|co|me|us|uk|de|fr|jp|cn|ru|br|au|ca|in|nl|se|no|es|it|ch|at|be|xyz|top|site|online|store|tech|club|live|life|world|cloud|net|pro|gg|tv|cc|ly|to|sh|fm|am|ws|name|aero|asia|cat|coop|int|jobs|mobi|museum|tel|travel|xxx|ac|ad|ae|af|ag|al|am|ao|aq|ar|as|at|aw|ax|az|ba|bb|bd|be|bf|bg|bh|bi|bj|bm|bn|bo|bq|bs|bt|bv|bw|by|bz|cd|cf|cg|ci|cl|cm|cn|cr|cu|cv|cw|cx|cy|cz|dj|dk|dm|do|dz|ec|ee|eg|eh|er|et|eu|fi|fj|fk|fm|fo|ga|gd|ge|gf|gg|gh|gi|gl|gm|gn|gp|gq|gr|gs|gt|gu|gw|gy|hk|hm|hn|hr|ht|hu|id|ie|il|im|in|iq|ir|is|je|jm|jo|ke|kg|kh|ki|km|kn|kp|kr|kw|ky|kz|la|lb|lc|li|lk|lr|ls|lt|lu|lv|ly|ma|mc|md|mg|mh|mk|ml|mm|mn|mo|mp|mq|mr|ms|mt|mu|mv|mw|mx|my|mz|na|nc|ne|nf|ng|ni|np|nr|nu|nz|om|pa|pe|pf|pg|ph|pk|pl|pm|pn|pr|ps|pt|pw|py|qa|re|ro|rs|rw|sa|sb|sc|sd|sg|si|sj|sk|sl|sm|sn|so|sr|ss|st|su|sv|sx|sy|sz|tc|td|tf|tg|th|tj|tk|tl|tm|tn|tp|tr|tt|tw|tz|ua|ug|uy|uz|va|vc|ve|vg|vi|vn|vu|wf|ye|yt|za|zm|zw)\b"#,
    },
    Pattern {
        kind: ArtifactKind::Phone,
        regex: r"(?:\+\d{1,3}[\s.-]?)?(?:\(\d{1,5}\)[\s.-]?|\d{1,5}[\s.-])?\d{3}[\s.-]\d{3,4}[\s.-]?\d{0,4}\b",
    },
    Pattern {
        kind: ArtifactKind::Ssn,
        regex: r"\b\d{3}-\d{2}-\d{4}\b",
    },
    Pattern {
        kind: ArtifactKind::Iban,
        regex: r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b",
    },
    Pattern {
        kind: ArtifactKind::Cookie,
        regex: r#"(?i)(?:set-cookie|cookie):[ \t]*[A-Za-z0-9_.\-]{2,64}=[^\s;\",']{1,256}"#,
    },
    Pattern {
        kind: ArtifactKind::Usb,
        regex: r"(?i)\bvid_0x[0-9a-f]{4}&pid_0x[0-9a-f]{4}\b",
    },
    Pattern {
        kind: ArtifactKind::Base64,
        regex: r"\b[A-Za-z0-9+/]{40,}={0,2}",
    },
    Pattern {
        kind: ArtifactKind::Cve,
        regex: r"(?i)\bCVE-\d{4}-\d{4,7}\b",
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
                let value = normalize_value(*kind, matched.as_str());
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

// ===== Histograms and wordlists (bulk_extractor-style reporting) =====

/// Per-kind totals for a histogram: how many distinct values were found and
/// how many times they occurred in total.
#[derive(Debug, Clone, serde::Serialize)]
pub struct KindTotal {
    pub kind: &'static str,
    pub unique: u64,
    pub occurrences: u64,
}

/// A histogram over extracted artifacts: per-kind totals plus the globally
/// most frequent values (bulk_extractor writes these as `*_histogram.txt`).
#[derive(Debug, Clone, serde::Serialize)]
pub struct Histogram {
    pub totals: Vec<KindTotal>,
    pub top: Vec<Artifact>,
    pub unique: u64,
    pub occurrences: u64,
}

/// Build a histogram from an artifact summary. `top` is the number of most
/// frequent values kept globally (`0` means 100). Totals always cover every
/// kind, even when it produced nothing.
pub fn histogram_from(artifacts: &[Artifact], top: usize) -> Histogram {
    let top = if top == 0 { 100 } else { top };
    let mut totals = Vec::new();
    let mut occurrences = 0u64;
    for kind in ArtifactKind::ALL {
        let matching: Vec<&Artifact> = artifacts
            .iter()
            .filter(|artifact| artifact.kind == kind.as_str())
            .collect();
        let count: u64 = matching.iter().map(|artifact| artifact.count).sum();
        occurrences += count;
        totals.push(KindTotal {
            kind: kind.as_str(),
            unique: matching.len() as u64,
            occurrences: count,
        });
    }
    let mut sorted: Vec<Artifact> = artifacts.to_vec();
    sorted.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.kind.cmp(b.kind))
            .then_with(|| a.value.cmp(&b.value))
    });
    sorted.truncate(top);
    Histogram {
        totals,
        top: sorted,
        unique: artifacts.len() as u64,
        occurrences,
    }
}

#[derive(Debug, Clone)]
pub struct WordlistOptions {
    pub strings: StringsOptions,
    /// Minimum word length (inclusive).
    pub min_length: usize,
    /// Maximum word length (inclusive).
    pub max_length: usize,
    /// Maximum unique words kept (`0` means the 100,000 default cap).
    pub limit: usize,
    /// Fold words to lowercase before counting.
    pub lowercase: bool,
}

impl Default for WordlistOptions {
    fn default() -> Self {
        Self {
            strings: StringsOptions::default(),
            min_length: 4,
            max_length: 64,
            limit: 10_000,
            lowercase: false,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct WordEntry {
    pub word: String,
    pub count: u64,
}

/// A word frequency list over printable strings, bulk_extractor-style:
/// unique words with occurrence counts, most frequent first.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Wordlist {
    pub words: Vec<WordEntry>,
    pub unique: u64,
    pub total: u64,
    pub truncated: bool,
}

/// Stream a source and build a word frequency list. Words are maximal runs of
/// alphanumeric characters inside printable strings (ASCII and UTF-16LE).
pub fn scan_wordlist(src: &dyn ReadOnlySource, options: &WordlistOptions) -> Result<Wordlist> {
    let limit = if options.limit == 0 {
        100_000
    } else {
        options.limit
    };
    let min_length = options.min_length.max(1);
    let max_length = options.max_length.max(min_length);

    let mut strings_options = options.strings.clone();
    strings_options.min_length = strings_options.min_length.min(min_length).max(1);
    strings_options.max_length = strings_options.max_length.max(max_length);

    let mut counts: HashMap<String, u64> = HashMap::new();
    let mut total = 0u64;
    let mut truncated = false;

    scan_strings(src, &strings_options, &mut |hit| {
        if truncated {
            return;
        }
        let mut current = String::new();
        let mut flush = |current: &mut String, counts: &mut HashMap<String, u64>| {
            if current.is_empty() {
                return;
            }
            let word = std::mem::take(current);
            let word = if options.lowercase {
                word.to_lowercase()
            } else {
                word
            };
            if word.chars().count() >= min_length && word.chars().count() <= max_length {
                total += 1;
                *counts.entry(word).or_insert(0) += 1;
            }
        };
        for ch in hit.text.chars() {
            if ch.is_alphanumeric() {
                current.push(ch);
            } else {
                flush(&mut current, &mut counts);
            }
        }
        flush(&mut current, &mut counts);
        if counts.len() > limit {
            truncated = true;
        }
    })?;

    let unique = counts.len() as u64;
    let mut words: Vec<WordEntry> = counts
        .into_iter()
        .map(|(word, count)| WordEntry { word, count })
        .collect();
    words.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.word.cmp(&b.word)));
    words.truncate(limit);
    Ok(Wordlist {
        words,
        unique,
        total,
        truncated,
    })
}

/// Canonicalize a raw regex match before it is stored or validated, so the
/// same indicator found in different casing or spacing de-duplicates to one
/// entry.
fn normalize_value(kind: ArtifactKind, raw: &str) -> String {
    match kind {
        ArtifactKind::Url => raw.trim_end_matches(['.', ',', ';', ':']).to_string(),
        ArtifactKind::Domain => raw.to_ascii_lowercase(),
        ArtifactKind::Cve => raw.to_ascii_uppercase(),
        ArtifactKind::Iban => raw.replace(' ', ""),
        ArtifactKind::Cookie => match raw.find(':') {
            Some(colon) => raw[colon + 1..]
                .trim()
                .trim_end_matches(['.', ',', ';'])
                .to_string(),
            None => raw.to_string(),
        },
        _ => raw.to_string(),
    }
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
        ArtifactKind::Domain => {
            value.len() <= 253
                && value.contains('.')
                && !value.starts_with('.')
                && !value.ends_with('.')
                && !value.contains("..")
        }
        ArtifactKind::Phone => {
            let digits = value.chars().filter(|ch| ch.is_ascii_digit()).count();
            (7..=15).contains(&digits)
        }
        ArtifactKind::Ssn => {
            let parts: Vec<&str> = value.split('-').collect();
            if parts.len() != 3 {
                return false;
            }
            let area = parts[0];
            let group = parts[1];
            let serial = parts[2];
            let invalid_area = area == "000"
                || area == "666"
                || area.starts_with('9')
                || area.chars().any(|ch| !ch.is_ascii_digit());
            !(invalid_area
                || group == "00"
                || serial == "0000"
                || area.len() != 3
                || group.len() != 2
                || serial.len() != 4)
        }
        ArtifactKind::Iban => iban_mod97(value) == 1,
        ArtifactKind::Cookie => value.contains('='),
        ArtifactKind::Base64 => {
            // A bare 40+ letter run is almost always prose, not base64:
            // require digit/symbol content or padding to cut false positives.
            value.len() >= 40
                && value.len() % 4 == 0
                && (value.ends_with('=')
                    || value
                        .chars()
                        .any(|ch| ch.is_ascii_digit() || ch == '+' || ch == '/'))
        }
        _ => true,
    }
}

/// IBAN validation: move the first four characters to the end, convert
/// letters to numbers (A=10 .. Z=35) and check the result mod 97 == 1.
fn iban_mod97(value: &str) -> u32 {
    if value.len() < 15 || value.len() > 34 || !value.chars().all(|ch| ch.is_ascii_alphanumeric()) {
        return 0;
    }
    let rearranged = format!("{}{}", &value[4..], &value[..4]);
    let mut remainder: u32 = 0;
    for ch in rearranged.chars() {
        let digits = match ch {
            '0'..='9' => ch.to_digit(10).unwrap().to_string(),
            'A'..='Z' => (ch as u32 - 'A' as u32 + 10).to_string(),
            _ => return 0,
        };
        for digit in digits.chars() {
            remainder = (remainder * 10 + digit.to_digit(10).unwrap()) % 97;
        }
    }
    remainder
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
        assert!(ArtifactKind::parse_list(&[]).unwrap().len() == 18);
        assert_eq!(ArtifactKind::parse("CVE"), Some(ArtifactKind::Cve));
        assert_eq!(ArtifactKind::parse("ssn"), Some(ArtifactKind::Ssn));
    }

    fn source_with(data: &[u8]) -> (tempfile::TempDir, FileSource) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("case.bin");
        let mut blob = vec![0u8; 64];
        blob.extend_from_slice(data);
        std::fs::write(&path, &blob).unwrap();
        let source = FileSource::open(&path).unwrap();
        (dir, source)
    }

    #[test]
    fn extracts_new_indicator_kinds() {
        let text = b"domain evil-example.ru, phone +1 (555) 123-4567, ssn 078-05-1120 and bad 000-12-3456, \
                     iban DE89 3704 0044 0532 0130 00, cookie: session=abc123def456, \
                     usb vid_0x046d&pid_0xc52b, cve CVE-2021-44228, \
                     b64 aGVsbG8gd29ybGQgdGhpcyBpcyBhIGxvbmcgYmFzZTY0IHN0cmluZyE= ";
        let (_dir, source) = source_with(text);
        let summary = scan_artifacts(&source, &ArtifactOptions::default()).unwrap();
        let values = |kind: &str| -> Vec<&str> {
            summary
                .artifacts
                .iter()
                .filter(|a| a.kind == kind)
                .map(|a| a.value.as_str())
                .collect()
        };
        assert!(
            values("domain").contains(&"evil-example.ru"),
            "{:?}",
            values("domain")
        );
        assert!(
            values("phone").iter().any(|v| v.contains("555")),
            "{:?}",
            values("phone")
        );
        assert!(
            values("ssn").contains(&"078-05-1120"),
            "{:?}",
            values("ssn")
        );
        assert!(
            !values("ssn").contains(&"000-12-3456"),
            "{:?}",
            values("ssn")
        );
        assert!(
            values("iban").contains(&"DE89370400440532013000"),
            "{:?}",
            values("iban")
        );
        assert!(
            values("cookie").contains(&"session=abc123def456"),
            "{:?}",
            values("cookie")
        );
        assert!(
            values("usb").contains(&"vid_0x046d&pid_0xc52b"),
            "{:?}",
            values("usb")
        );
        assert!(
            values("cve").contains(&"CVE-2021-44228"),
            "{:?}",
            values("cve")
        );
        assert!(
            values("base64").iter().any(|v| v.starts_with("aGVsbG8")),
            "{:?}",
            values("base64")
        );
    }

    #[test]
    fn iban_mod97_validation() {
        assert_eq!(iban_mod97("DE89370400440532013000"), 1);
        assert_ne!(iban_mod97("DE89370400440532013001"), 1);
        assert_eq!(iban_mod97("GB29NWBK60161331926819"), 1);
        assert_eq!(iban_mod97("tooshort"), 0);
    }

    #[test]
    fn histogram_sorts_by_frequency_and_totals_all_kinds() {
        let text = b"alice@example.com alice@example.com alice@example.com bob@example.com \
                     https://example.com/ https://example.com/ CVE-2021-44228";
        let (_dir, source) = source_with(text);
        let summary = scan_artifacts(&source, &ArtifactOptions::default()).unwrap();
        let histogram = histogram_from(&summary.artifacts, 10);
        assert_eq!(histogram.totals.len(), 18);
        let email = histogram
            .totals
            .iter()
            .find(|total| total.kind == "email")
            .unwrap()
            .clone();
        assert_eq!(email.unique, 2);
        assert_eq!(email.occurrences, 4);
        // Domains are also extracted from inside emails and URLs (as
        // bulk_extractor does), so example.com is the most frequent value.
        assert_eq!(histogram.top[0].value, "example.com");
        assert_eq!(histogram.top[0].count, 6);
        assert!(histogram.top.windows(2).all(|w| w[0].count >= w[1].count));
    }

    #[test]
    fn wordlist_counts_dedups_and_caps() {
        let text = b"apple banana apple banana apple cherry cherry banana";
        let (_dir, source) = source_with(text);
        let options = WordlistOptions {
            min_length: 4,
            limit: 10,
            ..WordlistOptions::default()
        };
        let list = scan_wordlist(&source, &options).unwrap();
        assert_eq!(list.total, 8);
        assert_eq!(list.unique, 3);
        assert_eq!(list.words[0].word, "apple");
        assert_eq!(list.words[0].count, 3);
        assert_eq!(list.words[1].word, "banana");
        assert_eq!(list.words[2].word, "cherry");

        let options = WordlistOptions {
            min_length: 4,
            limit: 2,
            ..WordlistOptions::default()
        };
        let list = scan_wordlist(&source, &options).unwrap();
        assert_eq!(list.words.len(), 2);
        assert!(list.truncated);
    }

    #[test]
    fn intact_file_assessment() {
        let mut engine = TriageEngine::new();
        let assessment = engine.assess(
            crate::candidate::EntryState::Deleted,
            crate::candidate::RecoveryMethod::FatDirectory,
            1024,
            &crate::candidate::DataLocation::raw(0, 1024),
            &[(0, 2)],
            &[true, true], // Both clusters free
        );
        assert_eq!(assessment.state, RecoverabilityState::Intact);
        assert_eq!(assessment.recoverable_percent, 100);
    }

    #[test]
    fn partially_overwritten_file() {
        let mut engine = TriageEngine::new();
        let assessment = engine.assess(
            crate::candidate::EntryState::Deleted,
            crate::candidate::RecoveryMethod::FatDirectory,
            2048,
            &crate::candidate::DataLocation::raw(0, 2048),
            &[(0, 1), (2, 1)],
            &[true, false], // One cluster reused
        );
        assert_eq!(assessment.state, RecoverabilityState::Partial);
        assert_eq!(assessment.recoverable_percent, 50);
    }

    #[test]
    fn mostly_overwritten_file() {
        let mut engine = TriageEngine::new();
        let assessment = engine.assess(
            crate::candidate::EntryState::Deleted,
            crate::candidate::RecoveryMethod::FatDirectory,
            4096,
            &crate::candidate::DataLocation::raw(0, 4096),
            &[(0, 1), (4, 1), (8, 1), (12, 1)],
            &[false, false, false, true], // 3 of 4 reused
        );
        assert_eq!(assessment.state, RecoverabilityState::Overwritten);
        assert_eq!(assessment.recoverable_percent, 25);
    }

    #[test]
    fn live_file_is_intact() {
        let mut engine = TriageEngine::new();
        let assessment = engine.assess(
            crate::candidate::EntryState::Live,
            crate::candidate::RecoveryMethod::FatDirectory,
            1024,
            &crate::candidate::DataLocation::raw(0, 1024),
            &[],
            &[],
        );
        assert_eq!(assessment.state, RecoverabilityState::Intact);
        assert_eq!(assessment.recoverable_percent, 100);
    }

    #[test]
    fn carved_file_is_partial() {
        let mut engine = TriageEngine::new();
        let assessment = engine.assess(
            crate::candidate::EntryState::Carved,
            crate::candidate::RecoveryMethod::Carved,
            1024,
            &crate::candidate::DataLocation::raw(0, 1024),
            &[],
            &[],
        );
        assert_eq!(assessment.state, RecoverabilityState::Partial);
    }

    #[test]
    fn missing_content_location_is_never_intact() {
        for state in [
            crate::candidate::EntryState::Deleted,
            crate::candidate::EntryState::Live,
            crate::candidate::EntryState::Carved,
        ] {
            let mut engine = TriageEngine::new();
            let assessment = engine.assess(
                state,
                crate::candidate::RecoveryMethod::MetadataOnly,
                1024,
                &crate::candidate::DataLocation::none(),
                &[(0, 2)],
                &[true, true],
            );
            assert_eq!(assessment.state, RecoverabilityState::Unknown);
            assert_eq!(assessment.reason, RecoverabilityReason::ContentUnlocatable);
            assert_eq!(assessment.recoverable_percent, 0);
            assert!(assessment.detail.contains("no content location"));
            assert!(assessment.detail.contains("no recoverable percentage"));
            assert!(!assessment.detail.contains("content is intact"));
        }
    }

    #[test]
    fn empty_location_does_not_masquerade_as_content() {
        let mut engine = TriageEngine::new();
        let assessment = engine.assess(
            crate::candidate::EntryState::Deleted,
            crate::candidate::RecoveryMethod::FatDirectory,
            1024,
            &crate::candidate::DataLocation::extents(Vec::new()),
            &[(0, 2)],
            &[true, true],
        );
        assert_eq!(assessment.state, RecoverabilityState::Unknown);
        assert_eq!(assessment.recoverable_percent, 0);
        assert_eq!(assessment.reason, RecoverabilityReason::ContentUnlocatable);
    }

    #[test]
    fn resident_metadata_is_direct_content_evidence() {
        let mut engine = TriageEngine::new();
        let assessment = engine.assess(
            crate::candidate::EntryState::Deleted,
            crate::candidate::RecoveryMethod::NtfsMftResident,
            5,
            &crate::candidate::DataLocation::resident(b"hello".to_vec()),
            &[],
            &[],
        );
        assert_eq!(assessment.state, RecoverabilityState::Intact);
        assert_eq!(assessment.reason, RecoverabilityReason::ResidentData);
        assert_eq!(assessment.recoverable_percent, 100);

        let partial = engine.assess(
            crate::candidate::EntryState::Deleted,
            crate::candidate::RecoveryMethod::NtfsMftResident,
            10,
            &crate::candidate::DataLocation::resident(b"hello".to_vec()),
            &[],
            &[],
        );
        assert_eq!(partial.state, RecoverabilityState::Partial);
        assert_eq!(partial.recoverable_percent, 50);
        assert!(partial.detail.contains("5 of 10"));
    }

    #[test]
    fn deleted_location_without_allocation_evidence_is_not_intact() {
        let mut engine = TriageEngine::new();
        let assessment = engine.assess(
            crate::candidate::EntryState::Deleted,
            crate::candidate::RecoveryMethod::FatDirectory,
            1024,
            &crate::candidate::DataLocation::raw(0, 1024),
            &[],
            &[],
        );
        assert_eq!(assessment.state, RecoverabilityState::Unknown);
        assert_eq!(assessment.reason, RecoverabilityReason::NoEvidence);
        assert_eq!(assessment.recoverable_percent, 0);
        assert!(assessment.detail.contains("cannot be quantified"));
    }

    #[test]
    fn unavailable_hardware_checks_are_not_positive_evidence() {
        let health = SmartHealth {
            overall_health: SmartOverallHealth::Healthy,
            temperature_celsius: Some(30),
            reallocated_sectors: Some(0),
            pending_sectors: Some(0),
            uncorrectable_sectors: Some(0),
            power_on_hours: Some(10),
        };
        let mut engine = TriageEngine::new().with_trim(false).with_smart(false);
        engine.set_smart_health(health);
        let disabled = engine.assess(
            crate::candidate::EntryState::Live,
            crate::candidate::RecoveryMethod::Metadata,
            1,
            &crate::candidate::DataLocation::raw(0, 1),
            &[],
            &[],
        );
        assert!(!disabled.trim_detected);
        assert!(disabled.smart_health.is_none());
        assert!(!disabled.detail.contains("TRIM/UNMAP state"));
        assert!(!disabled.detail.contains("S.M.A.R.T. health"));

        engine.set_trim_enabled(true);
        engine.set_smart_enabled(true);
        let enabled = engine.assess(
            crate::candidate::EntryState::Live,
            crate::candidate::RecoveryMethod::Metadata,
            1,
            &crate::candidate::DataLocation::raw(0, 1),
            &[],
            &[],
        );
        assert!(!enabled.trim_detected);
        assert_eq!(
            enabled.smart_health.map(|health| health.overall_health),
            Some(SmartOverallHealth::Healthy)
        );
        assert!(enabled.detail.contains("TRIM/UNMAP state is unknown"));
        assert!(enabled.detail.contains("not implemented"));
    }

    #[test]
    fn enabled_smart_without_data_stays_unavailable() {
        let mut engine = TriageEngine::new();
        let assessment = engine.assess(
            crate::candidate::EntryState::Live,
            crate::candidate::RecoveryMethod::Metadata,
            1,
            &crate::candidate::DataLocation::raw(0, 1),
            &[],
            &[],
        );
        assert!(assessment.smart_health.is_none());
        assert!(!assessment.trim_detected);
        assert!(assessment
            .detail
            .contains("S.M.A.R.T. health is unavailable"));
        assert!(!assessment.detail.contains("device is healthy"));
        assert!(!assessment.detail.contains("not trimmed"));
    }

    #[test]
    fn recoverability_state_color() {
        assert_eq!(RecoverabilityState::Intact.color(), "#4CAF50");
        assert_eq!(RecoverabilityState::Overwritten.color(), "#F44336");
        assert_eq!(RecoverabilityState::Zeroed.color(), "#9E9E9E");
    }

    #[test]
    fn is_recoverable() {
        assert!(RecoverabilityState::Intact.is_recoverable());
        assert!(RecoverabilityState::Likely.is_recoverable());
        assert!(RecoverabilityState::Partial.is_recoverable());
        assert!(RecoverabilityState::NameOnly.is_recoverable());
        assert!(!RecoverabilityState::Overwritten.is_recoverable());
        assert!(!RecoverabilityState::Zeroed.is_recoverable());
        assert!(!RecoverabilityState::Unknown.is_recoverable());
    }
}

// ===== Per-file recoverability triage =====

/// Recoverability assessment for a single file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoverabilityState {
    /// File is fully recoverable with high confidence.
    Intact,
    /// File is likely recoverable with minor assumptions.
    Likely,
    /// File is partially recoverable (some clusters missing/overwritten).
    Partial,
    /// File is overwritten by other data; recovery not possible.
    Overwritten,
    /// File's data blocks have been zeroed (TRIM/UNMAP/secure erase).
    Zeroed,
    /// Only filename/metadata survives; content is unrecoverable.
    NameOnly,
    /// Insufficient evidence to assess.
    Unknown,
}

impl RecoverabilityState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Intact => "intact",
            Self::Likely => "likely",
            Self::Partial => "partial",
            Self::Overwritten => "overwritten",
            Self::Zeroed => "zeroed",
            Self::NameOnly => "name_only",
            Self::Unknown => "unknown",
        }
    }

    /// Returns true if recovery is worth attempting.
    pub fn is_recoverable(self) -> bool {
        matches!(
            self,
            Self::Intact | Self::Likely | Self::Partial | Self::NameOnly
        )
    }

    /// Returns a color for GUI display.
    pub fn color(self) -> &'static str {
        match self {
            Self::Intact => "#4CAF50",
            Self::Likely => "#8BC34A",
            Self::Partial => "#FFC107",
            Self::Overwritten => "#F44336",
            Self::Zeroed => "#9E9E9E",
            Self::NameOnly => "#FF9800",
            Self::Unknown => "#9E9E9E",
        }
    }
}

/// Reason for a recoverability assessment.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoverabilityReason {
    /// Allocation bitmap/FAT chain confirms all clusters free.
    ClustersFree,
    /// Some clusters have been reallocated to other files.
    ClustersReallocated,
    /// File is fragmented and some extent links are lost.
    FragmentedChainLost,
    /// Data region has been zeroed (TRIM/UNMAP detected).
    DataZeroed,
    /// S.M.A.R.T. reports reallocated sectors in file's range.
    SmartReallocatedSectors,
    /// Source read errors encountered in file's range.
    SourceReadErrors,
    /// Metadata exists but data location is unknown.
    ContentUnlocatable,
    /// File is small enough to be resident in metadata.
    ResidentData,
    /// Journal evidence supports intact allocation.
    JournalEvidence,
    /// No evidence available.
    NoEvidence,
}

/// Complete per-file recoverability assessment.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RecoverabilityAssessment {
    /// The recoverability state.
    pub state: RecoverabilityState,
    /// Human-readable reason.
    pub reason: RecoverabilityReason,
    /// Detailed explanation.
    pub detail: String,
    /// Evidence-based share of declared bytes/clusters not known to be missing
    /// or reused (0-100), not a recovery probability. Zero means "no estimate"
    /// for [`RecoverabilityState::Unknown`].
    pub recoverable_percent: u8,
    /// List of affected cluster/block ranges (for Partial state).
    pub affected_ranges: Vec<(u64, u64)>,
    /// Whether positive TRIM/UNMAP evidence exists for this file's range.
    /// False also means "unknown" or "not checked"; it never proves data was
    /// not trimmed.
    pub trim_detected: bool,
    /// S.M.A.R.T. health at time of assessment.
    pub smart_health: Option<SmartHealth>,
}

/// S.M.A.R.T. drive health information.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SmartHealth {
    /// Overall health assessment.
    pub overall_health: SmartOverallHealth,
    /// Temperature in Celsius.
    pub temperature_celsius: Option<u8>,
    /// Reallocated sectors count.
    pub reallocated_sectors: Option<u64>,
    /// Pending sectors count.
    pub pending_sectors: Option<u64>,
    /// Uncorrectable sectors count.
    pub uncorrectable_sectors: Option<u64>,
    /// Power-on hours.
    pub power_on_hours: Option<u64>,
}

/// Overall S.M.A.R.T. health assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmartOverallHealth {
    /// Drive is healthy.
    Healthy,
    /// Drive has warnings but is usable.
    Warning,
    /// Drive is failing; backup immediately.
    Critical,
    /// S.M.A.R.T. not available.
    Unknown,
}

/// Result of TRIM/UNMAP detection on a range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrimStatus {
    /// A device explicitly reports the range as not trimmed. This alone does
    /// not establish that the original file bytes are intact.
    NotTrimmed,
    /// Range has been TRIM'd (data is zeroed).
    Trimmed,
    /// Cannot determine TRIM status.
    Unknown,
}

/// Triage engine for assessing recoverability of files.
#[derive(Debug)]
pub struct TriageEngine {
    /// Whether TRIM detection is enabled.
    trim_enabled: bool,
    /// Whether S.M.A.R.T. monitoring is enabled.
    smart_enabled: bool,
    /// Cache of TRIM status by range (offset, length) -> status.
    #[allow(dead_code)]
    trim_cache: HashMap<(u64, u64), TrimStatus>,
    /// S.M.A.R.T. health (cached).
    smart_health: Option<SmartHealth>,
}

impl TriageEngine {
    pub fn new() -> Self {
        Self {
            trim_enabled: true,
            smart_enabled: true,
            trim_cache: HashMap::new(),
            smart_health: None,
        }
    }

    pub fn with_trim(mut self, trim: bool) -> Self {
        self.trim_enabled = trim;
        self
    }

    pub fn with_smart(mut self, smart: bool) -> Self {
        self.smart_enabled = smart;
        self
    }

    /// Assess recoverability of a file based on its metadata and data location.
    ///
    /// A filesystem name or an apparently free cluster chain is not enough to
    /// call a file intact: the candidate must also describe where its bytes can
    /// be read. `recoverable_percent` is an evidence-based byte/cluster share,
    /// not a probability. It is zero when no defensible share can be calculated.
    pub fn assess(
        &mut self,
        state: crate::candidate::EntryState,
        _method: crate::candidate::RecoveryMethod,
        size: u64,
        data_location: &crate::candidate::DataLocation,
        cluster_ranges: &[(u64, u64)], // (start_cluster, count)
        allocation_status: &[bool],    // true = allocated/free, false = reused
    ) -> RecoverabilityAssessment {
        use crate::candidate::DataLocation;

        let mut affected_ranges: Vec<(u64, u64)> = Vec::new();
        let mut reused_count = 0u64;
        let mut total_count = 0u64;

        for (i, &is_free) in allocation_status.iter().enumerate() {
            total_count += 1;
            if !is_free {
                reused_count += 1;
                if let Some(&(start, count)) = cluster_ranges.get(i) {
                    affected_ranges.push((start, count));
                }
            }
        }

        let allocation_percent = if total_count == 0 {
            None
        } else {
            Some(
                (((total_count - reused_count) as u128 * 100) / total_count as u128).min(100) as u8,
            )
        };
        let located_bytes = match data_location {
            DataLocation::Extents { extents } => extents
                .iter()
                .fold(0u64, |total, extent| total.saturating_add(extent.length)),
            DataLocation::Segments { segments } => segments.iter().fold(0u64, |total, segment| {
                total.saturating_add(segment.length())
            }),
            DataLocation::Resident { bytes } => bytes.len() as u64,
            DataLocation::NtfsCompressed { units } => units
                .iter()
                .fold(0u64, |total, unit| total.saturating_add(unit.logical)),
            DataLocation::Raw { length, .. } | DataLocation::Extracted { length, .. } => *length,
            DataLocation::None => 0,
        };
        let has_content_location =
            !matches!(data_location, DataLocation::None) && (size == 0 || located_bytes > 0);
        let location_complete = size == 0 || located_bytes >= size;
        let location_percent = if size == 0 {
            100
        } else {
            ((located_bytes as u128 * 100) / size as u128).min(100) as u8
        };

        let (state, reason, mut detail, recoverable_percent) = if !has_content_location {
            (
                RecoverabilityState::Unknown,
                RecoverabilityReason::ContentUnlocatable,
                "Metadata may survive, but no content location is available. Original bytes cannot be located from this candidate; no recoverable percentage is estimated."
                    .to_string(),
                0,
            )
        } else if let DataLocation::Resident { .. } = data_location {
            if location_complete {
                (
                    RecoverabilityState::Intact,
                    RecoverabilityReason::ResidentData,
                    "The declared file bytes are stored directly in filesystem metadata; no cluster-reuse assumption is needed."
                        .to_string(),
                    100,
                )
            } else {
                (
                    RecoverabilityState::Partial,
                    RecoverabilityReason::ContentUnlocatable,
                    format!(
                        "Only {located_bytes} of {size} declared bytes are present in resident metadata; the remainder has no content location."
                    ),
                    location_percent,
                )
            }
        } else {
            match state {
                crate::candidate::EntryState::Deleted | crate::candidate::EntryState::Live => {
                    let is_live = matches!(state, crate::candidate::EntryState::Live);
                    match allocation_percent {
                        Some(percent) if reused_count == 0 && location_complete => (
                            RecoverabilityState::Intact,
                            RecoverabilityReason::ClustersFree,
                            if is_live {
                                "The live file has a complete content location and none of the supplied clusters is marked reused."
                                    .to_string()
                            } else {
                                "All supplied clusters for the located content are free; no cluster reuse was detected."
                                    .to_string()
                            },
                            percent.min(location_percent),
                        ),
                        Some(percent) if reused_count == 0 => (
                            RecoverabilityState::Partial,
                            RecoverabilityReason::ContentUnlocatable,
                            format!(
                                "Only {located_bytes} of {size} declared bytes have a content location; the remaining bytes cannot be assessed."
                            ),
                            percent.min(location_percent),
                        ),
                        Some(percent) if reused_count * 2 <= total_count => (
                            RecoverabilityState::Partial,
                            RecoverabilityReason::ClustersReallocated,
                            format!(
                                "{reused_count} of {total_count} supplied clusters are reallocated; the percentage is the share not known to be reused, capped by located byte coverage."
                            ),
                            percent.min(location_percent),
                        ),
                        Some(percent) => (
                            RecoverabilityState::Overwritten,
                            RecoverabilityReason::ClustersReallocated,
                            "Most supplied clusters have been reused by other files; the remaining percentage is only the un-reused share, not assurance that original bytes survive."
                                .to_string(),
                            percent.min(location_percent),
                        ),
                        None if is_live && location_complete => (
                            RecoverabilityState::Intact,
                            RecoverabilityReason::ClustersFree,
                            "The live file has a complete content location; content has not been independently read-verified."
                                .to_string(),
                            100,
                        ),
                        None if is_live => (
                            RecoverabilityState::Partial,
                            RecoverabilityReason::ContentUnlocatable,
                            format!(
                                "Only {located_bytes} of {size} declared bytes in the live file have a content location."
                            ),
                            location_percent,
                        ),
                        None if location_complete => (
                            RecoverabilityState::Unknown,
                            RecoverabilityReason::NoEvidence,
                            "Content is locatable, but no allocation/reuse evidence was supplied; recoverability cannot be quantified."
                                .to_string(),
                            0,
                        ),
                        None => (
                            RecoverabilityState::Partial,
                            RecoverabilityReason::ContentUnlocatable,
                            format!(
                                "Only {located_bytes} of {size} declared bytes have a content location and no allocation/reuse evidence was supplied; the percentage describes located byte coverage only."
                            ),
                            location_percent,
                        ),
                    }
                }
                crate::candidate::EntryState::Carved => (
                    RecoverabilityState::Partial,
                    if location_complete {
                        RecoverabilityReason::NoEvidence
                    } else {
                        RecoverabilityReason::ContentUnlocatable
                    },
                    if location_complete {
                        "Carved content is locatable, but filesystem metadata does not establish its original allocation or completeness; the percentage describes located byte coverage, not fidelity to an original file."
                            .to_string()
                    } else {
                        format!(
                            "Only {located_bytes} of {size} declared bytes have a carved content location; original allocation and the missing remainder are unknown."
                        )
                    },
                    location_percent,
                ),
            }
        };

        // There is no TRIM transport in this engine. Enabling the option must
        // never turn lack of a query into "not trimmed" or "trim detected".
        if self.trim_enabled {
            detail.push_str(
                " TRIM/UNMAP state is unknown because device querying is not implemented; it was not used as evidence.",
            );
        }
        if self.smart_enabled && self.smart_health.is_none() {
            detail.push_str(
                " S.M.A.R.T. health is unavailable; no device-health condition is inferred.",
            );
        }

        RecoverabilityAssessment {
            state,
            reason,
            detail,
            recoverable_percent,
            affected_ranges,
            trim_detected: false,
            smart_health: if self.smart_enabled {
                self.smart_health.clone()
            } else {
                None
            },
        }
    }

    /// Assess S.M.A.R.T. health for a drive.
    ///
    /// A [`ReadOnlySource`] exposes bytes, not a SMART command transport. This
    /// function therefore returns an explicitly unknown readout and performs no
    /// hardware query. Externally obtained health can be supplied with
    /// [`Self::set_smart_health`].
    pub fn assess_smart_health(&mut self, _source: &dyn ReadOnlySource) -> Result<SmartHealth> {
        Ok(SmartHealth {
            overall_health: SmartOverallHealth::Unknown,
            temperature_celsius: None,
            reallocated_sectors: None,
            pending_sectors: None,
            uncorrectable_sectors: None,
            power_on_hours: None,
        })
    }

    /// Set externally obtained S.M.A.R.T. health. It is attached to later
    /// assessments only while SMART monitoring is enabled.
    pub fn set_smart_health(&mut self, health: SmartHealth) {
        self.smart_health = Some(health);
    }

    /// Enable or disable TRIM diagnostics. Relift does not currently implement
    /// a TRIM command transport, so enabling this cannot establish TRIM state.
    pub fn set_trim_enabled(&mut self, enabled: bool) {
        self.trim_enabled = enabled;
    }

    /// Enable or disable inclusion of externally supplied S.M.A.R.T. health.
    /// This setting does not itself probe a device.
    pub fn set_smart_enabled(&mut self, enabled: bool) {
        self.smart_enabled = enabled;
    }
}

impl Default for TriageEngine {
    fn default() -> Self {
        Self::new()
    }
}
