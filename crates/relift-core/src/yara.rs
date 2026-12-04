//! YARA pattern scanning for evidence classification.
//!
//! Relift ships a small, auditable set of YARA rules tuned for data-recovery
//! and DFIR triage: identifying malware, ransomware notes, crypto-miners,
//! staged exfiltration archives, and common Windows/Linux artifacts inside
//! carved or recovered files. Rules are embedded (no network fetch) and can be
//! extended with `--yara-rule-file`. Scanning is bounded per file so a huge
//! carved candidate cannot stall the tool.
//!
//! All matching is local and offline. No rule is ever applied to the source
//! device; only to recovered/extracted bytes the user has already chosen to
//! read.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;

use crate::error::{Error, Result};
use crate::source::ReadOnlySource;

/// A single YARA rule match on a scanned buffer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct YaraMatch {
    pub rule: String,
    pub namespace: String,
    /// Byte offset of the first match in the scanned data.
    pub offset: u64,
    /// Number of bytes of matched data reported (capped).
    pub length: usize,
}

/// Result of scanning one buffer against the compiled rule set.
#[derive(Debug, Serialize)]
pub struct YaraScanResult {
    pub scanned_bytes: u64,
    pub matches: Vec<YaraMatch>,
}

// Default YARA rules for recovery/DFIR triage. These are deliberately small,
// public-domain-style indicators that help an investigator prioritize carved
// output. They are not malware signatures — they flag *interesting* content.
const DEFAULT_RULES: &str = r#"
rule ransomware_note {
    meta:
        description = "Common ransomware ransom-note filenames/strings"
    strings:
        $a = "README_DECRYPT" nocase
        $b = "HOW_TO_DECRYPT" nocase
        $c = "your files have been encrypted" nocase
        $d = "decrypt_" nocase
        $e = ".locked" nocase
        $f = ".crypt" nocase
        $g = ".encrypted" nocase
    condition:
        3 of ($a, $b, $c, $d, $e, $f, $g)
}

rule exfil_archive {
    meta:
        description = "Common data-exfiltration staging archives"
    strings:
        $a = "7z" fullword ascii
        $b = "WinRAR" fullword ascii
        $c = "zip" fullword ascii
        $d = "archive" fullword ascii
    condition:
        any of them
}

rule crypto_miner {
    meta:
        description = "Possible cryptocurrency miner indicators"
    strings:
        $a = "stratum+tcp" nocase
        $b = "xmr" nocase
        $c = "monero" nocase
        $d = "hashrate" nocase
        $e = "cryptonight" nocase
    condition:
        2 of ($a, $b, $c, $d, $e)
}

rule windows_artifact {
    meta:
        description = "Windows forensic artifact markers"
    strings:
        $a = "$MFT" fullword ascii
        $b = "$UsnJrnl" fullword ascii
        $c = "$I30" fullword ascii
        $d = "ShellBags" nocase
        $e = "UserAssist" nocase
    condition:
        any of them
}

rule browser_cookie {
    meta:
        description = "Browser cookie database markers"
    strings:
        $a = "moz_cookies" fullword ascii
        $b = "cookies" fullword ascii
        $c = "host" fullword ascii
        $d = "path" fullword ascii
    condition:
        2 of ($a, $b, $c, $d)
}

rule ssh_key {
    meta:
        description = "Private SSH key material"
    strings:
        $a = "BEGIN OPENSSH PRIVATE KEY"
        $b = "BEGIN RSA PRIVATE KEY"
        $c = "BEGIN EC PRIVATE KEY"
        $d = "BEGIN DSA PRIVATE KEY"
    condition:
        any of them
}

rule pgp_key {
    meta:
        description = "PGP private key block"
    strings:
        $a = "BEGIN PGP PRIVATE KEY BLOCK"
    condition:
        any of them
}

rule bitcoin_wallet {
    meta:
        description = "Bitcoin wallet.dat markers"
    strings:
        $a = "bitcoin" nocase
        $b = "wallet.dat" nocase
        $c = "Bitcoin" nocase
    condition:
        2 of ($a, $b, $c)
}

rule staged_exfil {
    meta:
        description = "Possible staged exfiltration file collections"
    strings:
        $a = "passwords.txt" nocase
        $b = "credentials" nocase
        $c = "browser_data" nocase
        $d = "session_cookies" nocase
    condition:
        2 of ($a, $b, $c, $d)
}
"#;

/// Scan a `ReadOnlySource` buffer (already loaded in memory) against the rule
/// set, returning matches capped at `max_matches` per rule.
pub fn scan_bytes(
    rules: &yara_x::Rules,
    data: &[u8],
    max_matches: usize,
) -> Result<YaraScanResult> {
    let mut scanner = yara_x::Scanner::new(rules);
    scanner.set_timeout(std::time::Duration::from_secs(30));
    scanner.max_matches_per_pattern(max_matches);
    let results = scanner
        .scan(data)
        .map_err(|e| Error::Other(format!("yara scan error: {e}")))?;
    let mut matches = Vec::new();
    for rule in results.matching_rules() {
        let rule_id = rule.identifier().to_string();
        let namespace = rule.namespace().to_string();
        for pattern in rule.patterns() {
            let pat_id = pattern.identifier().to_string();
            for mat in pattern.matches() {
                let range = mat.range();
                matches.push(YaraMatch {
                    rule: rule_id.clone(),
                    namespace: namespace.clone(),
                    offset: range.start as u64,
                    length: (range.end - range.start).min(max_matches * 4),
                });
                // Tag with pattern name too so callers can tell which string hit.
                matches.push(YaraMatch {
                    rule: format!("{rule_id}::{pat_id}"),
                    namespace: namespace.clone(),
                    offset: range.start as u64,
                    length: (range.end - range.start).min(max_matches * 4),
                });
            }
        }
    }
    // De-duplicate identical (rule, offset) pairs and sort by offset.
    matches.sort_by_key(|m| m.offset);
    matches.dedup_by(|a, b| a.rule == b.rule && a.offset == b.offset);
    Ok(YaraScanResult {
        scanned_bytes: data.len() as u64,
        matches,
    })
}

/// Compile the default embedded rule set plus any extra rule files on disk.
pub fn compile_rules(extra_files: &[&Path]) -> Result<yara_x::Rules> {
    let mut compiler = yara_x::Compiler::new();
    compiler
        .add_source(DEFAULT_RULES)
        .map_err(|e| Error::Other(format!("default yara rules failed: {e}")))?;
    for path in extra_files {
        let src = fs::read_to_string(path).map_err(|e| {
            Error::Other(format!(
                "could not read yara rule file {}: {e}",
                path.display()
            ))
        })?;
        compiler
            .add_source(src.as_str())
            .map_err(|e| Error::Other(format!("yara rule file {} failed: {e}", path.display())))?;
    }
    Ok(compiler.build())
}

/// Scan an entire `ReadOnlySource` in bounded chunks. Returns matches with
/// physical offsets into the source.
pub fn scan_source(
    rules: &yara_x::Rules,
    source: &dyn ReadOnlySource,
    chunk: u64,
    max_matches: usize,
) -> Result<YaraScanResult> {
    let len = source.len();
    let mut all = Vec::new();
    let mut offset = 0u64;
    while offset < len {
        let remaining = len - offset;
        let take = remaining.min(chunk);
        let buf = source.read_vec(offset, take)?;
        let res = scan_bytes(rules, &buf, max_matches)?;
        for mut m in res.matches {
            m.offset += offset;
            all.push(m);
        }
        if take == remaining {
            break;
        }
        offset += take;
    }
    all.sort_by_key(|m| m.offset);
    all.dedup_by(|a, b| a.rule == b.rule && a.offset == b.offset);
    Ok(YaraScanResult {
        scanned_bytes: len,
        matches: all,
    })
}

/// Convert scan results to a JSON value for CLI/MCP output.
pub fn to_json(result: &YaraScanResult) -> Value {
    serde_json::to_value(result).unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_rules_compile_and_match() {
        let rules = compile_rules(&[]).unwrap();
        let note =
            b"This is a README_DECRYPT file. your files have been encrypted. decrypt_ now. .locked";
        let res = scan_bytes(&rules, note, 10).unwrap();
        assert!(!res.matches.is_empty(), "expected ransomware note matches");
        assert!(res.matches.iter().any(|m| m.rule == "ransomware_note"));
    }

    #[test]
    fn ssh_key_detected() {
        let rules = compile_rules(&[]).unwrap();
        let key = b"-----BEGIN OPENSSH PRIVATE KEY-----\nbogusbase64data";
        let res = scan_bytes(&rules, key, 10).unwrap();
        assert!(res.matches.iter().any(|m| m.rule == "ssh_key"));
    }

    #[test]
    fn no_match_is_empty() {
        let rules = compile_rules(&[]).unwrap();
        let text = b"just a boring text file with nothing interesting";
        let res = scan_bytes(&rules, text, 10).unwrap();
        assert!(res.matches.is_empty());
    }
}
