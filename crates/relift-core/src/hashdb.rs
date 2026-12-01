use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::error::{Error, Result};

/// A set of known-file hashes, typically an NSRL RDS export or a plain list.
///
/// NSRL CSV rows are matched on their SHA-1 and MD5 columns; plain lists accept
/// one 32-, 40- or 64-character hex digest per line (a trailing file name is
/// ignored). Matching is case-insensitive.
#[derive(Debug, Default)]
pub struct HashDb {
    hashes: HashSet<String>,
}

/// Summary of a loaded hash set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct HashDbStats {
    pub hashes: usize,
    pub lines: usize,
    pub format: HashDbFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HashDbFormat {
    NsrlCsv,
    Plain,
}

impl HashDb {
    /// Load a hash set from disk. The format is detected from the first line.
    pub fn load(path: impl AsRef<Path>) -> Result<(Self, HashDbStats)> {
        let path = path.as_ref();
        let file = File::open(path).map_err(|source| Error::Io { offset: 0, source })?;
        let mut reader = BufReader::new(file);
        let mut first = String::new();
        let read = reader
            .read_line(&mut first)
            .map_err(|source| Error::Io { offset: 0, source })?;
        if read == 0 {
            return Err(Error::invalid(format!(
                "hash set {} is empty",
                path.display()
            )));
        }
        let is_csv = detect_nsrl(&first);
        let mut db = HashDb::default();
        let mut lines = 0usize;
        if is_csv {
            for line in std::iter::once(Ok::<_, std::io::Error>(first)).chain(reader.lines()) {
                let line = line.map_err(|source| Error::Io { offset: 0, source })?;
                lines += 1;
                let fields = parse_csv_fields(&line);
                if fields.len() < 2 {
                    continue;
                }
                // NSRL columns: "SHA-1","MD5","CRC32","FileName",...
                // Some exports only carry one hash column; accept any digest in
                // the first two columns.
                for field in fields.iter().take(2) {
                    let value = field.trim().trim_matches('"').to_ascii_lowercase();
                    if is_hash(&value) {
                        db.hashes.insert(value);
                    }
                }
            }
        } else {
            for line in std::iter::once(Ok::<_, std::io::Error>(first)).chain(reader.lines()) {
                let line = line.map_err(|source| Error::Io { offset: 0, source })?;
                lines += 1;
                let token = line.split(['\t', ' ', ',', ';']).next().unwrap_or("");
                let value = token.trim().trim_matches('"').to_ascii_lowercase();
                if is_hash(&value) {
                    db.hashes.insert(value);
                }
            }
        }
        let stats = HashDbStats {
            hashes: db.hashes.len(),
            lines,
            format: if is_csv {
                HashDbFormat::NsrlCsv
            } else {
                HashDbFormat::Plain
            },
        };
        Ok((db, stats))
    }

    pub fn contains(&self, digest: &str) -> bool {
        if digest.is_empty() {
            return false;
        }
        self.hashes.contains(&digest.to_ascii_lowercase())
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    pub fn len(&self) -> usize {
        self.hashes.len()
    }
}

fn detect_nsrl(first_line: &str) -> bool {
    let lower = first_line.to_ascii_lowercase();
    (lower.contains("sha-1") || lower.contains("sha1") || lower.contains("md5"))
        && first_line.contains(',')
}

fn is_hash(value: &str) -> bool {
    matches!(value.len(), 32 | 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Parse one CSV line, honouring double-quoted fields and `""` escapes.
fn parse_csv_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if quoted && chars.peek() == Some(&'"') => {
                current.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => fields.push(std::mem::take(&mut current)),
            _ => current.push(ch),
        }
    }
    fields.push(current);
    fields
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn parses_quoted_nsrl_rows() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nsrl.csv");
        let mut file = File::create(&path).unwrap();
        writeln!(
            file,
            "\"SHA-1\",\"MD5\",\"CRC32\",\"FileName\",\"FileSize\",\"ProductCode\",\"OpSystemCode\",\"SpecialCode\""
        )
        .unwrap();
        writeln!(
            file,
            "\"A9993E364706816ABA3E25717850C26C9CD0D89D\",\"900150983CD24FB0D6963F7D28E17F72\",\"352441C2\",\"a, b.txt\",\"3\",\"\",\"\",\"\""
        )
        .unwrap();
        drop(file);
        let (db, stats) = HashDb::load(&path).unwrap();
        assert_eq!(stats.format, HashDbFormat::NsrlCsv);
        assert!(db.contains("a9993e364706816aba3e25717850c26c9cd0d89d"));
        assert!(db.contains("900150983CD24FB0D6963F7D28E17F72"));
        assert!(!db.contains("deadbeef"));
    }

    #[test]
    fn parses_plain_hash_lists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hashes.txt");
        std::fs::write(
            &path,
            "900150983cd24fb0d6963f7d28e17f72  sample.bin\n# comment\n",
        )
        .unwrap();
        let (db, stats) = HashDb::load(&path).unwrap();
        assert_eq!(stats.format, HashDbFormat::Plain);
        assert!(db.contains("900150983cd24fb0d6963f7d28e17f72"));
    }

    #[test]
    fn csv_parser_handles_escaped_quotes() {
        let fields = parse_csv_fields("\"a\"\"b\",\"c,d\",e");
        assert_eq!(
            fields,
            vec!["a\"b".to_string(), "c,d".to_string(), "e".to_string()]
        );
    }
}
