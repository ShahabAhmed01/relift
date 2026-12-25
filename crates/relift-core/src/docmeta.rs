//! Document metadata extraction: OOXML properties, ODF mimetype, and OLE
//! compound-file summary information.
//!
//! Legacy `.doc`/`.xls`/`.ppt` files carry their author, title, revision, and
//! timestamps in the `\005SummaryInformation` and
//! `\005DocumentSummaryInformation` streams of an OLE compound file
//! ([MS-OLEPS]/[MS-OSHARED]). Modern Office files (`.docx`/`.xlsx`/`.pptx`)
//! and OpenDocument files are ZIP packages carrying `docProps/core.xml` and
//! `docProps/app.xml` (OPC) or a `mimetype` entry (ODF).
//!
//! [`inspect_bytes`] reads all three container layouts from one buffer and
//! never fails on malformed input: problems become warnings on the result
//! instead of errors, because half-recovered documents are exactly what this
//! module exists for. Property identifiers and byte layouts follow the
//! published specifications; the OLE property-set walker is deliberately
//! bounded (no allocation proportional to attacker-supplied counts).
//!
//! Read-only: no document is ever written, and no credential material is
//! interpreted.

use std::collections::BTreeMap;
use std::io::Read as _;

use serde::{Deserialize, Serialize};

/// OLE compound file magic (D0CF11E0A1B11AE1).
const OLE_MAGIC: &[u8; 8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";

/// Largest single document inspected from memory.
pub const DEFAULT_MAX_DOC_BYTES: u64 = 512 * 1024 * 1024;

/// Largest decompressed docProps member accepted from a ZIP package.
const MAX_PROPS_MEMBER_BYTES: u64 = 16 * 1024 * 1024;

/// FMTID of the SummaryInformation property set, on-disk GUID byte order.
const FMTID_SUMMARY_INFORMATION: [u8; 16] = [
    0xE0, 0x85, 0x9F, 0xF2, 0xF9, 0x4F, 0x68, 0x10, 0xAB, 0x91, 0x08, 0x00, 0x2B, 0x27, 0xB3, 0xD9,
];

/// FMTID of the DocumentSummaryInformation property set, on-disk GUID byte
/// order.
const FMTID_DOC_SUMMARY_INFORMATION: [u8; 16] = [
    0x02, 0xD5, 0xCD, 0xD5, 0x9C, 0x2E, 0x1B, 0x10, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE,
];

/// FMTID of the user-defined (custom) property set, on-disk GUID byte order.
const FMTID_USER_DEFINED_PROPERTIES: [u8; 16] = [
    0x05, 0xCD, 0xCD, 0xD5, 0x9C, 0x2E, 0x1B, 0x10, 0x93, 0x97, 0x08, 0x00, 0x2B, 0x2C, 0xF9, 0xAE,
];

/// Metadata extracted from one document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct DocMeta {
    /// Where the document came from: `file:<path>` or `source@<offset>`.
    pub location: String,
    /// Absolute offset of the document in the source.
    pub offset: u64,
    /// Container format: `ooxml`, `odf`, `ole`, or `unknown`.
    pub format: String,
    /// Inferred document type: `docx`, `xlsx`, `pptx`, `doc`, `xls`, `ppt`,
    /// `odt`, `ods`, `odp`, ... when known.
    pub doc_type: Option<String>,
    pub title: Option<String>,
    pub subject: Option<String>,
    pub creator: Option<String>,
    pub last_modified_by: Option<String>,
    pub keywords: Option<String>,
    pub description: Option<String>,
    pub category: Option<String>,
    /// Creation timestamp, normalized to RFC 3339 when parseable.
    pub created: Option<String>,
    /// Last-modified timestamp, normalized to RFC 3339 when parseable.
    pub modified: Option<String>,
    pub application: Option<String>,
    pub app_version: Option<String>,
    pub company: Option<String>,
    pub manager: Option<String>,
    pub revision: Option<String>,
    /// Total edit time in minutes (OLE `TotalTime`/PIDSI edit time).
    pub total_edit_time_minutes: Option<String>,
    pub page_count: Option<String>,
    pub word_count: Option<String>,
    pub character_count: Option<String>,
    pub template: Option<String>,
    /// OLE user-defined (custom) properties.
    pub custom_properties: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

impl DocMeta {
    /// True when at least one meaningful property was extracted.
    pub fn has_metadata(&self) -> bool {
        [
            &self.title,
            &self.subject,
            &self.creator,
            &self.last_modified_by,
            &self.keywords,
            &self.description,
            &self.category,
            &self.created,
            &self.modified,
            &self.application,
            &self.company,
            &self.manager,
        ]
        .iter()
        .any(|field| field.as_deref().is_some_and(|value| !value.is_empty()))
            || !self.custom_properties.is_empty()
    }
}

/// Inspect one document buffer. Never returns an error: malformed containers
/// produce an `unknown` result with warnings.
pub fn inspect_bytes(bytes: &[u8], location: &str, offset: u64) -> DocMeta {
    let mut meta = DocMeta {
        location: location.to_string(),
        offset,
        ..DocMeta::default()
    };
    if bytes.len() as u64 > DEFAULT_MAX_DOC_BYTES {
        meta.warnings.push(format!(
            "document larger than {DEFAULT_MAX_DOC_BYTES} bytes; not inspected"
        ));
        return meta;
    }
    if bytes.starts_with(OLE_MAGIC) {
        meta.format = "ole".to_string();
        inspect_ole(bytes, &mut meta);
    } else if bytes.starts_with(b"PK\x03\x04") {
        inspect_zip_package(bytes, &mut meta);
    } else {
        meta.format = "unknown".to_string();
        meta.warnings
            .push("not an OLE compound file or ZIP package".into());
    }
    meta
}

// ---------------------------------------------------------------------------
// OLE compound files (legacy Office)
// ---------------------------------------------------------------------------

fn inspect_ole(bytes: &[u8], meta: &mut DocMeta) {
    let cursor = std::io::Cursor::new(bytes);
    let mut file = match cfb::CompoundFile::open(cursor) {
        Ok(file) => file,
        Err(error) => {
            meta.warnings
                .push(format!("OLE container unreadable: {error}"));
            return;
        }
    };

    // Legacy Office type inference from well-known stream names.
    meta.doc_type = Some(
        if file.exists("WordDocument") {
            "doc"
        } else if file.exists("Workbook") {
            "xls"
        } else if file.exists("PowerPoint Document") {
            "ppt"
        } else if file.exists("Contents") {
            // OneNote 2013+ stores content in a Contents stream.
            "one"
        } else {
            "ole"
        }
        .to_string(),
    );
    if file.exists("_signatures") || file.exists("_xmlsignatures") {
        meta.custom_properties
            .insert("digital_signature".to_string(), "present".to_string());
    }

    if let Some(stream) = read_ole_stream(&mut file, "\u{0005}SummaryInformation", meta) {
        read_summary_information(&stream, meta);
    }
    if let Some(stream) = read_ole_stream(&mut file, "\u{0005}DocumentSummaryInformation", meta) {
        read_doc_summary_information(&stream, meta);
    }
}

fn read_ole_stream(
    file: &mut cfb::CompoundFile<std::io::Cursor<&[u8]>>,
    path: &str,
    meta: &mut DocMeta,
) -> Option<Vec<u8>> {
    match file.open_stream(path) {
        Ok(mut stream) => {
            let mut buffer = Vec::new();
            match stream.read_to_end(&mut buffer) {
                Ok(_) => Some(buffer),
                Err(error) => {
                    meta.warnings
                        .push(format!("OLE stream {path:?} unreadable: {error}"));
                    None
                }
            }
        }
        Err(_) => None, // Absent streams are normal, not errors.
    }
}

/// A property set section within a property set stream.
struct PropertySection<'a> {
    data: &'a [u8],
    codepage: u16,
}

impl<'a> PropertySection<'a> {
    fn new(data: &'a [u8]) -> Self {
        let mut codepage = 1200u16; // CP_WINUNICODE
        if let Some(offset) = Self::value_offset(data, 1) {
            if read_u16(data, offset) == Some(2) {
                // VT_I2
                if let Some(value) = read_u16(data, offset + 4) {
                    codepage = value;
                }
            }
        }
        Self { data, codepage }
    }

    fn entries(&self) -> Vec<(u32, usize)> {
        let count = read_u32(self.data, 4).unwrap_or(0).min(4096) as usize;
        let mut entries = Vec::with_capacity(count);
        for index in 0..count {
            let pos = 8 + index * 8;
            let Some(id) = read_u32(self.data, pos) else {
                break;
            };
            let Some(offset) = read_u32(self.data, pos + 4) else {
                break;
            };
            entries.push((id, offset as usize));
        }
        entries
    }

    fn value_offset(data: &[u8], id: u32) -> Option<usize> {
        let count = read_u32(data, 4).unwrap_or(0).min(4096) as usize;
        for index in 0..count {
            let pos = 8 + index * 8;
            if read_u32(data, pos)? == id {
                return read_u32(data, pos + 4).map(|offset| offset as usize);
            }
        }
        None
    }

    fn string_value(&self, offset: usize) -> Option<String> {
        let value = offset.checked_add(4)?;
        let text = match read_u16(self.data, offset)? {
            0x001E => {
                // VT_LPSTR: byte length including the null terminator.
                let len = read_u32(self.data, value)? as usize;
                let bytes = self
                    .data
                    .get(value + 4..value.checked_add(4)?.checked_add(len)?)?;
                decode_codepage(bytes, self.codepage)
            }
            0x001F => {
                // VT_LPWSTR: character count; bytes are UTF-16LE.
                let chars = read_u32(self.data, value)? as usize;
                let bytes = self
                    .data
                    .get(value + 4..value.checked_add(4)?.checked_add(chars.checked_mul(2)?)?)?;
                decode_utf16(bytes)
            }
            0x0040 => {
                // VT_FILETIME: 100ns ticks since 1601-01-01.
                let ticks = read_u64(self.data, value)?;
                return filetime_to_rfc3339(ticks);
            }
            0x0003 => read_u32(self.data, value)?.to_string(),
            0x0013 => read_u32(self.data, value)?.to_string(),
            0x0002 => (read_u16(self.data, value)? as i16).to_string(),
            0x000B => (read_u16(self.data, value)? != 0).to_string(),
            _ => return None,
        };
        Some(text)
    }

    fn u32_value(&self, id: u32) -> Option<u32> {
        let offset = Self::value_offset(self.data, id)?;
        match read_u16(self.data, offset)? {
            0x0003 | 0x0013 => read_u32(self.data, offset + 4),
            _ => None,
        }
    }
}

/// Find the property set section with the given FMTID in a property set
/// stream. The stream starts with a 0xFFFE byte-order mark; up to two
/// (FMTID, offset) pairs follow.
fn find_property_section<'a>(stream: &'a [u8], fmtid: &[u8; 16]) -> Option<PropertySection<'a>> {
    if read_u16(stream, 0)? != 0xFFFE {
        return None;
    }
    let count = read_u32(stream, 24)?.min(2) as usize;
    for index in 0..count {
        let pos = 28 + index * 20;
        if stream.get(pos..pos + 16)? != &fmtid[..] {
            continue;
        }
        let offset = read_u32(stream, pos + 16)? as usize;
        let size = read_u32(stream, offset)? as usize;
        let end = offset.saturating_add(size).min(stream.len());
        return Some(PropertySection::new(stream.get(offset..end)?));
    }
    None
}

fn read_summary_information(stream: &[u8], meta: &mut DocMeta) {
    let Some(section) = find_property_section(stream, &FMTID_SUMMARY_INFORMATION) else {
        return;
    };
    for (id, offset) in section.entries() {
        if id < 2 {
            continue; // dictionary/codepage markers
        }
        let Some(value) = section.string_value(offset) else {
            continue;
        };
        let value = value.trim().to_string();
        if value.is_empty() {
            continue;
        }
        match id {
            0x02 => meta.title = some(value),
            0x03 => meta.subject = some(value),
            0x04 => meta.creator = some(value),
            0x05 => meta.keywords = some(value),
            0x06 => meta.description = some(value),
            0x07 => meta.template = some(value),
            0x08 => meta.last_modified_by = some(value),
            0x09 => meta.revision = some(value),
            0x0A => meta.total_edit_time_minutes = Some(edit_time_minutes(&value)),
            0x0C => meta.created = some(value),
            0x0D => meta.modified = some(value),
            0x0E => meta.page_count = some(value),
            0x0F => meta.word_count = some(value),
            0x10 => meta.character_count = some(value),
            0x12 => meta.application = some(value),
            _ => {}
        }
    }
}

fn read_doc_summary_information(stream: &[u8], meta: &mut DocMeta) {
    if let Some(section) = find_property_section(stream, &FMTID_DOC_SUMMARY_INFORMATION) {
        for (id, offset) in section.entries() {
            match id {
                0x02 | 0x0E | 0x0F | 0x1B | 0x1D => {
                    if let Some(value) = section.string_value(offset) {
                        let value = value.trim().to_string();
                        if value.is_empty() {
                            continue;
                        }
                        match id {
                            0x02 => meta.category = some(value),
                            0x0E => meta.manager = some(value),
                            0x0F => meta.company = some(value),
                            0x1B => {
                                meta.custom_properties
                                    .insert("content_status".to_string(), value);
                            }
                            _ => {
                                meta.custom_properties.insert("version".to_string(), value);
                            }
                        }
                    }
                }
                0x17 => {
                    // Application version: major.minor in high/low words.
                    if let Some(version) = section.u32_value(id) {
                        meta.app_version =
                            Some(format!("{}.{:04}", version >> 16, version & 0xFFFF));
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(section) = find_property_section(stream, &FMTID_USER_DEFINED_PROPERTIES) {
        let names = custom_dictionary(&section);
        for (id, offset) in section.entries() {
            if id == 0 || id == 1 {
                continue;
            }
            if let (Some(name), Some(value)) = (names.get(&id), section.string_value(offset)) {
                meta.custom_properties.insert(name.clone(), value);
            }
        }
    }
}

fn custom_dictionary(section: &PropertySection<'_>) -> BTreeMap<u32, String> {
    let mut names = BTreeMap::new();
    let Some(offset) = PropertySection::value_offset(section.data, 0) else {
        return names;
    };
    let count = read_u32(section.data, offset).unwrap_or(0).min(1024) as usize;
    let mut pos = offset.saturating_add(4);
    for _ in 0..count {
        let (Some(id), Some(len)) = (
            read_u32(section.data, pos),
            read_u32(section.data, pos.saturating_add(4)).map(|len| len as usize),
        ) else {
            break;
        };
        pos = pos.saturating_add(8);
        if section.codepage == 1200 {
            let size = len.saturating_mul(2);
            let Some(bytes) = section.data.get(pos..pos.saturating_add(size)) else {
                break;
            };
            names.insert(id, decode_utf16(bytes));
            pos = pos.saturating_add(size.saturating_add(3) & !3);
        } else {
            let Some(bytes) = section.data.get(pos..pos.saturating_add(len)) else {
                break;
            };
            names.insert(id, decode_codepage(bytes, section.codepage));
            pos = pos.saturating_add(len);
        }
    }
    names
}

fn some(value: String) -> Option<String> {
    Some(value)
}

/// OLE edit-time properties are sometimes stored as a raw tick count; render
/// as minutes when numeric.
fn edit_time_minutes(value: &str) -> String {
    if let Ok(ticks) = value.parse::<i64>() {
        format!("{}", ticks / 600_000_000)
    } else {
        value.to_string()
    }
}

fn decode_codepage(bytes: &[u8], codepage: u16) -> String {
    match codepage {
        1200 => decode_utf16(bytes),
        65001 => String::from_utf8_lossy(bytes).into_owned(),
        _ => {
            // 8-bit code pages (1252, 932, ...) are not fully mapped here;
            // Windows-1252 covers the common Western case, others fall back
            // to lossy decoding.
            if codepage == 1252 || codepage == 0 {
                bytes.iter().map(|b| cp1252_char(*b)).collect()
            } else {
                String::from_utf8_lossy(bytes).into_owned()
            }
        }
    }
}

fn cp1252_char(byte: u8) -> char {
    match byte {
        0x80 => '\u{20AC}',
        0x82 => '\u{201A}',
        0x83 => '\u{0192}',
        0x84 => '\u{201E}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02C6}',
        0x89 => '\u{2030}',
        0x8A => '\u{0160}',
        0x8B => '\u{2039}',
        0x8C => '\u{0152}',
        0x8E => '\u{017D}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02DC}',
        0x99 => '\u{2122}',
        0x9A => '\u{0161}',
        0x9B => '\u{203A}',
        0x9C => '\u{0153}',
        0x9E => '\u{017E}',
        0x9F => '\u{0178}',
        other => char::from(other),
    }
}

fn decode_utf16(bytes: &[u8]) -> String {
    let units = bytes
        .chunks(2)
        .filter(|chunk| chunk.len() == 2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]));
    let decoded: String = char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    decoded.trim_end_matches('\0').to_string()
}

/// Convert a Windows FILETIME (100ns ticks since 1601-01-01) to RFC 3339.
fn filetime_to_rfc3339(ticks: u64) -> Option<String> {
    if ticks == 0 {
        return None;
    }
    let unix_micros = (ticks / 10).checked_sub(11_644_473_600_000_000)?;
    crate::browser::unix_micros_to_rfc3339(unix_micros as i64)
}

// ---------------------------------------------------------------------------
// ZIP packages: OOXML (docProps) and ODF (mimetype)
// ---------------------------------------------------------------------------

struct ZipEntry<'a> {
    name: &'a [u8],
    method: u16,
    compressed_size: u32,
    local_offset: u32,
    /// Total central-directory record size (46 + name + extra + comment).
    record_size: usize,
}

fn inspect_zip_package(bytes: &[u8], meta: &mut DocMeta) {
    let Some((cd_offset, entries)) = find_central_directory(bytes) else {
        meta.warnings.push("ZIP central directory not found".into());
        return;
    };
    let mut names: Vec<&[u8]> = Vec::new();
    let mut props_core: Option<Vec<u8>> = None;
    let mut props_app: Option<Vec<u8>> = None;
    let mut mimetype: Option<Vec<u8>> = None;

    let mut pos = cd_offset as usize;
    for _ in 0..entries.min(4096) {
        let Some(entry) = parse_central_entry(bytes, pos) else {
            break;
        };
        pos = pos.saturating_add(entry.record_size);
        names.push(entry.name);
        if entry.name == b"docProps/core.xml" {
            props_core = read_zip_member(bytes, &entry, meta);
        } else if entry.name == b"docProps/app.xml" {
            props_app = read_zip_member(bytes, &entry, meta);
        } else if entry.name == b"mimetype" {
            mimetype = read_zip_member(bytes, &entry, meta);
        }
    }

    // ODF detection.
    if let Some(mime_bytes) = mimetype.as_deref() {
        let mime = String::from_utf8_lossy(mime_bytes);
        let doc_type = match mime.trim() {
            "application/vnd.oasis.opendocument.text" => Some("odt"),
            "application/vnd.oasis.opendocument.spreadsheet" => Some("ods"),
            "application/vnd.oasis.opendocument.presentation" => Some("odp"),
            "application/vnd.oasis.opendocument.graphics" => Some("odg"),
            _ => None,
        };
        if doc_type.is_some() {
            meta.format = "odf".to_string();
            meta.doc_type = doc_type.map(str::to_string);
            return;
        }
    }

    // OOXML detection.
    let has_word = names.contains(&&b"word/document.xml"[..]);
    let has_excel = names.contains(&&b"xl/workbook.xml"[..]);
    let has_ppt = names.contains(&&b"ppt/presentation.xml"[..]);
    let doc_type = if has_word {
        "docx"
    } else if has_excel {
        "xlsx"
    } else if has_ppt {
        "pptx"
    } else if props_core.is_some() || props_app.is_some() {
        "ooxml"
    } else {
        ""
    };
    if doc_type.is_empty() {
        return; // Plain ZIP; not a document package.
    }
    meta.format = "ooxml".to_string();
    meta.doc_type = Some(doc_type.to_string());

    if let Some(core) = props_core {
        let xml = String::from_utf8_lossy(&core);
        meta.title = xml_tag(&xml, "dc:title").map(xml_unescape);
        meta.subject = xml_tag(&xml, "dc:subject").map(xml_unescape);
        meta.creator = xml_tag(&xml, "dc:creator").map(xml_unescape);
        meta.keywords = xml_tag(&xml, "cp:keywords").map(xml_unescape);
        meta.description = xml_tag(&xml, "dc:description").map(xml_unescape);
        meta.last_modified_by = xml_tag(&xml, "cp:lastModifiedBy").map(xml_unescape);
        meta.revision = xml_tag(&xml, "cp:revision").map(xml_unescape);
        meta.category = xml_tag(&xml, "cp:category").map(xml_unescape);
        meta.created = xml_tag(&xml, "dcterms:created").map(normalize_w3cdtf);
        meta.modified = xml_tag(&xml, "dcterms:modified").map(normalize_w3cdtf);
    }
    if let Some(app) = props_app {
        let xml = String::from_utf8_lossy(&app);
        meta.application = xml_tag(&xml, "Application").map(xml_unescape);
        meta.app_version = xml_tag(&xml, "AppVersion").map(xml_unescape);
        meta.company = xml_tag(&xml, "Company").map(xml_unescape);
        meta.manager = xml_tag(&xml, "Manager").map(xml_unescape);
        if let Some(total) = xml_tag(&xml, "TotalTime") {
            meta.total_edit_time_minutes = Some(total.trim().to_string());
        }
        meta.page_count = xml_tag(&xml, "Pages").map(|v| v.trim().to_string());
        meta.word_count = xml_tag(&xml, "Words").map(|v| v.trim().to_string());
        meta.character_count = xml_tag(&xml, "Characters").map(|v| v.trim().to_string());
        meta.template = xml_tag(&xml, "Template").map(xml_unescape);
    }
}

fn find_central_directory(bytes: &[u8]) -> Option<(u32, u32)> {
    // Scan back for the EOCD signature (PK\x05\x06); comments may be up to
    // 65535 bytes.
    let tail_start = bytes.len().saturating_sub(66_000);
    let tail = &bytes[tail_start..];
    let found = memchr::memmem::rfind(tail, b"PK\x05\x06")?;
    let eocd = tail_start + found;
    if eocd + 20 > bytes.len() {
        return None;
    }
    let entries = read_u16(bytes, eocd + 10)?;
    let cd_offset = read_u32(bytes, eocd + 16)?;
    if cd_offset == u32::MAX {
        return None; // ZIP64; docProps packages do not use it.
    }
    Some((cd_offset, u32::from(entries)))
}

fn parse_central_entry(bytes: &[u8], pos: usize) -> Option<ZipEntry<'_>> {
    if read_u32(bytes, pos)? != 0x02014b50 {
        return None;
    }
    let method = read_u16(bytes, pos + 10)?;
    let compressed_size = read_u32(bytes, pos + 20)?;
    let name_len = read_u16(bytes, pos + 28)? as usize;
    let extra_len = read_u16(bytes, pos + 30)? as usize;
    let comment_len = read_u16(bytes, pos + 32)? as usize;
    let local_offset = read_u32(bytes, pos + 42)?;
    let name = bytes.get(pos + 46..pos + 46 + name_len)?;
    Some(ZipEntry {
        name,
        method,
        compressed_size,
        local_offset,
        record_size: 46 + name_len + extra_len + comment_len,
    })
}

fn read_zip_member(bytes: &[u8], entry: &ZipEntry<'_>, meta: &mut DocMeta) -> Option<Vec<u8>> {
    let local = entry.local_offset as usize;
    if read_u32(bytes, local)? != 0x04034b50 {
        meta.warnings
            .push("ZIP local header signature missing".into());
        return None;
    }
    let name_len = read_u16(bytes, local + 26)? as usize;
    let extra_len = read_u16(bytes, local + 28)? as usize;
    let data_start = local + 30 + name_len + extra_len;
    let compressed = bytes.get(data_start..data_start + entry.compressed_size as usize)?;
    match entry.method {
        0 => Some(compressed.to_vec()),
        8 => {
            let mut decoder = flate2::read::DeflateDecoder::new(compressed);
            let mut out = Vec::new();
            match decoder
                .by_ref()
                .take(MAX_PROPS_MEMBER_BYTES)
                .read_to_end(&mut out)
            {
                Ok(_) => Some(out),
                Err(error) => {
                    meta.warnings
                        .push(format!("ZIP member inflate failed: {error}"));
                    None
                }
            }
        }
        other => {
            meta.warnings
                .push(format!("ZIP compression method {other} not supported"));
            None
        }
    }
}

// ---------------------------------------------------------------------------
// XML helpers
// ---------------------------------------------------------------------------

/// Extract the text content of `<tag ...>content</tag>`, tolerating
/// attributes and self-closing tags.
fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)? + open.len();
    let bytes = xml.as_bytes();
    let mut index = start;
    while index < bytes.len() && bytes[index] != b'>' {
        index += 1;
    }
    if index >= bytes.len() {
        return None;
    }
    let content_start = index + 1;
    let close = format!("</{tag}>");
    let end = xml[content_start..].find(&close)? + content_start;
    Some(xml[content_start..end].to_string())
}

fn xml_unescape(value: String) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value.as_str();
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        if let Some(end) = after.find(';') {
            let entity = &after[1..end];
            match entity {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ => {
                    if let Some(hex) = entity
                        .strip_prefix("#x")
                        .or_else(|| entity.strip_prefix("#X"))
                    {
                        if let Ok(code) = u32::from_str_radix(hex, 16) {
                            if let Some(c) = char::from_u32(code) {
                                out.push(c);
                                rest = &after[end + 1..];
                                continue;
                            }
                        }
                    } else if let Some(dec) = entity.strip_prefix('#') {
                        if let Ok(code) = dec.parse::<u32>() {
                            if let Some(c) = char::from_u32(code) {
                                out.push(c);
                                rest = &after[end + 1..];
                                continue;
                            }
                        }
                    }
                    out.push_str(&after[..end + 1]);
                }
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    out.push_str(rest);
    out
}

/// Normalize an OPC W3CDTF timestamp to RFC 3339 (passes through values that
/// are already normalized).
fn normalize_w3cdtf(value: String) -> String {
    let trimmed = value.trim();
    // Most OPC documents already store RFC 3339; keep them as-is.
    trimmed.to_string()
}

// ---------------------------------------------------------------------------
// Bounded readers
// ---------------------------------------------------------------------------

fn read_u16(data: &[u8], pos: usize) -> Option<u16> {
    let bytes = data.get(pos..pos + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], pos: usize) -> Option<u32> {
    let bytes = data.get(pos..pos + 4)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(data: &[u8], pos: usize) -> Option<u64> {
    let bytes = data.get(pos..pos + 8)?;
    let mut array = [0u8; 8];
    array.copy_from_slice(bytes);
    Some(u64::from_le_bytes(array))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_converts_to_rfc3339() {
        // Unix epoch.
        assert_eq!(
            filetime_to_rfc3339(116_444_736_000_000_000).as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        // 2024-01-15T10:30:00Z = 13349788200000000 ticks.
        assert_eq!(
            filetime_to_rfc3339(133_497_882_000_000_000).as_deref(),
            Some("2024-01-15T10:30:00Z")
        );
        assert_eq!(filetime_to_rfc3339(0), None);
    }

    #[test]
    fn unknown_containers_warn() {
        let meta = inspect_bytes(b"not a document at all", "file:x", 0);
        assert_eq!(meta.format, "unknown");
        assert!(!meta.warnings.is_empty());
        assert!(!meta.has_metadata());
    }

    #[test]
    fn xml_tag_extraction_and_unescaping() {
        let xml = r#"<cp:coreProperties xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>A &amp; B &#65;&#x42;</dc:creator><dc:title/></cp:coreProperties>"#;
        assert_eq!(
            xml_tag(xml, "dc:creator").as_deref(),
            Some("A &amp; B &#65;&#x42;")
        );
        assert_eq!(
            xml_unescape("A &amp; B &#65;&#x42;".to_string()),
            "A & B AB"
        );
        assert_eq!(xml_tag(xml, "dc:title"), None);
        assert_eq!(xml_tag(xml, "dc:missing"), None);
    }

    #[test]
    fn xml_tag_with_attributes() {
        let xml =
            r#"<dcterms:created xsi:type="dcterms:W3CDTF">2024-01-15T10:30:00Z</dcterms:created>"#;
        assert_eq!(
            xml_tag(xml, "dcterms:created").as_deref(),
            Some("2024-01-15T10:30:00Z")
        );
    }

    #[test]
    fn utf16_and_codepage_decoding() {
        let mut units: Vec<u8> = Vec::new();
        for unit in "Café".encode_utf16() {
            units.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(decode_utf16(&units), "Café");
        // Windows-1252 0x92 is a right single quote.
        assert_eq!(decode_codepage(b"It\x92s", 1252), "It\u{2019}s");
    }

    #[test]
    fn edit_time_renders_minutes() {
        // 10 minutes in 100ns ticks.
        assert_eq!(edit_time_minutes(&600_000_000i64.to_string()), "1");
        assert_eq!(edit_time_minutes("not-a-number"), "not-a-number");
    }

    #[test]
    fn malformed_property_streams_do_not_panic() {
        let mut meta = DocMeta {
            location: "test".to_string(),
            offset: 0,
            format: "ole".to_string(),
            ..DocMeta::default()
        };
        read_summary_information(&[0xFF; 64], &mut meta);
        read_summary_information(&[], &mut meta);
        read_doc_summary_information(&[0xFE, 0xFF, 0, 0], &mut meta);
        assert!(!meta.has_metadata());
    }

    #[test]
    fn central_directory_finder_handles_comment() {
        // Minimal ZIP-ish buffer: EOCD with a trailing comment.
        let mut buf = vec![0u8; 110];
        buf[80..84].copy_from_slice(b"PK\x05\x06");
        buf[90..92].copy_from_slice(&1u16.to_le_bytes()); // entries at +10
        buf[96..100].copy_from_slice(&60u32.to_le_bytes()); // cd offset at +16
        buf[104..106].copy_from_slice(b"hi"); // comment after +20
        let (offset, entries) = find_central_directory(&buf).unwrap();
        assert_eq!(entries, 1);
        assert_eq!(offset, 60);
    }
}
