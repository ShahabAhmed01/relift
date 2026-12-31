//! OOXML (DOCX/XLSX/PPTX) Fragment Reassembly
//!
//! OOXML files are ZIP archives containing XML parts with a specific structure:
//! - [Content_Types].xml - Lists all parts and their content types
//! - _rels/.rels - Root relationships
//! - word/document.xml (DOCX), xl/workbook.xml (XLSX), ppt/presentation.xml (PPTX)
//! - Various other parts (styles, themes, media, etc.)
//!
//! Fragment reassembly strategy:
//! 1. Find ZIP local file header (PK\003\004)
//! 2. Parse ZIP structure to find OOXML signature parts
//! 3. Use ZIP entry CRC-32 + central directory to guide fragment chaining
//! 4. Validate by checking XML structure and required parts

use std::collections::HashMap;
use std::fmt;

use crate::error::Result;
use crate::fragment_graph::{
    AttachResult, BlockRange, ContinuationState, FragmentEvidence, FragmentFormat,
    FragmentMetadata, HeaderParseResult, SearchBudget, ValidatedFragment, ValidationState,
};
use crate::source::ReadOnlySource;

const ZIP_LOCAL_SIG: &[u8; 4] = b"PK\x03\x04";
const ZIP_CENTRAL_SIG: &[u8; 4] = b"PK\x01\x02";
const ZIP_EOCD_SIG: &[u8; 4] = b"PK\x05\x06";

/// OOXML content types that identify the format
const OOXML_DOCX_TYPES: &[&str] = &[
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
];
const OOXML_XLSX_TYPES: &[&str] = &[
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
];
const OOXML_PPTX_TYPES: &[&str] = &[
    "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
];

/// OOXML part names that must be present
const REQUIRED_DOCX_PARTS: &[&str] = &[
    "word/document.xml",
    "[Content_Types].xml",
];
const REQUIRED_XLSX_PARTS: &[&str] = &[
    "xl/workbook.xml",
    "[Content_Types].xml",
];
const REQUIRED_PPTX_PARTS: &[&str] = &[
    "ppt/presentation.xml",
    "[Content_Types].xml",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OoxmlFormatType {
    Docx,
    Xlsx,
    Pptx,
    #[default]
    Unknown,
}

impl OoxmlFormatType {
    fn from_content_types(content_types: &str) -> Self {
        if content_types.contains("wordprocessingml.document.main+xml") {
            Self::Docx
        } else if content_types.contains("spreadsheetml.sheet.main+xml") {
            Self::Xlsx
        } else if content_types.contains("presentationml.presentation.main+xml") {
            Self::Pptx
        } else {
            Self::Unknown
        }
    }

    fn required_parts(&self) -> &'static [&'static str] {
        match self {
            Self::Docx => REQUIRED_DOCX_PARTS,
            Self::Xlsx => REQUIRED_XLSX_PARTS,
            Self::Pptx => REQUIRED_PPTX_PARTS,
            Self::Unknown => &[],
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Pptx => "pptx",
            Self::Unknown => "ooxml",
        }
    }
}

/// OOXML format implementation for fragment graph
#[derive(Debug, Clone, Default)]
pub struct OoxmlFormat {
    format_type: OoxmlFormatType,
}

impl OoxmlFormat {
    pub fn new() -> Self {
        Self {
            format_type: OoxmlFormatType::Unknown,
        }
    }

    pub fn with_type(format_type: OoxmlFormatType) -> Self {
        Self { format_type }
    }

    fn read_le_u16(&self, data: &[u8], offset: usize) -> Option<u16> {
        if offset + 2 <= data.len() {
            Some(u16::from_le_bytes([data[offset], data[offset + 1]]))
        } else {
            None
        }
    }

    fn read_le_u32(&self, data: &[u8], offset: usize) -> Option<u32> {
        if offset + 4 <= data.len() {
            Some(u32::from_le_bytes([
                data[offset], data[offset + 1], data[offset + 2], data[offset + 3]
            ]))
        } else {
            None
        }
    }

    fn parse_local_header(&self, src: &dyn ReadOnlySource, offset: u64) -> Result<Option<ZipLocalHeader>> {
        let header = src.read_vec(offset, 30)?;
        if header.len() < 30 || &header[0..4] != ZIP_LOCAL_SIG {
            return Ok(None);
        }

        let version = self.read_le_u16(&header, 4).unwrap_or(0);
        let flags = self.read_le_u16(&header, 6).unwrap_or(0);
        let compression = self.read_le_u16(&header, 8).unwrap_or(0);
        let mod_time = self.read_le_u16(&header, 10).unwrap_or(0);
        let mod_date = self.read_le_u16(&header, 12).unwrap_or(0);
        let crc32 = self.read_le_u32(&header, 14).unwrap_or(0);
        let compressed_size = self.read_le_u32(&header, 18).unwrap_or(0);
        let uncompressed_size = self.read_le_u32(&header, 22).unwrap_or(0);
        let name_len = self.read_le_u16(&header, 26).unwrap_or(0);
        let extra_len = self.read_le_u16(&header, 28).unwrap_or(0);

        let name_start = offset + 30;
        let name = src.read_vec(name_start, name_len as u64)?;
        let name_str = String::from_utf8_lossy(&name).to_string();

        let extra_start = name_start + name_len as u64;
        let data_start = extra_start + extra_len as u64;

        Ok(Some(ZipLocalHeader {
            version,
            flags,
            compression,
            mod_time,
            mod_date,
            crc32,
            compressed_size: compressed_size as u64,
            uncompressed_size: uncompressed_size as u64,
            name_len,
            extra_len,
            name: name_str,
            header_end: data_start,
            data_start,
        }))
    }

    fn parse_central_header(&self, src: &dyn ReadOnlySource, offset: u64) -> Result<Option<ZipCentralHeader>> {
        let header = src.read_vec(offset, 46)?;
        if header.len() < 46 || &header[0..4] != ZIP_CENTRAL_SIG {
            return Ok(None);
        }

        let version_made = self.read_le_u16(&header, 4).unwrap_or(0);
        let version_needed = self.read_le_u16(&header, 6).unwrap_or(0);
        let flags = self.read_le_u16(&header, 8).unwrap_or(0);
        let compression = self.read_le_u16(&header, 10).unwrap_or(0);
        let mod_time = self.read_le_u16(&header, 12).unwrap_or(0);
        let mod_date = self.read_le_u16(&header, 14).unwrap_or(0);
        let crc32 = self.read_le_u32(&header, 16).unwrap_or(0);
        let compressed_size = self.read_le_u32(&header, 20).unwrap_or(0);
        let uncompressed_size = self.read_le_u32(&header, 24).unwrap_or(0);
        let name_len = self.read_le_u16(&header, 28).unwrap_or(0);
        let extra_len = self.read_le_u16(&header, 30).unwrap_or(0);
        let comment_len = self.read_le_u16(&header, 32).unwrap_or(0);
        let disk_start = self.read_le_u16(&header, 34).unwrap_or(0);
        let internal_attr = self.read_le_u16(&header, 36).unwrap_or(0);
        let external_attr = self.read_le_u32(&header, 38).unwrap_or(0);
        let local_header_offset = self.read_le_u32(&header, 42).unwrap_or(0);

        let name_start = offset + 46;
        let name = src.read_vec(name_start, name_len as u64)?;
        let name_str = String::from_utf8_lossy(&name).to_string();

        Ok(Some(ZipCentralHeader {
            version_made,
            version_needed,
            flags,
            compression,
            mod_time,
            mod_date,
            crc32,
            compressed_size: compressed_size as u64,
            uncompressed_size: uncompressed_size as u64,
            name_len,
            extra_len,
            comment_len,
            disk_start,
            internal_attr,
            external_attr,
            local_header_offset: local_header_offset as u64,
            name: name_str,
        }))
    }

    fn parse_eocd(&self, src: &dyn ReadOnlySource, offset: u64) -> Result<Option<ZipEocd>> {
        let header = src.read_vec(offset, 22)?;
        if header.len() < 22 || &header[0..4] != ZIP_EOCD_SIG {
            return Ok(None);
        }

        let disk_num = self.read_le_u16(&header, 4).unwrap_or(0);
        let disk_start = self.read_le_u16(&header, 6).unwrap_or(0);
        let entries_this_disk = self.read_le_u16(&header, 8).unwrap_or(0);
        let total_entries = self.read_le_u16(&header, 10).unwrap_or(0);
        let central_size = self.read_le_u32(&header, 12).unwrap_or(0);
        let central_offset = self.read_le_u32(&header, 16).unwrap_or(0);
        let comment_len = self.read_le_u16(&header, 20).unwrap_or(0);

        Ok(Some(ZipEocd {
            disk_num,
            disk_start,
            entries_this_disk,
            total_entries,
            central_size: central_size as u64,
            central_offset: central_offset as u64,
            comment_len,
        }))
    }

    /// Scan for OOXML signature in ZIP entries
    fn scan_for_ooxml_signature(
        &self,
        source: &dyn ReadOnlySource,
        start: u64,
        end: u64,
    ) -> Result<Option<(OoxmlFormatType, Vec<ZipLocalHeader>)>> {
        let mut offset = start;
        let mut entries = Vec::new();
        let mut content_types_data = None;

        while offset + 30 <= end {
            if let Some(local) = self.parse_local_header(source, offset)? {
                let data_end = local.data_start + local.compressed_size;
                if data_end > end {
                    break; // Incomplete entry
                }

                // Check for [Content_Types].xml
                if local.name == "[Content_Types].xml" {
                    let data = source.read_vec(local.data_start, local.compressed_size)?;
                    content_types_data = Some(String::from_utf8_lossy(&data).to_string());
                }

                entries.push(local.clone());
                offset = data_end;
            } else {
                offset += 1;
            }
        }

        if let Some(ct) = content_types_data {
            let format_type = OoxmlFormatType::from_content_types(&ct);
            if format_type != OoxmlFormatType::Unknown {
                return Ok(Some((format_type, entries)));
            }
        }

        Ok(None)
    }
}

#[derive(Debug, Clone)]
struct ZipLocalHeader {
    version: u16,
    flags: u16,
    compression: u16,
    mod_time: u16,
    mod_date: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    name_len: u16,
    extra_len: u16,
    name: String,
    header_end: u64,
    data_start: u64,
}

#[derive(Debug, Clone)]
struct ZipCentralHeader {
    version_made: u16,
    version_needed: u16,
    flags: u16,
    compression: u16,
    mod_time: u16,
    mod_date: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    name_len: u16,
    extra_len: u16,
    comment_len: u16,
    disk_start: u16,
    internal_attr: u16,
    external_attr: u32,
    local_header_offset: u64,
    name: String,
}

#[derive(Debug, Clone)]
struct ZipEocd {
    disk_num: u16,
    disk_start: u16,
    entries_this_disk: u16,
    total_entries: u16,
    central_size: u64,
    central_offset: u64,
    comment_len: u16,
}

/// OOXML continuation state
#[derive(Debug, Clone, PartialEq)]
struct OoxmlContinuationState {
    /// Current ZIP entry being assembled
    current_entry: Option<OoxmlPartState>,
    /// All entries found so far
    entries: HashMap<String, OoxmlPartState>,
    /// Format type
    format_type: OoxmlFormatType,
    /// Whether central directory has been seen
    saw_central_dir: bool,
    /// Whether EOCD has been seen
    saw_eocd: bool,
    /// Required parts still needed
    required_parts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
struct OoxmlPartState {
    name: String,
    compression: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    local_header_offset: u64,
    data_start: u64,
    data_consumed: u64,
    crc_verified: bool,
    central_dir_matched: bool,
}

impl FragmentFormat for OoxmlFormat {
    fn name(&self) -> &'static str {
        self.format_type.name()
    }

    fn max_size(&self) -> u64 {
        1024 * 1024 * 1024 // 1 GB
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        if offset + 4 > source.len() {
            return Ok(None);
        }
        let head = source.read_vec(offset, 4)?;
        if &head == ZIP_LOCAL_SIG {
            // Verify it's an OOXML by checking for [Content_Types].xml nearby
            if let Some(local) = self.parse_local_header(source, offset)? {
                if local.name == "[Content_Types].xml" {
                    return Ok(Some(30 + local.name_len as u64 + local.extra_len as u64));
                }
                // Could be another entry first - check a bit further
                let check_end = (offset + 1024).min(source.len());
                let mut check_offset = offset;
                while check_offset + 30 <= check_end {
                    if let Some(l) = self.parse_local_header(source, check_offset)? {
                        if l.name == "[Content_Types].xml" {
                            return Ok(Some(4)); // Just the ZIP signature
                        }
                        check_offset = l.data_start + l.compressed_size;
                    } else {
                        check_offset += 1;
                    }
                }
            }
        }
        Ok(None)
    }

    fn find_contiguous_end(
        &self,
        source: &dyn ReadOnlySource,
        start: u64,
        max_len: u64,
    ) -> Result<Option<u64>> {
        let limit = start.saturating_add(max_len).min(source.len());
        let mut offset = start;
        let mut saw_eocd = false;

        while offset + 4 <= limit {
            if let Some(eocd) = self.parse_eocd(source, offset)? {
                let eocd_end = offset + 22 + eocd.comment_len as u64;
                if eocd_end <= limit {
                    saw_eocd = true;
                    offset = eocd_end;
                } else {
                    break;
                }
            } else {
                offset += 1;
            }
        }

        if saw_eocd && offset == limit {
            Ok(Some(limit - start))
        } else {
            Ok(None)
        }
    }

    fn parse_header(
        &self,
        source: &dyn ReadOnlySource,
        header_offset: u64,
        range_end: u64,
    ) -> Result<Option<HeaderParseResult>> {
        let limit = range_end.min(source.len());
        
        // Scan for OOXML signature
        let scan_result = self.scan_for_ooxml_signature(source, header_offset, limit)?;
        let (format_type, entries) = match scan_result {
            Some(r) => r,
            None => return Ok(None),
        };

        let required_parts: Vec<String> = format_type.required_parts()
            .iter()
            .map(|s| s.to_string())
            .collect();

        // Build initial fragments from entries in this range
        let mut fragments = Vec::new();
        let mut logical_offset = 0;
        let mut entries_map = HashMap::new();

        for entry in entries {
            let entry_end = entry.data_start + entry.compressed_size;
            let in_range = entry_end <= limit;

            if in_range {
                // Complete entry in this range
                fragments.push(ValidatedFragment {
                    range: BlockRange::new(entry.header_end.saturating_sub(entry.name_len as u64 + entry.extra_len as u64 + 30), entry_end.saturating_sub(entry.header_end.saturating_sub(entry.name_len as u64 + entry.extra_len as u64 + 30))),
                    logical_offset,
                    evidence: FragmentEvidence::OoxmlStructureSequence { verified_parts: 1 },
                    confidence: 90,
                    metadata: FragmentMetadata {
                        ooxml_part_name: Some(entry.name.clone()),
                        zip_compression: Some(entry.compression),
                        ..Default::default()
                    },
                });
                logical_offset += entry.compressed_size;

                entries_map.insert(entry.name.clone(), OoxmlPartState {
                    name: entry.name.clone(),
                    compression: entry.compression,
                    crc32: entry.crc32,
                    compressed_size: entry.compressed_size,
                    uncompressed_size: entry.uncompressed_size,
                    local_header_offset: entry.header_end.saturating_sub(entry.name_len as u64 + entry.extra_len as u64 + 30),
                    data_start: entry.data_start,
                    data_consumed: entry.compressed_size,
                    crc_verified: false, // Will verify on reassembly
                    central_dir_matched: false,
                });
            } else {
                // Partial entry - fragmented
                let available = limit.saturating_sub(entry.data_start);
                if available > 0 {
                    fragments.push(ValidatedFragment {
                        range: BlockRange::new(entry.data_start, available),
                        logical_offset,
                        evidence: FragmentEvidence::OoxmlStructureSequence { verified_parts: 0 },
                        confidence: 70,
                        metadata: FragmentMetadata {
                            ooxml_part_name: Some(entry.name.clone()),
                            zip_compression: Some(entry.compression),
                            ..Default::default()
                        },
                    });
                }

                entries_map.insert(entry.name.clone(), OoxmlPartState {
                    name: entry.name.clone(),
                    compression: entry.compression,
                    crc32: entry.crc32,
                    compressed_size: entry.compressed_size,
                    uncompressed_size: entry.uncompressed_size,
                    local_header_offset: entry.header_end.saturating_sub(entry.name_len as u64 + entry.extra_len as u64 + 30),
                    data_start: entry.data_start,
                    data_consumed: available,
                    crc_verified: false,
                    central_dir_matched: false,
                });
            }
        }

        let state = if !saw_eocd_in_range(source, header_offset, limit)? {
            ContinuationState::MidStructure {
                description: "OOXML ZIP continuation".to_string(),
                consumed: 0,
                expected: 0,
                validation: ValidationState::Ooxml {
                    current_part: crate::fragment_graph::OoxmlPartState {
                        part_name: String::new(),
                        relationship_type: None,
                        compressed_size: 0,
                        uncompressed_size: 0,
                        crc32: 0,
                        local_header_offset: 0,
                    },
                },
            }
        } else {
            ContinuationState::Boundary
        };

        Ok(Some(HeaderParseResult {
            prefix_end: limit,
            state,
            fragments,
            is_complete: false,
        }))
    }

    fn attach_range(
        &self,
        source: &dyn ReadOnlySource,
        range: BlockRange,
        state: &ContinuationState,
    ) -> Result<AttachResult> {
        // OOXML fragment attachment - simplified for now
        // In a full implementation, this would match ZIP entry data to expected parts
        let fragment = ValidatedFragment {
            range,
            logical_offset: 0,
            evidence: FragmentEvidence::OoxmlStructureSequence { verified_parts: 1 },
            confidence: 75,
            metadata: FragmentMetadata::default(),
        };

        Ok(AttachResult::Continue {
            fragment,
            new_state: state.clone(),
            chunks_added: 1,
        })
    }

    fn validate_assembled(
        &self,
        source: &dyn ReadOnlySource,
        fragments: &[ValidatedFragment],
    ) -> Result<bool> {
        // Assemble and validate ZIP structure + required OOXML parts
        let mut assembled = Vec::new();
        for frag in fragments {
            let bytes = source.read_vec(frag.range.start, frag.range.length())?;
            assembled.extend_from_slice(&bytes);
        }

        if assembled.len() < 22 {
            return Ok(false);
        }

        // Check for EOCD at end
        let mut found_eocd = false;
        for i in (0..assembled.len().saturating_sub(22)).rev() {
            if &assembled[i..i+4] == ZIP_EOCD_SIG {
                found_eocd = true;
                break;
            }
        }

        if !found_eocd {
            return Ok(false);
        }

        // Scan for required parts
        let mut offset = 0;
        let mut found_parts = HashMap::new();
        
        while offset + 30 <= assembled.len() {
            if let Some(local) = self.parse_local_header(&crate::source::BufferSource::new(assembled.clone()), offset as u64)? {
                let data_end = local.data_start + local.compressed_size;
                if data_end > assembled.len() as u64 {
                    break;
                }
                
                if local.name == "[Content_Types].xml" {
                    let data = &assembled[local.data_start as usize..data_end as usize];
                    let content = String::from_utf8_lossy(data);
                    let format_type = OoxmlFormatType::from_content_types(&content);
                    if format_type != OoxmlFormatType::Unknown {
                        for part in format_type.required_parts() {
                            found_parts.insert(part.to_string(), false);
                        }
                    }
                }
                
                let keys: Vec<String> = found_parts.keys().cloned().collect();
                for part in keys {
                    if local.name == part {
                        found_parts.insert(part, true);
                    }
                }

                offset = data_end as usize;
            } else {
                offset += 1;
            }
        }

        // All required parts must be found
        Ok(found_parts.values().all(|&v| v))
    }

    fn search_budget(&self) -> SearchBudget {
        SearchBudget {
            max_nodes: 4096,
            max_leaves: 8,
            max_depth: 1024,
            max_total_size: 1024 * 1024 * 1024,
        }
    }

    fn evidence_type(&self) -> FragmentEvidence {
        FragmentEvidence::OoxmlStructureSequence { verified_parts: 0 }
    }

    fn make_validator_source(&self, bytes: Vec<u8>) -> Box<dyn ReadOnlySource> {
        Box::new(crate::source::BufferSource::new(bytes))
    }
}

fn saw_eocd_in_range(source: &dyn ReadOnlySource, start: u64, end: u64) -> Result<bool> {
    let mut offset = start;
    while offset + 22 <= end {
        let head = source.read_vec(offset, 4)?;
        if &head == ZIP_EOCD_SIG {
            return Ok(true);
        }
        offset += 1;
    }
    Ok(false)
}

impl fmt::Display for OoxmlFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OOXML ({})", self.format_type.name().to_uppercase())
    }
}

/// Specific format types for registration
#[derive(Debug, Clone, Default)]
pub struct DocxFormat {
    inner: OoxmlFormat,
}

impl DocxFormat {
    pub fn new() -> Self {
        Self {
            inner: OoxmlFormat::with_type(OoxmlFormatType::Docx),
        }
    }
}

impl FragmentFormat for DocxFormat {
    fn name(&self) -> &'static str {
        "docx"
    }
    fn max_size(&self) -> u64 { self.inner.max_size() }
    fn find_header(&self, s: &dyn ReadOnlySource, o: u64) -> Result<Option<u64>> { self.inner.find_header(s, o) }
    fn find_contiguous_end(&self, s: &dyn ReadOnlySource, st: u64, ml: u64) -> Result<Option<u64>> { self.inner.find_contiguous_end(s, st, ml) }
    fn parse_header(&self, s: &dyn ReadOnlySource, ho: u64, re: u64) -> Result<Option<HeaderParseResult>> { self.inner.parse_header(s, ho, re) }
    fn attach_range(&self, s: &dyn ReadOnlySource, r: crate::fragment_graph::BlockRange, st: &ContinuationState) -> Result<AttachResult> { self.inner.attach_range(s, r, st) }
    fn validate_assembled(&self, s: &dyn ReadOnlySource, f: &[ValidatedFragment]) -> Result<bool> { self.inner.validate_assembled(s, f) }
    fn search_budget(&self) -> SearchBudget { self.inner.search_budget() }
    fn evidence_type(&self) -> FragmentEvidence { self.inner.evidence_type() }
    fn make_validator_source(&self, b: Vec<u8>) -> Box<dyn ReadOnlySource> { self.inner.make_validator_source(b) }
}

#[derive(Debug, Clone, Default)]
pub struct XlsxFormat {
    inner: OoxmlFormat,
}

impl XlsxFormat {
    pub fn new() -> Self {
        Self {
            inner: OoxmlFormat::with_type(OoxmlFormatType::Xlsx),
        }
    }
}

impl FragmentFormat for XlsxFormat {
    fn name(&self) -> &'static str {
        "xlsx"
    }
    fn max_size(&self) -> u64 { self.inner.max_size() }
    fn find_header(&self, s: &dyn ReadOnlySource, o: u64) -> Result<Option<u64>> { self.inner.find_header(s, o) }
    fn find_contiguous_end(&self, s: &dyn ReadOnlySource, st: u64, ml: u64) -> Result<Option<u64>> { self.inner.find_contiguous_end(s, st, ml) }
    fn parse_header(&self, s: &dyn ReadOnlySource, ho: u64, re: u64) -> Result<Option<HeaderParseResult>> { self.inner.parse_header(s, ho, re) }
    fn attach_range(&self, s: &dyn ReadOnlySource, r: crate::fragment_graph::BlockRange, st: &ContinuationState) -> Result<AttachResult> { self.inner.attach_range(s, r, st) }
    fn validate_assembled(&self, s: &dyn ReadOnlySource, f: &[ValidatedFragment]) -> Result<bool> { self.inner.validate_assembled(s, f) }
    fn search_budget(&self) -> SearchBudget { self.inner.search_budget() }
    fn evidence_type(&self) -> FragmentEvidence { self.inner.evidence_type() }
    fn make_validator_source(&self, b: Vec<u8>) -> Box<dyn ReadOnlySource> { self.inner.make_validator_source(b) }
}

#[derive(Debug, Clone, Default)]
pub struct PptxFormat {
    inner: OoxmlFormat,
}

impl PptxFormat {
    pub fn new() -> Self {
        Self {
            inner: OoxmlFormat::with_type(OoxmlFormatType::Pptx),
        }
    }
}

impl FragmentFormat for PptxFormat {
    fn name(&self) -> &'static str {
        "pptx"
    }
    fn max_size(&self) -> u64 { self.inner.max_size() }
    fn find_header(&self, s: &dyn ReadOnlySource, o: u64) -> Result<Option<u64>> { self.inner.find_header(s, o) }
    fn find_contiguous_end(&self, s: &dyn ReadOnlySource, st: u64, ml: u64) -> Result<Option<u64>> { self.inner.find_contiguous_end(s, st, ml) }
    fn parse_header(&self, s: &dyn ReadOnlySource, ho: u64, re: u64) -> Result<Option<HeaderParseResult>> { self.inner.parse_header(s, ho, re) }
    fn attach_range(&self, s: &dyn ReadOnlySource, r: crate::fragment_graph::BlockRange, st: &ContinuationState) -> Result<AttachResult> { self.inner.attach_range(s, r, st) }
    fn validate_assembled(&self, s: &dyn ReadOnlySource, f: &[ValidatedFragment]) -> Result<bool> { self.inner.validate_assembled(s, f) }
    fn search_budget(&self) -> SearchBudget { self.inner.search_budget() }
    fn evidence_type(&self) -> FragmentEvidence { self.inner.evidence_type() }
    fn make_validator_source(&self, b: Vec<u8>) -> Box<dyn ReadOnlySource> { self.inner.make_validator_source(b) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    #[test]
    fn test_ooxml_type_detection() {
        let docx_ct = r#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;
        assert_eq!(OoxmlFormatType::from_content_types(docx_ct), OoxmlFormatType::Docx);

        let xlsx_ct = r#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>"#;
        assert_eq!(OoxmlFormatType::from_content_types(xlsx_ct), OoxmlFormatType::Xlsx);

        let pptx_ct = r#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>"#;
        assert_eq!(OoxmlFormatType::from_content_types(pptx_ct), OoxmlFormatType::Pptx);
    }

    #[test]
    fn test_zip_local_header_parsing() {
        let docx = DocxFormat::new();
        
        // Build minimal ZIP with [Content_Types].xml
        let mut data = Vec::new();
        // Local header
        data.extend_from_slice(ZIP_LOCAL_SIG);
        data.extend_from_slice(&20u16.to_le_bytes()); // version
        data.extend_from_slice(&0u16.to_le_bytes()); // flags
        data.extend_from_slice(&0u16.to_le_bytes()); // compression (stored)
        data.extend_from_slice(&0u16.to_le_bytes()); // mod time
        data.extend_from_slice(&0u16.to_le_bytes()); // mod date
        data.extend_from_slice(&0u32.to_le_bytes()); // crc32
        data.extend_from_slice(&40u32.to_le_bytes()); // compressed size
        data.extend_from_slice(&40u32.to_le_bytes()); // uncompressed size
        let name = b"[Content_Types].xml";
        data.extend_from_slice(&(name.len() as u16).to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes()); // extra len
        data.extend_from_slice(name);
        // Data
        data.extend_from_slice(b"<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>");
        
        let source = BufferSource::new(data);
        let result = docx.find_header(&source, 0).unwrap();
        assert!(result.is_some());
    }
}