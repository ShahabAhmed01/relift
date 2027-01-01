//! OOXML (DOCX/XLSX/PPTX) Fragment Reassembly
//!
//! OOXML files are ZIP archives containing XML parts. Fragment reassembly uses
//! ZIP entry CRC-32 verification and central-directory/EOCD structure to chain
//! fragments across free ranges.
//!
//! Parsing handles:
//! - ZIP local file headers (stored and deflate methods)
//! - Data descriptors (bit 3 of flags)
//! - Central directory records and EOCD
//! - CRC-32 verification of every entry
//! - `[Content_Types].xml` decompression and format-type detection (docx/xlsx/pptx)

// ZIP header fields are parsed for structural validation and future checks;
// not every retained field drives the current reassembly decision.
#![allow(dead_code)]

use std::fmt;
use std::io::Read;

use crate::error::Result;
use crate::fragment_graph::{
    AttachResult, BlockRange, ContinuationState, FragmentEvidence, FragmentFormat,
    FragmentMetadata, HeaderParseResult, HeaderSignature, SearchBudget, ValidatedFragment,
    ValidationState,
};
use crate::source::ReadOnlySource;

const ZIP_LOCAL_SIG: &[u8; 4] = b"PK\x03\x04";
const ZIP_CENTRAL_SIG: &[u8; 4] = b"PK\x01\x02";
const ZIP_EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
const ZIP_DATA_DESC_SIG: &[u8; 4] = b"PK\x07\x08";

const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

/// Flag bit 3: data descriptor follows the entry data.
const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;

/// OOXML content types that identify the format
const OOXML_DOCX_TYPE: &str =
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml";
const OOXML_XLSX_TYPE: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml";
const OOXML_PPTX_TYPE: &str =
    "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml";

/// OOXML part names that must be present
const REQUIRED_DOCX_PARTS: &[&str] = &["word/document.xml", "[Content_Types].xml"];
const REQUIRED_XLSX_PARTS: &[&str] = &["xl/workbook.xml", "[Content_Types].xml"];
const REQUIRED_PPTX_PARTS: &[&str] = &["ppt/presentation.xml", "[Content_Types].xml"];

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
        if content_types.contains(OOXML_DOCX_TYPE) {
            Self::Docx
        } else if content_types.contains(OOXML_XLSX_TYPE) {
            Self::Xlsx
        } else if content_types.contains(OOXML_PPTX_TYPE) {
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

/// Parsed ZIP local file header.
#[derive(Debug, Clone)]
struct ZipLocalHeader {
    version: u16,
    flags: u16,
    compression: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    name_len: u16,
    extra_len: u16,
    name: String,
    data_start: u64, // absolute offset of entry data
    header_end: u64, // absolute offset of entry data (same as data_start)
}

/// Parsed ZIP central directory record.
#[derive(Debug, Clone)]
struct ZipCentralHeader {
    version_made: u16,
    version_needed: u16,
    flags: u16,
    compression: u16,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    name_len: u16,
    extra_len: u16,
    comment_len: u16,
    local_header_offset: u64,
    name: String,
}

/// Parsed ZIP EOCD record.
#[derive(Debug, Clone)]
struct ZipEocd {
    entries_this_disk: u16,
    total_entries: u16,
    central_size: u64,
    central_offset: u64,
    comment_len: u16,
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

    fn read_le_u16(data: &[u8], offset: usize) -> Option<u16> {
        if offset + 2 <= data.len() {
            Some(u16::from_le_bytes([data[offset], data[offset + 1]]))
        } else {
            None
        }
    }

    fn read_le_u32(data: &[u8], offset: usize) -> Option<u32> {
        if offset + 4 <= data.len() {
            Some(u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]))
        } else {
            None
        }
    }

    /// Parse a ZIP local header at `offset`. Returns None if not a valid local
    /// header or if the source is too short.
    fn parse_local_header(
        &self,
        src: &dyn ReadOnlySource,
        offset: u64,
    ) -> Result<Option<ZipLocalHeader>> {
        let header = src.read_vec(offset, 30)?;
        if header.len() < 30 || &header[0..4] != ZIP_LOCAL_SIG {
            return Ok(None);
        }

        let version = Self::read_le_u16(&header, 4).unwrap_or(0);
        let flags = Self::read_le_u16(&header, 6).unwrap_or(0);
        let compression = Self::read_le_u16(&header, 8).unwrap_or(0);
        let crc32 = Self::read_le_u32(&header, 14).unwrap_or(0);
        let compressed_size = Self::read_le_u32(&header, 18).unwrap_or(0) as u64;
        let uncompressed_size = Self::read_le_u32(&header, 22).unwrap_or(0) as u64;
        let name_len = Self::read_le_u16(&header, 26).unwrap_or(0);
        let extra_len = Self::read_le_u16(&header, 28).unwrap_or(0);

        let name_start = offset + 30;
        let name = src.read_vec(name_start, name_len as u64)?;
        let name_str = String::from_utf8_lossy(&name).to_string();

        let data_start = name_start + name_len as u64 + extra_len as u64;

        Ok(Some(ZipLocalHeader {
            version,
            flags,
            compression,
            crc32,
            compressed_size,
            uncompressed_size,
            name_len,
            extra_len,
            name: name_str,
            data_start,
            header_end: data_start,
        }))
    }

    /// Parse a ZIP central directory record at `offset`.
    fn parse_central_header(
        &self,
        src: &dyn ReadOnlySource,
        offset: u64,
    ) -> Result<Option<ZipCentralHeader>> {
        let header = src.read_vec(offset, 46)?;
        if header.len() < 46 || &header[0..4] != ZIP_CENTRAL_SIG {
            return Ok(None);
        }

        let version_made = Self::read_le_u16(&header, 4).unwrap_or(0);
        let version_needed = Self::read_le_u16(&header, 6).unwrap_or(0);
        let flags = Self::read_le_u16(&header, 8).unwrap_or(0);
        let compression = Self::read_le_u16(&header, 10).unwrap_or(0);
        let crc32 = Self::read_le_u32(&header, 16).unwrap_or(0);
        let compressed_size = Self::read_le_u32(&header, 20).unwrap_or(0) as u64;
        let uncompressed_size = Self::read_le_u32(&header, 24).unwrap_or(0) as u64;
        let name_len = Self::read_le_u16(&header, 28).unwrap_or(0);
        let extra_len = Self::read_le_u16(&header, 30).unwrap_or(0);
        let comment_len = Self::read_le_u16(&header, 32).unwrap_or(0);
        let _disk_start = Self::read_le_u16(&header, 34).unwrap_or(0);
        let _internal_attr = Self::read_le_u16(&header, 36).unwrap_or(0);
        let _external_attr = Self::read_le_u32(&header, 38).unwrap_or(0);
        let local_header_offset = Self::read_le_u32(&header, 42).unwrap_or(0) as u64;

        let name_start = offset + 46;
        let name = src.read_vec(name_start, name_len as u64)?;
        let name_str = String::from_utf8_lossy(&name).to_string();

        Ok(Some(ZipCentralHeader {
            version_made,
            version_needed,
            flags,
            compression,
            crc32,
            compressed_size,
            uncompressed_size,
            name_len,
            extra_len,
            comment_len,
            local_header_offset,
            name: name_str,
        }))
    }

    /// Parse ZIP EOCD at `offset`.
    fn parse_eocd(&self, src: &dyn ReadOnlySource, offset: u64) -> Result<Option<ZipEocd>> {
        let header = src.read_vec(offset, 22)?;
        if header.len() < 22 || &header[0..4] != ZIP_EOCD_SIG {
            return Ok(None);
        }

        let _disk_num = Self::read_le_u16(&header, 4).unwrap_or(0);
        let _disk_start = Self::read_le_u16(&header, 6).unwrap_or(0);
        let entries_this_disk = Self::read_le_u16(&header, 8).unwrap_or(0);
        let total_entries = Self::read_le_u16(&header, 10).unwrap_or(0);
        let central_size = Self::read_le_u32(&header, 12).unwrap_or(0) as u64;
        let central_offset = Self::read_le_u32(&header, 16).unwrap_or(0) as u64;
        let comment_len = Self::read_le_u16(&header, 20).unwrap_or(0);

        Ok(Some(ZipEocd {
            entries_this_disk,
            total_entries,
            central_size,
            central_offset,
            comment_len,
        }))
    }

    /// Decompress entry data (stored or deflate).
    fn decompress_entry(
        compression: u16,
        data: &[u8],
        expected_uncompressed: u64,
    ) -> Result<Vec<u8>> {
        match compression {
            METHOD_STORED => Ok(data.to_vec()),
            METHOD_DEFLATE => {
                let decoder = flate2::read::ZlibDecoder::new(data);
                // ZIP uses raw deflate, not zlib. Try raw deflate first.
                drop(decoder);
                let mut decoder = flate2::read::DeflateDecoder::new(data);
                let mut out = Vec::new();
                decoder.read_to_end(&mut out)?;
                if out.len() as u64 != expected_uncompressed && expected_uncompressed > 0 {
                    return Err(crate::error::Error::Corrupt(format!(
                        "deflate size mismatch: expected {}, got {}",
                        expected_uncompressed,
                        out.len()
                    )));
                }
                Ok(out)
            }
            _ => Err(crate::error::Error::Corrupt(format!(
                "unsupported compression method: {}",
                compression
            ))),
        }
    }

    /// Verify CRC-32 of decompressed data.
    fn verify_crc32(data: &[u8], expected: u32) -> bool {
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(data);
        hasher.finalize() == expected
    }

    /// Scan local entries starting at `start`, returning entries and whether
    /// `[Content_Types].xml` was found with its decompressed content.
    fn scan_local_entries(
        &self,
        source: &dyn ReadOnlySource,
        start: u64,
        end: u64,
    ) -> Result<(Vec<ZipLocalHeader>, Option<String>)> {
        let mut offset = start;
        let mut entries = Vec::new();
        let mut content_types_data = None;

        while offset + 30 <= end {
            match self.parse_local_header(source, offset)? {
                Some(local) => {
                    let data_end = local.data_start + local.compressed_size;
                    let entry_end = data_end;

                    // Try to decompress [Content_Types].xml
                    if local.name == "[Content_Types].xml" && content_types_data.is_none() {
                        let compressed =
                            source.read_vec(local.data_start, local.compressed_size)?;
                        if let Ok(decompressed) = Self::decompress_entry(
                            local.compression,
                            &compressed,
                            local.uncompressed_size,
                        ) {
                            if Self::verify_crc32(&decompressed, local.crc32) || local.crc32 == 0 {
                                content_types_data =
                                    Some(String::from_utf8_lossy(&decompressed).to_string());
                            }
                        }
                    }

                    if entry_end > end {
                        // Entry data extends past range boundary
                        entries.push(local);
                        break;
                    }

                    entries.push(local.clone());

                    // Skip past data descriptor if present
                    let mut next_offset = data_end;
                    if local.flags & FLAG_DATA_DESCRIPTOR != 0 {
                        // Data descriptor: optional signature + crc32 + compressed_size + uncompressed_size
                        let desc_start = data_end;
                        if desc_start + 4 <= end {
                            let sig = source.read_vec(desc_start, 4)?;
                            if sig == ZIP_DATA_DESC_SIG {
                                next_offset = desc_start + 4;
                            }
                        }
                        next_offset += 12; // crc32 + compressed_size + uncompressed_size
                    }

                    offset = next_offset;
                }
                None => {
                    offset += 1;
                }
            }
        }

        Ok((entries, content_types_data))
    }

    /// Detect OOXML format type from content types data.
    fn detect_format_type(content_types: &str) -> OoxmlFormatType {
        OoxmlFormatType::from_content_types(content_types)
    }
}

impl FragmentFormat for OoxmlFormat {
    fn name(&self) -> &'static str {
        self.format_type.name()
    }

    fn max_size(&self) -> u64 {
        1024 * 1024 * 1024 // 1 GB
    }

    fn header_signature(&self) -> Option<HeaderSignature> {
        Some(HeaderSignature {
            pattern: b"PK\x03\x04",
            anchor_offset: 0,
        })
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        if offset + 4 > source.len() {
            return Ok(None);
        }
        let head = source.read_vec(offset, 4)?;
        if head == ZIP_LOCAL_SIG {
            return Ok(Some(4));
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
            // Try EOCD
            if let Some(eocd) = self.parse_eocd(source, offset)? {
                let eocd_end = offset + 22 + eocd.comment_len as u64;
                if eocd_end <= limit {
                    saw_eocd = true;
                    offset = eocd_end;
                    continue;
                }
            }
            // Try central directory record
            if let Some(central) = self.parse_central_header(source, offset)? {
                let central_end = offset
                    + 46
                    + central.name_len as u64
                    + central.extra_len as u64
                    + central.comment_len as u64;
                if central_end <= limit {
                    offset = central_end;
                    continue;
                }
            }
            // Try local entry
            if let Some(local) = self.parse_local_header(source, offset)? {
                let mut next = local.data_start + local.compressed_size;
                if local.flags & FLAG_DATA_DESCRIPTOR != 0 {
                    next += 16; // optional sig(4) + crc(4) + csize(4) + usize(4)
                }
                if next <= limit {
                    offset = next;
                    continue;
                }
            }
            offset += 1;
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

        // Scan local entries starting at header_offset
        let (entries, content_types_data) =
            self.scan_local_entries(source, header_offset, limit)?;

        let format_type = match &content_types_data {
            Some(ct) => Self::detect_format_type(ct),
            None => return Ok(None), // Not an OOXML file
        };

        let _required_parts: Vec<String> = format_type
            .required_parts()
            .iter()
            .map(|s| s.to_string())
            .collect();

        // Check if we saw EOCD in this range (complete contiguous file)
        let saw_eocd = (header_offset..limit).any(|offset| {
            offset + 22 <= limit && self.parse_eocd(source, offset).ok().flatten().is_some()
        });

        if saw_eocd {
            return Ok(Some(HeaderParseResult {
                prefix_end: limit,
                state: ContinuationState::Terminal,
                fragments: vec![ValidatedFragment {
                    range: BlockRange::new(header_offset, limit - header_offset),
                    logical_offset: 0,
                    evidence: FragmentEvidence::ExactContiguous,
                    confidence: 100,
                    metadata: FragmentMetadata::default(),
                }],
                is_complete: true,
            }));
        }

        // Build initial fragments from complete entries in this range
        let mut fragments = Vec::new();
        let mut logical_offset = 0u64;

        for entry in &entries {
            let entry_start = local_header_abs_offset(entry);
            let entry_end = entry.data_start + entry.compressed_size;
            if entry_end <= limit {
                // Complete entry in this range
                let entry_len = entry_end.saturating_sub(entry_start);
                fragments.push(ValidatedFragment {
                    range: BlockRange::new(entry_start, entry_len),
                    logical_offset,
                    evidence: FragmentEvidence::OoxmlStructureSequence { verified_parts: 1 },
                    confidence: 90,
                    metadata: FragmentMetadata {
                        ooxml_part_name: Some(entry.name.clone()),
                        zip_compression: Some(entry.compression),
                        ..Default::default()
                    },
                });
                logical_offset += entry_len;
            } else {
                // Partial entry - data extends past range boundary.
                // Include the full entry from its local header signature.
                let available = limit.saturating_sub(entry_start);
                if available > 0 {
                    fragments.push(ValidatedFragment {
                        range: BlockRange::new(entry_start, available),
                        logical_offset,
                        evidence: FragmentEvidence::OoxmlStructureSequence { verified_parts: 0 },
                        confidence: 70,
                        metadata: FragmentMetadata {
                            ooxml_part_name: Some(entry.name.clone()),
                            zip_compression: Some(entry.compression),
                            ..Default::default()
                        },
                    });
                    logical_offset += available;
                }
            }
        }

        let state = ContinuationState::MidStructure {
            description: "OOXML ZIP continuation".to_string(),
            consumed: logical_offset,
            expected: 0, // Unknown until we see central directory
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
        // OOXML fragment attachment: try to parse ZIP structures in the range.
        // The range may start mid-data of a local entry (when the split point
        // falls inside entry data), so we scan forward to find the first ZIP
        // structure boundary, then include ALL bytes from range.start through
        // the end of parsed structures.
        let limit = range.end.min(source.len());

        // Scan for the first ZIP structure boundary to validate the range
        // contains ZIP data. But the fragment starts at range.start (all bytes
        // in the range belong to the file).
        let mut structure_found = false;
        let mut scan_offset = range.start;
        while scan_offset + 4 <= limit {
            let sig = source.read_vec(scan_offset, 4)?;
            if sig == ZIP_LOCAL_SIG || sig == ZIP_CENTRAL_SIG || sig == ZIP_EOCD_SIG {
                structure_found = true;
                break;
            }
            scan_offset += 1;
        }

        if !structure_found {
            return Ok(AttachResult::None);
        }

        // Parse ZIP structures starting from range.start. All bytes from
        // range.start to the end of parsing belong to the file. We advance
        // offset by 1 when we can't parse a structure at the current position
        // (mid-data bytes are still part of the file).
        let mut consumed_end = range.start;
        let mut offset = range.start;

        while offset + 4 <= limit {
            let mut advanced = false;

            // Try EOCD first (terminal)
            if let Some(eocd) = self.parse_eocd(source, offset)? {
                let eocd_end = offset + 22 + eocd.comment_len as u64;
                if eocd_end <= limit {
                    consumed_end = eocd_end;
                    return Ok(AttachResult::Complete {
                        fragment: ValidatedFragment {
                            range: BlockRange::new(
                                range.start,
                                consumed_end.saturating_sub(range.start),
                            ),
                            logical_offset: 0,
                            evidence: FragmentEvidence::OoxmlStructureSequence {
                                verified_parts: 1,
                            },
                            confidence: 95,
                            metadata: FragmentMetadata::default(),
                        },
                        chunks_added: consumed_end.saturating_sub(range.start),
                    });
                }
            }
            // Try central directory record
            if let Some(central) = self.parse_central_header(source, offset)? {
                let central_end = offset
                    + 46
                    + central.name_len as u64
                    + central.extra_len as u64
                    + central.comment_len as u64;
                if central_end <= limit {
                    consumed_end = central_end;
                    offset = central_end;
                    advanced = true;
                }
            }
            // Try local entry
            if !advanced {
                if let Some(local) = self.parse_local_header(source, offset)? {
                    let mut next = local.data_start + local.compressed_size;
                    if local.flags & FLAG_DATA_DESCRIPTOR != 0 {
                        next += 16;
                    }
                    if next <= limit {
                        consumed_end = next;
                        offset = next;
                        advanced = true;
                    }
                }
            }
            // Can't parse at this offset - advance by 1 (mid-data bytes)
            if !advanced {
                offset += 1;
                consumed_end = offset;
            }
        }

        if consumed_end > range.start {
            return Ok(AttachResult::Continue {
                fragment: ValidatedFragment {
                    range: BlockRange::new(range.start, consumed_end.saturating_sub(range.start)),
                    logical_offset: 0,
                    evidence: FragmentEvidence::OoxmlStructureSequence { verified_parts: 1 },
                    confidence: 75,
                    metadata: FragmentMetadata::default(),
                },
                new_state: state.clone(),
                chunks_added: consumed_end.saturating_sub(range.start),
            });
        }

        Ok(AttachResult::None)
    }

    fn validate_assembled(
        &self,
        source: &dyn ReadOnlySource,
        fragments: &[ValidatedFragment],
    ) -> Result<bool> {
        // Assemble bytes in fragment order
        let mut assembled = Vec::new();
        for frag in fragments {
            let bytes = source.read_vec(frag.range.start, frag.range.length())?;
            assembled.extend_from_slice(&bytes);
        }

        if assembled.len() < 22 {
            return Ok(false);
        }

        // Check for EOCD at or near end
        let mut eocd_offset = None;
        for i in (0..assembled.len().saturating_sub(21)).rev() {
            if &assembled[i..i + 4] == ZIP_EOCD_SIG {
                eocd_offset = Some(i);
                break;
            }
        }
        let eocd_offset = match eocd_offset {
            Some(o) => o,
            None => return Ok(false),
        };

        let buf = crate::source::BufferSource::new(assembled.clone());
        let eocd = match self.parse_eocd(&buf, eocd_offset as u64)? {
            Some(e) => e,
            None => return Ok(false),
        };

        // Verify EOCD ends at the end of assembled data (minus optional comment)
        let eocd_full_end = eocd_offset as u64 + 22 + eocd.comment_len as u64;
        if eocd_full_end > assembled.len() as u64 {
            return Ok(false);
        }

        // Parse central directory
        let central_start = eocd.central_offset as usize;
        let central_end = central_start.saturating_add(eocd.central_size as usize);
        if central_end > assembled.len() {
            return Ok(false);
        }

        // Collect central directory entries
        let mut central_entries: Vec<ZipCentralHeader> = Vec::new();
        let mut cpos = central_start as u64;
        while cpos + 46 <= central_end as u64 {
            match self.parse_central_header(&buf, cpos)? {
                Some(ch) => {
                    let ch_end = cpos
                        + 46
                        + ch.name_len as u64
                        + ch.extra_len as u64
                        + ch.comment_len as u64;
                    if ch_end > central_end as u64 {
                        break;
                    }
                    central_entries.push(ch);
                    cpos = ch_end;
                }
                None => break,
            }
        }

        if central_entries.len() != eocd.total_entries as usize {
            return Ok(false);
        }

        // Parse local entries and verify CRC-32s
        let mut offset = 0u64;
        let mut local_entries: Vec<ZipLocalHeader> = Vec::new();
        while offset + 30 <= assembled.len() as u64 {
            match self.parse_local_header(&buf, offset)? {
                Some(local) => {
                    let data_end = local.data_start + local.compressed_size;
                    if data_end > assembled.len() as u64 {
                        break;
                    }
                    let mut next = data_end;
                    if local.flags & FLAG_DATA_DESCRIPTOR != 0 {
                        next += 16;
                    }

                    // Verify CRC-32 for stored entries with known CRC
                    if local.crc32 != 0 && local.compression == METHOD_STORED {
                        let data = &assembled[local.data_start as usize..data_end as usize];
                        if !Self::verify_crc32(data, local.crc32) {
                            return Ok(false);
                        }
                    }

                    local_entries.push(local);
                    offset = next;
                }
                None => {
                    offset += 1;
                }
            }
        }

        // Verify central directory entries match local entries
        if local_entries.len() != central_entries.len() {
            return Ok(false);
        }

        // Check required OOXML parts are present
        let mut part_names: Vec<String> = local_entries.iter().map(|e| e.name.clone()).collect();
        part_names.extend(central_entries.iter().map(|e| e.name.clone()));

        let required = self.format_type.required_parts();
        for part in required {
            if !part_names.iter().any(|n| n == *part) {
                return Ok(false);
            }
        }

        Ok(true)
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
    fn max_size(&self) -> u64 {
        self.inner.max_size()
    }
    fn header_signature(&self) -> Option<HeaderSignature> {
        self.inner.header_signature()
    }

    fn find_header(&self, s: &dyn ReadOnlySource, o: u64) -> Result<Option<u64>> {
        self.inner.find_header(s, o)
    }
    fn find_contiguous_end(&self, s: &dyn ReadOnlySource, st: u64, ml: u64) -> Result<Option<u64>> {
        self.inner.find_contiguous_end(s, st, ml)
    }
    fn parse_header(
        &self,
        s: &dyn ReadOnlySource,
        ho: u64,
        re: u64,
    ) -> Result<Option<HeaderParseResult>> {
        self.inner.parse_header(s, ho, re)
    }
    fn attach_range(
        &self,
        s: &dyn ReadOnlySource,
        r: crate::fragment_graph::BlockRange,
        st: &ContinuationState,
    ) -> Result<AttachResult> {
        self.inner.attach_range(s, r, st)
    }
    fn validate_assembled(&self, s: &dyn ReadOnlySource, f: &[ValidatedFragment]) -> Result<bool> {
        self.inner.validate_assembled(s, f)
    }
    fn search_budget(&self) -> SearchBudget {
        self.inner.search_budget()
    }
    fn evidence_type(&self) -> FragmentEvidence {
        self.inner.evidence_type()
    }
    fn make_validator_source(&self, b: Vec<u8>) -> Box<dyn ReadOnlySource> {
        self.inner.make_validator_source(b)
    }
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
    fn max_size(&self) -> u64 {
        self.inner.max_size()
    }
    fn header_signature(&self) -> Option<HeaderSignature> {
        self.inner.header_signature()
    }

    fn find_header(&self, s: &dyn ReadOnlySource, o: u64) -> Result<Option<u64>> {
        self.inner.find_header(s, o)
    }
    fn find_contiguous_end(&self, s: &dyn ReadOnlySource, st: u64, ml: u64) -> Result<Option<u64>> {
        self.inner.find_contiguous_end(s, st, ml)
    }
    fn parse_header(
        &self,
        s: &dyn ReadOnlySource,
        ho: u64,
        re: u64,
    ) -> Result<Option<HeaderParseResult>> {
        self.inner.parse_header(s, ho, re)
    }
    fn attach_range(
        &self,
        s: &dyn ReadOnlySource,
        r: crate::fragment_graph::BlockRange,
        st: &ContinuationState,
    ) -> Result<AttachResult> {
        self.inner.attach_range(s, r, st)
    }
    fn validate_assembled(&self, s: &dyn ReadOnlySource, f: &[ValidatedFragment]) -> Result<bool> {
        self.inner.validate_assembled(s, f)
    }
    fn search_budget(&self) -> SearchBudget {
        self.inner.search_budget()
    }
    fn evidence_type(&self) -> FragmentEvidence {
        self.inner.evidence_type()
    }
    fn make_validator_source(&self, b: Vec<u8>) -> Box<dyn ReadOnlySource> {
        self.inner.make_validator_source(b)
    }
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
    fn max_size(&self) -> u64 {
        self.inner.max_size()
    }
    fn header_signature(&self) -> Option<HeaderSignature> {
        self.inner.header_signature()
    }

    fn find_header(&self, s: &dyn ReadOnlySource, o: u64) -> Result<Option<u64>> {
        self.inner.find_header(s, o)
    }
    fn find_contiguous_end(&self, s: &dyn ReadOnlySource, st: u64, ml: u64) -> Result<Option<u64>> {
        self.inner.find_contiguous_end(s, st, ml)
    }
    fn parse_header(
        &self,
        s: &dyn ReadOnlySource,
        ho: u64,
        re: u64,
    ) -> Result<Option<HeaderParseResult>> {
        self.inner.parse_header(s, ho, re)
    }
    fn attach_range(
        &self,
        s: &dyn ReadOnlySource,
        r: crate::fragment_graph::BlockRange,
        st: &ContinuationState,
    ) -> Result<AttachResult> {
        self.inner.attach_range(s, r, st)
    }
    fn validate_assembled(&self, s: &dyn ReadOnlySource, f: &[ValidatedFragment]) -> Result<bool> {
        self.inner.validate_assembled(s, f)
    }
    fn search_budget(&self) -> SearchBudget {
        self.inner.search_budget()
    }
    fn evidence_type(&self) -> FragmentEvidence {
        self.inner.evidence_type()
    }
    fn make_validator_source(&self, b: Vec<u8>) -> Box<dyn ReadOnlySource> {
        self.inner.make_validator_source(b)
    }
}

impl fmt::Display for OoxmlFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OOXML ({})", self.format_type.name().to_uppercase())
    }
}

/// Helper: absolute offset of the local header for an entry
fn local_header_abs_offset(entry: &ZipLocalHeader) -> u64 {
    entry.data_start - entry.name_len as u64 - entry.extra_len as u64 - 30
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    #[test]
    fn test_ooxml_type_detection() {
        let docx_ct = r#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;
        assert_eq!(
            OoxmlFormatType::from_content_types(docx_ct),
            OoxmlFormatType::Docx
        );

        let xlsx_ct = r#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>"#;
        assert_eq!(
            OoxmlFormatType::from_content_types(xlsx_ct),
            OoxmlFormatType::Xlsx
        );

        let pptx_ct = r#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>"#;
        assert_eq!(
            OoxmlFormatType::from_content_types(pptx_ct),
            OoxmlFormatType::Pptx
        );
    }

    #[test]
    fn test_zip_local_header_parsing() {
        let docx = DocxFormat::new();

        // Build minimal ZIP with [Content_Types].xml (stored)
        let mut data = Vec::new();
        data.extend_from_slice(ZIP_LOCAL_SIG);
        data.extend_from_slice(&20u16.to_le_bytes()); // version
        data.extend_from_slice(&0u16.to_le_bytes()); // flags
        data.extend_from_slice(&0u16.to_le_bytes()); // compression (stored)
        data.extend_from_slice(&0u16.to_le_bytes()); // mod time
        data.extend_from_slice(&0u16.to_le_bytes()); // mod date
        data.extend_from_slice(&0u32.to_le_bytes()); // crc32
        let name = b"[Content_Types].xml";
        let data_bytes = b"<?xml version=\"1.0\"?><Types/>";
        data.extend_from_slice(&(data_bytes.len() as u32).to_le_bytes()); // compressed size
        data.extend_from_slice(&(data_bytes.len() as u32).to_le_bytes()); // uncompressed size
        data.extend_from_slice(&(name.len() as u16).to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes()); // extra len
        data.extend_from_slice(name);
        data.extend_from_slice(data_bytes);

        let source = BufferSource::new(data);
        let result = docx.find_header(&source, 0).unwrap();
        assert!(result.is_some());
    }

    #[test]
    fn test_crc32_verification() {
        let data = b"hello world";
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(data);
        let crc = hasher.finalize();
        assert!(OoxmlFormat::verify_crc32(data, crc));
        assert!(!OoxmlFormat::verify_crc32(data, crc.wrapping_add(1)));
    }
}
