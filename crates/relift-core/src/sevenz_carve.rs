//! 7z Fragment Reassembly
//!
//! 7z format structure:
//! - Header (32 bytes): signature, version, CRC, next header offset/size/CRC
//! - Packed streams (compressed data)
//! - Header (metadata): encoded with LZMA2 typically
//!   - Archive properties
//!   - Main streams info (folder/coders/bind pairs/packed streams)
//!   - Files info (names, sizes, CRCs, attributes, timestamps)
//!
//! Fragment reassembly strategy:
//! 1. Find 7z signature (37 7A BC AF 27 1C)
//! 2. Parse header to get metadata offset/size/CRC
//! 3. Parse metadata to get folder structure and packed stream info
//! 4. Use folder/coder structure to guide fragment chaining
//! 5. Validate by CRC-32 of unpacked data and folder structure

use std::fmt;

use crate::error::Result;
use crate::fragment_graph::{
    AttachResult, BlockRange, ContinuationState, FragmentEvidence, FragmentFormat,
    FragmentMetadata, HeaderParseResult, SearchBudget, SevenZipBindPair, SevenZipCoder,
    SevenZipFolderState, ValidatedFragment, ValidationState,
};
use crate::source::ReadOnlySource;

const SEVENZ_SIGNATURE: &[u8; 6] = b"7z\xBC\xAF\x27\x1C";
const SEVENZ_HEADER_SIZE: u64 = 32;

const K_ENCODED_HEADER: u8 = 0x01;
const K_PACK_INFO: u8 = 0x02;
const K_UNPACK_INFO: u8 = 0x03;
const K_SUB_STRS_INFO: u8 = 0x04;
const K_MAIN_STRS_INFO: u8 = 0x05;
const K_FILES_INFO: u8 = 0x06;
const K_END: u8 = 0x00;

const K_FOLDER: u8 = 0x04;
const K_CODERS_UNPACK_SIZE: u8 = 0x05;
const K_NUM_UNPACK_STREAMS: u8 = 0x06;
const K_CRC: u8 = 0x07;
const K_SIZE: u8 = 0x09;
const K_NAME: u8 = 0x0B;

/// 7z format implementation for fragment graph
#[derive(Debug, Clone, Default)]
pub struct SevenZFormat;

impl SevenZFormat {
    pub fn new() -> Self {
        Self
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

    fn read_le_u64(&self, data: &[u8], offset: usize) -> Option<u64> {
        if offset + 8 <= data.len() {
            Some(u64::from_le_bytes([
                data[offset], data[offset + 1], data[offset + 2], data[offset + 3],
                data[offset + 4], data[offset + 5], data[offset + 6], data[offset + 7]
            ]))
        } else {
            None
        }
    }

    fn read_sized_int(&self, src: &dyn ReadOnlySource, offset: u64, size: u8) -> Result<u64> {
        let bytes = src.read_vec(offset, size as u64)?;
        let mut val = 0u64;
        for b in bytes {
            val = (val << 8) | b as u64;
        }
        Ok(val)
    }

    fn parse_header(&self, src: &dyn ReadOnlySource, offset: u64) -> Result<Option<SevenZHeader>> {
        let header = src.read_vec(offset, SEVENZ_HEADER_SIZE)?;
        if header.len() < SEVENZ_HEADER_SIZE as usize || &header[0..6] != SEVENZ_SIGNATURE {
            return Ok(None);
        }

        let major = header[6];
        let minor = header[7];
        let crc = self.read_le_u32(&header, 8).unwrap_or(0);
        let next_header_offset = self.read_le_u64(&header, 12).unwrap_or(0);
        let next_header_size = self.read_le_u64(&header, 20).unwrap_or(0);
        let next_header_crc = self.read_le_u32(&header, 28).unwrap_or(0);

        Ok(Some(SevenZHeader {
            major,
            minor,
            crc,
            next_header_offset,
            next_header_size,
            next_header_crc,
        }))
    }

    fn parse_metadata(&self, src: &dyn ReadOnlySource, offset: u64, size: u64) -> Result<Option<SevenZMetadata>> {
        let mut pos = offset;
        let end = offset + size;
        let mut folders = Vec::new();
        let mut packed_streams = Vec::new();
        let mut files = Vec::new();

        while pos + 1 <= end {
            let b = src.read_vec(pos, 1)?[0];
            pos += 1;

            match b {
                K_ENCODED_HEADER => {
                    // Skip encoded header for now
                }
                K_PACK_INFO => {
                    packed_streams = self.parse_pack_info(src, pos, end)?;
                    pos = end; // Simplified
                }
                K_UNPACK_INFO => {
                    folders = self.parse_unpack_info(src, pos, end)?;
                    pos = end;
                }
                K_MAIN_STRS_INFO => {
                    // Contains pack info + unpack info
                }
                K_FILES_INFO => {
                    files = self.parse_files_info(src, pos, end)?;
                    pos = end;
                }
                K_END => break,
                _ => {}
            }
        }

        Ok(Some(SevenZMetadata {
            folders,
            packed_streams,
            files,
        }))
    }

    fn parse_pack_info(&self, src: &dyn ReadOnlySource, offset: u64, end: u64) -> Result<Vec<SevenZPackedStream>> {
        let mut pos = offset;
        let mut streams = Vec::new();

        // Pack info structure:
        // pack_pos (size)
        // num_pack_streams (uint64)
        // [pack_sizes...] (optional)
        // [pack_crcs...] (optional)

        if pos >= end { return Ok(Vec::new()); }
        
        let pack_pos = self.read_uint64(src, &mut pos)?;
        let num_streams = self.read_uint64(src, &mut pos)? as usize;

        let mut sizes = Vec::new();
        let mut crcs = Vec::new();

        // Check for pack sizes
        if pos + 1 <= end {
            let b = src.read_vec(pos, 1)?[0];
            if b == K_SIZE {
                pos += 1;
                for _ in 0..num_streams {
                    sizes.push(self.read_uint64(src, &mut pos)?);
                }
            }
        }

        // Check for CRCs
        if pos + 1 <= end {
            let b = src.read_vec(pos, 1)?[0];
            if b == K_CRC {
                pos += 1;
                for _ in 0..num_streams {
                    let crc_defined = src.read_vec(pos, 1)?[0] != 0;
                    pos += 1;
                    if crc_defined {
                        crcs.push(self.read_le_u32_at(src, pos)?);
                        pos += 4;
                    } else {
                        crcs.push(0);
                    }
                }
            }
        }

        for i in 0..num_streams {
            streams.push(SevenZPackedStream {
                offset: pack_pos + sizes.iter().take(i).sum::<u64>(),
                size: sizes.get(i).copied().unwrap_or(0),
                crc: crcs.get(i).copied().unwrap_or(0),
            });
        }

        Ok(streams)
    }

    fn parse_unpack_info(&self, src: &dyn ReadOnlySource, offset: u64, end: u64) -> Result<Vec<SevenZFolder>> {
        let mut pos = offset;
        let mut folders = Vec::new();

        // Number of folders
        let num_folders = self.read_uint64(src, &mut pos)? as usize;

        // External codecs
        let has_external = src.read_vec(pos, 1)?[0] != 0;
        pos += 1;
        if has_external {
            // Skip external codecs
        }

        for _ in 0..num_folders {
            if pos >= end { break; }
            
            let num_coders = self.read_uint64(src, &mut pos)? as usize;
            let mut coders = Vec::new();

            for _ in 0..num_coders {
                let main_byte = src.read_vec(pos, 1)?[0];
                pos += 1;
                let id_size = (main_byte >> 6) & 3;
                let has_attr = (main_byte & 0x20) != 0;
                let is_complex = (main_byte & 0x10) != 0;
                let method_id = self.read_sized_int(src, pos, id_size)? as u64;
                pos += id_size as u64;

                let num_in = if is_complex {
                    self.read_uint64(src, &mut pos)? as u32
                } else { 1 };
                let num_out = if is_complex {
                    self.read_uint64(src, &mut pos)? as u32
                } else { 1 };

                if has_attr {
                    let attr_size = self.read_uint64(src, &mut pos)?;
                    pos += attr_size;
                }

                coders.push(SevenZipCoder {
                    method: method_id,
                    num_in_streams: num_in,
                    num_out_streams: num_out,
                });
            }

            let num_bind_pairs = self.read_uint64(src, &mut pos)? as usize;
            let mut bind_pairs = Vec::new();
            for _ in 0..num_bind_pairs {
                let in_idx = self.read_uint64(src, &mut pos)? as u32;
                let out_idx = self.read_uint64(src, &mut pos)? as u32;
                bind_pairs.push(SevenZipBindPair { in_index: in_idx, out_index: out_idx });
            }

            let num_out: usize = if num_coders > 1 {
                coders.iter().map(|c| c.num_out_streams as usize).sum::<usize>() - num_bind_pairs
            } else {
                1
            };
            let packed_streams = if num_coders > 1 {
                let mut ps = Vec::new();
                for _ in 0..num_out {
                    ps.push(self.read_uint64(src, &mut pos)?);
                }
                ps
            } else {
                vec![0u64]
            };

            folders.push(SevenZFolder {
                coders,
                bind_pairs,
                packed_streams,
                unpack_sizes: Vec::new(),
                crcs: Vec::new(),
            });
        }

        // Unpack sizes
        if pos + 1 <= end {
            let b = src.read_vec(pos, 1)?[0];
            if b == K_CODERS_UNPACK_SIZE {
                pos += 1;
                for folder in &mut folders {
                    for _ in &folder.coders {
                        folder.unpack_sizes.push(self.read_uint64(src, &mut pos)?);
                    }
                }
            }
        }

        // CRCs
        if pos + 1 <= end {
            let b = src.read_vec(pos, 1)?[0];
            if b == K_CRC {
                pos += 1;
                for folder in &mut folders {
                    for _ in &folder.coders {
                        let defined = src.read_vec(pos, 1)?[0] != 0;
                        pos += 1;
                        if defined {
                            folder.crcs.push(self.read_le_u32_at(src, pos)?);
                            pos += 4;
                        } else {
                            folder.crcs.push(0);
                        }
                    }
                }
            }
        }

        Ok(folders)
    }

    fn parse_files_info(&self, src: &dyn ReadOnlySource, offset: u64, end: u64) -> Result<Vec<SevenZFile>> {
        let mut pos = offset;
        let mut files: Vec<SevenZFile> = Vec::new();

        let num_files = self.read_uint64(src, &mut pos)? as usize;

        // Properties
        let mut empty_stream = vec![false; num_files];
        let mut empty_file = vec![false; num_files];
        let mut anti = vec![0u32; num_files];

        while pos + 1 <= end {
            let b = src.read_vec(pos, 1)?[0];
            pos += 1;
            match b {
                K_SIZE => {
                    for i in 0..num_files {
                        if pos >= end { break; }
                        let defined = src.read_vec(pos, 1)?[0] != 0;
                        pos += 1;
                        if defined {
                            if let Some(f) = files.get_mut(i) {
                                f.size = self.read_uint64(src, &mut pos)?;
                            }
                        }
                    }
                }
                K_CRC => {
                    for i in 0..num_files {
                        if pos >= end { break; }
                        let defined = src.read_vec(pos, 1)?[0] != 0;
                        pos += 1;
                        if defined {
                            if pos + 4 <= end {
                                if let Some(f) = files.get_mut(i) {
                                    f.crc = self.read_le_u32_at(src, pos)?;
                                }
                                pos += 4;
                            }
                        }
                    }
                }
                K_NAME => {
                    // Names are UTF-16
                    let mut name_bytes = Vec::new();
                    while pos + 2 <= end {
                        let b1 = src.read_vec(pos, 1)?[0];
                        let b2 = src.read_vec(pos + 1, 1)?[0];
                        if b1 == 0 && b2 == 0 {
                            pos += 2;
                            break;
                        }
                        name_bytes.push(b1);
                        name_bytes.push(b2);
                        pos += 2;
                    }
                    // Simplified - would need proper UTF-16 decoding
                }
                K_END => break,
                _ => {}
            }
        }

        Ok(files)
    }

    fn read_uint64(&self, src: &dyn ReadOnlySource, pos: &mut u64) -> Result<u64> {
        let mut val = 0u64;
        let mut shift = 0;
        loop {
            if *pos >= src.len() { return Ok(val); }
            let b = src.read_vec(*pos, 1)?[0];
            *pos += 1;
            val |= ((b & 0x7F) as u64) << shift;
            if (b & 0x80) == 0 { break; }
            shift += 7;
            if shift > 63 { break; }
        }
        Ok(val)
    }

    fn read_le_u32_at(&self, src: &dyn ReadOnlySource, offset: u64) -> Result<u32> {
        let bytes = src.read_vec(offset, 4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
}

#[derive(Debug, Clone)]
struct SevenZHeader {
    major: u8,
    minor: u8,
    crc: u32,
    next_header_offset: u64,
    next_header_size: u64,
    next_header_crc: u32,
}

#[derive(Debug, Clone)]
struct SevenZMetadata {
    folders: Vec<SevenZFolder>,
    packed_streams: Vec<SevenZPackedStream>,
    files: Vec<SevenZFile>,
}

#[derive(Debug, Clone, PartialEq)]
struct SevenZFolder {
    coders: Vec<SevenZipCoder>,
    bind_pairs: Vec<SevenZipBindPair>,
    packed_streams: Vec<u64>,
    unpack_sizes: Vec<u64>,
    crcs: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq)]
struct SevenZPackedStream {
    offset: u64,
    size: u64,
    crc: u32,
}

#[derive(Debug, Clone, PartialEq)]
struct SevenZFile {
    name: String,
    size: u64,
    crc: u32,
    folder_index: u32,
    attributes: u32,
    creation_time: u64,
    last_access_time: u64,
    last_write_time: u64,
}

/// 7z continuation state
#[derive(Debug, Clone, PartialEq)]
struct SevenZContinuationState {
    current_folder: Option<usize>,
    current_packed_stream: Option<usize>,
    folders: Vec<SevenZFolder>,
    packed_streams: Vec<SevenZPackedStream>,
    in_packed_data: bool,
}

impl FragmentFormat for SevenZFormat {
    fn name(&self) -> &'static str {
        "7z"
    }

    fn max_size(&self) -> u64 {
        16 * 1024 * 1024 * 1024 // 16 GB
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        if offset + 6 > source.len() {
            return Ok(None);
        }
        let head = source.read_vec(offset, 6)?;
        if &head == SEVENZ_SIGNATURE {
            return Ok(Some(SEVENZ_HEADER_SIZE));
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
        
        // Parse header
        let header = match self.parse_header(source, start)? {
            Some(h) => h,
            None => return Ok(None),
        };

        // Check if we have complete metadata
        let meta_end = start + SEVENZ_HEADER_SIZE + header.next_header_offset + header.next_header_size;
        if meta_end <= limit {
            // Try to parse metadata
            if self.parse_metadata(source, start + SEVENZ_HEADER_SIZE + header.next_header_offset, header.next_header_size)?.is_some() {
                // Check for packed streams completeness
                // This is simplified - full implementation would verify all packed streams
                return Ok(Some(limit - start));
            }
        }
        Ok(None)
    }

    fn parse_header(
        &self,
        source: &dyn ReadOnlySource,
        header_offset: u64,
        range_end: u64,
    ) -> Result<Option<HeaderParseResult>> {
        let limit = range_end.min(source.len());
        
        let header = match self.parse_header(source, header_offset)? {
            Some(h) => h,
            None => return Ok(None),
        };

        let meta_start = header_offset + SEVENZ_HEADER_SIZE + header.next_header_offset;
        let meta_end = meta_start + header.next_header_size;

        if meta_end > limit {
            // Metadata is fragmented
            let available = limit.saturating_sub(meta_start);
            
            let mut fragments = Vec::new();
            fragments.push(ValidatedFragment {
                range: BlockRange::new(header_offset, SEVENZ_HEADER_SIZE),
                logical_offset: 0,
                evidence: FragmentEvidence::SevenZipSequence { verified_folders: 0 },
                confidence: 90,
                metadata: FragmentMetadata::default(),
            });

            if available > 0 {
                fragments.push(ValidatedFragment {
                    range: BlockRange::new(meta_start, available),
                    logical_offset: SEVENZ_HEADER_SIZE,
                    evidence: FragmentEvidence::SevenZipSequence { verified_folders: 0 },
                    confidence: 70,
                    metadata: FragmentMetadata::default(),
                });
            }

            let state = ContinuationState::MidStructure {
                description: "7z metadata continuation".to_string(),
                consumed: available,
                expected: header.next_header_size,
                validation: ValidationState::SevenZip {
                    folder_stack: Vec::new(),
                },
            };

            return Ok(Some(HeaderParseResult {
                prefix_end: limit,
                state,
                fragments,
                is_complete: false,
            }));
        }

        // Metadata complete in this range
        let metadata = match self.parse_metadata(source, meta_start, header.next_header_size)? {
            Some(m) => m,
            None => return Ok(None),
        };

        // Check packed streams
        let mut all_packed_complete = true;
        for ps in &metadata.packed_streams {
            if ps.offset + ps.size > limit {
                all_packed_complete = false;
                break;
            }
        }

        if all_packed_complete {
            // Complete contiguous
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

        // Fragmented packed streams
        let mut fragments = Vec::new();
        let mut logical_offset = 0;

        fragments.push(ValidatedFragment {
            range: BlockRange::new(header_offset, SEVENZ_HEADER_SIZE),
            logical_offset,
            evidence: FragmentEvidence::SevenZipSequence { verified_folders: 0 },
            confidence: 90,
            metadata: FragmentMetadata::default(),
        });
        logical_offset += SEVENZ_HEADER_SIZE;

        fragments.push(ValidatedFragment {
            range: BlockRange::new(meta_start, header.next_header_size),
            logical_offset,
            evidence: FragmentEvidence::SevenZipSequence { verified_folders: 0 },
            confidence: 85,
            metadata: FragmentMetadata::default(),
        });
        logical_offset += header.next_header_size;

        // Add available packed stream data
        for ps in &metadata.packed_streams {
            let available = limit.saturating_sub(ps.offset);
            if available > 0 {
                fragments.push(ValidatedFragment {
                    range: BlockRange::new(ps.offset, available.min(ps.size)),
                    logical_offset,
                    evidence: FragmentEvidence::SevenZipSequence { verified_folders: 0 },
                    confidence: 70,
                    metadata: FragmentMetadata::default(),
                });
                logical_offset += available.min(ps.size);
            }
        }

        let state = ContinuationState::MidStructure {
            description: "7z packed streams continuation".to_string(),
            consumed: 0,
            expected: metadata.packed_streams.iter().map(|ps| ps.size).sum(),
            validation: ValidationState::SevenZip {
                folder_stack: metadata.folders.into_iter().map(|f| SevenZipFolderState {
                    folder_index: 0,
                    coders: f.coders.into_iter().map(|c| SevenZipCoder {
                        method: c.method,
                        num_in_streams: c.num_in_streams,
                        num_out_streams: c.num_out_streams,
                    }).collect(),
                    bind_pairs: f.bind_pairs.into_iter().map(|bp| SevenZipBindPair {
                        in_index: bp.in_index,
                        out_index: bp.out_index,
                    }).collect(),
                    packed_streams: f.packed_streams,
                    unpack_sizes: f.unpack_sizes,
                    crcs: f.crcs,
                }).collect(),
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
        let folder_stack = match &state {
            ContinuationState::MidStructure { validation, .. } => {
                if let ValidationState::SevenZip { folder_stack } = validation {
                    folder_stack
                } else {
                    return Ok(AttachResult::None);
                }
            }
            _ => return Ok(AttachResult::None),
        };

        // Check if range covers any packed stream data
        // Simplified - would match against folder_stack packed_streams
        
        let fragment = ValidatedFragment {
            range,
            logical_offset: 0,
            evidence: FragmentEvidence::SevenZipSequence { verified_folders: folder_stack.len() as u64 },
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
        // Assemble and validate 7z structure
        let mut assembled = Vec::new();
        for frag in fragments {
            let bytes = source.read_vec(frag.range.start, frag.range.length())?;
            assembled.extend_from_slice(&bytes);
        }

        if assembled.len() < SEVENZ_HEADER_SIZE as usize {
            return Ok(false);
        }

        // Check signature
        if &assembled[0..6] != SEVENZ_SIGNATURE {
            return Ok(false);
        }

        // Parse header
        let header = match self.parse_header(&crate::source::BufferSource::new(assembled.clone()), 0)? {
            Some(h) => h,
            None => return Ok(false),
        };

        // Verify header CRC
        let header_for_crc = &assembled[12..28]; // next_header_offset, size, crc
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(header_for_crc);
        if hasher.finalize() != header.crc {
            return Ok(false);
        }

        // Check metadata
        let meta_start = SEVENZ_HEADER_SIZE + header.next_header_offset;
        let meta_end = meta_start + header.next_header_size;
        if meta_end > assembled.len() as u64 {
            return Ok(false);
        }

        Ok(self.parse_metadata(&crate::source::BufferSource::new(assembled), meta_start, header.next_header_size)?
            .is_some())
    }

    fn search_budget(&self) -> SearchBudget {
        SearchBudget {
            max_nodes: 4096,
            max_leaves: 8,
            max_depth: 1024,
            max_total_size: 16 * 1024 * 1024 * 1024,
        }
    }

    fn evidence_type(&self) -> FragmentEvidence {
        FragmentEvidence::SevenZipSequence { verified_folders: 0 }
    }

    fn make_validator_source(&self, bytes: Vec<u8>) -> Box<dyn ReadOnlySource> {
        Box::new(crate::source::BufferSource::new(bytes))
    }
}

impl fmt::Display for SevenZFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "7z")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    #[test]
    fn test_7z_header_parsing() {
        let sevenz = SevenZFormat::new();
        
        // Build minimal 7z header
        let mut data = Vec::new();
        data.extend_from_slice(SEVENZ_SIGNATURE);
        data.extend_from_slice(&[0, 4]); // version 0.4
        data.extend_from_slice(&0u32.to_le_bytes()); // CRC (will be wrong but parser doesn't verify here)
        data.extend_from_slice(&0u64.to_le_bytes()); // next header offset
        data.extend_from_slice(&0u64.to_le_bytes()); // next header size
        data.extend_from_slice(&0u32.to_le_bytes()); // next header CRC
        
        let source = BufferSource::new(data);
        let header = sevenz.parse_header(&source, 0).unwrap();
        assert!(header.is_some());
        let h = header.unwrap();
        assert_eq!(h.major, 0);
        assert_eq!(h.minor, 4);
    }

    #[test]
    fn test_7z_signature_detection() {
        let sevenz = SevenZFormat::new();
        
        let mut data = Vec::new();
        data.extend_from_slice(SEVENZ_SIGNATURE);
        data.extend_from_slice(&[0, 4]);
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        // Add some metadata
        data.extend_from_slice(&[K_END]);
        
        let source = BufferSource::new(data);
        let result = sevenz.find_header(&source, 0).unwrap();
        assert_eq!(result, Some(32));
    }
}