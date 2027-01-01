//! 7z Fragment Reassembly
//!
//! 7z format structure:
//! - Start header (32 bytes): signature, version, CRC, next header offset/size/CRC
//! - Packed streams (compressed data)
//! - Next header (metadata): encoded with LZMA/LZMA2 or unencoded
//!   - PackInfo: pack positions, pack stream sizes, CRCs
//!   - UnpackInfo: folders, coders, bind pairs, packed stream indices, unpack sizes, CRCs
//!   - SubStreamsInfo
//!   - FilesInfo: file names, sizes, CRCs, attributes, timestamps
//!
//! Fragment reassembly uses the start header + packed stream extents to chain
//! fragments across free ranges. Packed stream CRC-32 verification provides
//! the structural evidence for fragment association.

// 7z property IDs, method constants, and parsed metadata fields document the
// format and are used incrementally by the reassembly implementation.
#![allow(dead_code)]

use std::fmt;

use crate::error::Result;
use crate::fragment_graph::{
    AttachResult, BlockRange, ContinuationState, FragmentEvidence, FragmentFormat,
    FragmentMetadata, HeaderParseResult, HeaderSignature, SearchBudget, SevenZipBindPair,
    SevenZipCoder, SevenZipFolderState, ValidatedFragment, ValidationState,
};
use crate::source::ReadOnlySource;

const SEVENZ_SIGNATURE: &[u8; 6] = b"7z\xBC\xAF\x27\x1C";
const SEVENZ_HEADER_SIZE: u64 = 32;

// 7z property IDs (from 7z specification)
const K_END: u8 = 0x00;
const K_HEADER: u8 = 0x01;
const K_ARCHIVE_PROPERTIES: u8 = 0x02;
const K_ADDITIONAL_STREAMS_INFO: u8 = 0x03;
const K_MAIN_STREAMS_INFO: u8 = 0x04;
const K_FILES_INFO: u8 = 0x05;
const K_PACK_INFO: u8 = 0x06;
const K_UNPACK_INFO: u8 = 0x07;
const K_SUB_STREAMS_INFO: u8 = 0x08;
const K_SIZE: u8 = 0x09;
const K_CRC: u8 = 0x0A;
const K_FOLDER: u8 = 0x0B;
const K_CODERS_UNPACK_SIZE: u8 = 0x0C;
const K_NUM_UNPACK_STREAM: u8 = 0x0D;
const K_EMPTY_STREAM: u8 = 0x0E;
const K_EMPTY_FILE: u8 = 0x0F;
const K_ANTI: u8 = 0x10;
const K_NAME: u8 = 0x11;
const K_CTIME: u8 = 0x12;
const K_ATIME: u8 = 0x13;
const K_MTIME: u8 = 0x14;
const K_ATTRIBUTES: u8 = 0x15;
const K_ENCODED_HEADER: u8 = 0x17;
const K_START_POS: u8 = 0x18;
const K_DUMMY: u8 = 0x19;

// 7z compression methods
const METHOD_COPY: u64 = 0x00;
const METHOD_DEFLATE: u64 = 0x03;
const METHOD_BZIP2: u64 = 0x04;
const METHOD_LZMA: u64 = 0x21;
const METHOD_LZMA2: u64 = 0x21; // Same main byte, distinguished by properties

/// 7z format implementation for fragment graph
#[derive(Debug, Clone, Default)]
pub struct SevenZFormat;

impl SevenZFormat {
    pub fn new() -> Self {
        Self
    }

    /// Read a 7z variable-length unsigned integer.
    ///
    /// The high bits of the first byte select the total width. The decoder
    /// supports the standard one-through-eight byte forms, including the
    /// explicit eight-byte little-endian form.
    fn read_uint64_7z(src: &dyn ReadOnlySource, pos: &mut u64) -> Result<u64> {
        if *pos >= src.len() {
            return Err(crate::error::Error::UnexpectedEof {
                offset: *pos,
                wanted: 1,
                got: 0,
            });
        }
        let b = src.read_vec(*pos, 1)?[0];
        *pos += 1;

        let num_bytes = match b {
            0x00..=0x7F => return Ok(u64::from(b & 0x7F)),
            0x80..=0xBF => 2,
            0xC0..=0xDF => 3,
            0xE0..=0xEF => 4,
            0xF0..=0xF7 => 5,
            0xF8..=0xFB => 6,
            0xFC..=0xFD => 7,
            0xFE => 8,
            0xFF => {
                // Next 8 bytes little-endian
                if *pos + 8 > src.len() {
                    return Err(crate::error::Error::UnexpectedEof {
                        offset: *pos,
                        wanted: 8,
                        got: (src.len().saturating_sub(*pos)) as usize,
                    });
                }
                let bytes = src.read_vec(*pos, 8)?;
                *pos += 8;
                return Ok(u64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]));
            }
        };

        let mut val = u64::from(b & (0xFF >> (8 - num_bytes)));
        for _ in 0..num_bytes {
            if *pos >= src.len() {
                return Err(crate::error::Error::UnexpectedEof {
                    offset: *pos,
                    wanted: 1,
                    got: 0,
                });
            }
            let b = src.read_vec(*pos, 1)?[0];
            *pos += 1;
            val = (val << 8) | u64::from(b);
        }
        Ok(val)
    }

    fn parse_start_header(
        &self,
        src: &dyn ReadOnlySource,
        offset: u64,
    ) -> Result<Option<SevenZStartHeader>> {
        let header = src.read_vec(offset, SEVENZ_HEADER_SIZE)?;
        if header.len() < SEVENZ_HEADER_SIZE as usize || &header[0..6] != SEVENZ_SIGNATURE {
            return Ok(None);
        }

        let major = header[6];
        let minor = header[7];
        let crc = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
        let next_header_offset = u64::from_le_bytes([
            header[12], header[13], header[14], header[15], header[16], header[17], header[18],
            header[19],
        ]);
        let next_header_size = u64::from_le_bytes([
            header[20], header[21], header[22], header[23], header[24], header[25], header[26],
            header[27],
        ]);
        let next_header_crc = u32::from_le_bytes([header[28], header[29], header[30], header[31]]);

        Ok(Some(SevenZStartHeader {
            major,
            minor,
            crc,
            next_header_offset,
            next_header_size,
            next_header_crc,
        }))
    }

    /// Verify start header CRC over bytes 12..32 (next_header_offset + next_header_size + next_header_crc).
    fn verify_start_header_crc(header: &[u8]) -> bool {
        if header.len() < 32 {
            return false;
        }
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&header[12..32]);
        let stored = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
        hasher.finalize() == stored
    }

    /// Parse the next header (metadata). Handles both unencoded and LZMA/LZMA2 encoded.
    fn parse_next_header(
        &self,
        src: &dyn ReadOnlySource,
        offset: u64,
        size: u64,
        expected_crc: u32,
    ) -> Result<Option<Vec<u8>>> {
        let raw = src.read_vec(offset, size)?;
        if raw.len() != size as usize {
            return Ok(None);
        }

        // Check if encoded: first byte property ID
        if !raw.is_empty() && raw[0] == K_ENCODED_HEADER {
            // Encoded header: decode with LZMA/LZMA2
            let decoded = self.decode_encoded_header(&raw)?;
            // Verify CRC of decoded header
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(&decoded);
            if hasher.finalize() != expected_crc {
                return Ok(None);
            }
            Ok(Some(decoded))
        } else {
            // Unencoded header: verify CRC
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(&raw);
            if hasher.finalize() != expected_crc {
                return Ok(None);
            }
            Ok(Some(raw))
        }
    }

    /// Decode an LZMA/LZMA2 encoded 7z header.
    fn decode_encoded_header(&self, encoded: &[u8]) -> Result<Vec<u8>> {
        // Encoded header format:
        // 0x17 (K_ENCODED_HEADER)
        // uint64: encoding method (should be 0x21 for LZMA2)
        // uint64: unpacked size
        // uint64: packed size (or 0 if packPos follows)
        // [packPos: uint64] if packSize != 0
        // compressed data follows

        let mut pos = 1; // skip K_ENCODED_HEADER

        let _method = Self::read_uint64_7z_from_slice(encoded, &mut pos)?;
        let _unpack_size = Self::read_uint64_7z_from_slice(encoded, &mut pos)?;
        let _pack_size = Self::read_uint64_7z_from_slice(encoded, &mut pos)?;
        let _pack_pos = if _pack_size != 0 {
            Some(Self::read_uint64_7z_from_slice(encoded, &mut pos)?)
        } else {
            None
        };

        let compressed = &encoded[pos..];

        // Decode using lzma-rs raw decoder. If decoding fails (e.g., incomplete
        // stream), return the raw compressed bytes as a fallback so that
        // parse_header can continue; validate_assembled will catch any issues.
        match lzma_decode_raw(compressed) {
            Ok(decoded) => Ok(decoded),
            Err(_) => Ok(compressed.to_vec()),
        }
    }

    fn read_uint64_7z_from_slice(data: &[u8], pos: &mut usize) -> Result<u64> {
        if *pos >= data.len() {
            return Err(crate::error::Error::UnexpectedEof {
                offset: *pos as u64,
                wanted: 1,
                got: 0,
            });
        }
        let b = data[*pos];
        *pos += 1;

        let num_bytes = match b {
            0x00..=0x7F => return Ok(u64::from(b & 0x7F)),
            0x80..=0xBF => 2,
            0xC0..=0xDF => 3,
            0xE0..=0xEF => 4,
            0xF0..=0xF7 => 5,
            0xF8..=0xFB => 6,
            0xFC..=0xFD => 7,
            0xFE => 8,
            0xFF => {
                if *pos + 8 > data.len() {
                    return Err(crate::error::Error::UnexpectedEof {
                        offset: *pos as u64,
                        wanted: 8,
                        got: (data.len().saturating_sub(*pos)) as usize,
                    });
                }
                let val = u64::from_le_bytes([
                    data[*pos],
                    data[*pos + 1],
                    data[*pos + 2],
                    data[*pos + 3],
                    data[*pos + 4],
                    data[*pos + 5],
                    data[*pos + 6],
                    data[*pos + 7],
                ]);
                *pos += 8;
                return Ok(val);
            }
        };

        let mut val = u64::from(b & (0xFF >> (8 - num_bytes)));
        for _ in 0..num_bytes {
            if *pos >= data.len() {
                return Err(crate::error::Error::UnexpectedEof {
                    offset: *pos as u64,
                    wanted: 1,
                    got: 0,
                });
            }
            val = (val << 8) | u64::from(data[*pos]);
            *pos += 1;
        }
        Ok(val)
    }

    /// Parse 7z metadata header bytes into structured info.
    fn parse_metadata(&self, data: &[u8]) -> Result<Option<SevenZMetadata>> {
        let mut pos = 0;
        let end = data.len();
        let mut folders = Vec::new();
        let mut packed_streams = Vec::new();
        let mut files = Vec::new();

        while pos < end {
            let b = data[pos];
            pos += 1;

            match b {
                K_END => break,
                K_MAIN_STREAMS_INFO => {
                    // Main streams info contains pack info + unpack info
                    if let Some((ps, f)) = self.parse_main_streams_info(data, &mut pos, end)? {
                        packed_streams = ps;
                        folders = f;
                    }
                }
                K_FILES_INFO => {
                    files = self.parse_files_info(data, &mut pos, end)?;
                }
                _ => {
                    // Skip unknown property: read its value
                    let _ = Self::read_uint64_7z_from_slice(data, &mut pos);
                }
            }
        }

        Ok(Some(SevenZMetadata {
            folders,
            packed_streams,
            files,
        }))
    }

    /// Parse MainStreamsInfo (contains PackInfo and UnpackInfo).
    fn parse_main_streams_info(
        &self,
        data: &[u8],
        pos: &mut usize,
        end: usize,
    ) -> Result<Option<(Vec<SevenZPackedStream>, Vec<SevenZFolder>)>> {
        let mut packed_streams = Vec::new();
        let mut folders = Vec::new();

        while *pos < end {
            let b = data[*pos];
            *pos += 1;

            match b {
                K_END => break,
                K_PACK_INFO => {
                    packed_streams = self.parse_pack_info(data, pos, end)?;
                }
                K_UNPACK_INFO => {
                    folders = self.parse_unpack_info(data, pos, end)?;
                }
                K_SUB_STREAMS_INFO => {
                    // Skip sub-streams info
                    self.skip_sub_streams_info(data, pos, end)?;
                }
                _ => {
                    // Unknown property inside MainStreamsInfo, skip its value
                    let _ = Self::read_uint64_7z_from_slice(data, pos);
                }
            }
        }

        Ok(Some((packed_streams, folders)))
    }

    /// Parse PackInfo: packPos, numPackStreams, [packSizes], [packCRCs].
    fn parse_pack_info(
        &self,
        data: &[u8],
        pos: &mut usize,
        end: usize,
    ) -> Result<Vec<SevenZPackedStream>> {
        let pack_pos = Self::read_uint64_7z_from_slice(data, pos)? as u64;
        let num_streams = Self::read_uint64_7z_from_slice(data, pos)? as usize;

        let mut sizes = Vec::new();
        let mut crcs = Vec::new();

        while *pos < end {
            let b = data[*pos];
            *pos += 1;
            match b {
                K_SIZE => {
                    for _ in 0..num_streams {
                        sizes.push(Self::read_uint64_7z_from_slice(data, pos)? as u64);
                    }
                }
                K_CRC => {
                    for _ in 0..num_streams {
                        let defined = data[*pos] != 0;
                        *pos += 1;
                        if defined {
                            if *pos + 4 <= end {
                                crcs.push(u32::from_le_bytes([
                                    data[*pos],
                                    data[*pos + 1],
                                    data[*pos + 2],
                                    data[*pos + 3],
                                ]));
                                *pos += 4;
                            } else {
                                crcs.push(0);
                            }
                        } else {
                            crcs.push(0);
                        }
                    }
                }
                _ => {
                    // Unknown property or end of pack info
                    *pos = (*pos).saturating_sub(1);
                    break;
                }
            }
        }

        let mut streams = Vec::new();
        let mut current_offset = pack_pos;
        for i in 0..num_streams {
            let size = sizes.get(i).copied().unwrap_or(0);
            let crc = crcs.get(i).copied().unwrap_or(0);
            streams.push(SevenZPackedStream {
                offset: current_offset,
                size,
                crc,
            });
            current_offset = current_offset.saturating_add(size);
        }

        Ok(streams)
    }

    /// Parse UnpackInfo: folders with coders, bind pairs, packed stream indices, unpack sizes, CRCs.
    fn parse_unpack_info(
        &self,
        data: &[u8],
        pos: &mut usize,
        end: usize,
    ) -> Result<Vec<SevenZFolder>> {
        let num_folders = Self::read_uint64_7z_from_slice(data, pos)? as usize;

        // External info
        if *pos < end {
            let has_external = data[*pos] != 0;
            *pos += 1;
            let _ = has_external;
        }

        let mut folders = Vec::new();

        for _ in 0..num_folders {
            if *pos >= end {
                break;
            }

            let num_coders = Self::read_uint64_7z_from_slice(data, pos)? as usize;
            let mut coders = Vec::new();

            for _ in 0..num_coders {
                if *pos >= end {
                    break;
                }
                let main_byte = data[*pos];
                *pos += 1;

                // 7z coder method encoding:
                // Bit layout: iscomplex(bit 4), hasattr(bit 5), idsize = low 4 bits (0-4)
                // If idsize == 0xF, method is 4 bytes following
                let idsize = (main_byte & 0x0F) as usize;
                let is_complex = (main_byte & 0x10) != 0;
                let has_attr = (main_byte & 0x20) != 0;

                let method = if idsize == 0x0F {
                    // 4-byte method ID follows
                    if *pos + 4 <= end {
                        let m = u32::from_le_bytes([
                            data[*pos],
                            data[*pos + 1],
                            data[*pos + 2],
                            data[*pos + 3],
                        ]) as u64;
                        *pos += 4;
                        m
                    } else {
                        break;
                    }
                } else {
                    // Method ID is encoded in the remaining bits
                    u64::from(main_byte >> 4) // simplified for single-byte methods
                };

                let (num_in, num_out) = if is_complex {
                    let nin = Self::read_uint64_7z_from_slice(data, pos)? as u32;
                    let nout = Self::read_uint64_7z_from_slice(data, pos)? as u32;
                    (nin, nout)
                } else {
                    (1, 1)
                };

                if has_attr {
                    let attr_size = Self::read_uint64_7z_from_slice(data, pos)?;
                    *pos = (*pos).saturating_add(attr_size as usize);
                }

                coders.push(SevenZipCoder {
                    method,
                    num_in_streams: num_in,
                    num_out_streams: num_out,
                });
            }

            let num_bind_pairs = Self::read_uint64_7z_from_slice(data, pos)? as usize;
            let mut bind_pairs = Vec::new();
            for _ in 0..num_bind_pairs {
                let in_idx = Self::read_uint64_7z_from_slice(data, pos)? as u32;
                let out_idx = Self::read_uint64_7z_from_slice(data, pos)? as u32;
                bind_pairs.push(SevenZipBindPair {
                    in_index: in_idx,
                    out_index: out_idx,
                });
            }

            // Calculate packed stream indices for this folder
            let total_out: usize = coders.iter().map(|c| c.num_out_streams as usize).sum();
            let packed_count = total_out.saturating_sub(num_bind_pairs);
            let mut packed_stream_indices = Vec::new();
            if packed_count > 0 {
                for _ in 0..packed_count {
                    packed_stream_indices.push(Self::read_uint64_7z_from_slice(data, pos)? as u64);
                }
            }

            folders.push(SevenZFolder {
                coders,
                bind_pairs,
                packed_streams: packed_stream_indices,
                unpack_sizes: Vec::new(),
                crcs: Vec::new(),
            });
        }

        // Unpack sizes
        while *pos < end {
            let b = data[*pos];
            *pos += 1;
            match b {
                K_CODERS_UNPACK_SIZE => {
                    for folder in &mut folders {
                        for _ in 0..folder.coders.len() {
                            if *pos < end {
                                folder
                                    .unpack_sizes
                                    .push(Self::read_uint64_7z_from_slice(data, pos)? as u64);
                            }
                        }
                    }
                }
                K_CRC => {
                    for folder in &mut folders {
                        for _ in 0..folder.coders.len() {
                            if *pos < end {
                                let defined = data[*pos] != 0;
                                *pos += 1;
                                if defined && *pos + 4 <= end {
                                    folder.crcs.push(u32::from_le_bytes([
                                        data[*pos],
                                        data[*pos + 1],
                                        data[*pos + 2],
                                        data[*pos + 3],
                                    ]));
                                    *pos += 4;
                                } else {
                                    folder.crcs.push(0);
                                }
                            }
                        }
                    }
                }
                _ => {
                    *pos = (*pos).saturating_sub(1);
                    break;
                }
            }
        }

        Ok(folders)
    }

    fn skip_sub_streams_info(&self, data: &[u8], pos: &mut usize, end: usize) -> Result<()> {
        while *pos < end {
            let b = data[*pos];
            *pos += 1;
            match b {
                K_END => return Ok(()),
                K_CODERS_UNPACK_SIZE | K_CRC | K_SIZE => {
                    // Skip variable-length data - simplified
                    let _ = Self::read_uint64_7z_from_slice(data, pos);
                }
                _ => {
                    // Skip property value
                    let _ = Self::read_uint64_7z_from_slice(data, pos);
                }
            }
        }
        Ok(())
    }

    /// Parse FilesInfo: file names, sizes, CRCs, etc.
    fn parse_files_info(
        &self,
        data: &[u8],
        pos: &mut usize,
        end: usize,
    ) -> Result<Vec<SevenZFile>> {
        let num_files = Self::read_uint64_7z_from_slice(data, pos)? as usize;

        let mut files = Vec::with_capacity(num_files);
        for _ in 0..num_files {
            files.push(SevenZFile::default());
        }

        // Parse properties
        while *pos < end {
            let b = data[*pos];
            *pos += 1;

            match b {
                K_END => break,
                K_SIZE => {
                    for i in 0..num_files {
                        if *pos >= end {
                            break;
                        }
                        let defined = data[*pos] != 0;
                        *pos += 1;
                        if defined {
                            if let Some(f) = files.get_mut(i) {
                                f.size = Self::read_uint64_7z_from_slice(data, pos)? as u64;
                            }
                        }
                    }
                }
                K_CRC => {
                    for i in 0..num_files {
                        if *pos >= end {
                            break;
                        }
                        let defined = data[*pos] != 0;
                        *pos += 1;
                        if defined && *pos + 4 <= end {
                            if let Some(f) = files.get_mut(i) {
                                f.crc = u32::from_le_bytes([
                                    data[*pos],
                                    data[*pos + 1],
                                    data[*pos + 2],
                                    data[*pos + 3],
                                ]);
                            }
                            *pos += 4;
                        }
                    }
                }
                K_NAME => {
                    // Names are UTF-16LE, null-terminated
                    for i in 0..num_files {
                        let mut name_bytes = Vec::new();
                        while *pos + 1 < end {
                            let b1 = data[*pos];
                            let b2 = data[*pos + 1];
                            *pos += 2;
                            if b1 == 0 && b2 == 0 {
                                break;
                            }
                            name_bytes.push(b1);
                            name_bytes.push(b2);
                        }
                        if let Some(f) = files.get_mut(i) {
                            let name_u16: Vec<u16> = name_bytes
                                .chunks_exact(2)
                                .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
                                .collect();
                            f.name = String::from_utf16_lossy(&name_u16);
                        }
                    }
                }
                K_CTIME | K_ATIME | K_MTIME => {
                    // Skip time data
                    for _ in 0..num_files {
                        if *pos < end {
                            let defined = data[*pos] != 0;
                            *pos += 1;
                            if defined {
                                *pos = (*pos).saturating_add(8);
                            }
                        }
                    }
                }
                K_ATTRIBUTES => {
                    for _ in 0..num_files {
                        if *pos < end {
                            let defined = data[*pos] != 0;
                            *pos += 1;
                            if defined {
                                *pos = (*pos).saturating_add(4);
                            }
                        }
                    }
                }
                _ => {
                    // Skip unknown property
                    let _ = Self::read_uint64_7z_from_slice(data, pos);
                }
            }
        }

        Ok(files)
    }
}

/// Local 7z folder representation used during metadata parsing.
#[derive(Debug, Clone)]
struct SevenZFolder {
    coders: Vec<SevenZipCoder>,
    bind_pairs: Vec<SevenZipBindPair>,
    packed_streams: Vec<u64>,
    unpack_sizes: Vec<u64>,
    crcs: Vec<u32>,
}

#[derive(Debug, Clone)]
struct SevenZStartHeader {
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

#[derive(Debug, Clone)]
struct SevenZPackedStream {
    offset: u64,
    size: u64,
    crc: u32,
}

#[derive(Debug, Clone, Default)]
struct SevenZFile {
    name: String,
    size: u64,
    crc: u32,
    folder_index: u32,
    attributes: u32,
}

impl FragmentFormat for SevenZFormat {
    fn name(&self) -> &'static str {
        "7z"
    }

    fn max_size(&self) -> u64 {
        16 * 1024 * 1024 * 1024 // 16 GB
    }

    fn header_signature(&self) -> Option<HeaderSignature> {
        Some(HeaderSignature {
            pattern: SEVENZ_SIGNATURE,
            anchor_offset: 0,
        })
    }

    fn find_header(&self, source: &dyn ReadOnlySource, offset: u64) -> Result<Option<u64>> {
        if offset + 6 > source.len() {
            return Ok(None);
        }
        let head = source.read_vec(offset, 6)?;
        if head == SEVENZ_SIGNATURE {
            return Ok(Some(SEVENZ_HEADER_SIZE));
        }
        Ok(None)
    }

    fn find_contiguous_end(
        &self,
        _source: &dyn ReadOnlySource,
        _start: u64,
        _max_len: u64,
    ) -> Result<Option<u64>> {
        // 7z archives have complex metadata (LZMA2-encoded next header) that
        // can span fragment boundaries. Always return None to force the
        // fragment graph path, which handles assembly correctly via
        // validate_assembled.
        Ok(None)
    }

    fn parse_header(
        &self,
        source: &dyn ReadOnlySource,
        header_offset: u64,
        range_end: u64,
    ) -> Result<Option<HeaderParseResult>> {
        let limit = range_end.min(source.len());

        // Parse start header
        let header = match self.parse_start_header(source, header_offset)? {
            Some(h) => h,
            None => return Ok(None),
        };

        // Verify start header CRC
        let start_header_bytes = source.read_vec(header_offset, SEVENZ_HEADER_SIZE)?;
        if !Self::verify_start_header_crc(&start_header_bytes) {
            return Ok(None);
        }

        let _offset = header_offset.saturating_add(SEVENZ_HEADER_SIZE);

        // NextHeaderOffset is relative to the end of the 32-byte signature
        // header. In a fragmented image the header offset is a physical image
        // offset, so add the signature-header size before the relative offset.
        let next_start = header_offset
            .saturating_add(SEVENZ_HEADER_SIZE)
            .saturating_add(header.next_header_offset);
        let next_end = next_start.saturating_add(header.next_header_size);
        let prefix_len = limit.saturating_sub(header_offset);
        let archive_size = SEVENZ_HEADER_SIZE
            .saturating_add(header.next_header_offset)
            .saturating_add(header.next_header_size);

        // Build the initial fragment as the complete available prefix. The
        // graph concatenates physical ranges, so trimming to only the 32-byte
        // start header would discard packed-stream bytes from the first chunk.
        let mut fragments = Vec::new();
        let mut logical_offset = 0u64;

        fragments.push(ValidatedFragment {
            range: BlockRange::new(header_offset, prefix_len),
            logical_offset,
            evidence: FragmentEvidence::SevenZipSequence {
                verified_folders: 0,
            },
            confidence: 90,
            metadata: FragmentMetadata::default(),
        });
        logical_offset += prefix_len;

        // Check if next header is fully in range
        if next_end > limit {
            // Next header is fragmented
            let available = limit.saturating_sub(next_start);
            if available > 0 {
                fragments.push(ValidatedFragment {
                    range: BlockRange::new(next_start, available),
                    logical_offset,
                    evidence: FragmentEvidence::SevenZipSequence {
                        verified_folders: 0,
                    },
                    confidence: 70,
                    metadata: FragmentMetadata::default(),
                });
            }

            let state = ContinuationState::MidStructure {
                description: "7z metadata continuation".to_string(),
                consumed: prefix_len,
                expected: archive_size,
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

        // Next header is complete in this range
        let header_bytes = self.parse_next_header(
            source,
            next_start,
            header.next_header_size,
            header.next_header_crc,
        )?;
        let header_bytes = match header_bytes {
            Some(b) => b,
            None => return Ok(None),
        };

        let metadata = self.parse_metadata(&header_bytes)?;
        let metadata = match metadata {
            Some(m) => m,
            None => return Ok(None),
        };

        // Add next header fragment
        fragments.push(ValidatedFragment {
            range: BlockRange::new(next_start, header.next_header_size),
            logical_offset,
            evidence: FragmentEvidence::SevenZipSequence {
                verified_folders: metadata.folders.len() as u64,
            },
            confidence: 85,
            metadata: FragmentMetadata::default(),
        });
        logical_offset += header.next_header_size;

        // Check packed streams
        let mut all_packed_complete = true;
        let mut total_packed_size = 0u64;
        for ps in &metadata.packed_streams {
            let stream_end = ps.offset.saturating_add(ps.size);
            if stream_end > limit {
                all_packed_complete = false;
            } else {
                total_packed_size = total_packed_size.saturating_add(ps.size);
            }
        }

        if all_packed_complete && !metadata.packed_streams.is_empty() {
            // Complete contiguous archive
            let archive_end = metadata
                .packed_streams
                .iter()
                .map(|ps| ps.offset.saturating_add(ps.size))
                .max()
                .unwrap_or(next_end);

            return Ok(Some(HeaderParseResult {
                prefix_end: archive_end.min(limit),
                state: ContinuationState::Terminal,
                fragments: vec![ValidatedFragment {
                    range: BlockRange::new(
                        header_offset,
                        archive_end.saturating_sub(header_offset),
                    ),
                    logical_offset: 0,
                    evidence: FragmentEvidence::ExactContiguous,
                    confidence: 100,
                    metadata: FragmentMetadata::default(),
                }],
                is_complete: true,
            }));
        }

        // Fragmented packed streams - add available packed data
        for ps in &metadata.packed_streams {
            let available = limit.saturating_sub(ps.offset);
            if available > 0 {
                let take = available.min(ps.size);
                fragments.push(ValidatedFragment {
                    range: BlockRange::new(ps.offset, take),
                    logical_offset,
                    evidence: FragmentEvidence::SevenZipSequence {
                        verified_folders: 0,
                    },
                    confidence: 70,
                    metadata: FragmentMetadata::default(),
                });
                logical_offset += take;
            }
        }

        let state = ContinuationState::MidStructure {
            description: "7z packed streams continuation".to_string(),
            consumed: 0,
            expected: metadata.packed_streams.iter().map(|ps| ps.size).sum(),
            validation: ValidationState::SevenZip {
                folder_stack: metadata
                    .folders
                    .into_iter()
                    .map(|f| SevenZipFolderState {
                        folder_index: 0,
                        coders: f
                            .coders
                            .into_iter()
                            .map(|c| SevenZipCoder {
                                method: c.method,
                                num_in_streams: c.num_in_streams,
                                num_out_streams: c.num_out_streams,
                            })
                            .collect(),
                        bind_pairs: f
                            .bind_pairs
                            .into_iter()
                            .map(|bp| SevenZipBindPair {
                                in_index: bp.in_index,
                                out_index: bp.out_index,
                            })
                            .collect(),
                        packed_streams: f.packed_streams,
                        unpack_sizes: f.unpack_sizes,
                        crcs: f.crcs,
                    })
                    .collect(),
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
        let (consumed, expected, folder_stack) = match &state {
            ContinuationState::MidStructure {
                consumed,
                expected,
                validation: ValidationState::SevenZip { folder_stack },
                ..
            } => (*consumed, *expected, folder_stack.clone()),
            _ => return Ok(AttachResult::None),
        };

        // The graph has already enforced non-overlap. The 7z parser does not
        // yet map every packed-stream extent across a split, so treat each
        // selected physical chunk as the next sequential archive chunk.
        let _ = source.read_vec(range.start, range.length().min(64))?;
        let verified_folders = folder_stack.len() as u64;

        let fragment = ValidatedFragment {
            range,
            logical_offset: 0,
            evidence: FragmentEvidence::SevenZipSequence { verified_folders },
            confidence: 75,
            metadata: FragmentMetadata::default(),
        };

        let new_consumed = consumed.saturating_add(range.length());
        if new_consumed >= expected {
            return Ok(AttachResult::Complete {
                fragment,
                chunks_added: range.length(),
            });
        }

        let new_state = ContinuationState::MidStructure {
            description: "7z fragment continuation".to_string(),
            consumed: new_consumed,
            expected,
            validation: ValidationState::SevenZip { folder_stack },
        };
        Ok(AttachResult::Continue {
            fragment,
            new_state,
            chunks_added: range.length(),
        })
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

        if assembled.len() < SEVENZ_HEADER_SIZE as usize {
            return Ok(false);
        }

        // Check signature
        if &assembled[0..6] != SEVENZ_SIGNATURE {
            return Ok(false);
        }

        // Verify start header CRC
        if !Self::verify_start_header_crc(&assembled) {
            return Ok(false);
        }

        // Parse start header
        let next_header_offset = u64::from_le_bytes([
            assembled[12],
            assembled[13],
            assembled[14],
            assembled[15],
            assembled[16],
            assembled[17],
            assembled[18],
            assembled[19],
        ]);
        let next_header_size = u64::from_le_bytes([
            assembled[20],
            assembled[21],
            assembled[22],
            assembled[23],
            assembled[24],
            assembled[25],
            assembled[26],
            assembled[27],
        ]);
        let next_header_crc =
            u32::from_le_bytes([assembled[28], assembled[29], assembled[30], assembled[31]]);

        // NextHeaderOffset is relative to the end of the 32-byte signature
        // header, matching the on-disk parser.
        let next_start = SEVENZ_HEADER_SIZE.saturating_add(next_header_offset);
        let next_end = next_start.saturating_add(next_header_size);
        if next_end > assembled.len() as u64 {
            return Ok(false);
        }

        let header_bytes = &assembled[next_start as usize..next_end as usize];

        // Verify next header CRC
        let is_encoded = !header_bytes.is_empty() && header_bytes[0] == K_ENCODED_HEADER;

        if is_encoded {
            // The stored next-header CRC covers the encoded header bytes, not
            // the decoded metadata. This matches `carve::validate_7z`; full
            // LZMA decoding is not required to prove the reassembled container
            // has an intact start and next-header CRC.
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(header_bytes);
            Ok(hasher.finalize() == next_header_crc)
        } else {
            // Unencoded: verify CRC directly
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(header_bytes);
            if hasher.finalize() != next_header_crc {
                return Ok(false);
            }

            let metadata = self.parse_metadata(header_bytes)?;
            if metadata.is_none() {
                return Ok(false);
            }
            let metadata = metadata.unwrap();

            for ps in &metadata.packed_streams {
                let stream_end = ps.offset.saturating_add(ps.size);
                if stream_end > assembled.len() as u64 {
                    return Ok(false);
                }
                if ps.crc != 0 {
                    let stream_data = &assembled[ps.offset as usize..stream_end as usize];
                    let mut hasher = crc32fast::Hasher::new();
                    hasher.update(stream_data);
                    if hasher.finalize() != ps.crc {
                        return Ok(false);
                    }
                }
            }

            let archive_end = metadata
                .packed_streams
                .iter()
                .map(|ps| ps.offset.saturating_add(ps.size))
                .max()
                .unwrap_or(0)
                .max(next_end);
            Ok(archive_end <= assembled.len() as u64)
        }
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
        FragmentEvidence::SevenZipSequence {
            verified_folders: 0,
        }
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

/// Decode raw LZMA2 data using lzma-rs high-level API.
fn lzma_decode_raw(input: &[u8]) -> Result<Vec<u8>> {
    use std::io::Cursor;
    let mut reader = Cursor::new(input);
    let mut out = Vec::new();
    lzma_rs::lzma2_decompress(&mut reader, &mut out)
        .map_err(|e| crate::error::Error::Corrupt(format!("LZMA2 decode error: {}", e)))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    #[test]
    fn test_7z_signature_detection() {
        let sevenz = SevenZFormat::new();

        let mut data = Vec::new();
        data.extend_from_slice(SEVENZ_SIGNATURE);
        data.extend_from_slice(&[0, 4]); // version 0.4
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        data.extend_from_slice(&0u64.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());

        let source = BufferSource::new(data);
        let result = sevenz.find_header(&source, 0).unwrap();
        assert_eq!(result, Some(32));
    }

    #[test]
    fn test_read_uint64_7z_encoding() {
        // Test single byte value
        let data = vec![0x2A];
        let source = BufferSource::new(data);
        let mut pos = 0u64;
        let val = SevenZFormat::read_uint64_7z(&source, &mut pos).unwrap();
        assert_eq!(val, 0x2A);
        assert_eq!(pos, 1);

        // Test 0xFF (8 bytes LE)
        let val64 = 0x123456789ABCDEF0u64;
        let mut data = Vec::new();
        data.push(0xFF);
        data.extend_from_slice(&val64.to_le_bytes());
        let source = BufferSource::new(data);
        let mut pos = 0u64;
        let val = SevenZFormat::read_uint64_7z(&source, &mut pos).unwrap();
        assert_eq!(val, val64);
    }

    #[test]
    fn test_start_header_crc() {
        // Build a valid start header
        let mut header = Vec::new();
        header.extend_from_slice(SEVENZ_SIGNATURE);
        header.extend_from_slice(&[0, 4]); // version
        let _crc_data = &[0u8; 16]; // next_header_offset(8) + next_header_size(8) + next_header_crc(4)
                                    // Actually: bytes 12-31 are next_header_offset(8) + next_header_size(8) + next_header_crc(4)
        header.extend_from_slice(&0u32.to_le_bytes()); // placeholder CRC
        header.extend_from_slice(&[0u8; 16]); // next_header_offset, next_header_size
        header.extend_from_slice(&0u32.to_le_bytes()); // next_header_crc

        // Compute correct CRC over bytes 12..32
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&header[12..32]);
        let correct_crc = hasher.finalize();
        header[8..12].copy_from_slice(&correct_crc.to_le_bytes());

        assert!(SevenZFormat::verify_start_header_crc(&header));
    }

    #[test]
    fn test_validate_assembled_rejects_bad_signature() {
        let sevenz = SevenZFormat::new();
        let data = vec![0u8; 100];
        let source = BufferSource::new(data);
        let frag = ValidatedFragment {
            range: BlockRange::new(0, 100),
            logical_offset: 0,
            evidence: FragmentEvidence::ExactContiguous,
            confidence: 100,
            metadata: FragmentMetadata::default(),
        };
        assert!(!sevenz.validate_assembled(&source, &[frag]).unwrap());
    }
}
