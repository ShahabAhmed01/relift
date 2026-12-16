//! Native reader for the Expert Witness Compression Format (EWF/E01).
//!
//! EnCase `.E01`, FTK Imager and `ewfacquire` all write the Expert Witness
//! Compression Format: a set of segment files whose media data is split into
//! chunks, optionally zlib-compressed, and indexed by 32-bit offset tables.
//! Relift reads that format directly so a forensic image can be scanned without
//! first converting it to a raw image.
//!
//! Supported: EWF-E01 and EWF-S01 segment sets (`.E01`..`.ZZZ`, `.S01`..),
//! multi-segment sets, zlib-compressed and stored chunks, `table`/`table2`
//! section pairs, and Adler-32 integrity checks for both uncompressed chunks
//! and compressed chunks' RFC 1950 trailers. These checksums detect corruption;
//! they do not cryptographically authenticate the image. `.Ex01` (EWF2) and
//! `.L01` (logical evidence) files are recognised and rejected with an
//! actionable message rather than being scanned as if they were raw bytes.
//!
//! The reader is read-only and lazy: a chunk is decompressed the first time it
//! is read, then kept in a small LRU cache. Opening an image validates the
//! section walk, table offsets, chunk count and volume geometry, so a truncated
//! or incomplete segment set fails up front instead of silently recovering
//! zeroed data.

use std::collections::VecDeque;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use flate2::read::ZlibDecoder;

use crate::error::{Error, Result};
use crate::source::{
    derive_virtual_fingerprint, hex, FileSource, ReadOnlySource, SourceIdentity, SourceKind,
};
use crate::util::{u16_le, u32_le, u64_le};

use crate::virtual_disk::{VirtualDiskFormat, VirtualDiskInfo, VirtualDiskReader};

/// File signature of EWF-E01 and EWF-S01 segment files.
const EWF_SIGNATURE: &[u8; 8] = b"EVF\x09\x0D\x0A\xFF\x00";
/// File signature of EWF-L01 logical evidence files.
const LVF_SIGNATURE: &[u8; 8] = b"LVF\x09\x0D\x0A\xFF\x00";
/// EWF2/Ex01 segment files start with this prefix.
const EWF2_SIGNATURE_PREFIX: &[u8; 4] = b"EVF2";

const FILE_HEADER_SIZE: u64 = 13;
const SECTION_DESCRIPTOR_SIZE: u64 = 76;
/// Sanity limits so a corrupt or hostile image cannot make the parser allocate
/// or loop without bound.
const MAX_SECTIONS: usize = 1_000_000;
const MAX_TABLE_ENTRIES: usize = 4_000_000;
const MAX_CHUNK_SIZE: u64 = 64 * 1024 * 1024;
const MAX_SECTOR_SIZE: u32 = 64 * 1024;
const MAX_SEGMENTS: usize = 20_000;
/// Number of decoded chunks kept in memory. Four 32 KiB chunks cover the
/// default read-ahead window without holding a meaningful amount of RAM.
const CHUNK_CACHE_SLOTS: usize = 4;

/// Adler-32 as used by EWF chunk and section checksums.
pub(crate) fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for run in data.chunks(5_552) {
        for &byte in run {
            a += byte as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

fn corrupt(message: impl Into<String>) -> Error {
    Error::Corrupt(message.into())
}

/// Inflate an EWF data chunk and verify the Adler-32 trailer required by the
/// zlib (RFC 1950) wrapper. Unlike uncompressed EWF chunks, this trailer is
/// big-endian and covers the inflated bytes rather than the stored bytes.
fn decode_compressed_chunk(raw: &[u8], chunk_size: usize, index: usize) -> Result<Vec<u8>> {
    if raw.len() < 6 {
        return Err(corrupt(format!(
            "EWF chunk {index} is too small to hold a zlib header and Adler-32 trailer"
        )));
    }

    let mut decoder = ZlibDecoder::new(raw);
    let mut out = Vec::with_capacity(chunk_size.min(64 * 1024));
    {
        let mut bounded = (&mut decoder).take(chunk_size as u64 + 1);
        bounded.read_to_end(&mut out).map_err(|e| {
            corrupt(format!(
                "EWF chunk {index} failed zlib decoding or Adler-32 checksum validation: {e}"
            ))
        })?;
    }
    if out.len() > chunk_size {
        return Err(corrupt(format!(
            "EWF chunk {index} inflates past the declared chunk size of {chunk_size} bytes"
        )));
    }

    // ZlibDecoder validates the trailer as well, but compare it explicitly so
    // the EWF integrity guarantee does not depend on backend-specific behavior.
    // `total_in` locates the trailer even if a writer left padding after the
    // zlib stream within the table-derived chunk range.
    let consumed = decoder.total_in();
    if consumed < 6 || consumed > raw.len() as u64 {
        return Err(corrupt(format!(
            "EWF chunk {index} does not contain a complete zlib Adler-32 trailer"
        )));
    }
    let trailer = consumed as usize - 4;
    let stored = u32::from_be_bytes([
        raw[trailer],
        raw[trailer + 1],
        raw[trailer + 2],
        raw[trailer + 3],
    ]);
    let actual = adler32(&out);
    if stored != actual {
        return Err(corrupt(format!(
            "EWF chunk {index} zlib Adler-32 checksum mismatch: stored {stored:#010x}, computed {actual:#010x}"
        )));
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct Section {
    kind: String,
    offset: u64,
    next: u64,
    size: u64,
}

impl Section {
    fn data_start(&self) -> u64 {
        self.offset + SECTION_DESCRIPTOR_SIZE
    }

    /// Length of the section payload. Older writers left `size` at zero and
    /// only filled in the next-section offset, so fall back to that.
    fn data_len(&self) -> u64 {
        let from_size = self.size.saturating_sub(SECTION_DESCRIPTOR_SIZE);
        if from_size > 0 {
            from_size
        } else {
            self.next.saturating_sub(self.data_start())
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ChunkRef {
    segment: usize,
    offset: u64,
    end: u64,
    compressed: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct VolumeInfo {
    sector_size: u32,
    sectors_per_chunk: u32,
    sector_count: u64,
    chunk_count: u32,
    media_type: u8,
    guid: Option<[u8; 16]>,
}

struct OpenedSegment {
    file: FileSource,
    chunks: Vec<(u64, u64, bool)>,
    volume: Option<VolumeInfo>,
    md5: Option<String>,
    sha1: Option<String>,
    warnings: Vec<String>,
}

/// Read-only view of an EWF/E01 forensic image set.
pub struct EwfReader {
    segments: Vec<FileSource>,
    paths: Vec<PathBuf>,
    chunks: Vec<ChunkRef>,
    chunk_size: usize,
    virtual_size: u64,
    sector_size: u32,
    info: VirtualDiskInfo,
    warnings: Vec<String>,
    fingerprint: String,
    cache: Mutex<ChunkCache>,
}

struct ChunkCache {
    entries: VecDeque<(usize, Arc<Vec<u8>>)>,
}

impl ChunkCache {
    fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(CHUNK_CACHE_SLOTS),
        }
    }

    fn get(&mut self, index: usize) -> Option<Arc<Vec<u8>>> {
        if let Some(pos) = self.entries.iter().position(|(i, _)| *i == index) {
            let entry = self.entries.remove(pos)?;
            let data = entry.1.clone();
            self.entries.push_back(entry);
            return Some(data);
        }
        None
    }

    fn insert(&mut self, index: usize, data: Arc<Vec<u8>>) {
        while self.entries.len() >= CHUNK_CACHE_SLOTS {
            self.entries.pop_front();
        }
        self.entries.push_back((index, data));
    }
}

impl std::fmt::Debug for EwfReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EwfReader")
            .field("segments", &self.paths)
            .field("chunks", &self.chunks.len())
            .field("chunk_size", &self.chunk_size)
            .field("virtual_size", &self.virtual_size)
            .finish()
    }
}

impl EwfReader {
    /// Open an EWF/E01 image, discovering and opening every segment in the set.
    pub fn open(path: &Path) -> Result<Self> {
        let paths = segment_paths(path)?;
        let mut opened = Vec::with_capacity(paths.len());
        for (index, segment_path) in paths.iter().enumerate() {
            let expected = (index + 1) as u16;
            let segment = open_segment(segment_path, expected)?;
            opened.push(segment);
        }

        let mut warnings = Vec::new();
        let mut volume = None;
        let mut md5 = None;
        let mut sha1 = None;
        for (index, segment) in opened.iter().enumerate() {
            for warning in &segment.warnings {
                warnings.push(format!("EWF segment {}: {warning}", index + 1));
            }
            if let Some(v) = segment.volume {
                if volume.is_some() {
                    warnings.push(format!(
                        "EWF segment {} also contains a volume section; using the first one",
                        index + 1
                    ));
                } else {
                    volume = Some(v);
                }
            }
            if md5.is_none() {
                md5 = segment.md5.clone();
            }
            if sha1.is_none() {
                sha1 = segment.sha1.clone();
            }
        }

        let volume = volume.unwrap_or_else(|| {
            warnings.push(
                "EWF volume section is missing; assuming 512-byte sectors and 32 KiB chunks".into(),
            );
            VolumeInfo {
                sector_size: 512,
                sectors_per_chunk: 64,
                sector_count: 0,
                chunk_count: 0,
                media_type: 0,
                guid: None,
            }
        });
        if volume.sector_size == 0 || volume.sector_size > MAX_SECTOR_SIZE {
            return Err(corrupt(format!(
                "EWF volume section declares an invalid sector size of {} bytes",
                volume.sector_size
            )));
        }
        if volume.sectors_per_chunk == 0 {
            return Err(corrupt(
                "EWF volume section declares zero sectors per chunk".to_string(),
            ));
        }
        let chunk_size = (volume.sectors_per_chunk as u64)
            .checked_mul(volume.sector_size as u64)
            .ok_or_else(|| corrupt("EWF chunk size overflows".to_string()))?;
        if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
            return Err(corrupt(format!(
                "EWF chunk size {chunk_size} bytes is outside the supported range"
            )));
        }
        let chunk_size = chunk_size as usize;

        let mut chunks = Vec::new();
        for (segment_index, segment) in opened.iter().enumerate() {
            for &(offset, end, compressed) in &segment.chunks {
                chunks.push(ChunkRef {
                    segment: segment_index,
                    offset,
                    end,
                    compressed,
                });
            }
        }
        if chunks.is_empty() {
            return Err(corrupt(
                "EWF image contains no chunk data (table sections are missing or empty)"
                    .to_string(),
            ));
        }

        let expected_chunks = volume.chunk_count as usize;
        if expected_chunks > 0 && chunks.len() < expected_chunks {
            return Err(corrupt(format!(
                "EWF segment set is incomplete: volume section declares {expected_chunks} chunks but \
                 only {} are present (a later segment file is missing or truncated)",
                chunks.len()
            )));
        }
        if expected_chunks > 0 && chunks.len() > expected_chunks {
            warnings.push(format!(
                "EWF segment set declares {expected_chunks} chunks but {} offsets were found; \
                 trailing chunks beyond the declared media size are ignored",
                chunks.len()
            ));
            chunks.truncate(expected_chunks);
        }

        let virtual_size = if volume.sector_count > 0 {
            volume
                .sector_count
                .checked_mul(volume.sector_size as u64)
                .ok_or_else(|| corrupt("EWF media size overflows".to_string()))?
        } else {
            (chunks.len() as u64)
                .checked_mul(chunk_size as u64)
                .ok_or_else(|| corrupt("EWF media size overflows".to_string()))?
        };
        if virtual_size == 0 {
            return Err(corrupt(
                "EWF image declares a zero-byte media size".to_string(),
            ));
        }

        let physical_size = opened.iter().map(|s| s.file.len()).sum::<u64>();
        let compressed_chunks = chunks.iter().filter(|c| c.compressed).count();

        let mut description = format!(
            "EWF/E01 forensic image ({}) with {} segment(s), {} chunks of {} bytes ({} compressed)",
            media_type_name(volume.media_type),
            opened.len(),
            chunks.len(),
            chunk_size,
            compressed_chunks
        );
        if let Some(md5) = &md5 {
            description.push_str(&format!(", media MD5 {md5}"));
        } else if let Some(sha1) = &sha1 {
            description.push_str(&format!(", media SHA-1 {sha1}"));
        }

        let uuid = volume.guid.map(|guid| format_guid(&guid));
        let info = VirtualDiskInfo {
            format: VirtualDiskFormat::Ewf,
            virtual_size,
            physical_size,
            block_size: chunk_size as u64,
            sector_size: volume.sector_size,
            parent: None,
            children: Vec::new(),
            description,
            uuid,
            is_sparse: false,
            is_compressed: compressed_chunks > 0,
            is_encrypted: false,
        };

        let mut reader = Self {
            segments: opened.into_iter().map(|s| s.file).collect(),
            paths,
            chunks,
            chunk_size,
            virtual_size,
            sector_size: volume.sector_size,
            info,
            warnings,
            fingerprint: String::new(),
            cache: Mutex::new(ChunkCache::new()),
        };
        // The acquisition-time media hash (kept in the description) proves
        // what was acquired, not that the segment bytes on disk are still
        // those bytes. The identity fingerprint is therefore sampled from the
        // decoded media through this reader, like every other virtual format,
        // and read failures fail identity creation instead of degrading it.
        reader.fingerprint = derive_virtual_fingerprint(&reader, "ewf")?;
        Ok(reader)
    }

    /// Paths of every segment file in the set, in order.
    pub fn segment_paths(&self) -> &[PathBuf] {
        &self.paths
    }

    /// MD5 of the acquired media if the image stored one.
    fn decode_chunk(&self, index: usize) -> Result<Arc<Vec<u8>>> {
        if let Ok(mut cache) = self.cache.lock() {
            if let Some(hit) = cache.get(index) {
                return Ok(hit);
            }
        }
        let chunk = self
            .chunks
            .get(index)
            .ok_or_else(|| corrupt(format!("EWF chunk index {index} is out of range")))?;
        let segment = self.segments.get(chunk.segment).ok_or_else(|| {
            corrupt(format!(
                "EWF chunk {index} references missing segment {}",
                chunk.segment
            ))
        })?;
        if chunk.end <= chunk.offset || chunk.end > segment.len() {
            return Err(corrupt(format!(
                "EWF chunk {index} has an invalid range {:#x}..{:#x} (segment is {} bytes)",
                chunk.offset,
                chunk.end,
                segment.len()
            )));
        }
        let raw = segment.read_vec(chunk.offset, chunk.end - chunk.offset)?;
        let data = if chunk.compressed {
            decode_compressed_chunk(&raw, self.chunk_size, index)?
        } else {
            if raw.len() < 4 {
                return Err(corrupt(format!(
                    "EWF chunk {index} is too small to hold its checksum"
                )));
            }
            let payload_len = (raw.len() - 4).min(self.chunk_size);
            let stored = u32_le(&raw, payload_len)
                .ok_or_else(|| corrupt(format!("EWF chunk {index} checksum is truncated")))?;
            let actual = adler32(&raw[..payload_len]);
            if stored != actual {
                return Err(corrupt(format!(
                    "EWF chunk {index} checksum mismatch: stored {stored:#010x}, computed {actual:#010x}"
                )));
            }
            raw[..payload_len].to_vec()
        };
        let data = Arc::new(data);
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(index, data.clone());
        }
        Ok(data)
    }
}

impl ReadOnlySource for EwfReader {
    fn len(&self) -> u64 {
        self.virtual_size
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.virtual_size || buf.is_empty() {
            return Ok(0);
        }
        let wanted = ((self.virtual_size - offset).min(buf.len() as u64)) as usize;
        let mut done = 0usize;
        while done < wanted {
            let absolute = offset + done as u64;
            let index = (absolute / self.chunk_size as u64) as usize;
            let in_chunk = (absolute % self.chunk_size as u64) as usize;
            let chunk = self.decode_chunk(index)?;
            if in_chunk >= chunk.len() {
                // A short final chunk is implicitly padded with zeros up to the
                // declared media size.
                let zeros = (self.chunk_size - in_chunk).min(wanted - done);
                buf[done..done + zeros].fill(0);
                done += zeros;
                continue;
            }
            let available = chunk.len() - in_chunk;
            let take = available.min(wanted - done);
            buf[done..done + take].copy_from_slice(&chunk[in_chunk..in_chunk + take]);
            done += take;
        }
        Ok(done)
    }

    fn identity(&self) -> SourceIdentity {
        // Every segment file contributes its real storage volume: a
        // multi-segment set can span several volumes and output must be
        // rejected on any of them.
        let mut storage_id = None;
        let mut backing_storage_ids = Vec::new();
        for segment in &self.segments {
            if let Some(id) = segment.identity().storage_id {
                if storage_id.is_none() {
                    storage_id = Some(id.clone());
                }
                if !backing_storage_ids.contains(&id) {
                    backing_storage_ids.push(id);
                }
            }
        }
        SourceIdentity {
            kind: SourceKind::Image,
            path: self.paths[0].to_string_lossy().into_owned(),
            device_id: None,
            storage_id,
            backing_storage_ids,
            size: self.virtual_size,
            fingerprint: self.fingerprint.clone(),
        }
    }

    fn description(&self) -> crate::source::SourceDescription {
        crate::source::SourceDescription {
            identity: self.identity(),
            sector_size: self.sector_size,
            read_only: true,
            warnings: self.warnings.clone(),
        }
    }
}

impl VirtualDiskReader for EwfReader {
    fn info(&self) -> &VirtualDiskInfo {
        &self.info
    }

    fn format(&self) -> VirtualDiskFormat {
        VirtualDiskFormat::Ewf
    }
}

fn media_type_name(media_type: u8) -> &'static str {
    match media_type {
        0x00 => "removable media",
        0x01 => "fixed disk",
        0x03 => "optical disc",
        0x0e => "logical evidence",
        0x10 => "physical memory",
        _ => "unknown media",
    }
}

fn format_guid(bytes: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-\
         {:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[3],
        bytes[2],
        bytes[1],
        bytes[0],
        bytes[5],
        bytes[4],
        bytes[7],
        bytes[6],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

/// Candidate paths for every segment after the first, in the extension order
/// defined by the EWF specification: `.E02`..`.E99`, then `.EAA`..`.EZZ`,
/// `.FAA`..`.ZZZ`.
fn segment_paths(first: &Path) -> Result<Vec<PathBuf>> {
    let extension = first
        .extension()
        .and_then(|ext| ext.to_str())
        .ok_or_else(|| Error::invalid("EWF image path has no extension"))?;
    let lower = extension.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    if bytes.len() != 3 {
        return Err(Error::invalid(format!(
            "{extension:?} is not an EWF segment extension"
        )));
    }
    let prefix = match (bytes[0], bytes[1], bytes[2]) {
        (b'e' | b's', d1, d2) if d1.is_ascii_digit() && d2.is_ascii_digit() => {
            extension.as_bytes()[0]
        }
        _ => {
            return Err(Error::invalid(format!(
                "unsupported forensic image extension {extension:?}: only .E01/.S01 segment sets are supported"
            )))
        }
    };
    let number = ((bytes[1] - b'0') as u16) * 10 + (bytes[2] - b'0') as u16;
    if number != 1 {
        return Err(Error::invalid(format!(
            "{} is segment {number}; open the first segment (.{}01) of the set",
            first.display(),
            prefix.to_ascii_uppercase() as char
        )));
    }
    let uppercase = extension
        .chars()
        .next()
        .map(|c| c.is_ascii_uppercase())
        .unwrap_or(false);
    let (alpha_low, alpha_high) = if uppercase {
        (b'A', b'Z')
    } else {
        (b'a', b'z')
    };

    let mut paths = vec![first.to_path_buf()];
    for n in 2..=99u16 {
        if !push_segment(&mut paths, first, format!("{}{:02}", prefix as char, n)) {
            return Ok(paths);
        }
    }
    for c1 in prefix..=alpha_high {
        for c2 in alpha_low..=alpha_high {
            for c3 in alpha_low..=alpha_high {
                let ext = format!("{}{}{}", c1 as char, c2 as char, c3 as char);
                if !push_segment(&mut paths, first, ext) {
                    return Ok(paths);
                }
                if paths.len() >= MAX_SEGMENTS {
                    return Ok(paths);
                }
            }
        }
    }
    Ok(paths)
}

fn push_segment(paths: &mut Vec<PathBuf>, first: &Path, ext: String) -> bool {
    let candidate = first.with_extension(ext);
    if candidate.is_file() {
        paths.push(candidate);
        true
    } else {
        false
    }
}

fn open_segment(path: &Path, expected_number: u16) -> Result<OpenedSegment> {
    let file = FileSource::open(path)?;
    let mut warnings = Vec::new();
    if file.len() < FILE_HEADER_SIZE {
        return Err(Error::invalid(format!(
            "{} is too small to be an EWF segment",
            path.display()
        )));
    }
    let mut header = [0u8; FILE_HEADER_SIZE as usize];
    file.read_exact_at(0, &mut header)?;
    if &header[0..4] == EWF2_SIGNATURE_PREFIX {
        return Err(Error::Unsupported(format!(
            "{} is an Ex01/EWF2 image; Relift currently reads E01/EWF1 segment sets only. \
             Convert it first with `ewfexport -f raw` and scan the raw image.",
            path.display()
        )));
    }
    if header[0..8] == LVF_SIGNATURE[..] {
        return Err(Error::Unsupported(format!(
            "{} is an L01 logical evidence file, which stores files rather than raw sectors; \
             export the files with `ewfexport` instead of scanning it as a disk image.",
            path.display()
        )));
    }
    if header[0..8] != EWF_SIGNATURE[..] {
        return Err(Error::invalid(format!(
            "{} does not start with the EWF signature (found {})",
            path.display(),
            hex(&header[0..8])
        )));
    }
    let segment_number = u16_le(&header, 9).unwrap_or(0);
    if segment_number != expected_number {
        return Err(Error::invalid(format!(
            "{} contains EWF segment number {segment_number}, expected {expected_number}; \
             the segment set is out of order or mixed with another acquisition",
            path.display()
        )));
    }

    let sections = walk_sections(&file, path, &mut warnings)?;
    let mut chunks: Vec<(u64, u64, bool)> = Vec::new();
    let mut volume = None;
    let mut md5 = None;
    let mut sha1 = None;

    for section in &sections {
        match section.kind.as_str() {
            "volume" => match parse_volume(&file, section) {
                Ok(parsed) => volume = Some(parsed),
                Err(error) => warnings.push(format!(
                    "ignoring unreadable volume section at {:#x}: {error}",
                    section.offset
                )),
            },
            "table" => match parse_table(&file, section) {
                Ok(mut parsed) => chunks.append(&mut parsed),
                Err(error) => warnings.push(format!(
                    "ignoring unreadable table section at {:#x}: {error}",
                    section.offset
                )),
            },
            "digest" | "hash" => {
                if let Ok(data) = file.read_vec(section.data_start(), section.data_len()) {
                    if section.kind == "digest" && data.len() >= 36 {
                        let digest = hex(&data[0..16]);
                        if digest != "0".repeat(32) && md5.is_none() {
                            md5 = Some(digest);
                        }
                        let digest = hex(&data[16..36]);
                        if digest != "0".repeat(40) && sha1.is_none() {
                            sha1 = Some(digest);
                        }
                    } else if section.kind == "hash" && data.len() >= 16 {
                        let digest = hex(&data[0..16]);
                        if digest != "0".repeat(32) && md5.is_none() {
                            md5 = Some(digest);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(OpenedSegment {
        file,
        chunks,
        volume,
        md5,
        sha1,
        warnings,
    })
}

fn walk_sections(
    file: &FileSource,
    path: &Path,
    warnings: &mut Vec<String>,
) -> Result<Vec<Section>> {
    let len = file.len();
    let mut sections = Vec::new();
    let mut offset = FILE_HEADER_SIZE;
    for _ in 0..MAX_SECTIONS {
        if offset.saturating_add(SECTION_DESCRIPTOR_SIZE) > len {
            if !sections.is_empty() {
                warnings.push(format!(
                    "section walk stopped at {offset:#x}, before the end of the segment"
                ));
            }
            break;
        }
        let descriptor = file.read_vec(offset, SECTION_DESCRIPTOR_SIZE)?;
        let type_bytes = &descriptor[0..16];
        let type_len = type_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(type_bytes.len());
        let kind = String::from_utf8_lossy(&type_bytes[..type_len]).to_string();
        let next = u64_le(&descriptor, 16).unwrap_or(0);
        let size = u64_le(&descriptor, 24).unwrap_or(0);
        let stored = u32_le(&descriptor, 72).unwrap_or(0);
        if stored != adler32(&descriptor[0..72]) {
            warnings.push(format!(
                "section descriptor checksum mismatch at {offset:#x} ({kind})"
            ));
        }
        if kind.is_empty() || !kind.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
            return Err(corrupt(format!(
                "{} has an invalid section type at {offset:#x}",
                path.display()
            )));
        }
        let section = Section {
            kind: kind.clone(),
            offset,
            next,
            size,
        };
        if section.data_start() > len {
            return Err(corrupt(format!(
                "EWF section {kind} at {offset:#x} extends past the end of {}",
                path.display()
            )));
        }
        sections.push(section);
        if kind == "done" {
            break;
        }
        if next <= offset || next > len {
            warnings.push(format!(
                "section {kind} at {offset:#x} has an invalid next-section offset {next:#x}; \
                 stopping the section walk"
            ));
            break;
        }
        offset = next;
    }
    Ok(sections)
}

fn parse_volume(file: &FileSource, section: &Section) -> Result<VolumeInfo> {
    let data = file.read_vec(section.data_start(), section.data_len())?;
    if data.len() < 24 {
        return Err(corrupt("volume section is too small".to_string()));
    }
    let stored = u32_le(&data, data.len() - 4)
        .ok_or_else(|| corrupt("volume section checksum is truncated".to_string()))?;
    let computed = adler32(&data[..data.len() - 4]);
    if stored != computed {
        return Err(corrupt(format!(
            "volume section checksum mismatch: stored {stored:#010x}, computed {computed:#010x}"
        )));
    }
    let media_type = data[0];
    let chunk_count = u32_le(&data, 4).unwrap_or(0);
    let sectors_per_chunk = u32_le(&data, 8).unwrap_or(0);
    let sector_size = u32_le(&data, 12).unwrap_or(0);
    let sector_count = if data.len() >= 1052 {
        u64_le(&data, 16).unwrap_or(0)
    } else {
        u32_le(&data, 16).unwrap_or(0) as u64
    };
    let guid = if data.len() >= 1052 {
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&data[64..80]);
        if guid.iter().all(|&b| b == 0) {
            None
        } else {
            Some(guid)
        }
    } else {
        None
    };
    Ok(VolumeInfo {
        sector_size,
        sectors_per_chunk,
        sector_count,
        chunk_count,
        media_type,
        guid,
    })
}

fn parse_table(file: &FileSource, section: &Section) -> Result<Vec<(u64, u64, bool)>> {
    let len = file.len();
    let data_start = section.data_start();
    if data_start + 24 > len {
        return Err(corrupt("table header is truncated".to_string()));
    }
    let header = file.read_vec(data_start, 24)?;
    let count = u32_le(&header, 0).unwrap_or(0) as usize;
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > MAX_TABLE_ENTRIES {
        return Err(corrupt(format!(
            "table section declares {count} entries, above the {MAX_TABLE_ENTRIES} entry limit"
        )));
    }
    let header_sum = u32_le(&header, 20).unwrap_or(0);
    if header_sum != adler32(&header[..20]) {
        return Err(corrupt("table header checksum mismatch".to_string()));
    }
    // EnCase 6 and later store a 64-bit base offset at offset 8 of the table
    // header. Older writers leave that field zero, so absolute offsets work for
    // every variant.
    let base = u64_le(&header, 8).unwrap_or(0);
    let entries_len = (count as u64)
        .checked_mul(4)
        .ok_or_else(|| corrupt("table entry array overflows".to_string()))?;
    let entries = file.read_vec(data_start + 24, entries_len)?;
    if entries.len() != entries_len as usize {
        return Err(corrupt("table entry array is truncated".to_string()));
    }
    if let Some(footer_off) = data_start.checked_add(24 + entries_len) {
        if footer_off + 4 <= len {
            let footer = file.read_vec(footer_off, 4)?;
            let stored = u32_le(&footer, 0).unwrap_or(0);
            if stored != adler32(&entries) {
                return Err(corrupt("table footer checksum mismatch".to_string()));
            }
        }
    }

    // EnCase 1 stores chunks inside the table section itself; later writers put
    // them in the preceding sectors section. Deciding by the first offset keeps
    // both layouts readable.
    let first_offset = base
        .checked_add((u32_le(&entries, 0).unwrap_or(0) & 0x7FFF_FFFF) as u64)
        .ok_or_else(|| corrupt("table entry offset overflows".to_string()))?;
    let chunks_inside_table = first_offset >= data_start + 24 + entries_len + 4;
    let end_boundary = if chunks_inside_table {
        section.next.min(len).max(first_offset)
    } else {
        section.offset
    };

    let mut chunks = Vec::with_capacity(count);
    for index in 0..count {
        let entry = u32_le(&entries, index * 4)
            .ok_or_else(|| corrupt("table entry is truncated".to_string()))?;
        let compressed = entry & 0x8000_0000 != 0;
        let offset = base
            .checked_add((entry & 0x7FFF_FFFF) as u64)
            .ok_or_else(|| corrupt("table entry offset overflows".to_string()))?;
        if offset >= len {
            return Err(corrupt(format!(
                "table entry {index} points outside the segment ({offset:#x} >= {len:#x})"
            )));
        }
        let end = if index + 1 < count {
            let next_entry = u32_le(&entries, (index + 1) * 4)
                .ok_or_else(|| corrupt("table entry is truncated".to_string()))?;
            let next_offset = base
                .checked_add((next_entry & 0x7FFF_FFFF) as u64)
                .ok_or_else(|| corrupt("table entry offset overflows".to_string()))?;
            if next_offset > offset {
                next_offset.min(len)
            } else {
                end_boundary
            }
        } else {
            end_boundary
        };
        if end <= offset {
            return Err(corrupt(format!(
                "table entry {index} has an empty or inverted chunk range ({offset:#x}..{end:#x})"
            )));
        }
        chunks.push((offset, end, compressed));
    }
    Ok(chunks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;

    use flate2::write::ZlibEncoder;
    use flate2::Compression;

    const CHUNK: usize = 32 * 1024;

    fn descriptor(kind: &str, next: u64, size: u64) -> Vec<u8> {
        let mut out = vec![0u8; 76];
        let bytes = kind.as_bytes();
        out[..bytes.len()].copy_from_slice(bytes);
        out[16..24].copy_from_slice(&next.to_le_bytes());
        out[24..32].copy_from_slice(&size.to_le_bytes());
        let checksum = adler32(&out[..72]);
        out[72..76].copy_from_slice(&checksum.to_le_bytes());
        out
    }

    struct SegmentBuilder {
        buf: Vec<u8>,
        pending: Option<(String, u64)>,
    }

    impl SegmentBuilder {
        fn new(segment: u16) -> Self {
            let mut buf = Vec::new();
            buf.extend_from_slice(EWF_SIGNATURE);
            buf.push(1);
            buf.extend_from_slice(&segment.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            Self { buf, pending: None }
        }

        fn begin(&mut self, kind: &str) -> u64 {
            assert!(self.pending.is_none());
            let at = self.buf.len() as u64;
            self.buf.extend_from_slice(&[0u8; 76]);
            self.pending = Some((kind.to_string(), at));
            at + 76
        }

        fn end(&mut self) -> u64 {
            let (kind, at) = self.pending.take().expect("no open section");
            let total = self.buf.len() as u64 - at;
            let desc = descriptor(&kind, at + total, total);
            self.buf[at as usize..at as usize + 76].copy_from_slice(&desc);
            at
        }

        fn end_with_self_next(&mut self) -> u64 {
            let (kind, at) = self.pending.take().expect("no open section");
            let total = self.buf.len() as u64 - at;
            let desc = descriptor(&kind, at, total);
            self.buf[at as usize..at as usize + 76].copy_from_slice(&desc);
            at
        }

        fn section(&mut self, kind: &str, data: &[u8]) {
            self.begin(kind);
            self.buf.extend_from_slice(data);
            self.end();
        }
    }

    fn volume_data(total_chunks: u32, sectors_per_chunk: u32, sector_count: u64) -> Vec<u8> {
        let mut data = vec![0u8; 1052];
        data[0] = 1;
        data[4..8].copy_from_slice(&total_chunks.to_le_bytes());
        data[8..12].copy_from_slice(&sectors_per_chunk.to_le_bytes());
        data[12..16].copy_from_slice(&512u32.to_le_bytes());
        data[16..24].copy_from_slice(&sector_count.to_le_bytes());
        for (index, byte) in data[64..80].iter_mut().enumerate() {
            *byte = (index as u8).wrapping_mul(7).wrapping_add(3);
        }
        let checksum = adler32(&data[..1048]);
        data[1048..1052].copy_from_slice(&checksum.to_le_bytes());
        data
    }

    fn table_data(entries: &[u32]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        data.extend_from_slice(&[0u8; 16]);
        let checksum = adler32(&data[..20]);
        data.extend_from_slice(&checksum.to_le_bytes());
        let mut raw_entries = Vec::with_capacity(entries.len() * 4);
        for entry in entries {
            raw_entries.extend_from_slice(&entry.to_le_bytes());
        }
        let footer = adler32(&raw_entries);
        data.extend_from_slice(&raw_entries);
        data.extend_from_slice(&footer.to_le_bytes());
        data
    }

    fn compress_chunk(chunk: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(chunk).unwrap();
        encoder.finish().unwrap()
    }

    fn build_segments(media: &[u8], chunks_per_segment: usize, compress: bool) -> Vec<Vec<u8>> {
        assert!(
            media.len() % CHUNK == 0,
            "test media must fill whole chunks"
        );
        let chunk_count = media.len() / CHUNK;
        let chunks_per_segment = chunks_per_segment.max(1);
        let segments = chunk_count.div_ceil(chunks_per_segment);
        let sector_count = (media.len() / 512) as u64;

        let mut out = Vec::new();
        for segment in 0..segments {
            let first = segment * chunks_per_segment;
            let last = ((segment + 1) * chunks_per_segment).min(chunk_count);
            let mut builder = SegmentBuilder::new((segment + 1) as u16);
            builder.section("header", &[0u8; 3]);
            builder.section("header2", b"compressed-header-placeholder");
            builder.section("header2", b"compressed-header-placeholder");
            if segment == 0 {
                let data = volume_data(chunk_count as u32, (CHUNK / 512) as u32, sector_count);
                builder.section("volume", &data);
            }

            let sectors_start = builder.begin("sectors");
            let mut offsets = Vec::new();
            let mut compressed_flags = Vec::new();
            for index in first..last {
                let raw = &media[index * CHUNK..(index + 1) * CHUNK];
                let offset = (builder.buf.len() as u64 - sectors_start) as u32;
                let was_compressed = if compress {
                    let mut payload = compress_chunk(raw);
                    if payload.len() < raw.len() {
                        offsets.push(offset);
                        compressed_flags.push(true);
                        builder.buf.append(&mut payload);
                        continue;
                    }
                    false
                } else {
                    false
                };
                let _ = was_compressed;
                offsets.push(offset);
                compressed_flags.push(false);
                builder.buf.extend_from_slice(raw);
                let checksum = adler32(raw);
                builder.buf.extend_from_slice(&checksum.to_le_bytes());
            }
            builder.end();
            // Chunk offsets in the table are relative to the start of the file.
            let absolute: Vec<u32> = offsets
                .iter()
                .zip(compressed_flags.iter())
                .map(|(offset, compressed)| {
                    (sectors_start as u32 + *offset) | if *compressed { 0x8000_0000 } else { 0 }
                })
                .collect();
            let table = table_data(&absolute);
            builder.section("table", &table);
            builder.section("table2", &table);
            if segment + 1 == segments {
                builder.section("hash", &{
                    let mut data = vec![0u8; 36];
                    data[0..16].copy_from_slice(&[0xAB; 16]);
                    let checksum = adler32(&data[..32]);
                    data[32..36].copy_from_slice(&checksum.to_le_bytes());
                    data
                });
                builder.begin("done");
                builder.end_with_self_next();
            } else {
                builder.section("next", &[]);
            }
            out.push(builder.buf);
        }
        out
    }

    fn write_segments(dir: &Path, segments: &[Vec<u8>]) -> PathBuf {
        let mut first = None;
        for (index, bytes) in segments.iter().enumerate() {
            let ext = format!("E{:02}", index + 1);
            let path = dir.join(format!("evidence.{ext}"));
            fs::write(&path, bytes).unwrap();
            if first.is_none() {
                first = Some(path);
            }
        }
        first.unwrap()
    }

    fn test_media(len: usize) -> Vec<u8> {
        let mut media = vec![0u8; len];
        for (index, byte) in media.iter_mut().enumerate() {
            *byte = ((index * 31 + index / 251) % 256) as u8;
        }
        media
    }

    #[test]
    fn reads_compressed_single_segment() {
        let dir = tempfile::tempdir().unwrap();
        let media = test_media(3 * CHUNK);
        let segments = build_segments(&media, 8, true);
        let path = write_segments(dir.path(), &segments);
        let reader = EwfReader::open(&path).unwrap();
        assert_eq!(reader.len(), media.len() as u64);
        assert_eq!(reader.info().format, VirtualDiskFormat::Ewf);
        let mut read = vec![0u8; media.len()];
        let mut done = 0;
        while done < read.len() {
            let n = reader.read_at(done as u64, &mut read[done..]).unwrap();
            assert!(n > 0);
            done += n;
        }
        assert_eq!(read, media);
    }

    #[test]
    fn rejects_compressed_chunk_with_invalid_zlib_adler32() {
        let dir = tempfile::tempdir().unwrap();
        let media = vec![0xA5; CHUNK];
        let mut segments = build_segments(&media, 8, true);
        let encoded = compress_chunk(&media);
        let chunk_at = segments[0]
            .windows(encoded.len())
            .position(|window| window == encoded.as_slice())
            .expect("compressed chunk in segment");
        let checksum_at = chunk_at + encoded.len() - 4;
        let stored = u32::from_be_bytes(
            segments[0][checksum_at..checksum_at + 4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(stored, adler32(&media));
        segments[0][checksum_at..checksum_at + 4].copy_from_slice(&(stored ^ 1).to_be_bytes());

        let path = write_segments(dir.path(), &segments);
        let error = EwfReader::open(&path).unwrap_err();
        assert!(error.to_string().contains("Adler-32"), "{error}");
    }

    #[test]
    fn rejects_compressed_chunk_with_truncated_zlib_adler32() {
        let media = vec![0x5A; 4096];
        let mut encoded = compress_chunk(&media);
        encoded.truncate(encoded.len() - 2);
        let error = decode_compressed_chunk(&encoded, media.len(), 0).unwrap_err();
        assert!(error.to_string().contains("Adler-32"), "{error}");
    }

    #[test]
    fn reads_multi_segment_uncompressed() {
        let dir = tempfile::tempdir().unwrap();
        let media = test_media(7 * CHUNK);
        let segments = build_segments(&media, 2, false);
        assert_eq!(segments.len(), 4);
        let path = write_segments(dir.path(), &segments);
        let reader = EwfReader::open(&path).unwrap();
        assert_eq!(reader.segment_paths().len(), 4);
        assert_eq!(reader.len(), media.len() as u64);

        // Read across segment and chunk boundaries in odd-sized pieces.
        let mut read = vec![0u8; media.len()];
        let mut done = 0usize;
        let mut step = 4_093usize;
        while done < read.len() {
            let end = (done + step).min(read.len());
            let n = reader.read_at(done as u64, &mut read[done..end]).unwrap();
            assert_eq!(n, end - done);
            done = end;
            step = (step * 7 + 11) % 60_000 + 1;
        }
        assert_eq!(read, media);
    }

    #[test]
    fn identity_fingerprint_tracks_decoded_media_not_the_stored_hash() {
        let dir = tempfile::tempdir().unwrap();
        let media = test_media(3 * CHUNK);
        let segments = build_segments(&media, 2, false);
        let path = write_segments(dir.path(), &segments);
        let reader = EwfReader::open(&path).unwrap();
        let first = reader.identity();

        // All segment files live on the temp volume here, so the backing list
        // is the deduplicated set of real segment volume IDs.
        assert!(!first.backing_storage_ids.is_empty());
        assert!(first
            .backing_storage_ids
            .contains(&first.storage_id.clone().unwrap()));

        // Overwrite the same segment paths with different decoded content and
        // identical sizes. The stored media hash section is unchanged (the
        // builder writes a constant), so an identity based on that hash would
        // not notice; the content-derived fingerprint must change.
        let mut media2 = media.clone();
        media2[100] ^= 0xFF;
        media2[CHUNK + 7] ^= 0xFF;
        let segments2 = build_segments(&media2, 2, false);
        assert_eq!(segments2.len(), segments.len());
        let path2 = write_segments(dir.path(), &segments2);
        let reader2 = EwfReader::open(&path2).unwrap();
        let second = reader2.identity();

        assert_eq!(first.size, second.size);
        assert_ne!(first.fingerprint, second.fingerprint);
        assert!(matches!(
            crate::source::ensure_same_source(&first, &second),
            Err(crate::error::Error::SourceMismatch(_))
        ));
    }

    #[test]
    fn rejects_ewf2_segments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("evidence.E01");
        let mut bytes = b"EVF2\r\n\x81\x00".to_vec();
        bytes.resize(128, 0);
        fs::write(&path, bytes).unwrap();
        let error = EwfReader::open(&path).unwrap_err();
        assert!(error.to_string().contains("Ex01/EWF2"), "{error}");
    }

    #[test]
    fn segment_discovery_preserves_numbered_extension_case() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("evidence.E01");
        let second = dir.path().join("evidence.E02");
        fs::write(&first, []).unwrap();
        fs::write(&second, []).unwrap();
        let paths = segment_paths(&first).unwrap();
        assert_eq!(paths, vec![first, second]);
    }

    #[test]
    fn rejects_incomplete_segment_set() {
        let dir = tempfile::tempdir().unwrap();
        let media = test_media(4 * CHUNK);
        let segments = build_segments(&media, 1, true);
        assert_eq!(segments.len(), 4);
        // Keep the first two segments; the volume section still declares four.
        let path = write_segments(dir.path(), &segments[..2]);
        let error = EwfReader::open(&path).unwrap_err();
        assert!(error.to_string().contains("incomplete"), "{error}");
    }

    #[test]
    fn adler_matches_known_value() {
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn scans_e01_wrapped_fat32_image() {
        let dir = tempfile::tempdir().unwrap();
        let fixture = relift_testkit::fat32_image();
        let image = fixture.image();
        let padded = image.len().div_ceil(CHUNK) * CHUNK;
        let mut media = vec![0u8; padded];
        media[..image.len()].copy_from_slice(image);
        let segments = build_segments(&media, 64, true);
        let path = write_segments(dir.path(), &segments);
        let reader = EwfReader::open(&path).unwrap();
        assert_eq!(reader.len(), padded as u64);

        let source = crate::source::SyntheticVolumeSource::new(
            crate::virtual_disk::VirtualDiskSource::new(Box::new(reader)),
        );
        let session = dir.path().join("session");
        let request = crate::scan::ScanRequest::new(&session);
        let header = crate::scan::run_scan(&source, &request, &mut |_| {}).unwrap();
        assert_eq!(header.status, crate::session::SessionStatus::Complete);

        let candidates = crate::session::load_candidates(&session).unwrap();
        let deleted = fixture.deleted_name.to_ascii_lowercase();
        assert!(
            candidates.iter().any(|candidate| {
                candidate.name.to_ascii_lowercase() == deleted
                    || candidate.path.to_ascii_lowercase().ends_with(&deleted)
            }),
            "deleted file {:?} was not found through the E01 reader; names: {:?}",
            fixture.deleted_name,
            candidates
                .iter()
                .map(|candidate| candidate.name.as_str())
                .collect::<Vec<_>>()
        );
    }
}
