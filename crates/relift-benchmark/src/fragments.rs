//! Independent fragmented-file corpus and exact-byte scoring.
//!
//! These byte-built cases are inspired by public carving-test methodology but
//! are not NIST fixtures and do not claim to reproduce any vendor's results.
//! Ground truth records original bytes, hashes, and physical extents. Partial
//! output never receives exact-recovery credit.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use relift_core::candidate::Candidate;
use relift_core::carve::{scan_volume, CarveOptions};
use relift_core::content::read_candidate_range;
use relift_core::fragmented_carve::FragmentedCarver;
use relift_core::fs::{VecSink, VolumeRef};
use relift_core::hash::hash_bytes;
use relift_core::source::{BufferSource, ReadOnlySource};
use serde::{Deserialize, Serialize};

use crate::report::write_atomic;

const CORPUS_SCHEMA: u32 = 1;
const MAX_CANDIDATE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FragmentLayout {
    Contiguous,
    NonAligned,
    SequentialFragments,
    BraidedFragments,
    MissingFragment,
    DuplicateDecoy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExpectedExtent {
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone)]
pub struct ExpectedFile {
    pub name: String,
    pub format: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub extents: Vec<ExpectedExtent>,
}

#[derive(Debug, Clone)]
pub struct FragmentCase {
    pub id: String,
    pub format: String,
    pub layout: FragmentLayout,
    pub image: Vec<u8>,
    pub expected: Vec<ExpectedFile>,
    pub free_ranges: Vec<(u64, u64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExpectedFileManifest {
    pub name: String,
    pub format: String,
    pub size: u64,
    pub sha256: String,
    pub extents: Vec<ExpectedExtent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FragmentCaseManifest {
    pub id: String,
    pub format: String,
    pub layout: FragmentLayout,
    pub image_file: String,
    pub image_sha256: String,
    pub image_size: u64,
    pub expected: Vec<ExpectedFileManifest>,
    pub free_ranges: Vec<ExpectedExtent>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FragmentScore {
    pub expected_files: usize,
    pub candidates: usize,
    pub exact_matches: usize,
    pub partial_matches: usize,
    pub unusable_matches: usize,
    pub missed_files: usize,
    pub duplicate_matches: usize,
    pub unexpected_outputs: usize,
}

impl FragmentScore {
    fn add(&mut self, other: &Self) {
        self.expected_files += other.expected_files;
        self.candidates += other.candidates;
        self.exact_matches += other.exact_matches;
        self.partial_matches += other.partial_matches;
        self.unusable_matches += other.unusable_matches;
        self.missed_files += other.missed_files;
        self.duplicate_matches += other.duplicate_matches;
        self.unexpected_outputs += other.unexpected_outputs;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FragmentOutput {
    pub sha256: String,
    pub size: u64,
    pub locatable: bool,
    /// Source-backed byte runs that produced this output. Zero/sparse logical
    /// segments carry no physical location and are omitted.
    pub source_segments: Vec<ExpectedExtent>,
    /// `exact`, `partial`, `duplicate`, `unexpected`, or `unusable`.
    pub classification: String,
    /// Original file credited by an exact, partial, or duplicate match.
    pub expected_file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FragmentCaseReport {
    pub id: String,
    pub format: String,
    pub layout: FragmentLayout,
    pub image_sha256: String,
    pub score: FragmentScore,
    pub outputs: Vec<FragmentOutput>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FragmentBenchmarkReport {
    pub schema: u32,
    pub generated_at: String,
    pub relift_version: String,
    pub methodology: String,
    pub cases: Vec<FragmentCaseReport>,
    pub totals: FragmentScore,
    pub notes: Vec<String>,
}

impl ExpectedFile {
    fn new(name: &str, format: &str, bytes: Vec<u8>, extents: Vec<ExpectedExtent>) -> Self {
        let sha256 = hash_bytes(&bytes);
        Self {
            name: name.to_string(),
            format: format.to_string(),
            bytes,
            sha256,
            extents,
        }
    }

    fn manifest(&self) -> ExpectedFileManifest {
        ExpectedFileManifest {
            name: self.name.clone(),
            format: self.format.clone(),
            size: self.bytes.len() as u64,
            sha256: self.sha256.clone(),
            extents: self.extents.clone(),
        }
    }
}

impl FragmentCase {
    pub fn manifest(&self) -> FragmentCaseManifest {
        FragmentCaseManifest {
            id: self.id.clone(),
            format: self.format.clone(),
            layout: self.layout,
            image_file: format!("{}.img", self.id),
            image_sha256: hash_bytes(&self.image),
            image_size: self.image.len() as u64,
            expected: self.expected.iter().map(ExpectedFile::manifest).collect(),
            free_ranges: self
                .free_ranges
                .iter()
                .map(|&(offset, end)| ExpectedExtent {
                    offset,
                    length: end - offset,
                })
                .collect(),
        }
    }
}

fn png_chunk(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = (payload.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    let mut checked = kind.to_vec();
    checked.extend_from_slice(payload);
    out.extend_from_slice(&crc32(&checked).to_be_bytes());
    out
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in bytes {
        crc ^= *byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn adler32(bytes: &[u8]) -> u32 {
    let mut a = 1u32;
    let mut b = 0u32;
    for byte in bytes {
        a = (a + *byte as u32) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

/// A non-interlaced 32x32 RGBA image with a real zlib stream, Adler checksum,
/// and chunk CRCs. The result is comfortably larger than the default 512-byte
/// carving floor so it exercises the same path as an ordinary user file.
pub fn png_pixel() -> Vec<u8> {
    const WIDTH: u32 = 32;
    const HEIGHT: u32 = 32;
    let mut raw = Vec::with_capacity(((WIDTH * 4 + 1) * HEIGHT) as usize);
    for y in 0..HEIGHT {
        raw.push(0); // filter: None
        for x in 0..WIDTH {
            raw.extend_from_slice(&[(x * 8) as u8, (y * 8) as u8, 0x80, 0xFF]);
        }
    }
    let mut zlib = vec![0x78, 0x01, 0x01]; // zlib header, final stored block
    zlib.extend_from_slice(&(raw.len() as u16).to_le_bytes());
    zlib.extend_from_slice(&(!(raw.len() as u16)).to_le_bytes());
    zlib.extend_from_slice(&raw);
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&WIDTH.to_be_bytes());
    ihdr.extend_from_slice(&HEIGHT.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // depth, RGBA, deflate, adaptive, non-interlaced
    png.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
    png.extend_from_slice(&png_chunk(b"IDAT", &zlib));
    png.extend_from_slice(&png_chunk(b"IEND", &[]));
    png
}

/// A one-entry stored ZIP archive with real CRC-32 and EOCD/central-directory
/// offsets, comfortably larger than the default 512-byte carving floor.
pub fn zip_document() -> Vec<u8> {
    let name = b"notes.txt";
    let data: Vec<u8> = (0..1500).map(|i| ((i * 13 + 7) % 251) as u8).collect();
    let crc = crc32(&data);
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(name);
    out.extend_from_slice(&data);
    let cd_start = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&20u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0u16.to_le_bytes()); // flags
    out.extend_from_slice(&0u16.to_le_bytes()); // method
    out.extend_from_slice(&0u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0u16.to_le_bytes()); // disk start
    out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
    out.extend_from_slice(name);
    let cd_size = (out.len() as u32) - cd_start;
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes()); // this disk
    out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    out.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
    out.extend_from_slice(&1u16.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_start.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

fn ogg_crc(bytes: &[u8]) -> u32 {
    const POLY: u32 = 0x04C1_1DB7;
    let mut crc = 0u32;
    for byte in bytes {
        crc ^= (*byte as u32) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ POLY
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn ogg_page(serial: u32, seq: u32, htype: u8, body: &[u8]) -> Vec<u8> {
    let mut lacing = Vec::new();
    let mut remaining = body.len();
    loop {
        if remaining >= 255 {
            lacing.push(255u8);
            remaining -= 255;
        } else {
            lacing.push(remaining as u8);
            break;
        }
    }
    let mut out = b"OggS".to_vec();
    out.push(0);
    out.push(htype);
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&serial.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(lacing.len() as u8);
    out.extend_from_slice(&lacing);
    out.extend_from_slice(body);
    let crc = ogg_crc(&out);
    out[22..26].copy_from_slice(&crc.to_le_bytes());
    out
}

/// A four-page Ogg stream with CRC-32 per page, one serial number, consecutive
/// page sequence numbers, BOS on the first page, and EOS on the last page.
/// Comfortably larger than the default 512-byte carving floor.
pub fn ogg_document() -> Vec<u8> {
    let serial = 0x5245_4C49;
    let bodies: Vec<Vec<u8>> = (0..4)
        .map(|page| {
            (0..(420 + page * 137))
                .map(|index| ((index * 17 + page * 53) % 251) as u8)
                .collect()
        })
        .collect();
    let mut out = Vec::new();
    for (index, body) in bodies.iter().enumerate() {
        let mut htype = 0u8;
        if index == 0 {
            htype |= 0x02;
        }
        if index + 1 == bodies.len() {
            htype |= 0x04;
        }
        out.extend_from_slice(&ogg_page(serial, index as u32, htype, body));
    }
    out
}

/// Build a structurally valid classic-xref PDF: four indirect objects, a
/// deterministic content stream of `content_len` bytes, an exact xref table,
/// trailer `/Size`, and a `startxref`/`%%EOF` tail. `seed` changes the content
/// bytes so two same-length documents are not byte-identical.
fn pdf_document_variant(seed: u16, content_len: usize) -> Vec<u8> {
    let mut out = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = vec![0usize];
    offsets.push(out.len());
    out.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    offsets.push(out.len());
    out.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
    offsets.push(out.len());
    out.extend_from_slice(
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>\nendobj\n",
    );
    offsets.push(out.len());
    let content: Vec<u8> = (0..content_len)
        .map(|index| {
            let value = (index as u16).wrapping_mul(17).wrapping_add(seed * 13);
            b'A' + (value % 26) as u8
        })
        .collect();
    out.extend_from_slice(format!("4 0 obj\n<< /Length {} >>\nstream\n", content.len()).as_bytes());
    out.extend_from_slice(&content);
    out.extend_from_slice(b"\nendstream\nendobj\n");
    let xref_at = out.len();
    out.extend_from_slice(b"xref\n0 5\n");
    out.extend_from_slice(b"0000000000 65535 f \n");
    for offset in &offsets[1..] {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(b"trailer\n<< /Size 5 /Root 1 0 R >>\n");
    out.extend_from_slice(format!("startxref\n{xref_at}\n%%EOF\n").as_bytes());
    out
}

/// A classic-xref PDF with a deterministic content stream, comfortably larger
/// than the default 512-byte carving floor.
pub fn pdf_document() -> Vec<u8> {
    pdf_document_variant(1, 1400)
}

/// Byte range of the content stream between `stream\n` and `\nendstream`.
fn pdf_content_span(document: &[u8]) -> (usize, usize) {
    let marker = b"stream\n";
    let start = document
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("pdf fixture must contain a stream")
        + marker.len();
    let end = document[start..]
        .windows(10)
        .position(|w| w == b"\nendstream")
        .expect("pdf fixture must terminate its stream")
        + start;
    (start, end)
}

/// A classic-xref PDF with a second incremental revision (`/Prev` chain): a
/// new object plus a second xref/trailer and `startxref`/`%%EOF`. The final
/// `%%EOF` is the revision the validator must retain.
pub fn pdf_incremental_document() -> Vec<u8> {
    let mut out = pdf_document_variant(9, 1200);
    let base_xref = out
        .windows(9)
        .position(|w| w == b"startxref")
        .map(|pos| {
            let mut cursor = pos + 9;
            while out[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            let start = cursor;
            while out[cursor].is_ascii_digit() {
                cursor += 1;
            }
            std::str::from_utf8(&out[start..cursor])
                .unwrap()
                .parse::<usize>()
                .unwrap()
        })
        .unwrap();
    let obj5 = out.len();
    out.extend_from_slice(b"5 0 obj\n<< /Type /Metadata /Subtype /XML >>\nendobj\n");
    let xref2 = out.len();
    out.extend_from_slice(b"xref\n0 1\n0000000000 65535 f \n5 1\n");
    out.extend_from_slice(format!("{obj5:010} 00000 n \n").as_bytes());
    out.extend_from_slice(
        format!("trailer\n<< /Size 6 /Root 1 0 R /Prev {base_xref} >>\n").as_bytes(),
    );
    out.extend_from_slice(format!("startxref\n{xref2}\n%%EOF\n").as_bytes());
    out
}

/// Lay out `original` as several fragments separated by gaps. Returns the
/// image, each fragment's free range, and its ground-truth extent.
fn fragmented_image_multi(
    original: &[u8],
    splits: &[usize],
    gap: usize,
) -> (Vec<u8>, Vec<(u64, u64)>, Vec<ExpectedExtent>) {
    let mut image = vec![0xCC; 4096];
    let mut ranges = Vec::new();
    let mut extents = Vec::new();
    let mut cursor = 0usize;
    let mut boundaries: Vec<usize> = splits.to_vec();
    boundaries.push(original.len());
    for (index, end) in boundaries.iter().enumerate() {
        let piece = &original[cursor..*end];
        let start = image.len();
        image.extend_from_slice(piece);
        let stop = image.len();
        ranges.push((start as u64, stop as u64));
        extents.push(extent(start, piece.len()));
        cursor = *end;
        if index + 1 < boundaries.len() {
            image.resize(stop + gap, 0x33);
        }
    }
    (image, ranges, extents)
}

fn pdf_two_fragment_case() -> FragmentCase {
    let original = pdf_document();
    let (start, end) = pdf_content_span(&original);
    let (image, ranges, extents) = fragmented_image_multi(&original, &[(start + end) / 2], 509);
    FragmentCase {
        id: "pdf-sequential-two-fragments".into(),
        format: "pdf".into(),
        layout: FragmentLayout::SequentialFragments,
        image,
        expected: vec![ExpectedFile::new("original.pdf", "pdf", original, extents)],
        free_ranges: ranges,
    }
}

fn mp4_box32(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = ((payload.len() + 8) as u32).to_be_bytes().to_vec();
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    out
}

/// An ISO-BMFF document with a real sample table (uniform `stsz` + single-chunk
/// `stco`) and a deterministic media payload. `camera` lays out
/// `ftyp`+`mdat`+`moov` (typical recorder output); otherwise
/// `ftyp`+`moov`+`mdat` (faststart). The `stco` chunk offset is patched to the
/// real `mdat` payload start so sample tables are consistent. Comfortably
/// larger than the default 512-byte carving floor.
pub fn mp4_document(camera: bool) -> Vec<u8> {
    let sample_count = 16u32;
    let sample_size = 96u32;
    let media: Vec<u8> = (0..(sample_count * sample_size) as usize)
        .map(|i| ((i * 29 + 13) % 251) as u8)
        .collect();
    let mut ftyp_payload = b"isom".to_vec();
    ftyp_payload.extend_from_slice(&0u32.to_be_bytes());
    ftyp_payload.extend_from_slice(b"isom");
    ftyp_payload.extend_from_slice(b"mp41");
    let ftyp = mp4_box32(b"ftyp", &ftyp_payload);

    let mut stsd_payload = vec![0u8; 8];
    stsd_payload.extend_from_slice(&mp4_box32(b"mp4v", &[0u8; 70]));
    let stsd = mp4_box32(b"stsd", &stsd_payload);
    let mut stts_payload = vec![0u8; 4];
    stts_payload.extend_from_slice(&1u32.to_be_bytes());
    stts_payload.extend_from_slice(&1u32.to_be_bytes());
    stts_payload.extend_from_slice(&4u32.to_be_bytes());
    let stts = mp4_box32(b"stts", &stts_payload);
    let mut stsc_payload = vec![0u8; 4];
    stsc_payload.extend_from_slice(&1u32.to_be_bytes());
    stsc_payload.extend_from_slice(&1u32.to_be_bytes());
    stsc_payload.extend_from_slice(&1u32.to_be_bytes());
    stsc_payload.extend_from_slice(&0u32.to_be_bytes());
    let stsc = mp4_box32(b"stsc", &stsc_payload);
    let mut stsz_payload = vec![0u8; 4];
    stsz_payload.extend_from_slice(&sample_size.to_be_bytes());
    stsz_payload.extend_from_slice(&sample_count.to_be_bytes());
    let stsz = mp4_box32(b"stsz", &stsz_payload);
    let stco_field = stsd.len() + stts.len() + stsc.len() + stsz.len();
    let mut stco_payload = vec![0u8; 4];
    stco_payload.extend_from_slice(&1u32.to_be_bytes());
    stco_payload.extend_from_slice(&0u32.to_be_bytes());
    let stco = mp4_box32(b"stco", &stco_payload);
    let mut stbl_payload = Vec::new();
    stbl_payload.extend_from_slice(&stsd);
    stbl_payload.extend_from_slice(&stts);
    stbl_payload.extend_from_slice(&stsc);
    stbl_payload.extend_from_slice(&stsz);
    stbl_payload.extend_from_slice(&stco);
    let stbl = mp4_box32(b"stbl", &stbl_payload);
    let minf = mp4_box32(b"minf", &stbl);
    let mdia = mp4_box32(b"mdia", &minf);
    let trak = mp4_box32(b"trak", &mdia);
    let moov = mp4_box32(b"moov", &trak);

    let mdat_len = 8 + media.len();
    let mdat_start = if camera {
        ftyp.len() + 8
    } else {
        ftyp.len() + moov.len() + 8
    };
    // The stco offset entry sits inside moov (after the five container
    // headers moov/trak/mdia/minf/stbl, 5x8, and the preceding stbl children)
    // at +16 for the stco header and version/count. In the camera layout moov
    // follows mdat; in the faststart layout it follows ftyp.
    let stco_pos = if camera {
        ftyp.len() + mdat_len + 40 + stco_field + 16
    } else {
        ftyp.len() + 40 + stco_field + 16
    };
    let mdat = mp4_box32(b"mdat", &media);
    let mut doc = ftyp.clone();
    if camera {
        doc.extend_from_slice(&mdat);
        doc.extend_from_slice(&moov);
    } else {
        doc.extend_from_slice(&moov);
        doc.extend_from_slice(&mdat);
    }
    doc[stco_pos..stco_pos + 4].copy_from_slice(&(mdat_start as u32).to_be_bytes());
    doc
}

/// A split point halfway into the `mdat` payload of an `mp4_document`. The
/// `mdat` box is the first box whose fourcc appears after the container
/// headers, and the fixture media never contains the literal `mdat` before it.
fn mp4_mdat_split(document: &[u8]) -> usize {
    let fourcc = document
        .windows(4)
        .position(|w| w == b"mdat")
        .expect("mp4 fixture must contain an mdat box");
    // Payload starts four bytes after the fourcc; split halfway into the
    // 1536-byte deterministic media payload.
    fourcc + 4 + 768
}

/// A stored-deflate gzip member with real CRC-32/ISIZE trailer and a fixed
/// header. The stored block keeps the fixture fully deterministic and
/// comfortably larger than the default 512-byte carving floor.
pub fn gzip_document() -> Vec<u8> {
    let data: Vec<u8> = (0..1800u32)
        .map(|index| ((index.wrapping_mul(37) + 11) % 251) as u8)
        .collect();
    let mut out = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF];
    out.push(0x01); // BFINAL=1, BTYPE=00 (stored)
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
    out.extend_from_slice(&data);
    out.extend_from_slice(&crc32(&data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// A minimal HEIC (HEIF) image with ftyp, meta, and mdat boxes.
/// Uses the 'heic' major brand with a minimal meta box containing
/// a primary item and item location pointing to a small mdat.
pub fn heic_document() -> Vec<u8> {
    let mut out = Vec::new();
    // ftyp box: major brand 'heic', minor version 0, compatible brands
    let ftyp_payload = b"heic\x00\x00\x00\x00heicmif1";
    out.extend_from_slice(&mp4_box32(b"ftyp", ftyp_payload));

    // mdat box with enough content that splitting at len/2 cuts through mdat
    let mdat_data: Vec<u8> = (0..1000).map(|i| ((i * 7 + 3) % 251) as u8).collect();
    let iloc_extent_length = mdat_data.len() as u32;

    // meta box (ISO-BMFF compliant structure).
    //   ftyp = 24, hdlr = 33, pitm = 12, iloc = 36, iprp = 70, meta v/flags = 4
    //   meta box total = 8 + 4 + 33 + 12 + 36 + 70 = 163
    // mdat data offset = ftyp(24) + meta(163) + mdat_header(8) = 195
    const MDAT_DATA_OFFSET: u32 = 195;

    let mut meta = Vec::new();
    meta.extend_from_slice(&[0, 0, 0, 0]); // version=0, flags=0
                                           // hdlr box
    meta.extend_from_slice(&mp4_box32(
        b"hdlr",
        &[
            0, 0, 0, 0, // version/flags
            0, 0, 0, 0, // pre-defined
            b'p', b'i', b'c', b't', // handler type
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // reserved (12 bytes)
            0, // name length (empty)
        ],
    ));
    // pitm box v0: version/flags(4) + item_ID(u16) = 6 bytes payload
    meta.extend_from_slice(&mp4_box32(b"pitm", &[0, 0, 0, 0, 0, 1])); // item_ID=1
                                                                      // iloc box v0: offset_size=4, length_size=4, base_offset_size=4, index_size=0
    let iloc_payload = vec![
        0,
        0,
        0,
        0, // version/flags
        4,
        4,
        4,
        0, // offset_size=4, length_size=4, base_offset_size=4, index_size=0
        0,
        1, // item_count=1
        0,
        1, // item_ID=1
        0, // construction_method=0
        0, // data_reference_index=0
        0,
        0,
        0,
        0, // base_offset=0
        0,
        1, // extent_count=1
        (MDAT_DATA_OFFSET >> 24) as u8,
        (MDAT_DATA_OFFSET >> 16) as u8,
        (MDAT_DATA_OFFSET >> 8) as u8,
        MDAT_DATA_OFFSET as u8, // extent_offset
        (iloc_extent_length >> 24) as u8,
        (iloc_extent_length >> 16) as u8,
        (iloc_extent_length >> 8) as u8,
        iloc_extent_length as u8, // extent_length=1000
    ];
    meta.extend_from_slice(&mp4_box32(b"iloc", &iloc_payload));
    // iprp box containing ipco and ipma
    let ispe = mp4_box32(
        b"ispe",
        &[
            0, 0, 0, 0, 0, 0, 0, 0, // version/flags + reserved
            0, 0, 0, 16, 0, 0, 0, 16, // 16x16
            0, 0, 0, 0, // no rotation/mirroring
        ],
    );
    let ipma_payload = vec![
        0, 0, 0, 0, // version/flags
        0, 0, 0, 1, // entry_count=1
        0, 0, 0, 1, // item_ID=1
        0, 1, // association_count=1
        0x80, 0, 0, 1, // essential=1, property_index=1
    ];
    let iprp_payload = [
        &mp4_box32(b"ipco", &ispe)[..],
        &mp4_box32(b"ipma", &ipma_payload)[..],
    ]
    .concat();
    meta.extend_from_slice(&mp4_box32(b"iprp", &iprp_payload));

    out.extend_from_slice(&mp4_box32(b"meta", &meta));

    // mdat box with sufficient content
    out.extend_from_slice(&mp4_box32(b"mdat", &mdat_data));

    out
}

/// A minimal AVIF image (same structure as HEIC, different brand)
pub fn avif_document() -> Vec<u8> {
    let mut out = Vec::new();
    let ftyp_payload = b"avif\x00\x00\x00\x00avis";
    out.extend_from_slice(&mp4_box32(b"ftyp", ftyp_payload));

    // mdat box with enough content that splitting at len/2 cuts through mdat
    let mdat_data: Vec<u8> = (0..1000).map(|i| ((i * 7 + 3) % 251) as u8).collect();
    let iloc_extent_length = mdat_data.len() as u32;

    // mdat data offset = ftyp(24) + meta(163) + mdat_header(8) = 195
    const MDAT_DATA_OFFSET: u32 = 195;

    // meta box (ISO-BMFF compliant structure)
    let mut meta = Vec::new();
    meta.extend_from_slice(&[0, 0, 0, 0]); // version=0, flags=0
                                           // hdlr box
    meta.extend_from_slice(&mp4_box32(
        b"hdlr",
        &[
            0, 0, 0, 0, // version/flags
            0, 0, 0, 0, // pre-defined
            b'p', b'i', b'c', b't', // handler type
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // reserved (12 bytes)
            0, // name length (empty)
        ],
    ));
    // pitm box v0: version/flags(4) + item_ID(u16) = 6 bytes payload
    meta.extend_from_slice(&mp4_box32(b"pitm", &[0, 0, 0, 0, 0, 1])); // item_ID=1
                                                                      // iloc box v0: offset_size=4, length_size=4, base_offset_size=4, index_size=0
    let iloc_payload = vec![
        0,
        0,
        0,
        0, // version/flags
        4,
        4,
        4,
        0, // offset_size=4, length_size=4, base_offset_size=4, index_size=0
        0,
        1, // item_count=1
        0,
        1, // item_ID=1
        0, // construction_method=0
        0, // data_reference_index=0
        0,
        0,
        0,
        0, // base_offset=0
        0,
        1, // extent_count=1
        (MDAT_DATA_OFFSET >> 24) as u8,
        (MDAT_DATA_OFFSET >> 16) as u8,
        (MDAT_DATA_OFFSET >> 8) as u8,
        MDAT_DATA_OFFSET as u8, // extent_offset
        (iloc_extent_length >> 24) as u8,
        (iloc_extent_length >> 16) as u8,
        (iloc_extent_length >> 8) as u8,
        iloc_extent_length as u8, // extent_length=1000
    ];
    meta.extend_from_slice(&mp4_box32(b"iloc", &iloc_payload));
    // iprp box containing ipco and ipma
    let ispe = mp4_box32(
        b"ispe",
        &[
            0, 0, 0, 0, 0, 0, 0, 0, // version/flags + reserved
            0, 0, 0, 16, 0, 0, 0, 16, // 16x16
            0, 0, 0, 0, // no rotation/mirroring
        ],
    );
    let ipma_payload = vec![
        0, 0, 0, 0, // version/flags
        0, 0, 0, 1, // entry_count=1
        0, 0, 0, 1, // item_ID=1
        0, 1, // association_count=1
        0x80, 0, 0, 1, // essential=1, property_index=1
    ];
    let iprp_payload = [
        &mp4_box32(b"ipco", &ispe)[..],
        &mp4_box32(b"ipma", &ipma_payload)[..],
    ]
    .concat();
    meta.extend_from_slice(&mp4_box32(b"iprp", &iprp_payload));

    out.extend_from_slice(&mp4_box32(b"meta", &meta));
    out.extend_from_slice(&mp4_box32(b"mdat", &mdat_data));
    out
}

/// A minimal DOCX document (OOXML) with `[Content_Types].xml` and word/document.xml
pub fn docx_document() -> Vec<u8> {
    let content_types = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;
    let document_xml = br#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Benchmark</w:t></w:r></w:p></w:body></w:document>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;

    build_zip(vec![
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", rels),
        ("word/document.xml", document_xml),
    ])
}

/// A minimal XLSX document (OOXML)
pub fn xlsx_document() -> Vec<u8> {
    let content_types = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>"#;
    let workbook_xml = br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;

    build_zip(vec![
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", rels),
        ("xl/workbook.xml", workbook_xml),
    ])
}

/// A minimal PPTX document (OOXML)
pub fn pptx_document() -> Vec<u8> {
    let content_types = br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>"#;
    let presentation_xml = br#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:sldIdLst></p:sldIdLst></p:presentation>"#;
    let rels = br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#;

    build_zip(vec![
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", rels),
        ("ppt/presentation.xml", presentation_xml),
    ])
}

/// A real 7z archive (LZMA2-encoded header, single packed stream) captured from
/// a valid py7zr-created fixture. Contains a start header, packed stream data,
/// and an LZMA2-encoded next header with PackInfo/UnpackInfo/FilesInfo.
pub fn sevenz_document() -> Vec<u8> {
    SEVENZ_SAMPLE_BYTES.to_vec()
}

/// Real 7z archive bytes (425 bytes) from a valid fixture.
const SEVENZ_SAMPLE_BYTES: &[u8] = &[
    0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04, 0xC5, 0xA6, 0xC0, 0xFA, 0x74, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x60, 0xBC, 0xB5, 0x7C,
    0xE0, 0x13, 0x87, 0x01, 0x09, 0x5D, 0x00, 0x05, 0x8C, 0xEC, 0x01, 0xE3, 0x25, 0xA5, 0x3A, 0x13,
    0x07, 0x1A, 0xB7, 0x66, 0x2A, 0x55, 0xBF, 0x6E, 0x00, 0x40, 0x4D, 0x04, 0x3F, 0x6F, 0x4A, 0x69,
    0xEA, 0xF4, 0xD8, 0xFA, 0x14, 0xF3, 0xAA, 0x78, 0x0C, 0x71, 0xA6, 0x1D, 0xBC, 0xA4, 0x16, 0x79,
    0x5B, 0xCA, 0x82, 0x64, 0xC1, 0x37, 0x0F, 0x37, 0xDA, 0xAA, 0x2C, 0x08, 0x7F, 0x24, 0x79, 0x55,
    0x06, 0x69, 0x43, 0xD0, 0xE5, 0x4C, 0x67, 0x07, 0x45, 0xE7, 0x50, 0x99, 0xE4, 0x68, 0x24, 0xAF,
    0x62, 0x43, 0x5F, 0xCE, 0xED, 0x49, 0x4B, 0x0A, 0xA6, 0x0F, 0x20, 0x36, 0x67, 0x08, 0xE0, 0x91,
    0x46, 0x04, 0x9A, 0x68, 0xAA, 0x5F, 0x55, 0x9F, 0x7B, 0xC7, 0x0E, 0x1D, 0xF6, 0xDA, 0x58, 0x49,
    0xBC, 0x5D, 0xBE, 0xDA, 0x31, 0x22, 0x6F, 0xDD, 0xF6, 0x8A, 0x64, 0x9D, 0x8C, 0xD4, 0x7F, 0xBB,
    0x20, 0x5E, 0x91, 0x9B, 0x57, 0x9A, 0x37, 0xD3, 0xA3, 0xFC, 0x98, 0x2D, 0x43, 0x34, 0xD8, 0xC5,
    0x28, 0xCD, 0x12, 0x62, 0x8E, 0x22, 0x91, 0x58, 0x7A, 0x66, 0x6E, 0x4E, 0x21, 0xEC, 0x72, 0x99,
    0xA8, 0x47, 0xB6, 0x84, 0x50, 0x34, 0x43, 0xA9, 0x02, 0xEC, 0x8C, 0x36, 0x10, 0xC5, 0xEA, 0x16,
    0x53, 0x17, 0x9A, 0x3B, 0x72, 0x82, 0x9F, 0xD6, 0x95, 0xE3, 0xB0, 0x5C, 0x16, 0xD8, 0x9B, 0x7F,
    0x75, 0x1F, 0x06, 0x76, 0xEA, 0xDC, 0x65, 0x9C, 0x36, 0x33, 0xFA, 0xEB, 0x78, 0xA4, 0x18, 0x56,
    0xC2, 0x9D, 0x76, 0xFD, 0x42, 0x6C, 0x7E, 0x5F, 0x55, 0x27, 0x55, 0x3C, 0xC8, 0x6E, 0x8B, 0x51,
    0x82, 0xF2, 0x11, 0x0C, 0x48, 0x81, 0xF9, 0x66, 0xA7, 0x61, 0x90, 0xD7, 0x8B, 0x2C, 0x6B, 0x32,
    0xD2, 0xFD, 0x66, 0xD1, 0x69, 0xDD, 0xC6, 0x95, 0x52, 0x45, 0xF1, 0xFC, 0xE1, 0xCA, 0x3A, 0x54,
    0xC4, 0x3D, 0x87, 0xD0, 0x78, 0x2C, 0x6F, 0xDC, 0x36, 0x82, 0xD8, 0x38, 0x09, 0x68, 0x2D, 0x00,
    0x00, 0xE0, 0x00, 0x60, 0x00, 0x5B, 0x5D, 0x00, 0x00, 0x81, 0x33, 0x07, 0xAE, 0x0F, 0xD5, 0x38,
    0x32, 0x41, 0x79, 0xC6, 0x60, 0x97, 0x05, 0xBE, 0xE9, 0x45, 0x49, 0x50, 0x88, 0x5A, 0x38, 0x65,
    0x9C, 0x9D, 0x1B, 0xDF, 0x9B, 0xBB, 0x0D, 0x49, 0x04, 0x95, 0x8A, 0x23, 0xF9, 0x58, 0x5D, 0xB0,
    0xD9, 0x2E, 0xC8, 0xD4, 0x80, 0x12, 0x4B, 0x2A, 0xD3, 0xB0, 0xC4, 0x85, 0x8C, 0x3F, 0xED, 0x74,
    0xA6, 0x2F, 0x39, 0x8F, 0x63, 0xEE, 0x4A, 0x36, 0x3A, 0x37, 0x38, 0x01, 0xD6, 0x28, 0x8E, 0x96,
    0xF3, 0x04, 0x2C, 0xB3, 0xE3, 0xDF, 0x2F, 0xF0, 0x5F, 0x26, 0x3F, 0xDB, 0x5E, 0xC1, 0x4B, 0x1E,
    0x00, 0x00, 0x00, 0x00, 0x17, 0x06, 0x81, 0x11, 0x01, 0x09, 0x63, 0x00, 0x07, 0x0B, 0x01, 0x00,
    0x01, 0x21, 0x21, 0x01, 0x18, 0x0C, 0x61, 0x00, 0x00,
];

// Build a complete valid ZIP archive with stored (uncompressed) entries.
// All CRCs, sizes, and offsets are correct so the archive passes the
// ordinary ZIP validator.
fn build_zip(entries: Vec<(&str, &[u8])>) -> Vec<u8> {
    let entry_count = entries.len();
    let mut out = Vec::new();
    let mut central = Vec::new();
    let mut offset = 0u32;

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32(data);

        let local_start = offset;
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags (no data descriptor)
        out.extend_from_slice(&0u16.to_le_bytes()); // compression: stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // compressed size
        out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // uncompressed size
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);
        offset += 30u32 + name_bytes.len() as u32 + data.len() as u32;

        // Central directory record
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0u16.to_le_bytes()); // flags
        central.extend_from_slice(&0u16.to_le_bytes()); // compression
        central.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&local_start.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let central_start = offset;
    out.extend_from_slice(&central);

    // EOCD
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes()); // this disk
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&(entry_count as u16).to_le_bytes()); // entries this disk
    out.extend_from_slice(&(entry_count as u16).to_le_bytes()); // total entries
    out.extend_from_slice(&(central.len() as u32).to_le_bytes()); // central size
    out.extend_from_slice(&(central_start as u32).to_le_bytes()); // central offset
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    out
}

fn jpeg_segment(marker: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0xFF, marker];
    out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn rst_jpeg(parts: &[&[u8]]) -> Vec<u8> {
    let mut data = vec![0xFF, 0xD8];
    // A comment segment keeps the compact structural fixture above the default
    // 512-byte carving floor without changing its restart-marker sequence.
    data.extend_from_slice(&jpeg_segment(0xFE, &[0x52; 600]));
    data.extend_from_slice(&jpeg_segment(0xDD, &1u16.to_be_bytes()));
    let sof = {
        let mut value = vec![8u8];
        value.extend_from_slice(&16u16.to_be_bytes());
        value.extend_from_slice(&16u16.to_be_bytes());
        value.push(1);
        value.extend_from_slice(&[1, 0x11, 0]);
        value
    };
    data.extend_from_slice(&jpeg_segment(0xC0, &sof));
    data.extend_from_slice(&jpeg_segment(0xC4, &[0u8; 25]));
    data.extend_from_slice(&jpeg_segment(0xDA, &[1, 1, 0, 0, 63, 0]));
    for (index, part) in parts.iter().enumerate() {
        data.push(0xFF);
        data.push(0xD0 + (index % 8) as u8);
        data.extend_from_slice(part);
    }
    data.extend_from_slice(&[0xFF, 0xD9]);
    data
}

fn rst_positions(jpeg: &[u8]) -> Vec<usize> {
    jpeg.windows(2)
        .enumerate()
        .filter_map(|(index, pair)| {
            (pair[0] == 0xFF && (0xD0..=0xD7).contains(&pair[1])).then_some(index)
        })
        .collect()
}

fn extent(offset: usize, length: usize) -> ExpectedExtent {
    ExpectedExtent {
        offset: offset as u64,
        length: length as u64,
    }
}

fn contiguous_case(id: &str, format: &str, layout: FragmentLayout, bytes: Vec<u8>) -> FragmentCase {
    let offset = if layout == FragmentLayout::NonAligned {
        4099
    } else {
        4096
    };
    let mut image = vec![0xA5; offset];
    image.extend_from_slice(&bytes);
    image.resize(image.len() + 137, 0x5A);
    let expected = ExpectedFile::new(
        &format!("original.{format}"),
        format,
        bytes.clone(),
        vec![extent(offset, bytes.len())],
    );
    FragmentCase {
        id: id.to_string(),
        format: format.to_string(),
        layout,
        image,
        expected: vec![expected],
        free_ranges: vec![(offset as u64, (offset + bytes.len()) as u64)],
    }
}

fn fragmented_image(
    original: &[u8],
    split_after: usize,
    gap: usize,
) -> (Vec<u8>, Vec<(u64, u64)>, Vec<ExpectedExtent>) {
    let first_len = split_after.min(original.len());
    let second_len = original.len() - first_len;
    let first_offset = 4096usize;
    let second_offset = first_offset + first_len + gap;
    let mut image = vec![0xCC; first_offset];
    image.extend_from_slice(&original[..first_len]);
    image.resize(second_offset, 0x33);
    image.extend_from_slice(&original[first_len..]);
    let ranges = vec![
        (first_offset as u64, (first_offset + first_len) as u64),
        (second_offset as u64, (second_offset + second_len) as u64),
    ];
    let extents = vec![
        extent(first_offset, first_len),
        extent(second_offset, second_len),
    ];
    (image, ranges, extents)
}

fn sequential_jpeg_case() -> FragmentCase {
    let parts = [
        vec![0x10; 40],
        vec![0x20; 40],
        vec![0x30; 40],
        vec![0x40; 40],
    ];
    let refs: Vec<&[u8]> = parts.iter().map(|part| part.as_slice()).collect();
    let original = rst_jpeg(&refs);
    let positions = rst_positions(&original);
    let (image, ranges, extents) = fragmented_image(&original, positions[1] + 2, 1024);
    let expected = ExpectedFile::new("original.jpg", "jpg", original, extents);
    FragmentCase {
        id: "jpeg-sequential-two-fragments".into(),
        format: "jpg".into(),
        layout: FragmentLayout::SequentialFragments,
        image,
        expected: vec![expected],
        free_ranges: ranges,
    }
}

fn braided_jpeg_case() -> FragmentCase {
    let a = rst_jpeg(&[&[0x11; 32], &[0x22; 32], &[0x33; 32], &[0x44; 32]]);
    let b = rst_jpeg(&[&[0x55; 32], &[0x66; 32], &[0x77; 32], &[0x88; 32]]);
    let a_split = rst_positions(&a)[1] + 2;
    let b_split = rst_positions(&b)[1] + 2;
    let pieces = [
        (&a[..a_split], 0x11),
        (&b[..b_split], 0x22),
        (&a[a_split..], 0x33),
        (&b[b_split..], 0x44),
    ];
    let mut image = Vec::new();
    let mut ranges = Vec::new();
    let mut a_extents = Vec::new();
    let mut b_extents = Vec::new();
    let mut cursor = 4096usize;
    for (index, (piece, fill)) in pieces.into_iter().enumerate() {
        image.resize(cursor, fill);
        let start = image.len();
        image.extend_from_slice(piece);
        let end = start + piece.len();
        ranges.push((start as u64, end as u64));
        if index % 2 == 0 {
            a_extents.push(extent(start, piece.len()));
        } else {
            b_extents.push(extent(start, piece.len()));
        }
        cursor = end + 373;
    }
    FragmentCase {
        id: "jpeg-braided-two-files".into(),
        format: "jpg".into(),
        layout: FragmentLayout::BraidedFragments,
        image,
        expected: vec![
            ExpectedFile::new("a.jpg", "jpg", a, a_extents),
            ExpectedFile::new("b.jpg", "jpg", b, b_extents),
        ],
        free_ranges: ranges,
    }
}

fn missing_jpeg_case() -> FragmentCase {
    let original = rst_jpeg(&[
        &[0x10; 32],
        &[0x20; 32],
        &[0x30; 32],
        &[0x40; 32],
        &[0x50; 32],
    ]);
    let positions = rst_positions(&original);
    let first = &original[..positions[1] + 2];
    // Skip the complete RST2 fragment. The next range starts at RST3, so a
    // correct implementation cannot claim a complete sequence or exact bytes.
    let last = &original[positions[2]..];
    let mut image = vec![0xEE; 4096];
    image.extend_from_slice(first);
    image.resize(8192, 0x44);
    image.extend_from_slice(last);
    let ranges = vec![
        (4096, 4096 + first.len() as u64),
        (8192, 8192 + last.len() as u64),
    ];
    let first_len = first.len();
    let last_len = last.len();
    let expected = ExpectedFile::new(
        "missing-fragment.jpg",
        "jpg",
        original,
        vec![extent(4096, first_len), extent(8192, last_len)],
    );
    FragmentCase {
        id: "jpeg-missing-restart-fragment".into(),
        format: "jpg".into(),
        layout: FragmentLayout::MissingFragment,
        image,
        expected: vec![expected],
        free_ranges: ranges,
    }
}

fn duplicate_decoy_case() -> FragmentCase {
    let original = rst_jpeg(&[&[0x10; 32], &[0x20; 32], &[0x30; 32]]);
    let first_offset = 4096usize;
    let second_offset = first_offset + original.len() + 509;
    let mut image = vec![0xAA; first_offset];
    image.extend_from_slice(&original);
    image.resize(second_offset, 0xBB);
    image.extend_from_slice(&original);
    let expected = ExpectedFile::new(
        "duplicate-source.jpg",
        "jpg",
        original.clone(),
        vec![extent(first_offset, original.len())],
    );
    FragmentCase {
        id: "jpeg-duplicate-content-decoy".into(),
        format: "jpg".into(),
        layout: FragmentLayout::DuplicateDecoy,
        image,
        expected: vec![expected],
        free_ranges: vec![
            (first_offset as u64, (first_offset + original.len()) as u64),
            (
                second_offset as u64,
                (second_offset + original.len()) as u64,
            ),
        ],
    }
}

pub fn build_corpus() -> Vec<FragmentCase> {
    vec![
        contiguous_case(
            "png-contiguous",
            "png",
            FragmentLayout::Contiguous,
            png_pixel(),
        ),
        contiguous_case(
            "png-non-aligned",
            "png",
            FragmentLayout::NonAligned,
            png_pixel(),
        ),
        {
            let original = png_pixel();
            let split = original.len() / 2;
            let (image, ranges, extents) = fragmented_image(&original, split, 509);
            FragmentCase {
                id: "png-sequential-two-fragments".into(),
                format: "png".into(),
                layout: FragmentLayout::SequentialFragments,
                image,
                expected: vec![ExpectedFile::new("original.png", "png", original, extents)],
                free_ranges: ranges,
            }
        },
        {
            let original = zip_document();
            let split = original.len() / 2;
            let (image, ranges, extents) = fragmented_image(&original, split, 509);
            FragmentCase {
                id: "zip-sequential-two-fragments".into(),
                format: "zip".into(),
                layout: FragmentLayout::SequentialFragments,
                image,
                expected: vec![ExpectedFile::new("original.zip", "zip", original, extents)],
                free_ranges: ranges,
            }
        },
        {
            let original = ogg_document();
            let split = original.len() / 2;
            let (image, ranges, extents) = fragmented_image(&original, split, 509);
            FragmentCase {
                id: "ogg-sequential-two-fragments".into(),
                format: "ogg".into(),
                layout: FragmentLayout::SequentialFragments,
                image,
                expected: vec![ExpectedFile::new("original.ogg", "ogg", original, extents)],
                free_ranges: ranges,
            }
        },
        {
            let original = gzip_document();
            let split = original.len() / 2;
            let (image, ranges, extents) = fragmented_image(&original, split, 509);
            FragmentCase {
                id: "gzip-sequential-two-fragments".into(),
                format: "gz".into(),
                layout: FragmentLayout::SequentialFragments,
                image,
                expected: vec![ExpectedFile::new("original.gz", "gz", original, extents)],
                free_ranges: ranges,
            }
        },
        contiguous_case(
            "pdf-contiguous",
            "pdf",
            FragmentLayout::Contiguous,
            pdf_document(),
        ),
        contiguous_case(
            "pdf-non-aligned",
            "pdf",
            FragmentLayout::NonAligned,
            pdf_document(),
        ),
        pdf_two_fragment_case(),
        {
            let original = pdf_document();
            let (start, end) = pdf_content_span(&original);
            let third = (end - start) / 3;
            let splits = [start + third, start + 2 * third];
            let (image, ranges, extents) = fragmented_image_multi(&original, &splits, 509);
            FragmentCase {
                id: "pdf-three-fragments".into(),
                format: "pdf".into(),
                layout: FragmentLayout::SequentialFragments,
                image,
                expected: vec![ExpectedFile::new("original.pdf", "pdf", original, extents)],
                free_ranges: ranges,
            }
        },
        {
            let original = pdf_incremental_document();
            let (start, end) = pdf_content_span(&original);
            let (image, ranges, extents) =
                fragmented_image_multi(&original, &[(start + end) / 2], 509);
            FragmentCase {
                id: "pdf-incremental-two-fragments".into(),
                format: "pdf".into(),
                layout: FragmentLayout::SequentialFragments,
                image,
                expected: vec![ExpectedFile::new("original.pdf", "pdf", original, extents)],
                free_ranges: ranges,
            }
        },
        {
            let original = pdf_document();
            let (start, end) = pdf_content_span(&original);
            let third = (end - start) / 3;
            let split = start + third;
            let skip_to = start + 2 * third;
            let first = &original[..split];
            let last = &original[skip_to..];
            let mut image = vec![0xEE; 4096];
            image.extend_from_slice(first);
            let second_offset = image.len() + 2096;
            image.resize(second_offset, 0x44);
            image.extend_from_slice(last);
            let ranges = vec![
                (4096, 4096 + first.len() as u64),
                (second_offset as u64, (second_offset + last.len()) as u64),
            ];
            let extents = vec![extent(4096, first.len()), extent(second_offset, last.len())];
            FragmentCase {
                id: "pdf-missing-fragment".into(),
                format: "pdf".into(),
                layout: FragmentLayout::MissingFragment,
                image,
                expected: vec![ExpectedFile::new(
                    "missing-fragment.pdf",
                    "pdf",
                    original,
                    extents,
                )],
                free_ranges: ranges,
            }
        },
        {
            let original = pdf_document();
            let original_len = original.len();
            let first_offset = 4096usize;
            let second_offset = first_offset + original_len + 509;
            let mut image = vec![0xAA; first_offset];
            image.extend_from_slice(&original);
            image.resize(second_offset, 0xBB);
            image.extend_from_slice(&original);
            let expected = ExpectedFile::new(
                "duplicate-source.pdf",
                "pdf",
                original,
                vec![extent(first_offset, original_len)],
            );
            FragmentCase {
                id: "pdf-duplicate-content-decoy".into(),
                format: "pdf".into(),
                layout: FragmentLayout::DuplicateDecoy,
                image,
                expected: vec![expected],
                free_ranges: vec![
                    (first_offset as u64, (first_offset + original_len) as u64),
                    (second_offset as u64, (second_offset + original_len) as u64),
                ],
            }
        },
        {
            let a = pdf_document_variant(1, 1400);
            let b = pdf_document_variant(5, 1750);
            let (a_start, a_end) = pdf_content_span(&a);
            let (b_start, b_end) = pdf_content_span(&b);
            let a_split = (a_start + a_end) / 2;
            let b_split = (b_start + b_end) / 2;
            let pieces = [
                (&a[..a_split], 0x11),
                (&b[..b_split], 0x22),
                (&a[a_split..], 0x33),
                (&b[b_split..], 0x44),
            ];
            let mut image = Vec::new();
            let mut ranges = Vec::new();
            let mut a_extents = Vec::new();
            let mut b_extents = Vec::new();
            let mut cursor = 4096usize;
            for (index, (piece, fill)) in pieces.into_iter().enumerate() {
                image.resize(cursor, fill);
                let start = image.len();
                image.extend_from_slice(piece);
                let end = start + piece.len();
                ranges.push((start as u64, end as u64));
                if index % 2 == 0 {
                    a_extents.push(extent(start, piece.len()));
                } else {
                    b_extents.push(extent(start, piece.len()));
                }
                cursor = end + 373;
            }
            FragmentCase {
                id: "pdf-braided-two-files".into(),
                format: "pdf".into(),
                layout: FragmentLayout::BraidedFragments,
                image,
                expected: vec![
                    ExpectedFile::new("a.pdf", "pdf", a, a_extents),
                    ExpectedFile::new("b.pdf", "pdf", b, b_extents),
                ],
                free_ranges: ranges,
            }
        },
        contiguous_case(
            "mp4-contiguous",
            "mp4",
            FragmentLayout::Contiguous,
            mp4_document(false),
        ),
        contiguous_case(
            "mp4-non-aligned",
            "mp4",
            FragmentLayout::NonAligned,
            mp4_document(true),
        ),
        {
            let original = mp4_document(false);
            let split = mp4_mdat_split(&original);
            let (image, ranges, extents) = fragmented_image(&original, split, 509);
            FragmentCase {
                id: "mp4-sequential-two-fragments".into(),
                format: "mp4".into(),
                layout: FragmentLayout::SequentialFragments,
                image,
                expected: vec![ExpectedFile::new("original.mp4", "mp4", original, extents)],
                free_ranges: ranges,
            }
        },
        {
            let original = mp4_document(true);
            let split = mp4_mdat_split(&original);
            let (image, ranges, extents) = fragmented_image(&original, split, 509);
            FragmentCase {
                id: "mp4-camera-two-fragments".into(),
                format: "mp4".into(),
                layout: FragmentLayout::SequentialFragments,
                image,
                expected: vec![ExpectedFile::new("original.mp4", "mp4", original, extents)],
                free_ranges: ranges,
            }
        },
        contiguous_case(
            "jpeg-contiguous",
            "jpg",
            FragmentLayout::Contiguous,
            rst_jpeg(&[&[0x10; 40], &[0x20; 40], &[0x30; 40]]),
        ),
        contiguous_case(
            "jpeg-non-aligned",
            "jpg",
            FragmentLayout::NonAligned,
            rst_jpeg(&[&[0x10; 40], &[0x20; 40], &[0x30; 40]]),
        ),
        sequential_jpeg_case(),
        braided_jpeg_case(),
        missing_jpeg_case(),
        duplicate_decoy_case(),
        // Fragment graph formats
        contiguous_case(
            "heic-contiguous",
            "heic",
            FragmentLayout::Contiguous,
            heic_document(),
        ),
        contiguous_case(
            "avif-contiguous",
            "avif",
            FragmentLayout::Contiguous,
            avif_document(),
        ),
        {
            let original = heic_document();
            let split = original.len() / 2;
            let (image, ranges, extents) = fragmented_image(&original, split, 509);
            FragmentCase {
                id: "heic-sequential-two-fragments".into(),
                format: "heic".into(),
                layout: FragmentLayout::SequentialFragments,
                image,
                expected: vec![ExpectedFile::new(
                    "original.heic",
                    "heic",
                    original,
                    extents,
                )],
                free_ranges: ranges,
            }
        },
        {
            let original = avif_document();
            let split = original.len() / 2;
            let (image, ranges, extents) = fragmented_image(&original, split, 509);
            FragmentCase {
                id: "avif-sequential-two-fragments".into(),
                format: "avif".into(),
                layout: FragmentLayout::SequentialFragments,
                image,
                expected: vec![ExpectedFile::new(
                    "original.avif",
                    "avif",
                    original,
                    extents,
                )],
                free_ranges: ranges,
            }
        },
        contiguous_case(
            "docx-contiguous",
            "docx",
            FragmentLayout::Contiguous,
            docx_document(),
        ),
        {
            let original = docx_document();
            let split = original.len() / 2;
            let (image, ranges, extents) = fragmented_image(&original, split, 509);
            FragmentCase {
                id: "docx-sequential-two-fragments".into(),
                format: "docx".into(),
                layout: FragmentLayout::SequentialFragments,
                image,
                expected: vec![ExpectedFile::new(
                    "original.docx",
                    "docx",
                    original,
                    extents,
                )],
                free_ranges: ranges,
            }
        },
        contiguous_case(
            "xlsx-contiguous",
            "xlsx",
            FragmentLayout::Contiguous,
            xlsx_document(),
        ),
        {
            let original = xlsx_document();
            let split = original.len() / 2;
            let (image, ranges, extents) = fragmented_image(&original, split, 509);
            FragmentCase {
                id: "xlsx-sequential-two-fragments".into(),
                format: "xlsx".into(),
                layout: FragmentLayout::SequentialFragments,
                image,
                expected: vec![ExpectedFile::new(
                    "original.xlsx",
                    "xlsx",
                    original,
                    extents,
                )],
                free_ranges: ranges,
            }
        },
        contiguous_case(
            "pptx-contiguous",
            "pptx",
            FragmentLayout::Contiguous,
            pptx_document(),
        ),
        {
            let original = pptx_document();
            let split = original.len() / 2;
            let (image, ranges, extents) = fragmented_image(&original, split, 509);
            FragmentCase {
                id: "pptx-sequential-two-fragments".into(),
                format: "pptx".into(),
                layout: FragmentLayout::SequentialFragments,
                image,
                expected: vec![ExpectedFile::new(
                    "original.pptx",
                    "pptx",
                    original,
                    extents,
                )],
                free_ranges: ranges,
            }
        },
        contiguous_case(
            "7z-contiguous",
            "7z",
            FragmentLayout::Contiguous,
            sevenz_document(),
        ),
        {
            let original = sevenz_document();
            let split = original.len() / 2;
            let (image, ranges, extents) = fragmented_image(&original, split, 509);
            FragmentCase {
                id: "7z-sequential-two-fragments".into(),
                format: "7z".into(),
                layout: FragmentLayout::SequentialFragments,
                image,
                expected: vec![ExpectedFile::new("original.7z", "7z", original, extents)],
                free_ranges: ranges,
            }
        },
    ]
}

#[derive(Debug)]
struct ScoredOutput {
    bytes: Vec<u8>,
    sha256: String,
    locatable: bool,
    source_segments: Vec<ExpectedExtent>,
}

fn source_segments(candidate: &Candidate) -> Vec<ExpectedExtent> {
    let mut segments = Vec::new();
    let mut push = |offset: u64, length: u64| {
        if length > 0 {
            segments.push(ExpectedExtent { offset, length });
        }
    };
    match &candidate.data {
        relift_core::candidate::DataLocation::Extents { extents } => {
            for extent in extents {
                push(extent.offset, extent.length);
            }
        }
        relift_core::candidate::DataLocation::Segments { segments: data } => {
            for segment in data {
                if let relift_core::candidate::Segment::Data { offset, length } = segment {
                    push(*offset, *length);
                }
            }
        }
        relift_core::candidate::DataLocation::NtfsCompressed { units } => {
            for unit in units {
                for segment in &unit.segments {
                    if let relift_core::candidate::Segment::Data { offset, length } = segment {
                        push(*offset, *length);
                    }
                }
            }
        }
        relift_core::candidate::DataLocation::Raw { offset, length } => {
            push(*offset, *length);
        }
        relift_core::candidate::DataLocation::Resident { .. }
        | relift_core::candidate::DataLocation::Extracted { .. }
        | relift_core::candidate::DataLocation::None => {}
    }
    segments
}

fn output_for(candidate: &Candidate, source: &dyn ReadOnlySource) -> Result<ScoredOutput> {
    if candidate.size > MAX_CANDIDATE_BYTES {
        bail!("candidate exceeds the benchmark comparison cap");
    }
    let bytes = read_candidate_range(source, Path::new(""), candidate, 0, candidate.size)
        .with_context(|| format!("read candidate {}", candidate.display_path()))?;
    Ok(ScoredOutput {
        sha256: hash_bytes(&bytes),
        bytes,
        locatable: !candidate.data.is_none(),
        source_segments: source_segments(candidate),
    })
}

pub fn evaluate_case(case: &FragmentCase, jobs: usize) -> Result<FragmentCaseReport> {
    let source = BufferSource::new(case.image.clone());
    let volume = VolumeRef::new(0, source.len());
    let options = CarveOptions {
        formats: Some(vec![case.format.clone()]),
        jobs,
        ..Default::default()
    };
    let mut sink = VecSink::default();
    scan_volume(&source, &volume, &options, &mut sink, &mut |_, _| {})?;
    let mut candidates = sink.items;

    let carver = FragmentedCarver::new();
    let results = match case.format.as_str() {
        "jpg" => {
            carver.carve_fragmented_jpegs(&source, &case.free_ranges, MAX_CANDIDATE_BYTES, false)?
        }
        "png" => carver.carve_fragmented_pngs(&source, &case.free_ranges, MAX_CANDIDATE_BYTES)?,
        "zip" => carver.carve_fragmented_zips(&source, &case.free_ranges, MAX_CANDIDATE_BYTES)?,
        "ogg" => carver.carve_fragmented_oggs(&source, &case.free_ranges, MAX_CANDIDATE_BYTES)?,
        "gz" => carver.carve_fragmented_gzips(&source, &case.free_ranges, MAX_CANDIDATE_BYTES)?,
        "mp4" => carver.carve_fragmented_mp4s(&source, &case.free_ranges, MAX_CANDIDATE_BYTES)?,
        "pdf" => carver.carve_fragmented_pdfs(&source, &case.free_ranges, MAX_CANDIDATE_BYTES)?,
        // Fragment graph formats
        "heic" | "avif" | "docx" | "xlsx" | "pptx" | "7z" => {
            carver.carve_fragmented_graph(&source, &case.free_ranges, MAX_CANDIDATE_BYTES)?
        }
        _ => unreachable!(),
    };
    let mut next_id = candidates
        .iter()
        .map(|candidate| candidate.id)
        .max()
        .unwrap_or(0);
    candidates.extend(carver.to_candidates(&results, &volume, &mut next_id));

    let mut outputs = Vec::new();
    for candidate in &candidates {
        outputs.push(output_for(candidate, &source)?);
    }
    let expected_hashes: HashSet<&str> = case
        .expected
        .iter()
        .map(|expected| expected.sha256.as_str())
        .collect();
    let expected_names: std::collections::HashMap<&str, &str> = case
        .expected
        .iter()
        .map(|expected| (expected.sha256.as_str(), expected.name.as_str()))
        .collect();
    let mut used = vec![false; outputs.len()];
    let mut classification = vec!["unexpected".to_string(); outputs.len()];
    let mut expected_for: Vec<Option<String>> = vec![None; outputs.len()];
    let mut score = FragmentScore {
        expected_files: case.expected.len(),
        candidates: outputs.len(),
        ..Default::default()
    };
    let mut notes = Vec::new();

    for expected in &case.expected {
        let exact = outputs
            .iter()
            .enumerate()
            .position(|(index, output)| !used[index] && output.sha256 == expected.sha256);
        if let Some(index) = exact {
            used[index] = true;
            classification[index] = "exact".into();
            expected_for[index] = Some(expected.name.clone());
            score.exact_matches += 1;
            continue;
        }
        let partial = outputs.iter().enumerate().position(|(index, output)| {
            !used[index]
                && output.locatable
                && !output.bytes.is_empty()
                && output.bytes.len() < expected.bytes.len()
                && expected.bytes.starts_with(&output.bytes)
        });
        if let Some(index) = partial {
            used[index] = true;
            classification[index] = "partial".into();
            expected_for[index] = Some(expected.name.clone());
            score.partial_matches += 1;
        } else {
            score.missed_files += 1;
        }
    }

    for (index, output) in outputs.iter().enumerate() {
        if used[index] {
            continue;
        }
        if !output.locatable || output.bytes.iter().all(|byte| *byte == 0) {
            classification[index] = "unusable".into();
            score.unusable_matches += 1;
        } else if expected_hashes.contains(output.sha256.as_str()) {
            classification[index] = "duplicate".into();
            expected_for[index] = expected_names
                .get(output.sha256.as_str())
                .map(|name| (*name).to_string());
            score.duplicate_matches += 1;
        } else {
            score.unexpected_outputs += 1;
        }
    }
    if score.partial_matches > 0 {
        notes.push("Partial output is reported but receives no exact-recovery credit".into());
    }
    if score.unexpected_outputs > 0 {
        notes.push(
            "Unexpected outputs are retained with hashes and source runs for precision review"
                .into(),
        );
    }
    let outputs = outputs
        .into_iter()
        .enumerate()
        .map(|(index, output)| FragmentOutput {
            sha256: output.sha256,
            size: output.bytes.len() as u64,
            locatable: output.locatable,
            source_segments: output.source_segments,
            classification: classification[index].clone(),
            expected_file: expected_for[index].clone(),
        })
        .collect();
    Ok(FragmentCaseReport {
        id: case.id.clone(),
        format: case.format.clone(),
        layout: case.layout,
        image_sha256: hash_bytes(&case.image),
        score,
        outputs,
        notes,
    })
}

pub fn run_corpus(jobs: usize) -> Result<FragmentBenchmarkReport> {
    let mut cases = Vec::new();
    let mut totals = FragmentScore::default();
    for case in build_corpus() {
        let report = evaluate_case(&case, jobs)?;
        totals.add(&report.score);
        cases.push(report);
    }
    Ok(FragmentBenchmarkReport {
        schema: CORPUS_SCHEMA,
        generated_at: jiff::Timestamp::now().to_string(),
        relift_version: relift_core::VERSION.to_string(),
        methodology: "Byte-built independent cases; exact SHA-256 match, strict-prefix partials, separate duplicate/unexpected/unusable accounting, and per-output hashes plus source runs for review".into(),
        cases,
        totals,
        notes: vec![
            "These are not NIST fixtures and are not a representative recovery-rate study".into(),
            "Braided and missing-fragment cases must never be scored from names alone".into(),
        ],
    })
}

pub fn run_and_write(output: &Path, jobs: usize) -> Result<FragmentBenchmarkReport> {
    if output.exists() {
        let mut entries = fs::read_dir(output)?.collect::<std::io::Result<Vec<_>>>()?;
        if !entries.is_empty() {
            bail!(
                "fragment benchmark output {} is not empty",
                output.display()
            );
        }
        entries.clear();
    } else {
        fs::create_dir_all(output)?;
    }
    let originals = output.join("originals");
    fs::create_dir(&originals)?;
    let mut manifests = Vec::new();
    for case in build_corpus() {
        fs::write(output.join(format!("{}.img", case.id)), &case.image)?;
        for (index, expected) in case.expected.iter().enumerate() {
            let path = originals.join(format!("{}-{index}.{}", case.id, expected.format));
            fs::write(path, &expected.bytes)?;
        }
        manifests.push(case.manifest());
    }
    write_atomic(
        &output.join("corpus.json"),
        &serde_json::to_vec_pretty(&manifests)?,
    )?;
    let report = run_corpus(jobs)?;
    write_atomic(
        &output.join("fragment-report.json"),
        &serde_json::to_vec_pretty(&report)?,
    )?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn png_builder_has_real_checksums_and_contiguous_cases_are_exact() {
        for layout in [FragmentLayout::Contiguous, FragmentLayout::NonAligned] {
            let case = contiguous_case("png-test", "png", layout, png_pixel());
            let report = evaluate_case(&case, 1).unwrap();
            assert_eq!(report.score.exact_matches, 1, "{layout:?}: {report:?}");
            assert_eq!(report.score.missed_files, 0);
        }
    }

    #[test]
    fn restart_sequenced_two_fragment_case_is_byte_exact() {
        let case = sequential_jpeg_case();
        for jobs in [1, 2] {
            let report = evaluate_case(&case, jobs).unwrap();
            assert_eq!(report.score.exact_matches, 1, "jobs={jobs}: {report:?}");
            assert_eq!(report.score.missed_files, 0);
        }
    }

    #[test]
    fn missing_fragment_never_counts_as_exact_recovery() {
        let report = evaluate_case(&missing_jpeg_case(), 1).unwrap();
        assert_eq!(report.score.exact_matches, 0);
        assert_eq!(report.score.missed_files, 1);
        assert!(
            report
                .outputs
                .iter()
                .all(|output| output.classification != "exact"),
            "{report:?}"
        );
        assert!(report
            .outputs
            .iter()
            .all(|output| !output.sha256.is_empty()));
    }

    #[test]
    fn braided_ground_truth_is_actually_interleaved() {
        let case = braided_jpeg_case();
        assert_eq!(case.expected.len(), 2);
        assert!(case.expected.iter().all(|file| file.extents.len() > 1));
        assert_eq!(case.free_ranges.len(), 4);
        let first_expected = case.expected[0].extents[0].offset;
        let second_expected = case.expected[1].extents[0].offset;
        assert!(second_expected > first_expected);
        assert!(case.expected[0].extents[1].offset > second_expected);
        let report = evaluate_case(&case, 1).unwrap();
        assert_eq!(report.score.expected_files, 2);
        assert_eq!(report.score.exact_matches, 0, "{report:?}");
        assert_eq!(report.score.missed_files, 2, "{report:?}");
        assert!(
            report
                .outputs
                .iter()
                .all(|output| output.classification != "exact"),
            "{report:?}"
        );
        assert!(report.outputs.iter().all(|output| {
            output.classification != "unexpected"
                || (!output.sha256.is_empty() && !output.source_segments.is_empty())
        }));
    }

    #[test]
    fn duplicate_content_is_not_mislabeled_as_an_unexpected_output() {
        let report = evaluate_case(&duplicate_decoy_case(), 1).unwrap();
        assert_eq!(report.score.exact_matches, 1);
        assert!(report.score.duplicate_matches >= 1);
        assert_eq!(report.score.unexpected_outputs, 0);
        assert_eq!(report.outputs.len(), 2);
        assert!(report
            .outputs
            .iter()
            .any(|output| output.classification == "exact"));
        assert!(report.outputs.iter().any(|output| {
            output.classification == "duplicate"
                && output.expected_file.as_deref() == Some("duplicate-source.jpg")
        }));
    }

    #[test]
    fn zip_two_fragment_reassembly_is_byte_exact() {
        let original = zip_document();
        let (image, ranges, extents) = fragmented_image(&original, original.len() / 2, 509);
        let case = FragmentCase {
            id: "zip-fragment-test".into(),
            format: "zip".into(),
            layout: FragmentLayout::SequentialFragments,
            image,
            expected: vec![ExpectedFile::new("original.zip", "zip", original, extents)],
            free_ranges: ranges,
        };
        for jobs in [1, 2] {
            let report = evaluate_case(&case, jobs).unwrap();
            assert_eq!(report.score.exact_matches, 1, "jobs={jobs}: {report:?}");
            assert_eq!(report.score.missed_files, 0, "{report:?}");
            assert_eq!(report.score.unexpected_outputs, 0, "{report:?}");
        }
    }

    #[test]
    fn heic_two_fragment_reassembly_is_byte_exact() {
        let original = heic_document();
        let split = original.len() / 2;
        let (image, ranges, extents) = fragmented_image(&original, split, 509);
        let case = FragmentCase {
            id: "heic-fragment-test".into(),
            format: "heic".into(),
            layout: FragmentLayout::SequentialFragments,
            image,
            expected: vec![ExpectedFile::new(
                "original.heic",
                "heic",
                original,
                extents,
            )],
            free_ranges: ranges,
        };
        for jobs in [1, 2] {
            let report = evaluate_case(&case, jobs).unwrap();
            assert_eq!(report.score.exact_matches, 1, "jobs={jobs}: {report:?}");
            assert_eq!(report.score.missed_files, 0, "{report:?}");
            assert_eq!(report.score.unexpected_outputs, 0, "{report:?}");
        }
    }

    #[test]
    fn avif_two_fragment_reassembly_is_byte_exact() {
        let original = avif_document();
        let split = original.len() / 2;
        let (image, ranges, extents) = fragmented_image(&original, split, 509);
        let case = FragmentCase {
            id: "avif-fragment-test".into(),
            format: "avif".into(),
            layout: FragmentLayout::SequentialFragments,
            image,
            expected: vec![ExpectedFile::new(
                "original.avif",
                "avif",
                original,
                extents,
            )],
            free_ranges: ranges,
        };
        for jobs in [1, 2] {
            let report = evaluate_case(&case, jobs).unwrap();
            assert_eq!(report.score.exact_matches, 1, "jobs={jobs}: {report:?}");
            assert_eq!(report.score.missed_files, 0, "{report:?}");
            assert_eq!(report.score.unexpected_outputs, 0, "{report:?}");
        }
    }

    #[test]
    fn docx_two_fragment_reassembly_is_byte_exact() {
        let original = docx_document();
        let split = original.len() / 2;
        let (image, ranges, extents) = fragmented_image(&original, split, 509);
        let case = FragmentCase {
            id: "docx-fragment-test".into(),
            format: "docx".into(),
            layout: FragmentLayout::SequentialFragments,
            image,
            expected: vec![ExpectedFile::new(
                "original.docx",
                "docx",
                original,
                extents,
            )],
            free_ranges: ranges,
        };
        for jobs in [1, 2] {
            let report = evaluate_case(&case, jobs).unwrap();
            assert_eq!(report.score.exact_matches, 1, "jobs={jobs}: {report:?}");
            assert_eq!(report.score.missed_files, 0, "{report:?}");
            assert_eq!(report.score.unexpected_outputs, 0, "{report:?}");
        }
    }

    #[test]
    fn xlsx_two_fragment_reassembly_is_byte_exact() {
        let original = xlsx_document();
        let split = original.len() / 2;
        let (image, ranges, extents) = fragmented_image(&original, split, 509);
        let case = FragmentCase {
            id: "xlsx-fragment-test".into(),
            format: "xlsx".into(),
            layout: FragmentLayout::SequentialFragments,
            image,
            expected: vec![ExpectedFile::new(
                "original.xlsx",
                "xlsx",
                original,
                extents,
            )],
            free_ranges: ranges,
        };
        for jobs in [1, 2] {
            let report = evaluate_case(&case, jobs).unwrap();
            assert_eq!(report.score.exact_matches, 1, "jobs={jobs}: {report:?}");
            assert_eq!(report.score.missed_files, 0, "{report:?}");
            assert_eq!(report.score.unexpected_outputs, 0, "{report:?}");
        }
    }

    #[test]
    fn pptx_two_fragment_reassembly_is_byte_exact() {
        let original = pptx_document();
        let split = original.len() / 2;
        let (image, ranges, extents) = fragmented_image(&original, split, 509);
        let case = FragmentCase {
            id: "pptx-fragment-test".into(),
            format: "pptx".into(),
            layout: FragmentLayout::SequentialFragments,
            image,
            expected: vec![ExpectedFile::new(
                "original.pptx",
                "pptx",
                original,
                extents,
            )],
            free_ranges: ranges,
        };
        for jobs in [1, 2] {
            let report = evaluate_case(&case, jobs).unwrap();
            assert_eq!(report.score.exact_matches, 1, "jobs={jobs}: {report:?}");
            assert_eq!(report.score.missed_files, 0, "{report:?}");
            assert_eq!(report.score.unexpected_outputs, 0, "{report:?}");
        }
    }

    #[test]
    fn sevenz_two_fragment_reassembly_is_byte_exact() {
        let original = sevenz_document();
        // Split after the 7z next-header metadata (offset 393) so parse_header
        // can decode the full metadata and identify packed stream extents.
        let split = 400;
        let (image, ranges, extents) = fragmented_image(&original, split, 509);
        let case = FragmentCase {
            id: "7z-fragment-test".into(),
            format: "7z".into(),
            layout: FragmentLayout::SequentialFragments,
            image,
            expected: vec![ExpectedFile::new("original.7z", "7z", original, extents)],
            free_ranges: ranges,
        };
        for jobs in [1, 2] {
            let report = evaluate_case(&case, jobs).unwrap();
            assert_eq!(report.score.exact_matches, 1, "jobs={jobs}: {report:?}");
            assert_eq!(report.score.missed_files, 0, "{report:?}");
            assert_eq!(report.score.unexpected_outputs, 0, "{report:?}");
        }
    }

    #[test]
    fn ogg_builder_validates_and_two_fragment_reassembly_is_byte_exact() {
        for layout in [FragmentLayout::Contiguous, FragmentLayout::NonAligned] {
            let case = contiguous_case("ogg-test", "ogg", layout, ogg_document());
            let report = evaluate_case(&case, 1).unwrap();
            assert_eq!(report.score.exact_matches, 1, "{layout:?}: {report:?}");
            assert_eq!(report.score.missed_files, 0);
        }
        let original = ogg_document();
        let (image, ranges, extents) = fragmented_image(&original, original.len() / 2, 509);
        let case = FragmentCase {
            id: "ogg-fragment-test".into(),
            format: "ogg".into(),
            layout: FragmentLayout::SequentialFragments,
            image,
            expected: vec![ExpectedFile::new("original.ogg", "ogg", original, extents)],
            free_ranges: ranges,
        };
        for jobs in [1, 2] {
            let report = evaluate_case(&case, jobs).unwrap();
            assert_eq!(report.score.exact_matches, 1, "jobs={jobs}: {report:?}");
            assert_eq!(report.score.missed_files, 0, "{report:?}");
            assert_eq!(report.score.unexpected_outputs, 0, "{report:?}");
        }
    }

    #[test]
    fn mp4_builder_validates_and_two_fragment_reassembly_is_byte_exact() {
        for camera in [false, true] {
            for layout in [FragmentLayout::Contiguous, FragmentLayout::NonAligned] {
                let case = contiguous_case("mp4-test", "mp4", layout, mp4_document(camera));
                let report = evaluate_case(&case, 1).unwrap();
                assert_eq!(
                    report.score.exact_matches, 1,
                    "camera={camera} {layout:?}: {report:?}"
                );
                assert_eq!(report.score.missed_files, 0);
            }
            let original = mp4_document(camera);
            let split = mp4_mdat_split(&original);
            let (image, ranges, extents) = fragmented_image(&original, split, 509);
            let case = FragmentCase {
                id: "mp4-fragment-test".into(),
                format: "mp4".into(),
                layout: FragmentLayout::SequentialFragments,
                image,
                expected: vec![ExpectedFile::new("original.mp4", "mp4", original, extents)],
                free_ranges: ranges,
            };
            for jobs in [1, 2] {
                let report = evaluate_case(&case, jobs).unwrap();
                assert_eq!(
                    report.score.exact_matches, 1,
                    "camera={camera} jobs={jobs}: {report:?}"
                );
                assert_eq!(report.score.missed_files, 0, "{report:?}");
                assert_eq!(report.score.unexpected_outputs, 0, "{report:?}");
            }
        }
    }

    fn corpus_case(id: &str) -> FragmentCase {
        build_corpus()
            .into_iter()
            .find(|case| case.id == id)
            .unwrap_or_else(|| panic!("missing corpus case {id}"))
    }

    #[test]
    fn pdf_builder_validates_and_fragment_reassembly_is_byte_exact() {
        for id in [
            "pdf-contiguous",
            "pdf-non-aligned",
            "pdf-sequential-two-fragments",
            "pdf-three-fragments",
            "pdf-incremental-two-fragments",
        ] {
            let case = corpus_case(id);
            for jobs in [1, 2] {
                let report = evaluate_case(&case, jobs).unwrap();
                assert_eq!(
                    report.score.exact_matches, 1,
                    "{id} jobs={jobs}: {report:?}"
                );
                assert_eq!(report.score.missed_files, 0, "{id}: {report:?}");
                assert_eq!(report.score.unexpected_outputs, 0, "{id}: {report:?}");
            }
        }

        let braided = corpus_case("pdf-braided-two-files");
        let report = evaluate_case(&braided, 1).unwrap();
        assert_eq!(report.score.expected_files, 2);
        assert_eq!(report.score.exact_matches, 2, "{report:?}");
        assert_eq!(report.score.missed_files, 0, "{report:?}");
        assert_eq!(report.score.unexpected_outputs, 0, "{report:?}");

        let missing = corpus_case("pdf-missing-fragment");
        let report = evaluate_case(&missing, 1).unwrap();
        assert_eq!(report.score.exact_matches, 0, "{report:?}");
        assert_eq!(report.score.missed_files, 1, "{report:?}");
        assert!(report
            .outputs
            .iter()
            .all(|output| output.classification != "exact"));

        let duplicate = corpus_case("pdf-duplicate-content-decoy");
        let report = evaluate_case(&duplicate, 1).unwrap();
        assert_eq!(report.score.exact_matches, 1, "{report:?}");
        assert!(report.score.duplicate_matches >= 1, "{report:?}");
        assert_eq!(report.score.unexpected_outputs, 0, "{report:?}");
    }

    #[test]
    fn gzip_builder_validates_and_two_fragment_reassembly_is_byte_exact() {
        for layout in [FragmentLayout::Contiguous, FragmentLayout::NonAligned] {
            let case = contiguous_case("gzip-test", "gz", layout, gzip_document());
            let report = evaluate_case(&case, 1).unwrap();
            assert_eq!(report.score.exact_matches, 1, "{layout:?}: {report:?}");
            assert_eq!(report.score.missed_files, 0);
        }
        let original = gzip_document();
        let (image, ranges, extents) = fragmented_image(&original, original.len() / 2, 509);
        let case = FragmentCase {
            id: "gzip-fragment-test".into(),
            format: "gz".into(),
            layout: FragmentLayout::SequentialFragments,
            image,
            expected: vec![ExpectedFile::new("original.gz", "gz", original, extents)],
            free_ranges: ranges,
        };
        for jobs in [1, 2] {
            let report = evaluate_case(&case, jobs).unwrap();
            assert_eq!(report.score.exact_matches, 1, "jobs={jobs}: {report:?}");
            assert_eq!(report.score.missed_files, 0, "{report:?}");
            assert_eq!(report.score.unexpected_outputs, 0, "{report:?}");
        }
    }

    #[test]
    fn png_two_fragment_reassembly_is_byte_exact() {
        let original = png_pixel();
        let (image, ranges, extents) = fragmented_image(&original, original.len() / 2, 509);
        let case = FragmentCase {
            id: "png-fragment-test".into(),
            format: "png".into(),
            layout: FragmentLayout::SequentialFragments,
            image,
            expected: vec![ExpectedFile::new("original.png", "png", original, extents)],
            free_ranges: ranges,
        };
        for jobs in [1, 2] {
            let report = evaluate_case(&case, jobs).unwrap();
            assert_eq!(report.score.exact_matches, 1, "jobs={jobs}: {report:?}");
            assert_eq!(report.score.missed_files, 0, "{report:?}");
            assert_eq!(report.score.unexpected_outputs, 0, "{report:?}");
        }
    }

    #[test]
    fn corpus_manifest_preserves_image_and_extent_ground_truth() {
        let case = sequential_jpeg_case();
        let manifest = case.manifest();
        assert_eq!(manifest.image_sha256, hash_bytes(&case.image));
        assert_eq!(manifest.expected[0].extents.len(), 2);
        assert_eq!(manifest.free_ranges.len(), 2);
        assert_eq!(manifest.expected[0].sha256, case.expected[0].sha256);
    }

    #[test]
    fn complete_report_writes_only_into_a_new_directory() {
        let directory = std::env::temp_dir()
            .join(format!(
                "relift-fragment-report-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ))
            .join("nested")
            .join("output");
        let _ = fs::remove_dir_all(directory.parent().unwrap().parent().unwrap());
        let report = run_and_write(&directory, 1).unwrap();
        assert_eq!(report.cases.len(), build_corpus().len());
        assert!(directory.join("corpus.json").exists());
        assert!(directory.join("fragment-report.json").exists());
        assert!(run_and_write(&directory, 1).is_err());
        let _ = fs::remove_dir_all(directory.parent().unwrap().parent().unwrap());
    }
}
