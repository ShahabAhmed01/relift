//! Photo forensics for recovered JPEG and PNG files.
//!
//! Carved photos lose their filesystem context, so questions like "was this
//! image edited or re-saved?" need content-level evidence. This module provides
//! bounded, read-only heuristics that are common in image-forensics tools:
//!
//! - **Error Level Analysis (ELA)** — re-encode the decoded image at a fixed
//!   JPEG quality and compare pixel differences. Edited regions often show
//!   different compression residuals.
//! - **LSB chi-square analysis** — Westfeld's chi-square test on the least
//!   significant bit plane of the luminance histogram. A high p-value means
//!   value pairs are unusually balanced, consistent with LSB embedding.
//! - **EXIF thumbnail comparison** — extract the embedded JPEG thumbnail from
//!   EXIF IFD1 and compare it with a downscaled copy of the main image.
//! - **JPEG quantization and double-compression hints** — parse DQT tables,
//!   estimate the IJG quality setting, flag non-standard tables, and compare
//!   first-digit distributions of quantized DCT coefficients with Benford's
//!   law.
//! - **Trailing data** — report bytes appended after the end of the image, with
//!   entropy, printable ratio, and a simple embedded-signature sniff.
//!
//! Every result is a heuristic signal, not proof of manipulation. The report
//! carries an explicit note saying so. Nothing in this module writes to the
//! source or to disk; the CLI may write an optional ELA heatmap through the
//! destination-safety layer.

use std::io::Cursor;

use base64::Engine as _;
use serde::Serialize;

use crate::error::{Error, Result};
use crate::exif::{self, ExifMetadata};
use crate::hash::{hash_bytes_with, HashAlgorithm};
use crate::preview::decode_image_bytes;
use crate::source::ReadOnlySource;

/// Default upper bound on bytes fed to the photo analyzer.
pub const MAX_PHOTO_INPUT: u64 = 64 * 1024 * 1024;
/// Upper bound on decoded pixels for image-based checks.
const MAX_PIXELS: u64 = 25_000_000;
/// Upper bound on considered 8x8 DCT blocks for the Benford check.
const MAX_DCT_BLOCKS: usize = 8192;
/// Upper bound on blocks kept in an ELA heatmap.
const MAX_ELA_BLOCKS: usize = 65_536;

const PNG_SIGNATURE: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Zigzag scan order: index `k` in DQT storage maps to natural order `ZIGZAG[k]`.
const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

/// IJG standard luminance quantization table in natural (row-major) order.
const STD_LUMINANCE: [u16; 64] = [
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113,
    92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
];

/// IJG standard chrominance quantization table in natural (row-major) order.
const STD_CHROMINANCE: [u16; 64] = [
    17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99, 99,
    47, 66, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
];

/// Options for [`analyze_source`] and [`analyze_bytes`].
#[derive(Debug, Clone)]
pub struct PhotoForensicsOptions {
    /// Maximum bytes buffered from the source.
    pub max_input_bytes: u64,
    /// JPEG quality used for the ELA recompression step (1..=100).
    pub ela_quality: u8,
    /// Also return an ELA heatmap PNG (base64) in the report.
    pub include_ela_map: bool,
}

impl Default for PhotoForensicsOptions {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_PHOTO_INPUT,
            ela_quality: 90,
            include_ela_map: false,
        }
    }
}

/// One heuristic observation with a severity label.
#[derive(Debug, Clone, Serialize)]
pub struct ForensicFinding {
    pub check: String,
    /// `info`, `low`, `medium`, or `high`.
    pub severity: String,
    pub detail: String,
}

/// Summary of one quantization table.
#[derive(Debug, Clone, Serialize)]
pub struct QuantTableSummary {
    pub id: u8,
    /// 0 = 8-bit values, 1 = 16-bit values.
    pub precision: u8,
    /// Estimated IJG quality for this table, when it is 8-bit.
    pub estimated_quality: Option<u8>,
    /// True when the table exactly matches IJG scaling for some quality.
    pub matches_standard_scaling: bool,
    /// `luminance`, `chrominance`, or `other`.
    pub standard_basis: String,
    /// 64 values in natural (row-major) order.
    pub values: Vec<u16>,
}

/// Benford first-digit analysis over quantized DCT coefficients.
#[derive(Debug, Clone, Serialize)]
pub struct BenfordReport {
    pub samples: u64,
    pub chi_square: f64,
    /// Total-variation distance from the Benford distribution, 0..=1.
    pub divergence: f64,
    /// Observed first-digit proportions for digits 1..=9.
    pub observed: Vec<f64>,
    /// Benford expected proportions for digits 1..=9.
    pub expected: Vec<f64>,
    pub note: String,
}

/// Parsed JPEG structure and compression hints.
#[derive(Debug, Clone, Serialize)]
pub struct JpegReport {
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub components: Option<u8>,
    pub progressive: bool,
    pub has_restart_markers: bool,
    pub exif_app1: bool,
    pub xmp_app1: bool,
    pub icc_profile: bool,
    pub comment: Option<String>,
    pub quantization_tables: Vec<QuantTableSummary>,
    pub estimated_quality: Option<u8>,
    pub nonstandard_quantization: bool,
    /// Present when the image decoded and a luminance table was available.
    pub benford: Option<BenfordReport>,
    pub note: String,
}

/// LSB chi-square analysis result.
#[derive(Debug, Clone, Serialize)]
pub struct LsbReport {
    pub pixels: u64,
    pub chi_square: f64,
    pub degrees_of_freedom: u32,
    pub p_value: f64,
    pub ones_ratio_r: f64,
    pub ones_ratio_g: f64,
    pub ones_ratio_b: f64,
    pub interpretation: String,
}

/// Embedded EXIF thumbnail comparison.
#[derive(Debug, Clone, Serialize)]
pub struct ThumbnailReport {
    pub present: bool,
    pub bytes: u64,
    pub decoded: bool,
    pub width: Option<u32>,
    pub height: Option<u32>,
    /// Mean absolute pixel difference against the downscaled main image (0..255).
    pub mean_abs_diff: Option<f64>,
    pub max_abs_diff: Option<u32>,
    pub suspicious: Option<bool>,
    pub note: String,
}

/// Error Level Analysis result.
#[derive(Debug, Clone, Serialize)]
pub struct ElaReport {
    pub quality: u8,
    pub mean_abs_diff: f64,
    pub max_abs_diff: u8,
    pub p99_abs_diff: u8,
    /// Fraction of pixels whose per-pixel difference exceeds 32.
    pub high_diff_ratio: f64,
    pub block_max: f64,
    pub note: String,
}

/// Data found after the image's documented end marker.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TrailingData {
    /// Offset of the trailing bytes relative to the analyzed input.
    pub offset: u64,
    pub length: u64,
    pub entropy: Option<f64>,
    pub printable_ratio: Option<f64>,
    pub recognized_signature: Option<String>,
    pub sha256: Option<String>,
}

/// Complete photo-forensics report.
#[derive(Debug, Clone, Serialize)]
pub struct PhotoForensicsReport {
    pub format: String,
    pub input_size: u64,
    pub sha256: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub exif: Option<ExifMetadata>,
    pub jpeg: Option<JpegReport>,
    pub lsb: Option<LsbReport>,
    pub exif_thumbnail: Option<ThumbnailReport>,
    pub ela: Option<ElaReport>,
    pub trailing_data: TrailingData,
    pub decode_error: Option<String>,
    pub findings: Vec<ForensicFinding>,
    pub notes: Vec<String>,
    /// ELA heatmap PNG encoded as base64, when requested.
    pub ela_map_png_base64: Option<String>,
}

/// Read a bounded window from `src` and analyze it as a JPEG or PNG image.
pub fn analyze_source(
    src: &dyn ReadOnlySource,
    offset: u64,
    length: Option<u64>,
    options: &PhotoForensicsOptions,
) -> Result<PhotoForensicsReport> {
    if offset > src.len() {
        return Err(Error::invalid(format!(
            "photo offset {offset} is beyond the {}-byte source",
            src.len()
        )));
    }
    let available = src.len() - offset;
    let length = length.unwrap_or(available).min(available);
    if length == 0 {
        return Err(Error::invalid("photo window is empty"));
    }
    if length > options.max_input_bytes {
        return Err(Error::invalid(format!(
            "photo input {length} bytes exceeds the {}-byte limit; pass a smaller --length or --max-input",
            options.max_input_bytes
        )));
    }
    let bytes = src.read_vec(offset, length)?;
    analyze_bytes(&bytes, options)
}

/// Analyze in-memory JPEG or PNG bytes.
pub fn analyze_bytes(
    input: &[u8],
    options: &PhotoForensicsOptions,
) -> Result<PhotoForensicsReport> {
    if input.is_empty() {
        return Err(Error::invalid("photo input is empty"));
    }
    if input.len() as u64 > options.max_input_bytes {
        return Err(Error::invalid(format!(
            "photo input {} bytes exceeds the {}-byte limit",
            input.len(),
            options.max_input_bytes
        )));
    }
    let ela_quality = options.ela_quality.clamp(1, 100);
    let format = if input.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "jpeg"
    } else if input.starts_with(PNG_SIGNATURE) {
        "png"
    } else {
        return Err(Error::invalid(
            "photo-forensics supports JPEG and PNG data; no JPEG or PNG signature was found at the selected offset",
        ));
    };

    let mut findings = Vec::new();
    let mut notes = Vec::new();
    notes.push(
        "These checks are heuristic signals. ELA, LSB, and DCT findings can appear in unedited images and never prove manipulation by themselves.".to_string(),
    );
    let sha256 = hash_bytes_with(HashAlgorithm::Sha256, input);
    let exif_metadata = exif::parse(input);

    let decoded_result = decode_image_bytes(input);
    let (decoded, decode_error) = match decoded_result {
        Ok(image) => {
            let pixels = u64::from(image.width()) * u64::from(image.height());
            if pixels > MAX_PIXELS {
                (
                    None,
                    Some(format!(
                        "decoded image has {pixels} pixels; limit is {MAX_PIXELS}"
                    )),
                )
            } else {
                (Some(image), None)
            }
        }
        Err(error) => (None, Some(error.to_string())),
    };

    let width = decoded
        .as_ref()
        .map(|image| image.width())
        .or_else(|| exif_metadata.as_ref().and_then(|meta| meta.pixel_width));
    let height = decoded
        .as_ref()
        .map(|image| image.height())
        .or_else(|| exif_metadata.as_ref().and_then(|meta| meta.pixel_height));

    let (jpeg, eoi_end, png_end) = if format == "jpeg" {
        let parsed = parse_jpeg(input);
        let end = parsed.eoi_end;
        let mut report = JpegReport {
            width: parsed.width,
            height: parsed.height,
            components: parsed.components,
            progressive: parsed.progressive,
            has_restart_markers: parsed.has_restart_markers,
            exif_app1: parsed.exif_app1,
            xmp_app1: parsed.xmp_app1,
            icc_profile: parsed.icc_profile,
            comment: parsed.comment,
            quantization_tables: Vec::new(),
            estimated_quality: None,
            nonstandard_quantization: false,
            benford: None,
            note: "Estimated quality and Benford deviation are heuristics for possible re-compression; custom encoders can produce similar tables.".to_string(),
        };
        let mut nonstandard = false;
        let mut luminance_quality: Option<u8> = None;
        for table in &parsed.tables {
            let summary = summarize_quant_table(table);
            if table.precision == 0 && !summary.matches_standard_scaling {
                nonstandard = true;
            }
            if luminance_quality.is_none()
                && table.precision == 0
                && (table.id == 0 || summary.standard_basis == "luminance")
            {
                luminance_quality = summary.estimated_quality;
            }
            report.quantization_tables.push(summary);
        }
        report.estimated_quality = luminance_quality.or_else(|| {
            report
                .quantization_tables
                .iter()
                .find_map(|table| table.estimated_quality)
        });
        report.nonstandard_quantization = nonstandard;
        if parsed.truncated {
            notes.push(
                "JPEG structure ended before a complete segment or EOI marker; trailing-data analysis is skipped".to_string(),
            );
        }
        if nonstandard {
            findings.push(Finding::make(
                "jpeg-quantization",
                "low",
                "quantization tables do not exactly match standard IJG quality scaling; the image may have been edited or saved by a custom encoder",
            ));
        }
        if let Some(image) = &decoded {
            if let Some(table) = parsed
                .tables
                .iter()
                .find(|table| table.precision == 0 && table.id == 0)
                .or_else(|| parsed.tables.iter().find(|table| table.precision == 0))
            {
                report.benford = benford_dct(image, &table.values);
                if let Some(benford) = &report.benford {
                    if benford.samples >= 500 && benford.divergence >= 0.08 {
                        findings.push(Finding::make(
                            "double-compression-benford",
                            "low",
                            format!(
                                "quantized DCT first digits deviate from Benford's law (divergence {:.3}); possible re-compression, heuristic only",
                                benford.divergence
                            ),
                        ));
                    }
                }
            }
        }
        (Some(report), end, None)
    } else {
        (None, None, parse_png_end(input))
    };

    let trailing = match (format, eoi_end, png_end) {
        ("jpeg", Some(end), _) => trailing_data(input, end),
        ("jpeg", None, _) => TrailingData::default(),
        ("png", _, Some(end)) => trailing_data(input, end),
        _ => {
            notes.push(
                "PNG structure has no complete IEND chunk; trailing-data analysis is skipped"
                    .to_string(),
            );
            TrailingData::default()
        }
    };
    if trailing.length > 0 {
        let signature = trailing
            .recognized_signature
            .as_deref()
            .map(|name| format!(" starts with a recognized {name} signature"))
            .unwrap_or_default();
        findings.push(Finding::make(
            "trailing-data",
            "low",
            format!(
                "{} byte(s) appear after the image end marker at input offset {:#x}{signature}",
                trailing.length, trailing.offset
            ),
        ));
    }

    let lsb = decoded.as_ref().map(analyze_lsb);
    if let Some(lsb) = &lsb {
        if lsb.pixels >= 1024 && lsb.p_value >= 0.99 {
            findings.push(Finding::make(
                "lsb-chi-square",
                "low",
                format!(
                    "LSB chi-square p-value is {:.4}; LSB pairs are unusually balanced (possible LSB embedding or ordinary image noise)",
                    lsb.p_value
                ),
            ));
        }
    }

    let exif_thumbnail = if format == "jpeg" {
        find_exif_tiff(input).map(|tiff| analyze_thumbnail(tiff, decoded.as_ref(), &mut findings))
    } else {
        None
    };

    let (ela, ela_map_png_base64) = match decoded.as_ref() {
        Some(image) => analyze_ela(image, ela_quality, options.include_ela_map, &mut findings),
        None => (None, None),
    };

    if let Some(error) = &decode_error {
        notes.push(format!(
            "image decode failed or was skipped ({error}); ELA, LSB, and thumbnail comparison were not run"
        ));
    }

    Ok(PhotoForensicsReport {
        format: format.to_string(),
        input_size: input.len() as u64,
        sha256,
        width,
        height,
        exif: exif_metadata,
        jpeg,
        lsb,
        exif_thumbnail,
        ela,
        trailing_data: trailing,
        decode_error,
        findings,
        notes,
        ela_map_png_base64,
    })
}

struct Finding;
impl Finding {
    fn make(check: &str, severity: &str, detail: impl Into<String>) -> ForensicFinding {
        ForensicFinding {
            check: check.to_string(),
            severity: severity.to_string(),
            detail: detail.into(),
        }
    }
}

// ---------------------------------------------------------------------------
// JPEG structure parsing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct JpegQuantTable {
    id: u8,
    precision: u8,
    values: [u16; 64],
}

#[derive(Debug, Default)]
struct JpegParsed {
    width: Option<u32>,
    height: Option<u32>,
    components: Option<u8>,
    progressive: bool,
    has_restart_markers: bool,
    exif_app1: bool,
    xmp_app1: bool,
    icc_profile: bool,
    comment: Option<String>,
    tables: Vec<JpegQuantTable>,
    eoi_end: Option<usize>,
    truncated: bool,
}

fn parse_jpeg(input: &[u8]) -> JpegParsed {
    let mut parsed = JpegParsed::default();
    let len = input.len();
    if len < 2 || input[0] != 0xFF || input[1] != 0xD8 {
        parsed.truncated = true;
        return parsed;
    }
    let mut pos = 2usize;
    while pos + 1 < len {
        if input[pos] != 0xFF {
            parsed.truncated = true;
            break;
        }
        while pos < len && input[pos] == 0xFF {
            pos += 1;
        }
        if pos >= len {
            parsed.truncated = true;
            break;
        }
        let marker = input[pos];
        pos += 1;
        match marker {
            0xD9 => {
                parsed.eoi_end = Some(pos);
                break;
            }
            0x01 | 0xD0..=0xD7 => continue,
            0xDA => {
                if pos + 2 > len {
                    parsed.truncated = true;
                    break;
                }
                let seg_len = u16::from_be_bytes([input[pos], input[pos + 1]]) as usize;
                if seg_len < 2 || pos + seg_len > len {
                    parsed.truncated = true;
                    break;
                }
                pos += seg_len;
                let mut next_marker = None;
                while pos + 1 < len {
                    if input[pos] == 0xFF {
                        let next = input[pos + 1];
                        if next == 0x00 {
                            pos += 2;
                            continue;
                        }
                        if (0xD0..=0xD7).contains(&next) {
                            parsed.has_restart_markers = true;
                            pos += 2;
                            continue;
                        }
                        if next == 0xFF {
                            pos += 1;
                            continue;
                        }
                        next_marker = Some(pos);
                        break;
                    }
                    pos += 1;
                }
                match next_marker {
                    Some(next) => pos = next,
                    None => {
                        parsed.truncated = true;
                        break;
                    }
                }
                continue;
            }
            _ => {}
        }

        if pos + 2 > len {
            parsed.truncated = true;
            break;
        }
        let seg_len = u16::from_be_bytes([input[pos], input[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > len {
            parsed.truncated = true;
            break;
        }
        let payload_start = pos + 2;
        let payload_end = pos + seg_len;
        let payload = &input[payload_start..payload_end];
        match marker {
            0xDB => parse_dqt(payload, &mut parsed.tables),
            0xFE => {
                if parsed.comment.is_none() {
                    let text = &payload[..payload.len().min(256)];
                    parsed.comment = Some(String::from_utf8_lossy(text).trim().to_string());
                }
            }
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => {
                if payload.len() >= 6 {
                    parsed.height = Some(u16::from_be_bytes([payload[1], payload[2]]) as u32);
                    parsed.width = Some(u16::from_be_bytes([payload[3], payload[4]]) as u32);
                    parsed.components = Some(payload[5]);
                    parsed.progressive = matches!(marker, 0xC2 | 0xC6 | 0xCA | 0xCE);
                }
            }
            0xE1 => {
                if payload.starts_with(b"Exif\0\0") {
                    parsed.exif_app1 = true;
                } else if payload.starts_with(b"http://ns.adobe.com/xap/1.0/\0") {
                    parsed.xmp_app1 = true;
                }
            }
            0xE2 if payload.starts_with(b"ICC_PROFILE\0") => {
                parsed.icc_profile = true;
            }
            _ => {}
        }
        pos = payload_end;
    }
    parsed
}

fn parse_dqt(payload: &[u8], tables: &mut Vec<JpegQuantTable>) {
    let mut i = 0usize;
    while i < payload.len() {
        let pq_tq = payload[i];
        i += 1;
        let precision = pq_tq >> 4;
        let id = pq_tq & 0x0F;
        if precision > 1 {
            break;
        }
        let elem = if precision == 0 { 1 } else { 2 };
        let count = 64 * elem;
        if i + count > payload.len() {
            break;
        }
        let mut natural = [0u16; 64];
        for k in 0..64 {
            let value = if elem == 1 {
                payload[i + k] as u16
            } else {
                u16::from_be_bytes([payload[i + k * 2], payload[i + k * 2 + 1]])
            };
            natural[ZIGZAG[k]] = value;
        }
        i += count;
        tables.retain(|table| table.id != id);
        tables.push(JpegQuantTable {
            id,
            precision,
            values: natural,
        });
    }
}

fn summarize_quant_table(table: &JpegQuantTable) -> QuantTableSummary {
    if table.precision != 0 {
        return QuantTableSummary {
            id: table.id,
            precision: table.precision,
            estimated_quality: None,
            matches_standard_scaling: false,
            standard_basis: "other".to_string(),
            values: table.values.to_vec(),
        };
    }
    let luminance = estimate_quality(&table.values, &STD_LUMINANCE);
    let chrominance = estimate_quality(&table.values, &STD_CHROMINANCE);
    let (basis, estimate) = match (luminance, chrominance) {
        (Some(lum), Some(chr)) if lum.0 <= chr.0 => ("luminance", lum),
        (Some(_), Some(chr)) => ("chrominance", chr),
        (Some(lum), None) => ("luminance", lum),
        (None, Some(chr)) => ("chrominance", chr),
        (None, None) => ("other", (0, 1, false)),
    };
    let exact = estimate.2;
    QuantTableSummary {
        id: table.id,
        precision: 0,
        estimated_quality: Some(estimate.1),
        matches_standard_scaling: exact,
        standard_basis: if exact {
            basis.to_string()
        } else {
            "other".to_string()
        },
        values: table.values.to_vec(),
    }
}

/// Returns `(distance, quality, exact_match)`.
fn estimate_quality(table: &[u16; 64], base: &[u16; 64]) -> Option<(u64, u8, bool)> {
    let mut best: Option<(u64, u8, bool)> = None;
    for quality in 1..=100u8 {
        let scale = if quality < 50 {
            5000i64 / quality as i64
        } else {
            200i64 - 2 * quality as i64
        };
        let mut distance = 0u64;
        let mut exact = true;
        for index in 0..64 {
            let expected = ((base[index] as i64 * scale + 50) / 100).clamp(1, 255) as u16;
            if expected != table[index] {
                exact = false;
            }
            distance += u64::from(expected.abs_diff(table[index]));
        }
        let better = match best {
            None => true,
            Some((best_distance, best_quality, best_exact)) => {
                distance < best_distance
                    || (distance == best_distance && exact && !best_exact)
                    || (distance == best_distance && exact == best_exact && quality < best_quality)
            }
        };
        if better {
            best = Some((distance, quality, exact));
        }
    }
    best
}

// ---------------------------------------------------------------------------
// Benford analysis over quantized DCT coefficients
// ---------------------------------------------------------------------------

fn benford_dct(image: &image::DynamicImage, quant: &[u16; 64]) -> Option<BenfordReport> {
    let luma = image.to_luma8();
    let width = luma.width() as usize;
    let height = luma.height() as usize;
    if width < 8 || height < 8 {
        return None;
    }
    let mut cos = [[0f64; 8]; 8];
    for (u, row) in cos.iter_mut().enumerate() {
        for (x, value) in row.iter_mut().enumerate() {
            *value = (((2 * x + 1) as f64 * u as f64 * std::f64::consts::PI) / 16.0).cos();
        }
    }
    let norm = |u: usize| {
        if u == 0 {
            std::f64::consts::FRAC_1_SQRT_2
        } else {
            1.0
        }
    };

    let mut counts = [0u64; 10];
    let mut samples = 0u64;
    let mut blocks = 0usize;
    let blocks_x = width / 8;
    let blocks_y = height / 8;
    'outer: for block_y in 0..blocks_y {
        for block_x in 0..blocks_x {
            if blocks >= MAX_DCT_BLOCKS {
                break 'outer;
            }
            blocks += 1;
            let mut block = [0f64; 64];
            for y in 0..8 {
                for x in 0..8 {
                    let pixel = luma.get_pixel((block_x * 8 + x) as u32, (block_y * 8 + y) as u32);
                    block[y * 8 + x] = f64::from(pixel.0[0]) - 128.0;
                }
            }
            let mut row_pass = [0f64; 64];
            for y in 0..8 {
                for u in 0..8 {
                    let mut sum = 0.0;
                    for (x, c) in cos[u].iter().enumerate() {
                        sum += block[y * 8 + x] * c;
                    }
                    row_pass[y * 8 + u] = sum;
                }
            }
            for v in 0..8 {
                for u in 0..8 {
                    let mut sum = 0.0;
                    for y in 0..8 {
                        sum += row_pass[y * 8 + u] * cos[v][y];
                    }
                    let coefficient = 0.25 * norm(u) * norm(v) * sum;
                    let q = f64::from(quant[v * 8 + u].max(1));
                    let quantized = (coefficient / q).round() as i64;
                    let magnitude = quantized.unsigned_abs();
                    if magnitude == 0 {
                        continue;
                    }
                    let mut digit = magnitude;
                    while digit >= 10 {
                        digit /= 10;
                    }
                    if (1..=9).contains(&digit) {
                        counts[digit as usize] += 1;
                        samples += 1;
                    }
                }
            }
        }
    }
    if samples == 0 {
        return None;
    }
    let mut observed = Vec::with_capacity(9);
    let mut expected = Vec::with_capacity(9);
    let mut divergence = 0.0;
    let mut chi_square = 0.0;
    for digit in 1..=9u64 {
        let observed_p = counts[digit as usize] as f64 / samples as f64;
        let expected_p = (1.0 + 1.0 / digit as f64).log10();
        divergence += (observed_p - expected_p).abs();
        chi_square += (observed_p - expected_p).powi(2) / expected_p;
        observed.push(observed_p);
        expected.push(expected_p);
    }
    Some(BenfordReport {
        samples,
        chi_square: chi_square * samples as f64,
        divergence: divergence * 0.5,
        observed,
        expected,
        note: "First-digit distribution of quantized DCT coefficients compared with Benford's law. Double-compressed JPEGs often deviate, but content and quality also affect the distribution.".to_string(),
    })
}

// ---------------------------------------------------------------------------
// LSB chi-square analysis
// ---------------------------------------------------------------------------

fn analyze_lsb(image: &image::DynamicImage) -> LsbReport {
    let rgb = image.to_rgb8();
    let pixels = u64::from(rgb.width()) * u64::from(rgb.height());
    let mut hist = [0u64; 256];
    let mut ones = [0u64; 3];
    for pixel in rgb.pixels() {
        let [r, g, b] = pixel.0;
        ones[0] += u64::from(r & 1);
        ones[1] += u64::from(g & 1);
        ones[2] += u64::from(b & 1);
        let luma =
            ((u32::from(r) * 299 + u32::from(g) * 587 + u32::from(b) * 114 + 500) / 1000) as u8;
        hist[luma as usize] += 1;
    }
    let mut chi_square = 0.0;
    let mut degrees_of_freedom = 0u32;
    for pair in 0..128 {
        let even = hist[pair * 2] as f64;
        let odd = hist[pair * 2 + 1] as f64;
        let expected = (even + odd) / 2.0;
        if expected > 0.0 {
            chi_square +=
                (even - expected).powi(2) / expected + (odd - expected).powi(2) / expected;
            degrees_of_freedom += 1;
        }
    }
    let p_value = if degrees_of_freedom == 0 || pixels == 0 {
        0.0
    } else {
        gamma_q(f64::from(degrees_of_freedom) / 2.0, chi_square / 2.0)
    };
    let interpretation = if pixels == 0 {
        "no pixels available".to_string()
    } else if p_value >= 0.99 {
        "high p-value: LSB value pairs are unusually balanced (consistent with LSB embedding, but noisy natural images can also produce this); heuristic only".to_string()
    } else if p_value <= 0.01 {
        "low p-value: histogram pairs differ strongly; no chi-square evidence of LSB randomization"
            .to_string()
    } else {
        "inconclusive p-value; the LSB plane neither strongly supports nor rules out embedding"
            .to_string()
    };
    let total = pixels.max(1) as f64;
    LsbReport {
        pixels,
        chi_square,
        degrees_of_freedom,
        p_value,
        ones_ratio_r: ones[0] as f64 / total,
        ones_ratio_g: ones[1] as f64 / total,
        ones_ratio_b: ones[2] as f64 / total,
        interpretation,
    }
}

fn ln_gamma(x: f64) -> f64 {
    const COEFFICIENTS: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if x < 0.5 {
        std::f64::consts::PI.ln() - (std::f64::consts::PI * x).sin().ln() - ln_gamma(1.0 - x)
    } else {
        let x = x - 1.0;
        let mut sum = COEFFICIENTS[0];
        let t = x + 7.5;
        for (index, coefficient) in COEFFICIENTS.iter().enumerate().skip(1) {
            sum += coefficient / (x + index as f64);
        }
        0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + sum.ln()
    }
}

/// Regularized upper incomplete gamma function Q(a, x).
fn gamma_q(a: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 1.0;
    }
    if a <= 0.0 {
        return 0.0;
    }
    if x < a + 1.0 {
        1.0 - gamma_p_series(a, x)
    } else {
        gamma_q_cf(a, x)
    }
}

fn gamma_p_series(a: f64, x: f64) -> f64 {
    let mut ap = a;
    let mut sum = 1.0 / a;
    let mut del = sum;
    for _ in 0..200 {
        ap += 1.0;
        del *= x / ap;
        sum += del;
        if del.abs() < sum.abs() * 1e-15 {
            break;
        }
    }
    (sum * (-x + a * x.ln() - ln_gamma(a)).exp()).clamp(0.0, 1.0)
}

fn gamma_q_cf(a: f64, x: f64) -> f64 {
    const TINY: f64 = 1e-300;
    let mut b = x + 1.0 - a;
    let mut c = 1.0 / TINY;
    let mut d = 1.0 / b;
    let mut h = d;
    for i in 1..=200 {
        let i_f = i as f64;
        let an = -i_f * (i_f - a);
        b += 2.0;
        d = an * d + b;
        if d.abs() < TINY {
            d = TINY;
        }
        c = b + an / c;
        if c.abs() < TINY {
            c = TINY;
        }
        d = 1.0 / d;
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < 1e-15 {
            break;
        }
    }
    ((-x + a * x.ln() - ln_gamma(a)).exp() * h).clamp(0.0, 1.0)
}

// ---------------------------------------------------------------------------
// EXIF thumbnail extraction and comparison
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, data: &[u8], offset: usize) -> Option<u16> {
        let bytes = data.get(offset..offset.checked_add(2)?)?;
        Some(match self {
            Endian::Little => u16::from_le_bytes([bytes[0], bytes[1]]),
            Endian::Big => u16::from_be_bytes([bytes[0], bytes[1]]),
        })
    }

    fn u32(self, data: &[u8], offset: usize) -> Option<u32> {
        let bytes = data.get(offset..offset.checked_add(4)?)?;
        Some(match self {
            Endian::Little => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            Endian::Big => u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        })
    }
}

fn find_exif_tiff(input: &[u8]) -> Option<&[u8]> {
    let mut pos = 2usize;
    while pos + 4 <= input.len() {
        if input[pos] != 0xFF {
            return None;
        }
        let marker = input[pos + 1];
        if marker == 0xFF {
            pos += 1;
            continue;
        }
        match marker {
            0xD9 | 0xDA => return None,
            0x01 | 0xD0..=0xD7 => {
                pos += 2;
                continue;
            }
            _ => {}
        }
        let length = u16::from_be_bytes([input[pos + 2], input[pos + 3]]) as usize;
        if length < 2 || pos + 2 + length > input.len() {
            return None;
        }
        let payload = &input[pos + 4..pos + 2 + length];
        if marker == 0xE1 && payload.starts_with(b"Exif\0\0") {
            return Some(&payload[6..]);
        }
        pos += 2 + length;
    }
    None
}

fn read_ifd_header(tiff: &[u8], endian: Endian, offset: usize) -> Option<(usize, u32)> {
    let count = endian.u16(tiff, offset)? as usize;
    let entries_start = offset.checked_add(2)?;
    if count > 512 {
        return None;
    }
    let entries_end = entries_start.checked_add(count.checked_mul(12)?)?;
    let next = endian.u32(tiff, entries_end)?;
    Some((entries_start, next))
}

fn ifd_entry_u32(
    tiff: &[u8],
    endian: Endian,
    entry_offset: usize,
    field_start: usize,
) -> Option<u32> {
    let typ = endian.u16(tiff, field_start + 2)?;
    let count = endian.u32(tiff, field_start + 4)?;
    if count != 1 {
        return None;
    }
    match typ {
        3 => endian.u16(tiff, field_start + 8).map(u32::from),
        4 => endian.u32(tiff, field_start + 8),
        _ => {
            if typ == 3 {
                let value_offset = endian.u32(tiff, field_start + 8)? as usize;
                let _ = entry_offset;
                endian.u16(tiff, value_offset).map(u32::from)
            } else {
                None
            }
        }
    }
}

fn extract_exif_thumbnail(tiff: &[u8]) -> Option<&[u8]> {
    let endian = match tiff.get(0..2)? {
        b"II" => Endian::Little,
        b"MM" => Endian::Big,
        _ => return None,
    };
    if endian.u16(tiff, 2)? != 42 {
        return None;
    }
    let ifd0 = endian.u32(tiff, 4)? as usize;
    let (_, next) = read_ifd_header(tiff, endian, ifd0)?;
    if next == 0 {
        return None;
    }
    let ifd1 = next as usize;
    let (entries_start, _) = read_ifd_header(tiff, endian, ifd1)?;
    let count = endian.u16(tiff, ifd1)? as usize;
    let mut thumb_offset = None;
    let mut thumb_length = None;
    for index in 0..count {
        let entry = entries_start.checked_add(index.checked_mul(12)?)?;
        let tag = endian.u16(tiff, entry)?;
        match tag {
            0x0201 => thumb_offset = ifd_entry_u32(tiff, endian, entry, entry),
            0x0202 => thumb_length = ifd_entry_u32(tiff, endian, entry, entry),
            _ => {}
        }
    }
    let offset = thumb_offset? as usize;
    let length = thumb_length? as usize;
    if length == 0 || length > 1024 * 1024 {
        return None;
    }
    let end = offset.checked_add(length)?;
    if end > tiff.len() {
        return None;
    }
    Some(&tiff[offset..end])
}

fn analyze_thumbnail(
    tiff: &[u8],
    decoded: Option<&image::DynamicImage>,
    findings: &mut Vec<ForensicFinding>,
) -> ThumbnailReport {
    let Some(bytes) = extract_exif_thumbnail(tiff) else {
        return ThumbnailReport {
            present: false,
            bytes: 0,
            decoded: false,
            width: None,
            height: None,
            mean_abs_diff: None,
            max_abs_diff: None,
            suspicious: None,
            note: "no embedded JPEG thumbnail was found in EXIF IFD1".to_string(),
        };
    };
    let thumbnail = decode_image_bytes(bytes);
    let Ok(thumbnail) = thumbnail else {
        return ThumbnailReport {
            present: true,
            bytes: bytes.len() as u64,
            decoded: false,
            width: None,
            height: None,
            mean_abs_diff: None,
            max_abs_diff: None,
            suspicious: None,
            note: "an EXIF thumbnail exists, but it could not be decoded".to_string(),
        };
    };
    let width = thumbnail.width();
    let height = thumbnail.height();
    let comparison = decoded.and_then(|main| {
        if width == 0 || height == 0 {
            return None;
        }
        let resized = main
            .resize_exact(width, height, image::imageops::FilterType::Triangle)
            .to_rgb8();
        let thumb_rgb = thumbnail.to_rgb8();
        let mut total = 0u64;
        let mut max_diff = 0u32;
        let mut samples = 0u64;
        for (left, right) in resized.pixels().zip(thumb_rgb.pixels()) {
            for channel in 0..3 {
                let diff = u32::from(left.0[channel].abs_diff(right.0[channel]));
                total += u64::from(diff);
                max_diff = max_diff.max(diff);
                samples += 1;
            }
        }
        if samples == 0 {
            return None;
        }
        let mean = total as f64 / samples as f64;
        Some((mean, max_diff))
    });
    let (mean_abs_diff, max_abs_diff) = match comparison {
        Some((mean, max)) => (Some(mean), Some(max)),
        None => (None, None),
    };
    let suspicious = mean_abs_diff.map(|mean| mean > 24.0);
    if suspicious == Some(true) {
        findings.push(Finding::make(
            "exif-thumbnail",
            "medium",
            format!(
                "EXIF thumbnail differs from the downscaled main image (mean abs diff {:.1}); possible edit or stale thumbnail",
                mean_abs_diff.unwrap_or(0.0)
            ),
        ));
    } else if suspicious == Some(false) {
        findings.push(Finding::make(
            "exif-thumbnail",
            "info",
            format!(
                "EXIF thumbnail is consistent with the main image (mean abs diff {:.1})",
                mean_abs_diff.unwrap_or(0.0)
            ),
        ));
    }
    ThumbnailReport {
        present: true,
        bytes: bytes.len() as u64,
        decoded: true,
        width: Some(width),
        height: Some(height),
        mean_abs_diff,
        max_abs_diff,
        suspicious,
        note: "Thumbnail comparison downsamples the main image to the thumbnail size and compares RGB pixels. A mismatch can be an edit or a stale thumbnail; a match does not prove the file is unedited.".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Error Level Analysis
// ---------------------------------------------------------------------------

fn analyze_ela(
    image: &image::DynamicImage,
    quality: u8,
    include_map: bool,
    findings: &mut Vec<ForensicFinding>,
) -> (Option<ElaReport>, Option<String>) {
    let original = image.to_rgb8();
    let width = original.width() as usize;
    let height = original.height() as usize;
    if width == 0 || height == 0 || width.saturating_mul(height) > MAX_PIXELS as usize {
        return (None, None);
    }
    let mut encoded = Vec::new();
    {
        let mut encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut encoded, quality);
        if encoder.encode_image(image).is_err() {
            return (None, None);
        }
    }
    let Ok(recompressed) = decode_image_bytes(&encoded) else {
        return (None, None);
    };
    let recompressed = recompressed.to_rgb8();
    if recompressed.dimensions() != original.dimensions() {
        return (None, None);
    }
    let mut histogram = [0u64; 256];
    let mut total = 0u64;
    let mut max_diff = 0u8;
    let mut high_diff = 0u64;
    let block = 16usize;
    let blocks_x = width.div_ceil(block);
    let blocks_y = height.div_ceil(block);
    let mut block_sum = vec![0u64; blocks_x.saturating_mul(blocks_y).min(MAX_ELA_BLOCKS)];
    let mut block_count = vec![0u64; block_sum.len()];
    for y in 0..height {
        for x in 0..width {
            let left = original.get_pixel(x as u32, y as u32);
            let right = recompressed.get_pixel(x as u32, y as u32);
            let mut pixel_diff = 0u8;
            for channel in 0..3 {
                let diff = left.0[channel].abs_diff(right.0[channel]);
                pixel_diff = pixel_diff.max(diff);
            }
            histogram[pixel_diff as usize] += 1;
            total += 1;
            max_diff = max_diff.max(pixel_diff);
            if pixel_diff > 32 {
                high_diff += 1;
            }
            let block_index = (y / block) * blocks_x + (x / block);
            if let Some(slot) = block_sum.get_mut(block_index) {
                *slot += u64::from(pixel_diff);
                block_count[block_index] += 1;
            }
        }
    }
    if total == 0 {
        return (None, None);
    }
    let mut weighted = 0u64;
    for (diff, count) in histogram.iter().enumerate() {
        weighted += diff as u64 * count;
    }
    let mean = weighted as f64 / total as f64;
    let p99_target = ((total as f64) * 0.99).ceil() as u64;
    let mut cumulative = 0u64;
    let mut p99 = 0u8;
    for (diff, count) in histogram.iter().enumerate() {
        cumulative += count;
        if cumulative >= p99_target {
            p99 = diff as u8;
            break;
        }
    }
    let mut block_max = 0f64;
    for (sum, count) in block_sum.iter().zip(block_count.iter()) {
        if *count > 0 {
            block_max = block_max.max(*sum as f64 / *count as f64);
        }
    }
    let report = ElaReport {
        quality,
        mean_abs_diff: mean,
        max_abs_diff: max_diff,
        p99_abs_diff: p99,
        high_diff_ratio: high_diff as f64 / total as f64,
        block_max,
        note: "ELA re-encodes the decoded image at a fixed JPEG quality and maps pixel differences. Bright regions can reflect edits, but sharp edges and smooth gradients also produce high residuals; ELA is a visual aid, not proof.".to_string(),
    };
    findings.push(Finding::make(
        "ela",
        "info",
        format!(
            "ELA at quality {quality}: mean diff {:.2}, p99 {}, max {}; inspect the heatmap for localized anomalies",
            mean, p99, max_diff
        ),
    ));
    let map = if include_map {
        Some(encode_ela_map(&block_sum, &block_count, blocks_x, blocks_y))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes))
    } else {
        None
    };
    (Some(report), map)
}

fn encode_ela_map(
    block_sum: &[u64],
    block_count: &[u64],
    blocks_x: usize,
    blocks_y: usize,
) -> Vec<u8> {
    if blocks_x == 0 || blocks_y == 0 {
        return Vec::new();
    }
    let scale = 4u32;
    let scale_usize = scale as usize;
    let out_width = (blocks_x * scale_usize) as u32;
    let out_height = (blocks_y * scale_usize) as u32;
    let mut out = image::RgbImage::new(out_width, out_height);
    for block_y in 0..blocks_y {
        for block_x in 0..blocks_x {
            let index = block_y * blocks_x + block_x;
            let (sum, count) = match (block_sum.get(index), block_count.get(index)) {
                (Some(sum), Some(count)) if *count > 0 => (*sum, *count),
                _ => (0, 1),
            };
            let mean = sum as f64 / count as f64;
            let amplified = ((mean * 8.0).min(255.0)) as u8;
            let color = image::Rgb([amplified, amplified / 2, 0]);
            for dy in 0..scale {
                for dx in 0..scale {
                    let px = (block_x as u32) * scale + dx as u32;
                    let py = (block_y as u32) * scale + dy as u32;
                    if px < out_width && py < out_height {
                        out.put_pixel(px, py, color);
                    }
                }
            }
        }
    }
    let mut png = Vec::new();
    let mut cursor = Cursor::new(&mut png);
    if out.write_to(&mut cursor, image::ImageFormat::Png).is_err() {
        return Vec::new();
    }
    png
}

// ---------------------------------------------------------------------------
// Trailing data and PNG structure
// ---------------------------------------------------------------------------

fn parse_png_end(input: &[u8]) -> Option<usize> {
    if !input.starts_with(PNG_SIGNATURE) || input.len() < 8 {
        return None;
    }
    let mut pos = 8usize;
    while pos + 12 <= input.len() {
        let length =
            u32::from_be_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]])
                as usize;
        let kind = &input[pos + 4..pos + 8];
        if !kind.iter().all(u8::is_ascii_alphabetic) {
            return None;
        }
        let end = pos.checked_add(12)?.checked_add(length)?;
        if end > input.len() {
            return None;
        }
        if kind == b"IEND" {
            return Some(end);
        }
        pos = end;
    }
    None
}

fn trailing_data(input: &[u8], start: usize) -> TrailingData {
    if start >= input.len() {
        return TrailingData::default();
    }
    let bytes = &input[start..];
    let sample = &bytes[..bytes.len().min(4096)];
    let printable = sample
        .iter()
        .filter(|&&byte| {
            byte == b'\n' || byte == b'\r' || byte == b'\t' || (0x20..=0x7E).contains(&byte)
        })
        .count();
    TrailingData {
        offset: start as u64,
        length: bytes.len() as u64,
        entropy: Some(crate::util::shannon_entropy(
            &bytes[..bytes.len().min(1024 * 1024)],
        )),
        printable_ratio: Some(printable as f64 / sample.len().max(1) as f64),
        recognized_signature: sniff_signature(bytes).map(str::to_string),
        sha256: Some(hash_bytes_with(HashAlgorithm::Sha256, bytes)),
    }
}

fn sniff_signature(bytes: &[u8]) -> Option<&'static str> {
    const SIGNATURES: &[(&[u8], &str)] = &[
        (&[0xFF, 0xD8, 0xFF], "jpeg"),
        (&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A], "png"),
        (b"GIF87a", "gif"),
        (b"GIF89a", "gif"),
        (b"%PDF-", "pdf"),
        (b"PK\x03\x04", "zip"),
        (b"7z\xBC\xAF\x27\x1C", "7z"),
        (b"Rar!\x1A\x07", "rar"),
        (b"SQLite format 3\0", "sqlite"),
        (b"\x7FELF", "elf"),
        (b"MZ", "pe"),
        (b"RIFF", "riff"),
        (b"II*\0", "tiff"),
        (b"MM\0*", "tiff"),
        (b"\x1F\x8B", "gzip"),
        (b"BZh", "bzip2"),
        (b"\xFD7zXZ\0", "xz"),
        (b"\x28\xB5\x2F\xFD", "zstd"),
    ];
    SIGNATURES
        .iter()
        .find(|(magic, _)| bytes.starts_with(magic))
        .map(|(_, name)| *name)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::BufferSource;

    fn test_image(width: u32, height: u32) -> image::RgbImage {
        let mut image = image::RgbImage::new(width, height);
        for y in 0..height {
            for x in 0..width {
                let pattern = if x < width / 2 { 40 } else { 200 };
                let r = ((x * 255) / width.max(1)) as u8;
                let g = ((y * 255) / height.max(1)) as u8;
                let b = if (x + y) % 7 == 0 { 255 } else { pattern };
                image.put_pixel(x, y, image::Rgb([r, g, b]));
            }
        }
        image
    }

    fn encode_jpeg(image: &image::RgbImage, quality: u8) -> Vec<u8> {
        let mut out = Vec::new();
        let mut encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality);
        encoder
            .encode_image(&image::DynamicImage::ImageRgb8(image.clone()))
            .unwrap();
        out
    }

    fn encode_png(image: &image::RgbImage) -> Vec<u8> {
        let mut out = Vec::new();
        image
            .write_to(&mut Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    }

    /// Build a minimal EXIF APP1 segment with IFD0 and an IFD1 pointing to a
    /// JPEG thumbnail. All offsets are relative to the TIFF header.
    fn exif_segment_with_thumbnail(thumbnail: &[u8]) -> Vec<u8> {
        let mut tiff = Vec::new();
        // Little-endian TIFF header.
        tiff.extend_from_slice(b"II");
        tiff.extend_from_slice(&42u16.to_le_bytes());
        tiff.extend_from_slice(&8u32.to_le_bytes()); // IFD0 at 8
                                                     // IFD0: zero entries, next IFD at 14.
        let ifd0_next = 14u32;
        tiff.extend_from_slice(&0u16.to_le_bytes());
        tiff.extend_from_slice(&ifd0_next.to_le_bytes());
        // IFD1 at 14: two entries (0x0201, 0x0202) + next offset.
        let entries = 2u16;
        let entries_end = 14usize + 2 + 2 * 12 + 4;
        let thumb_offset = entries_end as u32;
        tiff.extend_from_slice(&entries.to_le_bytes());
        // Tag 0x0201 JPEGInterchangeFormat, LONG, count 1, value = thumb_offset.
        tiff.extend_from_slice(&0x0201u16.to_le_bytes());
        tiff.extend_from_slice(&4u16.to_le_bytes());
        tiff.extend_from_slice(&1u32.to_le_bytes());
        tiff.extend_from_slice(&thumb_offset.to_le_bytes());
        // Tag 0x0202 JPEGInterchangeFormatLength.
        tiff.extend_from_slice(&0x0202u16.to_le_bytes());
        tiff.extend_from_slice(&4u16.to_le_bytes());
        tiff.extend_from_slice(&1u32.to_le_bytes());
        tiff.extend_from_slice(&(thumbnail.len() as u32).to_le_bytes());
        tiff.extend_from_slice(&0u32.to_le_bytes()); // no next IFD
        tiff.extend_from_slice(thumbnail);

        let mut payload = b"Exif\0\0".to_vec();
        payload.extend_from_slice(&tiff);
        let mut segment = vec![0xFF, 0xE1];
        segment.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        segment.extend_from_slice(&payload);
        segment
    }

    #[test]
    fn jpeg_report_estimates_quality_and_finds_quantization_tables() {
        let bytes = encode_jpeg(&test_image(64, 64), 75);
        let report = analyze_bytes(&bytes, &PhotoForensicsOptions::default()).unwrap();
        assert_eq!(report.format, "jpeg");
        assert_eq!(report.width, Some(64));
        assert_eq!(report.height, Some(64));
        let jpeg = report.jpeg.expect("jpeg report");
        assert!(!jpeg.quantization_tables.is_empty());
        assert!(!jpeg.nonstandard_quantization);
        let quality = jpeg.estimated_quality.expect("quality");
        assert!((70..=80).contains(&quality), "estimated quality {quality}");
        assert!(jpeg.benford.is_some());
        assert!(report.ela.is_some());
        assert!(report.lsb.is_some());
    }

    #[test]
    fn jpeg_trailing_data_is_detected_and_sniffed() {
        let mut bytes = encode_jpeg(&test_image(32, 32), 85);
        bytes.extend_from_slice(b"PK\x03\x04appended-payload");
        let report = analyze_bytes(&bytes, &PhotoForensicsOptions::default()).unwrap();
        assert_eq!(report.trailing_data.length, 20);
        assert_eq!(
            report.trailing_data.recognized_signature.as_deref(),
            Some("zip")
        );
        assert_eq!(report.trailing_data.offset, (bytes.len() - 20) as u64);
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.check == "trailing-data"));
    }

    #[test]
    fn exif_thumbnail_mismatch_is_flagged() {
        let main = encode_jpeg(&test_image(64, 64), 85);
        // Thumbnail is a contrasting image, so the comparison must differ.
        let thumb = encode_jpeg(
            &image::RgbImage::from_pixel(8, 8, image::Rgb([0, 0, 255])),
            80,
        );
        let segment = exif_segment_with_thumbnail(&thumb);
        let mut crafted = Vec::new();
        crafted.extend_from_slice(&main[..2]);
        crafted.extend_from_slice(&segment);
        crafted.extend_from_slice(&main[2..]);

        let report = analyze_bytes(&crafted, &PhotoForensicsOptions::default()).unwrap();
        let thumbnail = report.exif_thumbnail.expect("thumbnail report");
        assert!(thumbnail.present);
        assert!(thumbnail.decoded);
        assert_eq!(thumbnail.width, Some(8));
        assert!(thumbnail.mean_abs_diff.unwrap() > 24.0);
        assert_eq!(thumbnail.suspicious, Some(true));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.check == "exif-thumbnail"));
    }

    #[test]
    fn ela_heatmap_is_generated_when_requested() {
        let bytes = encode_jpeg(&test_image(32, 32), 90);
        let options = PhotoForensicsOptions {
            include_ela_map: true,
            ..PhotoForensicsOptions::default()
        };
        let report = analyze_bytes(&bytes, &options).unwrap();
        assert!(report.ela.is_some());
        let map = report.ela_map_png_base64.expect("ela map");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(map)
            .unwrap();
        assert!(decoded.starts_with(PNG_SIGNATURE));
    }

    #[test]
    fn png_lsb_and_trailing_analysis_work() {
        let mut bytes = encode_png(&test_image(32, 32));
        bytes.extend_from_slice(b"hidden trailing text");
        let report = analyze_bytes(&bytes, &PhotoForensicsOptions::default()).unwrap();
        assert_eq!(report.format, "png");
        assert!(report.jpeg.is_none());
        let lsb = report.lsb.expect("lsb report");
        assert!(lsb.pixels >= 1024);
        assert!((0.0..=1.0).contains(&lsb.p_value));
        assert_eq!(report.trailing_data.recognized_signature, None);
        assert_eq!(report.trailing_data.length, 20);
    }

    #[test]
    fn oversized_and_unknown_inputs_are_rejected() {
        let bytes = encode_jpeg(&test_image(16, 16), 80);
        let tiny_limit = PhotoForensicsOptions {
            max_input_bytes: 10,
            ..PhotoForensicsOptions::default()
        };
        assert!(analyze_bytes(&bytes, &tiny_limit).is_err());
        assert!(analyze_bytes(b"not an image", &PhotoForensicsOptions::default()).is_err());
        assert!(analyze_bytes(b"", &PhotoForensicsOptions::default()).is_err());
    }

    #[test]
    fn analyze_source_reads_only_the_requested_window() {
        let jpeg = encode_jpeg(&test_image(24, 24), 85);
        let mut container = vec![0xAAu8; 64];
        container.extend_from_slice(&jpeg);
        container.extend_from_slice(&[0xBBu8; 32]);
        let source = BufferSource::new(container);
        let report = analyze_source(
            &source,
            64,
            Some(jpeg.len() as u64),
            &PhotoForensicsOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, "jpeg");
        assert_eq!(report.input_size, jpeg.len() as u64);
        assert_eq!(report.sha256, hash_bytes_with(HashAlgorithm::Sha256, &jpeg));
        assert_eq!(report.trailing_data.length, 0);
    }

    #[test]
    fn chi_square_survival_sanity() {
        // Q(1, 0) = 1 and Q(1, large) is near zero for an exponential.
        assert!((gamma_q(1.0, 0.0) - 1.0).abs() < 1e-12);
        assert!(gamma_q(1.0, 20.0) < 1e-6);
        let median = gamma_q(1.0, std::f64::consts::LN_2);
        assert!((median - 0.5).abs() < 1e-9, "median {median}");
    }
}
