//! Minimal EXIF metadata extraction from JPEG and TIFF files.
//!
//! Carved photos have no filesystem metadata, but most cameras still embed the
//! capture time, device model and GPS position in an EXIF APP1 segment. Relift
//! extracts those fields so a carved JPEG is not an anonymous blob: the note is
//! attached to the candidate and `relift exif` can build a capture-time map of a
//! recovered photo set.
//!
//! The parser is bounds-checked and deliberately small: IFD0, the Exif sub-IFD
//! and the GPS sub-IFD, with a hard entry cap and no allocation proportional to
//! attacker-supplied counts.

use crate::error::Result;
use crate::source::ReadOnlySource;

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct ExifMetadata {
    pub make: Option<String>,
    pub model: Option<String>,
    pub orientation: Option<u16>,
    pub datetime: Option<String>,
    pub datetime_original: Option<String>,
    pub pixel_width: Option<u32>,
    pub pixel_height: Option<u32>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub altitude: Option<f64>,
}

impl ExifMetadata {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Capture time, preferring DateTimeOriginal.
    pub fn captured_at(&self) -> Option<&str> {
        self.datetime_original
            .as_deref()
            .or(self.datetime.as_deref())
    }

    pub fn device(&self) -> Option<String> {
        match (&self.make, &self.model) {
            (Some(make), Some(model)) => {
                if model
                    .to_ascii_lowercase()
                    .starts_with(&make.to_ascii_lowercase())
                {
                    Some(model.clone())
                } else {
                    Some(format!("{make} {model}"))
                }
            }
            (Some(make), None) => Some(make.clone()),
            (None, Some(model)) => Some(model.clone()),
            (None, None) => None,
        }
    }

    /// One-line provenance note for a candidate.
    pub fn summary(&self) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(captured) = self.captured_at() {
            parts.push(captured.to_string());
        }
        if let Some(device) = self.device() {
            parts.push(device);
        }
        if let (Some(latitude), Some(longitude)) = (self.latitude, self.longitude) {
            parts.push(format!("GPS {latitude:.6},{longitude:.6}"));
        } else if let Some(altitude) = self.altitude {
            parts.push(format!("altitude {altitude:.1} m"));
        }
        if parts.is_empty() {
            None
        } else {
            Some(format!("EXIF: {}", parts.join(", ")))
        }
    }

    /// Validated WGS-84 latitude/longitude pair, when both are present.
    pub fn gps_coordinates(&self) -> Option<(f64, f64)> {
        let latitude = self.latitude?;
        let longitude = self.longitude?;
        if latitude.is_finite()
            && longitude.is_finite()
            && (-90.0..=90.0).contains(&latitude)
            && (-180.0..=180.0).contains(&longitude)
        {
            Some((latitude, longitude))
        } else {
            None
        }
    }

    /// Render the GPS fix as a GPX 1.1 waypoint document.
    ///
    /// Capture time is emitted as recorded by EXIF; EXIF timestamps carry no
    /// timezone, so no zone suffix is invented. Returns `None` when no valid
    /// latitude/longitude pair is present.
    pub fn gps_gpx(&self) -> Option<String> {
        let (latitude, longitude) = self.gps_coordinates()?;
        let name = self
            .device()
            .unwrap_or_else(|| "Relift EXIF waypoint".to_string());
        let mut waypoint = format!(
            "    <wpt lat=\"{latitude:.6}\" lon=\"{longitude:.6}\">\n"
        );
        if let Some(altitude) = self.altitude.filter(|value| value.is_finite()) {
            waypoint.push_str(&format!("      <ele>{altitude:.2}</ele>\n"));
        }
        if let Some(captured) = self.captured_at() {
            waypoint.push_str(&format!(
                "      <time>{}</time>\n",
                xml_escape(captured)
            ));
        }
        waypoint.push_str(&format!("      <name>{}</name>\n", xml_escape(&name)));
        waypoint.push_str("    </wpt>\n");
        Some(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <gpx version=\"1.1\" creator=\"Relift\" xmlns=\"http://www.topografix.com/GPX/1/1\">\n\
             {waypoint}\
             </gpx>\n"
        ))
    }

    /// Render the GPS fix as a GeoJSON Feature with a Point geometry.
    ///
    /// Coordinates are `[longitude, latitude]` in WGS-84. Altitude, capture
    /// time, device and camera fields are emitted as feature properties.
    /// Returns `None` when no valid latitude/longitude pair is present.
    pub fn gps_geojson(&self) -> Option<String> {
        let (latitude, longitude) = self.gps_coordinates()?;
        let mut properties = serde_json::Map::new();
        if let Some(altitude) = self.altitude.filter(|value| value.is_finite()) {
            properties.insert("altitude".into(), serde_json::json!(altitude));
        }
        if let Some(captured) = self.captured_at() {
            properties.insert("captured_at".into(), serde_json::json!(captured));
        }
        if let Some(device) = self.device() {
            properties.insert("device".into(), serde_json::json!(device));
        }
        if let Some(make) = &self.make {
            properties.insert("make".into(), serde_json::json!(make));
        }
        if let Some(model) = &self.model {
            properties.insert("model".into(), serde_json::json!(model));
        }
        let feature = serde_json::json!({
            "type": "Feature",
            "geometry": {
                "type": "Point",
                "coordinates": [longitude, latitude]
            },
            "properties": properties
        });
        serde_json::to_string_pretty(&feature).ok()
    }
}

fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Parse an in-memory JPEG or TIFF file's EXIF metadata.
pub fn parse(data: &[u8]) -> Option<ExifMetadata> {
    if data.starts_with(&[0xFF, 0xD8]) {
        let tiff = find_exif_segment(data)?;
        parse_tiff(tiff)
    } else if data.starts_with(b"II*\0") || data.starts_with(b"MM\0*") {
        parse_tiff(data)
    } else {
        None
    }
}

/// Read at most `max_bytes` from `src` at `start` and parse EXIF from it.
pub fn read(src: &dyn ReadOnlySource, start: u64, max_bytes: u64) -> Result<Option<ExifMetadata>> {
    let limit = (src.len().saturating_sub(start)).min(max_bytes);
    if limit < 8 {
        return Ok(None);
    }
    let data = src.read_vec(start, limit)?;
    Ok(parse(&data))
}

fn find_exif_segment(data: &[u8]) -> Option<&[u8]> {
    let mut pos = 2usize;
    while pos + 4 <= data.len() {
        if data[pos] != 0xFF {
            return None;
        }
        let marker = data[pos + 1];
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
        let length = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        if length < 2 || pos + 2 + length > data.len() {
            return None;
        }
        let payload = &data[pos + 4..pos + 2 + length];
        if marker == 0xE1 && payload.starts_with(b"Exif\0\0") {
            return Some(&payload[6..]);
        }
        pos += 2 + length;
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, data: &[u8], offset: usize) -> Option<u16> {
        let bytes = data.get(offset..offset.checked_add(2)?)?;
        Some(match self {
            Self::Little => u16::from_le_bytes([bytes[0], bytes[1]]),
            Self::Big => u16::from_be_bytes([bytes[0], bytes[1]]),
        })
    }

    fn u32(self, data: &[u8], offset: usize) -> Option<u32> {
        let bytes = data.get(offset..offset.checked_add(4)?)?;
        Some(match self {
            Self::Little => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            Self::Big => u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        })
    }
}

fn parse_tiff(tiff: &[u8]) -> Option<ExifMetadata> {
    let endian = match tiff.get(0..2)? {
        b"II" => Endian::Little,
        b"MM" => Endian::Big,
        _ => return None,
    };
    if endian.u16(tiff, 2)? != 42 {
        return None;
    }
    let ifd0 = endian.u32(tiff, 4)? as usize;
    let mut metadata = ExifMetadata::default();
    let mut exif_ifd = None;
    let mut gps_ifd = None;
    read_ifd(tiff, endian, ifd0, |tag, entry| match tag {
        0x010F => metadata.make = ascii_value(entry),
        0x0110 => metadata.model = ascii_value(entry),
        0x0112 => metadata.orientation = short_value(endian, entry),
        0x0132 => metadata.datetime = ascii_value(entry).map(normalize_exif_datetime),
        0x8769 => exif_ifd = long_value(endian, entry).map(|value| value as usize),
        0x8825 => gps_ifd = long_value(endian, entry).map(|value| value as usize),
        _ => {}
    });
    if let Some(offset) = exif_ifd {
        read_ifd(tiff, endian, offset, |tag, entry| match tag {
            0x9003 => {
                metadata.datetime_original = ascii_value(entry).map(normalize_exif_datetime);
            }
            0x9004 if metadata.datetime_original.is_none() => {
                metadata.datetime_original = ascii_value(entry).map(normalize_exif_datetime);
            }
            0xA002 => {
                metadata.pixel_width =
                    long_value(endian, entry).or_else(|| short_value(endian, entry).map(u32::from))
            }
            0xA003 => {
                metadata.pixel_height =
                    long_value(endian, entry).or_else(|| short_value(endian, entry).map(u32::from))
            }
            _ => {}
        });
    }
    if let Some(offset) = gps_ifd {
        let mut latitude_ref = None;
        let mut longitude_ref = None;
        let mut latitude = None;
        let mut longitude = None;
        let mut altitude_ref = 0u8;
        let mut altitude = None;
        read_ifd(tiff, endian, offset, |tag, entry| match tag {
            0x0001 => latitude_ref = ascii_value(entry),
            0x0002 => latitude = rational_triplet(endian, entry),
            0x0003 => longitude_ref = ascii_value(entry),
            0x0004 => longitude = rational_triplet(endian, entry),
            0x0005 => altitude_ref = entry.bytes.first().copied().unwrap_or(0),
            0x0006 => altitude = rational_value(endian, entry),
            _ => {}
        });
        if let Some(value) = latitude {
            let signed = if latitude_ref.as_deref() == Some("S") {
                -value
            } else {
                value
            };
            if (-90.0..=90.0).contains(&signed) {
                metadata.latitude = Some(signed);
            }
        }
        if let Some(value) = longitude {
            let signed = if longitude_ref.as_deref() == Some("W") {
                -value
            } else {
                value
            };
            if (-180.0..=180.0).contains(&signed) {
                metadata.longitude = Some(signed);
            }
        }
        if let Some(value) = altitude {
            metadata.altitude = Some(if altitude_ref == 1 { -value } else { value });
        }
    }
    if metadata.is_empty() {
        None
    } else {
        Some(metadata)
    }
}

struct Entry<'a> {
    bytes: &'a [u8],
}

const MAX_IFD_ENTRIES: usize = 512;

fn read_ifd<'a>(
    tiff: &'a [u8],
    endian: Endian,
    offset: usize,
    mut visit: impl FnMut(u16, &Entry<'a>),
) {
    let Some(count) = endian.u16(tiff, offset) else {
        return;
    };
    let count = count as usize;
    if count > MAX_IFD_ENTRIES {
        return;
    }
    for index in 0..count {
        let Some(base) = offset
            .checked_add(2)
            .and_then(|base| base.checked_add(index * 12))
        else {
            return;
        };
        let (Some(tag), Some(ty), Some(value_count)) = (
            endian.u16(tiff, base),
            endian.u16(tiff, base + 2),
            endian.u32(tiff, base + 4),
        ) else {
            return;
        };
        let Some(type_size) = type_size(ty) else {
            continue;
        };
        let Some(size) = type_size.checked_mul(value_count as usize) else {
            continue;
        };
        let value_at = if size <= 4 {
            base + 8
        } else {
            match endian.u32(tiff, base + 8) {
                Some(value) => value as usize,
                None => continue,
            }
        };
        let Some(end) = value_at.checked_add(size) else {
            continue;
        };
        let Some(bytes) = tiff.get(value_at..end) else {
            continue;
        };
        visit(tag, &Entry { bytes });
    }
}

fn type_size(ty: u16) -> Option<usize> {
    match ty {
        1 | 2 | 6 | 7 => Some(1),
        3 | 8 => Some(2),
        4 | 9 | 11 => Some(4),
        5 | 10 | 12 => Some(8),
        _ => None,
    }
}

fn ascii_value(entry: &Entry<'_>) -> Option<String> {
    let end = entry
        .bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(entry.bytes.len());
    let text = String::from_utf8_lossy(&entry.bytes[..end])
        .trim()
        .to_string();
    if text.is_empty() || text.len() > 256 {
        None
    } else {
        Some(text)
    }
}

fn short_value(endian: Endian, entry: &Entry<'_>) -> Option<u16> {
    endian.u16(entry.bytes, 0)
}

fn long_value(endian: Endian, entry: &Entry<'_>) -> Option<u32> {
    endian.u32(entry.bytes, 0)
}

fn rational_value(endian: Endian, entry: &Entry<'_>) -> Option<f64> {
    let numerator = endian.u32(entry.bytes, 0)? as f64;
    let denominator = endian.u32(entry.bytes, 4)? as f64;
    if denominator == 0.0 {
        return None;
    }
    let value = numerator / denominator;
    if value.is_finite() {
        Some(value)
    } else {
        None
    }
}

fn rational_triplet(endian: Endian, entry: &Entry<'_>) -> Option<f64> {
    if entry.bytes.len() < 24 {
        return None;
    }
    let degrees = rational_value(
        endian,
        &Entry {
            bytes: &entry.bytes[0..8],
        },
    )?;
    let minutes = rational_value(
        endian,
        &Entry {
            bytes: &entry.bytes[8..16],
        },
    )?;
    let seconds = rational_value(
        endian,
        &Entry {
            bytes: &entry.bytes[16..24],
        },
    )?;
    if !(0.0..60.0).contains(&minutes) || !(0.0..60.0).contains(&seconds) {
        return None;
    }
    Some(degrees + minutes / 60.0 + seconds / 3600.0)
}

/// Normalize `YYYY:MM:DD HH:MM:SS` to ISO 8601 without changing anything else.
fn normalize_exif_datetime(value: String) -> String {
    let bytes = value.as_bytes();
    if bytes.len() >= 19 && bytes[4] == b':' && bytes[7] == b':' && bytes[10] == b' ' {
        let mut normalized = value;
        normalized.replace_range(4..5, "-");
        normalized.replace_range(7..8, "-");
        normalized.replace_range(10..11, "T");
        normalized
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_entry(data: &mut Vec<u8>, tag: u16, ty: u16, count: u32, value: u32) {
        data.extend_from_slice(&tag.to_le_bytes());
        data.extend_from_slice(&ty.to_le_bytes());
        data.extend_from_slice(&count.to_le_bytes());
        data.extend_from_slice(&value.to_le_bytes());
    }

    fn push_triplet(data: &mut Vec<u8>, degrees: u32, minutes: u32, seconds: u32) {
        for (numerator, denominator) in [(degrees, 1u32), (minutes, 1), (seconds, 1)] {
            data.extend_from_slice(&numerator.to_le_bytes());
            data.extend_from_slice(&denominator.to_le_bytes());
        }
    }

    fn build_tiff() -> Vec<u8> {
        // Little-endian TIFF with IFD0 (Make, Model, ExifIFD, GPSIFD), an Exif
        // IFD with DateTimeOriginal, and a GPS IFD with a coordinate.
        let mut data = Vec::new();
        data.extend_from_slice(b"II*\0");
        data.extend_from_slice(&8u32.to_le_bytes());

        // IFD0 at offset 8.
        data.extend_from_slice(&4u16.to_le_bytes());
        push_entry(&mut data, 0x010F, 2, 8, 0); // Make
        push_entry(&mut data, 0x0110, 2, 8, 0); // Model
        push_entry(&mut data, 0x8769, 4, 1, 0); // Exif IFD
        push_entry(&mut data, 0x8825, 4, 1, 0); // GPS IFD
        data.extend_from_slice(&0u32.to_le_bytes()); // next IFD

        let make_at = data.len() as u32;
        data.extend_from_slice(b"TestCam\0");
        let model_at = data.len() as u32;
        data.extend_from_slice(b"Model X\0");

        // Exif sub-IFD.
        let exif_ifd_at = data.len() as u32;
        data.extend_from_slice(&2u16.to_le_bytes());
        push_entry(&mut data, 0x9003, 2, 20, 0); // DateTimeOriginal
        push_entry(&mut data, 0xA002, 4, 1, 4032); // pixel width
        data.extend_from_slice(&0u32.to_le_bytes());
        let datetime_at = data.len() as u32;
        data.extend_from_slice(b"2023:05:01 12:34:56\0");

        // GPS sub-IFD.
        let gps_ifd_at = data.len() as u32;
        data.extend_from_slice(&4u16.to_le_bytes());
        push_entry(&mut data, 0x0001, 2, 2, u32::from_le_bytes([b'N', 0, 0, 0]));
        push_entry(&mut data, 0x0002, 5, 3, 0); // latitude triplet
        push_entry(&mut data, 0x0003, 2, 2, u32::from_le_bytes([b'W', 0, 0, 0]));
        push_entry(&mut data, 0x0004, 5, 3, 0); // longitude triplet
        data.extend_from_slice(&0u32.to_le_bytes());
        let latitude_at = data.len() as u32;
        push_triplet(&mut data, 51, 30, 26);
        let longitude_at = data.len() as u32;
        push_triplet(&mut data, 0, 7, 39);

        // Patch the value offsets now that all payloads have a final address.
        let mut patch = |at: usize, value: u32| {
            data[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        patch(8 + 2 + 8, make_at);
        patch(8 + 2 + 12 + 8, model_at);
        patch(8 + 2 + 24 + 8, exif_ifd_at);
        patch(8 + 2 + 36 + 8, gps_ifd_at);
        patch(exif_ifd_at as usize + 2 + 8, datetime_at);
        patch(gps_ifd_at as usize + 2 + 12 + 8, latitude_at);
        patch(gps_ifd_at as usize + 2 + 36 + 8, longitude_at);
        data
    }

    #[test]
    fn parses_minimal_tiff_with_one_make_entry() {
        let mut tiff = Vec::new();
        tiff.extend_from_slice(b"II*\0");
        tiff.extend_from_slice(&8u32.to_le_bytes());
        tiff.extend_from_slice(&1u16.to_le_bytes());
        push_entry(&mut tiff, 0x010F, 2, 6, 26);
        tiff.extend_from_slice(&0u32.to_le_bytes());
        tiff.extend_from_slice(b"Canon\0");
        let metadata = parse(&tiff).expect("minimal tiff");
        assert_eq!(metadata.make.as_deref(), Some("Canon"));
    }

    #[test]
    fn parses_core_and_gps_fields() {
        let tiff = build_tiff();
        let metadata = parse(&tiff).expect("tiff exif");
        assert_eq!(metadata.make.as_deref(), Some("TestCam"));
        assert_eq!(metadata.model.as_deref(), Some("Model X"));
        assert_eq!(
            metadata.datetime_original.as_deref(),
            Some("2023-05-01T12:34:56")
        );
        assert_eq!(metadata.pixel_width, Some(4032));
        let latitude = metadata.latitude.unwrap();
        let longitude = metadata.longitude.unwrap();
        assert!((latitude - 51.5072).abs() < 0.001, "{latitude}");
        assert!((longitude - -0.1275).abs() < 0.001, "{longitude}");
        let summary = metadata.summary().unwrap();
        assert!(summary.contains("TestCam Model X"), "{summary}");
    }

    #[test]
    fn parses_jpeg_wrapper() {
        let tiff = build_tiff();
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
        let payload_len = (tiff.len() + 8) as u16;
        jpeg.extend_from_slice(&payload_len.to_be_bytes());
        jpeg.extend_from_slice(b"Exif\0\0");
        jpeg.extend_from_slice(&tiff);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);
        let metadata = parse(&jpeg).expect("jpeg exif");
        assert_eq!(metadata.make.as_deref(), Some("TestCam"));
    }

    #[test]
    fn rejects_truncated_offsets() {
        let mut tiff = build_tiff();
        tiff.truncate(40);
        assert!(parse(&tiff).is_none());
    }

    #[test]
    fn exports_gpx_and_geojson_for_gps_fix() {
        let metadata = parse(&build_tiff()).expect("tiff exif");
        assert!(metadata.gps_coordinates().is_some());
        let gpx = metadata.gps_gpx().expect("gpx");
        assert!(gpx.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(gpx.contains("xmlns=\"http://www.topografix.com/GPX/1/1\""));
        assert!(gpx.contains("lat=\"51.507222\" lon=\"-0.127500\""), "{gpx}");
        assert!(gpx.contains("<name>TestCam Model X</name>"), "{gpx}");
        assert!(
            gpx.contains("<time>2023-05-01T12:34:56</time>"),
            "{gpx}"
        );

        let geojson = metadata.gps_geojson().expect("geojson");
        let value: serde_json::Value = serde_json::from_str(&geojson).unwrap();
        assert_eq!(value["type"], "Feature");
        assert_eq!(value["geometry"]["type"], "Point");
        let longitude = value["geometry"]["coordinates"][0].as_f64().unwrap();
        let latitude = value["geometry"]["coordinates"][1].as_f64().unwrap();
        assert!((longitude - -0.1275).abs() < 0.001, "{longitude}");
        assert!((latitude - 51.507222).abs() < 0.001, "{latitude}");
        assert_eq!(value["properties"]["captured_at"], "2023-05-01T12:34:56");
        assert_eq!(value["properties"]["device"], "TestCam Model X");
    }

    #[test]
    fn gps_export_escapes_xml_and_omits_missing_fix() {
        let metadata = parse(&build_tiff()).expect("tiff exif");
        let mut escaped = metadata.clone();
        escaped.model = Some("A&B <Cam>".into());
        let gpx = escaped.gps_gpx().unwrap();
        assert!(gpx.contains("TestCam A&amp;B &lt;Cam&gt;"), "{gpx}");
        let geojson = escaped.gps_geojson().unwrap();
        assert!(geojson.contains("A&amp;B") || geojson.contains("A&B"));
        let parsed: serde_json::Value = serde_json::from_str(&geojson).unwrap();
        assert_eq!(parsed["properties"]["model"], "A&B <Cam>");

        let no_gps = ExifMetadata {
            make: Some("TestCam".into()),
            ..ExifMetadata::default()
        };
        assert!(no_gps.gps_gpx().is_none());
        assert!(no_gps.gps_geojson().is_none());
        let mut invalid = metadata;
        invalid.latitude = Some(91.0);
        assert!(invalid.gps_gpx().is_none());
    }
}
