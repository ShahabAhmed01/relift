//! Bounded, read-only access to a candidate's logical bytes.
//!
//! The recovery writer copies whole files to disk. The local API and the web UI
//! also need to show *part* of a file that has not been recovered yet, which is
//! what this module provides: a logical-offset reader over every
//! [`DataLocation`] variant, including sparse runs, resident data and NTFS
//! LZNT1-compressed units.
//!
//! Reads are strictly bounded. A caller asks for a byte range, never "the whole
//! file", and the response can never exceed [`MAX_RANGE_READ`]. Nothing here
//! writes to the source or to the session.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt, OpenOptionsSyncExt};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions as CapabilityOpenOptions};

use crate::candidate::{Candidate, DataLocation, NtfsCompressedUnit, Segment};
use crate::error::{Error, Result};
use crate::source::ReadOnlySource;

/// Largest range one call will materialize. The HTTP layer serves larger files
/// in chunks and media players use `Range` requests, so this is not a file-size
/// limit.
pub const MAX_RANGE_READ: u64 = 16 * 1024 * 1024;

/// Read `length` logical bytes of `candidate` starting at `offset`.
///
/// The returned vector is shorter than `length` only at the end of the file.
/// `session_dir` is required for candidates whose content was decompressed out
/// of a container into the session (`DataLocation::Extracted`).
pub fn read_candidate_range(
    src: &dyn ReadOnlySource,
    session_dir: &Path,
    candidate: &Candidate,
    offset: u64,
    length: u64,
) -> Result<Vec<u8>> {
    if length > MAX_RANGE_READ {
        return Err(Error::invalid(format!(
            "range length {length} exceeds the {MAX_RANGE_READ}-byte API limit"
        )));
    }
    if offset > candidate.size {
        return Err(Error::invalid(format!(
            "range offset {offset} is beyond the candidate size {}",
            candidate.size
        )));
    }
    let available = candidate.size.saturating_sub(offset);
    let want = length.min(available);
    if want == 0 {
        return Ok(Vec::new());
    }
    match &candidate.data {
        DataLocation::None => Err(Error::invalid(
            "candidate has no locatable content (metadata only)",
        )),
        DataLocation::Resident { bytes } => {
            let start = offset as usize;
            let end = start
                .checked_add(want as usize)
                .ok_or_else(|| Error::invalid("resident range overflow"))?;
            let slice = bytes
                .get(start..end)
                .ok_or_else(|| Error::Corrupt("resident data is shorter than its size".into()))?;
            Ok(slice.to_vec())
        }
        DataLocation::Raw {
            offset: base,
            length: raw_length,
        } => {
            if offset > *raw_length || want > raw_length.saturating_sub(offset) {
                return Err(Error::Corrupt(format!(
                    "requested range exceeds the candidate's declared raw extent of {raw_length} bytes"
                )));
            }
            let source_offset = base
                .checked_add(offset)
                .ok_or_else(|| Error::Corrupt("raw candidate source offset overflow".into()))?;
            read_exact_range(src, source_offset, want)
        }
        DataLocation::Extents { extents } => {
            let segments: Vec<Segment> = extents
                .iter()
                .map(|extent| Segment::data(extent.offset, extent.length))
                .collect();
            read_segments(src, &segments, offset, want)
        }
        DataLocation::Segments { segments } => read_segments(src, segments, offset, want),
        DataLocation::NtfsCompressed { units } => read_compressed(src, units, offset, want),
        DataLocation::Extracted { path, length } => {
            let (mut file, full) = open_extracted_file(session_dir, path)?;
            let file_len = file
                .metadata()
                .map_err(|error| Error::Io {
                    offset: 0,
                    source: error,
                })?
                .len();
            let available = (*length).min(file_len);
            if offset > available {
                return Err(Error::Corrupt(format!(
                    "extracted member {} is shorter than the requested offset",
                    full.display()
                )));
            }
            let take = want.min(available - offset);
            file.seek(SeekFrom::Start(offset))
                .map_err(|error| Error::Io {
                    offset,
                    source: error,
                })?;
            let mut out = vec![0u8; take as usize];
            file.read_exact(&mut out).map_err(|error| Error::Io {
                offset,
                source: error,
            })?;
            Ok(out)
        }
    }
}

fn read_exact_range(src: &dyn ReadOnlySource, offset: u64, length: u64) -> Result<Vec<u8>> {
    let bytes = src.read_vec(offset, length)?;
    if bytes.len() as u64 != length {
        return Err(Error::UnexpectedEof {
            offset,
            wanted: length as usize,
            got: bytes.len(),
        });
    }
    Ok(bytes)
}

fn read_segments(
    src: &dyn ReadOnlySource,
    segments: &[Segment],
    offset: u64,
    want: u64,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(want as usize);
    let mut skip = offset;
    for segment in segments {
        if out.len() as u64 >= want {
            break;
        }
        let seg_len = segment.length();
        if skip >= seg_len {
            skip -= seg_len;
            continue;
        }
        let remaining = want - out.len() as u64;
        match segment {
            Segment::Data {
                offset: base,
                length,
            } => {
                let take = (*length - skip).min(remaining);
                let mut bytes = read_exact_range(src, base.saturating_add(skip), take)?;
                out.append(&mut bytes);
            }
            Segment::Zero { length } => {
                let take = (*length - skip).min(remaining);
                out.resize(out.len() + take as usize, 0);
            }
        }
        skip = 0;
    }
    if out.len() as u64 != want {
        return Err(Error::Corrupt(format!(
            "candidate data runs ended after {} of {want} requested bytes",
            out.len()
        )));
    }
    Ok(out)
}

fn read_compressed(
    src: &dyn ReadOnlySource,
    units: &[NtfsCompressedUnit],
    offset: u64,
    want: u64,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(want as usize);
    let mut base = 0u64;
    for unit in units {
        if out.len() as u64 >= want {
            break;
        }
        let unit_end = base.saturating_add(unit.logical);
        if offset >= unit_end {
            base = unit_end;
            continue;
        }
        let within = offset.saturating_sub(base);
        let decoded = decode_unit(src, unit)?;
        if decoded.len() as u64 != unit.logical {
            return Err(Error::Corrupt(format!(
                "NTFS compression unit decoded to {} bytes, expected {}",
                decoded.len(),
                unit.logical
            )));
        }
        let take = (unit.logical - within).min(want - out.len() as u64);
        out.extend_from_slice(&decoded[within as usize..(within + take) as usize]);
        base = unit_end;
    }
    if out.len() as u64 != want {
        return Err(Error::Corrupt(format!(
            "compressed data ended after {} of {want} requested bytes",
            out.len()
        )));
    }
    Ok(out)
}

pub(crate) fn decode_unit(src: &dyn ReadOnlySource, unit: &NtfsCompressedUnit) -> Result<Vec<u8>> {
    if unit.logical > crate::lznt1::MAX_OUTPUT as u64
        || unit.stored > crate::lznt1::MAX_OUTPUT as u64
    {
        return Err(Error::unsupported(format!(
            "NTFS compression unit exceeds the {}-byte preview limit",
            crate::lznt1::MAX_OUTPUT
        )));
    }
    let mut stored = Vec::with_capacity(unit.stored as usize);
    let mut declared_stored = 0u64;
    for segment in &unit.segments {
        declared_stored = declared_stored
            .checked_add(segment.length())
            .ok_or_else(|| Error::Corrupt("NTFS compressed segment total overflow".into()))?;
        if declared_stored > unit.stored || declared_stored as usize > crate::lznt1::MAX_OUTPUT {
            return Err(Error::Corrupt(
                "NTFS compressed segments exceed their declared stored size".into(),
            ));
        }
        match segment {
            Segment::Data { offset, length } => {
                let mut bytes = read_exact_range(src, *offset, *length)?;
                stored.append(&mut bytes);
            }
            Segment::Zero { length } => stored.resize(stored.len() + *length as usize, 0),
        }
    }
    if declared_stored != unit.stored {
        return Err(Error::Corrupt(format!(
            "NTFS compressed segments contain {declared_stored} bytes, expected {}",
            unit.stored
        )));
    }
    if stored.is_empty() {
        return Ok(vec![0u8; unit.logical as usize]);
    }
    let decoded = crate::lznt1::decompress(&stored, unit.logical as usize)
        .map_err(|error| Error::Corrupt(format!("NTFS LZNT1 decompression failed: {error}")))?;
    if decoded.len() as u64 != unit.logical {
        return Err(Error::Corrupt(format!(
            "NTFS compression unit decoded to {} bytes, expected {}",
            decoded.len(),
            unit.logical
        )));
    }
    Ok(decoded)
}

const MAX_EXTRACTED_PATH_BYTES: usize = 4096;
const MAX_EXTRACTED_PATH_DEPTH: usize = 64;

/// Open an extracted member without following either its final symlink or any
/// symlink in an intermediate component. Every path is validated and bounded
/// before capability-relative traversal begins.
pub(crate) fn open_extracted_file(session_dir: &Path, path: &str) -> Result<(File, PathBuf)> {
    let safe = safe_session_relative(path)?;
    let full = session_dir.join(&safe);
    let mut dir = Dir::open_ambient_dir(session_dir, ambient_authority()).map_err(|error| {
        Error::Other(format!(
            "extracted member {} is missing or unreadable: {error}",
            full.display()
        ))
    })?;
    let mut components = safe.components().peekable();
    while let Some(component) = components.next() {
        let std::path::Component::Normal(name) = component else {
            return Err(Error::Corrupt(format!(
                "validated extracted member path {} contains a non-normal component",
                full.display()
            )));
        };
        if components.peek().is_some() {
            dir = dir.open_dir_nofollow(name).map_err(|error| {
                Error::Other(format!(
                    "extracted member {} is missing or unreadable without following symlinks: {error}",
                    full.display()
                ))
            })?;
            continue;
        }

        match dir.symlink_metadata(name) {
            Ok(metadata) if !metadata.is_file() => {
                return Err(Error::Other(format!(
                    "extracted member {} is not a regular file; refusing to open it",
                    full.display()
                )))
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(Error::Other(format!(
                    "could not inspect extracted member {}: {error}",
                    full.display()
                )))
            }
        }
        let mut options = CapabilityOpenOptions::new();
        options.read(true).follow(FollowSymlinks::No).nonblock(true);
        let file = dir
            .open_with(name, &options)
            .map_err(|error| {
                Error::Other(format!(
                    "extracted member {} is missing or unreadable without following symlinks: {error}",
                    full.display()
                ))
            })?
            .into_std();
        if !file
            .metadata()
            .map_err(|error| Error::Io {
                offset: 0,
                source: error,
            })?
            .is_file()
        {
            return Err(Error::Other(format!(
                "extracted member {} is not a regular file; refusing to use it",
                full.display()
            )));
        }
        return Ok((file, full));
    }
    Err(Error::Corrupt(
        "validated extracted member path is empty".into(),
    ))
}

/// Validate a session-relative extracted-member path. A session file is
/// untrusted input, so absolute paths, traversal components, Windows prefixes,
/// and unreasonably deep or large paths are rejected.
pub(crate) fn safe_session_relative(path: &str) -> Result<PathBuf> {
    if path.len() > MAX_EXTRACTED_PATH_BYTES {
        return Err(Error::invalid(format!(
            "extracted member path exceeds {MAX_EXTRACTED_PATH_BYTES} bytes"
        )));
    }
    let bytes = path.as_bytes();
    let windows_prefixed = path.starts_with('\\')
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':');
    let candidate = Path::new(path);
    if candidate.is_absolute() || windows_prefixed {
        return Err(Error::invalid(format!(
            "extracted member path {path:?} must be relative"
        )));
    }
    let mut out = PathBuf::new();
    let mut depth = 0usize;
    for component in candidate.components() {
        match component {
            std::path::Component::Normal(part) => {
                depth += 1;
                if depth > MAX_EXTRACTED_PATH_DEPTH {
                    return Err(Error::invalid(format!(
                        "extracted member path exceeds {MAX_EXTRACTED_PATH_DEPTH} components"
                    )));
                }
                out.push(part);
            }
            _ => {
                return Err(Error::invalid(format!(
                    "extracted member path {path:?} contains a traversal component"
                )))
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(Error::invalid("extracted member path is empty"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::candidate::{Confidence, ConfidenceLabel, NtfsCompressedUnit, RecoveryMethod};
    use crate::source::BufferSource;

    fn candidate(size: u64, data: DataLocation) -> Candidate {
        Candidate::new(
            "test.bin",
            size,
            "bin",
            data,
            RecoveryMethod::Metadata,
            Confidence::new(ConfidenceLabel::Verified, 100, vec![]),
            "test",
        )
    }

    fn zero_units() -> Vec<u8> {
        let mut out = Vec::new();
        for _ in 0..2 {
            out.extend_from_slice(&0xb005u16.to_le_bytes());
            out.extend_from_slice(&[0x08, 0, 0, 0, 0xfa, 0x0f]);
        }
        out
    }

    #[test]
    fn reads_resident_and_raw_ranges() {
        let src = BufferSource::new(b"0123456789".to_vec());
        let resident = candidate(10, DataLocation::resident(b"0123456789".to_vec()));
        assert_eq!(
            read_candidate_range(&src, Path::new("."), &resident, 3, 4).unwrap(),
            b"3456"
        );
        assert_eq!(
            read_candidate_range(&src, Path::new("."), &resident, 8, 50).unwrap(),
            b"89"
        );

        let raw = candidate(10, DataLocation::raw(0, 10));
        assert_eq!(
            read_candidate_range(&src, Path::new("."), &raw, 5, 5).unwrap(),
            b"56789"
        );
    }

    #[test]
    fn reads_across_sparse_segments() {
        let src = BufferSource::new(b"AAAABBBB".to_vec());
        let c = candidate(
            12,
            DataLocation::segments(vec![
                Segment::data(0, 4),
                Segment::zero(4),
                Segment::data(4, 4),
            ]),
        );
        assert_eq!(
            read_candidate_range(&src, Path::new("."), &c, 2, 8).unwrap(),
            b"AA\0\0\0\0BB"
        );
        assert_eq!(
            read_candidate_range(&src, Path::new("."), &c, 10, 8).unwrap(),
            b"BB"
        );
    }

    #[test]
    fn malicious_compressed_units_are_rejected_before_allocation() {
        let source = crate::source::BufferSource::new(Vec::new());
        let unit = crate::candidate::NtfsCompressedUnit {
            segments: Vec::new(),
            stored: 0,
            logical: u64::MAX,
        };
        assert!(decode_unit(&source, &unit).is_err());

        let inconsistent = crate::candidate::NtfsCompressedUnit {
            segments: vec![crate::candidate::Segment::zero(128)],
            stored: 1,
            logical: 128,
        };
        assert!(decode_unit(&source, &inconsistent).is_err());
    }

    #[test]
    fn decompresses_ntfs_units_for_a_range() {
        let stored = zero_units();
        let src = BufferSource::new(stored.clone());
        let unit = NtfsCompressedUnit {
            segments: vec![Segment::data(0, stored.len() as u64)],
            stored: stored.len() as u64,
            logical: 8192,
        };
        let c = candidate(8192, DataLocation::ntfs_compressed(vec![unit]));
        let out = read_candidate_range(&src, Path::new("."), &c, 4090, 12).unwrap();
        assert_eq!(out, vec![0u8; 12]);
        assert_eq!(
            read_candidate_range(&src, Path::new("."), &c, 8180, 100)
                .unwrap()
                .len(),
            12
        );
    }

    #[test]
    fn rejects_out_of_range_and_unlocatable_requests() {
        let src = BufferSource::new(vec![0u8; 16]);
        let none = candidate(10, DataLocation::None);
        assert!(read_candidate_range(&src, Path::new("."), &none, 0, 1).is_err());
        let raw = candidate(10, DataLocation::raw(0, 10));
        assert!(read_candidate_range(&src, Path::new("."), &raw, 11, 1).is_err());
        assert!(read_candidate_range(&src, Path::new("."), &raw, 0, MAX_RANGE_READ + 1).is_err());

        let source = BufferSource::new(b"AAAABBBB".to_vec());
        let inconsistent = candidate(8, DataLocation::raw(0, 4));
        assert!(read_candidate_range(&source, Path::new("."), &inconsistent, 0, 8).is_err());
        assert_eq!(
            read_candidate_range(&source, Path::new("."), &inconsistent, 0, 4).unwrap(),
            b"AAAA"
        );
    }

    #[test]
    fn reads_a_regular_extracted_member() {
        let temp = tempfile::tempdir().unwrap();
        let session = temp.path().join("session");
        std::fs::create_dir_all(session.join("embedded")).unwrap();
        std::fs::write(session.join("embedded/member.bin"), b"012345").unwrap();
        let src = BufferSource::new(Vec::new());
        let extracted = candidate(
            6,
            DataLocation::Extracted {
                path: "embedded/member.bin".into(),
                length: 6,
            },
        );

        assert_eq!(
            read_candidate_range(&src, &session, &extracted, 2, 3).unwrap(),
            b"234"
        );
    }

    #[test]
    fn extracted_paths_cannot_escape_the_session() {
        assert!(safe_session_relative("../secret").is_err());
        assert!(safe_session_relative("C:\\secret").is_err());
        assert!(safe_session_relative("embedded/member.bin").is_ok());

        let too_deep = (0..=MAX_EXTRACTED_PATH_DEPTH)
            .map(|index| format!("d{index}"))
            .collect::<Vec<_>>()
            .join("/");
        assert!(safe_session_relative(&too_deep).is_err());
        assert!(safe_session_relative(&"a".repeat(MAX_EXTRACTED_PATH_BYTES + 1)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn extracted_reads_reject_final_and_intermediate_symlinks() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let session = temp.path().join("session");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&session).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("member.bin"), b"secret").unwrap();
        symlink(&outside, session.join("embedded")).unwrap();
        let src = BufferSource::new(Vec::new());
        let extracted = candidate(
            6,
            DataLocation::Extracted {
                path: "embedded/member.bin".into(),
                length: 6,
            },
        );

        let parent_error = read_candidate_range(&src, &session, &extracted, 0, 6).unwrap_err();
        assert!(
            parent_error
                .to_string()
                .contains("without following symlinks"),
            "{parent_error}"
        );

        std::fs::remove_file(session.join("embedded")).unwrap();
        std::fs::create_dir(session.join("embedded")).unwrap();
        symlink(
            outside.join("member.bin"),
            session.join("embedded/member.bin"),
        )
        .unwrap();
        let final_error = read_candidate_range(&src, &session, &extracted, 0, 6).unwrap_err();
        assert!(
            final_error.to_string().contains("not a regular file"),
            "{final_error}"
        );
        assert_eq!(
            std::fs::read(outside.join("member.bin")).unwrap(),
            b"secret"
        );
    }
}
