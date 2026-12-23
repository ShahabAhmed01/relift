//! Content-hash deduplication for recovered files and host directories.
//!
//! Metadata recovery and carving can produce the same content more than once
//! (for example, a carved copy of a file that also had a deleted directory
//! entry, or two recovered folders that overlap). This module groups
//! byte-identical files by SHA-256 so a user can see how much space duplicate
//! copies consume, or move the extra copies into a separate folder while
//! keeping the first deterministic path.
//!
//! The scanner never follows symbolic links, sorts every input path so the
//! "keep" choice is deterministic, and only hashes files whose size matches
//! another file. It is read-only until [`move_duplicates`] is called
//! explicitly.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::Serialize;

use crate::error::{Error, Result};

/// Default cap on files collected for one deduplication scan.
pub const DEFAULT_MAX_DEDUP_FILES: usize = 200_000;

/// Options for [`scan_dedup`].
#[derive(Debug, Clone)]
pub struct DedupOptions {
    /// Descend into subdirectories.
    pub recursive: bool,
    /// Ignore files smaller than this many bytes (0 includes empty files).
    pub min_size: u64,
    /// Stop collecting after this many files and mark the report truncated.
    pub max_files: usize,
}

impl Default for DedupOptions {
    fn default() -> Self {
        Self {
            recursive: false,
            min_size: 0,
            max_files: DEFAULT_MAX_DEDUP_FILES,
        }
    }
}

/// One group of byte-identical files.
#[derive(Debug, Clone, Serialize)]
pub struct DuplicateGroup {
    pub sha256: String,
    pub size: u64,
    /// The first path in sorted order; this is the copy that is kept.
    pub keep: String,
    /// All paths in the group, including `keep`, sorted.
    pub files: Vec<String>,
    /// Number of extra copies beyond the kept one.
    pub duplicate_files: usize,
    /// Bytes that could be freed by removing or moving the extra copies.
    pub reclaimable_bytes: u64,
}

/// Result of scanning one or more paths for duplicate content.
#[derive(Debug, Clone, Serialize)]
pub struct DedupReport {
    pub roots: Vec<String>,
    pub files_collected: usize,
    pub bytes_collected: u64,
    pub files_hashed: usize,
    pub duplicate_groups: Vec<DuplicateGroup>,
    pub duplicate_files: usize,
    pub duplicate_bytes: u64,
    pub reclaimable_bytes: u64,
    pub truncated: bool,
    pub notes: Vec<String>,
}

/// One file moved by [`move_duplicates`].
#[derive(Debug, Clone, Serialize)]
pub struct MovedDuplicate {
    pub from: String,
    pub to: String,
}

/// Result of moving duplicate copies into a separate directory.
#[derive(Debug, Clone, Serialize)]
pub struct DedupMoveReport {
    pub duplicates_dir: String,
    pub moved: Vec<MovedDuplicate>,
    pub moved_count: usize,
}

/// Collect files from the given roots without following symbolic links.
fn collect_files(
    roots: &[PathBuf],
    options: &DedupOptions,
    notes: &mut Vec<String>,
) -> Result<(Vec<PathBuf>, bool)> {
    let mut files = Vec::new();
    let mut truncated = false;
    let mut seen_roots = std::collections::BTreeSet::new();
    for root in roots {
        let root = root.as_path();
        if !root.exists() {
            return Err(Error::invalid(format!(
                "dedup path does not exist: {}",
                root.display()
            )));
        }
        if !seen_roots.insert(root.to_path_buf()) {
            continue;
        }
        if root.is_file() {
            if !is_symlink(root) {
                files.push(root.to_path_buf());
            }
            continue;
        }
        if !root.is_dir() {
            notes.push(format!(
                "skipped non-file, non-directory path {}",
                root.display()
            ));
            continue;
        }
        let mut dirs = vec![root.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(error) => {
                    push_note(
                        notes,
                        format!("could not read directory {}: {error}", dir.display()),
                    );
                    continue;
                }
            };
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => {
                        push_note(notes, format!("could not read a directory entry: {error}"));
                        continue;
                    }
                };
                let path = entry.path();
                let metadata = match entry.metadata() {
                    Ok(metadata) => metadata,
                    Err(error) => {
                        push_note(notes, format!("could not stat {}: {error}", path.display()));
                        continue;
                    }
                };
                if metadata.file_type().is_symlink() {
                    continue;
                }
                if metadata.is_dir() {
                    if options.recursive {
                        dirs.push(path);
                    }
                } else if metadata.is_file() {
                    if files.len() >= options.max_files {
                        truncated = true;
                        break;
                    }
                    files.push(path);
                }
            }
            if truncated {
                break;
            }
        }
        if truncated {
            break;
        }
    }
    files.sort();
    Ok((files, truncated))
}

fn is_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false)
}

fn push_note(notes: &mut Vec<String>, note: String) {
    if notes.len() < 32 {
        notes.push(note);
    }
}

fn path_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// Scan files under `roots` and group byte-identical files by SHA-256.
pub fn scan_dedup(roots: &[PathBuf], options: &DedupOptions) -> Result<DedupReport> {
    if roots.is_empty() {
        return Err(Error::invalid(
            "at least one path is required for deduplication",
        ));
    }
    let max_files = options.max_files.max(1);
    let effective = DedupOptions {
        recursive: options.recursive,
        min_size: options.min_size,
        max_files,
    };
    let mut notes = Vec::new();
    let (files, truncated) = collect_files(roots, &effective, &mut notes)?;

    let mut bytes_collected = 0u64;
    let mut by_size: BTreeMap<u64, Vec<PathBuf>> = BTreeMap::new();
    for path in &files {
        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                push_note(
                    &mut notes,
                    format!("could not stat {}: {error}", path.display()),
                );
                continue;
            }
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            continue;
        }
        let size = metadata.len();
        bytes_collected = bytes_collected.saturating_add(size);
        if size >= effective.min_size {
            by_size.entry(size).or_default().push(path.clone());
        }
    }

    let mut files_hashed = 0usize;
    let mut duplicate_groups = Vec::new();
    let mut duplicate_files = 0usize;
    let mut duplicate_bytes = 0u64;
    let mut reclaimable_bytes = 0u64;
    for (size, paths) in by_size {
        if paths.len() < 2 {
            continue;
        }
        let mut by_hash: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        for path in paths {
            match crate::hash::hash_file(&path) {
                Ok(hash) => {
                    files_hashed += 1;
                    by_hash.entry(hash).or_default().push(path);
                }
                Err(error) => {
                    push_note(
                        &mut notes,
                        format!("could not hash {}: {error}", path.display()),
                    );
                }
            }
        }
        for (sha256, mut group_paths) in by_hash {
            if group_paths.len() < 2 {
                continue;
            }
            group_paths.sort();
            let keep = path_string(&group_paths[0]);
            let group_files: Vec<String> = group_paths.iter().map(|p| path_string(p)).collect();
            let extra = group_files.len() - 1;
            let group_reclaimable = size.saturating_mul(extra as u64);
            duplicate_files += extra;
            duplicate_bytes = duplicate_bytes.saturating_add(group_reclaimable);
            reclaimable_bytes = reclaimable_bytes.saturating_add(group_reclaimable);
            duplicate_groups.push(DuplicateGroup {
                sha256,
                size,
                keep,
                files: group_files,
                duplicate_files: extra,
                reclaimable_bytes: group_reclaimable,
            });
        }
    }
    duplicate_groups.sort_by(|left, right| {
        right
            .reclaimable_bytes
            .cmp(&left.reclaimable_bytes)
            .then_with(|| left.sha256.cmp(&right.sha256))
    });

    Ok(DedupReport {
        roots: roots.iter().map(|root| path_string(root)).collect(),
        files_collected: files.len(),
        bytes_collected,
        files_hashed,
        duplicate_groups,
        duplicate_files,
        duplicate_bytes,
        reclaimable_bytes,
        truncated,
        notes,
    })
}

/// Move the non-kept copies of every duplicate group into `duplicates_dir`.
///
/// The kept copy is always the first path in sorted order. `duplicates_dir`
/// must not be inside any scanned root, and existing files in it are never
/// overwritten: a numeric suffix is added instead.
pub fn move_duplicates(report: &DedupReport, duplicates_dir: &Path) -> Result<DedupMoveReport> {
    if duplicates_dir.exists() && !duplicates_dir.is_dir() {
        return Err(Error::invalid(format!(
            "duplicates destination is not a directory: {}",
            duplicates_dir.display()
        )));
    }
    let dest_canonical = if duplicates_dir.exists() {
        std::fs::canonicalize(duplicates_dir)?
    } else {
        let mut absolute = if duplicates_dir.is_absolute() {
            duplicates_dir.to_path_buf()
        } else {
            std::env::current_dir()?.join(duplicates_dir)
        };
        // Normalize purely lexical `.`/`..` components before creating the dir.
        let mut normalized = PathBuf::new();
        for component in absolute.components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    normalized.pop();
                }
                other => normalized.push(other.as_os_str()),
            }
        }
        absolute = normalized;
        for root in &report.roots {
            let root_path = Path::new(root);
            if let Ok(root_canonical) = std::fs::canonicalize(root_path) {
                if absolute == root_canonical || absolute.starts_with(&root_canonical) {
                    return Err(Error::invalid(format!(
                        "duplicates destination {} must not be inside scanned root {}",
                        duplicates_dir.display(),
                        root
                    )));
                }
            }
        }
        std::fs::create_dir_all(&absolute)?;
        std::fs::canonicalize(&absolute)?
    };
    for root in &report.roots {
        if let Ok(root_canonical) = std::fs::canonicalize(root) {
            if root_canonical.is_dir()
                && (dest_canonical == root_canonical || dest_canonical.starts_with(&root_canonical))
            {
                return Err(Error::invalid(format!(
                    "duplicates destination {} must not be inside scanned root {}",
                    duplicates_dir.display(),
                    root
                )));
            }
        }
    }

    let mut moved = Vec::new();
    for group in &report.duplicate_groups {
        for from in group.files.iter().skip(1) {
            let from_path = Path::new(from);
            if !from_path.exists() {
                continue;
            }
            let to_path = unique_destination(&dest_canonical, from_path)?;
            std::fs::rename(from_path, &to_path).map_err(|error| {
                Error::Other(format!(
                    "could not move duplicate {} to {}: {error}",
                    from_path.display(),
                    to_path.display()
                ))
            })?;
            moved.push(MovedDuplicate {
                from: from.clone(),
                to: path_string(&to_path),
            });
        }
    }
    Ok(DedupMoveReport {
        duplicates_dir: path_string(&dest_canonical),
        moved_count: moved.len(),
        moved,
    })
}

fn unique_destination(dir: &Path, source: &Path) -> Result<PathBuf> {
    let file_name = source
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "duplicate".to_string());
    let candidate = dir.join(&file_name);
    if !candidate.exists() {
        return Ok(candidate);
    }
    let path = Path::new(&file_name);
    let stem = path
        .file_stem()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| file_name.clone());
    let extension = path
        .extension()
        .map(|value| value.to_string_lossy().into_owned());
    for index in 1..=100_000u32 {
        let name = match &extension {
            Some(extension) => format!("{stem}-{index}.{extension}"),
            None => format!("{stem}-{index}"),
        };
        let candidate = dir.join(name);
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    let _ = SystemTime::now();
    Err(Error::Other(format!(
        "could not choose a unique destination name in {}",
        dir.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let unique = format!(
            "relift-dedup-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn groups_identical_files_and_reports_reclaimable_bytes() {
        let dir = temp_dir("groups");
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        let payload = b"same content for every copy";
        std::fs::write(dir.join("a.bin"), payload).unwrap();
        std::fs::write(dir.join("b.bin"), payload).unwrap();
        std::fs::write(dir.join("nested").join("c.bin"), payload).unwrap();
        std::fs::write(dir.join("unique.bin"), b"different content").unwrap();
        std::fs::write(dir.join("empty-one"), b"").unwrap();
        std::fs::write(dir.join("empty-two"), b"").unwrap();

        let report = scan_dedup(
            std::slice::from_ref(&dir),
            &DedupOptions {
                recursive: true,
                ..DedupOptions::default()
            },
        )
        .unwrap();
        assert_eq!(report.files_collected, 6);
        assert_eq!(report.duplicate_files, 3);
        // Three 27-byte copies -> two extra copies plus one extra empty file.
        assert_eq!(report.reclaimable_bytes, payload.len() as u64 * 2);
        let group = report
            .duplicate_groups
            .iter()
            .find(|group| group.sha256.len() == 64 && group.size == payload.len() as u64)
            .expect("payload group");
        assert_eq!(group.files.len(), 3);
        assert_eq!(group.keep, group.files[0]);
        assert!(report.truncated == false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn min_size_filters_small_and_non_recursive_skips_nested() {
        let dir = temp_dir("filters");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("one.txt"), b"abc").unwrap();
        std::fs::write(dir.join("two.txt"), b"abc").unwrap();
        std::fs::write(dir.join("sub").join("three.txt"), b"abc").unwrap();

        let top_only = scan_dedup(std::slice::from_ref(&dir), &DedupOptions::default()).unwrap();
        assert_eq!(top_only.files_collected, 2);
        assert_eq!(top_only.duplicate_files, 1);

        let filtered = scan_dedup(
            std::slice::from_ref(&dir),
            &DedupOptions {
                recursive: true,
                min_size: 4,
                max_files: 100,
            },
        )
        .unwrap();
        assert_eq!(filtered.files_collected, 3);
        assert!(filtered.duplicate_groups.is_empty());

        let capped = scan_dedup(
            std::slice::from_ref(&dir),
            &DedupOptions {
                recursive: true,
                min_size: 0,
                max_files: 1,
            },
        )
        .unwrap();
        assert!(capped.truncated);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn move_duplicates_keeps_one_copy_and_uses_collision_safe_names() {
        let dir = temp_dir("move");
        std::fs::write(dir.join("a-keep.txt"), b"duplicate body").unwrap();
        std::fs::write(dir.join("b-copy.txt"), b"duplicate body").unwrap();
        let dest = std::env::temp_dir().join(format!(
            "relift-dedup-moved-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dest).unwrap();
        // Pre-create a colliding name to force suffixing.
        std::fs::write(dest.join("b-copy.txt"), b"existing file").unwrap();

        let report = scan_dedup(std::slice::from_ref(&dir), &DedupOptions::default()).unwrap();
        let moved = move_duplicates(&report, &dest).unwrap();
        assert_eq!(moved.moved_count, 1);
        assert!(dir.join("a-keep.txt").exists());
        assert!(!dir.join("b-copy.txt").exists());
        assert_eq!(
            std::fs::read(dest.join("b-copy.txt")).unwrap(),
            b"existing file"
        );
        assert_eq!(
            std::fs::read(dest.join("b-copy-1.txt")).unwrap(),
            b"duplicate body"
        );

        // Destination inside a scanned root is refused.
        let refused = move_duplicates(&report, &dir.join("inside"));
        assert!(refused.is_err());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dest);
    }

    #[test]
    fn missing_root_is_an_error() {
        let result = scan_dedup(
            &[PathBuf::from("definitely-missing-relift-dedup-path")],
            &DedupOptions::default(),
        );
        assert!(result.is_err());
    }
}
