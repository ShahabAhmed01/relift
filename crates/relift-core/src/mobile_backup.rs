//! Mobile backup recovery for iPhone (iTunes/Finder) and Android.
//!
//! iPhone backups consist of files named by SHA-1 hash of their original path,
//! plus a Manifest.db SQLite database and Manifest.plist. Relift scans the
//! backup directory and reports all files found.
//!
//! Android backups use .trashed-* prefix for deleted files in trash.
//! Relift scans for these and reports them as recoverable candidates.
//!
//! All operations read from the host filesystem (backup directory).

use std::path::{Path, PathBuf};

use crate::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod,
};
use crate::error::Result;

/// One recovered mobile backup candidate.
#[derive(Debug, Clone)]
pub struct MobileBackupCandidate {
    /// Original file path within the backup (e.g., "Library/Contacts/Contacts.sqlitedb").
    pub original_path: String,
    /// Source filename (hash name for iPhone, original filename for Android).
    pub source_name: String,
    /// Absolute path within the backup directory.
    pub source_path: PathBuf,
    /// Size of the file in bytes.
    pub size: u64,
    /// Whether the file exists in the backup directory.
    pub exists: bool,
    /// Whether this is a deleted file (present in manifest but missing from disk).
    pub is_deleted: bool,
}

/// Scan an iPhone backup directory and return candidates for all files found.
///
/// Reads the backup directory recursively and reports all files found.
/// Does NOT parse Manifest.db (SQLite parsing is complex and error-prone);
/// instead reports all files with their original filenames.
pub fn scan_iphone_backup(
    backup_dir: &Path,
) -> Result<Vec<MobileBackupCandidate>> {
    let mut candidates = Vec::new();

    let mut files = scan_backup_directory(backup_dir)?;
    for file in files {
        let mut candidate = Candidate::new(
            file.file_name.clone(),
            file.size,
            "file",
            DataLocation::Resident { bytes: vec![] },
            RecoveryMethod::Metadata,
            Confidence::new(
                ConfidenceLabel::Verified,
                90,
                vec!["iPhone backup file found".to_string()],
            ),
            "iphone_backup",
        );
        candidate.path = file.rel_path.to_string_lossy().to_string();
        candidate.state = EntryState::Live;
        candidate.filesystem = "apfs".to_string();

        candidates.push(MobileBackupCandidate {
            original_path: file.file_name.clone(),
            source_name: file.file_name.clone(),
            source_path: file.path,
            size: file.size,
            exists: true,
            is_deleted: false,
        });

    }

    Ok(candidates)
}

/// Scan a backup directory and return all files found.
fn scan_backup_directory(dir: &Path) -> Result<Vec<BackupFile>> {
    let mut files = Vec::new();
    scan_directory_recursive(dir, dir, &mut files)?;
    Ok(files)
}

/// Recursively scan a directory for files.
fn scan_directory_recursive(
    dir: &Path,
    root: &Path,
    files: &mut Vec<BackupFile>,
) -> Result<()> {
    let entries = std::fs::read_dir(dir)?;
    for entry in entries {
        let entry = entry?;
        let entry_path = dir.join(&entry.file_name());
        if entry.file_type()?.is_dir() {
            scan_directory_recursive(&entry_path, root, files)?;
        } else if entry.file_type()?.is_file() {
            let metadata = entry.metadata()?;
            let rel_path = entry_path.strip_prefix(root).unwrap_or(&entry_path);
            let entry_path_clone = entry_path.clone();
            files.push(BackupFile {
                file_name: entry.file_name().to_string_lossy().to_string(),
                path: entry_path_clone,
                rel_path: rel_path.to_path_buf(),
                size: metadata.len(),
            });
        }
    }
    Ok(())
}

/// One file found in a backup directory.
#[derive(Debug, Clone)]
struct BackupFile {
    file_name: String,
    path: PathBuf,
    rel_path: PathBuf,
    size: u64,
}

/// Scan for Android `.trashed-*` deleted files.
///
/// Android moves deleted files to a trash directory with `.trashed-` prefix
/// prepended to the original filename. Relift scans for these and reports
/// them as recoverable candidates.
pub fn scan_android_trashed(
    dir: &Path,
) -> Result<Vec<MobileBackupCandidate>> {
    let mut candidates = Vec::new();
    scan_android_directory_recursive(dir, dir, &mut candidates)?;
    Ok(candidates)
}

/// Recursively scan a directory for trashed files.
fn scan_android_directory_recursive(
    dir: &Path,
    root: &Path,
    candidates: &mut Vec<MobileBackupCandidate>,
) -> Result<()> {
    let entries = std::fs::read_dir(dir)?;
    for entry in entries {
        let entry = entry?;
        let entry_path = dir.join(&entry.file_name());
        if entry.file_type()?.is_dir() {
            scan_android_directory_recursive(&entry_path, root, candidates)?;
        } else if entry.file_type()?.is_file() {
            let file_name = entry.file_name().to_string_lossy().to_string();
            if file_name.starts_with(".trashed-") {
                // Extract original filename by removing ".trashed-" prefix
                let original_name = &file_name[9..]; // Skip ".trashed-"
                let rel_path = entry_path.strip_prefix(root).unwrap_or(&entry_path);
                let metadata = entry.metadata()?;
                let size = metadata.len();

                let mut candidate = Candidate::new(
                    original_name.to_string(),
                    size,
                    "file",
                    DataLocation::none(),
                    RecoveryMethod::Metadata,
                    Confidence::new(
                        ConfidenceLabel::Likely,
                        70,
                        vec![
                            "Android trashed file found".to_string(),
                            format!("Original name: {}", original_name),
                        ],
                    ),
                    "android_trash",
                );
                candidate.path = rel_path.to_string_lossy().to_string();
                candidate.state = EntryState::Deleted;
                candidate.filesystem = "android".to_string();

                candidates.push(MobileBackupCandidate {
                    original_path: original_name.to_string(),
                    source_name: entry.file_name().to_string_lossy().to_string(),
                    source_path: entry_path,
                    size,
                    exists: true,
                    is_deleted: true,
                });

            }
        }
    }
    Ok(())
}

/// Scan a directory for both iPhone backup files and Android trashed files.
/// Returns candidates from both scans.
pub fn scan_mobile_backup(
    dir: &Path,
) -> Result<Vec<MobileBackupCandidate>> {
    let mut candidates = Vec::new();

    // Scan as iPhone backup
    let iphone_candidates = scan_iphone_backup(dir)?;
    candidates.extend(iphone_candidates);

    // Scan for Android trashed files
    let android_candidates = scan_android_trashed(dir)?;
    candidates.extend(android_candidates);

    Ok(candidates)
}
