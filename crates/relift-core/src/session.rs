//! On-disk scan sessions.
//!
//! A session is a directory containing:
//!
//! - `session.json` — header, source identity, options, filesystem reports and
//!   counters. Written atomically.
//! - `candidates.jsonl` — one JSON `Candidate` per line, appended as the scan
//!   progresses. This is the only potentially large file.
//! - `recovered.jsonl` — written by the recovery pass.
//! - `session.lock` — advisory writer lock, safe to keep but not evidence.
//! - `README.txt` — human explanation of the format.
//!
//! Candidates stream to disk; a scan never buffers all results in memory.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BinaryHeap, HashSet};
#[cfg(test)]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt, OpenOptionsSyncExt};
use cap_std::fs::{Dir, OpenOptions as CapabilityOpenOptions};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::candidate::{Candidate, ConfidenceLabel, EntryState, RecoveryMethod};
use crate::carve::CarveSummary;
use crate::error::{Error, Result};
use crate::fs::{FsInfo, FsSummary};
use crate::partitions::PartitionTable;
use crate::safety::{ensure_destination_directory, validate_destination};
use crate::source::SourceIdentity;
use crate::util::unix_to_iso;
use crate::{SCHEMA_VERSION, VERSION};

pub const SESSION_FILE: &str = "session.json";
pub const CANDIDATES_FILE: &str = "candidates.jsonl";
pub const RECOVERED_FILE: &str = "recovered.jsonl";
pub const README_FILE: &str = "README.txt";
pub const LOCK_FILE: &str = "session.lock";
const MAX_SESSION_HEADER_BYTES: u64 = 16 * 1024 * 1024;
/// A candidate normally stays far below this limit. The cap exists to stop a
/// malformed JSONL record from growing one `read_line` allocation without bound.
const MAX_CANDIDATE_LINE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Scanning,
    Complete,
    Cancelled,
    Failed,
    Recovering,
    Recovered,
    RecoveryPartial,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionOptions {
    pub include_live: bool,
    pub carve: bool,
    pub max_candidates: usize,
    /// Empty means every probed volume.
    #[serde(default)]
    pub volume_indices: Vec<u32>,
    /// Manual volume override (`--offset` / `--length`).
    #[serde(default)]
    pub manual_volume: Option<ManualVolume>,
    /// Restrict carving to these registered format names; `None` scans all.
    #[serde(default)]
    pub carve_formats: Option<Vec<String>>,
    /// Skip carved candidates whose content SHA-256 was already emitted.
    #[serde(default)]
    pub dedup: bool,
    /// Worker threads used for the signature scan; `0` and `1` are sequential.
    #[serde(default)]
    pub jobs: usize,
    /// Container nesting levels descended during carving; `0` disables.
    #[serde(default)]
    pub recursive_depth: u32,
    /// Maximum decompressed bytes read from one container when recursing.
    #[serde(default = "default_embed_max_bytes")]
    pub embed_max_bytes: u64,
    /// Whether carving was restricted to unallocated data-heap blocks.
    #[serde(default)]
    pub unallocated: bool,
    /// Whether ext3/ext4 journal recovery was enabled.
    #[serde(default = "default_journal_enabled")]
    pub journal: bool,
    /// ext4magic-style journal time window bounds (epoch seconds) recorded
    /// with the scan so a resumed session reproduces the same selection.
    #[serde(default)]
    pub journal_after: Option<u64>,
    #[serde(default)]
    pub journal_before: Option<u64>,
    /// Whether the NTFS "extra found" pass (orphan FILE records outside the
    /// live $MFT extent) was enabled.
    #[serde(default)]
    pub ntfs_extra_found: bool,
    /// Which FAT copy chain recovery was allowed to use (FAT12/16/32).
    #[serde(default)]
    pub fat_table: crate::fs::FatTableChoice,
    /// Whether the fragmented-carving pass ran (contiguous JPEG/PNG/ZIP/Ogg/MP4
    /// extents plus RST-sequenced JPEG, chunk-CRC PNG, entry-CRC/
    /// central-directory ZIP, and page-CRC/serial-sequence Ogg reassembly
    /// across free-space ranges).
    #[serde(default)]
    pub fragmented: bool,
    /// Whether keep-corrupted mode was enabled for carved candidates.
    #[serde(default)]
    pub keep_corrupted: bool,
    /// Whether brute-force JPEG fragment reassembly was enabled.
    #[serde(default)]
    pub brute_force: bool,
    /// Whether low-memory mode was enabled for carving.
    #[serde(default)]
    pub low_memory: bool,
    /// Custom carver definitions required to reproduce the scan on resume.
    #[serde(default)]
    pub custom_carvers: Option<Vec<crate::carve::CustomCarver>>,
}

/// Default budget for one decompressed container entry (32 MiB).
pub fn default_embed_max_bytes() -> u64 {
    32 * 1024 * 1024
}

fn default_journal_enabled() -> bool {
    true
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            include_live: false,
            carve: false,
            max_candidates: 1_000_000,
            volume_indices: Vec::new(),
            manual_volume: None,
            carve_formats: None,
            dedup: false,
            jobs: 1,
            recursive_depth: 0,
            embed_max_bytes: default_embed_max_bytes(),
            unallocated: false,
            journal: true,
            journal_after: None,
            journal_before: None,
            ntfs_extra_found: false,
            fat_table: crate::fs::FatTableChoice::default(),
            fragmented: false,
            keep_corrupted: false,
            brute_force: false,
            low_memory: false,
            custom_carvers: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ManualVolume {
    pub offset: u64,
    pub length: u64,
}

/// Crash-safe scan progress.
///
/// A checkpoint is advanced only after a whole volume has been scanned and its
/// candidates have been flushed to disk. `candidates_len` is the byte length of
/// `candidates.jsonl` at that boundary; on resume, anything after it belongs to
/// an interrupted volume and is discarded before the volume is scanned again.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanCheckpoint {
    #[serde(default)]
    pub completed_volumes: Vec<u32>,
    #[serde(default)]
    pub candidates_len: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionSummary {
    pub candidates: u64,
    pub deleted: u64,
    pub live: u64,
    pub with_content: u64,
    pub metadata_only: u64,
    pub by_method: BTreeMap<String, u64>,
    pub by_category: BTreeMap<String, u64>,
    pub by_confidence: BTreeMap<String, u64>,
    pub by_format: BTreeMap<String, u64>,
}

impl SessionSummary {
    fn observe(&mut self, c: &Candidate) {
        self.candidates += 1;
        match c.state {
            EntryState::Deleted => self.deleted += 1,
            EntryState::Live => self.live += 1,
            EntryState::Carved => {}
        }
        if c.has_content() {
            self.with_content += 1;
        } else {
            self.metadata_only += 1;
        }
        *self
            .by_method
            .entry(c.method.as_str().to_string())
            .or_default() += 1;
        *self
            .by_category
            .entry(c.category.as_str().to_string())
            .or_default() += 1;
        *self
            .by_confidence
            .entry(c.confidence.label.as_str().to_string())
            .or_default() += 1;
        *self.by_format.entry(c.format.clone()).or_default() += 1;
    }

    pub fn add(&mut self, other: &SessionSummary) {
        self.candidates += other.candidates;
        self.deleted += other.deleted;
        self.live += other.live;
        self.with_content += other.with_content;
        self.metadata_only += other.metadata_only;
        for (k, v) in &other.by_method {
            *self.by_method.entry(k.clone()).or_default() += v;
        }
        for (k, v) in &other.by_category {
            *self.by_category.entry(k.clone()).or_default() += v;
        }
        for (k, v) in &other.by_confidence {
            *self.by_confidence.entry(k.clone()).or_default() += v;
        }
        for (k, v) in &other.by_format {
            *self.by_format.entry(k.clone()).or_default() += v;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesystemReport {
    pub volume_index: u32,
    pub offset: u64,
    pub length: u64,
    pub label: Option<String>,
    pub kind: Option<String>,
    /// Encryption/container wrapper detected at this volume's start. When set,
    /// metadata recovery and carving are skipped for the volume because the
    /// plaintext filesystem is not present. Absent in older sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapper: Option<crate::fs::VolumeWrapper>,
    pub info: Option<FsInfo>,
    pub scan: Option<FsSummary>,
    pub carving: Option<CarveSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryTotals {
    pub attempted: u64,
    pub succeeded: u64,
    pub partial: u64,
    pub failed: u64,
    pub skipped: u64,
    pub bytes_written: u64,
    pub started: String,
    pub finished: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionHeader {
    pub schema: u32,
    pub tool: String,
    pub tool_version: String,
    pub session_id: String,
    pub created: String,
    pub finished: Option<String>,
    pub status: SessionStatus,
    pub source: SourceIdentity,
    pub options: SessionOptions,
    /// Present for sessions written by this build. Older sessions have no
    /// checkpoint and are deliberately not resumable.
    #[serde(default)]
    pub checkpoint: Option<ScanCheckpoint>,
    pub partition_table: Option<PartitionTable>,
    pub filesystems: Vec<FilesystemReport>,
    pub summary: SessionSummary,
    #[serde(default)]
    pub destination: Option<String>,
    #[serde(default)]
    pub recovery: Option<RecoveryTotals>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub error: Option<String>,
}

impl SessionHeader {
    pub fn fs_reports_for(&self, index: u32) -> Option<&FilesystemReport> {
        self.filesystems.iter().find(|f| f.volume_index == index)
    }
}

pub struct Session {
    dir: PathBuf,
    dir_handle: SessionDirectory,
    header: SessionHeader,
    candidates: BufWriter<File>,
    next_id: u64,
    since_flush: u64,
    write_lock: Option<SessionLock>,
}

/// Advisory cross-process writer lock held for the lifetime of an active scan
/// writer or recovery write pass. The empty lock file is never removed, so a
/// waiting process cannot race an unlink and lock a different inode. The
/// operating system releases the lock automatically if the process exits.
#[derive(Debug)]
pub struct SessionLock {
    _file: File,
}

impl SessionLock {
    /// Try to take the exclusive session writer lock without waiting. A lock
    /// held by another process (or by another active writer in this process)
    /// fails closed instead of forking session history.
    pub fn acquire(dir: &Path) -> Result<Self> {
        let dir_handle = open_session_dir(dir)?;
        let mut options = CapabilityOpenOptions::new();
        options.read(true).write(true).create(true);
        let file = open_session_file(&dir_handle, dir, LOCK_FILE, options)?;
        match try_lock_exclusive(&file) {
            Ok(true) => Ok(Self { _file: file }),
            Ok(false) => Err(Error::Session(format!(
                "session {} is in use by another Relift writer; wait for it to finish before retrying",
                dir.display()
            ))),
            Err(error) => Err(Error::Session(format!(
                "could not lock session {}: {error}",
                dir.display()
            ))),
        }
    }
}

#[cfg(unix)]
fn try_lock_exclusive(file: &File) -> std::io::Result<bool> {
    match rustix::fs::flock(file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
fn try_lock_exclusive(file: &File) -> std::io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::{
        LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    let locked = unsafe {
        LockFileEx(
            file.as_raw_handle() as _,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut overlapped,
        )
    };
    if locked != 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
        Ok(false)
    } else {
        Err(error)
    }
}

#[cfg(not(any(unix, windows)))]
fn try_lock_exclusive(_file: &File) -> std::io::Result<bool> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "advisory session locking is not implemented on this platform",
    ))
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("dir", &self.dir)
            .field("id", &self.header.session_id)
            .field("candidates_written", &self.header.summary.candidates)
            .finish()
    }
}

impl Session {
    /// Create a new session directory. `dir` may be missing or an existing
    /// empty directory; a non-empty directory is refused so evidence is never
    /// mixed with old output.
    pub fn create(
        dir: impl AsRef<Path>,
        source: SourceIdentity,
        options: SessionOptions,
    ) -> Result<Self> {
        // Sessions are output too: they must be kept off both the image's
        // storage volume and the raw source's physical disk.
        let dir = ensure_destination_directory(&source, dir.as_ref())?;
        if dir.exists() {
            let meta = fs::metadata(&dir).map_err(|e| Error::Session(e.to_string()))?;
            if !meta.is_dir() {
                return Err(Error::Session(format!(
                    "{} exists and is not a directory",
                    dir.display()
                )));
            }
            let mut entries = fs::read_dir(&dir)
                .map_err(|e| Error::Session(format!("{}: {e}", dir.display())))?;
            if entries.next().is_some() {
                return Err(Error::Session(format!(
                    "{} is not empty; choose a new session directory",
                    dir.display()
                )));
            }
        } else {
            fs::create_dir_all(&dir)
                .map_err(|e| Error::Session(format!("create {}: {e}", dir.display())))?;
        }

        let dir_handle = open_session_dir(&dir)?;
        let write_lock = SessionLock::acquire(&dir)?;
        let created = now_iso();
        let session_id = make_session_id(&created, &source.path);
        let header = SessionHeader {
            schema: SCHEMA_VERSION,
            tool: "relift".to_string(),
            tool_version: VERSION.to_string(),
            session_id,
            created,
            finished: None,
            status: SessionStatus::Scanning,
            source,
            options,
            checkpoint: Some(ScanCheckpoint::default()),
            partition_table: None,
            filesystems: Vec::new(),
            summary: SessionSummary::default(),
            destination: None,
            recovery: None,
            warnings: Vec::new(),
            error: None,
        };
        let mut options = CapabilityOpenOptions::new();
        options.create_new(true).write(true);
        let file = open_session_file(&dir_handle, &dir, CANDIDATES_FILE, options)?;
        let session = Self {
            dir,
            dir_handle,
            header,
            candidates: BufWriter::new(file),
            next_id: 1,
            since_flush: 0,
            write_lock: Some(write_lock),
        };
        session.write_readme()?;
        session.save_header()?;
        Ok(session)
    }

    /// Reopen an interrupted session for writing.
    ///
    /// Candidates beyond the last checkpoint are truncated, the summary is
    /// rebuilt from the surviving lines, and candidate IDs continue from the
    /// highest surviving ID. `source` must come from the currently opened
    /// read-only source; it is checked against the session before any write.
    /// Using its current identity matters when an image has moved: destination
    /// safety must use the image's new storage volume, while the session keeps
    /// its original recorded path.
    pub fn resume(
        dir: impl AsRef<Path>,
        header: SessionHeader,
        source: &SourceIdentity,
    ) -> Result<Self> {
        crate::source::ensure_same_source(&header.source, source)?;
        let dir = validate_destination(source, dir.as_ref())?;
        if header.checkpoint.is_none() {
            return Err(Error::Session(
                "session has no scan checkpoint; start a new scan instead of resuming".into(),
            ));
        }
        let write_lock = SessionLock::acquire(&dir)?;
        let dir_handle = open_session_dir(&dir)?;
        // Reload under the lock: another writer may have finished between the
        // caller's initial read and lock acquisition. The disk header is the
        // authoritative state before any truncation or append.
        let mut header = load_header_in(&dir_handle, &dir)?;
        match header.status {
            SessionStatus::Scanning | SessionStatus::Cancelled | SessionStatus::Failed => {}
            SessionStatus::Complete => {
                return Err(Error::Session(
                    "session is already complete; nothing to resume".into(),
                ))
            }
            SessionStatus::Recovering
            | SessionStatus::Recovered
            | SessionStatus::RecoveryPartial => {
                return Err(Error::Session(
                    "session has entered recovery; scan resume is no longer possible".into(),
                ))
            }
        }
        crate::source::ensure_same_source(&header.source, source)?;
        let checkpoint = header.checkpoint.clone().ok_or_else(|| {
            Error::Session(
                "session has no scan checkpoint; start a new scan instead of resuming".into(),
            )
        })?;
        let candidates_path = dir.join(CANDIDATES_FILE);
        // Keep one no-follow handle through truncation, validation, and append.
        // Reopening by path would allow a tampered session to swap the file
        // between those steps.
        let mut options = CapabilityOpenOptions::new();
        options.read(true).write(true);
        let mut file = open_session_file(&dir_handle, &dir, CANDIDATES_FILE, options)?;
        let actual = file
            .metadata()
            .map_err(|e| Error::Session(format!("stat {}: {e}", candidates_path.display())))?
            .len();
        if checkpoint.candidates_len > actual {
            return Err(Error::Session(format!(
                "{} is {actual} bytes but the checkpoint records {}; the session is damaged",
                candidates_path.display(),
                checkpoint.candidates_len
            )));
        }
        if actual > checkpoint.candidates_len {
            file.set_len(checkpoint.candidates_len).map_err(|e| {
                Error::Session(format!("truncate {}: {e}", candidates_path.display()))
            })?;
            file.sync_all()
                .map_err(|e| Error::Session(format!("sync {}: {e}", candidates_path.display())))?;
        }

        let read_handle = file
            .try_clone()
            .map_err(|e| Error::Session(format!("clone {}: {e}", candidates_path.display())))?;
        let mut reader = CandidateReader::from_file(read_handle);
        let mut summary = SessionSummary::default();
        let mut max_id = 0u64;
        while let Some(candidate) = reader.next_candidate() {
            let candidate = candidate?;
            max_id = max_id.max(candidate.id);
            summary.observe(&candidate);
        }
        header.summary = summary;
        file.seek(SeekFrom::End(0))
            .map_err(|e| Error::Session(format!("seek {}: {e}", candidates_path.display())))?;

        Ok(Self {
            dir,
            dir_handle,
            header,
            candidates: BufWriter::new(file),
            next_id: max_id.saturating_add(1),
            since_flush: 0,
            write_lock: Some(write_lock),
        })
    }

    /// Flush and fsync candidates, returning the durable file length. The
    /// checkpoint is only meaningful when the bytes it refers to are on disk.
    pub fn sync_candidates(&mut self) -> Result<u64> {
        self.flush()?;
        let file = self.candidates.get_ref();
        file.sync_all()
            .map_err(|e| Error::Session(format!("sync candidates: {e}")))?;
        file.metadata()
            .map(|m| m.len())
            .map_err(|e| Error::Session(format!("stat candidates: {e}")))
    }

    /// Mark one volume's metadata and carving work as durable and persist the
    /// header atomically. Candidate bytes are synced before the header rename,
    /// so a crash can only make the checkpoint older, never newer.
    pub fn record_volume_complete(&mut self, index: u32) -> Result<()> {
        let len = self.sync_candidates()?;
        let checkpoint = self
            .header
            .checkpoint
            .get_or_insert_with(ScanCheckpoint::default);
        if !checkpoint.completed_volumes.contains(&index) {
            checkpoint.completed_volumes.push(index);
        }
        checkpoint.candidates_len = len;
        self.save_header()
    }

    fn write_readme(&self) -> Result<()> {
        let text = format!(
            "Relift recovery session\n\
             =======================\n\n\
             Created: {created}\n\
             Tool: relift {version}\n\
             Schema: {schema}\n\n\
             Files:\n\
             - session.json      Header, source identity, filesystem reports, counters.\n\
             - candidates.jsonl One candidate per line. This is the scan result.\n\
             - recovered.jsonl  Written when you run `relift recover`.\n\
             - session.lock     Advisory writer lock; safe to keep, not evidence.\n\n\
             The source medium was opened read-only. Relift never writes to it.\n\
             Do not edit these files; recovery and reporting read them directly.\n",
            created = self.header.created,
            version = VERSION,
            schema = SCHEMA_VERSION,
        );
        let mut options = CapabilityOpenOptions::new();
        options.create_new(true).write(true);
        let mut file = open_session_file(&self.dir_handle, &self.dir, README_FILE, options)?;
        file.write_all(text.as_bytes())
            .map_err(|e| Error::Session(format!("write README: {e}")))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn header(&self) -> &SessionHeader {
        &self.header
    }

    pub fn header_mut(&mut self) -> &mut SessionHeader {
        &mut self.header
    }

    pub fn add_filesystem(&mut self, report: FilesystemReport) {
        self.header.filesystems.push(report);
    }

    pub fn flush(&mut self) -> Result<()> {
        self.candidates
            .flush()
            .map_err(|e| Error::Session(format!("flush candidates: {e}")))
    }

    /// Save the header atomically (write a temp file, then replace).
    pub fn save_header(&self) -> Result<()> {
        save_header_in(&self.dir_handle, &self.dir, &self.header)
    }

    pub fn finish(&mut self, status: SessionStatus) -> Result<()> {
        self.flush()?;
        self.candidates
            .get_ref()
            .sync_all()
            .map_err(|e| Error::Session(format!("sync candidates: {e}")))?;
        self.header.status = status;
        self.header.finished = Some(now_iso());
        let result = self.save_header();
        if result.is_ok() {
            // A finished scan no longer writes candidates; release the writer
            // lock so recovery can acquire it even while this handle lives.
            self.write_lock = None;
        }
        result
    }

    pub fn fail(&mut self, message: impl Into<String>) -> Result<()> {
        let message = message.into();
        self.header.error = Some(message.clone());
        self.header.warnings.push(message);
        self.finish(SessionStatus::Failed)
    }

    pub fn append_recovery<T: Serialize>(&self, value: &T) -> Result<()> {
        append_json_line_in(&self.dir_handle, &self.dir, RECOVERED_FILE, value)
    }
}

impl crate::fs::CandidateSink for Session {
    fn emit(&mut self, mut candidate: Candidate) -> Result<()> {
        let id = self.next_id;
        self.next_id += 1;
        candidate.id = id;
        self.header.summary.observe(&candidate);
        serde_json::to_writer(&mut self.candidates, &candidate)
            .map_err(|e| Error::Session(format!("serialize candidate {id}: {e}")))?;
        self.candidates
            .write_all(b"\n")
            .map_err(|e| Error::Session(format!("write candidate {id}: {e}")))?;
        self.since_flush += 1;
        if self.since_flush >= 128 {
            self.since_flush = 0;
            self.flush()?;
        }
        Ok(())
    }
}

const SESSION_TEMP_FILE: &str = "session.json.tmp";

/// An open session root and its pinned ancestors. Keeping the ancestor handles
/// is required on Windows before using a path-based atomic replacement API.
struct SessionDirectory {
    handle: Dir,
    _ancestors: Vec<Dir>,
}

impl std::ops::Deref for SessionDirectory {
    type Target = Dir;

    fn deref(&self) -> &Self::Target {
        &self.handle
    }
}

fn open_session_dir(dir: &Path) -> Result<SessionDirectory> {
    let canonical = fs::canonicalize(dir).map_err(|e| {
        Error::Session(format!(
            "canonicalize session directory {}: {e}",
            dir.display()
        ))
    })?;
    let (handle, ancestors) = crate::safety::open_canonical_directory(&canonical).map_err(|e| {
        Error::Session(format!(
            "open session directory {} without following symlinks: {e}",
            canonical.display()
        ))
    })?;
    Ok(SessionDirectory {
        handle,
        _ancestors: ancestors,
    })
}

/// Open one regular file directly below an open session directory. The
/// no-follow and nonblocking flags are applied to every session open so a
/// tampered symlink, FIFO, device, or directory cannot redirect or stall I/O.
fn open_session_file(
    dir_handle: &Dir,
    dir: &Path,
    name: &str,
    mut options: CapabilityOpenOptions,
) -> Result<File> {
    let mut components = Path::new(name).components();
    if !matches!(components.next(), Some(std::path::Component::Normal(_)))
        || components.next().is_some()
    {
        return Err(Error::Session(format!(
            "invalid session filename {name:?}; expected one path component"
        )));
    }
    let path = dir.join(name);
    match dir_handle.symlink_metadata(name) {
        Ok(metadata) if !metadata.is_file() => {
            return Err(Error::Session(format!(
                "{} is not a regular file; refusing to open it",
                path.display()
            )))
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(Error::Session(format!("inspect {}: {e}", path.display()))),
    }
    options.follow(FollowSymlinks::No).nonblock(true);
    let file = dir_handle
        .open_with(name, &options)
        .map_err(|e| Error::Session(format!("open {}: {e}", path.display())))?
        .into_std();
    if !file
        .metadata()
        .map_err(|e| Error::Session(format!("stat {}: {e}", path.display())))?
        .is_file()
    {
        return Err(Error::Session(format!(
            "{} is not a regular file; refusing to use it",
            path.display()
        )));
    }
    Ok(file)
}

/// Save a header into an existing session directory, replacing `session.json`
/// atomically. Used by the recovery pass, which is not a `Session` writer.
pub fn save_header_to(dir: &Path, header: &SessionHeader) -> Result<()> {
    let dir_handle = open_session_dir(dir)?;
    save_header_in(&dir_handle, dir, header)
}

fn save_header_in(dir_handle: &Dir, dir: &Path, header: &SessionHeader) -> Result<()> {
    let json = serde_json::to_vec_pretty(header)?;
    let tmp_path = dir.join(SESSION_TEMP_FILE);
    // A crash may leave a regular temporary file. Unlink that entry without
    // truncating its inode (it could be a hard link), but refuse symlinks and
    // every other non-regular entry. Atomic no-clobber creation handles races.
    match dir_handle.symlink_metadata(SESSION_TEMP_FILE) {
        Ok(metadata) if metadata.is_file() => {
            dir_handle
                .remove_file(SESSION_TEMP_FILE)
                .map_err(|e| Error::Session(format!("remove stale {}: {e}", tmp_path.display())))?;
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Error::Session(format!(
                "inspect {}: {e}",
                tmp_path.display()
            )))
        }
    }
    let mut options = CapabilityOpenOptions::new();
    options.create_new(true).write(true);
    {
        let mut file = open_session_file(dir_handle, dir, SESSION_TEMP_FILE, options)?;
        file.write_all(&json)
            .map_err(|e| Error::Session(format!("write {}: {e}", tmp_path.display())))?;
        file.write_all(b"\n")
            .map_err(|e| Error::Session(format!("write {}: {e}", tmp_path.display())))?;
        file.sync_all()
            .map_err(|e| Error::Session(format!("sync {}: {e}", tmp_path.display())))?;
    }
    replace_file(dir_handle, dir, SESSION_TEMP_FILE, SESSION_FILE)
}

/// Sync the directory entry without giving up the anchored capability handle.
/// cap-std opens Linux directories with `O_PATH`, and `fsync` rejects those
/// descriptors with EBADF. Reopening `/proc/self/fd/<fd>` refers to that same
/// pinned directory, not a path that could have been replaced, and produces a
/// normal directory descriptor that Linux can sync. If procfs is unavailable we
/// fail closed rather than claiming the header was made durable.
#[cfg(target_os = "linux")]
fn sync_session_directory(dir_handle: &Dir) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    fs::File::open(format!("/proc/self/fd/{}", dir_handle.as_raw_fd()))?.sync_all()
}

#[cfg(all(not(windows), not(target_os = "linux")))]
fn sync_session_directory(dir_handle: &Dir) -> std::io::Result<()> {
    dir_handle.try_clone()?.into_std_file().sync_all()
}

/// Atomically replace the header and sync the directory entry. There is no
/// remove-then-rename fallback: a failed rename always leaves the old header.
#[cfg(not(windows))]
fn replace_file(dir_handle: &Dir, dir: &Path, tmp: &str, path: &str) -> Result<()> {
    dir_handle.rename(tmp, dir_handle, path).map_err(|e| {
        Error::Session(format!(
            "rename {} -> {}: {e}",
            dir.join(tmp).display(),
            dir.join(path).display()
        ))
    })?;
    sync_session_directory(dir_handle)
        .map_err(|e| Error::Session(format!("sync session directory {}: {e}", dir.display())))
}

/// Windows cannot replace an existing file with `std::fs::rename`. Keep the
/// session directory handle open (which prevents it from being renamed) and
/// use a same-volume write-through replace instead of deleting the old header.
#[cfg(windows)]
fn replace_file(_dir_handle: &Dir, dir: &Path, tmp: &str, path: &str) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let canonical = fs::canonicalize(dir).map_err(|e| {
        Error::Session(format!(
            "canonicalize session directory {}: {e}",
            dir.display()
        ))
    })?;
    let from = canonical.join(tmp);
    let to = canonical.join(path);
    let from_wide = from
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let to_wide = to
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    // SAFETY: both UTF-16 strings are NUL-terminated and remain alive for the
    // call. The temporary and destination names are fixed session leaf names.
    let succeeded = unsafe {
        MoveFileExW(
            from_wide.as_ptr(),
            to_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if succeeded == 0 {
        Err(Error::Session(format!(
            "rename {} -> {}: {}",
            from.display(),
            to.display(),
            std::io::Error::last_os_error()
        )))
    } else {
        Ok(())
    }
}

pub fn append_json_line<T: Serialize>(dir: &Path, name: &str, value: &T) -> Result<()> {
    let dir_handle = open_session_dir(dir)?;
    append_json_line_in(&dir_handle, dir, name, value)
}

fn append_json_line_in<T: Serialize>(
    dir_handle: &Dir,
    dir: &Path,
    name: &str,
    value: &T,
) -> Result<()> {
    let path = dir.join(name);
    let mut options = CapabilityOpenOptions::new();
    options.create(true).append(true);
    let mut file = open_session_file(dir_handle, dir, name, options)?;
    serde_json::to_writer(&mut file, value)
        .map_err(|e| Error::Session(format!("serialize {}: {e}", path.display())))?;
    file.write_all(b"\n")
        .map_err(|e| Error::Session(format!("write {}: {e}", path.display())))?;
    Ok(())
}

/// Append one JSON value and make it durable before returning. Used for
/// append-only evidence journals where returning after a buffered write would
/// overstate persistence.
pub fn append_json_line_durable<T: Serialize>(dir: &Path, name: &str, value: &T) -> Result<()> {
    let dir_handle = open_session_dir(dir)?;
    let path = dir.join(name);
    let mut options = CapabilityOpenOptions::new();
    options.create(true).append(true);
    let mut file = open_session_file(&dir_handle, dir, name, options)?;
    serde_json::to_writer(&mut file, value)
        .map_err(|e| Error::Session(format!("serialize {}: {e}", path.display())))?;
    file.write_all(b"\n")
        .map_err(|e| Error::Session(format!("write {}: {e}", path.display())))?;
    file.sync_all()
        .map_err(|e| Error::Session(format!("sync {}: {e}", path.display())))
}

/// Read bounded JSONL session data through the same no-follow session-file
/// boundary as headers and candidates. Both total bytes and record count are
/// capped so an untrusted journal cannot cause unbounded allocation.
pub fn read_json_lines<T: for<'de> Deserialize<'de>>(
    dir: &Path,
    name: &str,
    max_bytes: u64,
    max_records: usize,
) -> Result<Vec<T>> {
    let dir_handle = open_session_dir(dir)?;
    let path = dir.join(name);
    let mut options = CapabilityOpenOptions::new();
    options.read(true);
    let file = open_session_file(&dir_handle, dir, name, options)?;
    let mut reader = BufReader::new(file.take(max_bytes.saturating_add(1)));
    let mut bytes = Vec::new();
    reader
        .read_to_end(&mut bytes)
        .map_err(|e| Error::Session(format!("read {}: {e}", path.display())))?;
    if bytes.len() as u64 > max_bytes {
        return Err(Error::Session(format!(
            "{} exceeds the {}-byte input limit",
            path.display(),
            max_bytes
        )));
    }
    let mut values = Vec::new();
    for (index, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
        if line.iter().all(|byte| byte.is_ascii_whitespace()) {
            continue;
        }
        if values.len() >= max_records {
            return Err(Error::Session(format!(
                "{} exceeds the {}-record input limit",
                path.display(),
                max_records
            )));
        }
        let text = std::str::from_utf8(line).map_err(|e| {
            Error::Session(format!(
                "{} line {} is not UTF-8: {e}",
                path.display(),
                index + 1
            ))
        })?;
        values.push(
            serde_json::from_str(text).map_err(|e| {
                Error::Session(format!("{} line {}: {e}", path.display(), index + 1))
            })?,
        );
    }
    Ok(values)
}

/// Create an exclusive short-lived lock file below an existing session.
pub fn create_session_lock_file(dir: &Path, name: &str) -> Result<File> {
    let dir_handle = open_session_dir(dir)?;
    let mut options = CapabilityOpenOptions::new();
    options.create_new(true).write(true);
    open_session_file(&dir_handle, dir, name, options)
}

/// Remove a named lock file without following a final symlink.
pub fn remove_session_lock_file(dir: &Path, name: &str) -> Result<()> {
    let dir_handle = open_session_dir(dir)?;
    dir_handle
        .remove_file(name)
        .map_err(|e| Error::Session(format!("remove lock {}: {e}", dir.join(name).display())))
}

pub fn load_header(dir: impl AsRef<Path>) -> Result<SessionHeader> {
    let dir = dir.as_ref();
    let dir_handle = open_session_dir(dir)?;
    load_header_in(&dir_handle, dir)
}

fn load_header_in(dir_handle: &Dir, dir: &Path) -> Result<SessionHeader> {
    let path = dir.join(SESSION_FILE);
    let mut options = CapabilityOpenOptions::new();
    options.read(true);
    let file = open_session_file(dir_handle, dir, SESSION_FILE, options)?;
    let mut bytes = Vec::new();
    file.take(MAX_SESSION_HEADER_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| Error::Session(format!("read {}: {e}", path.display())))?;
    if bytes.len() as u64 > MAX_SESSION_HEADER_BYTES {
        return Err(Error::Session(format!(
            "{} exceeds the {MAX_SESSION_HEADER_BYTES}-byte header limit",
            path.display()
        )));
    }
    let header: SessionHeader = serde_json::from_slice(&bytes)
        .map_err(|e| Error::Session(format!("parse {}: {e}", path.display())))?;
    if header.schema > SCHEMA_VERSION {
        return Err(Error::Session(format!(
            "session schema {} is newer than this build supports ({SCHEMA_VERSION})",
            header.schema
        )));
    }
    Ok(header)
}

fn read_bounded_json_line<R: BufRead>(reader: &mut R, limit: u64) -> Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    let read = reader
        .take(limit + 1)
        .read_until(b'\n', &mut bytes)
        .map_err(|error| Error::Session(format!("read JSONL record: {error}")))?;
    if read == 0 {
        return Ok(None);
    }
    if bytes.len() as u64 > limit {
        return Err(Error::Session(format!(
            "JSONL record exceeds the {limit}-byte limit"
        )));
    }
    Ok(Some(bytes))
}

/// Streaming candidate reader. The file is line-delimited JSON and is not
/// loaded into memory.
pub struct CandidateReader {
    reader: BufReader<File>,
    line: u64,
}

impl std::fmt::Debug for CandidateReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CandidateReader")
            .field("line", &self.line)
            .finish()
    }
}

impl CandidateReader {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref();
        let dir_handle = open_session_dir(dir)?;
        let mut options = CapabilityOpenOptions::new();
        options.read(true);
        let file = open_session_file(&dir_handle, dir, CANDIDATES_FILE, options)?;
        Ok(Self::from_file(file))
    }

    fn from_file(file: File) -> Self {
        Self {
            reader: BufReader::with_capacity(1 << 20, file),
            line: 0,
        }
    }

    pub fn next_candidate(&mut self) -> Option<Result<Candidate>> {
        loop {
            let bytes = match read_bounded_json_line(&mut self.reader, MAX_CANDIDATE_LINE_BYTES) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => return None,
                Err(error) => {
                    return Some(Err(Error::Session(format!(
                        "candidate line {}: {error}",
                        self.line + 1
                    ))))
                }
            };
            self.line += 1;
            let line = match String::from_utf8(bytes) {
                Ok(line) => line,
                Err(error) => {
                    return Some(Err(Error::Session(format!(
                        "candidate line {} is not UTF-8: {error}",
                        self.line
                    ))))
                }
            };
            if line.trim().is_empty() {
                continue;
            }
            return Some(
                serde_json::from_str(&line)
                    .map_err(|e| Error::Session(format!("candidate line {}: {e}", self.line))),
            );
        }
    }
}

/// Load every candidate. Intended for tests and small sessions; recovery and
/// reports use [`CandidateReader`] so memory stays bounded.
pub fn load_candidates(dir: impl AsRef<Path>) -> Result<Vec<Candidate>> {
    let mut reader = CandidateReader::open(dir)?;
    let mut out = Vec::new();
    while let Some(c) = reader.next_candidate() {
        out.push(c?);
    }
    Ok(out)
}

/// Value held by a keyset cursor for the global candidate sort order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateSortValue {
    Text(String),
    Number(u64),
}

/// Opaque position in a globally filtered and sorted candidate stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidatePageCursor {
    pub id: u64,
    pub value: CandidateSortValue,
    query_signature: String,
}

/// Query parameters for bounded-memory candidate pagination.
#[derive(Debug, Clone)]
pub struct CandidatePageQuery {
    pub search: String,
    pub category: String,
    pub confidence: String,
    pub sort: String,
    pub descending: bool,
    pub cursor: Option<CandidatePageCursor>,
    /// When true, return the closest page before `cursor` in the same sort
    /// order. Otherwise return the next page after it.
    pub before: bool,
    pub limit: usize,
}

/// A page of globally filtered and sorted candidates. Memory use is bounded
/// by the page limit, regardless of the number of matching session records.
#[derive(Debug)]
pub struct CandidatePage {
    pub total_matching: u64,
    pub candidates: Vec<Candidate>,
    pub has_more: bool,
    pub before_cursor: Option<CandidatePageCursor>,
    pub after_cursor: Option<CandidatePageCursor>,
}

/// Aggregate for server-side “Verified+” selection. The GUI stores this query
/// and only keeps IDs for manual additions and exclusions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateSelectionSummary {
    pub count: u64,
    pub bytes: u64,
}

/// Compact global selection rule used by the GUI. A rule captures the current
/// filters; sorting and page position do not affect which candidates it selects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateSelectionRule {
    pub search: String,
    pub category: String,
    pub confidence: String,
    pub high_confidence: bool,
}

impl CandidateSelectionRule {
    pub fn high_confidence() -> Self {
        Self {
            search: String::new(),
            category: "all".into(),
            confidence: "all".into(),
            high_confidence: true,
        }
    }
}

const MAX_CANDIDATE_PAGE_SIZE: usize = 250;
const MAX_CANDIDATE_SEARCH_BYTES: usize = 4096;
const MAX_CANDIDATE_SELECTION_RULES: usize = 64;

/// Filter, sort and page a session's JSONL candidate stream without loading
/// the full result set. The heap retains at most `limit` candidate records.
pub fn query_candidates(
    dir: impl AsRef<Path>,
    query: &CandidatePageQuery,
) -> Result<CandidatePage> {
    validate_candidate_query(query)?;
    if query.before && query.cursor.is_none() {
        return Err(Error::invalid("a previous-page request requires a cursor"));
    }
    let signature = query_signature(query);
    if let Some(cursor) = &query.cursor {
        if cursor.query_signature != signature {
            return Err(Error::invalid(
                "candidate page cursor does not match the active filters and sort order",
            ));
        }
        if !matches!(
            (&cursor.value, query.sort.as_str()),
            (CandidateSortValue::Number(_), "size")
                | (
                    CandidateSortValue::Text(_),
                    "name" | "path" | "format" | "confidence" | "modified"
                )
        ) {
            return Err(Error::invalid(
                "candidate page cursor has an invalid sort value",
            ));
        }
    }

    let page_limit = query.limit.clamp(1, MAX_CANDIDATE_PAGE_SIZE);
    let search = query.search.to_lowercase();
    let mut reader = CandidateReader::open(dir)?;
    let mut total_matching = 0u64;
    let mut eligible = 0usize;
    let mut forward = BinaryHeap::<OrderedCandidate>::with_capacity(page_limit);
    let mut backward = BinaryHeap::<Reverse<OrderedCandidate>>::with_capacity(page_limit);

    while let Some(candidate) = reader.next_candidate() {
        let candidate = candidate?;
        if !candidate_matches_query(&candidate, query, &search) {
            continue;
        }
        total_matching = total_matching.saturating_add(1);
        let item = OrderedCandidate::new(candidate, &query.sort, query.descending);
        let relative_to_cursor = query
            .cursor
            .as_ref()
            .map(|cursor| item.compare_cursor(cursor))
            .transpose()?;
        let in_requested_direction = match relative_to_cursor {
            None => true,
            Some(Ordering::Greater) => !query.before,
            Some(Ordering::Less) => query.before,
            Some(Ordering::Equal) => false,
        };
        if !in_requested_direction {
            continue;
        }

        eligible = eligible.saturating_add(1);
        if query.before {
            if backward.len() < page_limit {
                backward.push(Reverse(item));
            } else if backward
                .peek()
                .is_some_and(|worst| item.cmp(&worst.0) == Ordering::Greater)
            {
                backward.pop();
                backward.push(Reverse(item));
            }
        } else if forward.len() < page_limit {
            forward.push(item);
        } else if forward
            .peek()
            .is_some_and(|worst| item.cmp(worst) == Ordering::Less)
        {
            forward.pop();
            forward.push(item);
        }
    }

    let mut selected: Vec<OrderedCandidate> = if query.before {
        backward.into_iter().map(|item| item.0).collect()
    } else {
        forward.into_vec()
    };
    selected.sort();
    let before_cursor = selected.first().map(|item| item.cursor(signature.clone()));
    let after_cursor = selected.last().map(|item| item.cursor(signature));
    let candidates = selected.into_iter().map(|item| item.candidate).collect();

    Ok(CandidatePage {
        total_matching,
        candidates,
        has_more: eligible > page_limit,
        before_cursor,
        after_cursor,
    })
}

/// Count and total the size of candidates included by the global “Verified+”
/// selection without retaining their records or IDs in memory.
pub fn candidate_selection_summary(
    dir: impl AsRef<Path>,
    rules: &[CandidateSelectionRule],
    ids: &HashSet<u64>,
    excluded_ids: &HashSet<u64>,
) -> Result<CandidateSelectionSummary> {
    let compiled_rules = compile_selection_rules(rules)?;
    let mut reader = CandidateReader::open(dir)?;
    let mut selected = CandidateSelectionSummary { count: 0, bytes: 0 };
    while let Some(candidate) = reader.next_candidate() {
        let candidate = candidate?;
        let included = ids.contains(&candidate.id)
            || candidate_matches_selection_rules(&candidate, &compiled_rules);
        if included && !excluded_ids.contains(&candidate.id) {
            selected.count = selected.count.saturating_add(1);
            selected.bytes = selected.bytes.saturating_add(candidate.size);
        }
    }
    Ok(selected)
}

pub fn high_confidence_selection_summary(
    dir: impl AsRef<Path>,
) -> Result<CandidateSelectionSummary> {
    candidate_selection_summary(
        dir,
        &[CandidateSelectionRule::high_confidence()],
        &HashSet::new(),
        &HashSet::new(),
    )
}

fn validate_candidate_query(query: &CandidatePageQuery) -> Result<()> {
    if query.search.len() > MAX_CANDIDATE_SEARCH_BYTES {
        return Err(Error::invalid(format!(
            "candidate search text exceeds {MAX_CANDIDATE_SEARCH_BYTES} bytes"
        )));
    }
    if !matches!(
        query.category.as_str(),
        "all"
            | "image"
            | "video"
            | "audio"
            | "document"
            | "archive"
            | "database"
            | "executable"
            | "source"
            | "other"
    ) {
        return Err(Error::invalid("unknown candidate category"));
    }
    if !matches!(
        query.confidence.as_str(),
        "all" | "verified" | "likely" | "partial" | "unverified"
    ) {
        return Err(Error::invalid("unknown candidate confidence label"));
    }
    if !matches!(
        query.sort.as_str(),
        "name" | "path" | "size" | "format" | "confidence" | "modified"
    ) {
        return Err(Error::invalid("unknown candidate sort column"));
    }
    Ok(())
}

fn validate_selection_rule(rule: &CandidateSelectionRule) -> Result<()> {
    if rule.search.len() > MAX_CANDIDATE_SEARCH_BYTES {
        return Err(Error::invalid(format!(
            "candidate search text exceeds {MAX_CANDIDATE_SEARCH_BYTES} bytes"
        )));
    }
    if !matches!(
        rule.category.as_str(),
        "all"
            | "image"
            | "video"
            | "audio"
            | "document"
            | "archive"
            | "database"
            | "executable"
            | "source"
            | "other"
    ) {
        return Err(Error::invalid("unknown candidate category"));
    }
    if !matches!(
        rule.confidence.as_str(),
        "all" | "verified" | "likely" | "partial" | "unverified"
    ) {
        return Err(Error::invalid("unknown candidate confidence label"));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct CompiledCandidateSelectionRule {
    search: String,
    category: String,
    confidence: String,
    high_confidence: bool,
}

/// Validate and compile global selection rules for use by CLI, GUI, and other
/// frontends. Keeping compilation shared prevents selection semantics drifting.
pub fn compile_selection_rules(
    rules: &[CandidateSelectionRule],
) -> Result<Vec<CompiledCandidateSelectionRule>> {
    if rules.len() > MAX_CANDIDATE_SELECTION_RULES {
        return Err(Error::invalid(format!(
            "candidate selection has more than {MAX_CANDIDATE_SELECTION_RULES} global rules"
        )));
    }
    rules
        .iter()
        .map(|rule| {
            validate_selection_rule(rule)?;
            Ok(CompiledCandidateSelectionRule {
                search: rule.search.to_lowercase(),
                category: rule.category.clone(),
                confidence: rule.confidence.clone(),
                high_confidence: rule.high_confidence,
            })
        })
        .collect()
}

fn query_signature(query: &CandidatePageQuery) -> String {
    // Serialize a tuple rather than delimiters so arbitrary search text cannot
    // collide with the other query fields.
    serde_json::to_string(&(
        &query.search,
        &query.category,
        &query.confidence,
        &query.sort,
        query.descending,
    ))
    .expect("serializing a tuple of strings and a boolean cannot fail")
}

fn candidate_matches_query(
    candidate: &Candidate,
    query: &CandidatePageQuery,
    search: &str,
) -> bool {
    if query.category != "all" && candidate.category.as_str() != query.category {
        return false;
    }
    if query.confidence != "all" && candidate.confidence.label.as_str() != query.confidence {
        return false;
    }
    if search.is_empty() {
        return true;
    }
    candidate.name.to_lowercase().contains(search)
        || candidate.path.to_lowercase().contains(search)
        || candidate.format.to_lowercase().contains(search)
}

/// Return whether a candidate matches at least one compiled global rule.
pub fn candidate_matches_selection_rules(
    candidate: &Candidate,
    rules: &[CompiledCandidateSelectionRule],
) -> bool {
    let mut lowercase_fields: Option<(String, String, String)> = None;
    for rule in rules {
        if rule.high_confidence {
            if matches!(
                candidate.confidence.label,
                ConfidenceLabel::Verified | ConfidenceLabel::Likely
            ) {
                return true;
            }
            continue;
        }
        if rule.category != "all" && candidate.category.as_str() != rule.category {
            continue;
        }
        if rule.confidence != "all" && candidate.confidence.label.as_str() != rule.confidence {
            continue;
        }
        if rule.search.is_empty() {
            return true;
        }
        let fields = lowercase_fields.get_or_insert_with(|| {
            (
                candidate.name.to_lowercase(),
                candidate.path.to_lowercase(),
                candidate.format.to_lowercase(),
            )
        });
        if fields.0.contains(&rule.search)
            || fields.1.contains(&rule.search)
            || fields.2.contains(&rule.search)
        {
            return true;
        }
    }
    false
}

struct OrderedCandidate {
    candidate: Candidate,
    value: CandidateSortValue,
    descending: bool,
}

impl OrderedCandidate {
    fn new(candidate: Candidate, sort: &str, descending: bool) -> Self {
        let value = match sort {
            "name" => CandidateSortValue::Text(candidate.name.to_lowercase()),
            "path" => CandidateSortValue::Text(candidate.path.to_lowercase()),
            "size" => CandidateSortValue::Number(candidate.size),
            "format" => CandidateSortValue::Text(candidate.format.to_lowercase()),
            "confidence" => {
                CandidateSortValue::Text(candidate.confidence.label.as_str().to_string())
            }
            "modified" => CandidateSortValue::Text(
                candidate
                    .modified
                    .as_deref()
                    .unwrap_or_default()
                    .to_lowercase(),
            ),
            _ => unreachable!("candidate query sort is validated"),
        };
        Self {
            candidate,
            value,
            descending,
        }
    }

    fn compare_cursor(&self, cursor: &CandidatePageCursor) -> Result<Ordering> {
        let order = self.value.cmp(&cursor.value);
        if matches!(
            (&self.value, &cursor.value),
            (CandidateSortValue::Text(_), CandidateSortValue::Number(_))
                | (CandidateSortValue::Number(_), CandidateSortValue::Text(_))
        ) {
            return Err(Error::invalid(
                "candidate page cursor sort value has the wrong type",
            ));
        }
        let order = if self.descending {
            order.reverse()
        } else {
            order
        };
        Ok(order.then(self.candidate.id.cmp(&cursor.id)))
    }

    fn cursor(&self, query_signature: String) -> CandidatePageCursor {
        CandidatePageCursor {
            id: self.candidate.id,
            value: self.value.clone(),
            query_signature,
        }
    }
}

impl Ord for OrderedCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        let order = self.value.cmp(&other.value);
        let order = if self.descending {
            order.reverse()
        } else {
            order
        };
        order.then(self.candidate.id.cmp(&other.candidate.id))
    }
}

impl PartialOrd for OrderedCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for OrderedCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for OrderedCandidate {}

pub fn now_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    unix_to_iso(secs).unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
}

fn make_session_id(created: &str, source_path: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mut h = Sha256::new();
    h.update(created.as_bytes());
    h.update(std::process::id().to_le_bytes());
    h.update(nanos.to_le_bytes());
    h.update(source_path.as_bytes());
    let digest = h.finalize();
    let suffix = crate::source::hex(&digest[..4]);
    let compact: String = created
        .chars()
        .filter(|c| c.is_ascii_digit())
        .take(14)
        .collect();
    format!("{compact}-{suffix}")
}

/// Human label used in reports and CLI output.
pub fn confidence_label_str(label: ConfidenceLabel) -> &'static str {
    label.as_str()
}

/// Method label used in reports.
pub fn method_label_str(method: RecoveryMethod) -> &'static str {
    method.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::candidate::{Confidence, DataLocation};

    fn source() -> SourceIdentity {
        SourceIdentity {
            kind: crate::source::SourceKind::Image,
            path: "test-volume://session-test.img".into(),
            device_id: None,
            storage_id: None,
            backing_storage_ids: Vec::new(),
            size: 4096,
            fingerprint: "a".repeat(64),
        }
    }

    #[test]
    fn session_roundtrips_candidates() {
        let dir = std::env::temp_dir().join(format!("relift-session-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        {
            let mut s = Session::create(
                &dir,
                source(),
                SessionOptions {
                    include_live: false,
                    carve: false,
                    max_candidates: 10,
                    volume_indices: vec![],
                    manual_volume: None,
                    carve_formats: None,
                    dedup: false,
                    ..SessionOptions::default()
                },
            )
            .unwrap();
            let c = Candidate::new(
                "a.txt",
                3,
                "txt",
                DataLocation::resident(b"abc".to_vec()),
                RecoveryMethod::MetadataOnly,
                Confidence::verified(90, "test"),
                "test",
            );
            crate::fs::CandidateSink::emit(&mut s, c).unwrap();
            s.finish(SessionStatus::Complete).unwrap();
        }
        let h = load_header(&dir).unwrap();
        assert_eq!(h.summary.candidates, 1);
        assert_eq!(h.status, SessionStatus::Complete);
        let cs = load_candidates(&dir).unwrap();
        assert_eq!(cs.len(), 1);
        assert_eq!(cs[0].id, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_empty_session_dir_is_refused() {
        let dir = std::env::temp_dir().join(format!("relift-session2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("keep.txt"), b"x").unwrap();
        let e = Session::create(
            &dir,
            source(),
            SessionOptions {
                include_live: false,
                carve: false,
                max_candidates: 10,
                volume_indices: vec![],
                manual_volume: None,
                carve_formats: None,
                dedup: false,
                ..SessionOptions::default()
            },
        )
        .unwrap_err();
        assert!(e.to_string().contains("not empty"));
        let _ = fs::remove_dir_all(&dir);
    }

    fn options() -> SessionOptions {
        SessionOptions {
            include_live: false,
            carve: false,
            max_candidates: 10,
            volume_indices: vec![],
            manual_volume: None,
            carve_formats: None,
            dedup: false,
            ..SessionOptions::default()
        }
    }

    #[test]
    fn options_preserve_resume_semantics() {
        let custom = crate::carve::CustomCarver {
            name: "fixture".into(),
            ext: "fix".into(),
            magic: b"FIX".to_vec(),
            magic_offset: 2,
            max_size: 4096,
            length: crate::carve::CompiledLengthStrategy::Fixed { size: 64 },
            secondary: None,
        };
        let options = SessionOptions {
            unallocated: true,
            journal: false,
            custom_carvers: Some(vec![custom]),
            ..SessionOptions::default()
        };
        let json = serde_json::to_string(&options).unwrap();
        let decoded: SessionOptions = serde_json::from_str(&json).unwrap();
        assert!(decoded.unallocated);
        assert!(!decoded.journal);
        let custom = decoded.custom_carvers.unwrap();
        assert_eq!(custom.len(), 1);
        assert_eq!(custom[0].magic_offset, 2);
        assert_eq!(custom[0].magic, b"FIX");
    }

    fn emit_named(session: &mut Session, name: &str) {
        let c = Candidate::new(
            name,
            3,
            "txt",
            DataLocation::resident(b"abc".to_vec()),
            RecoveryMethod::MetadataOnly,
            Confidence::verified(90, "test"),
            "test",
        );
        crate::fs::CandidateSink::emit(session, c).unwrap();
    }

    fn emit_query_candidate(
        session: &mut Session,
        name: &str,
        format: &str,
        size: u64,
        confidence: ConfidenceLabel,
        path: &str,
    ) {
        let candidate = Candidate::new(
            name,
            size,
            format,
            DataLocation::resident(Vec::new()),
            RecoveryMethod::MetadataOnly,
            Confidence::new(confidence, 80, vec!["query fixture".into()]),
            "test",
        )
        .with_path(path);
        crate::fs::CandidateSink::emit(session, candidate).unwrap();
    }

    fn candidate_page_query() -> CandidatePageQuery {
        CandidatePageQuery {
            search: String::new(),
            category: "all".into(),
            confidence: "all".into(),
            sort: "name".into(),
            descending: false,
            cursor: None,
            before: false,
            limit: 2,
        }
    }

    #[test]
    fn candidate_pages_keep_global_filters_sort_and_cursor_navigation() {
        let dir =
            std::env::temp_dir().join(format!("relift-candidate-pages-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        {
            let mut session = Session::create(&dir, source(), options()).unwrap();
            emit_query_candidate(
                &mut session,
                "zeta.jpg",
                "jpg",
                9,
                ConfidenceLabel::Verified,
                "DCIM",
            );
            emit_query_candidate(
                &mut session,
                "alpha.txt",
                "txt",
                4,
                ConfidenceLabel::Likely,
                "Documents",
            );
            emit_query_candidate(
                &mut session,
                "middle.jpg",
                "jpg",
                2,
                ConfidenceLabel::Partial,
                "DCIM",
            );
            emit_query_candidate(
                &mut session,
                "Beta.jpg",
                "jpg",
                7,
                ConfidenceLabel::Verified,
                "DCIM",
            );
            session.finish(SessionStatus::Complete).unwrap();
        }

        let mut query = candidate_page_query();
        query.search = "JPG".into();
        query.category = "image".into();
        let first = query_candidates(&dir, &query).unwrap();
        assert_eq!(first.total_matching, 3);
        assert!(first.has_more);
        assert_eq!(
            first
                .candidates
                .iter()
                .map(|candidate| candidate.name.as_str())
                .collect::<Vec<_>>(),
            vec!["Beta.jpg", "middle.jpg"]
        );

        let cursor_json = serde_json::to_value(first.after_cursor.as_ref().unwrap()).unwrap();
        assert!(cursor_json.get("query_signature").is_some());
        query.cursor = Some(serde_json::from_value(cursor_json).unwrap());
        let second = query_candidates(&dir, &query).unwrap();
        assert_eq!(second.total_matching, 3);
        assert!(!second.has_more);
        assert_eq!(second.candidates[0].name, "zeta.jpg");

        query.cursor = second.before_cursor;
        query.before = true;
        let previous = query_candidates(&dir, &query).unwrap();
        assert!(!previous.has_more);
        assert_eq!(
            previous
                .candidates
                .iter()
                .map(|candidate| candidate.name.as_str())
                .collect::<Vec<_>>(),
            vec!["Beta.jpg", "middle.jpg"]
        );

        let mut descending = candidate_page_query();
        descending.sort = "size".into();
        descending.descending = true;
        let largest = query_candidates(&dir, &descending).unwrap();
        assert_eq!(
            largest
                .candidates
                .iter()
                .map(|candidate| candidate.size)
                .collect::<Vec<_>>(),
            vec![9, 7]
        );
        assert!(largest.has_more);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn candidate_page_caps_memory_even_when_the_requested_limit_is_huge() {
        let dir = std::env::temp_dir().join(format!(
            "relift-candidate-page-limit-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        {
            let mut session = Session::create(&dir, source(), options()).unwrap();
            for index in 0..300 {
                emit_query_candidate(
                    &mut session,
                    &format!("file-{index:03}.txt"),
                    "txt",
                    index,
                    ConfidenceLabel::Verified,
                    "",
                );
            }
            session.finish(SessionStatus::Complete).unwrap();
        }
        let mut query = candidate_page_query();
        query.limit = usize::MAX;
        let page = query_candidates(&dir, &query).unwrap();
        assert_eq!(page.total_matching, 300);
        assert_eq!(page.candidates.len(), 250);
        assert!(page.has_more);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn candidate_page_rejects_a_cursor_from_different_filters() {
        let dir = std::env::temp_dir().join(format!(
            "relift-candidate-page-cursor-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        {
            let mut session = Session::create(&dir, source(), options()).unwrap();
            emit_named(&mut session, "one.txt");
            session.finish(SessionStatus::Complete).unwrap();
        }
        let mut query = candidate_page_query();
        let page = query_candidates(&dir, &query).unwrap();
        query.cursor = page.after_cursor;
        query.search = "one".into();
        assert!(query_candidates(&dir, &query).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn high_confidence_selection_summary_counts_verified_and_likely_candidates() {
        let dir =
            std::env::temp_dir().join(format!("relift-candidate-selection-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        {
            let mut session = Session::create(&dir, source(), options()).unwrap();
            emit_query_candidate(
                &mut session,
                "verified.jpg",
                "jpg",
                11,
                ConfidenceLabel::Verified,
                "",
            );
            emit_query_candidate(
                &mut session,
                "likely.txt",
                "txt",
                13,
                ConfidenceLabel::Likely,
                "",
            );
            emit_query_candidate(
                &mut session,
                "partial.pdf",
                "pdf",
                17,
                ConfidenceLabel::Partial,
                "",
            );
            session.finish(SessionStatus::Complete).unwrap();
        }
        let selected = high_confidence_selection_summary(&dir).unwrap();
        assert_eq!(selected.count, 2);
        assert_eq!(selected.bytes, 24);

        let rules = vec![
            CandidateSelectionRule::high_confidence(),
            CandidateSelectionRule {
                search: String::new(),
                category: "image".into(),
                confidence: "all".into(),
                high_confidence: false,
            },
        ];
        let combined =
            candidate_selection_summary(&dir, &rules, &HashSet::from([3]), &HashSet::from([1]))
                .unwrap();
        assert_eq!(combined.count, 2);
        assert_eq!(combined.bytes, 30);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resume_truncates_to_checkpoint_and_continues_ids() {
        let dir = std::env::temp_dir().join(format!("relift-resume-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        {
            let mut s = Session::create(&dir, source(), options()).unwrap();
            emit_named(&mut s, "a.txt");
            emit_named(&mut s, "b.txt");
            s.record_volume_complete(0).unwrap();
            emit_named(&mut s, "c.txt");
            s.finish(SessionStatus::Cancelled).unwrap();
        }
        // A process can die mid-write; the checkpoint boundary must discard the
        // complete-but-uncommitted candidate as well as any torn tail.
        {
            use std::io::Write as _;
            let mut f = OpenOptions::new()
                .append(true)
                .open(dir.join(CANDIDATES_FILE))
                .unwrap();
            f.write_all(b"{\"torn\":").unwrap();
        }

        let header = load_header(&dir).unwrap();
        assert_eq!(
            header.checkpoint.as_ref().unwrap().completed_volumes,
            vec![0]
        );
        let current_source = source();
        let mut s = Session::resume(&dir, header, &current_source).unwrap();
        assert_eq!(s.header().summary.candidates, 2);
        assert_eq!(s.header().summary.by_format.get("txt"), Some(&2));

        emit_named(&mut s, "d.txt");
        s.finish(SessionStatus::Complete).unwrap();

        let candidates = load_candidates(&dir).unwrap();
        assert_eq!(
            candidates.iter().map(|c| c.id).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(candidates[2].name, "d.txt");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_writer_lock_excludes_concurrent_resume_until_released() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("session");
        let mut writer = Session::create(&dir, source(), options()).unwrap();

        let error = SessionLock::acquire(&dir).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("in use by another Relift writer"),
            "{error}"
        );
        let header = load_header(&dir).unwrap();
        let error = Session::resume(&dir, header, &source()).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("in use by another Relift writer"),
            "{error}"
        );

        // Finishing releases the writer lock even while the handle still lives.
        writer.finish(SessionStatus::Cancelled).unwrap();
        let lock = SessionLock::acquire(&dir).unwrap();
        drop(lock);
        drop(writer);
        let header = load_header(&dir).unwrap();
        Session::resume(&dir, header, &source()).unwrap();

        // Dropping an unfinished writer releases the OS lock for cleanup.
        let dir = temp.path().join("session-drop");
        let writer = Session::create(&dir, source(), options()).unwrap();
        assert!(SessionLock::acquire(&dir).is_err());
        drop(writer);
        SessionLock::acquire(&dir).unwrap();
    }

    #[test]
    fn resume_reloads_header_under_lock_and_refuses_stale_completed_session() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("session");
        let mut writer = Session::create(&dir, source(), options()).unwrap();
        let stale = load_header(&dir).unwrap();
        assert_eq!(stale.status, SessionStatus::Scanning);
        writer.finish(SessionStatus::Complete).unwrap();

        let error = Session::resume(&dir, stale, &source()).unwrap_err();
        assert!(error.to_string().contains("already complete"), "{error}");
        assert_eq!(load_header(&dir).unwrap().status, SessionStatus::Complete);
    }

    #[test]
    fn resume_refuses_a_candidates_file_shorter_than_its_checkpoint() {
        let dir = std::env::temp_dir().join(format!("relift-resume-short-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        {
            let mut s = Session::create(&dir, source(), options()).unwrap();
            emit_named(&mut s, "a.txt");
            s.record_volume_complete(0).unwrap();
            s.finish(SessionStatus::Cancelled).unwrap();
        }
        let header = load_header(&dir).unwrap();
        let path = dir.join(CANDIDATES_FILE);
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(1)
            .unwrap();
        let current_source = source();
        let e = Session::resume(&dir, header, &current_source).unwrap_err();
        assert!(e.to_string().contains("damaged"), "{e}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_header_rename_preserves_the_existing_header() {
        let temp = tempfile::tempdir().unwrap();
        let header_path = temp.path().join(SESSION_FILE);
        fs::write(&header_path, b"original header").unwrap();
        let dir_handle = open_session_dir(temp.path()).unwrap();

        let error = replace_file(
            &dir_handle,
            temp.path(),
            "missing-session-header.tmp",
            SESSION_FILE,
        )
        .unwrap_err();

        assert!(error.to_string().contains("rename"), "{error}");
        assert_eq!(fs::read(&header_path).unwrap(), b"original header");
    }

    #[test]
    fn repeated_header_saves_replace_the_regular_file_and_remove_the_temp() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("session");
        let mut session = Session::create(&dir, source(), options()).unwrap();
        session.header.status = SessionStatus::Cancelled;
        fs::write(dir.join(SESSION_TEMP_FILE), b"stale crash temporary").unwrap();

        session.save_header().unwrap();
        session.save_header().unwrap();

        assert_eq!(load_header(&dir).unwrap().status, SessionStatus::Cancelled);
        assert!(!dir.join(SESSION_TEMP_FILE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn header_temp_symlink_cannot_overwrite_its_target() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("session");
        let session = Session::create(&dir, source(), options()).unwrap();
        let victim = temp.path().join("evidence.bin");
        fs::write(&victim, b"evidence must remain unchanged").unwrap();
        symlink(&victim, dir.join(SESSION_TEMP_FILE)).unwrap();

        let error = session.save_header().unwrap_err();

        assert!(error.to_string().contains("not a regular file"), "{error}");
        assert_eq!(
            fs::read(&victim).unwrap(),
            b"evidence must remain unchanged"
        );
        assert_eq!(load_header(&dir).unwrap().status, SessionStatus::Scanning);
    }

    #[cfg(unix)]
    #[test]
    fn recovery_log_symlink_cannot_append_to_its_target() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("session");
        Session::create(&dir, source(), options()).unwrap();
        let victim = temp.path().join("evidence.bin");
        fs::write(&victim, b"evidence must remain unchanged").unwrap();
        symlink(&victim, dir.join(RECOVERED_FILE)).unwrap();

        let error =
            append_json_line(&dir, RECOVERED_FILE, &serde_json::json!({"id": 1})).unwrap_err();

        assert!(error.to_string().contains("not a regular file"), "{error}");
        assert_eq!(
            fs::read(&victim).unwrap(),
            b"evidence must remain unchanged"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resume_and_candidate_reads_refuse_a_candidates_symlink_without_truncation() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("session");
        {
            let mut session = Session::create(&dir, source(), options()).unwrap();
            emit_named(&mut session, "a.txt");
            session.record_volume_complete(0).unwrap();
            session.finish(SessionStatus::Cancelled).unwrap();
        }
        let header = load_header(&dir).unwrap();
        let original = vec![b'E'; 4096];
        let victim = temp.path().join("evidence.bin");
        fs::write(&victim, &original).unwrap();
        fs::remove_file(dir.join(CANDIDATES_FILE)).unwrap();
        symlink(&victim, dir.join(CANDIDATES_FILE)).unwrap();

        let current_source = source();
        let resume_error = Session::resume(&dir, header, &current_source).unwrap_err();
        assert!(
            resume_error.to_string().contains("not a regular file"),
            "{resume_error}"
        );
        assert!(load_candidates(&dir).is_err());
        assert_eq!(fs::read(&victim).unwrap(), original);
    }
}
