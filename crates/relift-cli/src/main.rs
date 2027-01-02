//! Relift command-line interface.
//!
//! Every command that reads evidence goes through the same read-only core used
//! by the tests. The CLI never writes to a source: `scan` streams candidates
//! into a session directory, `recover` writes only below an explicitly chosen
//! destination, and `image` writes a new file with `create_new`.

use std::cell::Cell;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, IsTerminal, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{generate, Shell};
use relift_core::browser;
use relift_core::candidate::ConfidenceLabel;
use relift_core::carve::{parse_format_selection, registered_format_count, registered_formats};
use relift_core::dedup;
use relift_core::devices::{
    doctor, doctor_with_options, list_devices, probe_raw_device, CheckStatus, DeviceList,
    DoctorOptions,
};
use relift_core::docmeta;
use relift_core::email;
use relift_core::engines;
use relift_core::entropy::{self, EntropyOptions};
use relift_core::error::Error;
use relift_core::exif;
use relift_core::filter::CandidateFilter;
use relift_core::fs::{FsKind, VolumeRef};
use relift_core::fuzzy::{self};
use relift_core::hash::{hash_file_with, HashAlgorithm};
use relift_core::hashdb::HashDb;
use relift_core::health::{
    hint_for_candidate, read_device_health, RecoverabilityHint, RecoveryPriority,
};
use relift_core::imaging::{create_image, ImageOptions};
use relift_core::mapfile::load_mapfile;
use relift_core::mobile_backup;
use relift_core::partitions::{read_partition_table, scan_lost_partitions};
use relift_core::photo_forensics;
use relift_core::preview;
use relift_core::raid::{RaidLevel, RaidSource};
use relift_core::recover::{
    confidence_rank, run_recovery, RecoverOptions, RecoveryStatus, RecoverySummary,
};
use relift_core::registry::{self, RegistryOptions};
use relift_core::repair;
use relift_core::report::{write_report, ReportFormat};
use relift_core::rescue::{
    rescue_acquire_with_domain, rescue_execute_plan, rescue_resume, RescueOptions, RescuePhaseMap,
};
use relift_core::salvage::{self, SalvageOptions};
use relift_core::scan::{run_scan, ScanProgress, ScanRequest};
use relift_core::session::{
    load_candidates, load_header, ManualVolume, SessionHeader, SessionStatus,
};
use relift_core::source::{
    hex, open_source, open_source_with_domain, FileSource, ReadOnlySource, WindowReader,
};
use relift_core::sqlite::{self, SqliteOptions};
use relift_core::timeline::{build_timeline, write_rows, TimelineFormat, TimelineOptions};
use relift_core::triage::{
    histogram_from, scan_artifacts, scan_strings, scan_wordlist, ArtifactKind, ArtifactOptions,
    StringsOptions, WordlistOptions,
};
use relift_core::util::{human_bytes, human_duration, parse_size};
use relift_core::virtual_disk::{open_forensic_image, open_virtual_disk};
use relift_core::winart::{self, WinArtifactOptions};
use relift_core::winartifacts;
use relift_core::yara;
use relift_core::{SCHEMA_VERSION, VERSION};
use serde::Serialize;

mod case_cmd;
mod config;
mod mcp;
mod tui;

/// Stable process exit codes. These are part of the CLI contract and are
/// documented in `docs/CLI.md`.
const EXIT_OK: u8 = 0;
const EXIT_RUNTIME: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_UNSAFE: u8 = 3;
const EXIT_MISMATCH: u8 = 4;
const EXIT_PARTIAL: u8 = 5;

#[derive(Debug, Parser)]
#[command(
    name = "relift",
    version = VERSION,
    about = "Read-only deleted-file recovery for disk images and drives",
    long_about = "Relift scans disk images and raw devices without writing to them, records what it \
                  finds in a session directory, and recovers validated byte ranges only to a \
                  separate destination. Unsupported filesystems and unvalidated carves are \
                  reported, never silently presented as recovered."
)]
struct Cli {
    /// Emit machine-readable JSON on stdout.
    #[arg(long, global = true)]
    json: bool,

    /// Path to a relift.toml configuration file. Defaults to ./relift.toml or
    /// $HOME/.config/relift/config.toml. CLI arguments override config values.
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Confirm every exact raw-device path referenced by this invocation.
    /// Image files do not require this flag; no device is opened without it.
    #[arg(long, global = true)]
    allow_raw_device: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Probe filesystems and write deleted-file candidates to a session.
    Scan(ScanArgs),
    /// List candidates saved in a session without writing anything.
    List(ListArgs),
    /// Recover candidates from a session into a destination directory.
    Recover(RecoverArgs),
    /// Copy a source to a new image file and write a SHA-256 manifest.
    Image(ImageArgs),
    /// List device metadata without opening raw disks; optionally probe one confirmed path.
    Devices(DeviceArgs),
    /// Run self-tests without raw access, or opt into an exact-path raw check.
    Doctor(DoctorArgs),
    /// List the registered carve formats usable with --carve-format.
    Formats,
    /// Interactive terminal UI for recovery (headless/SSH-capable; raw devices need --allow-raw-device).
    Tui(TuiArgs),
    /// Extract printable strings from a source (ASCII and UTF-16LE).
    Strings(StringsArgs),
    /// Extract indicators (emails, URLs, IPs, cards, keys) from a source.
    Artifacts(ArtifactsArgs),
    /// Hex-dump a byte range of a source.
    Hex(HexArgs),
    /// Find exact occurrences of a known file, or find validated files by format.
    Find(FindArgs),
    /// Analyze a JPEG or PNG for manipulation indicators (ELA, LSB, EXIF
    /// thumbnail mismatch, double-compression hints, trailing data).
    PhotoForensics(PhotoForensicsArgs),
    /// Export a session as a chronological forensic timeline.
    Timeline(TimelineArgs),
    /// Read EXIF metadata from a JPEG or TIFF (file or image offset).
    Exif(ExifArgs),
    /// Parse a Windows Registry hive (`regf`) into key paths and values.
    Registry(RegistryArgs),
    /// Hash files and optionally match them against an NSRL hash set.
    Hash(HashArgs),
    /// Render a saved session as JSON, HTML or CSV.
    Report(ReportArgs),
    /// Generate shell completions.
    Completions(CompletionsArgs),
    /// Print version and schema information.
    Version,
    /// Show partition table (MBR/GPT/APM) and probe filesystems.
    Partitions(PartitionsArgs),
    /// Scan for lost/deleted partitions by filesystem signature.
    PartitionsScan(PartitionsScanArgs),
    /// Inspect virtual disk image (VHD/VHDX/VMDK/QCOW/VDI).
    VirtualDisk(VirtualDiskArgs),
    /// Inspect forensic image (E01/Ex01/AFF4).
    ForensicImage(ForensicImageArgs),
    /// Inspect a source or session: identity, fingerprint, partition layout.
    Info(InfoArgs),
    /// Verify a session's recovered files against stored SHA-256 hashes.
    Verify(VerifyArgs),
    /// Identify a file's type from its contents.
    Identify(IdentifyArgs),
    /// Summarize a directory of recovered files.
    Triage(TriageArgs),
    /// Find byte-identical duplicate files by SHA-256 and report or move them.
    Dedup(DedupArgs),
    /// Manage and inspect recovery sessions.
    Session(SessionArgs),
    /// Record tamper-evident session case notes, tags, and review decisions.
    Case(case_cmd::CaseArgs),
    /// Verify a LUKS1/LUKS2 credential and optionally write a decrypted
    /// plaintext image to a separate volume.
    Unlock(UnlockArgs),
    /// Mount a recovery session as a read-only FUSE filesystem.
    /// Browse recovered candidates at their original paths without extraction.
    /// Linux and macOS only (requires fuse/libfuse or macFUSE/osxfuse).
    Mount(MountArgs),
    /// Show offline self-update status (no update check, download, or install).
    SelfUpdate(SelfUpdateArgs),
    /// Run a read-only MCP server exposing recovery tools.
    Mcp(McpArgs),
    /// Inspect or import a ddrescue-compatible bad-sector mapfile.
    Mapfile(MapfileArgs),
    /// Mark bad/untried mapfile ranges in a copy of an acquired image (ddrescue fill-mode equivalent).
    Fill(FillArgs),
    /// Export selected candidate extents as a ddrescue priority domain.
    RescueDomain(RescueDomainArgs),
    /// Plan ordered NTFS boot, metadata, candidate, and remainder rescue maps.
    RescuePlan(RescuePlanArgs),
    /// Execute or resume an ordered rescue plan with read-once good-range handling.
    RescueRun(RescueRunArgs),
    /// Detect, assemble, or image Linux MD RAID arrays (read-only; superblock or blind geometry).
    Raid(RaidArgs),
    /// Detect Linux LVM2 metadata; assemble logical volumes as read-only
    /// virtual sources; scan assembled LVs for deleted files.
    Lvm(LvmArgs),
    /// Compute or compare ssdeep/sdhash fuzzy hashes.
    Fuzzy(FuzzyArgs),
    /// Carve deleted rows from SQLite databases (browser, app, message stores).
    Sqlite(SqliteArgs),
    /// Recover entries from a damaged ZIP archive by scanning local headers.
    Salvage(SalvageArgs),
    /// Structurally repair a damaged image, audio, video, PDF, or ZIP file
    /// (rebuilds containers, fixes CRCs, appends missing markers). Read-only;
    /// output goes only to a separate destination.
    Repair(RepairArgs),
    /// Check boot-sector / superblock redundancy across all documented
    /// copies (read-only; nothing is written to media).
    FsCheck(FsCheckArgs),
    /// List Windows Volume Shadow Copy (VSS) snapshots inside an NTFS volume
    /// and reconstruct one to a new image on a separate volume (read-only).
    Vss(VssArgs),
    /// Map block-level entropy (compressed/encrypted vs text/zero regions).
    Entropy(EntropyArgs),
    /// Read device health (SMART/NVMe) and emit per-file recoverability hints.
    Health(HealthArgs),
    /// Inspect an iPhone/iPad backup or Android storage directory for recoverable
    /// media names and export existing backing files to a separate destination.
    Mobile(MobileArgs),
    /// Carve Windows deletion artifacts ($Recycle.Bin $I, $UsnJrnl:$J).
    WinArtifacts(WinArtifactsArgs),
    /// Serve a local read-only HTTP API over a session directory.
    Serve(ServeArgs),
    /// Merge two recovery sessions into one.
    SessionMerge(SessionMergeArgs),
    /// Diff two recovery sessions.
    SessionDiff(SessionDiffArgs),
    /// Generate a bounded read-only preview of a recovered file.
    Preview(PreviewArgs),
    /// Parse Windows Event Log (EVTX) records from a source.
    Evtx(EvtxArgs),
    /// Scan a file or source with embedded YARA rules.
    Yara(YaraArgs),
    /// Schema-aware browser artifact scan from Chrome/Edge/Firefox SQLite
    /// databases (history, visits, cookies, downloads, bookmarks, form history).
    Browser(BrowserArgs),
    /// Parse email messages from EML files, MBOX mailboxes, or carved raw data.
    Email(EmailArgs),
    /// Inspect document metadata (OOXML/ODF docProps and legacy Office OLE
    /// SummaryInformation/DocumentSummaryInformation streams).
    #[command(name = "docmeta")]
    DocMeta(DocMetaArgs),
    /// Optional orchestration of mature external engines (PhotoRec, TSK
    /// tsk_recover, GNU ddrescue). Relift's native engine stays primary; these
    /// are fallbacks for filesystems or fragments native recovery cannot reach.
    Engines(EnginesArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ScanMode {
    /// Metadata recovery only. Never reads the whole volume.
    Quick,
    /// Metadata recovery plus validated signature carving.
    Deep,
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Disk image or raw device path.
    source: PathBuf,

    /// New or empty directory for session output (existing directory with --resume).
    #[arg(long, value_name = "DIR")]
    session: PathBuf,

    /// Resume an interrupted scan in an existing session directory. The
    /// session's recorded scan options are used.
    #[arg(long)]
    resume: bool,

    /// Scan preset: quick (metadata only) or deep (metadata + carving).
    #[arg(long, value_enum, value_name = "MODE")]
    mode: Option<ScanMode>,

    /// Also list files that are still allocated.
    #[arg(long, conflicts_with = "no_live")]
    live: bool,

    /// Do not include files that are still allocated (overrides config).
    #[arg(long, conflicts_with = "live")]
    no_live: bool,

    /// Run signature carving in addition to metadata recovery.
    #[arg(long, conflicts_with = "no_carve")]
    carve: bool,

    /// Disable signature carving (overrides config and the deep preset).
    #[arg(long, conflicts_with = "carve")]
    no_carve: bool,

    /// Scan only this volume index (repeatable).
    #[arg(long = "volume", value_name = "INDEX")]
    volume: Vec<u32>,

    /// Manual volume offset in bytes (requires --length when not --unlock;
    /// encryption volume offset when --unlock is specified).
    #[arg(long, value_name = "BYTES")]
    offset: Option<String>,

    /// Manual volume length in bytes (requires --offset when not --unlock).
    #[arg(long, value_name = "BYTES")]
    length: Option<String>,

    /// Stop after this many candidates.
    #[arg(long, value_name = "N")]
    max_candidates: Option<usize>,

    /// Restrict carving to this format (repeatable); see `relift formats`.
    /// Overrides config scan.carve_formats. Default: all registered formats.
    #[arg(long = "carve-format", value_name = "FORMAT")]
    carve_format: Vec<String>,

    /// Add a user-defined custom carver from a JSON spec (repeatable). See
    /// the custom carver documentation for the spec format.
    #[arg(long = "custom-carver", value_name = "JSON")]
    custom_carver: Vec<String>,

    /// Import a foremost-style signature database (.conf) and carve with its
    /// formats (repeatable). Each file is parsed and compiled into custom
    /// carvers scanned in addition to registered formats.
    #[arg(long = "signature-db", value_name = "PATH")]
    signature_db: Vec<PathBuf>,

    /// Export all registered carve formats as a foremost-style signature
    /// database to PATH and exit.
    #[arg(long = "signature-db-export", value_name = "PATH")]
    signature_db_export: Option<PathBuf>,

    /// Only carve unallocated (free) space, skipping blocks the filesystem's
    /// allocation metadata marks as live. Supported for FAT/exFAT/NTFS/ext.
    #[arg(long)]
    unallocated: bool,

    /// Also run conservative fragmented-carving validation after signature
    /// carving. Emits complete contiguous JPEG/PNG/ZIP/Ogg/GZIP/MP4/PDF
    /// extents, plus JPEGs whose fragments are ordered by a continuous
    /// restart-marker (RSTn) sequence across free-space ranges, PNGs whose
    /// chunk CRC-32s verify across free-space joins and re-validate as one
    /// complete PNG, non-ZIP64 archives whose entry CRC-32s, decompressed
    /// sizes, and central-directory/EOCD records verify across joins, Ogg
    /// streams whose page CRC-32s, one serial number, and consecutive page
    /// sequence numbers verify across joins up to an EOS page, gzip members
    /// whose raw-deflate stream continues across joins to a matching
    /// CRC-32/ISIZE trailer, MP4/ISO-BMFF files whose top-level box chain
    /// continues from a complete ftyp anchor across joins, closes mdat
    /// exactly, ends at a box boundary, and passes moov sample-table
    /// consistency, and PDFs whose terminal startxref/xref table or
    /// cross-reference stream, /Prev chain, and in-use object offsets all
    /// validate on the assembled bytes. Such reconstructions are labeled
    /// "likely": fragment order is proven, but bytes lost inside gaps are
    /// absent and byte-exactness is not guaranteed.
    #[arg(long)]
    fragmented: bool,

    /// Skip carved candidates whose content SHA-256 was already emitted
    /// (content deduplication).
    #[arg(long)]
    dedup: bool,

    /// Also emit carved candidates whose structural validator rejected them
    /// but whose magic-byte signature matched (keep-corrupted mode). These are
    /// labeled Partial and may be incomplete or incorrect; the examiner decides
    /// whether they are useful.
    #[arg(long)]
    keep_corrupted: bool,

    /// Also run brute-force JPEG fragment reassembly: tries every RST starting
    /// number and falls back to a default restart interval when DRI is absent.
    /// Returns Partial-confidence reconstructions.
    #[arg(long)]
    brute_force: bool,

    /// Use smaller read buffers and tighter reassembly budgets to reduce
    /// memory usage on constrained systems.
    #[arg(long)]
    low_memory: bool,

    /// Start the scan in a paused state. The scan blocks at check points
    /// until paused is cleared externally (e.g. by the MCP server or another
    /// process setting the paused flag). Primarily useful with MCP where the
    /// server holds the pause flag.
    #[arg(long)]
    pause: bool,

    /// Clear the pause flag so the scan runs normally. Use with --resume to
    /// continue a paused scan from a previous invocation.
    #[arg(long)]
    resume_pause: bool,

    /// Worker threads for the signature scan. `1` is sequential.
    /// Explicit values override `scan.jobs`, including a lower value.
    #[arg(long, value_name = "N")]
    jobs: Option<usize>,

    /// Recurse into container candidates (ZIP, gzip, tar, etc.) this many
    /// levels deep during carving. `0` disables recursion and overrides config.
    #[arg(long, value_name = "N")]
    recursive_depth: Option<u32>,

    /// Disable jbd2 journal recovery for ext3/ext4 (journal scan rebuilds
    /// deleted inodes whose extent tree was zeroed on deletion and restores
    /// names of deleted inodes whose directory entries were cleared).
    #[arg(long)]
    no_journal: bool,

    /// ext4magic-style time window for jbd2 journal inode-copy selection, as
    /// Unix epoch seconds. Journaled copies whose inode ctime is after
    /// --journal-before are rejected; the newest-first search stops at a
    /// journaled deletion older than --journal-after. Opt-in; without either
    /// flag the historical newest-copy-first behaviour is unchanged. Applies
    /// to extent/size rebuilding; journaled directory-name recovery is not
    /// time-filtered (journal transactions carry no timestamps).
    #[arg(long, value_name = "EPOCH")]
    journal_after: Option<u64>,

    /// Upper bound of the jbd2 journal time window (Unix epoch seconds); see
    /// --journal-after.
    #[arg(long, value_name = "EPOCH")]
    journal_before: Option<u64>,

    /// Run the NTFS "extra found" pass: in addition to the live $MFT scan,
    /// search the volume for FILE records that survive outside the $MFT
    /// extents (moved or extended tables, older MFT locations, records
    /// overwritten into free space). Every hit must pass the same structural
    /// validation as the live scan; emitted candidates are labeled Partial
    /// with an `mft-extra:` record id. NTFS volumes only; opt-in.
    #[arg(long)]
    ntfs_extra_found: bool,

    /// Which FAT allocation-table copy chain recovery may use (FAT12/16/32
    /// only). `both` (default) uses whichever copy best describes each chain;
    /// `fat1` and `fat2` force a single copy for damaged or stale tables.
    #[arg(long, value_enum, value_name = "KIND")]
    fat_table: Option<FatTableKind>,

    /// LUKS1/LUKS2/BitLocker/VeraCrypt unlock selector. On-the-fly encrypted scanning is
    /// implemented for bitlocker, luks1, luks2, and veracrypt; apfs-fv fails closed.
    #[arg(long, value_enum)]
    unlock: Option<UnlockKind>,

    /// Credential string (recovery key, password, or passphrase depending on
    /// the scheme). Mutually exclusive with --unlock-cred-file.
    #[arg(long, requires = "unlock", conflicts_with = "unlock_cred_file")]
    unlock_cred: Option<String>,

    /// Read the credential from a file (one line; trailing newline stripped).
    /// For BitLocker .BEK startup keys, provide the raw 32-byte file.
    #[arg(long, requires = "unlock", conflicts_with = "unlock_cred")]
    unlock_cred_file: Option<PathBuf>,

    /// Credential type hint. Selects how --unlock-cred is interpreted:
    /// recovery-key / password / bek (BitLocker), passphrase / keyfile
    /// (LUKS), password (VeraCrypt).
    #[arg(long, value_enum, requires = "unlock")]
    unlock_cred_type: Option<UnlockCredType>,
}

/// Which FAT allocation-table copy chain recovery may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum FatTableKind {
    /// Use only the primary FAT (FAT1).
    Fat1,
    /// Use only the backup FAT (FAT2) where readable.
    Fat2,
    /// Use whichever copy best describes each chain (default).
    Both,
}

/// Type of credential supplied for an encrypted-volume unlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum)]
pub(crate) enum UnlockCredType {
    /// 48-digit BitLocker recovery key (clear-key protector).
    RecoveryKey,
    /// User password (BitLocker password protector, LUKS passphrase,
    /// VeraCrypt password).
    Password,
    /// BitLocker .BEK startup key file (raw 32 bytes).
    Bek,
    /// LUKS keyfile.
    Keyfile,
}

/// Encryption-kind values accepted by unlock/scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum)]
pub(crate) enum UnlockKind {
    #[value(name = "bitlocker", alias = "bit-locker")]
    BitLocker,
    Luks1,
    Luks2,
    ApfsFv,
    Veracrypt,
}

#[derive(Debug, Args)]
struct ListArgs {
    /// Session directory produced by `relift scan`.
    session: PathBuf,

    /// Filter candidates (repeatable): ext:jpg,png, format:pdf, name:IMG_, path:DCIM.
    #[arg(long, value_name = "EXPR")]
    filter: Vec<String>,

    /// Hide candidates below this confidence.
    #[arg(long, value_name = "LABEL")]
    min_confidence: Option<String>,

    /// Maximum rows to print (0 means all).
    #[arg(long, default_value_t = 100, value_name = "N")]
    limit: usize,

    /// Export every candidate matching the active filters as a revalidating
    /// recovery-selection JSON file (independent of --limit).
    #[arg(long, value_name = "FILE")]
    selection_out: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct DeviceArgs {
    /// Open and fingerprint this exact raw device instead of metadata-only listing.
    /// Requires the global --allow-raw-device confirmation.
    #[arg(long, value_name = "PATH")]
    source: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct DoctorArgs {
    /// Test this exact raw device read-only. Omit for a no-device-access self-test.
    /// Requires the global --allow-raw-device confirmation.
    #[arg(long, value_name = "PATH")]
    raw_device: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RecoverArgs {
    /// Session directory produced by `relift scan`.
    session: PathBuf,

    /// Destination directory. Must be separate from the evidence.
    #[arg(long, value_name = "DIR")]
    dest: Option<PathBuf>,

    /// Plan only: validate source and destination and list what would be written.
    #[arg(long)]
    dry_run: bool,

    /// Filter candidates (repeatable): ext:jpg,png, format:pdf, name:IMG_, path:DCIM.
    #[arg(long, value_name = "EXPR")]
    filter: Vec<String>,

    /// Re-open this source instead of the path recorded in the session.
    #[arg(long, value_name = "PATH")]
    source: Option<PathBuf>,

    /// Do not re-read each output file after writing it.
    #[arg(long, conflicts_with = "verify")]
    no_verify: bool,

    /// Re-read each output file after writing it (overrides config).
    #[arg(long, conflicts_with = "no_verify")]
    verify: bool,

    /// Skip candidates below this confidence.
    #[arg(long, value_name = "LABEL")]
    min_confidence: Option<String>,

    /// Recover only these candidate ids (repeatable).
    #[arg(long = "id", value_name = "N")]
    id: Vec<u64>,

    /// Recover IDs from a selection JSON exported by `relift list
    /// --selection-out`. The session, source, and every entry are revalidated.
    #[arg(long, value_name = "FILE", conflicts_with = "id")]
    selection_file: Option<PathBuf>,

    /// Use a ddrescue mapfile for this exact source. Bad/untried ranges are
    /// never read; affected candidates are skipped unless partial mode is enabled.
    #[arg(long, value_name = "FILE")]
    mapfile: Option<PathBuf>,

    /// With --mapfile, write partial files with zero-filled bad/untried ranges.
    /// These outputs are always partial and never marked verified.
    #[arg(long, requires = "mapfile")]
    allow_map_partial: bool,

    /// After recovery, re-read every written output from disk, hash it, and
    /// write a read-back manifest (JSON) to this path. Create-new; never
    /// overwrites. The manifest must be on a volume separate from the evidence.
    /// `all_matched` is true only when every output is complete and its read-back
    /// still matches the recorded size and SHA-256.
    #[arg(long, value_name = "PATH")]
    readback_manifest: Option<PathBuf>,

    /// Rename carved outputs whose bytes embed a human title (Office `dc:title`,
    /// MP3 ID3v2 `TIT2`, PDF `/Title`, FLAC/Ogg Vorbis Comments `TITLE`, PNG text
    /// chunks) or JPEG EXIF capture date from the opaque `carved_<offset>` name.
    /// Best effort and never overwrites; metadata-recovered files keep their real
    /// name.
    #[arg(long)]
    name_from_metadata: bool,
}

#[derive(Debug, Args)]
struct CompletionsArgs {
    /// Shell to generate completions for.
    #[arg(value_enum)]
    shell: Shell,
}

#[derive(Debug, Args)]
struct TuiArgs {
    /// Source image or device to scan (optional; can be selected in the TUI).
    #[arg(long, value_name = "PATH")]
    source: Option<PathBuf>,
    /// Session directory to open (optional; can be created in the TUI).
    #[arg(long, value_name = "DIR")]
    session: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ImageArgs {
    /// Disk image or raw device path.
    source: PathBuf,

    /// New image file to create. Existing files are never overwritten except
    /// by an explicitly requested native `--rescue --resume` checkpoint.
    #[arg(long, value_name = "FILE")]
    dest: PathBuf,

    /// Do not re-read the finished image to verify its hash.
    #[arg(long)]
    no_verify: bool,

    /// Resume simple imaging from its `.partial` checkpoint. With --rescue,
    /// resume the existing native image and selected/default native map in place.
    #[arg(long)]
    resume: bool,

    /// Number of retries for a read that fails before marking a sector bad.
    #[arg(long, default_value = "3")]
    retries: u32,

    /// Extra passes over still-unreadable ranges after the copy finishes.
    #[arg(long, default_value = "2")]
    retry_passes: u32,

    /// Write a ddrescue-compatible mapfile recording good/bad sectors.
    #[arg(long, value_name = "FILE")]
    mapfile: Option<PathBuf>,

    /// Use the full damaged-media rescue state machine (copy, trim, sweep,
    /// scrape, retry) instead of the simple copy pass. Recovers the most data
    /// from failing drives, importing any existing mapfile. Combine with
    /// --resume to continue the existing native rescue image and map in place.
    #[arg(long)]
    rescue: bool,

    /// With --rescue, process each phase from the end of the source backwards.
    #[arg(long, requires = "rescue")]
    reverse: bool,

    /// With --rescue, defer copy-phase reads that take longer than this many
    /// seconds to the sweep phase (0 disables; default 30).
    #[arg(long, value_name = "SECONDS", requires = "rescue")]
    read_timeout: Option<u64>,

    /// With --rescue, stop once a phase has more than N unfinished or bad
    /// ranges (0 = unlimited; default 0).
    #[arg(long, value_name = "N", requires = "rescue")]
    max_bad_blocks: Option<u64>,

    /// Import an existing ddrescue/Relift mapfile to seed rescue phases.
    /// Imported good ranges are recopied because the destination is always new.
    #[arg(
        long,
        value_name = "FILE",
        requires = "rescue",
        conflicts_with = "resume"
    )]
    rescue_mapfile: Option<PathBuf>,

    /// Restrict every rescue read to '+' runs in this ddrescue domain map.
    /// Excluded output stays zero-filled and unknown in the new mapfile.
    #[arg(long, value_name = "FILE", requires = "rescue")]
    domain_mapfile: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct MapfileArgs {
    /// Mapfile to inspect or import.
    mapfile: PathBuf,

    /// Print a human-readable summary (good/bad/unknown byte counts).
    #[arg(long)]
    summary: bool,

    /// When set with --summary, also validate that runs are contiguous and
    /// cover the full rescue domain. Requires --size.
    #[arg(long)]
    validate: bool,

    /// Rescue-domain size in bytes (e.g. 500G, 2TiB) for validation.
    #[arg(long, value_name = "BYTES")]
    size: Option<String>,
}

#[derive(Debug, Args)]
struct FillArgs {
    /// Acquired image file to copy and mark (never modified; raw devices refused).
    image: PathBuf,
    /// ddrescue-compatible mapfile covering the image exactly.
    #[arg(long, value_name = "FILE")]
    mapfile: PathBuf,
    /// New output file (create-new; refused if it exists or aliases the source).
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
    /// Statuses to fill: any of + - ? (aliases * / F G). Default "?-".
    #[arg(long, default_value = "?-", value_name = "STATUSES")]
    statuses: String,
    /// Pattern repeated inside each selected run (restarts per run).
    #[arg(long, default_value = "BAD-SECTOR_", value_name = "TEXT")]
    pattern: String,
    /// Report what would be filled without creating any file.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
struct RescueDomainArgs {
    /// Session directory produced by `relift scan`.
    session: PathBuf,

    /// New ddrescue domain-mapfile to create. Existing files are never replaced.
    #[arg(long, value_name = "FILE")]
    out: PathBuf,

    /// Re-open this source instead of the path recorded in the session.
    #[arg(long, value_name = "PATH")]
    source: Option<PathBuf>,

    /// Select candidates with the same filters used by list/recover (repeatable).
    #[arg(long, value_name = "EXPR")]
    filter: Vec<String>,

    /// Exclude candidates below this confidence label.
    #[arg(long, value_name = "LABEL")]
    min_confidence: Option<String>,

    /// Exclude source/GPT boot regions and each volume's first 512 bytes.
    /// Filesystem metadata beyond these small regions is never implied.
    #[arg(long)]
    file_data_only: bool,
}

#[derive(Debug, Args)]
struct RescuePlanArgs {
    /// Session directory produced by `relift scan`.
    session: PathBuf,

    /// New or empty output directory, separate from the evidence source.
    /// Phase maps and manifest.json are created without replacing existing files.
    #[arg(long, value_name = "DIR")]
    out_dir: PathBuf,

    /// Re-open this source instead of the path recorded in the session.
    #[arg(long, value_name = "PATH")]
    source: Option<PathBuf>,

    /// Select candidates with the same filters used by list/recover (repeatable).
    #[arg(long, value_name = "EXPR")]
    filter: Vec<String>,

    /// Exclude candidates below this confidence label.
    #[arg(long, value_name = "LABEL")]
    min_confidence: Option<String>,
}

#[derive(Debug, Args)]
struct RescueRunArgs {
    /// Existing rescue-plan directory containing manifest.json and phase maps.
    plan_dir: PathBuf,

    /// Rescue image to create, or the matching existing image with --resume.
    #[arg(long, value_name = "FILE")]
    dest: PathBuf,

    /// Native output mapfile (default: DEST with a .relift-map extension).
    #[arg(long, value_name = "FILE")]
    mapfile: Option<PathBuf>,

    /// Re-open this source instead of the path recorded in the plan.
    #[arg(long, value_name = "PATH")]
    source: Option<PathBuf>,

    /// Resume only the matching plan/image/map checkpoint. Changed plans and
    /// foreign maps are rejected before any output is modified.
    #[arg(long)]
    resume: bool,

    /// After priority phases, acquire the remaining source ranges too.
    #[arg(long)]
    include_remainder: bool,

    /// Retry passes over unreadable ranges within each cumulative phase.
    #[arg(long, default_value = "2")]
    retry_passes: u32,

    /// Process each phase from the end of the source backwards.
    #[arg(long)]
    reverse: bool,

    /// Defer copy-phase reads that take longer than this many seconds to the
    /// sweep phase (0 disables; default 30).
    #[arg(long, value_name = "SECONDS")]
    read_timeout: Option<u64>,

    /// Stop once a phase has more than N unfinished or bad ranges
    /// (0 = unlimited; default 0).
    #[arg(long, value_name = "N")]
    max_bad_blocks: Option<u64>,
}

#[derive(Debug, serde::Deserialize)]
struct RescueRunManifest {
    schema: u32,
    kind: String,
    planning_only: bool,
    source: relift_core::source::SourceIdentity,
    source_size: u64,
    sector_size: u32,
    phases: Vec<RescueRunManifestPhase>,
}

#[derive(Debug, serde::Deserialize)]
struct RescueRunManifestPhase {
    ordinal: u8,
    id: String,
    mapfile: String,
}

#[derive(Debug, Args)]
struct RaidArgs {
    /// Action: detect superblocks, assemble a read-only virtual array, or
    /// image the assembled array to a separate destination.
    #[arg(value_enum)]
    action: RaidAction,

    /// Component image paths (repeatable); raw members are not currently supported.
    #[arg(value_name = "MEMBER")]
    member: Vec<PathBuf>,

    /// RAID level for blind assembly: linear, 0, 1, 4, 5, 6, 10.
    #[arg(long, value_name = "LEVEL")]
    level: Option<String>,

    /// md layout field for blind assembly (RAID 5/6 parity rotation;
    /// RAID 10 near_copies in the low byte). Defaults: LEFT_SYMMETRIC (2)
    /// for RAID 5/6.
    #[arg(long, value_name = "N")]
    layout: Option<u32>,

    /// Chunk size in bytes for blind assembly (default 65536).
    #[arg(long, value_name = "BYTES")]
    chunk: Option<String>,

    /// Assemble without an md superblock (blind geometry detection).
    #[arg(long)]
    blind: bool,

    /// Rebuild missing/failed members from parity (RAID 4/5/6). RAID 6
    /// one-disk rebuilds are syndrome-verified; two-disk rebuilds carry no
    /// verification guarantee (see the RAID documentation).
    #[arg(long)]
    rebuild_parity: bool,

    /// Destination image file (required for the `image` action).
    #[arg(long, value_name = "PATH")]
    dest: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RaidAction {
    Detect,
    Assemble,
    Image,
}

#[derive(Debug, Args)]
struct LvmArgs {
    /// Action: detect, assemble, or scan. Detect scans members for LVM2 PV
    /// labels; assemble builds a read-only virtual source for a logical
    /// volume; scan runs metadata+carving recovery against an assembled LV.
    #[arg(value_enum)]
    action: LvmAction,

    /// Component physical-volume image paths (repeatable); raw PVs are unsupported.
    #[arg(value_name = "PV")]
    pv: Vec<PathBuf>,

    /// Volume group name (required for assemble/scan).
    #[arg(long, value_name = "NAME")]
    vg: Option<String>,

    /// Logical volume name (required for assemble/scan).
    #[arg(long, value_name = "NAME")]
    lv: Option<String>,

    /// Session directory for scan action output.
    #[arg(long, value_name = "DIR")]
    session: Option<PathBuf>,

    /// Destination file for recovered data (scan action only).
    #[arg(long, value_name = "PATH")]
    dest: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum LvmAction {
    Detect,
    Assemble,
    Scan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FuzzyAlgorithmArg {
    /// Context-triggered piecewise hashing (ssdeep-compatible).
    Ssdeep,
    /// Block-hash set comparison (sdhash-style).
    Sdhash,
}

impl FuzzyAlgorithmArg {
    fn algorithm(self) -> relift_core::fuzzy::FuzzyAlgorithm {
        match self {
            Self::Ssdeep => relift_core::fuzzy::FuzzyAlgorithm::Ssdeep,
            Self::Sdhash => relift_core::fuzzy::FuzzyAlgorithm::BlockHash,
        }
    }
}

#[derive(Debug, Args)]
struct FuzzyArgs {
    /// Source file or device to hash.
    source: PathBuf,

    /// Byte offset within the source.
    #[arg(long, value_name = "BYTES")]
    offset: Option<String>,

    /// Number of bytes to hash (default: to end of source).
    #[arg(long, value_name = "BYTES")]
    length: Option<String>,

    /// Fuzzy algorithm to use.
    #[arg(long, value_enum, default_value_t = FuzzyAlgorithmArg::Ssdeep)]
    algorithm: FuzzyAlgorithmArg,

    /// Compare against this digest instead of printing a new one.
    #[arg(long, value_name = "DIGEST", conflicts_with = "against")]
    compare: Option<String>,

    /// Read candidate digests (one per line, `#` comments allowed) and show
    /// the best matches.
    #[arg(long, value_name = "FILE", conflicts_with = "compare")]
    against: Option<PathBuf>,

    /// Minimum score (0-100) reported with --against.
    #[arg(long, default_value_t = 0, value_name = "N")]
    min_score: i32,

    /// Maximum matches reported with --against.
    #[arg(long, default_value_t = 20, value_name = "N")]
    limit: usize,
}

#[derive(Debug, Args)]
struct SqliteArgs {
    /// Disk image, database file, or raw device to scan.
    source: PathBuf,

    /// Byte offset within the source.
    #[arg(long, value_name = "BYTES")]
    offset: Option<String>,

    /// Number of bytes to scan (default: to end of source).
    #[arg(long, value_name = "BYTES")]
    length: Option<String>,

    /// Also include rows that are still live.
    #[arg(long)]
    live: bool,

    /// Include the rows of `sqlite_schema` itself.
    #[arg(long)]
    schema: bool,

    /// Also carve the SQLite write-ahead log (`<source>-wal`) when present.
    #[arg(long)]
    include_wal: bool,

    /// Also carve the SQLite rollback journal (`<source>-journal`) when present.
    #[arg(long)]
    include_journal: bool,

    /// Only report rows from this table (case-insensitive; repeatable).
    #[arg(long = "table", value_name = "NAME")]
    table: Vec<String>,

    /// Stop after this many carved records.
    #[arg(long, default_value_t = 100_000, value_name = "N")]
    max_records: usize,

    /// Reject individual payloads larger than this.
    #[arg(long, default_value = "16M", value_name = "BYTES")]
    max_payload: String,

    /// Print at most this many records (0 means all).
    #[arg(long, default_value_t = 200, value_name = "N")]
    limit: usize,
}

#[derive(Debug, Args)]
struct SalvageArgs {
    /// Archive image, disk image, or raw device containing the ZIP.
    source: PathBuf,

    /// Byte offset within the source.
    #[arg(long, value_name = "BYTES")]
    offset: Option<String>,

    /// Number of bytes to scan (default: to end of source).
    #[arg(long, value_name = "BYTES")]
    length: Option<String>,

    /// Write recovered entries here. Must be separate from the source. Without
    /// this flag the command only lists what it could recover.
    #[arg(long, value_name = "DIR")]
    dest: Option<PathBuf>,

    /// Write a single repaired ZIP instead of individual files.
    #[arg(long, requires = "dest")]
    zip: bool,

    /// Keep entries whose CRC-32 does not match (they are marked in the output).
    #[arg(long)]
    allow_bad_crc: bool,

    /// Skip entries larger than this after decompression.
    #[arg(long, default_value = "32M", value_name = "BYTES")]
    max_entry_bytes: String,

    /// Maximum entries to recover.
    #[arg(long, default_value_t = 10_000, value_name = "N")]
    max_entries: usize,
}

#[derive(Debug, Args)]
struct RepairArgs {
    /// File to repair structurally (image, audio, video, PDF, or ZIP).
    source: PathBuf,

    /// Force a format instead of auto-detecting: jpeg, png, gif, wav/avi,
    /// mp4/mov, pdf, zip.
    #[arg(long, value_name = "FORMAT")]
    format: Option<String>,

    /// Write the repaired copy here. Must be separate from the source.
    /// Without this flag the command reports what would change without
    /// writing anything (dry run).
    #[arg(long, value_name = "DIR")]
    out_dir: Option<PathBuf>,

    /// Explicit output file name inside the output directory.
    #[arg(long, value_name = "NAME")]
    out_name: Option<String>,

    /// Maximum input bytes to buffer for repair (default: 256M). Files
    /// larger than this are rejected instead of truncated.
    #[arg(long, default_value = "256M", value_name = "BYTES")]
    max_input: String,
}

#[derive(Debug, Args)]
struct EntropyArgs {
    /// Disk image or raw device to analyze.
    source: PathBuf,

    /// Byte offset within the source.
    #[arg(long, value_name = "BYTES")]
    offset: Option<String>,

    /// Number of bytes to analyze (default: to end of source).
    #[arg(long, value_name = "BYTES")]
    length: Option<String>,

    /// Block size in bytes.
    #[arg(long, default_value_t = 4096, value_name = "BYTES")]
    block_size: usize,

    /// Maximum blocks analyzed (limits memory and runtime).
    #[arg(long, default_value_t = 2_000_000, value_name = "N")]
    max_blocks: usize,

    /// Write a self-contained HTML heatmap to this file.
    #[arg(long, value_name = "FILE")]
    html: Option<PathBuf>,

    /// Only print the summary and largest runs, not every block.
    #[arg(long)]
    summary: bool,

    /// Print at most this many per-block rows (0 means all).
    #[arg(long, default_value_t = 200, value_name = "N")]
    limit: usize,
}

/// Read device health (SMART/NVMe via smartctl) for a source, and emit
/// per-file recoverability hints from a session's candidates.
#[derive(Debug, Args)]
struct HealthArgs {
    /// Disk image or raw device to read health from.
    source: PathBuf,

    /// Consent to run smartctl on the device for health readings.
    #[arg(long)]
    consent: bool,

    /// Session directory whose candidates should receive recoverability hints.
    #[arg(long, value_name = "DIR")]
    session: Option<PathBuf>,
}

/// Scan an iPhone/iPad backup or Android storage directory, and optionally
/// export existing backing files to a separate destination.
#[derive(Debug, Args)]
struct MobileArgs {
    /// iPhone/iPad backup directory or Android storage/DCIM directory.
    source: PathBuf,

    /// Copy existing backing files into this separate destination directory.
    /// Use --dry-run first to review the plan without writing.
    #[arg(long, value_name = "DIR")]
    dest: Option<PathBuf>,

    /// Plan the export without creating directories or writing files.
    #[arg(long)]
    dry_run: bool,

    /// Maximum number of candidates to list and export (default: all).
    #[arg(long, value_name = "N")]
    limit: Option<usize>,
}

#[derive(Debug, Args)]
struct FsCheckArgs {
    /// Disk image, raw device, or volume file to inspect.
    source: PathBuf,

    /// Optional manual volume offset in bytes (requires --length). When
    /// unset, Relift probes the partition table and checks the first volume.
    #[arg(long, value_name = "BYTES", requires = "length")]
    offset: Option<String>,

    /// Manual volume length in bytes (requires --offset).
    #[arg(long, value_name = "BYTES", requires = "offset")]
    length: Option<String>,

    /// Volume index to check when the source has a partition table.
    #[arg(long, value_name = "INDEX")]
    volume: Option<u32>,

    /// Also compute a read-only boot-sector repair plan: when the primary boot
    /// sector is destroyed but a validated redundant copy exists (FAT32 sector
    /// 6, exFAT sector 12, NTFS last sector), propose the exact byte-copy
    /// restoration with a SHA-256. Nothing is ever written to the source; this
    /// is the safe, reviewable equivalent of an in-place boot-sector repair.
    #[arg(long)]
    repair_plan: bool,

    /// Export the repair plan's proposed bytes as hash-verified patch files
    /// plus manifest.json into a new or empty directory on a separate volume
    /// (requires --repair-plan). Relift never applies the bundle to the source.
    #[arg(long, value_name = "DIR", requires = "repair_plan")]
    out_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct VssArgs {
    /// Disk image, raw device, or NTFS volume file that may contain VSS shadow copies.
    source: PathBuf,

    /// Manual volume offset in bytes (requires --length). Without any volume
    /// selector the whole source is treated as the volume.
    #[arg(long, value_name = "BYTES", requires = "length")]
    offset: Option<String>,

    /// Manual volume length in bytes (requires --offset).
    #[arg(long, value_name = "BYTES", requires = "offset")]
    length: Option<String>,

    /// Volume index to inspect when the source has a partition table.
    #[arg(long, value_name = "INDEX")]
    volume: Option<u32>,

    /// Reconstruct this shadow copy (0 is the oldest) as a read-only snapshot
    /// view. Without --out, only its metadata and reconstruction completeness
    /// are reported.
    #[arg(long, value_name = "INDEX")]
    store: Option<usize>,

    /// Write the reconstructed shadow copy to this new image file on a separate
    /// storage volume (create-new; never overwrites; requires --store).
    /// Recovery must run against the exported image, because candidate offsets
    /// inside a session refer to the snapshot view.
    #[arg(long, value_name = "FILE", requires = "store")]
    out: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct WinArtifactsArgs {
    /// Disk image or raw device to scan.
    source: PathBuf,

    /// Byte offset within the source.
    #[arg(long, value_name = "BYTES")]
    offset: Option<String>,

    /// Number of bytes to scan (default: to end of source).
    #[arg(long, value_name = "BYTES")]
    length: Option<String>,

    /// Only report records whose timestamp is at or after this year.
    #[arg(long, default_value_t = 1980, value_name = "YEAR")]
    min_year: i64,

    /// Only report records whose timestamp is at or before this year.
    #[arg(long, default_value_t = 2200, value_name = "YEAR")]
    max_year: i64,

    /// Stop after this many records per artifact family.
    #[arg(long, default_value_t = 100_000, value_name = "N")]
    max_records: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum BrowserScanMode {
    /// Schema-aware deep scan with legacy URL-string fallback.
    Auto,
    /// Schema-aware SQLite row scan only.
    Deep,
    /// Legacy URL-string scan inside SQLite-format regions only.
    Urls,
}

#[derive(Debug, Args)]
struct BrowserArgs {
    /// Disk image, raw device, or browser profile database file.
    source: PathBuf,

    /// Maximum history/cookie/download/bookmark entries per family.
    #[arg(long, default_value_t = 5000, value_name = "N")]
    max_hits: usize,

    /// Scan mode: auto (deep scan plus URL-string fallback), deep, or urls.
    #[arg(long, value_enum, default_value = "auto", value_name = "MODE")]
    mode: BrowserScanMode,

    /// Report only rows recovered from free space; omit live database rows.
    #[arg(long)]
    deleted_only: bool,

    /// Byte offset within the source.
    #[arg(long, value_name = "BYTES")]
    offset: Option<String>,

    /// Number of bytes to scan (default: to end of source).
    #[arg(long, value_name = "BYTES")]
    length: Option<String>,

    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct EmailArgs {
    /// Disk image, raw device, `.eml`, or `.mbox` file to scan.
    source: PathBuf,

    /// Byte offset within the source.
    #[arg(long, value_name = "BYTES")]
    offset: Option<String>,

    /// Number of bytes to scan (default: to end of source).
    #[arg(long, value_name = "BYTES")]
    length: Option<String>,

    /// Maximum messages to return.
    #[arg(long, default_value_t = 10_000, value_name = "N")]
    max_messages: usize,

    /// Maximum bytes accepted per message.
    #[arg(long, default_value = "8M", value_name = "BYTES")]
    max_message_bytes: String,

    /// Maximum decoded body-preview characters per message.
    #[arg(long, default_value_t = 2048, value_name = "N")]
    max_preview_chars: usize,

    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DocMetaArgs {
    /// Document file or disk image containing a document.
    source: PathBuf,

    /// Byte offset of the document inside the source.
    #[arg(long, default_value = "0", value_name = "BYTES")]
    offset: String,

    /// Maximum bytes of the document to read.
    #[arg(long, default_value = "16M", value_name = "BYTES")]
    length: String,

    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)] // One-shot CLI request; boxing would complicate Clap's public schema.
enum EnginesSubcommand {
    /// List external engines available on this host (PhotoRec, TSK
    /// tsk_recover, GNU ddrescue) and what each can do.
    List,
    /// Run an external engine on a read-only source. Requires --dest and the
    /// engine's format-specific options. Relift validates destination
    /// separation before anything is written.
    Run {
        /// Engine to run: photorec, tsk_recover, or ddrescue.
        #[arg(value_enum)]
        engine: ExternalEngineCli,
        /// Disk image or raw device path.
        #[arg(long)]
        source: PathBuf,
        /// Destination directory (must be on a different volume than source).
        #[arg(long)]
        dest: PathBuf,
        /// PhotoRec only: carve unallocated/free space instead of the whole volume.
        #[arg(long)]
        freespace: bool,
        /// PhotoRec only: file extensions to carve (comma-separated, e.g. jpg,png,pdf).
        #[arg(long, value_name = "EXTS")]
        formats: Option<String>,
        /// PhotoRec only: keep corrupted/incomplete files.
        #[arg(long)]
        keep_corrupted: bool,
        /// tsk_recover only: filesystem type (e.g. ntfs, ext4, fat).
        #[arg(long, value_name = "FSTYPE")]
        fstype: Option<String>,
        /// tsk_recover only: sector offset for a volume.
        #[arg(long, value_name = "SECTORS")]
        sector_offset: Option<u64>,
        /// tsk_recover only: recover allocated files too.
        #[arg(long)]
        all: bool,
        /// ddrescue only: max retry passes.
        #[arg(long, value_name = "N")]
        retry_passes: Option<u32>,
        /// ddrescue only: existing ddrescue-compatible mapfile to import/resume.
        /// Also consents to updating an existing destination image.
        #[arg(long, value_name = "FILE")]
        mapfile: Option<PathBuf>,
        /// ddrescue only: restrict this pass to finished (+) ranges in this
        /// domain map, such as one produced by `relift rescue-domain`.
        #[arg(long, value_name = "FILE")]
        domain_mapfile: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
enum ExternalEngineCli {
    Photorec,
    TskRecover,
    Ddrescue,
}

impl From<UnlockKind> for relift_core::encryption::EncryptionKind {
    fn from(e: UnlockKind) -> Self {
        match e {
            UnlockKind::BitLocker => relift_core::encryption::EncryptionKind::BitLocker,
            UnlockKind::Luks1 => relift_core::encryption::EncryptionKind::Luks1,
            UnlockKind::Luks2 => relift_core::encryption::EncryptionKind::Luks2,
            UnlockKind::ApfsFv => relift_core::encryption::EncryptionKind::ApfsFileVault,
            UnlockKind::Veracrypt => relift_core::encryption::EncryptionKind::Veracrypt,
        }
    }
}

impl From<ExternalEngineCli> for relift_core::engines::ExternalEngine {
    fn from(e: ExternalEngineCli) -> Self {
        match e {
            ExternalEngineCli::Photorec => relift_core::engines::ExternalEngine::Photorec,
            ExternalEngineCli::TskRecover => relift_core::engines::ExternalEngine::TskRecover,
            ExternalEngineCli::Ddrescue => relift_core::engines::ExternalEngine::Ddrescue,
        }
    }
}

#[derive(Debug, Args)]
struct EnginesArgs {
    #[command(subcommand)]
    sub: EnginesSubcommand,
}

#[derive(Debug, Args)]
struct ReportArgs {
    /// Session directory produced by `relift scan`.
    session: PathBuf,

    /// Report format: json, html, csv, dfxml (Digital Forensics XML byte-run export), or pdf (print-ready evidence description).
    #[arg(long, default_value = "json", value_name = "FORMAT")]
    format: String,

    /// Output file. Defaults to `<session>/report.<format>`.
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,

    /// Maximum candidates to list (0 means all).
    #[arg(long, default_value_t = 0, value_name = "N")]
    limit: usize,
}

#[derive(Debug, Args)]
struct StringsArgs {
    /// Disk image or raw device path.
    source: PathBuf,

    /// Start offset (supports K/M/G suffixes).
    #[arg(long, value_name = "BYTES")]
    offset: Option<String>,

    /// Number of bytes to scan (default: to end of source).
    #[arg(long, value_name = "BYTES")]
    length: Option<String>,

    /// Minimum string length.
    #[arg(long, default_value_t = 4)]
    min_length: usize,

    /// Maximum string length before a hit is split.
    #[arg(long, default_value_t = 4096)]
    max_length: usize,

    /// Only scan ASCII strings.
    #[arg(long, conflicts_with = "utf16_only")]
    ascii_only: bool,

    /// Only scan UTF-16LE strings.
    #[arg(long, conflicts_with = "ascii_only")]
    utf16_only: bool,

    /// Prefix each line with its source offset.
    #[arg(long)]
    offsets: bool,

    /// Maximum hits to print (0 means unlimited).
    #[arg(long, default_value_t = 1000)]
    limit: usize,
}

#[derive(Debug, Args)]
struct ArtifactsArgs {
    /// Disk image or raw device path.
    source: PathBuf,

    /// Start offset (supports K/M/G suffixes).
    #[arg(long, value_name = "BYTES")]
    offset: Option<String>,

    /// Number of bytes to scan (default: to end of source).
    #[arg(long, value_name = "BYTES")]
    length: Option<String>,

    /// Artifact kinds to extract (repeatable or comma-separated).
    #[arg(long = "type", value_name = "KIND")]
    kinds: Vec<String>,

    /// Minimum string length considered.
    #[arg(long, default_value_t = 4)]
    min_length: usize,

    /// Maximum unique artifacts to keep (0 means the default cap). Raised to
    /// 250,000 when --histogram is given without an explicit --limit, so the
    /// histogram covers the volume instead of just the first hits.
    #[arg(long, default_value_t = 10_000)]
    limit: usize,

    /// Also print a bulk_extractor-style histogram: per-kind totals plus the
    /// most frequent values.
    #[arg(long)]
    histogram: bool,

    /// How many of the most frequent values the histogram keeps (0 = 100).
    #[arg(long, default_value_t = 100, value_name = "N")]
    top: usize,

    /// Also build a word frequency list over the same strings.
    #[arg(long)]
    wordlist: bool,

    /// Minimum word length for --wordlist.
    #[arg(long, default_value_t = 4, value_name = "N")]
    word_min: usize,

    /// Maximum word length for --wordlist.
    #[arg(long, default_value_t = 64, value_name = "N")]
    word_max: usize,

    /// Maximum unique words kept by --wordlist (0 means the 100k cap).
    #[arg(long, default_value_t = 10_000, value_name = "N")]
    word_limit: usize,

    /// Fold wordlist words to lowercase before counting.
    #[arg(long)]
    word_lowercase: bool,

    /// Additionally write artifacts.json, histogram.txt and wordlist.txt into
    /// this directory (only the requested sections are written).
    #[arg(long, value_name = "DIR")]
    out_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct HexArgs {
    /// Disk image or raw device path.
    source: PathBuf,

    /// Byte offset to start at.
    #[arg(long, default_value = "0", value_name = "BYTES")]
    offset: String,

    /// Number of bytes to dump.
    #[arg(long, default_value = "256", value_name = "BYTES")]
    length: String,
}

#[derive(Debug, Args)]
struct FindArgs {
    /// Disk image or raw device to search.
    source: PathBuf,

    /// Known file whose exact bytes should be located in the source.
    /// Mutually exclusive with --format.
    known_file: Option<PathBuf>,

    /// Registered format name to find with structural validation (repeatable).
    /// Mutually exclusive with <KNOWN_FILE>.
    #[arg(long = "format", value_name = "FORMAT")]
    formats: Vec<String>,

    /// Start offset in the source. Defaults to the beginning.
    #[arg(long, value_name = "BYTES")]
    offset: Option<String>,

    /// Number of source bytes to search. Defaults to the end of the source.
    #[arg(long, value_name = "BYTES")]
    length: Option<String>,

    /// Maximum matches to return (1 through 10000).
    #[arg(long, default_value_t = 1000, value_name = "N")]
    limit: usize,
}

#[derive(Debug, Args)]
struct PhotoForensicsArgs {
    /// JPEG or PNG file, or a disk image containing one.
    source: PathBuf,

    /// Byte offset of the image inside the source.
    #[arg(long, default_value = "0", value_name = "BYTES")]
    offset: String,

    /// Number of bytes to read from the offset. Defaults to the rest of the source.
    #[arg(long, value_name = "BYTES")]
    length: Option<String>,

    /// JPEG quality used for Error Level Analysis (1 through 100).
    #[arg(long, default_value_t = 90, value_name = "N")]
    ela_quality: u8,

    /// Write the ELA heatmap PNG here (must be separate from the source).
    #[arg(long, value_name = "FILE")]
    ela_out: Option<PathBuf>,

    /// Maximum input bytes to buffer (default: 64M).
    #[arg(long, default_value = "64M", value_name = "BYTES")]
    max_input: String,
}

#[derive(Debug, Args)]
struct DedupArgs {
    /// Files or directories to scan. Symbolic links are not followed.
    paths: Vec<PathBuf>,

    /// Descend into subdirectories.
    #[arg(long)]
    recursive: bool,

    /// Ignore files smaller than this size.
    #[arg(long, default_value = "0", value_name = "BYTES")]
    min_size: String,

    /// Stop after collecting this many files.
    #[arg(long, default_value_t = 200_000, value_name = "N")]
    max_files: usize,

    /// Move extra copies into this directory (must be outside the scanned roots).
    #[arg(long, value_name = "DIR")]
    move_duplicates: Option<PathBuf>,

    /// Write the deduplication report JSON to this new file.
    #[arg(long, value_name = "FILE")]
    manifest: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct TimelineArgs {
    /// Session directory produced by `relift scan`.
    session: PathBuf,

    /// Output format: csv, jsonl, bodyfile, or mactime.
    #[arg(long, default_value = "csv", value_name = "FORMAT")]
    format: String,

    /// Output file. Defaults to stdout.
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,

    /// Include candidates that have no timestamps.
    #[arg(long)]
    include_undated: bool,
}

#[derive(Debug, Args)]
struct ExifArgs {
    /// JPEG/TIFF file or disk image.
    source: PathBuf,

    /// Byte offset of the JPEG/TIFF data inside the source.
    #[arg(long, default_value = "0", value_name = "BYTES")]
    offset: String,

    /// Maximum bytes to read when locating EXIF.
    #[arg(long, default_value = "4M", value_name = "BYTES")]
    length: String,

    /// Output format: text, json, gpx (GPS waypoint), or geojson.
    #[arg(long, value_name = "FORMAT")]
    format: Option<String>,
}

#[derive(Debug, Args)]
struct RegistryArgs {
    /// Registry hive file or disk image containing a hive.
    source: PathBuf,

    /// Byte offset of the `regf` base block inside the source.
    #[arg(long, default_value = "0", value_name = "BYTES")]
    offset: String,

    /// Maximum bytes to make available to the hive parser.
    #[arg(long, default_value = "64M", value_name = "BYTES")]
    length: String,

    /// Maximum key nodes retained.
    #[arg(long, default_value_t = 10_000, value_name = "N")]
    max_keys: usize,

    /// Maximum values decoded per key.
    #[arg(long, default_value_t = 10_000, value_name = "N")]
    max_values: usize,

    /// Maximum bytes retained per value payload.
    #[arg(long, default_value = "64K", value_name = "BYTES")]
    max_value_bytes: String,

    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct HashArgs {
    /// Files or directories to hash.
    paths: Vec<PathBuf>,

    /// Comma-separated algorithms: md5, sha1, sha256.
    #[arg(long, default_value = "sha256", value_name = "LIST")]
    algorithm: String,

    /// Recurse into directories.
    #[arg(long)]
    recursive: bool,

    /// NSRL RDS export (CSV) or a plain list of known-good hashes.
    #[arg(long, value_name = "FILE")]
    nsrl: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct PartitionsArgs {
    /// Disk image or raw device path.
    source: PathBuf,

    /// Also probe filesystem on each partition.
    #[arg(long)]
    probe: bool,

    /// Emit a read-only repair plan (GPT header/entry restoration, protective
    /// MBR, overlap reports) instead of just listing partitions. Nothing is
    /// written to the source; use an external tool to apply any proposed bytes.
    #[arg(long)]
    repair_plan: bool,

    /// With --repair-plan, export proposed patch bytes and a hashed manifest
    /// into a new or empty directory separate from the evidence source.
    #[arg(long, value_name = "DIR", requires = "repair_plan")]
    out_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct PartitionsScanArgs {
    /// Disk image or raw device path.
    source: PathBuf,

    /// Maximum bytes to scan (default: 1 TB).
    #[arg(long, value_name = "BYTES")]
    max_bytes: Option<String>,

    /// Output session directory for found partitions (optional).
    #[arg(long, value_name = "DIR")]
    session: Option<PathBuf>,

    /// Deep-scan every found partition into `{session}/lost-NN` sub-sessions
    /// (requires --session). Read-only: each range is scanned exactly like
    /// `relift scan --offset/--length`.
    #[arg(long, requires = "session")]
    deep: bool,

    /// Enable signature carving in the deep sub-scans (deep mode off: quick
    /// metadata recovery only).
    #[arg(long, requires = "deep")]
    carve: bool,

    /// Restrict carving in deep sub-scans to this format (repeatable).
    #[arg(long = "carve-format", value_name = "FORMAT", requires = "deep")]
    carve_format: Vec<String>,
}

#[derive(Debug, Args)]
struct VirtualDiskArgs {
    /// Virtual disk image path.
    source: PathBuf,

    /// Show detailed info.
    #[arg(long)]
    verbose: bool,
}

#[derive(Debug, Args)]
struct ForensicImageArgs {
    /// Forensic image path.
    source: PathBuf,

    /// Show detailed info.
    #[arg(long)]
    verbose: bool,
}

#[derive(Debug, Args)]
struct InfoArgs {
    /// Disk image, raw device, or session directory to inspect.
    source: PathBuf,

    /// Show detailed fingerprint and partition information.
    #[arg(long)]
    verbose: bool,
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Session directory produced by `relift scan`/`relift recover`.
    session: PathBuf,

    /// Also check if any recovered files are entirely zero bytes (TRIM/erased).
    #[arg(long)]
    all_zero_check: bool,
}

#[derive(Debug, Args)]
struct SessionArgs {
    /// Session directory to inspect.
    session: PathBuf,

    /// Show full candidate listing (can be large).
    #[arg(long)]
    full: bool,
}

#[derive(Debug, Args)]
struct IdentifyArgs {
    /// File(s) to identify by contents.
    paths: Vec<PathBuf>,

    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct TriageArgs {
    /// Directory of recovered files to summarize.
    dir: PathBuf,

    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct SelfUpdateArgs {
    /// Reserved status flag; no network update check is currently performed.
    #[arg(long)]
    check: bool,

    /// GitHub repository in `owner/repo` form.
    #[arg(long, default_value = "ShahabAhmed01/relift")]
    repo: String,
}

/// Mount a recovery session as a read-only FUSE filesystem.
#[derive(Debug, Args)]
struct MountArgs {
    /// Recovery session directory to mount.
    #[arg(long, value_name = "DIR")]
    session: PathBuf,

    /// Source image or device (overrides the session's recorded path).
    #[arg(long, value_name = "PATH")]
    source: Option<PathBuf>,

    /// FUSE mountpoint (empty directory).
    mountpoint: PathBuf,

    /// Run in the foreground (do not daemonize).
    #[arg(long)]
    foreground: bool,
}

/// Verify a LUKS1/LUKS2/BitLocker/VeraCrypt credential and optionally decrypt to a plaintext image.
#[derive(Debug, Args)]
struct UnlockArgs {
    /// Encrypted volume image or device path.
    source: PathBuf,

    /// Unlock scheme: luks1, luks2, bitlocker, and veracrypt are implemented; apfs-fv fails closed.
    #[arg(long, value_enum)]
    unlock: UnlockKind,

    /// Credential string (password for VeraCrypt/LUKS, recovery-key/password for BitLocker).
    /// Mutually exclusive with --unlock-cred-file.
    #[arg(long, conflicts_with = "unlock_cred_file")]
    unlock_cred: Option<String>,

    /// Read the credential from a file. By default the file is read as a UTF-8
    /// passphrase with trailing line endings stripped; use --unlock-cred-type
    /// keyfile for raw LUKS keyfile bytes.
    #[arg(long, conflicts_with = "unlock_cred")]
    unlock_cred_file: Option<PathBuf>,

    /// Credential type hint. For LUKS: password/passphrase (default) or
    /// keyfile (raw bytes read from --unlock-cred-file).
    #[arg(long, value_enum)]
    unlock_cred_type: Option<UnlockCredType>,

    /// Byte offset of the LUKS volume inside the source (default 0).
    #[arg(long, value_name = "BYTES")]
    offset: Option<String>,

    /// Write the decrypted payload to this new plaintext image on a separate
    /// storage volume (create-new; never overwrites). Without --out, the
    /// credential is only verified and volume metadata is printed.
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct McpArgs {
    /// Transport: stdio (default) or tcp.
    #[arg(long, default_value = "stdio")]
    transport: String,

    /// TCP listen address (only used with --transport tcp).
    #[arg(long, default_value = "127.0.0.0:8765")]
    listen: String,
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Bind address for the local read-only HTTP API.
    #[arg(long, default_value = "127.0.0.1:8765")]
    listen: String,

    /// Session directory to expose.
    #[arg(long, value_name = "DIR")]
    session: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct SessionMergeArgs {
    /// First session directory.
    a: PathBuf,
    /// Second session directory.
    b: PathBuf,
    /// Output directory for the merged session.
    #[arg(long, value_name = "DIR")]
    out: PathBuf,
}

#[derive(Debug, Args)]
struct SessionDiffArgs {
    /// First session directory.
    a: PathBuf,
    /// Second session directory.
    b: PathBuf,
    /// Output format: json or text.
    #[arg(long, default_value = "json", value_name = "FORMAT")]
    format: String,
}

#[derive(Debug, Args)]
struct PreviewArgs {
    /// File to preview.
    path: PathBuf,
    /// Maximum bytes to read for the preview.
    #[arg(long, default_value = "1M", value_name = "BYTES")]
    max_bytes: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct EvtxArgs {
    /// Windows Event Log file or disk image.
    source: PathBuf,
    /// Byte offset within the source.
    #[arg(long, default_value = "0", value_name = "BYTES")]
    offset: String,
    /// Maximum bytes to read.
    #[arg(long, default_value = "64M", value_name = "BYTES")]
    length: String,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct YaraArgs {
    /// File or source to scan with embedded YARA rules.
    source: PathBuf,
    /// Additional YARA rule file (repeatable).
    #[arg(long, value_name = "FILE")]
    rule_file: Vec<PathBuf>,
    /// Maximum matches per pattern.
    #[arg(long, default_value_t = 10, value_name = "N")]
    max_matches: usize,
    /// Emit machine-readable JSON.
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("relift: {error:#}");
            ExitCode::from(exit_code_for(&error))
        }
    }
}

thread_local! {
    /// CLI-only consent context. Core users keep their own explicit gates; this
    /// thread-local scope avoids a process-global flag leaking between tests or
    /// invocations. HTTP workers install their own copied scope below.
    static RAW_DEVICE_CONSENT: Cell<bool> = const { Cell::new(false) };
}

#[derive(Debug)]
struct RawConsentScope {
    previous: bool,
}

impl RawConsentScope {
    fn new(allowed: bool) -> Self {
        let previous = RAW_DEVICE_CONSENT.with(|consent| consent.replace(allowed));
        Self { previous }
    }
}

impl Drop for RawConsentScope {
    fn drop(&mut self) {
        RAW_DEVICE_CONSENT.with(|consent| consent.set(self.previous));
    }
}

fn raw_device_consent_given() -> bool {
    RAW_DEVICE_CONSENT.with(Cell::get)
}

#[derive(Debug)]
struct RawDeviceConsentRequired(PathBuf);

impl std::fmt::Display for RawDeviceConsentRequired {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} is a raw device; confirm this exact source and pass --allow-raw-device before Relift opens it. Imaging first is safer",
            self.0.display()
        )
    }
}

impl std::error::Error for RawDeviceConsentRequired {}

pub(crate) fn ensure_raw_path_consent(
    path: &Path,
    explicit_allow_raw_device: bool,
) -> anyhow::Result<()> {
    if relift_core::source::looks_like_device(path)
        && !explicit_allow_raw_device
        && !raw_device_consent_given()
    {
        return Err(RawDeviceConsentRequired(path.to_path_buf()).into());
    }
    Ok(())
}

fn ensure_raw_device_consent(path: &Path) -> anyhow::Result<()> {
    ensure_raw_path_consent(path, false)
}

fn open_source_cli(path: impl AsRef<Path>) -> anyhow::Result<Box<dyn ReadOnlySource>> {
    let path = path.as_ref();
    ensure_raw_device_consent(path)?;
    Ok(open_source(path)?)
}

fn open_source_with_domain_cli(
    path: impl AsRef<Path>,
    domain: &relift_core::mapfile::Mapfile,
) -> anyhow::Result<Box<dyn ReadOnlySource>> {
    let path = path.as_ref();
    ensure_raw_device_consent(path)?;
    Ok(open_source_with_domain(path, domain)?)
}

fn run(cli: Cli) -> anyhow::Result<u8> {
    let _raw_consent = RawConsentScope::new(cli.allow_raw_device);
    match cli.command {
        Command::Scan(args) => {
            let config = config::load_config(cli.config.as_deref())?;
            cmd_scan(args, cli.json, &config)
        }
        Command::List(args) => {
            let config = config::load_config(cli.config.as_deref())?;
            cmd_list(args, cli.json, &config)
        }
        Command::Recover(args) => {
            let config = config::load_config(cli.config.as_deref())?;
            cmd_recover(args, cli.json, &config)
        }
        Command::Image(args) => cmd_image(args, cli.json),
        Command::Devices(args) => cmd_devices(args, cli.json),
        Command::Doctor(args) => cmd_doctor(args, cli.json),
        Command::Formats => cmd_formats(cli.json),
        Command::Tui(args) => cmd_tui(args, cli.json, cli.allow_raw_device),
        Command::Strings(args) => cmd_strings(args, cli.json),
        Command::Artifacts(args) => cmd_artifacts(args, cli.json),
        Command::Hex(args) => cmd_hex(args, cli.json),
        Command::Find(args) => cmd_find(args, cli.json),
        Command::PhotoForensics(args) => cmd_photo_forensics(args, cli.json),
        Command::Timeline(args) => cmd_timeline(args, cli.json),
        Command::Exif(args) => cmd_exif(args, cli.json),
        Command::Registry(args) => cmd_registry(args, cli.json),
        Command::Hash(args) => cmd_hash(args, cli.json),
        Command::Report(args) => cmd_report(args, cli.json),
        Command::Completions(args) => cmd_completions(args),
        Command::Version => cmd_version(cli.json),
        Command::Partitions(args) => cmd_partitions(args, cli.json),
        Command::PartitionsScan(args) => cmd_partitions_scan(args, cli.json),
        Command::VirtualDisk(args) => cmd_virtual_disk(args, cli.json),
        Command::ForensicImage(args) => cmd_forensic_image(args, cli.json),
        Command::Info(args) => cmd_info(args, cli.json),
        Command::Verify(args) => cmd_verify(args, cli.json),
        Command::Identify(args) => cmd_identify(args),
        Command::Triage(args) => cmd_triage(args),
        Command::Dedup(args) => cmd_dedup(args, cli.json),
        Command::Session(args) => cmd_session(args, cli.json),
        Command::Case(args) => case_cmd::run(args, cli.json),
        Command::Unlock(args) => cmd_unlock(args, cli.json),
        Command::Mount(args) => cmd_mount(args),
        Command::SelfUpdate(args) => cmd_self_update(args, cli.json),
        Command::Mcp(args) => cmd_mcp(args, cli.json),
        Command::Mapfile(args) => cmd_mapfile(args, cli.json),
        Command::Fill(args) => cmd_fill(args, cli.json),
        Command::RescueDomain(args) => {
            let config = config::load_config(cli.config.as_deref())?;
            cmd_rescue_domain(args, cli.json, &config)
        }
        Command::RescuePlan(args) => {
            let config = config::load_config(cli.config.as_deref())?;
            cmd_rescue_plan(args, cli.json, &config)
        }
        Command::RescueRun(args) => cmd_rescue_run(args, cli.json),
        Command::Raid(args) => cmd_raid(args, cli.json),
        Command::Lvm(args) => cmd_lvm(args, cli.json),
        Command::Fuzzy(args) => cmd_fuzzy(args, cli.json),
        Command::Sqlite(args) => cmd_sqlite(args, cli.json),
        Command::Salvage(args) => cmd_salvage(args, cli.json),
        Command::Repair(args) => cmd_repair(args, cli.json),
        Command::Entropy(args) => cmd_entropy(args, cli.json),
        Command::Health(args) => cmd_health(args, cli.json),
        Command::Mobile(args) => cmd_mobile(args, cli.json),
        Command::FsCheck(args) => cmd_fs_check(args, cli.json),
        Command::Vss(args) => cmd_vss(args, cli.json),
        Command::WinArtifacts(args) => cmd_winartifacts(args, cli.json),
        Command::Serve(args) => cmd_serve(args, cli.json),
        Command::SessionMerge(args) => cmd_session_merge(args, cli.json),
        Command::SessionDiff(args) => cmd_session_diff(args, cli.json),
        Command::Preview(args) => cmd_preview(args, cli.json),
        Command::Evtx(args) => cmd_evtx(args, cli.json),
        Command::Yara(args) => cmd_yara(args, cli.json),
        Command::Browser(args) => cmd_browser(args, cli.json),
        Command::Email(args) => cmd_email(args, cli.json),
        Command::DocMeta(args) => cmd_docmeta(args, cli.json),
        Command::Engines(args) => cmd_engines(args, cli.json),
    }
}

fn cmd_scan(args: ScanArgs, json: bool, config: &config::Config) -> anyhow::Result<u8> {
    // Export is auxiliary output, not an exemption from evidence safety. Open
    // the source read-only so its identity can reject source aliases, same-
    // volume outputs, existing files, and symlink redirection before writing.
    if let Some(export_path) = &args.signature_db_export {
        let conf = relift_core::carve::export_signature_db();
        let src = open_source_cli(&args.source).with_context(|| {
            format!("could not open source {} read-only", args.source.display())
        })?;
        let mut output = relift_core::safety::create_auxiliary_file(&src.identity(), export_path)
            .with_context(|| {
            format!(
                "could not safely create signature DB {}",
                export_path.display()
            )
        })?;
        output.file.write_all(conf.as_bytes())?;
        output.file.sync_all()?;
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "action": "signature-db-export",
                    "path": export_path,
                    "format_count": conf.lines().count() - 3,
                })
            );
        } else {
            println!(
                "signature DB exported: {} formats -> {}",
                conf.lines().count().saturating_sub(3),
                export_path.display()
            );
        }
        return Ok(EXIT_OK);
    }

    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let identity = src.identity();
    if identity.kind == relift_core::source::SourceKind::RawDevice {
        eprintln!(
            "warning: {} is a raw device. Relift opens it read-only, but a mounted filesystem can \
             still change underneath. Imaging first is safer.",
            args.source.display()
        );
    }

    // On-the-fly encrypted scanning: unlock the source, then scan the
    // decrypted view. The session records the decrypted-source identity, so
    // recovery must be performed on a plaintext copy (produced with
    // `relift unlock --out`) rather than reopening the encrypted source.
    let src: Box<dyn ReadOnlySource> = if let Some(unlock_kind) = args.unlock {
        let offset = match args.offset.as_deref() {
            Some(value) => parse_bytes(value, "offset")?,
            None => 0,
        };
        let credential = load_unlock_credential_fields(
            Some(unlock_kind),
            args.unlock_cred.as_deref(),
            args.unlock_cred_file.as_ref(),
            args.unlock_cred_type,
        )?;
        let credentials = credentials_for_unlock(unlock_kind, &credential);
        let encryption_kind: relift_core::encryption::EncryptionKind = unlock_kind.into();
        let unlocked =
            relift_core::encryption::unlock_at(encryption_kind, src.as_ref(), offset, &credentials)
                .map_err(|error| {
                    anyhow::anyhow!("failed to unlock {}: {error}", args.source.display())
                })?;
        let decrypted =
            relift_core::encryption::DecryptedSource::new(src, &unlocked).map_err(|error| {
                anyhow::anyhow!(
                    "failed to create decrypted view of {}: {error}",
                    args.source.display()
                )
            })?;
        eprintln!(
            "note: scanning decrypted view of {} ({})",
            args.source.display(),
            unlocked.method
        );
        Box::new(decrypted)
    } else {
        src
    };

    // --offset/--length define a manual volume only when not unlocking.
    let manual_volume = if args.unlock.is_none() {
        match (args.offset.as_deref(), args.length.as_deref()) {
            (Some(offset), Some(length)) => Some(ManualVolume {
                offset: parse_bytes(offset, "offset")?,
                length: parse_bytes(length, "length")?,
            }),
            (Some(_), None) => bail!("--offset requires --length when not --unlock"),
            (None, Some(_)) => bail!("--length requires --offset when not --unlock"),
            (None, None) => None,
        }
    } else {
        None
    };

    if let Some((det_kind, note)) = relift_core::encryption::detect(src.as_ref(), 0) {
        let guidance = match det_kind {
            relift_core::encryption::EncryptionKind::Luks1
            | relift_core::encryption::EncryptionKind::Luks2
            | relift_core::encryption::EncryptionKind::BitLocker => {
                "Relift can unlock this volume with credentials: run `relift unlock <source> --unlock luks1|luks2|bitlocker|veracrypt --unlock-cred-file <file> --out <plaintext.img>` to a separate volume, then scan the plaintext image, or pass `--unlock <scheme>` with the credential to scan the decrypted view in one step."
            }
            _ => {
                "Credential-based unlock for this scheme is not implemented; unlock or convert a separate copy with a validated external tool, then scan the plaintext copy."
            }
        };
        eprintln!(
            "warning: {} appears to be {note} ({det_kind}). {guidance}",
            args.source.display()
        );
        return Ok(EXIT_USAGE);
    }

    let mut request = ScanRequest::new(&args.session);
    // Config-file values are defaults; explicit CLI flags take precedence.
    request.include_live = if args.live {
        true
    } else if args.no_live {
        false
    } else {
        config.scan.include_live.unwrap_or(false)
    };
    let configured_mode = config.scan.mode.as_deref().map(|mode| {
        if mode.trim().eq_ignore_ascii_case("deep") {
            ScanMode::Deep
        } else {
            ScanMode::Quick
        }
    });
    let mode = args.mode.or(configured_mode).unwrap_or(ScanMode::Quick);
    request.carve = if args.no_carve {
        false
    } else {
        args.carve || mode == ScanMode::Deep || config.scan.carve.unwrap_or(false)
    };
    request.volume_indices = args.volume.clone();
    request.manual_volume = manual_volume;
    request.max_candidates = args
        .max_candidates
        .or(config.scan.max_candidates)
        .unwrap_or(config::DEFAULT_MAX_CANDIDATES)
        .max(1);
    // CLI --carve-format wins over config scan.carve_formats; an empty
    // selection means all registered formats.
    let format_names: Vec<String> = if !args.carve_format.is_empty() {
        args.carve_format.clone()
    } else {
        config.scan.carve_formats.clone().unwrap_or_default()
    };
    request.carve_formats =
        parse_format_selection(&format_names).map_err(|e| anyhow::anyhow!("{e}"))?;

    // Compile user-defined custom carvers from JSON specs.
    if !args.custom_carver.is_empty() {
        let mut carvers: Vec<relift_core::carve::CustomCarver> = Vec::new();
        for spec in &args.custom_carver {
            let config: relift_core::carve::CustomCarverConfig = serde_json::from_str(spec)
                .with_context(|| format!("could not parse custom carver spec: {spec}"))?;
            carvers.push(config.compile().map_err(|e| anyhow::anyhow!("{e}"))?);
        }
        request.custom_carvers = Some(carvers);
    }
    request.resume = args.resume;
    request.unallocated = args.unallocated;
    request.fragmented = args.fragmented;
    request.dedup = args.dedup || config.scan.dedup.unwrap_or(false);
    request.keep_corrupted = args.keep_corrupted || config.scan.keep_corrupted.unwrap_or(false);
    request.brute_force = args.brute_force || config.scan.brute_force.unwrap_or(false);
    request.low_memory = args.low_memory || config.scan.low_memory.unwrap_or(false);
    // --pause starts the scan paused; --resume-pause clears it. --pause wins
    // if both are set (safer default).
    let pause = if args.resume_pause {
        false
    } else {
        args.pause || config.scan.pause.unwrap_or(false)
    };
    request.paused.store(pause, Ordering::Relaxed);
    request.jobs = args.jobs.or(config.scan.jobs).unwrap_or(1);
    request.recursive_depth = args
        .recursive_depth
        .or(config.scan.recursive_depth)
        .unwrap_or(0);
    request.embed_max_bytes = config
        .scan
        .embed_max_bytes
        .unwrap_or_else(relift_core::session::default_embed_max_bytes);
    request.journal = !args.no_journal && config.scan.journal.unwrap_or(true);
    request.journal_after = args
        .journal_after
        .or(config.scan.journal_after)
        .filter(|_| request.journal);
    request.journal_before = args
        .journal_before
        .or(config.scan.journal_before)
        .filter(|_| request.journal);
    if let (Some(after), Some(before)) = (request.journal_after, request.journal_before) {
        if after > before {
            anyhow::bail!(
                "--journal-after ({after}) is later than --journal-before ({before}); \
                 the window would be empty"
            );
        }
    }
    request.ntfs_extra_found =
        args.ntfs_extra_found || config.scan.ntfs_extra_found.unwrap_or(false);
    request.fat_table = if let Some(kind) = args.fat_table {
        match kind {
            FatTableKind::Fat1 => relift_core::fs::FatTableChoice::Fat1,
            FatTableKind::Fat2 => relift_core::fs::FatTableChoice::Fat2,
            FatTableKind::Both => relift_core::fs::FatTableChoice::Both,
        }
    } else {
        match config
            .scan
            .fat_table
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("both") => relift_core::fs::FatTableChoice::Both,
            Some("fat1") => relift_core::fs::FatTableChoice::Fat1,
            Some("fat2") => relift_core::fs::FatTableChoice::Fat2,
            Some(other) => {
                anyhow::bail!("invalid scan.fat_table {other:?}; use fat1, fat2, or both")
            }
        }
    };

    // Import signature DB(s) and merge with custom carvers.
    if !args.signature_db.is_empty() {
        let mut imported: Vec<relift_core::carve::CustomCarver> =
            Vec::with_capacity(args.signature_db.len());
        let mut all_warnings: Vec<String> = Vec::new();
        for db_path in &args.signature_db {
            let text = std::fs::read_to_string(db_path)
                .with_context(|| format!("could not read signature DB {:#?}", db_path.display()))?;
            let (configs, warnings) = relift_core::carve::parse_signature_db(&text);
            all_warnings.extend(
                warnings
                    .into_iter()
                    .map(|w| format!("{}: {w}", db_path.display())),
            );
            let (carvers, compile_warnings) = relift_core::carve::compile_signature_db(&configs);
            all_warnings.extend(
                compile_warnings
                    .into_iter()
                    .map(|w| format!("{}: {w}", db_path.display())),
            );
            imported.extend(carvers);
        }
        let mut merged = imported;
        if let Some(existing) = request.custom_carvers.take() {
            merged.extend(existing);
        }
        request.custom_carvers = Some(merged);
        for w in &all_warnings {
            eprintln!("warning: {w}");
        }
    }

    if args.resume && !args.carve_format.is_empty() {
        eprintln!(
            "note: --resume uses the carve formats recorded in the session; --carve-format is ignored"
        );
    }

    let mut printer = Progress::new(!json);
    let header = {
        let mut progress = |p: ScanProgress| printer.update(p.phase, p.done, p.total);
        run_scan(src.as_ref(), &request, &mut progress)?
    };
    printer.finish();

    if json {
        print_json(&header)?;
    } else {
        print_scan_summary(&header, &args.session);
    }
    Ok(if header.status == SessionStatus::Failed {
        EXIT_PARTIAL
    } else {
        EXIT_OK
    })
}

fn cmd_recover(args: RecoverArgs, json: bool, config: &config::Config) -> anyhow::Result<u8> {
    let header = load_header(&args.session)
        .with_context(|| format!("could not read session {}", args.session.display()))?;
    let source_path = args
        .source
        .clone()
        .unwrap_or_else(|| PathBuf::from(&header.source.path));
    ensure_raw_device_consent(&source_path)?;
    let recovery_map = args
        .mapfile
        .as_ref()
        .map(|path| {
            ensure_raw_device_consent(path)?;
            relift_core::map_recovery::RecoveryMap::load(path, header.source.size).with_context(
                || {
                    format!(
                        "could not use recovery mapfile {} for this source",
                        path.display()
                    )
                },
            )
        })
        .transpose()?;
    let src = match &recovery_map {
        Some(map) => relift_core::map_recovery::open_source_with_recovery_map(&source_path, map)
            .with_context(|| {
                format!(
                    "could not safely open source {} with its recovery map",
                    source_path.display()
                )
            })?,
        None => open_source_cli(&source_path)
            .with_context(|| format!("could not open source {}", source_path.display()))?,
    };
    let min_confidence = match args.min_confidence.as_deref() {
        Some(value) => Some(parse_confidence(value)?),
        None => config
            .recover
            .min_confidence
            .as_deref()
            .or(config.filter.min_confidence.as_deref())
            .map(parse_confidence)
            .transpose()?,
    };
    let ids = if let Some(selection_file) = &args.selection_file {
        let candidates = load_candidates(&args.session).with_context(|| {
            format!(
                "could not load candidates from {} to validate the recovery list",
                args.session.display()
            )
        })?;
        Some(
            relift_core::recovery_list::load_recovery_list(
                selection_file,
                &header,
                &src.identity(),
                &candidates,
            )
            .with_context(|| {
                format!(
                    "could not validate recovery list {}",
                    selection_file.display()
                )
            })?,
        )
    } else if args.id.is_empty() {
        None
    } else {
        Some(args.id.iter().copied().collect())
    };
    let filters = merge_filter_expressions(&args.filter, &config.filter);
    let filter = CandidateFilter::parse_all(&filters)?;
    let dest = args
        .dest
        .or_else(|| config.output.dest.as_ref().map(PathBuf::from))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "recovery destination is required; use --dest or set [output].dest in config"
            )
        })?;
    let mut options = RecoverOptions::new(dest);
    options.verify = if args.verify {
        true
    } else {
        config.recover.verify.unwrap_or(true)
            && !config.recover.no_verify.unwrap_or(false)
            && !args.no_verify
    };
    options.min_confidence = min_confidence;
    options.ids = ids;
    options.filter = filter;
    options.dry_run = args.dry_run;
    options.recovery_map = recovery_map;
    options.allow_map_partial = args.allow_map_partial;

    // Fail fast when a requested read-back manifest would land on the evidence
    // volume, so a full recovery is never run only to have the manifest write
    // refused at the very end.
    if let Some(manifest_path) = &args.readback_manifest {
        if !args.dry_run {
            let parent = manifest_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            relift_core::safety::validate_destination_path(&src.identity(), parent).with_context(
                || {
                    format!(
                        "--readback-manifest destination {} is not safe for this source",
                        manifest_path.display()
                    )
                },
            )?;
        }
    }

    let mut printer = Progress::new(!json);
    let mut summary = {
        let mut progress = |p: relift_core::recover::RecoveryProgress| {
            printer.update("recover", p.index, p.total.max(1));
        };
        run_recovery(&args.session, src.as_ref(), &options, &mut progress)?
    };
    printer.finish();

    // Opt-in: rename carved outputs that embed a human title before any manifest
    // is built, so the read-back manifest records the final paths.
    if args.name_from_metadata && !summary.dry_run {
        for result in summary.results.iter_mut() {
            if result.method != "carved" {
                continue;
            }
            if !matches!(
                result.status,
                RecoveryStatus::Recovered | RecoveryStatus::Partial
            ) {
                continue;
            }
            let Some(path) = result.output_path.as_deref() else {
                continue;
            };
            match relift_core::metadata_naming::rename_output_by_metadata(std::path::Path::new(
                path,
            )) {
                Ok(outcome) if outcome.renamed => {
                    let source = outcome.source.unwrap_or("metadata");
                    let note = format!("renamed from embedded metadata ({source})");
                    let existing = result.note.take();
                    result.note = Some(match existing {
                        Some(existing) => format!("{existing}; {note}"),
                        None => note,
                    });
                    result.output_path = Some(outcome.path.to_string_lossy().to_string());
                }
                Ok(_) => {}
                Err(error) => summary.warnings.push(format!(
                    "could not apply --name-from-metadata to {path}: {error}"
                )),
            }
        }
    }

    if let Some(manifest_path) = &args.readback_manifest {
        if summary.dry_run {
            eprintln!("--readback-manifest ignored: a dry run wrote no outputs to read back");
        } else {
            let identity = src.identity();
            let manifest =
                relift_core::readback::build_readback_manifest(&args.session, &identity, &summary)?;
            let written = relift_core::readback::write_readback_manifest(
                &identity,
                manifest_path,
                &manifest,
            )?;
            summary.readback_manifest = Some(written.to_string_lossy().to_string());
        }
    }

    if json {
        print_json(&summary)?;
    } else {
        print_recovery_summary(&summary);
    }
    Ok(recovery_exit_code(
        summary.failed,
        summary.partial.saturating_add(summary.map_incomplete),
    ))
}

fn cmd_image(args: ImageArgs, json: bool) -> anyhow::Result<u8> {
    // Load the domain before opening a raw source so identity sampling can be
    // confined to selected ranges as well as the acquisition phases.
    let domain_map = args
        .domain_mapfile
        .as_ref()
        .map(|path| {
            ensure_raw_device_consent(path)?;
            load_mapfile(path).with_context(|| {
                format!(
                    "could not import requested domain mapfile {}",
                    path.display()
                )
            })
        })
        .transpose()?;
    let src = if let Some(domain) = domain_map.as_ref() {
        open_source_with_domain_cli(&args.source, domain).with_context(|| {
            format!(
                "could not open source {} with the requested domain",
                args.source.display()
            )
        })?
    } else {
        open_source_cli(&args.source)
            .with_context(|| format!("could not open source {}", args.source.display()))?
    };
    let mut printer = Progress::new(!json);
    if args.rescue {
        let mut rescue_opts = RescueOptions {
            retry_passes: args.retry_passes,
            reverse: args.reverse,
            ..Default::default()
        };
        if let Some(seconds) = args.read_timeout {
            rescue_opts.read_timeout = std::time::Duration::from_secs(seconds);
        }
        if let Some(limit) = args.max_bad_blocks {
            rescue_opts.max_bad_blocks = limit;
        }
        let result = if args.resume {
            let mapfile = args
                .mapfile
                .clone()
                .unwrap_or_else(|| args.dest.with_extension("relift-map"));
            let mut progress = |p: relift_core::rescue::RescuePhaseSummary| {
                printer.update(p.phase.as_str(), p.bytes, src.len().max(1));
            };
            rescue_resume(
                src.as_ref(),
                &args.dest,
                &mapfile,
                &rescue_opts,
                &mut progress,
                domain_map.as_ref(),
                true,
            )
            .with_context(|| {
                format!(
                    "could not resume native rescue image {} with mapfile {}",
                    args.dest.display(),
                    mapfile.display()
                )
            })?
        } else {
            let existing_map = args
                .rescue_mapfile
                .as_ref()
                .map(|path| {
                    ensure_raw_device_consent(path)?;
                    load_mapfile(path).with_context(|| {
                        format!(
                            "could not import requested rescue mapfile {}",
                            path.display()
                        )
                    })
                })
                .transpose()?;
            let mut mapfile_out = args.mapfile.clone();
            if mapfile_out.is_none() {
                // Default mapfile next to the image.
                mapfile_out = Some(args.dest.with_extension("relift-map"));
            }
            let mut progress = |p: relift_core::rescue::RescuePhaseSummary| {
                printer.update(p.phase.as_str(), p.bytes, src.len().max(1));
            };
            rescue_acquire_with_domain(
                src.as_ref(),
                &args.dest,
                &rescue_opts,
                &mut progress,
                existing_map.as_ref(),
                domain_map.as_ref(),
                mapfile_out.as_deref(),
            )?
        };
        printer.finish();

        if json {
            let value = serde_json::json!({
                "path": args.dest.display().to_string(),
                "bytes": result.total,
                "bytes_human": human_bytes(result.total),
                "good_bytes": result.good_bytes,
                "bad_bytes": result.bad_bytes,
                "unknown_bytes": result.unknown_bytes,
                "domain_bytes": result.domain_bytes,
                "excluded_bytes": result.excluded_bytes,
                "domain_mapfile": args.domain_mapfile.as_ref().map(|p| p.display().to_string()),
                "verified": false,
                "rescued": true,
                "resumed": args.resume,
                "mapfile_path": result.mapfile_path.map(|p| p.display().to_string()),
                "phases": result.phases.iter().map(|ph| serde_json::json!({
                    "phase": ph.phase.as_str(),
                    "pass": ph.pass,
                    "bytes": ph.bytes,
                    "elapsed_seconds": ph.elapsed_seconds,
                })).collect::<Vec<_>>(),
            });
            print_json(&value)?;
        } else {
            println!("image:     {}", args.dest.display());
            println!(
                "bytes:     {} ({})",
                result.total,
                human_bytes(result.total)
            );
            println!("good:      {} bytes", human_bytes(result.good_bytes));
            println!("bad:       {} bytes", human_bytes(result.bad_bytes));
            println!("unknown:   {} bytes", human_bytes(result.unknown_bytes));
            if args.resume {
                println!("resumed:   yes");
            }
            if let Some(selected) = result.domain_bytes {
                println!("domain:    {} bytes selected", human_bytes(selected));
                println!(
                    "excluded:  {} bytes left unknown",
                    human_bytes(result.excluded_bytes)
                );
            }
            for ph in &result.phases {
                println!(
                    "phase {}: {} bytes in {:.2}s",
                    ph.phase.as_str(),
                    human_bytes(ph.bytes),
                    ph.elapsed_seconds
                );
            }
            if let Some(mapfile) = &result.mapfile_path {
                println!("mapfile:   {}", mapfile.display());
            }
        }
        return Ok(if result.bad_bytes > 0 || result.unknown_bytes > 0 {
            EXIT_PARTIAL
        } else {
            EXIT_OK
        });
    }

    let options = ImageOptions {
        verify: !args.no_verify,
        resume: args.resume,
        retries: args.retries,
        retry_passes: args.retry_passes,
        mapfile: args.mapfile,
        ..ImageOptions::default()
    };
    let result = {
        let mut progress = |done: u64, total: u64| printer.update("image", done, total);
        create_image(src.as_ref(), &args.dest, &options, &mut progress)?
    };
    printer.finish();

    if json {
        print_json(&result)?;
    } else {
        println!("image:     {}", result.path.display());
        println!(
            "bytes:     {} ({})",
            result.bytes,
            human_bytes(result.bytes)
        );
        println!("sha256:    {}", result.sha256);
        println!("verified:  {}", if result.verified { "yes" } else { "no" });
        if result.resumed {
            println!("resumed:   yes");
        }
        if let Some(manifest) = &result.manifest_path {
            println!("manifest:  {}", manifest.display());
        }
        println!("elapsed:   {:.2}s", result.elapsed_seconds);
        if result.bad_runs > 0 {
            println!(
                "bad_sectors: {} runs, {} bytes unrecovered",
                result.bad_runs,
                human_bytes(result.bad_bytes)
            );
        }
        if result.recovered_bytes > 0 {
            println!(
                "recovered: {} during {} retry pass(es)",
                human_bytes(result.recovered_bytes),
                args.retry_passes
            );
        }
        if let Some(mapfile) = &result.mapfile_path {
            println!("mapfile:   {}", mapfile.display());
        }
    }
    Ok(if result.bad_bytes > 0 || result.bad_runs > 0 {
        // Destination read-back verification does not turn zero-filled,
        // unreadable source ranges into successfully acquired evidence.
        EXIT_PARTIAL
    } else if result.verified || args.no_verify {
        EXIT_OK
    } else {
        EXIT_PARTIAL
    })
}

fn cmd_mapfile(args: MapfileArgs, json: bool) -> anyhow::Result<u8> {
    ensure_raw_device_consent(&args.mapfile)?;
    let mf = relift_core::mapfile::load_mapfile(&args.mapfile)
        .with_context(|| format!("could not read mapfile {}", args.mapfile.display()))?;
    if args.size.is_some() && !args.validate {
        anyhow::bail!("--size requires --validate");
    }
    let validated_size = if args.validate {
        let size = args
            .size
            .as_deref()
            .and_then(parse_size)
            .ok_or_else(|| anyhow::anyhow!("invalid or missing --size value"))?;
        relift_core::mapfile::validate_runs(&mf.runs, size)
            .with_context(|| format!("mapfile {} failed validation", args.mapfile.display()))?;
        Some(size)
    } else {
        None
    };
    if json {
        let value = serde_json::json!({
            "mapfile": args.mapfile.display().to_string(),
            "total_size": mf.total_size(),
            "total_size_human": human_bytes(mf.total_size()),
            "run_count": mf.run_count(),
            "bad_run_count": mf.bad_run_count(),
            "good_bytes": mf.good_bytes(),
            "bad_bytes": mf.bad_bytes(),
            "unknown_bytes": mf.unknown_bytes(),
            "good_percent": if mf.total_size() > 0 { mf.good_bytes() as f64 / mf.total_size() as f64 * 100.0 } else { 0.0 },
            "bad_percent": if mf.total_size() > 0 { mf.bad_bytes() as f64 / mf.total_size() as f64 * 100.0 } else { 0.0 },
            "unknown_percent": if mf.total_size() > 0 { mf.unknown_bytes() as f64 / mf.total_size() as f64 * 100.0 } else { 0.0 },
            "status_line": mf.status_line.as_ref().map(|s| serde_json::json!({ "pos": s.pos, "status": s.status, "pass": s.pass })),
            "validation_requested": args.validate,
            "validated_size": validated_size,
            "runs": mf.runs.iter().map(|r| serde_json::json!({ "pos": r.pos, "size": r.size, "status": r.status.as_char() })).collect::<Vec<_>>(),
            "comments": mf.comments,
        });
        print_json(&value)?;
        return Ok(EXIT_OK);
    }
    if args.summary || args.validate || args.size.is_some() {
        println!("{}", relift_core::mapfile::summarize(&mf));
        return Ok(EXIT_OK);
    }
    // Default: print the raw parsed runs.
    println!("Mapfile: {}", args.mapfile.display());
    println!(
        "  total size: {} bytes ({})",
        mf.total_size(),
        human_bytes(mf.total_size())
    );
    println!("  runs: {} ({} bad)", mf.run_count(), mf.bad_run_count());
    println!("  good: {} bytes", mf.good_bytes());
    println!("  bad: {} bytes", mf.bad_bytes());
    println!("  unknown: {} bytes", mf.unknown_bytes());
    if let Some(sl) = &mf.status_line {
        println!(
            "  status line: pos={} status={} pass={}",
            sl.pos, sl.status, sl.pass
        );
    }
    Ok(EXIT_OK)
}

fn cmd_fill(args: FillArgs, json: bool) -> anyhow::Result<u8> {
    let options = relift_core::fill::FillOptions {
        statuses: relift_core::fill::parse_status_selection(&args.statuses)?,
        pattern: args.pattern.as_bytes().to_vec(),
        dry_run: args.dry_run,
    };
    let summary =
        relift_core::fill::fill_image(&args.image, &args.mapfile, args.out.as_deref(), &options)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!("Image: {} ({} bytes)", summary.image, summary.image_size);
        println!(
            "Runs: {} total, {} filled, {} bytes",
            summary.runs_total, summary.runs_filled, summary.bytes_filled
        );
        match &summary.output {
            Some(out) => println!("Output: {out}"),
            None => println!("Dry run: no output created"),
        }
    }
    Ok(EXIT_OK)
}

fn cmd_rescue_domain(
    args: RescueDomainArgs,
    json: bool,
    config: &config::Config,
) -> anyhow::Result<u8> {
    let header = load_header(&args.session)
        .with_context(|| format!("could not read session {}", args.session.display()))?;
    let source_path = args
        .source
        .clone()
        .unwrap_or_else(|| PathBuf::from(&header.source.path));
    let src = open_source_cli(&source_path)
        .with_context(|| format!("could not open source {} read-only", source_path.display()))?;
    relift_core::source::ensure_same_source(&header.source, &src.identity())?;

    let min_confidence = match args.min_confidence.as_deref() {
        Some(value) => Some(parse_confidence(value)?),
        None => config
            .filter
            .min_confidence
            .as_deref()
            .map(parse_confidence)
            .transpose()?,
    };
    let filters = merge_filter_expressions(&args.filter, &config.filter);
    let filter = CandidateFilter::parse_all(&filters)?;
    let mut builder =
        relift_core::rescue_domain::RescueDomainBuilder::new(src.len(), src.sector_size())?;

    if !args.file_data_only {
        // These small ranges make a partial image structurally inspectable.
        // They are not represented as a complete filesystem-metadata plan.
        let boot_bytes = src.len().min(1024 * 1024);
        builder.add_boot_region(0, boot_bytes)?;
        builder.add_boot_region(src.len() - boot_bytes, boot_bytes)?;
        for filesystem in &header.filesystems {
            builder.add_boot_region(filesystem.offset, filesystem.length.min(512))?;
        }
    }

    let mut reader = relift_core::session::CandidateReader::open(&args.session)?;
    while let Some(candidate) = reader.next_candidate() {
        let candidate = candidate?;
        if let Some(minimum) = min_confidence {
            if confidence_rank(candidate.confidence.label) < confidence_rank(minimum) {
                continue;
            }
        }
        if filter
            .as_ref()
            .is_some_and(|filter| !filter.matches(&candidate))
        {
            continue;
        }
        builder.add_candidate(&candidate)?;
    }
    let plan = builder.finish()?;
    if plan.candidates_seen == 0 {
        return Err(Error::invalid("no candidates matched the rescue-domain filters").into());
    }

    let mapfile = plan.mapfile_text();
    let mut output = relift_core::safety::create_auxiliary_file(&src.identity(), &args.out)
        .with_context(|| {
            format!(
                "could not safely create rescue domain {}",
                args.out.display()
            )
        })?;
    output.file.write_all(mapfile.as_bytes())?;
    output.file.sync_all()?;

    if json {
        print_json(&serde_json::json!({
            "session": args.session,
            "domain_mapfile": output.path,
            "source": src.identity(),
            "plan": plan,
            "ddrescue_option": format!("--domain-mapfile={}", output.path.display()),
            "relift_option": format!("image --rescue --domain-mapfile={}", output.path.display()),
            "note": "The domain covers selected source extents and explicitly requested boot regions only; it is not a complete filesystem-metadata rescue plan."
        }))?;
    } else {
        println!("domain map:  {}", output.path.display());
        println!(
            "candidates:  {} with ranges, {} uncovered",
            plan.candidates_with_ranges, plan.candidates_uncovered
        );
        println!(
            "priority:    {} bytes in {} range(s) ({:.4}% of source)",
            plan.domain_bytes, plan.domain_ranges, plan.coverage_percent
        );
        for warning in &plan.warnings {
            eprintln!("warning: {warning}");
        }
        println!(
            "use with Relift: image --rescue --domain-mapfile={} <SOURCE> --dest <IMAGE>",
            output.path.display()
        );
        println!(
            "or GNU ddrescue: --domain-mapfile={}",
            output.path.display()
        );
    }
    Ok(EXIT_OK)
}

fn cmd_rescue_plan(
    args: RescuePlanArgs,
    json: bool,
    config: &config::Config,
) -> anyhow::Result<u8> {
    let header = load_header(&args.session)
        .with_context(|| format!("could not read session {}", args.session.display()))?;
    let source_path = args
        .source
        .clone()
        .unwrap_or_else(|| PathBuf::from(&header.source.path));
    let src = open_source_cli(&source_path)
        .with_context(|| format!("could not open source {} read-only", source_path.display()))?;
    relift_core::source::ensure_same_source(&header.source, &src.identity())?;
    if header.filesystems.is_empty() {
        return Err(Error::unsupported(
            "rescue-plan requires session filesystem reports; scan the source before planning NTFS metadata rescue",
        )
        .into());
    }

    let mut builder = relift_core::rescue_domain::RescuePlanBuilder::new(src.as_ref())?;
    for filesystem in &header.filesystems {
        let is_ntfs = filesystem
            .info
            .as_ref()
            .map(|info| info.kind == FsKind::Ntfs)
            .unwrap_or(filesystem.kind.as_deref() == Some("ntfs"));
        if !is_ntfs {
            let kind = filesystem
                .info
                .as_ref()
                .map(|info| info.kind.as_str())
                .or(filesystem.kind.as_deref())
                .unwrap_or("unknown");
            return Err(Error::unsupported(format!(
                "metadata-first rescue planning for filesystem {kind} at volume offset {:#x} is not implemented; only NTFS is supported",
                filesystem.offset
            ))
            .into());
        }
        let volume = VolumeRef {
            offset: filesystem.offset,
            length: filesystem.length,
            label: filesystem.label.clone(),
        };
        builder
            .add_ntfs_volume(src.as_ref(), filesystem.volume_index, &volume)
            .with_context(|| {
                format!(
                    "could not map complete NTFS metadata for volume {} at {:#x}",
                    filesystem.volume_index, filesystem.offset
                )
            })?;
    }

    let min_confidence = match args.min_confidence.as_deref() {
        Some(value) => Some(parse_confidence(value)?),
        None => config
            .filter
            .min_confidence
            .as_deref()
            .map(parse_confidence)
            .transpose()?,
    };
    let filters = merge_filter_expressions(&args.filter, &config.filter);
    let filter = CandidateFilter::parse_all(&filters)?;
    let mut reader = relift_core::session::CandidateReader::open(&args.session)?;
    while let Some(candidate) = reader.next_candidate() {
        let candidate = candidate?;
        if let Some(minimum) = min_confidence {
            if confidence_rank(candidate.confidence.label) < confidence_rank(minimum) {
                continue;
            }
        }
        if filter
            .as_ref()
            .is_some_and(|filter| !filter.matches(&candidate))
        {
            continue;
        }
        builder.add_candidate(&candidate)?;
    }
    let plan = builder.finish(header.session_id.clone())?;

    // Planning and source validation finish before any output is created. The
    // safety layer proves volume/device separation, and this command additionally
    // requires a new/empty directory and create-new semantics for every file.
    let out_dir = relift_core::safety::open_auxiliary_directory(&src.identity(), &args.out_dir)
        .with_context(|| {
            format!(
                "unsafe rescue-plan output directory {}",
                args.out_dir.display()
            )
        })?;
    let mut entries = std::fs::read_dir(out_dir.path())?;
    if entries.next().transpose()?.is_some() {
        return Err(Error::UnsafeDestination(format!(
            "rescue-plan output {} is not empty; choose a new or empty directory",
            out_dir.path().display()
        ))
        .into());
    }
    for phase in &plan.phases {
        let mut output = out_dir.create_new_file(Path::new(&phase.mapfile))?;
        output.file.write_all(phase.mapfile_text().as_bytes())?;
        output.file.sync_all()?;
    }
    let mut instructions = out_dir.create_new_file(Path::new("04-remainder.txt"))?;
    instructions
        .file
        .write_all(plan.remainder_instructions().as_bytes())?;
    instructions.file.sync_all()?;
    let mut manifest = out_dir.create_new_file(Path::new("manifest.json"))?;
    serde_json::to_writer_pretty(&mut manifest.file, &plan)?;
    manifest.file.write_all(b"\n")?;
    manifest.file.sync_all()?;
    let manifest_path = manifest.path.clone();
    drop(manifest);

    if json {
        print_json(&serde_json::json!({
            "session": args.session,
            "output_directory": out_dir.path(),
            "manifest": manifest_path,
            "plan": &plan,
        }))?;
    } else {
        println!("rescue plan: {}", out_dir.path().display());
        println!("manifest:    {}", manifest_path.display());
        for phase in &plan.phases {
            println!(
                "{:02} {:<16} {:>12} selected bytes, {:>12} new, {:>12} unknown",
                phase.ordinal, phase.id, phase.selected_bytes, phase.new_bytes, phase.unknown_bytes
            );
        }
        println!(
            "candidates:  {} with direct ranges, {} without direct ranges",
            plan.candidates_with_ranges, plan.candidates_uncovered
        );
        println!(
            "priority:    {} unique bytes ({} repeated by independent phase maps)",
            plan.overlap_accounting.unique_priority_bytes,
            plan.overlap_accounting.duplicate_priority_bytes
        );
        println!(
            "next:        relift rescue-run {} --dest IMAGE (ordered execution and resume)",
            out_dir.path().display()
        );
        for warning in &plan.warnings {
            eprintln!("warning: {warning}");
        }
    }
    Ok(EXIT_OK)
}

const MAX_RESCUE_RUN_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

struct LoadedRescueRun {
    source: relift_core::source::SourceIdentity,
    source_size: u64,
    sector_size: u32,
    phases: Vec<RescuePhaseMap>,
    operation_id: String,
}

fn read_rescue_run_file(path: &Path, limit: u64) -> anyhow::Result<Vec<u8>> {
    let file = File::open(path)
        .with_context(|| format!("could not open rescue-plan file {}", path.display()))?;
    let length = file
        .metadata()
        .with_context(|| format!("could not inspect rescue-plan file {}", path.display()))?
        .len();
    if length > limit {
        anyhow::bail!(
            "rescue-plan file {} is {length} bytes (limit {limit})",
            path.display()
        );
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("could not read rescue-plan file {}", path.display()))?;
    if bytes.len() as u64 > limit {
        anyhow::bail!("rescue-plan file {} exceeds its size limit", path.display());
    }
    Ok(bytes)
}

fn load_rescue_run(plan_dir: &Path, include_remainder: bool) -> anyhow::Result<LoadedRescueRun> {
    let manifest_path = plan_dir.join("manifest.json");
    let manifest_bytes = read_rescue_run_file(&manifest_path, MAX_RESCUE_RUN_MANIFEST_BYTES)?;
    let manifest: RescueRunManifest = serde_json::from_slice(&manifest_bytes)
        .with_context(|| format!("invalid rescue-plan manifest {}", manifest_path.display()))?;
    if manifest.schema != 1 || manifest.kind != "relift-ntfs-metadata-first-rescue-plan" {
        anyhow::bail!(
            "unsupported rescue-plan schema or kind in {}",
            manifest_path.display()
        );
    }
    if !manifest.planning_only {
        anyhow::bail!(
            "rescue-run requires an immutable planning manifest, not an execution record"
        );
    }
    if manifest.source_size == 0
        || manifest.source.size != manifest.source_size
        || !(512..=65_536).contains(&manifest.sector_size)
        || !manifest.sector_size.is_power_of_two()
    {
        anyhow::bail!("rescue-plan source geometry is invalid");
    }
    // This loader intentionally targets the version-1 four-phase NTFS planner.
    // Reject rather than guessing when a future plan changes phase semantics.
    if manifest.phases.len() != 4 {
        anyhow::bail!("rescue-plan must contain exactly four version-1 phase maps");
    }

    let mut hasher = relift_core::hash::Hasher::new();
    hasher.update(b"relift-ordered-rescue-plan-v1\0");
    hasher.update(&[u8::from(include_remainder)]);
    hasher.update(&(manifest_bytes.len() as u64).to_le_bytes());
    hasher.update(&manifest_bytes);
    let mut phases = Vec::new();
    for (index, phase) in manifest.phases.iter().enumerate() {
        let expected_ordinal = index as u8 + 1;
        if phase.ordinal != expected_ordinal || phase.id.trim().is_empty() {
            anyhow::bail!("rescue-plan phase ids and ordinals are not contiguous from 1 through 4");
        }
        let relative = Path::new(&phase.mapfile);
        if relative.components().count() != 1
            || !matches!(
                relative.components().next(),
                Some(std::path::Component::Normal(_))
            )
        {
            anyhow::bail!(
                "rescue-plan phase map must be a plain file name: {}",
                phase.mapfile
            );
        }
        let path = plan_dir.join(relative);
        let bytes = read_rescue_run_file(&path, relift_core::mapfile::MAX_MAPFILE_BYTES)?;
        hasher.update(relative.as_os_str().to_string_lossy().as_bytes());
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
        if include_remainder || phase.ordinal != 4 {
            let text = String::from_utf8(bytes)
                .with_context(|| format!("phase map {} is not valid UTF-8", path.display()))?;
            let map = relift_core::mapfile::parse_mapfile(&text)
                .with_context(|| format!("could not parse phase map {}", path.display()))?;
            relift_core::mapfile::validate_runs(&map.runs, manifest.source_size).with_context(
                || {
                    format!(
                        "phase map {} does not cover the exact plan source",
                        path.display()
                    )
                },
            )?;
            phases.push(RescuePhaseMap {
                id: phase.id.clone(),
                map,
            });
        }
    }
    Ok(LoadedRescueRun {
        source: manifest.source,
        source_size: manifest.source_size,
        sector_size: manifest.sector_size,
        phases,
        operation_id: hasher.finish_hex(),
    })
}

fn cmd_rescue_run(args: RescueRunArgs, json: bool) -> anyhow::Result<u8> {
    let loaded = load_rescue_run(&args.plan_dir, args.include_remainder)?;
    let mapfile = args
        .mapfile
        .clone()
        .unwrap_or_else(|| args.dest.with_extension("relift-map"));
    if args.dest == mapfile {
        return Err(Error::UnsafeDestination(
            "rescue image and mapfile must be different files".into(),
        )
        .into());
    }
    let source_path = args
        .source
        .clone()
        .unwrap_or_else(|| PathBuf::from(&loaded.source.path));

    if loaded.source.kind == relift_core::source::SourceKind::RawDevice {
        let first = loaded.phases.first().ok_or_else(|| {
            anyhow::anyhow!("ordered rescue has no initial phase for raw identity verification")
        })?;
        for (offset, length) in relift_core::source::identity_sample_ranges(loaded.source_size) {
            let end = offset
                .checked_add(length)
                .ok_or_else(|| anyhow::anyhow!("raw identity sample range overflows"))?;
            let covered = first.map.runs.iter().any(|run| {
                run.status == relift_core::mapfile::MapRunStatus::Good
                    && run.pos <= offset
                    && run.pos.saturating_add(run.size) >= end
            });
            if !covered {
                anyhow::bail!(
                    "phase 1 does not contain every raw-device identity sample; regenerate the plan with this version so source verification never reads outside the reviewed boot phase"
                );
            }
        }
    }

    let src = open_source_cli(&source_path)
        .with_context(|| format!("could not open source {} read-only", source_path.display()))?;
    relift_core::source::ensure_same_source(&loaded.source, &src.identity())?;
    if src.len() != loaded.source_size || src.sector_size() != loaded.sector_size {
        return Err(Error::SourceMismatch(format!(
            "source geometry changed: plan records {} bytes/sector {}, opened source reports {} bytes/sector {}",
            loaded.source_size,
            loaded.sector_size,
            src.len(),
            src.sector_size()
        ))
        .into());
    }

    let mut rescue_options = RescueOptions {
        retry_passes: args.retry_passes,
        reverse: args.reverse,
        ..Default::default()
    };
    if let Some(seconds) = args.read_timeout {
        rescue_options.read_timeout = std::time::Duration::from_secs(seconds);
    }
    if let Some(limit) = args.max_bad_blocks {
        rescue_options.max_bad_blocks = limit;
    }
    let mut printer = Progress::new(!json);
    let result = {
        let mut progress = |phase_id: &str, summary: relift_core::rescue::RescuePhaseSummary| {
            let label = format!("{phase_id}:{}", summary.phase.as_str());
            printer.update(&label, summary.bytes, src.len().max(1));
        };
        rescue_execute_plan(
            src.as_ref(),
            &args.dest,
            &mapfile,
            &loaded.phases,
            &loaded.operation_id,
            &rescue_options,
            &mut progress,
            args.resume,
        )?
    };
    printer.finish();

    if json {
        print_json(&serde_json::json!({
            "action": "rescue-run",
            "plan_directory": args.plan_dir,
            "plan_id": result.operation_id,
            "path": args.dest,
            "mapfile_path": result.result.mapfile_path,
            "resumed": result.resumed,
            "include_remainder": args.include_remainder,
            "completed_phases": result.completed_phases,
            "bytes": result.result.total,
            "good_bytes": result.result.good_bytes,
            "bad_bytes": result.result.bad_bytes,
            "unknown_bytes": result.result.unknown_bytes,
            "domain_bytes": result.result.domain_bytes,
            "excluded_bytes": result.result.excluded_bytes,
            "verified": false,
            "acquisition_phases": result.result.phases.iter().map(|phase| serde_json::json!({
                "phase": phase.phase.as_str(),
                "pass": phase.pass,
                "bytes": phase.bytes,
                "elapsed_seconds": phase.elapsed_seconds,
            })).collect::<Vec<_>>(),
        }))?;
    } else {
        println!("plan id:   {}", result.operation_id);
        println!("image:     {}", args.dest.display());
        println!("mapfile:   {}", mapfile.display());
        println!("resumed:   {}", if result.resumed { "yes" } else { "no" });
        println!("phases:    {}", result.completed_phases.join(" -> "));
        println!("good:      {} bytes", human_bytes(result.result.good_bytes));
        println!("bad:       {} bytes", human_bytes(result.result.bad_bytes));
        println!(
            "unknown:   {} bytes",
            human_bytes(result.result.unknown_bytes)
        );
        if let Some(domain) = result.result.domain_bytes {
            println!("selected:  {} bytes", human_bytes(domain));
            println!(
                "excluded:  {} bytes left unknown",
                human_bytes(result.result.excluded_bytes)
            );
        }
        println!(
            "verification: map accounting only; unknown or bad output is not original evidence"
        );
    }
    Ok(
        if result.result.bad_bytes > 0 || result.result.unknown_bytes > 0 {
            EXIT_PARTIAL
        } else {
            EXIT_OK
        },
    )
}

fn cmd_devices(args: DeviceArgs, json: bool) -> anyhow::Result<u8> {
    let list = match args.source {
        Some(source) => {
            ensure_raw_device_consent(&source)?;
            let device = probe_raw_device(&source, raw_device_consent_given())
                .with_context(|| format!("could not probe raw device {}", source.display()))?;
            DeviceList {
                platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
                devices: vec![device],
                warnings: Vec::new(),
            }
        }
        None => list_devices(),
    };
    if json {
        print_json(&list)?;
        return Ok(EXIT_OK);
    }
    println!("platform: {}", list.platform);
    if list.devices.is_empty() {
        println!("no devices were enumerated");
    }
    for device in &list.devices {
        let label = device.label.as_deref().unwrap_or("-");
        let fs = device.filesystem.as_deref().unwrap_or("-");
        let size = device
            .size
            .map(human_bytes)
            .unwrap_or_else(|| "unknown".to_string());
        println!(
            "{:<22} {:<8} {:<12} {:<10} {:>10} {}",
            device.path,
            device.kind,
            label,
            fs,
            size,
            if !device.access_probed {
                "unprobed"
            } else if device.accessible {
                "readable"
            } else {
                "locked"
            }
        );
        if let Some(note) = &device.note {
            println!("  {note}");
        }
    }
    for warning in &list.warnings {
        eprintln!("warning: {warning}");
    }
    Ok(EXIT_OK)
}

fn cmd_doctor(args: DoctorArgs, json: bool) -> anyhow::Result<u8> {
    if let Some(source) = &args.raw_device {
        ensure_raw_device_consent(source)?;
    }
    let report = if args.raw_device.is_some() {
        doctor_with_options(DoctorOptions {
            raw_device: args.raw_device,
            allow_raw_device: raw_device_consent_given(),
        })?
    } else {
        doctor()
    };
    if json {
        print_json(&report)?;
    } else {
        println!("relift {} on {}", report.version, report.platform);
        println!("profile: {}", report.profile);
        for check in &report.checks {
            let status = match check.status {
                CheckStatus::Pass => "PASS",
                CheckStatus::Warn => "WARN",
                CheckStatus::Fail => "FAIL",
            };
            println!("{status:<4} {:<24} {}", check.name, check.detail);
        }
        println!("overall: {:?}", report.overall);
    }
    Ok(if report.overall == CheckStatus::Fail {
        EXIT_PARTIAL
    } else {
        EXIT_OK
    })
}

fn cmd_report(args: ReportArgs, json: bool) -> anyhow::Result<u8> {
    let header = load_header(&args.session)?;
    ensure_raw_device_consent(Path::new(&header.source.path))?;
    let format = ReportFormat::parse(&args.format).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown report format {:?}; use json, html, csv, dfxml or pdf",
            args.format
        )
    })?;
    let out = args
        .out
        .clone()
        .unwrap_or_else(|| args.session.join(format!("report.{}", format.as_str())));
    let info = write_report(&args.session, format, &out, args.limit)?;
    if json {
        print_json(&info)?;
    } else {
        println!("report:     {}", info.path);
        println!("format:     {}", info.format);
        println!(
            "candidates: {}{}",
            info.candidates_listed,
            if info.truncated {
                format!(" of {} (truncated)", info.candidates_total)
            } else {
                format!(" of {}", info.candidates_total)
            }
        );
    }
    Ok(EXIT_OK)
}

fn cmd_version(json: bool) -> anyhow::Result<u8> {
    if json {
        print_json(&serde_json::json!({
            "tool": "relift",
            "version": VERSION,
            "schema": SCHEMA_VERSION,
            "platform": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        }))?;
    } else {
        println!("relift {VERSION} (session schema {SCHEMA_VERSION})");
    }
    Ok(EXIT_OK)
}

fn cmd_formats(json: bool) -> anyhow::Result<u8> {
    let formats = registered_formats();
    if json {
        print_json(&serde_json::json!({
            "count": registered_format_count(),
            "formats": formats,
            "note": "Registered identifiers include marker-only entries; a candidate is \
                     emitted only when a format validator accepts the structure it finds. \
                     Use `relift scan --carve-format FMT` (repeatable) to restrict carving.",
        }))?;
    } else {
        println!(
            "{} registered carve formats (some marker-only; only validated candidates emit):",
            registered_format_count()
        );
        for f in &formats {
            println!("  {f}");
        }
    }
    Ok(EXIT_OK)
}

fn cmd_tui(args: TuiArgs, json: bool, allow_raw_device: bool) -> anyhow::Result<u8> {
    if json {
        return Err(Error::Unsupported(
            "the TUI is interactive; --json is not supported for tui".into(),
        )
        .into());
    }
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err(Error::Unsupported(
            "the interactive TUI requires a real terminal; use --json, the HTTP API, or MCP for non-interactive automation".into(),
        )
        .into());
    }
    tui::run(args.source, args.session, allow_raw_device)?;
    Ok(EXIT_OK)
}

fn cmd_strings(args: StringsArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let options = StringsOptions {
        offset: args
            .offset
            .as_deref()
            .map(|value| parse_bytes(value, "offset"))
            .transpose()?
            .unwrap_or(0),
        length: args
            .length
            .as_deref()
            .map(|value| parse_bytes(value, "length"))
            .transpose()?,
        min_length: args.min_length.max(1),
        max_length: args.max_length.max(args.min_length.max(1)),
        ascii: !args.utf16_only,
        utf16le: !args.ascii_only,
    };

    if json {
        let mut hits = Vec::new();
        let summary = scan_strings(&*src, &options, &mut |hit| {
            if args.limit == 0 || hits.len() < args.limit {
                hits.push(hit);
            }
        })?;
        let shown = hits.len() as u64;
        print_json(&serde_json::json!({
            "summary": summary,
            "shown": shown,
            "truncated": args.limit != 0 && summary.hits > shown,
            "hits": hits,
        }))?;
        return Ok(EXIT_OK);
    }

    let mut shown = 0usize;
    let summary = scan_strings(&*src, &options, &mut |hit| {
        if args.limit != 0 && shown >= args.limit {
            return;
        }
        shown += 1;
        if args.offsets {
            println!("0x{:08x}  {}", hit.offset, hit.text);
        } else {
            println!("{}", hit.text);
        }
    })?;
    eprintln!(
        "{} strings ({} bytes scanned){}",
        summary.hits,
        summary.bytes_scanned,
        if args.limit != 0 && summary.hits > shown as u64 {
            format!("; showing first {shown}, use --limit 0 for all")
        } else {
            String::new()
        }
    );
    Ok(EXIT_OK)
}

fn cmd_artifacts(args: ArtifactsArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let kinds = ArtifactKind::parse_list(&args.kinds)?;
    // With --histogram and no explicit --limit, keep far more unique values so
    // the histogram reflects the whole volume instead of the first 10k hits.
    let limit = if args.histogram && args.limit == 10_000 {
        250_000
    } else {
        args.limit
    };
    let strings_options = StringsOptions {
        offset: args
            .offset
            .as_deref()
            .map(|value| parse_bytes(value, "offset"))
            .transpose()?
            .unwrap_or(0),
        length: args
            .length
            .as_deref()
            .map(|value| parse_bytes(value, "length"))
            .transpose()?,
        min_length: args.min_length.max(4),
        ..StringsOptions::default()
    };
    let options = ArtifactOptions {
        strings: strings_options.clone(),
        kinds,
        limit,
    };
    let summary = scan_artifacts(&*src, &options)?;
    let histogram = args
        .histogram
        .then(|| histogram_from(&summary.artifacts, args.top));
    let wordlist = if args.wordlist {
        Some(scan_wordlist(
            &*src,
            &WordlistOptions {
                strings: strings_options,
                min_length: args.word_min,
                max_length: args.word_max,
                limit: args.word_limit,
                lowercase: args.word_lowercase,
            },
        )?)
    } else {
        None
    };

    if let Some(dir) = &args.out_dir {
        // The output directory must be on a different volume/disk than the
        // source, and each report file is created new (never truncated) inside
        // the anchored directory.
        let identity = src.identity();
        let out_dir = relift_core::safety::open_auxiliary_directory(&identity, dir)
            .with_context(|| format!("could not prepare output directory {}", dir.display()))?;
        let mut artifacts_file = out_dir.create_new_file(Path::new("artifacts.json"))?;
        artifacts_file
            .file
            .write_all(serde_json::to_string_pretty(&summary)?.as_bytes())?;
        if let Some(histogram) = &histogram {
            let mut file = out_dir.create_new_file(Path::new("histogram.txt"))?;
            file.file
                .write_all(render_histogram_text(histogram).as_bytes())?;
        }
        if let Some(wordlist) = &wordlist {
            let mut file = out_dir.create_new_file(Path::new("wordlist.txt"))?;
            file.file
                .write_all(render_wordlist_text(wordlist).as_bytes())?;
        }
        eprintln!("wrote report files to {}", out_dir.path().display());
    }

    if json {
        print_json(&serde_json::json!({
            "artifacts": summary.artifacts,
            "strings_scanned": summary.strings_scanned,
            "bytes_scanned": summary.bytes_scanned,
            "truncated": summary.truncated,
            "histogram": histogram,
            "wordlist": wordlist,
        }))?;
        return Ok(EXIT_OK);
    }
    for artifact in &summary.artifacts {
        println!(
            "0x{:08x}  {:<18} {}{}",
            artifact.offset,
            artifact.kind,
            artifact.value,
            if artifact.count > 1 {
                format!("  ({} occurrences)", artifact.count)
            } else {
                String::new()
            }
        );
    }
    if let Some(histogram) = &histogram {
        println!();
        println!("histogram (per-kind totals):");
        for total in &histogram.totals {
            if total.unique > 0 || total.occurrences > 0 {
                println!(
                    "  {:<18} {:>8} unique  {:>10} occurrences",
                    total.kind, total.unique, total.occurrences
                );
            }
        }
        println!();
        println!("top {} values by frequency:", histogram.top.len());
        for artifact in &histogram.top {
            println!(
                "  {:>10}  {:<18} {}  (first at 0x{:08x})",
                artifact.count, artifact.kind, artifact.value, artifact.offset
            );
        }
    }
    if let Some(wordlist) = &wordlist {
        println!();
        println!(
            "wordlist: {} unique words, {} total{}",
            wordlist.unique,
            wordlist.total,
            if wordlist.truncated { " (capped)" } else { "" }
        );
        for entry in &wordlist.words {
            println!("  {:>10}  {}", entry.count, entry.word);
        }
    }
    eprintln!(
        "{} artifacts from {} strings ({} bytes scanned){}",
        summary.artifacts.len(),
        summary.strings_scanned,
        summary.bytes_scanned,
        if summary.truncated {
            "; artifact limit reached"
        } else {
            ""
        }
    );
    Ok(EXIT_OK)
}

fn render_histogram_text(histogram: &relift_core::triage::Histogram) -> String {
    let mut out = String::new();
    out.push_str("# histogram: per-kind totals\n");
    for total in &histogram.totals {
        out.push_str(&format!(
            "{} {} {}\n",
            total.kind, total.unique, total.occurrences
        ));
    }
    out.push_str("\n# top values by frequency (count kind value first_offset)\n");
    for artifact in &histogram.top {
        out.push_str(&format!(
            "{} {} {} 0x{:08x}\n",
            artifact.count, artifact.kind, artifact.value, artifact.offset
        ));
    }
    out
}

fn render_wordlist_text(wordlist: &relift_core::triage::Wordlist) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# wordlist: {} unique words, {} total occurrences{}\n",
        wordlist.unique,
        wordlist.total,
        if wordlist.truncated { " (capped)" } else { "" }
    ));
    for entry in &wordlist.words {
        out.push_str(&format!("{} {}\n", entry.count, entry.word));
    }
    out
}

fn cmd_hex(args: HexArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let offset = parse_bytes(&args.offset, "offset")?;
    let length = parse_bytes(&args.length, "length")?.min(src.len().saturating_sub(offset));
    if length > 16 * 1024 * 1024 {
        bail!("--length is capped at 16 MiB for hex dumps");
    }
    let bytes = src.read_vec(offset, length)?;
    if json {
        let ascii: String = bytes
            .iter()
            .map(|&byte| {
                if (0x20..=0x7E).contains(&byte) {
                    byte as char
                } else {
                    '.'
                }
            })
            .collect();
        print_json(&serde_json::json!({
            "source": args.source,
            "offset": offset,
            "length": bytes.len(),
            "hex": hex(&bytes),
            "ascii": ascii,
        }))?;
        return Ok(EXIT_OK);
    }
    for (row, chunk) in bytes.chunks(16).enumerate() {
        let at = offset + (row * 16) as u64;
        let mut line = format!("{at:08x}  ");
        for index in 0..16 {
            if let Some(byte) = chunk.get(index) {
                line.push_str(&format!("{byte:02x} "));
            } else {
                line.push_str("   ");
            }
            if index == 7 {
                line.push(' ');
            }
        }
        line.push_str(" |");
        for &byte in chunk {
            line.push(if (0x20..=0x7E).contains(&byte) {
                byte as char
            } else {
                '.'
            });
        }
        line.push('|');
        println!("{line}");
    }
    Ok(EXIT_OK)
}

fn read_known_content(path: &Path) -> anyhow::Result<Vec<u8>> {
    let file = File::open(path)
        .with_context(|| format!("could not open known-content file {}", path.display()))?;
    let mut content = Vec::new();
    file.take(relift_core::find::MAX_FIND_PATTERN_BYTES + 1)
        .read_to_end(&mut content)
        .with_context(|| format!("could not read known-content file {}", path.display()))?;
    if content.len() as u64 > relift_core::find::MAX_FIND_PATTERN_BYTES {
        bail!(
            "known-content file {} exceeds the {}-byte limit; select a smaller reference file or use a short distinctive fragment",
            path.display(),
            relift_core::find::MAX_FIND_PATTERN_BYTES
        );
    }
    if content.is_empty() {
        bail!("known-content file {} is empty", path.display());
    }
    Ok(content)
}

fn cmd_find(args: FindArgs, json: bool) -> anyhow::Result<u8> {
    if args.limit == 0 || args.limit > relift_core::find::MAX_FIND_MATCHES {
        bail!(
            "--limit must be between 1 and {}",
            relift_core::find::MAX_FIND_MATCHES
        );
    }
    if args.known_file.is_some() && !args.formats.is_empty() {
        bail!("use either a known reference file or --format, not both");
    }
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let (offset, length) = source_window(&*src, args.offset.as_deref(), args.length.as_deref())?;

    if !args.formats.is_empty() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let result = relift_core::find::find_formats(
            src.as_ref(),
            &args.formats,
            offset,
            Some(length),
            args.limit,
            cancelled,
        )?;
        if json {
            print_json(&serde_json::json!({
                "source": args.source,
                "formats": result.formats,
                "source_size": result.source_size,
                "offset": result.offset,
                "length": result.length,
                "bytes_scanned": result.bytes_scanned,
                "match_count": result.matches.len(),
                "matches": result.matches,
                "truncated": result.truncated,
                "warnings": result.warnings,
                "method": "validated-signature",
            }))?;
        } else {
            println!(
                "format search: {} validated match(es) in {} bytes from source offset {:#x}",
                result.matches.len(),
                result.bytes_scanned,
                result.offset
            );
            for found in &result.matches {
                println!(
                    "  {:#x}  {:<10} {:>10} bytes  {}",
                    found.offset, found.format, found.size, found.confidence
                );
            }
            if result.truncated {
                println!("more matches exist; narrow the window or reduce the format list");
            }
            for warning in &result.warnings {
                eprintln!("warning: {warning}");
            }
        }
        return Ok(EXIT_OK);
    }

    let Some(known_file) = args.known_file.as_deref() else {
        bail!("provide a known reference file or at least one --format name");
    };
    let pattern = read_known_content(known_file)?;
    let cancelled = AtomicBool::new(false);
    let result = relift_core::find::find_exact(
        src.as_ref(),
        &pattern,
        offset,
        Some(length),
        args.limit,
        &cancelled,
    )?;
    let known_sha256 = relift_core::hash::hash_bytes_with(HashAlgorithm::Sha256, &pattern);

    if json {
        print_json(&serde_json::json!({
            "source": args.source,
            "known_file": known_file,
            "known_size": pattern.len(),
            "known_sha256": known_sha256,
            "source_size": result.source_size,
            "offset": result.offset,
            "length": result.length,
            "pattern_length": result.pattern_length,
            "bytes_scanned": result.bytes_scanned,
            "match_count": result.matches.len(),
            "matches": result.matches,
            "truncated": result.truncated,
            "method": "exact-bytes",
        }))?;
    } else {
        println!(
            "known content: {} bytes, SHA-256 {}",
            pattern.len(),
            known_sha256
        );
        println!(
            "searched:      {} bytes from source offset {:#x}",
            result.bytes_scanned, result.offset
        );
        println!("exact matches: {}", result.matches.len());
        for at in &result.matches {
            println!("  {at:#x}");
        }
        if result.truncated {
            println!("more matches exist; increase --limit to list additional offsets");
        }
    }
    Ok(EXIT_OK)
}

fn cmd_photo_forensics(args: PhotoForensicsArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let offset = parse_bytes(&args.offset, "offset")?;
    if offset > src.len() {
        bail!(
            "offset {offset} is beyond the end of the source ({} bytes)",
            src.len()
        );
    }
    let length = args
        .length
        .as_deref()
        .map(|value| parse_bytes(value, "length"))
        .transpose()?;
    let options = photo_forensics::PhotoForensicsOptions {
        max_input_bytes: parse_bytes(&args.max_input, "max-input")?,
        ela_quality: args.ela_quality.clamp(1, 100),
        include_ela_map: args.ela_out.is_some(),
    };
    let mut report = photo_forensics::analyze_source(src.as_ref(), offset, length, &options)?;
    let mut ela_path = None;
    if let Some(path) = args.ela_out.as_deref() {
        let Some(encoded) = report.ela_map_png_base64.take() else {
            bail!("the ELA heatmap could not be generated for this image");
        };
        {
            use base64::Engine as _;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|error| anyhow::anyhow!("could not decode ELA heatmap: {error}"))?;
            let out = relift_core::safety::create_auxiliary_file(&src.identity(), path)?;
            let mut file = out.file;
            file.write_all(&bytes)?;
            file.flush()?;
            ela_path = Some(out.path.display().to_string());
        }
    }
    if json {
        print_json(&serde_json::json!({
            "source": args.source,
            "source_offset": offset,
            "report": report,
            "ela_map_path": ela_path,
        }))?;
        return Ok(EXIT_OK);
    }
    println!("format:         {}", report.format);
    println!(
        "size:           {} bytes (SHA-256 {})",
        report.input_size, report.sha256
    );
    if let (Some(width), Some(height)) = (report.width, report.height) {
        println!("dimensions:     {width}x{height}");
    }
    if let Some(jpeg) = &report.jpeg {
        if let Some(quality) = jpeg.estimated_quality {
            println!("jpeg quality:   ~{quality} (estimated)");
        }
        if jpeg.nonstandard_quantization {
            println!("quantization:   non-standard tables");
        }
        if let Some(benford) = &jpeg.benford {
            println!(
                "benford:        divergence {:.3} over {} coefficients",
                benford.divergence, benford.samples
            );
        }
    }
    if let Some(lsb) = &report.lsb {
        println!(
            "lsb chi-square: {:.2} (dof {}, p={:.4})",
            lsb.chi_square, lsb.degrees_of_freedom, lsb.p_value
        );
    }
    if let Some(thumb) = &report.exif_thumbnail {
        if thumb.present {
            match thumb.mean_abs_diff {
                Some(diff) => println!(
                    "exif thumbnail: {} bytes ({}x{}), mean diff {:.2} (suspicious: {})",
                    thumb.bytes,
                    thumb.width.unwrap_or(0),
                    thumb.height.unwrap_or(0),
                    diff,
                    thumb.suspicious.unwrap_or(false)
                ),
                None => println!("exif thumbnail: {} bytes (not comparable)", thumb.bytes),
            }
        }
    }
    if let Some(ela) = &report.ela {
        println!(
            "ela (q={}):     mean {:.2}, p99 {}, max {}",
            ela.quality, ela.mean_abs_diff, ela.p99_abs_diff, ela.max_abs_diff
        );
    }
    if report.trailing_data.length > 0 {
        let signature = report
            .trailing_data
            .recognized_signature
            .as_deref()
            .map(|name| format!(" (looks like {name})"))
            .unwrap_or_default();
        println!(
            "trailing data:  {} bytes at input offset {:#x}{signature}",
            report.trailing_data.length, report.trailing_data.offset
        );
    }
    if let Some(path) = &ela_path {
        println!("ela heatmap:    {path}");
    }
    for finding in &report.findings {
        println!(
            "finding [{}] {}: {}",
            finding.severity, finding.check, finding.detail
        );
    }
    for note in &report.notes {
        eprintln!("note: {note}");
    }
    Ok(EXIT_OK)
}

fn cmd_dedup(args: DedupArgs, json: bool) -> anyhow::Result<u8> {
    let options = dedup::DedupOptions {
        recursive: args.recursive,
        min_size: parse_bytes(&args.min_size, "min-size")?,
        max_files: args.max_files.max(1),
    };
    let report = dedup::scan_dedup(&args.paths, &options)?;
    let moved = match args.move_duplicates.as_deref() {
        Some(dir) => Some(dedup::move_duplicates(&report, dir)?),
        None => None,
    };
    if let Some(path) = args.manifest.as_deref() {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .with_context(|| {
                format!(
                    "could not create dedup manifest {} (the file must not already exist)",
                    path.display()
                )
            })?;
        let value = serde_json::json!({ "report": &report, "moved": &moved });
        serde_json::to_writer_pretty(&mut file, &value)?;
        file.write_all(b"\n")?;
        file.flush()?;
    }
    if json {
        print_json(&serde_json::json!({ "report": &report, "moved": &moved }))?;
        return Ok(EXIT_OK);
    }
    println!(
        "scanned {} file(s) ({} bytes); hashed {}",
        report.files_collected, report.bytes_collected, report.files_hashed
    );
    println!(
        "duplicate groups: {} ({} extra file(s), {} reclaimable)",
        report.duplicate_groups.len(),
        report.duplicate_files,
        human_bytes(report.reclaimable_bytes)
    );
    for group in &report.duplicate_groups {
        let short = &group.sha256[..group.sha256.len().min(16)];
        println!("  {short}  {} bytes x {}", group.size, group.files.len());
        for (index, file) in group.files.iter().enumerate() {
            println!("    {} {file}", if index == 0 { "keep" } else { "dup " });
        }
    }
    if report.truncated {
        eprintln!("warning: file collection stopped at --max-files; results are partial");
    }
    for note in &report.notes {
        eprintln!("warning: {note}");
    }
    if let Some(moved) = &moved {
        println!(
            "moved {} duplicate file(s) into {}",
            moved.moved_count, moved.duplicates_dir
        );
    }
    if let Some(path) = args.manifest.as_deref() {
        println!("manifest: {}", path.display());
    }
    Ok(EXIT_OK)
}

fn cmd_timeline(args: TimelineArgs, json: bool) -> anyhow::Result<u8> {
    let format = TimelineFormat::parse(&args.format).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown timeline format {:?}; use csv, jsonl, bodyfile, or mactime",
            args.format
        )
    })?;
    let options = TimelineOptions {
        include_undated: args.include_undated,
    };
    let (summary, rows) = build_timeline(&args.session, options)
        .with_context(|| format!("could not read session {}", args.session.display()))?;
    if json {
        print_json(&serde_json::json!({
            "summary": summary,
            "rows": rows,
        }))?;
        return Ok(EXIT_OK);
    }
    match &args.out {
        Some(path) => {
            // The output must not land on the evidence the session was scanned
            // from; resolve the recorded source (reopening images) and run the
            // same destination preflight as recovery before creating the file.
            let safety_source = relift_core::report::session_source_identity(&args.session)
                .with_context(|| {
                    format!(
                        "could not resolve the source of session {}",
                        args.session.display()
                    )
                })?;
            let out = relift_core::safety::create_auxiliary_file(&safety_source, path)?;
            let mut file = out.file;
            write_rows(&mut file, &rows, format)?;
            println!(
                "timeline:   {} rows from {} candidates ({})",
                summary.rows,
                summary.candidates,
                out.path.display()
            );
        }
        None => {
            let stdout = std::io::stdout();
            let mut lock = stdout.lock();
            write_rows(&mut lock, &rows, format)?;
            eprintln!(
                "{} timeline rows from {} candidates",
                summary.rows, summary.candidates
            );
        }
    }
    Ok(EXIT_OK)
}

#[derive(Serialize)]
struct FileHashes {
    path: String,
    size: u64,
    md5: Option<String>,
    sha1: Option<String>,
    sha256: Option<String>,
    known_good: Option<bool>,
}

fn cmd_exif(args: ExifArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let offset = parse_bytes(&args.offset, "offset")?;
    let length = parse_bytes(&args.length, "length")?;
    let metadata = exif::read(&*src, offset, length)?
        .ok_or_else(|| anyhow::anyhow!("no EXIF metadata found at offset {offset}"))?;
    let format = args
        .format
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| if json { "json" } else { "text" }.to_string());
    match format.as_str() {
        "json" => {
            print_json(&metadata)?;
            return Ok(EXIT_OK);
        }
        "gpx" => {
            let document = metadata.gps_gpx().ok_or_else(|| {
                anyhow::anyhow!(
                    "EXIF metadata at offset {offset} has no valid GPS latitude/longitude"
                )
            })?;
            print!("{document}");
            return Ok(EXIT_OK);
        }
        "geojson" => {
            let document = metadata.gps_geojson().ok_or_else(|| {
                anyhow::anyhow!(
                    "EXIF metadata at offset {offset} has no valid GPS latitude/longitude"
                )
            })?;
            println!("{document}");
            return Ok(EXIT_OK);
        }
        "text" => {}
        other => bail!("unknown EXIF format {other:?}; use text, json, gpx, or geojson"),
    }
    let field = |name: &str, value: Option<String>| {
        if let Some(value) = value {
            println!("{name:<18} {value}");
        }
    };
    println!("offset             {offset}");
    field("make", metadata.make.clone());
    field("model", metadata.model.clone());
    field(
        "orientation",
        metadata.orientation.map(|value| value.to_string()),
    );
    field("datetime", metadata.datetime.clone());
    field("datetime_original", metadata.datetime_original.clone());
    field(
        "pixels",
        match (metadata.pixel_width, metadata.pixel_height) {
            (Some(width), Some(height)) => Some(format!("{width} x {height}")),
            (Some(width), None) => Some(format!("{width} px wide")),
            (None, Some(height)) => Some(format!("{height} px high")),
            (None, None) => None,
        },
    );
    field(
        "gps",
        match (metadata.latitude, metadata.longitude) {
            (Some(latitude), Some(longitude)) => Some(format!("{latitude:.6}, {longitude:.6}")),
            _ => None,
        },
    );
    field(
        "altitude",
        metadata.altitude.map(|value| format!("{value:.1} m")),
    );
    Ok(EXIT_OK)
}

fn cmd_registry(args: RegistryArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let offset = parse_bytes(&args.offset, "offset")?;
    if offset > src.len() {
        bail!(
            "offset {offset} is beyond the end of the source ({} bytes)",
            src.len()
        );
    }
    let length = parse_bytes(&args.length, "length")?.min(src.len() - offset);
    let options = RegistryOptions {
        max_keys: args.max_keys,
        max_values: args.max_values,
        max_value_bytes: parse_bytes(&args.max_value_bytes, "max_value_bytes")?,
    };
    let hive = registry::parse(&*src, offset, length, options)?;
    if json {
        let mut value = serde_json::to_value(&hive)?;
        if let Some(object) = value.as_object_mut() {
            object.insert(
                "source".into(),
                serde_json::json!(args.source.display().to_string()),
            );
            object.insert("offset".into(), serde_json::json!(offset));
            object.insert("length".into(), serde_json::json!(length));
            object.insert("key_count".into(), serde_json::json!(hive.keys.len()));
            object.insert("value_count".into(), serde_json::json!(hive.value_count()));
        }
        print_json(&value)?;
        return Ok(EXIT_OK);
    }
    println!(
        "registry hive {}  version {}.{}  keys {}  values {}  checksum {}",
        if hive.hive_name.is_empty() {
            "<unnamed>"
        } else {
            hive.hive_name.as_str()
        },
        hive.major_version,
        hive.minor_version,
        hive.keys.len(),
        hive.value_count(),
        if hive.checksum_valid {
            "ok"
        } else {
            "MISMATCH"
        }
    );
    for key in &hive.keys {
        let timestamp = key.timestamp.as_deref().unwrap_or("<no timestamp>");
        println!("{}\t{timestamp}  values {}", key.path, key.values.len());
        for value in &key.values {
            let mut rendered = serde_json::to_string(&value.data).unwrap_or_default();
            if rendered.chars().count() > 96 {
                rendered = rendered.chars().take(93).collect::<String>() + "...";
            }
            if value.truncated {
                rendered.push_str(" [truncated]");
            }
            let name = if value.name.is_empty() {
                "(default)"
            } else {
                value.name.as_str()
            };
            println!(
                "  {}\t{} {} = {}",
                name, value.type_name, value.data_size, rendered
            );
        }
    }
    for warning in &hive.warnings {
        eprintln!("warning: {warning}");
    }
    Ok(EXIT_OK)
}

fn cmd_hash(args: HashArgs, json: bool) -> anyhow::Result<u8> {
    let mut algorithms = Vec::new();
    for item in args.algorithm.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let algorithm = HashAlgorithm::parse(item).ok_or_else(|| {
            anyhow::anyhow!("unknown hash algorithm {item:?}; use md5, sha1 or sha256")
        })?;
        if !algorithms.contains(&algorithm) {
            algorithms.push(algorithm);
        }
    }
    if algorithms.is_empty() {
        algorithms.push(HashAlgorithm::Sha256);
    }
    let mut hash_set = None;
    if let Some(path) = &args.nsrl {
        let (db, stats) = HashDb::load(path)
            .with_context(|| format!("could not load hash set {}", path.display()))?;
        if db.is_empty() {
            bail!("hash set {} contains no usable digests", path.display());
        }
        // NSRL exports carry SHA-1 and MD5; compute both so a match is possible.
        for algorithm in [HashAlgorithm::Sha1, HashAlgorithm::Md5] {
            if !algorithms.contains(&algorithm) {
                algorithms.push(algorithm);
            }
        }
        hash_set = Some((db, stats));
    }

    let mut files = Vec::new();
    collect_files(&args.paths, args.recursive, &mut files)?;
    if files.is_empty() {
        bail!("no files to hash");
    }

    let mut records = Vec::with_capacity(files.len());
    for path in files {
        let metadata = std::fs::metadata(&path)
            .with_context(|| format!("could not stat {}", path.display()))?;
        let mut record = FileHashes {
            path: path.display().to_string(),
            size: metadata.len(),
            md5: None,
            sha1: None,
            sha256: None,
            known_good: None,
        };
        for algorithm in &algorithms {
            let digest = hash_file_with(*algorithm, &path)
                .with_context(|| format!("could not hash {}", path.display()))?;
            let known = hash_set
                .as_ref()
                .map(|(db, _)| db.contains(&digest))
                .unwrap_or(false);
            match algorithm {
                HashAlgorithm::Md5 => record.md5 = Some(digest),
                HashAlgorithm::Sha1 => record.sha1 = Some(digest),
                HashAlgorithm::Sha256 => record.sha256 = Some(digest),
            }
            if known {
                record.known_good = Some(true);
            }
        }
        if hash_set.is_some() && record.known_good.is_none() {
            record.known_good = Some(false);
        }
        records.push(record);
    }

    if json {
        print_json(&serde_json::json!({
            "algorithms": algorithms.iter().map(|algorithm| algorithm.as_str()).collect::<Vec<_>>(),
            "hash_set": hash_set.as_ref().map(|(_, stats)| stats),
            "files": records,
        }))?;
        return Ok(EXIT_OK);
    }
    if let Some((_, stats)) = &hash_set {
        println!(
            "hash set:   {} digests ({:?}) from {} lines",
            stats.hashes, stats.format, stats.lines
        );
    }
    for record in &records {
        let mut parts = Vec::new();
        if let Some(value) = &record.md5 {
            parts.push(format!("md5={value}"));
        }
        if let Some(value) = &record.sha1 {
            parts.push(format!("sha1={value}"));
        }
        if let Some(value) = &record.sha256 {
            parts.push(format!("sha256={value}"));
        }
        let known = match record.known_good {
            Some(true) => "  [known good]",
            Some(false) => "  [not in hash set]",
            None => "",
        };
        println!("{}{}  {}", record.path, known, parts.join(" "));
    }
    Ok(EXIT_OK)
}

fn collect_files(paths: &[PathBuf], recursive: bool, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    for path in paths {
        let metadata = std::fs::symlink_metadata(path)
            .with_context(|| format!("could not stat {}", path.display()))?;
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            if !recursive {
                bail!(
                    "{} is a directory; pass --recursive to hash its files",
                    path.display()
                );
            }
            let entries = std::fs::read_dir(path)
                .with_context(|| format!("could not read directory {}", path.display()))?;
            let mut children = Vec::new();
            for entry in entries {
                let entry = entry.with_context(|| format!("could not read {}", path.display()))?;
                children.push(entry.path());
            }
            children.sort();
            collect_files(&children, recursive, out)?;
        } else if file_type.is_file() {
            out.push(path.clone());
        }
    }
    Ok(())
}

fn cmd_partitions(args: PartitionsArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;

    if args.repair_plan {
        let plan = relift_core::partitions::plan_partition_repair(src.as_ref())?;
        let bundle = match &args.out_dir {
            Some(dir) => Some(relift_core::partitions::export_partition_repair_bundle(
                src.as_ref(),
                &plan,
                dir,
            )?),
            None => None,
        };
        if json {
            match &bundle {
                Some(bundle) => print_json(bundle)?,
                None => print_json(&plan)?,
            }
            return Ok(EXIT_OK);
        }
        println!("source: {}", args.source.display());
        println!("bytes:  {}", human_bytes(plan.source_bytes));
        println!("scheme: {:?}", plan.scheme);
        println!("read-only: {} (no writes to the source)", plan.read_only);
        if !plan.warnings.is_empty() {
            println!();
            println!("warnings:");
            for w in &plan.warnings {
                println!("  - {w}");
            }
        }
        if plan.actions.is_empty() {
            println!();
            println!("no repair actions proposed; table appears consistent");
        } else {
            println!();
            println!("proposed repair actions ({}):", plan.actions.len());
            println!(
                "{:<34} {:<16} {:>14} {:>14} SHA-256",
                "ACTION", "SOURCE OFFSET", "TARGET OFFSET", "BYTES"
            );
            println!("{}", "-".repeat(100));
            for a in &plan.actions {
                let sha = a.proposed_sha256.as_deref().unwrap_or("-");
                println!(
                    "{:<34} {:<16} {:>14} {:>14} {}",
                    a.kind.as_str(),
                    a.source_offset.map_or_else(|| "-".to_string(), human_bytes),
                    human_bytes(a.target_offset),
                    human_bytes(a.bytes_len),
                    sha
                );
                println!("      {}", a.description);
            }
        }
        if let Some(bundle) = &bundle {
            println!();
            println!(
                "repair bundle exported: {} ({} patch files, manifest {})",
                bundle.output_directory.display(),
                bundle.patch_files.len(),
                bundle.manifest.display()
            );
            println!(
                "no bytes were written to the source; verify the manifest and apply patches only to a separate copy"
            );
        }
        return Ok(EXIT_OK);
    }

    let table = read_partition_table(src.as_ref())?;

    if json {
        print_json(&table)?;
        return Ok(EXIT_OK);
    }

    println!("source:     {}", args.source.display());
    println!("scheme:     {:?}", table.scheme);
    println!("partitions: {}", table.volumes.len());

    for warning in &table.warnings {
        println!("warning:    {warning}");
    }

    if table.volumes.is_empty() {
        println!("no partitions found");
        return Ok(EXIT_OK);
    }

    println!();
    println!(
        "{:<4} {:<12} {:>14} {:>14} {:<10} {:<20} FS",
        "NUM", "SCHEME", "OFFSET", "SIZE", "BOOT", "TYPE"
    );
    println!("{}", "-".repeat(100));

    for vol in &table.volumes {
        let boot = if vol.bootable { "*" } else { "" };
        let fs = vol
            .filesystem
            .as_ref()
            .map(|f| f.kind.as_str())
            .unwrap_or("-");
        println!(
            "{:<4} {:<12} {:>14} {:>14} {:<10} {:<20} {}",
            vol.index,
            format!("{:?}", vol.scheme).to_lowercase(),
            human_bytes(vol.offset),
            human_bytes(vol.length),
            boot,
            vol.type_hint,
            fs
        );
        if let Some(label) = &vol.label {
            println!("      label: {label}");
        }
        if args.probe {
            if let Some(fs) = &vol.filesystem {
                println!(
                    "      fs: {} (label: {})",
                    fs.kind.as_str(),
                    fs.label.as_deref().unwrap_or("-")
                );
                for (k, v) in &fs.details {
                    println!("        {k}: {v}");
                }
                for w in &fs.warnings {
                    println!("        warning: {w}");
                }
            }
        }
    }

    Ok(EXIT_OK)
}

fn cmd_partitions_scan(args: PartitionsScanArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;

    let max_bytes = args
        .max_bytes
        .as_deref()
        .map(|s| parse_bytes(s, "max-bytes"))
        .transpose()?;

    let mut progress = |done: u64, total: u64| {
        if !json {
            let percent = if total == 0 {
                100
            } else {
                ((done as u128 * 100) / total as u128) as u32
            };
            eprint!(
                "\rscan: {:>3}%  {} / {}",
                percent,
                human_bytes(done),
                human_bytes(total)
            );
            let _ = std::io::stderr().flush();
        }
    };

    let volumes = scan_lost_partitions(src.as_ref(), max_bytes, &mut progress)?;

    if !json {
        eprintln!();
    }

    let catalog_session = if let Some(session_dir) = &args.session {
        use relift_core::session::Session;
        let mut session = Session::create(session_dir, src.identity(), Default::default())?;
        session.header_mut().partition_table = Some(relift_core::partitions::PartitionTable {
            scheme: relift_core::partitions::PartitionScheme::None,
            volumes: volumes.clone(),
            warnings: vec![if args.deep {
                "Reconstructed from signature scan; each range was deep-scanned into a lost-NN sub-session".into()
            } else {
                "Reconstructed from signature scan; catalog only, no file recovery scan was run"
                    .into()
            }],
        });
        session.finish(relift_core::session::SessionStatus::Complete)?;
        Some(session_dir.display().to_string())
    } else {
        None
    };

    // --deep: scan every found range as a manual volume into its own
    // sub-session, exactly like `relift scan --offset/--length`. Read-only.
    let mut deep_sessions: Vec<serde_json::Value> = Vec::new();
    let mut deep_failed = false;
    if args.deep {
        let session_dir = args
            .session
            .as_ref()
            .expect("clap requires --session with --deep");
        let format_names =
            parse_format_selection(&args.carve_format).map_err(|e| anyhow::anyhow!("{e}"))?;
        for vol in &volumes {
            let sub_dir = session_dir.join(format!("lost-{:02}", vol.index));
            let mut request = ScanRequest::new(&sub_dir);
            request.manual_volume = Some(ManualVolume {
                offset: vol.offset,
                length: vol.length,
            });
            request.carve = args.carve;
            request.carve_formats = format_names.clone();
            let mut progress = |_p: ScanProgress| {};
            match run_scan(src.as_ref(), &request, &mut progress) {
                Ok(header) => {
                    let entry = serde_json::json!({
                        "volume": vol.index,
                        "offset": vol.offset,
                        "length": vol.length,
                        "filesystem": vol.filesystem.as_ref().map(|f| f.kind.as_str()),
                        "session": sub_dir.display().to_string(),
                        "candidates": header.summary.candidates,
                        "status": format!("{:?}", header.status).to_lowercase(),
                        "warnings": header.warnings,
                    });
                    if !json {
                        eprintln!(
                            "lost-{:02} ({} at {:#x}, {} bytes): {} candidate(s), status {:?}",
                            vol.index,
                            vol.filesystem
                                .as_ref()
                                .map(|f| f.kind.as_str())
                                .unwrap_or("unknown"),
                            vol.offset,
                            vol.length,
                            header.summary.candidates,
                            header.status
                        );
                    }
                    deep_sessions.push(entry);
                }
                Err(e) => {
                    deep_failed = true;
                    let entry = serde_json::json!({
                        "volume": vol.index,
                        "offset": vol.offset,
                        "length": vol.length,
                        "session": sub_dir.display().to_string(),
                        "error": format!("{e}"),
                    });
                    if !json {
                        eprintln!("lost-{:02}: scan failed: {e}", vol.index);
                    }
                    deep_sessions.push(entry);
                }
            }
        }
    }

    let deep_exit = if deep_failed { EXIT_PARTIAL } else { EXIT_OK };
    if json {
        if let Some(session) = catalog_session {
            print_json(&serde_json::json!({
                "session": session,
                "volumes": volumes,
                "deep_sessions": deep_sessions,
            }))?;
        } else {
            print_json(&serde_json::json!({
                "volumes": volumes,
                "deep_sessions": deep_sessions,
            }))?;
        }
        return Ok(deep_exit);
    }

    println!("source:       {}", args.source.display());
    println!("found:        {} potential partition(s)", volumes.len());

    if volumes.is_empty() {
        println!("no lost partitions found");
        if let Some(session) = catalog_session {
            println!("catalog:      {session}");
            println!("next:         relift session {session}");
        }
        return Ok(EXIT_OK);
    }

    println!();
    println!(
        "{:<4} {:>14} {:>14} {:<20} FS",
        "NUM", "OFFSET", "SIZE", "TYPE"
    );
    println!("{}", "-".repeat(80));

    for vol in &volumes {
        let fs = vol
            .filesystem
            .as_ref()
            .map(|f| f.kind.as_str())
            .unwrap_or("-");
        println!(
            "{:<4} {:>14} {:>14} {:<20} {}",
            vol.index,
            human_bytes(vol.offset),
            human_bytes(vol.length),
            vol.type_hint,
            fs
        );
        if let Some(label) = &vol.label {
            println!("      label: {label}");
        }
        if let Some(fs_info) = &vol.filesystem {
            for (k, v) in &fs_info.details {
                println!("        {k}: {v}");
            }
            for w in &fs_info.warnings {
                println!("        warning: {w}");
            }
        }
    }

    if let Some(session) = catalog_session {
        println!();
        println!("catalog:      {session}");
        if args.deep {
            println!("deep scans:   {session}/lost-NN (one sub-session per found partition)");
            println!("next:         relift list {session}/lost-NN   or   relift recover {session}/lost-NN --dest DIR");
        } else {
            println!(
                "next:         relift session {session}   (add --deep to scan each partition)"
            );
        }
    }

    Ok(deep_exit)
}

fn cmd_virtual_disk(args: VirtualDiskArgs, json: bool) -> anyhow::Result<u8> {
    let reader = open_virtual_disk(&args.source)
        .with_context(|| format!("could not open virtual disk {}", args.source.display()))?;

    let info = reader.info();

    if json {
        print_json(info)?;
        return Ok(EXIT_OK);
    }

    println!("source:        {}", args.source.display());
    println!("format:        {:?}", info.format);
    println!(
        "virtual size:  {} ({})",
        info.virtual_size,
        human_bytes(info.virtual_size)
    );
    println!(
        "physical size: {} ({})",
        info.physical_size,
        human_bytes(info.physical_size)
    );
    println!(
        "block size:    {} ({})",
        info.block_size,
        human_bytes(info.block_size)
    );
    println!("sector size:   {}", info.sector_size);
    println!(
        "sparse:        {}",
        if info.is_sparse { "yes" } else { "no" }
    );
    println!(
        "compressed:    {}",
        if info.is_compressed { "yes" } else { "no" }
    );
    println!(
        "encrypted:     {}",
        if info.is_encrypted { "yes" } else { "no" }
    );
    println!("description:   {}", info.description);

    if let Some(uuid) = &info.uuid {
        println!("uuid:          {uuid}");
    }
    if let Some(parent) = &info.parent {
        println!("parent:        {}", parent.display());
    }
    if !info.children.is_empty() {
        println!("children:      {}", info.children.len());
        for c in &info.children {
            println!("  - {}", c.display());
        }
    }

    if args.verbose {
        println!("description:   {}", info.description);
    }

    Ok(EXIT_OK)
}

fn cmd_forensic_image(args: ForensicImageArgs, json: bool) -> anyhow::Result<u8> {
    let reader = open_forensic_image(&args.source)
        .with_context(|| format!("could not open forensic image {}", args.source.display()))?;

    let info = reader.info();

    if json {
        print_json(info)?;
        return Ok(EXIT_OK);
    }

    println!("source:        {}", args.source.display());
    println!("format:        {:?}", info.format);
    println!(
        "virtual size:  {} ({})",
        info.virtual_size,
        human_bytes(info.virtual_size)
    );
    println!(
        "physical size: {} ({})",
        info.physical_size,
        human_bytes(info.physical_size)
    );
    println!("description:   {}", info.description);

    if args.verbose {
        println!("uuid:          {:?}", info.uuid);
    }

    Ok(EXIT_OK)
}

fn cmd_info(args: InfoArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let identity = src.identity();
    let mut info = serde_json::json!({
        "path": identity.path,
        "kind": identity.kind,
        "size": identity.size,
        "size_human": human_bytes(identity.size),
        "fingerprint": identity.fingerprint,
        "device_id": identity.device_id,
        "read_only": true,
        "sector_size": src.sector_size(),
    });
    if args.verbose {
        match read_partition_table(src.as_ref()) {
            Ok(table) => {
                if let Some(obj) = info.as_object_mut() {
                    obj.insert("partition_table".to_string(), serde_json::to_value(&table)?);
                }
            }
            Err(e) => {
                if let Some(obj) = info.as_object_mut() {
                    obj.insert(
                        "partition_warning".to_string(),
                        serde_json::to_value(e.to_string())?,
                    );
                }
            }
        }
    }
    if json {
        print_json(&info)?;
    } else {
        println!("source:        {}", identity.path);
        println!("kind:          {:?}", identity.kind);
        println!(
            "size:          {} ({})",
            identity.size,
            human_bytes(identity.size)
        );
        println!("sector size:   {}", src.sector_size());
        println!("fingerprint:   {}", identity.fingerprint);
        if let Some(d) = &identity.device_id {
            println!("device id:     {d}");
        }
        println!("read only:     true");
    }
    Ok(EXIT_OK)
}

fn cmd_mobile(args: MobileArgs, json: bool) -> anyhow::Result<u8> {
    let mut report = mobile_backup::scan(&args.source)
        .with_context(|| format!("could not scan mobile backup {}", args.source.display()))?;
    let mut truncated_total = None;
    if let Some(limit) = args.limit {
        let limit = limit.max(1);
        let total = report.candidates.len();
        if total > limit {
            truncated_total = Some(total);
            report.candidates.truncate(limit);
            report.warnings.push(format!(
                "candidate list truncated to {limit} of {total} entries by --limit; export covers only the listed entries"
            ));
        }
    }

    let export_summary = if let Some(dest) = &args.dest {
        Some(
            mobile_backup::export(&report, &args.source, dest, args.dry_run)
                .with_context(|| format!("could not export mobile backup to {}", dest.display()))?,
        )
    } else {
        None
    };

    if json {
        print_json(&serde_json::json!({
            "scan": report,
            "export": export_summary,
            "limit": args.limit,
            "truncated_total": truncated_total,
        }))?;
    } else {
        println!("source: {}", report.root);
        println!("candidates: {}", report.candidates.len());
        println!(
            "ios manifest: {} file rows ({} missing backing files; {} SQLite rows inspected)",
            report.manifest_entries, report.missing_backing_files, report.manifest_rows_scanned
        );
        println!("android trash files: {}", report.android_trashed_files);
        for warning in &report.warnings {
            eprintln!("warning: {warning}");
        }
        if !report.candidates.is_empty() {
            println!();
            for candidate in &report.candidates {
                let state = match (candidate.exists, candidate.deleted) {
                    (true, true) => "deleted",
                    (true, false) => "live",
                    (false, _) => "name-only",
                };
                let size = candidate
                    .size
                    .map(|size| format!("{} ({})", size, human_bytes(size)))
                    .unwrap_or_else(|| "-".into());
                let method = candidate.manifest_method.as_deref().unwrap_or("-");
                let trash = candidate
                    .trashed_at_unix_ms
                    .map(|timestamp| format!(" trashed_at_ms={timestamp}"))
                    .unwrap_or_default();
                println!(
                    "[{}] {:<9} {:>20}  {:<16} {}{}",
                    candidate.platform.as_str(),
                    state,
                    size,
                    method,
                    candidate.original_path,
                    trash
                );
            }
        }
        match &export_summary {
            Some(summary) => {
                println!();
                println!("export destination: {}", summary.destination);
                println!(
                    "export {}: considered={} exported={} bytes={} skipped_missing={} skipped_existing={} failed={}",
                    if summary.dry_run { "dry-run" } else { "summary" },
                    summary.considered,
                    summary.exported,
                    summary.bytes_written,
                    summary.skipped_missing,
                    summary.skipped_existing,
                    summary.failed
                );
                if !summary.dry_run {
                    for record in &summary.records {
                        if record.status == "failed" {
                            eprintln!(
                                "error: {}: {}",
                                record.original_path,
                                record.error.as_deref().unwrap_or("unknown error")
                            );
                        }
                    }
                }
            }
            None => {
                println!();
                println!("no --dest supplied; pass --dest DIR to export existing backing files");
            }
        }
    }

    let failed = export_summary
        .as_ref()
        .map(|summary| summary.failed)
        .unwrap_or(0);
    Ok(if failed > 0 { EXIT_PARTIAL } else { EXIT_OK })
}

fn cmd_health(args: HealthArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let identity = src.identity();

    let health = read_device_health(Path::new(&identity.path), args.consent);

    let mut hints: Vec<RecoverabilityHint> = Vec::new();
    if let Some(session_dir) = &args.session {
        let _header = relift_core::session::load_header(session_dir)
            .with_context(|| format!("could not read session {}", session_dir.display()))?;
        let candidates = relift_core::session::load_candidates(session_dir)?;
        for cand in &candidates {
            let hint = hint_for_candidate(
                cand.id,
                cand.confidence.likelihood,
                cand.confidence.assessment,
                cand.entropy.unwrap_or(0.0).clamp(0.0, 8.0) / 8.0,
                &health,
            );
            hints.push(hint);
        }
        hints.sort_by(|a, b| {
            let rank = |p: RecoveryPriority| match p {
                RecoveryPriority::High => 3u8,
                RecoveryPriority::Standard => 2,
                RecoveryPriority::Low => 1,
            };
            rank(b.priority).cmp(&rank(a.priority))
        });
    }

    let payload = serde_json::json!({
        "source": identity.path,
        "kind": identity.kind,
        "size": identity.size,
        "health": health,
        "hints": hints,
        "hint_count": hints.len(),
    });

    if json {
        print_json(&payload)?;
    } else {
        println!("source: {}", identity.path);
        println!("kind:   {:?}", identity.kind);
        println!("size:   {} ({})", identity.size, human_bytes(identity.size));
        println!("health source: {:?}", health.source);
        if let Some(m) = &health.model {
            println!("model:    {m}");
        }
        if let Some(s) = &health.serial {
            println!("serial:   {s}");
        }
        match health.overall_health {
            Some(h) => println!("overall:  {:?}", h),
            None => println!("overall:  not reported"),
        }
        if let Some(solid) = health.is_solid_state {
            println!(
                "media:    {}",
                if solid { "solid-state" } else { "rotational" }
            );
        }
        if let Some(trim) = &health.trim {
            println!("trim:     {}", trim.summary);
        }
        if let Some(t) = health.temperature_celsius {
            println!("temp:     {t} °C");
        }
        if let Some(h) = health.power_on_hours {
            println!("power on: {h} hours");
        }
        if let Some(r) = health.reallocated_sectors {
            println!("reallocated sectors: {r}");
        }
        if let Some(p) = health.pending_sectors {
            println!("pending sectors: {p}");
        }
        println!();
        println!("health summary: {}", health.summary);
        if hints.is_empty() {
            println!("no session supplied; pass --session DIR for per-file recoverability hints");
        } else {
            println!();
            println!("per-file recoverability hints ({}):", hints.len());
            for h in &hints {
                println!(
                    "  id={:>5} priority={:?} best_case={:?} zeroed={:.0}%  {}",
                    h.candidate_id,
                    h.priority,
                    h.best_case,
                    h.zeroed_fraction * 100.0,
                    h.summary
                );
            }
        }
    }
    Ok(EXIT_OK)
}

fn cmd_verify(args: VerifyArgs, json: bool) -> anyhow::Result<u8> {
    let header = relift_core::session::load_header(&args.session)
        .with_context(|| format!("could not read session {}", args.session.display()))?;
    let recovered_path = args.session.join(relift_core::session::RECOVERED_FILE);
    let mut checked = 0u64;
    let mut ok = 0u64;
    let mut failed = 0u64;
    let mut missing = 0u64;
    let mut partial = 0u64;
    let mut failures: Vec<String> = Vec::new();
    let mut all_zero_files: Vec<String> = Vec::new();
    if recovered_path.exists() {
        let file = std::fs::File::open(&recovered_path)?;
        let reader = BufReader::new(file);
        for (line_number, line) in reader.lines().enumerate() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let record: serde_json::Value = match serde_json::from_str(&line) {
                Ok(value) => value,
                Err(error) => {
                    failed += 1;
                    failures.push(format!(
                        "line {}: invalid recovery record: {error}",
                        line_number + 1
                    ));
                    continue;
                }
            };
            let status = record.get("status").and_then(|v| v.as_str()).unwrap_or("");
            match status {
                "recovered" => {}
                "partial" => partial += 1,
                "failed" | "skipped" | "planned" => continue,
                _ => {
                    failed += 1;
                    failures.push(format!(
                        "line {}: unknown recovery status {status:?}",
                        line_number + 1
                    ));
                    continue;
                }
            }
            checked += 1;
            let output = record.get("output_path").and_then(|v| v.as_str());
            let stored_hash = record.get("sha256").and_then(|v| v.as_str());
            let (Some(output), Some(stored_hash)) = (output, stored_hash) else {
                missing += 1;
                failures.push(format!(
                    "line {}: output path or SHA-256 is missing",
                    line_number + 1
                ));
                continue;
            };
            let Some(destination) = header.destination.as_deref() else {
                missing += 1;
                failures.push(format!(
                    "line {}: session has no recorded destination",
                    line_number + 1
                ));
                continue;
            };
            let path = match confined_output_path(Path::new(destination), Path::new(output)) {
                Ok(path) => path,
                Err(error) => {
                    failed += 1;
                    failures.push(format!("line {}: {error}", line_number + 1));
                    continue;
                }
            };
            let actual = match relift_core::hash::hash_file(&path) {
                Ok(h) => h,
                Err(error) => {
                    failed += 1;
                    failures.push(format!("{}: {error}", path.display()));
                    continue;
                }
            };
            if relift_core::hash::digest_eq(&actual, stored_hash) {
                ok += 1;
                if args.all_zero_check {
                    let expected_size = record
                        .get("expected_size")
                        .and_then(|value| value.as_u64())
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "line {}: expected_size is required for --all-zero-check",
                                line_number + 1
                            )
                        })?;
                    let expected = relift_core::hash::sha256_of_zeroes(expected_size);
                    if actual == expected {
                        let display = path.display().to_string();
                        if !json {
                            println!("  [ALL ZERO] {display}");
                        }
                        all_zero_files.push(display);
                    }
                }
            } else {
                failed += 1;
                failures.push(format!("{}: SHA-256 mismatch", path.display()));
            }
        }
    }
    let result = serde_json::json!({
        "session": args.session,
        "checked": checked,
        "ok": ok,
        "failed": failed,
        "missing": missing,
        "partial": partial,
        "failures": failures,
        "all_zero_files": all_zero_files,
        "all_verified": failed == 0 && missing == 0 && partial == 0 && checked > 0,
    });
    if json {
        print_json(&result)?;
    } else {
        println!("session:       {}", args.session.display());
        println!("checked:       {checked}");
        println!("verified:      {ok}");
        println!("failed:        {failed}");
        println!("missing:       {missing}");
        println!("partial:       {partial}");
        for failure in &failures {
            println!("  {failure}");
        }
        if failed == 0 && missing == 0 && partial == 0 && checked > 0 {
            println!("status:        all recovered files verified");
        } else if partial > 0 && failed == 0 && missing == 0 {
            println!("status:        hashes verified, but recovery contains partial files");
        } else if checked == 0 {
            println!("status:        no recovered files found in session");
        } else {
            println!("status:        verification had failures");
        }
    }
    Ok(
        if failed == 0 && missing == 0 && partial == 0 && checked > 0 {
            EXIT_OK
        } else {
            EXIT_PARTIAL
        },
    )
}

fn cmd_session(args: SessionArgs, json: bool) -> anyhow::Result<u8> {
    let header = relift_core::session::load_header(&args.session)
        .with_context(|| format!("could not read session {}", args.session.display()))?;
    let mut info = serde_json::json!({
        "session_id": header.session_id,
        "tool": header.tool,
        "tool_version": header.tool_version,
        "schema": header.schema,
        "created": header.created,
        "finished": header.finished,
        "status": format!("{:?}", header.status),
        "source": header.source,
        "options": header.options,
        "summary": header.summary,
        "partition_table": header.partition_table,
        "filesystems": header.filesystems,
        "destination": header.destination,
        "recovery": header.recovery,
        "warnings": header.warnings,
        "error": header.error,
    });
    let full_candidates = if args.full {
        Some(
            relift_core::session::load_candidates(&args.session).with_context(|| {
                format!("could not load candidates from {}", args.session.display())
            })?,
        )
    } else {
        None
    };
    if let Some(candidates) = &full_candidates {
        info["candidates"] = serde_json::to_value(candidates)?;
    }
    if json {
        print_json(&info)?;
    } else {
        println!("session id:    {}", header.session_id);
        println!("tool:          {} {}", header.tool, header.tool_version);
        println!("created:       {}", header.created);
        println!("status:        {:?}", header.status);
        println!(
            "source:        {} ({:?})",
            header.source.path, header.source.kind
        );
        println!(
            "size:          {} ({})",
            header.source.size,
            human_bytes(header.source.size)
        );
        println!("candidates:    {}", header.summary.candidates);
        println!("deleted:       {}", header.summary.deleted);
        println!("with content:  {}", header.summary.with_content);
        if let Some(candidates) = &full_candidates {
            println!("\ncandidates: {}", candidates.len());
            println!("id  confidence  format      name                                       path");
            for candidate in candidates {
                println!(
                    "{:<3} {:<10} {:<10} {:<42} {}",
                    candidate.id,
                    candidate.confidence.label.as_str(),
                    candidate.format,
                    candidate.name,
                    candidate.path
                );
            }
        }
        if let Some(d) = &header.destination {
            println!("destination:   {d}");
        }
        if let Some(r) = &header.recovery {
            println!(
                "recovered:     {} succeeded, {} failed, {} partial",
                r.succeeded, r.failed, r.partial
            );
        }
        for w in &header.warnings {
            println!("warning: {w}");
        }
        if let Some(e) = &header.error {
            println!("error: {e}");
        }
    }
    Ok(EXIT_OK)
}

enum UnlockInput {
    Passphrase(String),
    Keyfile(Vec<u8>),
    RecoveryKey(String),
    Bek(Vec<u8>),
}

fn load_unlock_credential_fields(
    unlock: Option<UnlockKind>,
    unlock_cred: Option<&str>,
    unlock_cred_file: Option<&PathBuf>,
    unlock_cred_type: Option<UnlockCredType>,
) -> anyhow::Result<UnlockInput> {
    const MAX_CREDENTIAL_BYTES: u64 = 1024 * 1024;
    let is_bitlocker = matches!(unlock, Some(UnlockKind::BitLocker));
    let is_veracrypt = matches!(unlock, Some(UnlockKind::Veracrypt));
    let wants_keyfile = matches!(unlock_cred_type, Some(UnlockCredType::Keyfile));
    let wants_recovery_key = matches!(unlock_cred_type, Some(UnlockCredType::RecoveryKey));
    let wants_bek = matches!(unlock_cred_type, Some(UnlockCredType::Bek));

    if is_bitlocker && wants_keyfile {
        bail!(
            "BitLocker does not use --unlock-cred-type keyfile; use recovery-key, password, or bek"
        );
    }
    if is_veracrypt && wants_keyfile {
        bail!("VeraCrypt does not use --unlock-cred-type keyfile; use --unlock-cred <password>");
    }
    if !is_bitlocker && (wants_recovery_key || wants_bek) {
        bail!(
            "--unlock-cred-type recovery-key/bek is for BitLocker; LUKS and VeraCrypt accept a passphrase"
        );
    }
    if wants_keyfile && unlock_cred.is_some() {
        bail!(
            "--unlock-cred-type keyfile requires --unlock-cred-file <path>; --unlock-cred is for a passphrase"
        );
    }
    if let Some(file) = unlock_cred_file {
        ensure_raw_device_consent(file)?;
        let handle = File::open(file)
            .with_context(|| format!("could not read credential file {}", file.display()))?;
        let metadata = handle
            .metadata()
            .with_context(|| format!("could not stat credential file {}", file.display()))?;
        if metadata.len() > MAX_CREDENTIAL_BYTES {
            bail!(
                "credential file {} is larger than {} bytes",
                file.display(),
                MAX_CREDENTIAL_BYTES
            );
        }
        let mut bytes = Vec::new();
        handle
            .take(MAX_CREDENTIAL_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)
            .with_context(|| format!("could not read credential file {}", file.display()))?;
        if bytes.len() as u64 > MAX_CREDENTIAL_BYTES {
            bail!(
                "credential file {} is larger than {} bytes",
                file.display(),
                MAX_CREDENTIAL_BYTES
            );
        }
        if wants_bek {
            if bytes.len() != 32 {
                bail!(
                    "BitLocker .BEK keyfile must be exactly 32 bytes, got {}",
                    bytes.len()
                );
            }
            return Ok(UnlockInput::Bek(bytes));
        }
        if wants_keyfile {
            if bytes.is_empty() {
                bail!("keyfile {} is empty", file.display());
            }
            return Ok(UnlockInput::Keyfile(bytes));
        }
        let text = String::from_utf8(bytes).map_err(|_| {
            anyhow::anyhow!(
                "passphrase file {} is not valid UTF-8; use --unlock-cred-type keyfile for binary keyfiles",
                file.display()
            )
        })?;
        return Ok(UnlockInput::Passphrase(
            text.trim_end_matches(['\r', '\n']).to_string(),
        ));
    }
    if let Some(passphrase) = unlock_cred {
        if passphrase.is_empty() {
            bail!("credential is empty; pass a non-empty --unlock-cred or use a credential file");
        }
        if wants_recovery_key
            || (is_bitlocker
                && matches!(unlock_cred_type, None | Some(UnlockCredType::RecoveryKey)))
        {
            return Ok(UnlockInput::RecoveryKey(passphrase.to_string()));
        }
        return Ok(UnlockInput::Passphrase(passphrase.to_string()));
    }
    if is_bitlocker {
        bail!("BitLocker unlock requires --unlock-cred <recovery-key|password> or --unlock-cred-file <bek-file>");
    }
    if is_veracrypt {
        bail!("VeraCrypt unlock requires --unlock-cred <password>");
    }
    bail!("LUKS unlock requires --unlock-cred <passphrase> or --unlock-cred-file <file>")
}

fn credentials_for_unlock(
    kind: UnlockKind,
    credential: &UnlockInput,
) -> relift_core::encryption::Credentials {
    use relift_core::encryption::Credentials;
    match credential {
        UnlockInput::Passphrase(passphrase) => match kind {
            UnlockKind::BitLocker => Credentials::BitLockerPassword(passphrase.clone()),
            UnlockKind::Veracrypt => Credentials::VeracryptPassword(passphrase.as_bytes().to_vec()),
            UnlockKind::ApfsFv => Credentials::ApfsPassword(passphrase.clone()),
            UnlockKind::Luks1 | UnlockKind::Luks2 => {
                Credentials::LuksPassphrase(passphrase.clone())
            }
        },
        UnlockInput::Keyfile(bytes) => Credentials::LuksKeyfile(bytes.clone()),
        UnlockInput::RecoveryKey(recovery_key) => {
            Credentials::BitLockerRecoveryKey(recovery_key.clone())
        }
        UnlockInput::Bek(bytes) => Credentials::BitLockerBek(bytes.clone()),
    }
}

fn load_unlock_credential(args: &UnlockArgs) -> anyhow::Result<UnlockInput> {
    load_unlock_credential_fields(
        Some(args.unlock),
        args.unlock_cred.as_deref(),
        args.unlock_cred_file.as_ref(),
        args.unlock_cred_type,
    )
}

fn cmd_unlock(args: UnlockArgs, json: bool) -> anyhow::Result<u8> {
    let kind = args.unlock;
    let offset = match args.offset.as_deref() {
        Some(value) => parse_bytes(value, "offset")?,
        None => 0,
    };
    let credential = load_unlock_credential(&args)?;
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let source_identity = src.identity();
    let encryption_kind: relift_core::encryption::EncryptionKind = kind.into();

    let credentials = credentials_for_unlock(kind, &credential);

    let unlocked =
        relift_core::encryption::unlock_at(encryption_kind, src.as_ref(), offset, &credentials)
            .map_err(|error| {
                anyhow::anyhow!("failed to unlock {}: {error}", args.source.display())
            })?;

    let mut output = None;
    if let Some(out_path) = &args.out {
        use sha2::{Digest, Sha256};
        let created = relift_core::safety::create_auxiliary_file(&source_identity, out_path)
            .with_context(|| {
                format!(
                    "refusing to write decrypted image to {} (use a new path on a separate storage volume)",
                    out_path.display()
                )
            })?;
        let mut file = created.file;
        let plaintext = relift_core::encryption::DecryptedSource::new(src, &unlocked)?;
        let total = plaintext.len();
        let mut at = 0u64;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 4 * 1024 * 1024];
        let write_result: anyhow::Result<()> = (|| {
            while at < total {
                let want = ((total - at) as usize).min(buffer.len());
                let read = plaintext
                    .read_at(at, &mut buffer[..want])
                    .with_context(|| {
                        format!("could not read decrypted payload at offset {at:#x}")
                    })?;
                if read == 0 {
                    bail!("unexpected end of decrypted payload at offset {at:#x}");
                }
                file.write_all(&buffer[..read]).with_context(|| {
                    format!("could not write decrypted image at offset {at:#x}")
                })?;
                hasher.update(&buffer[..read]);
                at += read as u64;
            }
            file.sync_all().context("could not sync decrypted image")?;
            Ok(())
        })();
        if let Err(error) = write_result {
            let _ = std::fs::remove_file(&created.path);
            return Err(error);
        }
        let digest = hasher.finalize();
        output = Some(serde_json::json!({
            "path": created.path,
            "bytes_written": at,
            "sha256": hex(&digest),
        }));
    }

    let response = match unlocked.kind {
        relift_core::encryption::EncryptionKind::BitLocker => {
            serde_json::json!({
                "kind": unlocked.kind.to_string(),
                "method": unlocked.method,
                "encryption_method": format_args!("0x{:04x}", unlocked.bitlocker.as_ref().map(|r| r.encryption_method).unwrap_or(0)),
                "volume_size": unlocked.bitlocker.as_ref().map(|r| r.volume_size).unwrap_or(0),
                "volume_header_offset": unlocked.bitlocker.as_ref().map(|r| r.volume_header_offset).unwrap_or(0),
                "credential_valid": true,
                "output": output,
            })
        }
        relift_core::encryption::EncryptionKind::Veracrypt => {
            let info = unlocked
                .veracrypt
                .clone()
                .ok_or_else(|| anyhow::anyhow!("unlock did not return VeraCrypt metadata"))?;
            serde_json::json!({
                "kind": unlocked.kind.to_string(),
                "method": unlocked.method,
                "layout": info.layout_type,
                "cascade": info.cascade,
                "prf": info.prf,
                "sector_size": info.sector_size,
                "data_offset": info.data_offset,
                "data_size": info.data_size,
                "volume_offset": info.volume_offset,
                "credential_valid": true,
                "output": output,
            })
        }
        _ => {
            let info = unlocked
                .luks
                .clone()
                .ok_or_else(|| anyhow::anyhow!("unlock did not return LUKS metadata"))?;
            serde_json::json!({
                "kind": unlocked.kind.to_string(),
                "version": info.version,
                "method": unlocked.method,
                "cipher": info.cipher,
                "key_bits": info.key_bits,
                "data_offset": info.data_offset,
                "data_size": info.data_size,
                "sector_size": info.sector_size,
                "iv_tweak": info.iv_tweak,
                "volume_offset": info.volume_offset,
                "keyslot": info.keyslot,
                "kdf": info.kdf,
                "credential_valid": true,
                "output": output,
            })
        }
    };
    if json {
        print_json(&response)?;
    } else {
        match unlocked.kind {
            relift_core::encryption::EncryptionKind::BitLocker => {
                let bl = unlocked.bitlocker.as_ref().unwrap();
                println!("Unlocked BitLocker volume ({}):", unlocked.method);
                println!("  encryption method: 0x{:04x}", bl.encryption_method);
                println!("  volume size: {} bytes", bl.volume_size);
                println!("  volume header offset: 0x{:x}", bl.volume_header_offset);
                if !response["output"].is_null() {
                    let out = &response["output"];
                    println!(
                        "  written:     {} ({} bytes, sha256 {})",
                        out["path"].as_str().unwrap_or(""),
                        out["bytes_written"].as_u64().unwrap_or(0),
                        out["sha256"].as_str().unwrap_or("")
                    );
                }
            }
            _ => {
                match unlocked.kind {
                    relift_core::encryption::EncryptionKind::Veracrypt => {
                        let info = unlocked.veracrypt.as_ref().unwrap();
                        println!(
                            "Unlocked VeraCrypt {} volume ({}):",
                            info.layout_type, unlocked.method
                        );
                        println!("  cascade:     {}", info.cascade);
                        println!("  PRF:         {}", info.prf);
                        println!("  sector size: {} bytes", info.sector_size);
                        println!("  data offset: {} bytes", info.data_offset);
                        println!("  data size:   {} bytes", info.data_size);
                    }
                    _ => {
                        let info = unlocked.luks.as_ref().unwrap();
                        println!(
                            "Unlocked LUKS{} volume ({}):",
                            info.version, unlocked.method
                        );
                        println!("  cipher:      {}", info.cipher);
                        println!("  key size:    {} bits", info.key_bits);
                        println!("  key slot:    {}", info.keyslot);
                        println!("  KDF:         {}", info.kdf);
                        println!("  data offset: {} bytes", info.data_offset);
                        println!("  data size:   {} bytes", info.data_size);
                    }
                }
                if !response["output"].is_null() {
                    let out = &response["output"];
                    println!(
                        "  written:     {} ({} bytes, sha256 {})",
                        out["path"].as_str().unwrap_or(""),
                        out["bytes_written"].as_u64().unwrap_or(0),
                        out["sha256"].as_str().unwrap_or("")
                    );
                }
            }
        }
    }
    Ok(EXIT_OK)
}

/// Mount a recovery session as a read-only FUSE filesystem.
///
/// On non-Unix platforms, this returns a clear error.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn cmd_mount(_args: MountArgs) -> anyhow::Result<u8> {
    anyhow::bail!("FUSE mount is only supported on Linux and macOS (requires fuse/libfuse or macFUSE/osxfuse)");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn cmd_mount(args: MountArgs) -> anyhow::Result<u8> {
    use fuser::{Config, MountOption};
    use relift_core::fuse_mount::open_session;

    // `open_session` can reopen the source recorded in the session header, so
    // consent must be checked before that helper performs its own open.
    let session_header = load_header(&args.session)
        .with_context(|| format!("could not read session {}", args.session.display()))?;
    let mount_source = args
        .source
        .as_deref()
        .unwrap_or_else(|| Path::new(&session_header.source.path));
    ensure_raw_device_consent(mount_source)?;

    let fs = open_session(&args.session, args.source.as_deref())?;
    let fs = ReliftFuseFs::new(fs);

    let mut config = Config::default();
    config.mount_options = vec![MountOption::RO];

    // Mount the filesystem using fuser. This blocks until the filesystem is
    // unmounted.
    fuser::mount(fs, &args.mountpoint, &config)
        .map_err(|e| anyhow::anyhow!("failed to mount FUSE filesystem: {e}"))?;

    Ok(EXIT_OK)
}

/// FUSE filesystem adapter wrapping our read-only session filesystem.
///
/// Uses inode-based lookups: root is inode 1, and every directory/file in the
/// tree has a unique inode assigned by `FuseFilesystem`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
struct ReliftFuseFs {
    fs: Arc<relift_core::fuse_mount::FuseFilesystem>,
    /// Open file handles: fh -> inode.
    open_files: std::sync::Mutex<std::collections::HashMap<u64, u64>>,
    next_fh: std::sync::atomic::AtomicU64,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl ReliftFuseFs {
    fn new(fs: Arc<relift_core::fuse_mount::FuseFilesystem>) -> Self {
        Self {
            fs,
            open_files: std::sync::Mutex::new(std::collections::HashMap::new()),
            next_fh: std::sync::atomic::AtomicU64::new(1),
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl fuser::Filesystem for ReliftFuseFs {
    fn init(
        &mut self,
        _req: &fuser::Request,
        _config: &mut fuser::KernelConfig,
    ) -> std::io::Result<()> {
        Ok(())
    }

    fn statfs(&self, _req: &fuser::Request, _ino: fuser::INodeNo, reply: fuser::ReplyStatfs) {
        reply.statfs(0, 0, 0, self.fs.nodes.len() as u64, 0, 4096, 255, 4096);
    }

    fn lookup(
        &self,
        _req: &fuser::Request,
        parent: fuser::INodeNo,
        name: &std::ffi::OsStr,
        reply: fuser::ReplyEntry,
    ) {
        let name = name.to_string_lossy();

        let entry = match self.fs.nodes.get(&parent.0) {
            Some(relift_core::fuse_mount::Node::Dir { children, .. }) => {
                children.iter().find_map(|&child_inode| {
                    self.fs.nodes.get(&child_inode).and_then(|child| {
                        let child_name = match child {
                            relift_core::fuse_mount::Node::Dir { name, .. }
                            | relift_core::fuse_mount::Node::File { name, .. } => name.clone(),
                        };
                        if child_name == name {
                            Some((child_inode, child))
                        } else {
                            None
                        }
                    })
                })
            }
            _ => None,
        };

        match entry {
            Some((ino, relift_core::fuse_mount::Node::File { size, .. })) => {
                let attr = file_attr(
                    fuser::INodeNo(ino),
                    *size,
                    fuser::FileType::RegularFile,
                    0o444,
                    1,
                );
                reply.entry(
                    &std::time::Duration::from_secs(1),
                    &attr,
                    fuser::Generation(0),
                );
            }
            Some((ino, relift_core::fuse_mount::Node::Dir { .. })) => {
                let attr = file_attr(fuser::INodeNo(ino), 0, fuser::FileType::Directory, 0o555, 2);
                reply.entry(
                    &std::time::Duration::from_secs(1),
                    &attr,
                    fuser::Generation(0),
                );
            }
            None => reply.error(fuser::Errno::ENOENT),
        }
    }

    fn getattr(
        &self,
        _req: &fuser::Request,
        ino: fuser::INodeNo,
        _fh: Option<fuser::FileHandle>,
        reply: fuser::ReplyAttr,
    ) {
        match self.fs.nodes.get(&ino.0) {
            Some(relift_core::fuse_mount::Node::File { size, .. }) => {
                let attr = file_attr(ino, *size, fuser::FileType::RegularFile, 0o444, 1);
                reply.attr(&std::time::Duration::from_secs(1), &attr);
            }
            Some(relift_core::fuse_mount::Node::Dir { .. }) => {
                let attr = file_attr(ino, 0, fuser::FileType::Directory, 0o555, 2);
                reply.attr(&std::time::Duration::from_secs(1), &attr);
            }
            None => reply.error(fuser::Errno::ENOENT),
        }
    }

    fn readdir(
        &self,
        _req: &fuser::Request,
        ino: fuser::INodeNo,
        _fh: fuser::FileHandle,
        offset: u64,
        mut reply: fuser::ReplyDirectory,
    ) {
        let _ = reply.add(ino, 0, fuser::FileType::Directory, ".");
        let _ = reply.add(fuser::INodeNo(1), 1, fuser::FileType::Directory, "..");

        let entries = self.fs.read_dir(ino.0);
        let start = offset as usize;
        for (i, (name, child_ino)) in entries.into_iter().enumerate().skip(start) {
            let kind = match self.fs.nodes.get(&child_ino) {
                Some(relift_core::fuse_mount::Node::Dir { .. }) => fuser::FileType::Directory,
                Some(relift_core::fuse_mount::Node::File { .. }) => fuser::FileType::RegularFile,
                None => fuser::FileType::RegularFile,
            };
            if !reply.add(fuser::INodeNo(child_ino), (i + 1) as u64, kind, &name) {
                break;
            }
        }
        reply.ok();
    }

    fn open(
        &self,
        _req: &fuser::Request,
        ino: fuser::INodeNo,
        _flags: fuser::OpenFlags,
        _kill_suid_gid: bool,
        reply: fuser::ReplyOpen,
    ) {
        if matches!(
            self.fs.nodes.get(&ino.0),
            Some(relift_core::fuse_mount::Node::File { .. })
        ) {
            let fh = self
                .next_fh
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.open_files.lock().unwrap().insert(fh, ino.0);
            reply.opened(fuser::FileHandle(fh), fuser::FopenFlags::empty());
        } else {
            reply.error(fuser::Errno::EISDIR);
        }
    }

    fn read(
        &self,
        _req: &fuser::Request,
        _ino: fuser::INodeNo,
        fh: fuser::FileHandle,
        offset: u64,
        size: u32,
        _flags: fuser::OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: fuser::ReplyData,
    ) {
        let ino = match self.open_files.lock().unwrap().get(&fh.0) {
            Some(&ino) => ino,
            None => {
                reply.error(fuser::Errno::ENXIO);
                return;
            }
        };

        let node = match self.fs.nodes.get(&ino) {
            Some(relift_core::fuse_mount::Node::File { .. }) => self.fs.nodes.get(&ino).unwrap(),
            _ => {
                reply.error(fuser::Errno::ENXIO);
                return;
            }
        };

        let mut buf = vec![0u8; size as usize];
        match self.fs.read_file(node, offset, &mut buf) {
            Ok(n) => {
                reply.data(&buf[..n]);
            }
            Err(_) => reply.error(fuser::Errno::EIO),
        }
    }

    fn release(
        &self,
        _req: &fuser::Request,
        _ino: fuser::INodeNo,
        fh: fuser::FileHandle,
        _flags: fuser::OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        _flush: bool,
        reply: fuser::ReplyEmpty,
    ) {
        self.open_files.lock().unwrap().remove(&fh.0);
        reply.ok();
    }
}

/// Build a [`fuser::FileAttr`] for a node.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn file_attr(
    ino: fuser::INodeNo,
    size: u64,
    kind: fuser::FileType,
    perm: u16,
    nlink: u32,
) -> fuser::FileAttr {
    fuser::FileAttr {
        ino,
        size,
        blocks: size.div_ceil(512),
        atime: std::time::UNIX_EPOCH,
        mtime: std::time::UNIX_EPOCH,
        ctime: std::time::UNIX_EPOCH,
        crtime: std::time::UNIX_EPOCH,
        kind,
        perm,
        nlink,
        uid: 0,
        gid: 0,
        rdev: 0,
        flags: 0,
        blksize: 4096,
    }
}

fn cmd_self_update(args: SelfUpdateArgs, json: bool) -> anyhow::Result<u8> {
    // Relift ships with no network client by default. Self-update is an
    // opt-in operation that contacts GitHub releases only when requested.
    let result = serde_json::json!({
        "current_version": relift_core::VERSION,
        "repo": args.repo,
        "check_only": args.check,
        "available": false,
        "note": "self-update requires network access; run `relift self-update --check` to query GitHub releases",
    });
    if json {
        print_json(&result)?;
    } else {
        println!("current version: {}", relift_core::VERSION);
        println!("repository:      {}", args.repo);
        println!("check only:      {}", args.check);
        println!("update available: not checked (network client not enabled in this build)");
    }
    Ok(EXIT_OK)
}

fn cmd_mcp(args: McpArgs, _json: bool) -> anyhow::Result<u8> {
    if args.transport != "stdio" {
        eprintln!(
            "relift: unsupported MCP transport {:?}; only \"stdio\" is implemented \
             (--listen {} is reserved for a future TCP transport)",
            args.transport, args.listen
        );
        return Ok(EXIT_USAGE);
    }
    mcp::serve(&args.transport, &args.listen)
}

fn cmd_list(args: ListArgs, json: bool, config: &config::Config) -> anyhow::Result<u8> {
    let candidates = relift_core::session::load_candidates(&args.session)
        .with_context(|| format!("could not load candidates from {}", args.session.display()))?;
    let min_confidence = match args.min_confidence.as_deref() {
        Some(value) => Some(parse_confidence(value)?),
        None => config
            .filter
            .min_confidence
            .as_deref()
            .map(parse_confidence)
            .transpose()?,
    };
    let filters = merge_filter_expressions(&args.filter, &config.filter);
    let filter = CandidateFilter::parse_all(&filters)?;

    let mut listed: Vec<&relift_core::candidate::Candidate> = candidates
        .iter()
        .filter(|c| {
            if let Some(min) = min_confidence {
                if relift_core::recover::confidence_rank(c.confidence.label)
                    < relift_core::recover::confidence_rank(min)
                {
                    return false;
                }
            }
            filter.as_ref().is_none_or(|f| f.matches(c))
        })
        .collect();
    listed.sort_by_key(|c| c.id);

    let limit = if args.limit == 0 {
        usize::MAX
    } else {
        args.limit
    };
    let shown = listed.len().min(limit);
    let total = listed.len();

    let selection_path = if let Some(path) = &args.selection_out {
        let header = load_header(&args.session)?;
        let safety_source = relift_core::report::session_source_identity(&args.session)?;
        let selection =
            relift_core::recovery_list::RecoveryList::new(&header, listed.iter().copied());
        let mut output = relift_core::safety::create_auxiliary_file(&safety_source, path)?;
        serde_json::to_writer_pretty(&mut output.file, &selection)?;
        output.file.write_all(b"\n")?;
        output.file.sync_all()?;
        Some(output.path)
    } else {
        None
    };

    if json {
        print_json(&serde_json::json!({
            "session": args.session,
            "total": total,
            "shown": shown,
            "selection_out": selection_path,
            "candidates": &listed[..shown],
        }))?;
    } else {
        println!("session: {}", args.session.display());
        println!("total:   {total}");
        println!("shown:   {shown}");
        println!("id  confidence  format      name                                       path",);
        println!("--  ----------  ------      ----                                       ----",);
        for c in &listed[..shown] {
            println!(
                "{:<3} {:<10} {:<10} {:<42} {}",
                c.id,
                c.confidence.label.as_str(),
                c.format,
                c.name,
                c.path
            );
        }
        if total > shown {
            println!("... ({} more candidates not shown)", total - shown);
        }
        if let Some(path) = &selection_path {
            println!("recovery selection: {}", path.display());
        }
    }
    Ok(EXIT_OK)
}

/// Merge config filters as defaults on a per-field basis. A CLI filter for one
/// field replaces that field's config default while defaults for other fields
/// remain active.
fn merge_filter_expressions(cli: &[String], config: &config::FilterConfig) -> Vec<String> {
    let cli_fields: std::collections::HashSet<String> = cli
        .iter()
        .filter_map(|expression| expression.split_once(':'))
        .map(|(field, _)| field.trim().to_ascii_lowercase())
        .collect();
    let mut merged = cli.to_vec();
    for (field, values) in [
        ("ext", config.ext.as_ref()),
        ("format", config.format.as_ref()),
        ("name", config.name.as_ref()),
        ("path", config.path.as_ref()),
    ] {
        if cli_fields.contains(field) {
            continue;
        }
        if let Some(values) = values.filter(|values| !values.is_empty()) {
            merged.push(format!("{field}:{}", values.join(",")));
        }
    }
    merged
}

fn confined_output_path(destination: &Path, output: &Path) -> anyhow::Result<PathBuf> {
    let root = std::fs::canonicalize(destination).with_context(|| {
        format!(
            "could not resolve recorded recovery destination {}",
            destination.display()
        )
    })?;
    let requested = if output.is_absolute() {
        output.to_path_buf()
    } else {
        root.join(output)
    };
    let canonical = std::fs::canonicalize(&requested).with_context(|| {
        format!(
            "output file is missing or inaccessible: {}",
            requested.display()
        )
    })?;
    if !canonical.starts_with(&root) {
        bail!(
            "output path escapes the recorded recovery destination: {}",
            requested.display()
        );
    }
    if !canonical.is_file() {
        bail!(
            "recovery output is not a regular file: {}",
            canonical.display()
        );
    }
    Ok(canonical)
}

fn cmd_completions(args: CompletionsArgs) -> anyhow::Result<u8> {
    let mut cli = Cli::command();
    let bin_name = "relift";
    generate(args.shell, &mut cli, bin_name, &mut std::io::stdout());
    Ok(EXIT_OK)
}

fn print_scan_summary(header: &SessionHeader, session: &Path) {
    println!("session:    {}", session.display());
    println!("source:     {}", header.source.path);
    println!(
        "            {} ({})",
        human_bytes(header.source.size),
        match header.source.kind {
            relift_core::source::SourceKind::Image => "image",
            relift_core::source::SourceKind::RawDevice => "raw device",
        }
    );
    println!("status:     {}", status_name(header.status));
    for fs in &header.filesystems {
        let kind = fs.kind.as_deref().unwrap_or("unknown");
        let label = fs.label.as_deref().unwrap_or("-");
        let scan = fs.scan.as_ref();
        let candidates = scan.map(|s| s.emitted).unwrap_or(0);
        println!(
            "filesystem: volume {} at {:#x}, {kind}, label {label}, {candidates} candidate(s)",
            fs.volume_index, fs.offset
        );
        if let Some(scan) = scan {
            for warning in &scan.warnings {
                println!("  warning: {warning}");
            }
        }
    }
    println!(
        "candidates: {} (deleted {}, live {}, with content {}, metadata only {})",
        header.summary.candidates,
        header.summary.deleted,
        header.summary.live,
        header.summary.with_content,
        header.summary.metadata_only
    );
    for warning in &header.warnings {
        println!("warning:    {warning}");
    }
    println!(
        "next:       relift recover {} --dest <separate-directory>",
        session.display()
    );
}

fn print_recovery_summary(summary: &RecoverySummary) {
    println!("destination: {}", summary.destination);
    if let Some(mapfile) = &summary.mapfile {
        println!(
            "mapfile:     {} ({}; {} candidate(s) with missing source coverage)",
            mapfile,
            if summary.allow_map_partial {
                "zero-filled partial output enabled"
            } else {
                "incomplete candidates skipped"
            },
            summary.map_incomplete
        );
    }
    println!(
        "considered:  {} (attempted {}, recovered {}, partial {}, failed {}, skipped {})",
        summary.considered,
        summary.attempted,
        summary.succeeded,
        summary.partial,
        summary.failed,
        summary.skipped
    );
    if summary.dry_run {
        println!(
            "bytes planned: {} ({})",
            summary.bytes_planned,
            human_bytes(summary.bytes_planned)
        );
        println!("dry run:     nothing was written; session was not modified");
    } else {
        println!(
            "bytes:       {} ({})",
            summary.bytes_written,
            human_bytes(summary.bytes_written)
        );
    }
    println!(
        "elapsed:     {}",
        human_duration_between(&summary.started, &summary.finished)
    );
    for record in &summary.results {
        let status = match record.status {
            RecoveryStatus::Recovered => "recovered",
            RecoveryStatus::Partial => "partial",
            RecoveryStatus::Failed => "failed",
            RecoveryStatus::Skipped => "skipped",
            RecoveryStatus::Planned => "planned",
        };
        match &record.output_path {
            Some(path) => println!("{status:<10} {} -> {path}", record.original_path),
            None => println!("{status:<10} {}", record.original_path),
        }
        if let Some(coverage) = record.source_coverage {
            println!("  {}", coverage.description());
        }
        if let Some(note) = &record.note {
            println!("  {note}");
        }
    }
    if summary.results_truncated {
        println!(
            "  ({} more result records are stored in recovered.jsonl)",
            summary
                .considered
                .saturating_sub(summary.results.len() as u64)
        );
    }
    if let Some(manifest) = &summary.readback_manifest {
        println!("read-back manifest: {manifest}");
    }
    for warning in &summary.warnings {
        println!("warning:     {warning}");
    }
}

pub(crate) fn parse_confidence(value: &str) -> anyhow::Result<ConfidenceLabel> {
    match value.trim().to_ascii_lowercase().as_str() {
        "verified" => Ok(ConfidenceLabel::Verified),
        "likely" => Ok(ConfidenceLabel::Likely),
        "partial" => Ok(ConfidenceLabel::Partial),
        "unverified" => Ok(ConfidenceLabel::Unverified),
        _ => bail!(
            "unknown confidence {:?}; use verified, likely, partial or unverified",
            value
        ),
    }
}

pub(crate) fn parse_bytes(value: &str, what: &str) -> anyhow::Result<u64> {
    let text = value.trim();
    let (digits, multiplier) = match text.chars().last() {
        Some(suffix @ ('K' | 'k' | 'M' | 'm' | 'G' | 'g')) => {
            let multiplier = match suffix.to_ascii_lowercase() {
                'k' => 1024u64,
                'm' => 1024 * 1024,
                'g' => 1024 * 1024 * 1024,
                _ => 1,
            };
            (&text[..text.len() - 1], multiplier)
        }
        _ => (text, 1),
    };
    let base = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        digits.parse::<u64>()
    }
    .with_context(|| format!("invalid {what} value {value:?}"))?;
    base.checked_mul(multiplier)
        .ok_or_else(|| anyhow::anyhow!("{what} value {value:?} is too large"))
}

fn print_json<T: Serialize>(value: &T) -> anyhow::Result<()> {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    serde_json::to_writer_pretty(&mut lock, value)?;
    lock.write_all(b"\n")?;
    Ok(())
}

fn status_name(status: SessionStatus) -> &'static str {
    match status {
        SessionStatus::Scanning => "scanning",
        SessionStatus::Complete => "complete",
        SessionStatus::Cancelled => "cancelled",
        SessionStatus::Failed => "failed",
        SessionStatus::Recovering => "recovering",
        SessionStatus::Recovered => "recovered",
        SessionStatus::RecoveryPartial => "recovery partial",
    }
}

fn human_duration_between(start: &str, end: &str) -> String {
    // Session timestamps are ISO-8601 with second precision. The CLI only needs
    // a coarse duration; exact arithmetic is not part of the result contract.
    if let (Some(a), Some(b)) = (parse_iso_seconds(start), parse_iso_seconds(end)) {
        if b >= a {
            return human_duration((b - a) as u64);
        }
    }
    "unknown".to_string()
}

fn parse_iso_seconds(text: &str) -> Option<i64> {
    // Accept the subset Relift emits: YYYY-MM-DDTHH:MM:SSZ.
    let bytes = text.as_bytes();
    if bytes.len() < 19 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return None;
    }
    let year = text.get(0..4)?.parse::<i64>().ok()?;
    let month = text.get(5..7)?.parse::<i64>().ok()?;
    let day = text.get(8..10)?.parse::<i64>().ok()?;
    let hour = text.get(11..13)?.parse::<i64>().ok()?;
    let minute = text.get(14..16)?.parse::<i64>().ok()?;
    let second = text.get(17..19)?.parse::<i64>().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    // Howard Hinnant's civil-from-days inverse. Good for the timestamps in
    // session headers and avoids a date-time dependency.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn exit_code_for(error: &anyhow::Error) -> u8 {
    if error.chain().any(|cause| {
        cause.downcast_ref::<clap::error::Error>().is_some()
            || cause.downcast_ref::<RawDeviceConsentRequired>().is_some()
    }) {
        return EXIT_USAGE;
    }
    if error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<Error>(),
            Some(Error::UnsafeDestination(_))
        )
    }) {
        return EXIT_UNSAFE;
    }
    if error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<Error>(),
            Some(Error::Session(_) | Error::SourceMismatch(_))
        )
    }) {
        return EXIT_MISMATCH;
    }
    EXIT_RUNTIME
}

fn recovery_exit_code(failed: u64, partial: u64) -> u8 {
    if failed > 0 || partial > 0 {
        EXIT_PARTIAL
    } else {
        EXIT_OK
    }
}

struct Progress {
    enabled: bool,
    last_phase: String,
    printed: bool,
}

impl Progress {
    fn new(enabled: bool) -> Self {
        Self {
            enabled: enabled && std::io::stderr().is_terminal(),
            last_phase: String::new(),
            printed: false,
        }
    }

    fn update(&mut self, phase: &str, done: u64, total: u64) {
        if !self.enabled {
            return;
        }
        let percent = if total == 0 {
            100
        } else {
            ((done.min(total) as u128 * 100) / total as u128) as u32
        };
        if phase != self.last_phase.as_str() {
            if self.printed {
                eprintln!();
            }
            self.last_phase = phase.to_string();
            self.printed = true;
        }
        eprint!("\r{phase:<8} {percent:>3}%  {} / {}", done, total);
        let _ = std::io::stderr().flush();
    }

    fn finish(&mut self) {
        if self.enabled && self.printed {
            eprintln!();
            self.printed = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_suffixes_scale_values() {
        assert_eq!(parse_bytes("512", "offset").unwrap(), 512);
        assert_eq!(parse_bytes("4K", "offset").unwrap(), 4 * 1024);
        assert_eq!(parse_bytes("4k", "offset").unwrap(), 4 * 1024);
        assert_eq!(parse_bytes("4M", "offset").unwrap(), 4 * 1024 * 1024);
        assert_eq!(parse_bytes("2G", "offset").unwrap(), 2 * 1024 * 1024 * 1024);
        assert_eq!(parse_bytes("0x10", "offset").unwrap(), 16);
        assert!(parse_bytes("12X", "offset").is_err());
    }

    #[test]
    fn error_exit_codes_are_stable() {
        let runtime = anyhow::Error::new(Error::Other("runtime".into()));
        let unsafe_destination = anyhow::Error::new(Error::UnsafeDestination("unsafe".into()));
        let mismatch = anyhow::Error::new(Error::SourceMismatch("mismatch".into()));
        let session = anyhow::Error::new(Error::Session("session".into()));
        let usage = Cli::try_parse_from(["relift", "not-a-command"]).unwrap_err();
        let usage = anyhow::Error::new(usage);

        assert_eq!(exit_code_for(&runtime), EXIT_RUNTIME);
        assert_eq!(exit_code_for(&usage), EXIT_USAGE);
        assert_eq!(exit_code_for(&unsafe_destination), EXIT_UNSAFE);
        assert_eq!(exit_code_for(&mismatch), EXIT_MISMATCH);
        assert_eq!(exit_code_for(&session), EXIT_MISMATCH);
    }

    #[test]
    fn partial_recovery_exit_code_is_stable() {
        assert_eq!(recovery_exit_code(0, 0), EXIT_OK);
        assert_eq!(recovery_exit_code(1, 0), EXIT_PARTIAL);
        assert_eq!(recovery_exit_code(0, 1), EXIT_PARTIAL);
    }

    #[test]
    fn mobile_command_dry_run_and_export_keep_source_unchanged() {
        let base = std::env::temp_dir().join(format!("relift-mobile-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let source = base.join("sdcard");
        std::fs::create_dir_all(source.join("DCIM")).unwrap();
        let trashed = source
            .join("DCIM")
            .join(".trashed-1700000000000-IMG_0007.JPG");
        std::fs::write(&trashed, b"recover me").unwrap();

        let dest = base.join("export");
        let args = |dest: Option<PathBuf>, dry_run: bool, limit: Option<usize>| MobileArgs {
            source: source.clone(),
            dest,
            dry_run,
            limit,
        };

        assert_eq!(
            cmd_mobile(args(Some(dest.clone()), true, None), false).unwrap(),
            EXIT_OK
        );
        assert!(!dest.exists(), "dry-run must not create the destination");

        assert_eq!(
            cmd_mobile(args(Some(dest.clone()), false, None), false).unwrap(),
            EXIT_OK
        );
        let exported = dest.join("DCIM").join("IMG_0007.JPG");
        assert_eq!(std::fs::read(&exported).unwrap(), b"recover me");
        assert_eq!(std::fs::read(&trashed).unwrap(), b"recover me");

        // A second export must not overwrite the existing file or fail.
        assert_eq!(
            cmd_mobile(args(Some(dest.clone()), false, None), false).unwrap(),
            EXIT_OK
        );

        let err = cmd_mobile(args(Some(source.join("nested")), false, Some(1)), false)
            .expect_err("destination inside source must be refused");
        assert!(err.chain().any(|cause| matches!(
            cause.downcast_ref::<Error>(),
            Some(Error::UnsafeDestination(_))
        )));
        assert!(!source.join("nested").exists());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn bitlocker_password_and_recovery_key_credentials_are_distinct() {
        // Default BitLocker inline credential is the 48-digit recovery key.
        let recovery = load_unlock_credential_fields(
            Some(UnlockKind::BitLocker),
            Some("111111-222222-333333-444444-555555-666666-777777-888888"),
            None,
            None,
        )
        .unwrap();
        assert!(matches!(recovery, UnlockInput::RecoveryKey(_)));
        // Explicit password credential must reach the password protector path,
        // not be misread as a recovery key.
        let password = load_unlock_credential_fields(
            Some(UnlockKind::BitLocker),
            Some("correct horse battery staple"),
            None,
            Some(UnlockCredType::Password),
        )
        .unwrap();
        match password {
            UnlockInput::Passphrase(value) => assert_eq!(value, "correct horse battery staple"),
            _ => panic!("expected password credential"),
        }
        // LUKS passphrases always use the passphrase path.
        let luks =
            load_unlock_credential_fields(Some(UnlockKind::Luks2), Some("passphrase"), None, None)
                .unwrap();
        assert!(matches!(luks, UnlockInput::Passphrase(_)));
        // Keyfile/recovery-key mismatches fail closed.
        assert!(load_unlock_credential_fields(
            Some(UnlockKind::BitLocker),
            Some("secret"),
            None,
            Some(UnlockCredType::Keyfile),
        )
        .is_err());
        assert!(load_unlock_credential_fields(
            Some(UnlockKind::Luks1),
            Some("secret"),
            None,
            Some(UnlockCredType::RecoveryKey),
        )
        .is_err());
    }

    #[test]
    fn unlock_credentials_match_the_requested_scheme() {
        use relift_core::encryption::Credentials;
        let passphrase = UnlockInput::Passphrase("secret".into());
        assert!(matches!(
            credentials_for_unlock(UnlockKind::Veracrypt, &passphrase),
            Credentials::VeracryptPassword(bytes) if bytes == b"secret"
        ));
        assert!(matches!(
            credentials_for_unlock(UnlockKind::BitLocker, &passphrase),
            Credentials::BitLockerPassword(value) if value == "secret"
        ));
        assert!(matches!(
            credentials_for_unlock(UnlockKind::Luks2, &passphrase),
            Credentials::LuksPassphrase(value) if value == "secret"
        ));
        assert!(matches!(
            credentials_for_unlock(UnlockKind::Luks1, &UnlockInput::Keyfile(vec![1, 2, 3])),
            Credentials::LuksKeyfile(bytes) if bytes == vec![1, 2, 3]
        ));
    }

    #[test]
    fn cli_filter_replaces_config_default_for_same_field() {
        let config = config::FilterConfig {
            ext: Some(vec!["jpg".into(), "png".into()]),
            format: Some(vec!["pdf".into()]),
            name: Some(vec!["scan".into()]),
            path: None,
            min_confidence: None,
        };
        let merged = merge_filter_expressions(&["ext:tiff".into()], &config);
        assert_eq!(merged, vec!["ext:tiff", "format:pdf", "name:scan"]);
        CandidateFilter::parse_all(&merged).unwrap();
    }

    #[test]
    fn verify_output_path_must_remain_under_recorded_destination() {
        let base = std::env::temp_dir().join(format!("relift-verify-path-{}", std::process::id()));
        let root = base.join("recovery");
        let outside = base.join("outside.bin");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("good.bin"), b"inside").unwrap();
        std::fs::write(&outside, b"outside").unwrap();

        assert!(confined_output_path(&root, Path::new("good.bin")).is_ok());
        assert!(confined_output_path(&root, &outside).is_err());
        assert!(confined_output_path(&root, Path::new("missing.bin")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn entropy_html_output_cannot_truncate_the_source_image() {
        let base = std::env::temp_dir().join(format!("relift-entropy-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let image = base.join("evidence.img");
        let original = vec![0xABu8; 8192];
        std::fs::write(&image, &original).unwrap();

        let args = EntropyArgs {
            source: image.clone(),
            offset: None,
            length: None,
            block_size: 4096,
            max_blocks: 16,
            html: Some(image.clone()),
            summary: true,
            limit: 10,
        };
        let err = cmd_entropy(args, false).unwrap_err();

        assert!(err
            .downcast_ref::<Error>()
            .is_some_and(|e| matches!(e, Error::UnsafeDestination(_))));
        assert!(err.to_string().contains("evidence source"));
        assert_eq!(std::fs::read(&image).unwrap(), original);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn artifacts_out_dir_cannot_land_on_the_source_volume() {
        let base =
            std::env::temp_dir().join(format!("relift-artifacts-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let image = base.join("evidence.img");
        let original = b"some bytes with an email user@example.com inside".to_vec();
        std::fs::write(&image, &original).unwrap();

        // The out dir is the same directory (hence same volume) as the image.
        let args = ArtifactsArgs {
            source: image.clone(),
            offset: None,
            length: None,
            kinds: vec!["email".into()],
            min_length: 4,
            limit: 100,
            histogram: false,
            top: 100,
            wordlist: false,
            word_min: 4,
            word_max: 64,
            word_limit: 1000,
            word_lowercase: false,
            out_dir: Some(base.clone()),
        };
        let err = cmd_artifacts(args, false).unwrap_err();

        assert!(err
            .downcast_ref::<Error>()
            .is_some_and(|e| matches!(e, Error::UnsafeDestination(_))));
        assert!(!base.join("artifacts.json").exists());
        assert_eq!(std::fs::read(&image).unwrap(), original);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn http_range_parser_handles_common_forms() {
        let full = resolve_byte_range(None, 1000, 64).unwrap();
        assert_eq!((full.start, full.length), (0, 64));
        assert!(full.is_partial());
        assert_eq!(full.status(1000), 206);

        let all = resolve_byte_range(None, 50, 64).unwrap();
        assert_eq!((all.start, all.length), (0, 50));
        assert!(!all.is_partial());
        assert_eq!(all.status(50), 200);

        let closed = resolve_byte_range(Some("bytes=10-19"), 1000, 1024).unwrap();
        assert_eq!((closed.start, closed.length), (10, 10));
        assert_eq!(closed.end(), 19);

        let open = resolve_byte_range(Some("bytes=990-"), 1000, 1024).unwrap();
        assert_eq!((open.start, open.length), (990, 10));

        let suffix = resolve_byte_range(Some("bytes=-32"), 1000, 1024).unwrap();
        assert_eq!((suffix.start, suffix.length), (968, 32));

        // Clamped to the API window, but still a valid partial response.
        let clamped = resolve_byte_range(Some("bytes=0-999999"), 100_000_000, 4096).unwrap();
        assert_eq!((clamped.start, clamped.length), (0, 4096));

        assert!(resolve_byte_range(Some("bytes=1000-"), 1000, 4096).is_err());
        assert!(resolve_byte_range(Some("lines=1-2"), 1000, 4096).is_err());
        assert!(resolve_byte_range(Some("bytes=9-1"), 1000, 4096).is_err());

        let empty = resolve_byte_range(Some("bytes=0-0"), 0, 4096).unwrap();
        assert_eq!((empty.start, empty.length), (0, 0));
        assert_eq!(empty.status(0), 200);
    }

    #[test]
    fn serve_never_labels_recovered_html_as_active_content() {
        assert_eq!(content_type_for_format("html"), "text/plain; charset=utf-8");
        assert_eq!(content_type_for_format("png"), "image/png");
        assert_eq!(content_type_for_format("exe"), "application/octet-stream");
    }

    #[test]
    fn serve_accepts_only_loopback_host_headers() {
        for accepted in [
            "127.0.0.1",
            "127.0.0.1:8765",
            "[::1]:8765",
            "::1",
            "localhost",
            "localhost:8765",
        ] {
            assert!(!is_not_loopback_host(accepted), "rejected {accepted}");
        }
        for rejected in [
            "example.com",
            "127.0.0.1.example.com",
            "192.168.1.20:8765",
            "0.0.0.0:8765",
            "localhost:invalid",
            "",
        ] {
            assert!(is_not_loopback_host(rejected), "accepted {rejected}");
        }
    }

    #[test]
    fn http_lines_are_bounded_and_preserve_buffered_input() {
        let mut reader = BufReader::new(&b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n"[..]);
        assert_eq!(
            read_http_line(&mut reader, 1024).unwrap(),
            "GET / HTTP/1.1\r\n"
        );
        assert_eq!(
            read_http_line(&mut reader, 1024).unwrap(),
            "Host: 127.0.0.1\r\n"
        );
        let mut oversized = BufReader::new(&b"0123456789\nrest"[..]);
        assert!(read_http_line(&mut oversized, 5).is_err());
    }

    #[test]
    fn form_query_decoding_is_utf8_strict_and_bounded() {
        let query = FormQuery::parse(
            "%71=hello+world%20%E2%9C%93&filter=ext%3Ajpg&filter=path%3AC%3A%5CUsers%5CAlice&empty",
        )
        .unwrap();
        assert_eq!(query_param(&query, "q"), Some("hello world ✓"));
        assert_eq!(
            query_params(&query, "filter"),
            vec!["ext:jpg", r"path:C:\Users\Alice"]
        );
        assert_eq!(query_param(&query, "empty"), Some(""));

        for malformed in [
            "q=%",
            "q=%0",
            "q=%GG",
            "q=%0G",
            "%GG=value",
            "q=%FF",
            "q=%F0%28%8C%28",
        ] {
            assert!(
                FormQuery::parse(malformed).is_err(),
                "accepted malformed query {malformed:?}"
            );
        }
        assert!(FormQuery::parse(&format!("q={}", "a".repeat(MAX_FORM_QUERY_BYTES))).is_err());
        let too_many = (0..=MAX_FORM_QUERY_PARAMS)
            .map(|index| format!("k{index}=v"))
            .collect::<Vec<_>>()
            .join("&");
        assert!(FormQuery::parse(&too_many).is_err());
    }

    struct HttpFixture {
        root: PathBuf,
        session: PathBuf,
        source: String,
        recovered: PathBuf,
    }

    impl HttpFixture {
        fn new() -> Self {
            use relift_core::candidate::{
                Candidate, Confidence, ConfidenceLabel, DataLocation, RecoveryMethod,
            };

            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let serial = NEXT.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir()
                .join(format!("relift http api {}-{serial}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let session = root.join("session");
            let recovery = root.join("recovery output");
            std::fs::create_dir_all(&session).unwrap();
            std::fs::create_dir_all(&recovery).unwrap();

            let image = root.join("evidence image.bin");
            std::fs::write(&image, b"small image used by local HTTP socket tests").unwrap();
            let source = FileSource::open(&image).unwrap();

            #[cfg(windows)]
            let recovered = recovery.join("recovered file.txt");
            #[cfg(not(windows))]
            let recovered = recovery.join(r"C:\Recovery Tool\recovered file.txt");
            std::fs::write(&recovered, b"encoded path preview").unwrap();
            std::fs::write(
                session.join(relift_core::session::RECOVERED_FILE),
                format!(
                    "{}\n",
                    serde_json::json!({ "output_path": recovered.to_string_lossy() })
                ),
            )
            .unwrap();

            let mut photo = Candidate::new(
                "family photo.jpg",
                10,
                "jpg",
                DataLocation::resident(b"jpeg bytes".to_vec()),
                RecoveryMethod::Metadata,
                Confidence::new(ConfidenceLabel::Verified, 95, Vec::new()),
                "test",
            )
            .with_path(r"Users\Alice\My Pictures");
            photo.id = 1;
            let mut notes = Candidate::new(
                "family photo notes.txt",
                5,
                "txt",
                DataLocation::resident(b"notes".to_vec()),
                RecoveryMethod::Metadata,
                Confidence::new(ConfidenceLabel::Likely, 70, Vec::new()),
                "test",
            )
            .with_path("Documents");
            notes.id = 2;
            let mut other = Candidate::new(
                "other.jpg",
                4,
                "jpg",
                DataLocation::resident(b"jpeg".to_vec()),
                RecoveryMethod::Metadata,
                Confidence::new(ConfidenceLabel::Likely, 70, Vec::new()),
                "test",
            );
            other.id = 3;
            let mut candidates = String::new();
            for candidate in [&photo, &notes, &other] {
                candidates.push_str(&serde_json::to_string(candidate).unwrap());
                candidates.push('\n');
            }
            std::fs::write(session.join("candidates.jsonl"), candidates).unwrap();

            let header = SessionHeader {
                schema: 1,
                tool: "relift".into(),
                tool_version: "test".into(),
                session_id: "http-socket-fixture".into(),
                created: "2026-12-16T00:00:00Z".into(),
                finished: None,
                status: SessionStatus::Complete,
                source: source.identity(),
                options: relift_core::session::SessionOptions::default(),
                checkpoint: None,
                partition_table: None,
                filesystems: Vec::new(),
                summary: relift_core::session::SessionSummary::default(),
                destination: Some(recovery.to_string_lossy().into_owned()),
                recovery: None,
                warnings: Vec::new(),
                error: None,
            };
            let source = header.source.path.clone();
            std::fs::write(
                session.join(relift_core::session::SESSION_FILE),
                serde_json::to_vec(&header).unwrap(),
            )
            .unwrap();
            Self {
                root,
                session,
                source,
                recovered,
            }
        }
    }

    impl Drop for HttpFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    struct SocketResponse {
        status: u16,
        headers: String,
        body: Vec<u8>,
    }

    impl SocketResponse {
        fn content_length(&self) -> u64 {
            self.headers
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .and_then(|value| value.parse().ok())
                .expect("response Content-Length")
        }
    }

    fn socket_request(session: &Path, request: &str) -> SocketResponse {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let session = session.to_path_buf();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut head_only = false;
            if handle_http_connection(&mut stream, &session, &mut head_only).is_err() {
                let _ = respond_with(
                    &mut stream,
                    500,
                    "text/plain; charset=utf-8",
                    &[],
                    b"internal server error",
                    head_only,
                );
            }
            let _ = stream.shutdown(std::net::Shutdown::Both);
        });

        let mut client = TcpStream::connect(address).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        client.write_all(request.as_bytes()).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        server.join().unwrap();

        let split = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("complete HTTP response headers");
        let headers = String::from_utf8(response[..split].to_vec()).unwrap();
        let status = headers
            .split_whitespace()
            .nth(1)
            .and_then(|status| status.parse().ok())
            .expect("numeric HTTP status");
        SocketResponse {
            status,
            headers,
            body: response[split + 4..].to_vec(),
        }
    }

    fn socket_get(session: &Path, method: &str, target: &str) -> SocketResponse {
        socket_request(
            session,
            &format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        )
    }

    fn form_encode(value: &str) -> String {
        let mut encoded = String::new();
        for byte in value.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    encoded.push(byte as char)
                }
                _ => encoded.push_str(&format!("%{byte:02X}")),
            }
        }
        encoded
    }

    #[test]
    fn http_socket_decodes_spaces_filters_and_windows_paths() {
        let fixture = HttpFixture::new();
        let response = socket_get(
            &fixture.session,
            "GET",
            "/candidates?q=family+photo&filter=ext%3Ajpg&brief=1",
        );
        assert_eq!(response.status, 200);
        let page: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(page["total"], 1);
        assert_eq!(page["candidates"][0]["name"], "family photo.jpg");

        let response = socket_get(
            &fixture.session,
            "GET",
            "/candidates?q=Users%5CAlice%5CMy+Pictures&brief=1",
        );
        assert_eq!(response.status, 200);
        let page: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(page["total"], 1);
        assert_eq!(page["candidates"][0]["id"], 1);

        let target = format!(
            "/preview?path={}",
            form_encode(&fixture.recovered.to_string_lossy())
        );
        let response = socket_get(&fixture.session, "GET", &target);
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let preview: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(preview["data"]["content"], "encoded path preview");

        let response = socket_get(&fixture.session, "GET", "/candidates?q=%GG");
        assert_eq!(response.status, 400);
        assert!(String::from_utf8_lossy(&response.body).contains("malformed percent encoding"));
    }

    #[test]
    fn http_socket_head_has_headers_and_no_body_for_routes_and_errors() {
        let fixture = HttpFixture::new();
        let recovered = form_encode(&fixture.recovered.to_string_lossy());
        let source = form_encode(&fixture.source);
        let targets = vec![
            ("/".to_string(), 200),
            ("/api".to_string(), 200),
            ("/session".to_string(), 200),
            ("/candidates?filter=ext%3Ajpg&brief=1".to_string(), 200),
            ("/candidates/1".to_string(), 200),
            ("/candidates/1/content".to_string(), 200),
            (format!("/raw?path={recovered}"), 200),
            (format!("/preview?path={recovered}"), 200),
            (format!("/evtx?source={source}&length=64"), 200),
            (format!("/yara?source={source}"), 200),
            ("/candidates/not-a-number".to_string(), 400),
            ("/candidates/999".to_string(), 404),
            ("/candidates?q=%GG".to_string(), 400),
            ("/candidates?filter=unknown".to_string(), 400),
            ("/preview".to_string(), 500),
            ("/does-not-exist".to_string(), 404),
        ];
        for (target, expected_status) in targets {
            let response = socket_get(&fixture.session, "HEAD", &target);
            assert_eq!(response.status, expected_status, "HEAD {target}");
            assert!(response.content_length() > 0, "HEAD {target}");
            assert!(
                response.body.is_empty(),
                "HEAD {target} returned body {:?}",
                String::from_utf8_lossy(&response.body)
            );
        }

        let get_api = socket_get(&fixture.session, "GET", "/api");
        let head_api = socket_get(&fixture.session, "HEAD", "/api");
        assert_eq!(get_api.content_length(), head_api.content_length());
        assert!(!get_api.body.is_empty());
        assert!(head_api.body.is_empty());

        for (request, expected_status) in [
            ("HEAD /api HTTP/2.0\r\n\r\n", 400),
            ("HEAD /api HTTP/1.1\r\nHost: example.com\r\n\r\n", 403),
        ] {
            let response = socket_request(&fixture.session, request);
            assert_eq!(response.status, expected_status);
            assert!(response.content_length() > 0);
            assert!(response.body.is_empty());
        }
    }
}

/// Identify a file's type from its contents by running the carve validators.
fn cmd_identify(args: IdentifyArgs) -> anyhow::Result<u8> {
    use std::io::Read;

    let mut results: Vec<serde_json::Value> = Vec::new();
    for path in &args.paths {
        let metadata = std::fs::metadata(path)
            .with_context(|| format!("could not stat {}", path.display()))?;
        if !metadata.is_file() {
            let entry = serde_json::json!({
                "path": path.display().to_string(),
                "error": "not a regular file",
            });
            results.push(entry);
            continue;
        }
        let size = metadata.len();
        let inspected = size.min(16 * 1024 * 1024);
        let file = std::fs::File::open(path)
            .with_context(|| format!("could not open {}", path.display()))?;
        let mut buf = Vec::with_capacity(inspected as usize);
        file.take(inspected)
            .read_to_end(&mut buf)
            .with_context(|| format!("could not read {}", path.display()))?;

        let identified = identify_bytes(&buf)?;

        let entry = serde_json::json!({
            "path": path.display().to_string(),
            "size": size,
            "inspected_bytes": buf.len(),
            "truncated": size > inspected,
            "format": identified.format,
            "category": identified.category,
            "confidence": identified.confidence,
        });
        results.push(entry);
    }

    if args.json {
        print_json(&results)?;
    } else {
        for entry in &results {
            if let Some(error) = entry.get("error") {
                println!("{}: {}", entry["path"], error);
                continue;
            }
            println!(
                "{} ({} bytes): {} [{}] confidence={}",
                entry["path"],
                entry["size"],
                entry["format"],
                entry["category"],
                entry["confidence"]
            );
        }
    }
    Ok(EXIT_OK)
}

/// Summarize a directory of recovered files: counts per type, duplicates, mismatches.
fn cmd_triage(args: TriageArgs) -> anyhow::Result<u8> {
    use std::collections::BTreeMap;

    let dir = &args.dir;
    let mut files: Vec<(PathBuf, u64, String)> = Vec::new();
    for entry in std::fs::read_dir(dir)
        .with_context(|| format!("could not read directory {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let metadata = entry.metadata()?;
        let size = metadata.len();
        let mut file = std::fs::File::open(&path)
            .with_context(|| format!("could not open {}", path.display()))?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)
            .with_context(|| format!("could not read {}", path.display()))?;
        let identified = identify_bytes(&buf)?;
        files.push((path, size, identified.format));
    }

    let mut per_type: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_size: BTreeMap<u64, Vec<PathBuf>> = BTreeMap::new();
    let mut mismatches: Vec<(PathBuf, String, String)> = Vec::new();

    for (path, size, format) in &files {
        *per_type.entry(format.clone()).or_default() += 1;
        per_size.entry(*size).or_default().push(path.clone());

        // Check extension mismatch: if the file has an extension that doesn't
        // match the identified format.
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let ext_lower = ext.to_ascii_lowercase();
            if ext_lower != *format && !format.is_empty() && format != "unknown" {
                // Allow common aliases.
                let aliases = [("jpeg", "jpg"), ("mov", "mp4"), ("htm", "html")];
                let is_alias = aliases.iter().any(|(a, b)| {
                    (ext_lower == *a && format == *b) || (ext_lower == *b && format == *a)
                });
                if !is_alias {
                    mismatches.push((path.clone(), ext_lower.to_string(), format.clone()));
                }
            }
        }
    }

    let total = files.len();
    let mut total_bytes: u64 = 0;
    for (_, size, _) in &files {
        total_bytes += size;
    }

    // Find duplicate content by SHA-256.
    let mut by_hash: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for (path, _, _) in &files {
        let mut file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(_) => continue,
        };
        let mut hasher = relift_core::hash::Hasher::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            hasher.update(&buf[..n]);
        }
        let digest = hasher.finish_hex();
        by_hash.entry(digest).or_default().push(path.clone());
    }
    let duplicates: Vec<Vec<PathBuf>> = by_hash
        .into_values()
        .filter(|paths| paths.len() > 1)
        .collect();

    let summary = serde_json::json!({
        "total_files": total,
        "total_bytes": total_bytes,
        "per_type": per_type,
        "duplicates": duplicates,
        "mismatches": mismatches.iter().map(|(p, ext, fmt)| {
            serde_json::json!({ "path": p.display().to_string(), "extension": ext, "identified": fmt })
        }).collect::<Vec<_>>(),
    });

    if args.json {
        print_json(&summary)?;
    } else {
        println!("total files:   {}", total);
        println!(
            "total bytes:   {} ({})",
            total_bytes,
            human_bytes(total_bytes)
        );
        println!("\nper type:");
        for (fmt, count) in &per_type {
            println!("  {:<12} {}", fmt, count);
        }
        if !duplicates.is_empty() {
            println!("\nduplicate content groups: {}", duplicates.len());
            for group in &duplicates {
                println!("  {} files:", group.len());
                for p in group {
                    println!("    {}", p.display());
                }
            }
        }
        if !mismatches.is_empty() {
            println!("\ncontent/extension mismatches:");
            for (p, ext, fmt) in &mismatches {
                println!("  {} (extension={}, identified={})", p.display(), ext, fmt);
            }
        }
    }
    Ok(EXIT_OK)
}

/// Identify a file's format from its bytes using the carve validators.
fn identify_bytes(buf: &[u8]) -> anyhow::Result<IdentifiedFile> {
    use relift_core::carve::{scan_volume, CarveOptions};
    use relift_core::source::BufferSource;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    let src = BufferSource::new(buf);
    let volume = relift_core::fs::VolumeRef::new(0, src.len());
    let options = CarveOptions {
        min_size: 1,
        max_candidates: 10,
        cancelled: Arc::new(AtomicBool::new(false)),
        formats: None,
        custom_carvers: None,
        allocation_map: None,
        block_size: 512,
        block_offset: 0,
        dedup: false,
        jobs: 1,
        recursive_depth: 0,
        embed_max_bytes: 32 * 1024 * 1024,
        extract_dir: None,
        keep_corrupted: false,
        low_memory: false,
    };
    let mut sink = relift_core::fs::VecSink::default();
    let mut progress = |_a: u64, _b: u64| {};
    scan_volume(&src, &volume, &options, &mut sink, &mut progress)?;

    Ok(if let Some(best) = sink.items.first() {
        IdentifiedFile {
            format: best.format.clone(),
            category: category_from_format(&best.format),
            confidence: best.confidence.score,
        }
    } else {
        IdentifiedFile::unknown()
    })
}

#[derive(Debug, Clone)]
struct IdentifiedFile {
    format: String,
    category: String,
    confidence: u8,
}

impl IdentifiedFile {
    fn unknown() -> Self {
        Self {
            format: "unknown".to_string(),
            category: "unknown".to_string(),
            confidence: 0,
        }
    }
}

fn category_from_format(format: &str) -> String {
    let lower = format.to_ascii_lowercase();
    match lower.as_str() {
        "jpg" | "png" | "gif" | "bmp" | "tiff" | "webp" | "heic" | "avif" | "tga" | "pcx"
        | "pbm" | "pgm" | "ppm" | "ico" | "icns" | "cur" | "emf" | "wmf" | "cdr" | "ai" | "eps"
        | "ps" | "indd" | "xcf" | "psd" | "kra" | "afd" | "mng" | "jng" | "ras" | "jp2" | "j2k"
        | "glb" | "usdc" | "ani" | "ktx" | "qoi" | "ff" | "ktx2" | "astc" | "pvr" | "blp"
        | "tif" | "cr2" | "nef" | "arw" | "dng" | "rwl" | "pef" | "3fr" | "bay" | "cap" | "cs1"
        | "dcr" | "dcs" | "k25" | "kdc" | "mdc" | "mos" | "nrw" | "ptx" | "pxn" | "r3d" | "raw"
        | "sr2" | "srw" | "dds" | "exr" => "image".to_string(),
        "pdf" | "djvu" | "rtf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "pub"
        | "wpd" | "wps" | "xlr" | "mdb" | "accdb" | "one" | "pages" | "numbers" | "key" | "fb2"
        | "tex" | "lyx" => "document".to_string(),
        "zip" | "7z" | "rar" | "rar5" | "gz" | "bz2" | "xz" | "zst" | "tar" | "cab" | "ace"
        | "arj" | "lzh" | "lzo" | "par2" | "rpm" | "xar" | "deb" | "bkf" | "arc" | "zoo"
        | "wim" | "lz4" | "ar" | "cpio" | "avro" | "pak" | "zim" | "unity3d" | "vpk" | "pck"
        | "gguf" => "archive".to_string(),
        "mp4" | "mov" | "m4v" | "3gp" | "mkv" | "flv" | "swf" | "mxf" | "dpx" | "hdr" | "asf"
        | "vob" | "avi" | "ts" | "webm" | "fli" | "cin" | "ivf" | "y4m" => "video".to_string(),
        "mp3" | "wav" | "ogg" | "flac" | "amr" | "aac" | "m4a" | "wma" | "aiff" | "au" | "mid"
        | "it" | "xm" | "s3m" | "mod" | "ape" | "voc" | "shn" | "spx" | "wv" | "tta" | "rf64"
        | "sf2" | "qoa" => "audio".to_string(),
        "exe" | "dll" | "sys" | "com" | "macho" | "class" | "dex" | "pdb" | "psexe" => {
            "executable".to_string()
        }
        "ttf" | "otf" | "woff" | "woff2" | "pfb" | "pcf" => "font".to_string(),
        "sqlite" | "mdf" | "ldf" | "ibd" | "dbf" | "cdx" | "fpt" | "par" => "database".to_string(),
        "ost" | "dbx" | "msg" | "nsf" | "mbx" | "eml" | "pst" => "email".to_string(),
        "e01" | "gho" | "dar" | "vhd" | "vhdx" | "vmdk" | "qcow" | "qcow2" | "vdi" | "dmg"
        | "iso" | "squashfs" | "erofs" | "romfs" | "cramfs" | "jfs" | "befs" | "ufs"
        | "hfsplus" | "reiserfs" | "uimage" | "dtb" | "trx" | "simg" | "npy" | "h5" | "hdf5"
        | "md2" => "system".to_string(),
        _ => "unknown".to_string(),
    }
}

fn cmd_raid(args: RaidArgs, json: bool) -> anyhow::Result<u8> {
    if args
        .member
        .iter()
        .any(|path| relift_core::source::looks_like_device(path))
    {
        return Err(Error::Unsupported(
            "raw RAID members are not currently supported; image each member to a separate validated destination and run detection/assembly on the images"
                .into(),
        )
        .into());
    }
    if args.member.is_empty() {
        anyhow::bail!("raid: at least one --member is required");
    }
    let members: Vec<String> = args
        .member
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();

    let cancelled = Arc::new(AtomicBool::new(false));

    match args.action {
        RaidAction::Detect => {
            let mut sources: Vec<Box<dyn ReadOnlySource>> = Vec::new();
            for p in &members {
                let src =
                    FileSource::open(p).with_context(|| format!("raid: cannot open member {p}"))?;
                sources.push(Box::new(src));
            }
            let hits = relift_core::raid::discover_superblocks(&sources)?;
            if json {
                let value = serde_json::json!({
                    "members": members,
                    "superblock_count": hits.len(),
                    "superblocks": hits.iter().map(|h| serde_json::json!({
                        "device_index": h.device_index,
                        "path": h.path,
                        "version": format!("{:?}", h.superblock.version),
                        "level": format!("{:?}", h.superblock.level),
                        "raid_disks": h.superblock.raid_disks,
                        "chunk_bytes": h.superblock.chunk_bytes,
                        "size_sectors": h.superblock.size_sectors,
                        "position": format!("{:?}", h.superblock.position),
                        "set_uuid": relift_core::source::hex(&h.superblock.set_uuid),
                    })).collect::<Vec<_>>(),
                });
                print_json(&value)?;
                return Ok(EXIT_OK);
            }
            println!("RAID superblock detection");
            println!("  members scanned: {}", members.len());
            println!("  superblocks found: {}", hits.len());
            for h in &hits {
                println!(
                    "  member[{}] {}: level={:?} raid_disks={} chunk={}B position={:?}",
                    h.device_index,
                    h.path,
                    h.superblock.level,
                    h.superblock.raid_disks,
                    h.superblock.chunk_bytes,
                    h.superblock.position,
                );
            }
            Ok(EXIT_OK)
        }

        RaidAction::Assemble | RaidAction::Image => {
            let level: Option<RaidLevel> = match args.level.as_deref() {
                Some("linear") => Some(RaidLevel::Linear),
                Some("0") => Some(RaidLevel::Raid0),
                Some("1") => Some(RaidLevel::Raid1),
                Some("4") => Some(RaidLevel::Raid4),
                Some("5") => Some(RaidLevel::Raid5),
                Some("6") => Some(RaidLevel::Raid6),
                Some("10") => Some(RaidLevel::Raid10),
                Some(s) => anyhow::bail!("raid: unknown level {s}"),
                None => None,
            };
            let chunk = args.chunk.as_deref().and_then(parse_size).unwrap_or(65536);

            let raid = if args.blind {
                if members.len() < 2 {
                    anyhow::bail!("raid: blind assembly needs at least two members");
                }
                RaidSource::assemble_blind(
                    &members,
                    level,
                    args.layout,
                    Some(chunk),
                    cancelled.clone(),
                )?
            } else {
                RaidSource::assemble(&members, args.rebuild_parity, cancelled.clone())?
            };

            let is_image = matches!(args.action, RaidAction::Image);
            let failures = raid.failures();
            if !is_image {
                if json {
                    let value = serde_json::json!({
                        "action": format!("{:?}", args.action),
                        "level": format!("{:?}", raid.geometry().level),
                        "layout": raid.geometry().layout,
                        "raid_disks": raid.geometry().raid_disks,
                        "chunk_bytes": raid.geometry().chunk_bytes,
                        "array_len": raid.array_len(),
                        "members": raid.member_paths(),
                        "rebuilt_chunks": raid.rebuilt_chunks(),
                        "rebuild_failures": raid.rebuild_failures(),
                        "failures": failures.iter().map(|f| serde_json::json!({
                            "device": f.device,
                            "offset": f.offset,
                            "len": f.len,
                            "reason": f.reason,
                        })).collect::<Vec<_>>(),
                    });
                    print_json(&value)?;
                } else {
                    println!("RAID assembly");
                    println!("  level: {:?}", raid.geometry().level);
                    println!("  layout: {}", raid.geometry().layout);
                    println!("  raid_disks: {}", raid.geometry().raid_disks);
                    println!("  chunk_bytes: {}", raid.geometry().chunk_bytes);
                    println!(
                        "  array_len: {} ({})",
                        raid.array_len(),
                        human_bytes(raid.array_len())
                    );
                    println!("  members: {}", raid.member_paths().len());
                    for p in raid.member_paths() {
                        println!("    - {p}");
                    }
                    if raid.rebuilt_chunks() > 0 {
                        println!("  rebuilt chunks from parity: {}", raid.rebuilt_chunks());
                    }
                    if raid.rebuild_failures() > 0 {
                        println!(
                            "  refused reconstructions (verification failed or impossible): {}",
                            raid.rebuild_failures()
                        );
                    }
                    if !failures.is_empty() {
                        println!("  member failures: {}", failures.len());
                        for f in failures.iter().take(10) {
                            println!(
                                "    member {} offset {:#x} len {}: {}",
                                f.device, f.offset, f.len, f.reason
                            );
                        }
                        if failures.len() > 10 {
                            println!("    ... and {} more", failures.len() - 10);
                        }
                    }
                }
            }

            if is_image {
                let dest = args.dest.ok_or_else(|| {
                    anyhow::anyhow!("raid: --dest is required for the image action")
                })?;
                let parent = dest.parent().unwrap_or_else(|| Path::new("."));
                // The destination must be separated from every member's
                // volume, not just the composite identity.
                for p in &args.member {
                    let src = relift_core::source::FileSource::open(p)
                        .with_context(|| format!("raid: cannot re-open member {}", p.display()))?;
                    // with_context (not a fresh anyhow error) keeps the
                    // UnsafeDestination cause in the chain so exit_code_for
                    // still maps a same-volume refusal to EXIT_UNSAFE.
                    relift_core::safety::validate_destination(&src.identity(), parent)
                        .with_context(|| {
                            format!(
                                "raid: destination is not separated from member {}",
                                p.display()
                            )
                        })?;
                }
                let _ = relift_core::safety::validate_destination(&raid.identity(), parent)?;
                if dest.exists() {
                    anyhow::bail!(
                        "raid: destination {} already exists; refusing to overwrite",
                        dest.display()
                    );
                }
                let dest_display = dest.display().to_string();
                let mut out = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(dest)?;
                // Heap-allocate: a 1 MiB stack array overflowed the Windows
                // main thread before any RAID command logic could run.
                let mut buf = vec![0u8; 1024 * 1024];
                let mut offset = 0u64;
                let total = raid.array_len();
                while offset < total {
                    if cancelled.load(Ordering::Relaxed) {
                        anyhow::bail!("raid: cancelled");
                    }
                    let n = raid.read_at(offset, &mut buf)?;
                    if n == 0 {
                        break;
                    }
                    out.write_all(&buf[..n])?;
                    offset += n as u64;
                }
                out.flush()?;
                let failures = raid.failures();
                let rebuilt = raid.rebuilt_chunks();
                let rebuild_failed = raid.rebuild_failures();
                if json {
                    let value = serde_json::json!({
                        "action": "Image",
                        "level": format!("{:?}", raid.geometry().level),
                        "layout": raid.geometry().layout,
                        "raid_disks": raid.geometry().raid_disks,
                        "chunk_bytes": raid.geometry().chunk_bytes,
                        "array_len": raid.array_len(),
                        "members": raid.member_paths(),
                        "dest": dest_display,
                        "bytes_written": offset,
                        "rebuilt_chunks": rebuilt,
                        "rebuild_failures": rebuild_failed,
                        "failure_count": failures.len(),
                        "complete": failures.is_empty() && rebuild_failed == 0,
                    });
                    print_json(&value)?;
                } else {
                    println!("RAID image");
                    println!(
                        "  level: {:?} layout: {} raid_disks: {} chunk: {}",
                        raid.geometry().level,
                        raid.geometry().layout,
                        raid.geometry().raid_disks,
                        raid.geometry().chunk_bytes
                    );
                    println!("  imaged {} bytes to {}", offset, dest_display);
                    if rebuilt > 0 {
                        println!("  rebuilt {rebuilt} chunk(s) from parity");
                    }
                    if !failures.is_empty() || rebuild_failed > 0 {
                        println!(
                            "  WARNING: {} member failure(s), {rebuild_failed} refused reconstruction(s); \
                             affected ranges are zero-filled unless rebuilt — the output is partial",
                            failures.len()
                        );
                    }
                }
                if failures.is_empty() && rebuild_failed == 0 {
                    return Ok(EXIT_OK);
                }
                return Ok(EXIT_PARTIAL);
            }
            Ok(EXIT_OK)
        }
    }
}

/// Discover and assemble Linux LVM2 volume groups and logical volumes read-only.
fn cmd_lvm(args: LvmArgs, json: bool) -> anyhow::Result<u8> {
    if args
        .pv
        .iter()
        .any(|path| relift_core::source::looks_like_device(path))
    {
        return Err(Error::Unsupported(
            "raw LVM physical volumes are not currently supported; image each member to a separate validated destination and run detection on the images"
                .into(),
        )
        .into());
    }
    let pv_paths: Vec<String> = args
        .pv
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    if pv_paths.is_empty() {
        anyhow::bail!("lvm: at least one --pv is required");
    }

    match args.action {
        LvmAction::Detect => {
            let result = relift_core::lvm2::lvm_detect(&pv_paths)?;
            if json {
                let vgs: Vec<_> = result
                    .vgs
                    .iter()
                    .map(|vg| {
                        serde_json::json!({
                            "name": vg.name,
                            "vg_uuid": vg.vg_uuid,
                            "pv_count": vg.pvs.len(),
                            "lv_count": vg.lvs.len(),
                            "lvs": vg.lvs.iter().map(|lv| serde_json::json!({
                                "name": lv.name,
                                "lv_uuid": lv.lv_uuid,
                                "size": lv.size,
                                "segment_count": lv.segments.len(),
                            })).collect::<Vec<_>>(),
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::json!({
                        "pv_count": result.pvs.len(),
                        "vg_count": result.vgs.len(),
                        "volume_groups": vgs,
                    })
                );
            } else {
                println!(
                    "LVM2 detection: {} PVs, {} VGs",
                    result.pvs.len(),
                    result.vgs.len()
                );
                for pv in &result.pvs {
                    println!(
                        "  PV {} uuid={} data_offset={} data_size={}",
                        pv.device, pv.pv_uuid, pv.data_offset, pv.data_size
                    );
                }
                for vg in &result.vgs {
                    println!(
                        "  VG {} uuid={} pvs={} lvs={}",
                        vg.name,
                        vg.vg_uuid,
                        vg.pvs.len(),
                        vg.lvs.len()
                    );
                    for lv in &vg.lvs {
                        println!(
                            "    LV {} uuid={} size={} segments={}",
                            lv.name,
                            lv.lv_uuid,
                            lv.size,
                            lv.segments.len()
                        );
                    }
                }
            }
            Ok(EXIT_OK)
        }
        LvmAction::Assemble | LvmAction::Scan => {
            let vg_name = args
                .vg
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("lvm: --vg is required for assemble/scan"))?;
            let lv_name = args
                .lv
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("lvm: --lv is required for assemble/scan"))?;

            let result = relift_core::lvm2::lvm_detect(&pv_paths)?;
            let vg = result
                .vgs
                .iter()
                .find(|vg| vg.name == vg_name)
                .ok_or_else(|| anyhow::anyhow!("lvm: volume group {vg_name} not found"))?;

            let lv =
                relift_core::lvm2::find_lv(&result.vgs, vg_name, lv_name).ok_or_else(|| {
                    anyhow::anyhow!("lvm: logical volume {vg_name}/{lv_name} not found")
                })?;

            // Open PV sources in vg.pvs order, capturing their identities for
            // LvSource device_id and destination-safety validation.
            let mut sources: Vec<Box<dyn ReadOnlySource>> = Vec::new();
            let mut pv_identities: Vec<relift_core::source::SourceIdentity> = Vec::new();
            let mut pv_device_ids: Vec<String> = Vec::new();
            for pv in &vg.pvs {
                let path = pv.device.as_str();
                let src = FileSource::open(path)
                    .with_context(|| format!("lvm: cannot open PV {path}"))?;
                let identity = src.identity();
                pv_identities.push(identity.clone());
                pv_device_ids.push(path.to_string());
                sources.push(Box::new(src));
            }

            let cancelled = Arc::new(AtomicBool::new(false));
            let lv_source = relift_core::lvm2::assemble_lv(
                lv,
                vg_name,
                vg,
                sources,
                &pv_device_ids,
                cancelled,
            )?;

            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "vg": vg_name,
                        "lv": lv_name,
                        "size": lv.size,
                        "segment_count": lv.segments.len(),
                        "source": lv_source.identity().path,
                        "device_id": lv_source.device_id,
                    })
                );
            } else {
                println!(
                    "LVM2 assembled: VG={} LV={} size={} segments={}",
                    vg_name,
                    lv_name,
                    lv.size,
                    lv.segments.len()
                );
            }

            if matches!(args.action, LvmAction::Scan) {
                let session = args
                    .session
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("lvm: --session is required for scan"))?;

                // Destination safety: the session directory must not be on the
                // same storage volume as any PV member image. Validate against
                // each PV's storage identity before scanning.
                for (pv, identity) in vg.pvs.iter().zip(pv_identities.iter()) {
                    let _ = relift_core::safety::validate_destination_path(
                        identity,
                        session,
                    )
                    .with_context(|| {
                        format!(
                            "lvm scan session {} is on the same volume as PV {}; choose a session directory on a separate storage volume",
                            session.display(),
                            pv.device
                        )
                    })?;
                }

                let request = relift_core::scan::ScanRequest::new(session);
                let mut progress = |_p: relift_core::scan::ScanProgress| {};
                let header = relift_core::scan::run_scan(&lv_source, &request, &mut progress)?;
                if json {
                    println!("{}", serde_json::to_string(&header)?);
                } else {
                    println!(
                        "lvm: scan complete: status={:?} filesystems={}",
                        header.status,
                        header.filesystems.len()
                    );
                }
            }

            if lv_source.zero_filled() {
                eprintln!(
                    "warning: lvm: assembled LV {}/{} contains zero-filled regions not backed by a readable PV; data overlapping them may be synthetic zeros",
                    vg_name, lv_name
                );
            }

            Ok(EXIT_OK)
        }
    }
}

/// Resolve `--offset`/`--length` against a source, clamping to its bounds.
fn source_window(
    src: &dyn ReadOnlySource,
    offset: Option<&str>,
    length: Option<&str>,
) -> anyhow::Result<(u64, u64)> {
    let offset = offset
        .map(|value| parse_bytes(value, "offset"))
        .transpose()?
        .unwrap_or(0);
    if offset > src.len() {
        anyhow::bail!(
            "offset {} is beyond the end of the source ({} bytes)",
            offset,
            src.len()
        );
    }
    let length = length
        .map(|value| parse_bytes(value, "length"))
        .transpose()?
        .unwrap_or(src.len() - offset)
        .min(src.len() - offset);
    Ok((offset, length))
}

fn cmd_fuzzy(args: FuzzyArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let (offset, length) = source_window(&*src, args.offset.as_deref(), args.length.as_deref())?;
    let algorithm = args.algorithm.algorithm();
    let mut reader = WindowReader::new(&*src, offset, length);
    let digest = fuzzy::hash_reader(algorithm, &mut reader)
        .with_context(|| format!("could not hash {}", args.source.display()))?;

    if let Some(expected) = args.compare.as_deref() {
        let score = fuzzy::compare(algorithm, &digest, expected);
        if json {
            print_json(&serde_json::json!({
                "algorithm": algorithm.as_str(),
                "source": args.source.display().to_string(),
                "offset": offset,
                "length": length,
                "digest": digest,
                "compared_with": expected,
                "score": score,
            }))?;
        } else {
            println!("{score}");
        }
        return Ok(EXIT_OK);
    }

    if let Some(path) = args.against.as_deref() {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("could not read digest file {}", path.display()))?;
        let mut matches = Vec::new();
        for line in text.lines() {
            let Some((label, candidate)) = parse_digest_line(line) else {
                continue;
            };
            let score = fuzzy::compare(algorithm, &digest, &candidate);
            if score < args.min_score {
                continue;
            }
            matches.push(serde_json::json!({
                "label": label,
                "digest": candidate,
                "score": score,
            }));
        }
        matches.sort_by_key(|m| std::cmp::Reverse(m["score"].as_i64().unwrap_or(0)));
        if args.limit != 0 {
            matches.truncate(args.limit);
        }
        if json {
            print_json(&serde_json::json!({
                "algorithm": algorithm.as_str(),
                "source": args.source.display().to_string(),
                "offset": offset,
                "length": length,
                "digest": digest,
                "against": path.display().to_string(),
                "matches": matches,
            }))?;
        } else {
            println!("{digest}");
            if matches.is_empty() {
                eprintln!("no matches at or above score {}", args.min_score);
            }
            for m in &matches {
                println!(
                    "{:>3}  {}  {}",
                    m["score"].as_i64().unwrap_or(0),
                    m["digest"].as_str().unwrap_or(""),
                    m["label"].as_str().unwrap_or("")
                );
            }
        }
        return Ok(EXIT_OK);
    }

    if json {
        print_json(&serde_json::json!({
            "algorithm": algorithm.as_str(),
            "source": args.source.display().to_string(),
            "offset": offset,
            "length": length,
            "digest": digest,
        }))?;
    } else {
        println!("{digest}");
    }
    Ok(EXIT_OK)
}

/// Parse one line of a digest list. Accepts a bare digest or common
/// `label<TAB>digest`, `label,digest` and `label digest` layouts.
fn parse_digest_line(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    for separator in ['\t', ','] {
        if let Some((label, digest)) = line.rsplit_once(separator) {
            let digest = digest.trim();
            if digest.contains(':') {
                return Some((label.trim().to_string(), digest.to_string()));
            }
        }
    }
    if let Some((label, digest)) = line.rsplit_once(char::is_whitespace) {
        let digest = digest.trim();
        if digest.contains(':') {
            return Some((label.trim().to_string(), digest.to_string()));
        }
    }
    Some((String::new(), line.to_string()))
}

fn cmd_sqlite(args: SqliteArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let (offset, length) = source_window(&*src, args.offset.as_deref(), args.length.as_deref())?;
    let options = SqliteOptions {
        include_live: args.live,
        include_schema: args.schema,
        max_records: args.max_records.max(1),
        max_payload: parse_bytes(&args.max_payload, "max-payload")?,
        ..SqliteOptions::default()
    };
    let mut scan = sqlite::carve(&*src, offset, length, &options)?;
    if args.include_wal || args.include_journal {
        if args.source.is_file() {
            if let Some(database) = scan.databases.first().cloned() {
                for (kind, enabled) in [
                    (sqlite::CompanionKind::Wal, args.include_wal),
                    (sqlite::CompanionKind::Journal, args.include_journal),
                ] {
                    if !enabled {
                        continue;
                    }
                    match sqlite::carve_companion_file(&args.source, kind, &database, &options) {
                        Ok(Some(mut companion)) => {
                            let room = options.max_records.saturating_sub(scan.records.len());
                            if companion.records.len() > room {
                                companion.records.truncate(room);
                                companion
                                    .warnings
                                    .push(format!("record limit {} reached", options.max_records));
                            }
                            scan.records.append(&mut companion.records);
                            scan.companions.push(companion);
                        }
                        Ok(None) => eprintln!(
                            "note: no {} companion found for {}",
                            kind.as_str(),
                            args.source.display()
                        ),
                        Err(err) => scan.warnings.push(format!(
                            "{}-{}: {err}",
                            args.source.display(),
                            kind.as_str()
                        )),
                    }
                }
            } else {
                scan.warnings
                    .push("no SQLite database found; companion files were not scanned".into());
            }
        } else {
            scan.warnings
                .push("companion scanning requires a database file path, not a raw device".into());
        }
    }
    if !args.table.is_empty() {
        scan.records.retain(|record| {
            record.table.as_ref().is_some_and(|table| {
                args.table
                    .iter()
                    .any(|want| want.eq_ignore_ascii_case(table))
            })
        });
    }

    if json {
        print_json(&scan.to_json(&options))?;
        return Ok(EXIT_OK);
    }
    for database in &scan.databases {
        println!(
            "database at 0x{:08x}: {} pages scanned, page_size {}, encoding {}, freelist {} pages",
            database.offset,
            database.scanned_pages,
            database.page_size,
            database.encoding.as_str(),
            database.freelist_pages.len()
        );
        for table in &database.tables {
            println!(
                "  table {:<32} root page {:<8} columns: {}",
                table.name,
                table.root_page,
                table.columns.join(", ")
            );
        }
    }
    for companion in &scan.companions {
        println!(
            "{} companion: {} page images scanned, {} carved records",
            companion.kind.as_str(),
            companion.pages_scanned,
            companion.records.len()
        );
        for warning in &companion.warnings {
            eprintln!("warning: {}: {warning}", companion.kind.as_str());
        }
    }
    let shown = if args.limit == 0 {
        scan.records.len()
    } else {
        scan.records.len().min(args.limit)
    };
    for record in scan.records.iter().take(shown) {
        let values = serde_json::to_string(&record.to_json(&options)).unwrap_or_default();
        println!(
            "0x{:08x}  page {:<8} {:<10} {:<24} {}",
            record.cell_offset,
            record.page,
            record.method.as_str(),
            record.table.as_deref().unwrap_or("<unknown>"),
            values
        );
    }
    for warning in &scan.warnings {
        eprintln!("warning: {warning}");
    }
    eprintln!(
        "{} databases, {} carved records ({} live){}",
        scan.databases.len(),
        scan.records.len(),
        scan.records
            .iter()
            .filter(|record| record.method == sqlite::SqliteMethod::Live)
            .count(),
        if shown < scan.records.len() {
            format!("; showing first {shown}, use --limit 0 for all")
        } else {
            String::new()
        }
    );
    Ok(EXIT_OK)
}

fn cmd_salvage(args: SalvageArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let (offset, length) = source_window(&*src, args.offset.as_deref(), args.length.as_deref())?;
    let options = SalvageOptions {
        max_entry_bytes: usize::try_from(parse_bytes(&args.max_entry_bytes, "max-entry-bytes")?)
            .unwrap_or(usize::MAX),
        require_crc: !args.allow_bad_crc,
        max_entries: args.max_entries.max(1),
    };

    if let Some(dest) = args.dest.as_deref() {
        if args.zip {
            let (zip_path, manifest_path, report) =
                salvage::salvage_to_directory(&*src, offset, length, dest, &options)?;
            if json {
                let mut value = report.to_json();
                value["zip"] = serde_json::json!(zip_path.display().to_string());
                value["manifest"] = serde_json::json!(manifest_path.display().to_string());
                print_json(&value)?;
            } else {
                println!(
                    "recovered {} entries to {}",
                    report.entries.len(),
                    zip_path.display()
                );
                println!("manifest: {}", manifest_path.display());
            }
        } else {
            let (paths, report) =
                salvage::salvage_files_to_directory(&*src, offset, length, dest, &options)?;
            if json {
                let mut value = report.to_json();
                value["files"] = serde_json::json!(paths
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>());
                print_json(&value)?;
            } else {
                println!("recovered {} entries into {}", paths.len(), dest.display());
                for path in &paths {
                    println!("  {}", path.display());
                }
            }
        }
        return Ok(EXIT_OK);
    }

    let report = salvage::salvage_zip(&*src, offset, length, &options)?;
    if json {
        print_json(&report.to_json())?;
        return Ok(EXIT_OK);
    }
    for entry in &report.entries {
        println!(
            "0x{:08x}  {:<8} {:>10} -> {:>10}  crc {}  {}",
            entry.offset,
            entry.method.as_str(),
            entry.compressed_size,
            entry.uncompressed_size,
            if entry.crc_ok { "ok" } else { "BAD" },
            entry.name
        );
    }
    for warning in &report.warnings {
        eprintln!("warning: {warning}");
    }
    eprintln!(
        "{} entries, {} bytes recoverable from {} bytes scanned; pass --dest DIR to write them",
        report.entries.len(),
        report.recovered_bytes(),
        report.scanned_bytes
    );
    Ok(EXIT_OK)
}

fn cmd_repair(args: RepairArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let format = match &args.format {
        Some(name) => Some(repair::RepairFormat::parse(name).ok_or_else(|| {
            anyhow::anyhow!(
                "unknown format '{name}'; use jpeg, png, gif, wav, avi, mp4, mov, pdf, or zip"
            )
        })?),
        None => None,
    };

    let options = repair::RepairOptions {
        max_input_bytes: parse_bytes(&args.max_input, "max-input")?,
        format,
        out_name: args.out_name.as_deref().map(|s| s.to_string()),
    };

    let report = repair::repair_source(&*src, args.out_dir.as_deref(), &options)?;

    if json {
        print_json(&report)?;
        return Ok(EXIT_OK);
    }

    println!(
        "repaired {}: {} -> {} bytes, changed={}",
        report.format, report.input_size, report.output_size, report.changed
    );
    if let Some(output) = &report.output {
        println!("wrote: {output}");
    }
    if let Some(decoded) = report.input_decodes {
        println!("input decodes: {decoded}");
    }
    if let Some(decoded) = report.output_decodes {
        println!("output decodes: {decoded}");
    }
    for note in &report.notes {
        println!("note: {} — {}", note.kind, note.detail);
    }
    for warning in &report.warnings {
        eprintln!("warning: {warning}");
    }
    Ok(EXIT_OK)
}

fn cmd_entropy(args: EntropyArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let (offset, length) = source_window(&*src, args.offset.as_deref(), args.length.as_deref())?;
    let options = EntropyOptions {
        block_size: args.block_size.max(64),
        max_blocks: args.max_blocks.max(1),
        ..EntropyOptions::default()
    };
    let map = entropy::analyze(&*src, offset, length, &options)?;

    let html_path = if let Some(path) = args.html.as_deref() {
        let label = args.source.display().to_string();
        // Auxiliary output goes through the same evidence-safety preflight as
        // recovery: the parent must be a separate volume/disk and the path may
        // never name the source itself. The file is created new, never
        // truncated, so the source image cannot be destroyed by this flag.
        let identity = src.identity();
        let out = relift_core::safety::create_auxiliary_file(&identity, path)?;
        let mut writer = std::io::BufWriter::new(out.file);
        writer.write_all(entropy::render_html(&map, &label).as_bytes())?;
        writer.flush()?;
        Some(out.path.display().to_string())
    } else {
        None
    };

    if json {
        let mut value = map.to_json();
        value["html"] = serde_json::json!(html_path);
        print_json(&value)?;
        return Ok(EXIT_OK);
    }

    println!(
        "entropy window 0x{:x}..0x{:x} ({} blocks of {} bytes)",
        map.window_offset,
        map.window_offset + map.window_length,
        map.blocks.len(),
        map.block_size
    );
    println!(
        "  mean {:.3} bits/byte; high runs {}; low runs {}; zero runs {}",
        map.mean_entropy, map.high_run_count, map.low_run_count, map.zero_run_count
    );
    println!("  histogram (0.5-bit bins): {:?}", map.histogram);
    if let Some(path) = html_path.as_deref() {
        println!("  html: {path}");
    }
    for (label, runs) in [
        ("high-entropy", &map.high_runs),
        ("zero-filled", &map.zero_runs),
    ] {
        if runs.is_empty() {
            continue;
        }
        let mut sorted = runs.clone();
        sorted.sort_by_key(|run| std::cmp::Reverse(run.end - run.start));
        println!("  largest {label} runs:");
        for run in sorted.iter().take(10) {
            println!(
                "    0x{:08x}..0x{:08x}  {} bytes ({} blocks)",
                run.start,
                run.end,
                run.end - run.start,
                run.blocks
            );
        }
    }
    if !args.summary {
        let shown = if args.limit == 0 {
            map.blocks.len()
        } else {
            map.blocks.len().min(args.limit)
        };
        for block in map.blocks.iter().take(shown) {
            println!(
                "  0x{:08x}  {:.3} bits/byte  {} bytes",
                block.offset, block.entropy, block.length
            );
        }
        if shown < map.blocks.len() {
            eprintln!("showing first {shown} blocks; use --limit 0 for all");
        }
    }
    Ok(EXIT_OK)
}

fn cmd_fs_check(args: FsCheckArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let (offset, length) = source_window(&*src, args.offset.as_deref(), args.length.as_deref())?;

    // Resolve the volume to check: a partition-table index, or the manual
    // window / whole-source default.
    let volume = if let Some(index) = args.volume {
        let table = relift_core::partitions::read_partition_table(&*src)?;
        let vol = table
            .volumes
            .iter()
            .find(|v| v.index == index)
            .ok_or_else(|| anyhow::anyhow!("volume {index} does not exist"))?;
        VolumeRef::new(vol.offset, vol.length)
    } else {
        VolumeRef::new(offset, length)
    };

    let report = relift_core::fscheck::check_volume(&*src, &volume)?;

    if args.repair_plan {
        let plan = relift_core::fscheck::plan_boot_repair(&*src, &volume)?;
        let bundle = match &args.out_dir {
            Some(out_dir) => Some(
                relift_core::fscheck::export_boot_repair_bundle(&*src, &plan, out_dir)
                    .context("could not export the boot repair bundle")?,
            ),
            None => None,
        };
        if json {
            let mut value = serde_json::json!({
                "check": report,
                "repair_plan": plan,
            });
            if let Some(bundle) = &bundle {
                value["bundle"] = serde_json::json!({
                    "output_directory": bundle.output_directory.to_string_lossy(),
                    "manifest": bundle.manifest.to_string_lossy(),
                    "patch_files": bundle
                        .patch_files
                        .iter()
                        .map(|p| p.to_string_lossy().to_string())
                        .collect::<Vec<_>>(),
                });
            }
            print_json(&value)?;
            return Ok(EXIT_OK);
        }
        print_fs_check_report(&report);
        print_boot_repair_plan(&plan);
        if let Some(bundle) = &bundle {
            println!();
            println!(
                "boot repair bundle exported to {} (create-new; the source was not modified)",
                bundle.output_directory.display()
            );
            println!("  manifest: {}", bundle.manifest.display());
            for patch_file in &bundle.patch_files {
                println!("  patch:    {}", patch_file.display());
            }
        }
        return Ok(EXIT_OK);
    }

    if json {
        print_json(&report)?;
        return Ok(EXIT_OK);
    }

    print_fs_check_report(&report);
    Ok(EXIT_OK)
}

fn print_fs_check_report(report: &relift_core::fscheck::FsCheckReport) {
    println!(
        "fs-check: {} at volume offset {:#x} (length {} bytes)",
        report.kind, report.volume_offset, report.volume_length
    );
    println!("verdict: {}", report.verdict);
    for copy in &report.copies {
        let status = if copy.intact { "intact" } else { "DAMAGED" };
        println!(
            "  [{}] {} (offset {:#x}): {}",
            status, copy.label, copy.offset, copy.summary
        );
        if let Some(failure) = &copy.failure {
            println!("        reason: {failure}");
        }
    }
    println!(
        "summary: {}/{} copy(s) intact; {}.",
        report.copies.iter().filter(|c| c.intact).count(),
        report.copies.len(),
        report.verdict
    );
}

fn print_boot_repair_plan(plan: &relift_core::fscheck::BootRepairPlan) {
    println!();
    if plan.actions.is_empty() {
        println!("boot repair plan: no repair proposed ({})", plan.kind);
        for warning in &plan.warnings {
            println!("  note: {warning}");
        }
        return;
    }
    println!(
        "boot repair plan: {} at volume offset {:#x} (read-only; nothing is written to the source)",
        plan.kind, plan.volume_offset
    );
    for (index, action) in plan.actions.iter().enumerate() {
        println!("  action {}: {}", index + 1, action.description);
        println!("    target: {:#x} (damaged primary)", action.target_offset);
        println!("    source: {:#x} (validated backup)", action.source_offset);
        println!("    length: {} bytes", action.bytes_len);
        println!("    sha256: {}", action.proposed_sha256);
    }
    for warning in &plan.warnings {
        println!("  note: {warning}");
    }
    println!(
        "  review the plan, verify the source identity and the SHA-256 above, then apply the copy with a validated external tool only to a separate copy — never in place on original evidence."
    );
}

fn cmd_vss(args: VssArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let (offset, length) = source_window(&*src, args.offset.as_deref(), args.length.as_deref())?;
    let volume = if let Some(index) = args.volume {
        let table = relift_core::partitions::read_partition_table(&*src)?;
        let vol = table
            .volumes
            .iter()
            .find(|v| v.index == index)
            .ok_or_else(|| anyhow::anyhow!("volume {index} does not exist"))?;
        VolumeRef::new(vol.offset, vol.length)
    } else {
        VolumeRef::new(offset, length)
    };

    let catalog = relift_core::vss::VssCatalog::read(&*src, &volume)?;

    let Some(store_index) = args.store else {
        if json {
            let mut value = serde_json::to_value(&catalog)?;
            value["source"] = serde_json::json!(args.source.display().to_string());
            value["volume_offset"] = serde_json::json!(volume.offset);
            value["volume_length"] = serde_json::json!(volume.length);
            print_json(&value)?;
        } else {
            print_vss_catalog(&catalog, volume.offset, volume.length);
        }
        return Ok(EXIT_OK);
    };

    let source_identity = src.identity();
    let snapshot = catalog.open_snapshot(src, &volume, store_index)?;
    let complete = snapshot.is_complete();
    let problems = snapshot.problems().to_vec();
    if args.out.is_some() && !complete {
        let details: Vec<String> = problems
            .iter()
            .map(|problem| {
                format!(
                    "{} at {:#x}: {}",
                    problem.kind, problem.offset, problem.detail
                )
            })
            .collect();
        bail!(
            "refusing to export shadow copy {store_index}: its reconstruction metadata is incomplete or inconsistent ({}); {}",
            details.join("; "),
            "nothing was written"
        );
    }

    let mut output = None;
    if let Some(out_path) = &args.out {
        let created = relift_core::safety::create_auxiliary_file(&source_identity, out_path)
            .with_context(|| {
                format!(
                    "refusing to write reconstructed snapshot to {} (use a new path on a separate storage volume)",
                    out_path.display()
                )
            })?;
        let mut file = created.file;
        let (written, digest) = match relift_core::vss::write_snapshot_to(&snapshot, &mut file) {
            Ok(result) => result,
            Err(error) => {
                let _ = std::fs::remove_file(&created.path);
                return Err(error).context("could not write reconstructed snapshot");
            }
        };
        if let Err(error) = file.sync_all() {
            let _ = std::fs::remove_file(&created.path);
            return Err(error).context("could not sync reconstructed snapshot");
        }
        output = Some(serde_json::json!({
            "path": created.path,
            "bytes_written": written,
            "sha256": digest,
        }));
    }

    let snapshot_info = catalog.snapshots.get(store_index);
    if json {
        print_json(&serde_json::json!({
            "source": args.source.display().to_string(),
            "volume_offset": volume.offset,
            "volume_length": volume.length,
            "store": store_index,
            "snapshot": snapshot_info,
            "volume_size": snapshot.len(),
            "block_descriptors": snapshot.block_descriptor_count(),
            "complete": complete,
            "problems": problems,
            "output": output,
        }))?;
        return Ok(EXIT_OK);
    }

    println!(
        "vss shadow copy {store_index}: {} bytes, {} block descriptor(s) from its own store",
        snapshot.len(),
        snapshot.block_descriptor_count()
    );
    if let Some(info) = snapshot_info {
        if let Some(time) = &info.creation_time {
            println!("  creation time: {time}");
        }
        println!("  store id:      {}", info.store_id);
        if let Some(details) = &info.info {
            println!("  copy id:       {}", details.copy_id);
            println!(
                "  machine:       {} (service host {})",
                details.operating_machine, details.service_machine
            );
        }
    }
    if complete {
        println!("  reconstruction metadata: complete");
    } else {
        println!(
            "  reconstruction metadata: INCOMPLETE ({} problem(s))",
            problems.len()
        );
        for problem in &problems {
            println!(
                "    [{}] at {:#x}: {}",
                problem.kind, problem.offset, problem.detail
            );
        }
    }
    if let Some(out) = &output {
        println!(
            "  written:       {} ({} bytes, sha256 {})",
            out["path"].as_str().unwrap_or(""),
            out["bytes_written"].as_u64().unwrap_or(0),
            out["sha256"].as_str().unwrap_or("")
        );
        println!(
            "  next: scan the exported image (it is the snapshot view; the original source was not modified)"
        );
    }
    Ok(EXIT_OK)
}

fn print_vss_catalog(catalog: &relift_core::vss::VssCatalog, offset: u64, length: u64) {
    if !catalog.present {
        println!(
            "no VSS volume header found at offset {:#x} (relative to the volume at {offset:#x}, length {length} bytes)",
            relift_core::vss::VOLUME_HEADER_OFFSET
        );
        return;
    }
    let Some(header) = &catalog.header else {
        return;
    };
    println!(
        "vss: volume at offset {offset:#x} (length {length} bytes), header version {}, catalog at {:#x}",
        header.version, header.catalog_offset
    );
    println!(
        "  volume id:  {} (storage volume {})",
        header.volume_id, header.storage_volume_id
    );
    println!(
        "  snapshots:  {} (index 0 is the oldest)",
        catalog.snapshots.len()
    );
    for snapshot in &catalog.snapshots {
        let when = snapshot
            .creation_time
            .as_deref()
            .unwrap_or("(unknown creation time)");
        println!(
            "  [{}] {when}  volume {} bytes  store {}",
            snapshot.index, snapshot.volume_size, snapshot.store_id
        );
        if let Some(store) = &snapshot.store {
            println!(
                "      block list {:#x}, header {:#x}, bitmap {:#x}{}",
                store.block_list_offset,
                store.header_offset,
                store.bitmap_offset,
                store
                    .previous_bitmap_offset
                    .map(|value| format!(", previous bitmap {value:#x}"))
                    .unwrap_or_default()
            );
        } else {
            println!("      no store entry in the catalog");
        }
        if let Some(info) = &snapshot.info {
            println!(
                "      copy id {}  context {}  provider {}  flags {:#x} ({})",
                info.copy_id,
                info.context,
                info.provider,
                info.attribute_flags,
                info.attribute_names.join(", ")
            );
            println!(
                "      machine: {} (service host {})",
                info.operating_machine, info.service_machine
            );
        }
    }
    for problem in &catalog.problems {
        println!(
            "  problem [{}] at {:#x}: {}",
            problem.kind, problem.offset, problem.detail
        );
    }
    println!(
        "use `relift vss <source> [--volume N | --offset B --length B] --store INDEX --out <snapshot.img>` to export a shadow copy"
    );
}

fn cmd_winartifacts(args: WinArtifactsArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let (offset, length) = source_window(&*src, args.offset.as_deref(), args.length.as_deref())?;
    let options = WinArtifactOptions {
        max_records: args.max_records.max(1),
        min_year: args.min_year,
        max_year: args.max_year,
    };
    let scan = winart::scan(&*src, offset, length, &options)?;
    if json {
        print_json(&scan.to_json())?;
        return Ok(EXIT_OK);
    }
    if scan.recyclebin.is_empty() && scan.usn.is_empty() {
        eprintln!("no Windows deletion artifacts found in the window");
    }
    for entry in &scan.recyclebin {
        println!(
            "0x{:08x}  $I v{}  {:>12} bytes  {}  {}",
            entry.offset,
            entry.version,
            entry.original_size,
            entry
                .deleted_at
                .as_ref()
                .map(|time| time.iso.as_str())
                .unwrap_or("<no timestamp>"),
            entry.original_path
        );
    }
    for record in &scan.usn {
        println!(
            "0x{:08x}  USN v{}.{}  {}  ref {:x}  parent {:x}  {}",
            record.offset,
            record.major,
            record.minor,
            record
                .timestamp
                .as_ref()
                .map(|time| time.iso.as_str())
                .unwrap_or("<no timestamp>"),
            record.file_reference,
            record.parent_reference,
            record.name
        );
        if !record.reason_names.is_empty() {
            println!("             reasons: {}", record.reason_names.join(", "));
        }
    }
    for warning in &scan.warnings {
        eprintln!("warning: {warning}");
    }
    eprintln!(
        "{} recycle-bin records, {} USN records ({} deletions)",
        scan.recyclebin.len(),
        scan.usn.len(),
        scan.usn
            .iter()
            .filter(|record| record.is_deletion())
            .count()
    );
    Ok(EXIT_OK)
}

/// Serve a local, read-only HTTP API and web UI over a recovery session.
///
/// Routes:
///   GET /                     Embedded web UI (no network assets, no telemetry)
///   GET /api                  API index (JSON)
///   GET /session              Session header (source, filesystems, summary)
///   GET /candidates           Paginated candidate list. Supports `q`, `state`,
///                             `min_confidence`, `filter`, `sort`, `order`,
///                             `limit`, `cursor` and `brief=1`.
///   GET /candidates/:id       Single candidate by id
///   GET /candidates/:id/content
///                             Logical file bytes with HTTP Range support
///   GET /raw?path=            Recovered file with HTTP Range support
///   HEAD                      Same routes without a response body
///
/// The server binds to 127.0.0.1 by default, never writes to the evidence, and
/// reopens the recorded source read-only for content requests.
fn cmd_serve(args: ServeArgs, _json: bool) -> anyhow::Result<u8> {
    let session_dir = match &args.session {
        Some(path) => path.clone(),
        None => std::env::current_dir()?.join("session"),
    };
    if !session_dir.is_dir() {
        anyhow::bail!("session directory {} does not exist", session_dir.display());
    }
    let session_header = load_header(&session_dir)?;
    ensure_raw_device_consent(Path::new(&session_header.source.path))?;
    let listen: std::net::SocketAddr = args
        .listen
        .parse()
        .with_context(|| format!("invalid numeric listen address {}", args.listen))?;
    if !listen.ip().is_loopback() {
        bail!(
            "relift serve is local-only and refuses non-loopback address {listen}; \
             use an authenticated SSH tunnel for remote access"
        );
    }
    let listener =
        TcpListener::bind(listen).with_context(|| format!("could not bind to {listen}"))?;
    eprintln!(
        "relift serve: web UI http://{}/  API http://{}/api  (session: {})",
        listen,
        listen,
        session_dir.display()
    );
    eprintln!("read-only: no endpoint writes to the source or the session");
    eprintln!("local-only: non-loopback listeners and cross-site browser requests are refused");
    eprintln!("press Ctrl+C to stop");
    let session_dir = Arc::new(session_dir);
    let raw_consent = raw_device_consent_given();
    let active = Arc::new(AtomicUsize::new(0));
    const MAX_CONNECTIONS: usize = 32;
    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                if stream
                    .peer_addr()
                    .map(|address| !address.ip().is_loopback())
                    .unwrap_or(true)
                {
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    continue;
                }
                #[allow(deprecated)]
                let connection_claimed = active
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                        (count < MAX_CONNECTIONS).then_some(count + 1)
                    })
                    .is_ok();
                if !connection_claimed {
                    let _ = respond(
                        &mut stream,
                        503,
                        "text/plain; charset=utf-8",
                        b"too many local connections; retry shortly",
                    );
                    continue;
                }
                let session_dir = Arc::clone(&session_dir);
                let active = Arc::clone(&active);
                // A bounded worker set allows the UI's parallel preview requests
                // without letting a web page exhaust process threads or memory.
                std::thread::spawn(move || {
                    let _raw_consent = RawConsentScope::new(raw_consent);
                    struct ConnectionGuard(Arc<AtomicUsize>);
                    impl Drop for ConnectionGuard {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    let _guard = ConnectionGuard(active);
                    let mut stream = stream;
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(15)));
                    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(30)));
                    let mut head_only = false;
                    if let Err(e) =
                        handle_http_connection(&mut stream, &session_dir, &mut head_only)
                    {
                        let _ = respond_with(
                            &mut stream,
                            500,
                            "text/plain; charset=utf-8",
                            &[],
                            b"internal server error",
                            head_only,
                        );
                        eprintln!("serve error: {e}");
                    }
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                });
            }
            Err(e) => eprintln!("serve connection error: {e}"),
        }
    }
    Ok(EXIT_OK)
}

/// Embedded single-file UI. Keeping it in the binary means the server works
/// offline and cannot load third-party scripts.
const WEB_UI: &str = include_str!("webui.html");

/// Read one HTTP line without allowing a peer to grow memory without bound.
fn read_http_line(reader: &mut dyn BufRead, max: usize) -> std::io::Result<String> {
    let mut bytes = Vec::with_capacity(256);
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        let newline = available.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(available.len(), |position| position + 1);
        if bytes.len().saturating_add(take) > max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP line exceeds the configured limit",
            ));
        }
        bytes.extend_from_slice(&available[..take]);
        let done = newline.is_some();
        reader.consume(take);
        if done {
            break;
        }
    }
    String::from_utf8(bytes)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "HTTP is not UTF-8"))
}

/// Only numeric loopback addresses and localhost are accepted in `Host`.
/// Rejecting arbitrary hostnames blocks DNS-rebinding access to recovered data.
fn is_not_loopback_host(host: &str) -> bool {
    let host = host.trim();
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" {
        return false;
    }
    if let Some(port) = lower.strip_prefix("localhost:") {
        return port.parse::<u16>().is_err();
    }
    if let Ok(address) = host.parse::<std::net::SocketAddr>() {
        return !address.ip().is_loopback();
    }
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return !address.is_loopback();
    }
    true
}

/// Reopen only the source recorded by this session and verify its identity.
/// URL parameters must never turn the local UI into an arbitrary file/device
/// reader, and a replaced image must not be combined with stale candidates.
fn open_recorded_source(
    session_dir: &Path,
    requested: Option<&str>,
) -> anyhow::Result<Box<dyn ReadOnlySource>> {
    let header = load_header(session_dir)?;
    let recorded = header.source.path.as_str();
    if let Some(requested) = requested.filter(|value| !value.is_empty()) {
        let same = requested == recorded
            || match (
                std::fs::canonicalize(requested),
                std::fs::canonicalize(recorded),
            ) {
                (Ok(requested), Ok(recorded)) => requested == recorded,
                _ => false,
            };
        if !same {
            bail!("requested source is not the source recorded by this session");
        }
    }
    let source = open_source_cli(Path::new(recorded))
        .with_context(|| format!("could not reopen source {recorded}"))?;
    relift_core::source::ensure_same_source(&header.source, &source.identity())
        .context("recorded source no longer matches this session")?;
    Ok(source)
}

/// Resolve a raw preview path only when it is a current output recorded in the
/// session's recovery log and still confined to the recorded destination.
fn recorded_recovery_output(session_dir: &Path, requested: &str) -> anyhow::Result<PathBuf> {
    let header = load_header(session_dir)?;
    let destination = header
        .destination
        .ok_or_else(|| anyhow::anyhow!("session has no recorded recovery destination"))?;
    let requested = confined_output_path(Path::new(&destination), Path::new(requested))?;
    let log_path = session_dir.join(relift_core::session::RECOVERED_FILE);
    let log = File::open(&log_path)
        .with_context(|| format!("could not open recovery log {}", log_path.display()))?;
    for line in BufReader::new(log).lines() {
        let line = line?;
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        let Some(output) = value.get("output_path").and_then(|path| path.as_str()) else {
            continue;
        };
        if confined_output_path(Path::new(&destination), Path::new(output))
            .is_ok_and(|output| output == requested)
        {
            return Ok(requested);
        }
    }
    bail!("path is not a file recorded by this session's recovery log")
}

fn handle_http_connection(
    stream: &mut TcpStream,
    session_dir: &Path,
    head_only_out: &mut bool,
) -> anyhow::Result<()> {
    let mut reader = BufReader::new(&mut *stream);
    let request_line = match read_http_line(&mut reader, 8 * 1024) {
        Ok(line) => line,
        Err(_) => {
            return respond(
                stream,
                400,
                "text/plain; charset=utf-8",
                b"malformed or oversized HTTP request line",
            )
        }
    };
    if request_line.is_empty() {
        return Ok(());
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let head_only = method == "HEAD";
    *head_only_out = head_only;
    // Once the method is known, every response (including parsing and routing
    // errors) uses the same headers as GET but never writes a body for HEAD.
    let respond = |stream: &mut TcpStream,
                   status: u16,
                   content_type: &str,
                   body: &[u8]|
     -> anyhow::Result<()> {
        respond_with(stream, status, content_type, &[], body, head_only)
    };
    let target = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("");
    if parts.next().is_some()
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || !target.starts_with('/')
    {
        return respond(
            stream,
            400,
            "text/plain; charset=utf-8",
            b"unsupported HTTP request line",
        );
    }
    let mut range_header: Option<String> = None;
    let mut host: Option<String> = None;
    let mut fetch_site: Option<String> = None;
    let mut header_bytes = 0usize;
    let mut headers_complete = false;
    for _ in 0..100 {
        let line = match read_http_line(&mut reader, 16 * 1024) {
            Ok(line) => line,
            Err(_) => {
                return respond(
                    stream,
                    400,
                    "text/plain; charset=utf-8",
                    b"malformed or oversized HTTP header",
                )
            }
        };
        header_bytes = header_bytes.saturating_add(line.len());
        if header_bytes > 64 * 1024 {
            return respond(
                stream,
                431,
                "text/plain; charset=utf-8",
                b"HTTP headers are too large",
            );
        }
        if line.is_empty() || line == "\r\n" || line == "\n" {
            headers_complete = true;
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            if name.eq_ignore_ascii_case("range") {
                range_header = Some(value.to_string());
            } else if name.eq_ignore_ascii_case("host") {
                host = Some(value.to_string());
            } else if name.eq_ignore_ascii_case("sec-fetch-site") {
                fetch_site = Some(value.to_string());
            }
        }
    }
    if !headers_complete {
        return respond(
            stream,
            431,
            "text/plain; charset=utf-8",
            b"too many HTTP headers",
        );
    }
    if host.as_deref().is_none_or(is_not_loopback_host) {
        return respond(
            stream,
            403,
            "text/plain; charset=utf-8",
            b"Host must name a loopback interface; DNS-rebound requests are refused",
        );
    }
    if fetch_site.as_deref().is_some_and(|site| {
        !matches!(
            site.to_ascii_lowercase().as_str(),
            "same-origin" | "same-site" | "none"
        )
    }) {
        return respond(
            stream,
            403,
            "text/plain; charset=utf-8",
            b"cross-site browser requests are refused",
        );
    }
    if method != "GET" && method != "HEAD" {
        return respond(
            stream,
            405,
            "text/plain; charset=utf-8",
            b"method not allowed",
        );
    }
    let (path, query) = split_query(&target);
    let query = match FormQuery::parse(query) {
        Ok(query) => query,
        Err(error) => return respond(stream, 400, "text/plain; charset=utf-8", error.as_bytes()),
    };
    match path {
        "/" | "/index.html" => respond_with(
            stream,
            200,
            "text/html; charset=utf-8",
            &[("Cache-Control", "no-store".to_string())],
            WEB_UI.as_bytes(),
            head_only,
        ),
        "/api" => {
            let body = serde_json::to_string_pretty(&serde_json::json!({
                "name": "relift",
                "version": VERSION,
                "schema": SCHEMA_VERSION,
                "read_only": true,
                "ui": "/",
                "endpoints": [
                    "/session",
                    "/candidates",
                    "/candidates/:id",
                    "/candidates/:id/content",
                    "/raw?path=",
                    "/preview?path=",
                    "/evtx?source=",
                    "/yara?source="
                ],
            }))?;
            respond(stream, 200, "application/json", body.as_bytes())
        }
        "/session" => {
            let header = load_header(session_dir)
                .with_context(|| format!("could not load session {}", session_dir.display()))?;
            let body = serde_json::to_string_pretty(&header)?;
            respond(stream, 200, "application/json", body.as_bytes())
        }
        "/candidates" => {
            let limit: usize = query_param(&query, "limit")
                .and_then(|v| v.parse().ok())
                .unwrap_or(100)
                .clamp(1, 2000);
            let cursor = query_param(&query, "cursor")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            let brief = query_param(&query, "brief") == Some("1");
            let filters: Vec<String> = query_params(&query, "filter")
                .into_iter()
                .map(str::to_owned)
                .collect();
            let filter = match CandidateFilter::parse_all(&filters) {
                Ok(filter) => filter,
                Err(error) => {
                    return respond(
                        stream,
                        400,
                        "text/plain; charset=utf-8",
                        format!("invalid filter: {error}").as_bytes(),
                    )
                }
            };
            let needle = query_param(&query, "q")
                .map(|q| q.to_lowercase())
                .filter(|q| !q.is_empty());
            let state_filter = query_param(&query, "state");
            let min_confidence = query_param(&query, "min_confidence")
                .map(parse_confidence_label)
                .transpose();
            let min_confidence = match min_confidence {
                Ok(value) => value,
                Err(error) => {
                    return respond(
                        stream,
                        400,
                        "text/plain; charset=utf-8",
                        error.to_string().as_bytes(),
                    )
                }
            };
            let sort = query_param(&query, "sort").unwrap_or("id");
            let order = query_param(&query, "order").unwrap_or("asc");
            let mut candidates =
                load_candidates(session_dir).with_context(|| "could not read candidates")?;
            if let Some(filter) = &filter {
                candidates.retain(|candidate| filter.matches(candidate));
            }
            if let Some(needle) = &needle {
                candidates.retain(|candidate| {
                    candidate.name.to_lowercase().contains(needle)
                        || candidate.path.to_lowercase().contains(needle)
                });
            }
            if let Some(state) = state_filter {
                candidates.retain(|candidate| candidate.state.as_str() == state);
            }
            if let Some(min) = min_confidence {
                candidates.retain(|candidate| {
                    confidence_rank(candidate.confidence.label) >= confidence_rank(min)
                });
            }
            sort_candidates(&mut candidates, sort, order);
            let total = candidates.len();
            let end = cursor.saturating_add(limit).min(total);
            let page: Vec<serde_json::Value> = candidates
                .get(cursor..end)
                .unwrap_or(&[])
                .iter()
                .map(|candidate| {
                    if brief {
                        candidate_brief(candidate)
                    } else {
                        serde_json::to_value(candidate).unwrap_or_default()
                    }
                })
                .collect();
            let body = serde_json::to_string_pretty(&serde_json::json!({
                "total": total,
                "start": cursor.min(total),
                "returned": page.len(),
                "next_cursor": if end < total { Some(end.to_string()) } else { None::<String> },
                "brief": brief,
                "candidates": page,
            }))?;
            respond(stream, 200, "application/json", body.as_bytes())
        }
        path if path.starts_with("/candidates/") => {
            let rest = &path["/candidates/".len()..];
            let (id_text, want_content) = match rest.strip_suffix("/content") {
                Some(id) => (id, true),
                None => (rest, false),
            };
            let id = match id_text.parse::<u64>() {
                Ok(id) => id,
                Err(_) => {
                    return respond(
                        stream,
                        400,
                        "text/plain; charset=utf-8",
                        b"candidate id must be a number",
                    )
                }
            };
            let candidates =
                load_candidates(session_dir).with_context(|| "could not read candidates")?;
            let Some(candidate) = candidates.iter().find(|c| c.id == id) else {
                return respond(
                    stream,
                    404,
                    "text/plain; charset=utf-8",
                    b"candidate not found",
                );
            };
            if !want_content {
                let body = serde_json::to_string_pretty(candidate)?;
                return respond(stream, 200, "application/json", body.as_bytes());
            }
            if candidate.data.is_none() {
                return respond(
                    stream,
                    404,
                    "text/plain; charset=utf-8",
                    b"candidate has no locatable content",
                );
            }
            let range = match resolve_byte_range(
                range_header.as_deref(),
                candidate.size,
                relift_core::content::MAX_RANGE_READ,
            ) {
                Ok(range) => range,
                Err(error) => {
                    return respond_with(
                        stream,
                        416,
                        "text/plain; charset=utf-8",
                        &[("Content-Range", format!("bytes */{}", candidate.size))],
                        error.as_bytes(),
                        head_only,
                    )
                }
            };
            let source = open_recorded_source(session_dir, None)?;
            let bytes = match relift_core::content::read_candidate_range(
                &*source,
                session_dir,
                candidate,
                range.start,
                range.length,
            ) {
                Ok(bytes) => bytes,
                Err(error) => {
                    return respond(
                        stream,
                        500,
                        "text/plain; charset=utf-8",
                        format!("could not read candidate content: {error}").as_bytes(),
                    )
                }
            };
            respond_range(
                stream,
                range,
                content_type_for_format(&candidate.format),
                &bytes,
                head_only,
            )
        }
        "/raw" => {
            let path =
                query_param(&query, "path").ok_or_else(|| anyhow::anyhow!("missing ?path="))?;
            let file_path = recorded_recovery_output(session_dir, path)?;
            let metadata = match std::fs::metadata(&file_path) {
                Ok(metadata) if metadata.is_file() => metadata,
                _ => return respond(stream, 404, "text/plain; charset=utf-8", b"file not found"),
            };
            let range = match resolve_byte_range(
                range_header.as_deref(),
                metadata.len(),
                256 * 1024 * 1024,
            ) {
                Ok(range) => range,
                Err(error) => {
                    return respond_with(
                        stream,
                        416,
                        "text/plain; charset=utf-8",
                        &[("Content-Range", format!("bytes */{}", metadata.len()))],
                        error.as_bytes(),
                        head_only,
                    )
                }
            };
            let mut file = File::open(&file_path)?;
            file.seek(SeekFrom::Start(range.start))?;
            let content_type = content_type_for_path(&file_path);
            let headers = range_headers(&range, metadata.len());
            write_headers(
                stream,
                range.status(metadata.len()),
                content_type,
                &headers,
                range.length,
            )?;
            if !head_only {
                let mut limited = file.take(range.length);
                std::io::copy(&mut limited, stream)?;
            }
            Ok(())
        }
        "/preview" => {
            let path =
                query_param(&query, "path").ok_or_else(|| anyhow::anyhow!("missing ?path="))?;
            let max_bytes: u64 = query_param(&query, "max_bytes")
                .and_then(parse_size)
                .unwrap_or(1_048_576);
            let path = recorded_recovery_output(session_dir, path)?;
            let preview = preview::preview_file(&path, max_bytes)
                .with_context(|| format!("could not preview {}", path.display()))?;
            let body = serde_json::to_string_pretty(&preview)?;
            respond(stream, 200, "application/json", body.as_bytes())
        }
        "/evtx" => {
            let source =
                query_param(&query, "source").ok_or_else(|| anyhow::anyhow!("missing ?source="))?;
            let offset: u64 = query_param(&query, "offset")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let length: u64 = query_param(&query, "length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(64 * 1024 * 1024);
            let src = open_recorded_source(session_dir, Some(source))?;
            let (offset, length) =
                source_window(&*src, Some(&offset.to_string()), Some(&length.to_string()))?;
            let buf = src.read_vec(offset, length)?;
            let buffer_source = relift_core::source::BufferSource::new(buf);
            let scan = winartifacts::scan(&buffer_source)?;
            let evtx: Vec<_> = scan
                .artifacts
                .into_iter()
                .filter(|a| matches!(a.kind, winartifacts::ArtifactKind::EvtxRecord))
                .collect();
            let body = serde_json::to_string_pretty(&serde_json::json!({
                "source": source,
                "offset": offset,
                "records": evtx,
            }))?;
            respond(stream, 200, "application/json", body.as_bytes())
        }
        "/yara" => {
            let source =
                query_param(&query, "source").ok_or_else(|| anyhow::anyhow!("missing ?source="))?;
            let max_matches: usize = query_param(&query, "max_matches")
                .and_then(|v| v.parse().ok())
                .unwrap_or(10);
            let src = open_recorded_source(session_dir, Some(source))?;
            let rules = yara::compile_rules(&[])?;
            let res = yara::scan_source(&rules, &*src, 4 * 1024 * 1024, max_matches)?;
            let body = serde_json::to_string_pretty(&yara::to_json(&res))?;
            respond(stream, 200, "application/json", body.as_bytes())
        }
        _ => respond(stream, 404, "text/plain; charset=utf-8", b"not found"),
    }
}

/// Compact candidate JSON for list views: no byte-run payloads.
fn candidate_brief(candidate: &relift_core::candidate::Candidate) -> serde_json::Value {
    serde_json::json!({
        "id": candidate.id,
        "name": candidate.name,
        "path": candidate.path,
        "size": candidate.size,
        "format": candidate.format,
        "category": candidate.category.as_str(),
        "method": candidate.method.as_str(),
        "state": candidate.state.as_str(),
        "confidence": candidate.confidence.label.as_str(),
        "score": candidate.confidence.score,
        "complete": candidate.complete,
        "filesystem": candidate.filesystem,
        "modified": candidate.modified,
        "entropy": candidate.entropy,
    })
}

fn parse_confidence_label(value: &str) -> anyhow::Result<relift_core::candidate::ConfidenceLabel> {
    match value.to_ascii_lowercase().as_str() {
        "verified" => Ok(relift_core::candidate::ConfidenceLabel::Verified),
        "likely" => Ok(relift_core::candidate::ConfidenceLabel::Likely),
        "partial" => Ok(relift_core::candidate::ConfidenceLabel::Partial),
        "unverified" => Ok(relift_core::candidate::ConfidenceLabel::Unverified),
        other => anyhow::bail!(
            "unknown confidence {other:?}; expected verified, likely, partial or unverified"
        ),
    }
}

fn sort_candidates(candidates: &mut [relift_core::candidate::Candidate], sort: &str, order: &str) {
    let descending = order.eq_ignore_ascii_case("desc");
    match sort {
        "size" => candidates.sort_by_key(|c| c.size),
        "name" => candidates.sort_by_key(|c| c.name.to_lowercase()),
        "confidence" => candidates.sort_by_key(|c| confidence_rank(c.confidence.label)),
        _ => candidates.sort_by_key(|c| c.id),
    }
    if descending {
        candidates.reverse();
    }
}

#[derive(Debug, Clone, Copy)]
struct ByteRange {
    start: u64,
    length: u64,
    total: u64,
}

impl ByteRange {
    fn end(&self) -> u64 {
        self.start.saturating_add(self.length).saturating_sub(1)
    }

    fn is_partial(&self) -> bool {
        self.start != 0 || self.length != self.total
    }

    fn status(&self, _total: u64) -> u16 {
        if self.is_partial() {
            206
        } else {
            200
        }
    }
}

/// Parse a single HTTP `Range` header. Multi-range requests use the first
/// range, which is what browsers send for media playback.
fn resolve_byte_range(
    header: Option<&str>,
    total: u64,
    max_length: u64,
) -> std::result::Result<ByteRange, String> {
    if total == 0 {
        return Ok(ByteRange {
            start: 0,
            length: 0,
            total,
        });
    }
    let Some(header) = header else {
        return Ok(ByteRange {
            start: 0,
            length: total.min(max_length),
            total,
        });
    };
    let Some(spec) = header.strip_prefix("bytes=") else {
        return Err("only byte ranges are supported".into());
    };
    let first = spec.split(',').next().unwrap_or("").trim();
    let Some((start_text, end_text)) = first.split_once('-') else {
        return Err("malformed byte range".into());
    };
    let (start, length) = if start_text.is_empty() {
        let suffix: u64 = end_text
            .parse()
            .map_err(|_| "malformed suffix byte range".to_string())?;
        if suffix == 0 {
            return Err("zero-length suffix range".into());
        }
        let length = suffix.min(total).min(max_length);
        (total.saturating_sub(length), length)
    } else {
        let start: u64 = start_text
            .parse()
            .map_err(|_| "malformed range start".to_string())?;
        if start >= total {
            return Err(format!("range starts at {start}, beyond size {total}"));
        }
        let end = if end_text.is_empty() {
            total.saturating_sub(1)
        } else {
            end_text
                .parse::<u64>()
                .map_err(|_| "malformed range end".to_string())?
                .min(total.saturating_sub(1))
        };
        if end < start {
            return Err("range end precedes start".into());
        }
        let length = (end - start + 1).min(max_length);
        (start, length)
    };
    Ok(ByteRange {
        start,
        length,
        total,
    })
}

fn range_headers(range: &ByteRange, total: u64) -> Vec<(&'static str, String)> {
    let mut headers = vec![("Accept-Ranges", "bytes".to_string())];
    if range.is_partial() && total > 0 && range.length > 0 {
        headers.push((
            "Content-Range",
            format!("bytes {}-{}/{total}", range.start, range.end()),
        ));
    }
    headers
}

fn respond_range(
    stream: &mut TcpStream,
    range: ByteRange,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) -> anyhow::Result<()> {
    // A caller-supplied range can be clamped to the API limit; report the
    // actual byte count and let the client request the next window.
    let actual = ByteRange {
        length: body.len() as u64,
        ..range
    };
    let headers = range_headers(&actual, range.total);
    write_headers(
        stream,
        actual.status(range.total),
        content_type,
        &headers,
        actual.length,
    )?;
    if !head_only {
        stream.write_all(body)?;
    }
    Ok(())
}

fn content_type_for_format(format: &str) -> &'static str {
    match format.to_ascii_lowercase().as_str() {
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "bmp" => "image/bmp",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "tif" | "tiff" => "image/tiff",
        "avif" => "image/avif",
        "pdf" => "application/pdf",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" | "oga" => "audio/ogg",
        "flac" => "audio/flac",
        "txt" | "log" | "csv" | "tsv" | "md" | "ini" | "cfg" | "yaml" | "yml" | "rs" | "py"
        | "js" | "ts" | "c" | "h" | "cpp" | "hpp" | "go" | "java" | "cs" | "sh" | "ps1" | "sql" => {
            "text/plain; charset=utf-8"
        }
        // Recovered HTML/JS is served as plain text: never execute untrusted
        // content in the local API's origin.
        "html" | "htm" => "text/plain; charset=utf-8",
        "json" => "application/json",
        "xml" => "application/xml",
        _ => "application/octet-stream",
    }
}

fn content_type_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    content_type_for_format(&ext)
}

fn write_headers(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    headers: &[(&str, String)],
    content_length: u64,
) -> anyhow::Result<()> {
    let mut response = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {content_length}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\nCross-Origin-Resource-Policy: same-origin\r\nCross-Origin-Opener-Policy: same-origin\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\n",
        status_text(status)
    );
    for (name, value) in headers {
        response.push_str(name);
        response.push_str(": ");
        response.push_str(value);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    stream.write_all(response.as_bytes())?;
    Ok(())
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        206 => "Partial Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        416 => "Range Not Satisfiable",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

const MAX_FORM_QUERY_BYTES: usize = 8 * 1024;
const MAX_FORM_QUERY_PARAMS: usize = 128;

/// A fully decoded `application/x-www-form-urlencoded` query. Decoding once
/// up front rejects malformed input before a route performs any I/O and keeps
/// repeated parameters in their original order.
struct FormQuery {
    pairs: Vec<(String, String)>,
}

impl FormQuery {
    fn parse(query: &str) -> Result<Self, String> {
        if query.len() > MAX_FORM_QUERY_BYTES {
            return Err(format!(
                "query string exceeds the {MAX_FORM_QUERY_BYTES}-byte limit"
            ));
        }
        let mut pairs = Vec::new();
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            if pairs.len() == MAX_FORM_QUERY_PARAMS {
                return Err(format!(
                    "query string exceeds the {MAX_FORM_QUERY_PARAMS}-parameter limit"
                ));
            }
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            pairs.push((decode_form_component(key)?, decode_form_component(value)?));
        }
        Ok(Self { pairs })
    }
}

/// Decode one form key or value without allocating beyond its bounded input.
/// `+` means space, percent escapes must contain exactly two hexadecimal
/// digits, and the resulting bytes must be valid UTF-8.
fn decode_form_component(value: &str) -> Result<String, String> {
    if value.len() > MAX_FORM_QUERY_BYTES {
        return Err(format!(
            "form component exceeds the {MAX_FORM_QUERY_BYTES}-byte limit"
        ));
    }
    let input = value.as_bytes();
    let mut decoded = Vec::with_capacity(input.len());
    let mut index = 0usize;
    while index < input.len() {
        match input[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' => {
                if index + 2 >= input.len() {
                    return Err(format!(
                        "malformed percent encoding at byte {index}: expected two hexadecimal digits"
                    ));
                }
                let high = hex_digit(input[index + 1]).ok_or_else(|| {
                    format!("malformed percent encoding at byte {index}: invalid hexadecimal digit")
                })?;
                let low = hex_digit(input[index + 2]).ok_or_else(|| {
                    format!("malformed percent encoding at byte {index}: invalid hexadecimal digit")
                })?;
                decoded.push((high << 4) | low);
                index += 3;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded).map_err(|_| "decoded query component is not valid UTF-8".to_string())
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn query_param<'a>(query: &'a FormQuery, key: &str) -> Option<&'a str> {
    query_params(query, key).into_iter().next()
}

fn split_query(target: &str) -> (&str, &str) {
    match target.find('?') {
        Some(i) => (&target[..i], &target[i + 1..]),
        None => (target, ""),
    }
}

fn query_params<'a>(query: &'a FormQuery, key: &str) -> Vec<&'a str> {
    query
        .pairs
        .iter()
        .filter(|(candidate, _)| candidate == key)
        .map(|(_, value)| value.as_str())
        .collect()
}

fn respond(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> anyhow::Result<()> {
    respond_with(stream, status, content_type, &[], body, false)
}

fn respond_with(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    headers: &[(&str, String)],
    body: &[u8],
    head_only: bool,
) -> anyhow::Result<()> {
    write_headers(stream, status, content_type, headers, body.len() as u64)?;
    if !head_only {
        stream.write_all(body)?;
    }
    Ok(())
}

/// Merge two sessions for the *same* evidence source. Physical extents are not
/// portable across sources, so a mismatch is rejected before output creation.
fn cmd_session_merge(args: SessionMergeArgs, json: bool) -> anyhow::Result<u8> {
    let mut header_a = load_header(&args.a)
        .with_context(|| format!("could not read header {}", args.a.display()))?;
    let header_b = load_header(&args.b)
        .with_context(|| format!("could not read header {}", args.b.display()))?;
    relift_core::source::ensure_same_source(&header_a.source, &header_b.source)
        .with_context(|| "refusing to merge candidates from different evidence sources")?;
    let safety_a = relift_core::report::session_source_identity(&args.a)
        .with_context(|| format!("could not resolve the source of {}", args.a.display()))?;
    let safety_b = relift_core::report::session_source_identity(&args.b)
        .with_context(|| format!("could not resolve the source of {}", args.b.display()))?;
    let out_dir = relift_core::safety::open_auxiliary_directory(&safety_a, &args.out)
        .and_then(|dir| {
            relift_core::safety::open_auxiliary_directory(&safety_b, &args.out).map(|_| dir)
        })
        .with_context(|| format!("unsafe merge output directory {}", args.out.display()))?;
    let mut entries = std::fs::read_dir(&args.out)?;
    if entries.next().is_some() {
        bail!(
            "merge output {} is not empty; choose a new session directory",
            args.out.display()
        );
    }

    let mut seen: HashMap<String, bool> = HashMap::new();
    let mut summary = relift_core::session::SessionSummary::default();
    let mut duplicates = 0u64;
    let mut next_id = 1u64;
    let mut output = out_dir.create_new_file(Path::new("candidates.jsonl"))?;
    for session in [&args.a, &args.b] {
        let mut reader = relift_core::session::CandidateReader::open(session)?;
        while let Some(candidate) = reader.next_candidate() {
            let mut candidate = candidate?;
            let key = merge_candidate_key(&candidate);
            if seen.insert(key, true).is_some() {
                duplicates += 1;
                continue;
            }
            candidate.id = next_id;
            next_id = next_id
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("merged candidate ID space exhausted"))?;
            observe_merge_summary(&mut summary, &candidate);
            serde_json::to_writer(&mut output.file, &candidate)?;
            output.file.write_all(b"\n")?;
        }
    }
    output.file.sync_all()?;

    let mut readme = out_dir.create_new_file(Path::new("README.txt"))?;
    readme.file.write_all(
        b"Relift merged session. Candidate IDs were reassigned during merge. This session is not scan-resumable.\n",
    )?;
    readme.file.sync_all()?;

    let now = relift_core::session::now_iso();
    header_a.session_id = format!("merged-{now}-{}", std::process::id());
    header_a.created = now.clone();
    header_a.finished = Some(now);
    header_a.status = SessionStatus::Complete;
    header_a.summary = summary;
    header_a.checkpoint = None;
    header_a.partition_table = None;
    header_a.filesystems = Vec::new();
    header_a.destination = None;
    header_a.recovery = None;
    header_a.error = None;
    header_a.warnings.extend(header_b.warnings);
    header_a.warnings.push(format!(
        "Merged {} and {} with {duplicates} duplicate candidate(s) omitted; not scan-resumable",
        args.a.display(),
        args.b.display()
    ));
    relift_core::session::save_header_to(&args.out, &header_a)
        .with_context(|| "could not publish merged header")?;
    let total = header_a.summary.candidates;
    if json {
        print_json(&serde_json::json!({
            "action": "session-merge",
            "sessions": [args.a, args.b],
            "output": args.out,
            "total": total,
            "duplicates_omitted": duplicates,
        }))?;
    } else {
        println!(
            "merged {total} candidates ({duplicates} duplicates omitted) -> {}",
            args.out.display()
        );
    }
    Ok(EXIT_OK)
}

fn merge_candidate_key(candidate: &relift_core::candidate::Candidate) -> String {
    if candidate.method == relift_core::candidate::RecoveryMethod::Carved {
        if let Some(hash) = &candidate.content_sha256 {
            return format!("carved-sha256:{hash}");
        }
    }
    let first_offset = match &candidate.data {
        relift_core::candidate::DataLocation::Extents { extents } => {
            extents.first().map(|extent| extent.offset)
        }
        relift_core::candidate::DataLocation::Raw { offset, .. } => Some(*offset),
        _ => None,
    };
    format!(
        "metadata:{}@{}:{}:{:#x}",
        candidate.display_path(),
        candidate.volume_offset,
        candidate.record_id.as_deref().unwrap_or(""),
        first_offset.unwrap_or(u64::MAX)
    )
}

fn observe_merge_summary(
    summary: &mut relift_core::session::SessionSummary,
    candidate: &relift_core::candidate::Candidate,
) {
    summary.candidates += 1;
    match candidate.state {
        relift_core::candidate::EntryState::Deleted => summary.deleted += 1,
        relift_core::candidate::EntryState::Live => summary.live += 1,
        relift_core::candidate::EntryState::Carved => {}
    }
    if candidate.has_content() {
        summary.with_content += 1;
    } else {
        summary.metadata_only += 1;
    }
    *summary
        .by_method
        .entry(candidate.method.as_str().to_string())
        .or_default() += 1;
    *summary
        .by_category
        .entry(candidate.category.as_str().to_string())
        .or_default() += 1;
    *summary
        .by_confidence
        .entry(candidate.confidence.label.as_str().to_string())
        .or_default() += 1;
    *summary
        .by_format
        .entry(candidate.format.clone())
        .or_default() += 1;
}

/// Diff two recovery sessions: candidates present in one but not the other.
fn cmd_session_diff(args: SessionDiffArgs, json: bool) -> anyhow::Result<u8> {
    let a = load_candidates(&args.a)
        .with_context(|| format!("could not read session {}", args.a.display()))?;
    let b = load_candidates(&args.b)
        .with_context(|| format!("could not read session {}", args.b.display()))?;
    fn diff_key(c: &relift_core::candidate::Candidate) -> String {
        match &c.content_sha256 {
            Some(hash) => format!("sha256:{hash}"),
            None => format!("{}@{}:{}", c.path, c.volume_offset, c.name),
        }
    }
    let b_keys: HashMap<String, bool> = b.iter().map(|c| (diff_key(c), true)).collect();
    let mut only_a: Vec<_> = a
        .iter()
        .filter(|c| !b_keys.contains_key(&diff_key(c)))
        .collect();
    let a_keys: HashMap<String, bool> = a.iter().map(|c| (diff_key(c), true)).collect();
    let mut only_b: Vec<_> = b
        .iter()
        .filter(|c| !a_keys.contains_key(&diff_key(c)))
        .collect();
    only_a.sort_by_key(|c| c.id);
    only_b.sort_by_key(|c| c.id);
    if json {
        print_json(&serde_json::json!({
            "session_a": args.a,
            "session_b": args.b,
            "only_in_a": only_a,
            "only_in_b": only_b,
            "count_a_only": only_a.len(),
            "count_b_only": only_b.len(),
        }))?;
    } else {
        println!(
            "only in {} ({} candidates):",
            args.a.display(),
            only_a.len()
        );
        for c in &only_a {
            println!(
                "  id={} path={} format={} size={}",
                c.id, c.path, c.format, c.size
            );
        }
        println!(
            "only in {} ({} candidates):",
            args.b.display(),
            only_b.len()
        );
        for c in &only_b {
            println!(
                "  id={} path={} format={} size={}",
                c.id, c.path, c.format, c.size
            );
        }
    }
    Ok(EXIT_OK)
}

/// Generate a bounded read-only preview of a recovered file.
fn cmd_preview(args: PreviewArgs, json: bool) -> anyhow::Result<u8> {
    let max_bytes = parse_size(&args.max_bytes)
        .ok_or_else(|| anyhow::anyhow!("invalid --max-bytes {}", args.max_bytes))?;
    ensure_raw_device_consent(&args.path)?;
    let preview = preview::preview_file(&args.path, max_bytes)
        .with_context(|| format!("could not preview {}", args.path.display()))?;
    if json {
        print_json(&preview)?;
    } else {
        println!("kind: {:?}", preview.kind);
        println!("size_hint: {:?}", preview.size_hint);
        println!("truncated: {}", preview.truncated);
        println!(
            "{}",
            serde_json::to_string_pretty(&preview.data).unwrap_or_default()
        );
    }
    Ok(EXIT_OK)
}

/// Parse Windows Event Log (EVTX) records from a source.
fn cmd_evtx(args: EvtxArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let (offset, length) = source_window(&*src, Some(&args.offset), Some(&args.length))?;
    let buf = src.read_vec(offset, length)?;
    let buffer_source = relift_core::source::BufferSource::new(buf);
    let scan = winartifacts::scan(&buffer_source)?;
    let evtx: Vec<_> = scan
        .artifacts
        .into_iter()
        .filter(|a| matches!(a.kind, winartifacts::ArtifactKind::EvtxRecord))
        .collect();
    if json {
        print_json(&serde_json::json!({
            "source": args.source,
            "offset": offset,
            "records": evtx,
        }))?;
    } else {
        println!(
            "EVTX records from {} at offset {:#x}:",
            args.source.display(),
            offset
        );
        for rec in &evtx {
            println!(
                "{}",
                serde_json::to_string_pretty(&rec.fields).unwrap_or_default()
            );
        }
        println!("total: {}", evtx.len());
    }
    Ok(EXIT_OK)
}

/// Optional orchestration of mature external engines.
fn cmd_engines(args: EnginesArgs, json: bool) -> anyhow::Result<u8> {
    match args.sub {
        EnginesSubcommand::List => {
            let available = engines::available_engines();
            let all = [
                engines::ExternalEngine::Photorec,
                engines::ExternalEngine::TskRecover,
                engines::ExternalEngine::Ddrescue,
            ];
            let mut rows = Vec::new();
            for engine in all {
                let present = available.contains(&engine);
                rows.push(serde_json::json!({
                    "engine": format!("{engine:?}").to_lowercase(),
                    "binary": engine.binary_name(),
                    "available": present,
                    "preserves_names": engine.preserves_names(),
                    "carves_signatures": engine.carves_signatures(),
                    "images_media": engine.images_media(),
                    "package": engines::engine_package(engine),
                }));
            }
            if json {
                print_json(&serde_json::json!({ "engines": rows }))?;
            } else {
                println!("External engines available on this host:");
                for row in &rows {
                    let available = row["available"].as_bool().unwrap_or(false);
                    let status = if available {
                        "yes".to_string()
                    } else {
                        format!("no  (install {})", row["package"].as_str().unwrap_or(""))
                    };
                    println!(
                        "  {} ({}): {}  names={} carving={} imaging={}",
                        row["engine"],
                        row["binary"],
                        status,
                        row["preserves_names"],
                        row["carves_signatures"],
                        row["images_media"],
                    );
                }
            }
            Ok(EXIT_OK)
        }
        EnginesSubcommand::Run {
            engine,
            source,
            dest,
            freespace,
            formats,
            keep_corrupted,
            fstype,
            sector_offset,
            all,
            retry_passes,
            mapfile,
            domain_mapfile,
        } => {
            let src = open_source_cli(&source)
                .with_context(|| format!("could not open source {}", source.display()))?;
            let args = match engine {
                ExternalEngineCli::Photorec => {
                    let file_opt = match &formats {
                        Some(list) if !list.is_empty() => {
                            let exts: Vec<String> = list
                                .split(',')
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty())
                                .collect();
                            engines::PhotoRecFileOpt::Only(exts)
                        }
                        _ => engines::PhotoRecFileOpt::All,
                    };
                    engines::EngineArgs::Photorec(engines::PhotoRecOptions {
                        source,
                        destination: dest,
                        freespace,
                        file_opt,
                        keep_corrupted,
                        partition_type: None,
                        offset_bytes: None,
                    })
                }
                ExternalEngineCli::TskRecover => {
                    engines::EngineArgs::TskRecover(engines::TskRecoverOptions {
                        source,
                        destination: dest,
                        filesystem: fstype,
                        sector_size: None,
                        sector_offset,
                        recovered_all: all,
                    })
                }
                ExternalEngineCli::Ddrescue => {
                    engines::EngineArgs::Ddrescue(engines::DdrescueOptions {
                        source,
                        destination: dest,
                        mapfile,
                        domain_mapfile,
                        max_retries: None,
                        retry_passes,
                    })
                }
            };
            // `run_engine` enforces the raw-device confirmation gate before
            // anything is executed.
            let result = engines::run_engine(src.as_ref(), raw_device_consent_given(), args)?;
            if json {
                print_json(&result)?;
            } else {
                println!(
                    "engine={engine:?} source={} dest={} files={} bytes={} \
                     exit={:?} wall={:.2}s",
                    result.source,
                    result.destination,
                    result.files_recovered,
                    result.bytes_written,
                    result.exit_status,
                    result.wall_seconds,
                );
                if !result.stderr.is_empty() {
                    println!("stderr:\n{}", result.stderr);
                }
                if !result.stdout.is_empty() {
                    println!("stdout:\n{}", result.stdout);
                }
            }
            Ok(if result.exit_status == Some(0) {
                EXIT_OK
            } else {
                EXIT_RUNTIME
            })
        }
    }
}

/// Scan a file or source with embedded YARA rules.
fn cmd_yara(args: YaraArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let rule_files: Vec<&std::path::Path> = args.rule_file.iter().map(|p| p.as_path()).collect();
    let rules = yara::compile_rules(&rule_files)?;
    let res = yara::scan_source(&rules, &*src, 4 * 1024 * 1024, args.max_matches)?;
    if json {
        print_json(&yara::to_json(&res))?;
    } else {
        println!(
            "YARA scan of {}: {} bytes scanned, {} matches",
            args.source.display(),
            res.scanned_bytes,
            res.matches.len()
        );
        for m in &res.matches {
            println!(
                "  rule={} offset={:#x} length={}",
                m.rule, m.offset, m.length
            );
        }
    }
    Ok(EXIT_OK)
}

/// Resolve optional `--offset`/`--length` bounds into a clamped source window.
/// Returns `None` when the window covers the entire source.
fn cli_window(
    src: &dyn ReadOnlySource,
    offset: Option<&str>,
    length: Option<&str>,
) -> anyhow::Result<Option<(u64, u64)>> {
    let offset = offset
        .map(|value| parse_bytes(value, "offset"))
        .transpose()?
        .unwrap_or(0);
    if offset > src.len() {
        bail!(
            "offset {offset} is beyond the end of the source ({} bytes)",
            src.len()
        );
    }
    let remaining = src.len() - offset;
    let length = match length {
        Some(value) => parse_bytes(value, "length")?.min(remaining),
        None => remaining,
    };
    if offset == 0 && length == src.len() {
        Ok(None)
    } else {
        Ok(Some((offset, length)))
    }
}

/// Recover browser history, visits, cookies, downloads, bookmarks and form
/// history from Chrome/Edge/Firefox SQLite databases on a source.
fn cmd_browser(args: BrowserArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let window = cli_window(src.as_ref(), args.offset.as_deref(), args.length.as_deref())?;
    let options = browser::BrowserScanOptions {
        max_entries_per_family: args.max_hits,
        include_live: !args.deleted_only,
        window,
        ..browser::BrowserScanOptions::default()
    };
    let mut result = match args.mode {
        BrowserScanMode::Auto => browser::scan_auto(&*src, &options, args.max_hits),
        BrowserScanMode::Deep => browser::scan_deep(&*src, &options),
        BrowserScanMode::Urls => browser::scan_url_strings(&*src, window, args.max_hits),
    }
    .with_context(|| {
        format!(
            "could not scan browser artifacts on {}",
            args.source.display()
        )
    })?;
    result.source = args.source.display().to_string();
    if json {
        print_json(&result)?;
    } else {
        println!(
            "browser artifacts on {}: {} history, {} visits, {} cookies, {} downloads, {} bookmarks, {} form history, {} databases ({} total, truncated={})",
            args.source.display(),
            result.history.len(),
            result.visits.len(),
            result.cookies.len(),
            result.downloads.len(),
            result.bookmarks.len(),
            result.form_history.len(),
            result.databases.len(),
            result.total,
            result.truncated
        );
        for database in &result.databases {
            println!(
                "  database {:#x}  {}  {}  {} records ({} deleted)  tables=[{}]",
                database.offset,
                database.browser,
                database.role,
                database.records,
                database.deleted_records,
                database.tables.join(",")
            );
        }
        for entry in &result.history {
            println!(
                "  history  {}  {}  {}  {}  deleted={} method={}",
                entry.offset,
                entry.url,
                entry.source_file,
                entry.last_visit_time.as_deref().unwrap_or("-"),
                entry.deleted,
                entry.method
            );
        }
        for entry in &result.visits {
            println!(
                "  visit    {}  {}  {}  deleted={} method={}",
                entry.offset,
                entry.url,
                entry.visit_time.as_deref().unwrap_or("-"),
                entry.deleted,
                entry.method
            );
        }
        for entry in &result.cookies {
            println!(
                "  cookie   {}  {}  {}  encrypted={}  deleted={}  {}",
                entry.offset,
                entry.name,
                entry.domain,
                entry.encrypted,
                entry.deleted,
                entry.source_file
            );
        }
        for entry in &result.downloads {
            println!(
                "  download {}  {}  {}  deleted={}  {}",
                entry.offset, entry.url, entry.target_path, entry.deleted, entry.source_file
            );
        }
        for entry in &result.bookmarks {
            println!(
                "  bookmark {}  {}  {}  folder={}  deleted={}",
                entry.offset,
                entry.name,
                entry.url.as_deref().unwrap_or("<folder>"),
                entry.folder,
                entry.deleted
            );
        }
        for entry in &result.form_history {
            println!(
                "  form     {}  {}={}  deleted={}",
                entry.offset, entry.fieldname, entry.value, entry.deleted
            );
        }
        for warning in &result.warnings {
            println!("  warning: {warning}");
        }
    }
    Ok(EXIT_OK)
}

/// Parse email messages from `.eml`/`.mbox` files or carve them from a raw
/// image/device window.
fn cmd_email(args: EmailArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let window = cli_window(src.as_ref(), args.offset.as_deref(), args.length.as_deref())?;
    let max_message_bytes = parse_bytes(&args.max_message_bytes, "max-message-bytes")?;
    let options = email::EmailScanOptions {
        max_messages: args.max_messages,
        max_message_bytes,
        max_body_preview_chars: args.max_preview_chars,
        window,
    };
    let path_str = args.source.display().to_string();
    let lower_ext = args
        .source
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase);
    let mailbox_file = matches!(lower_ext.as_deref(), Some("eml" | "mbox" | "mbx"));
    let mut result = if mailbox_file
        && window.is_some()
        && src.len() <= relift_core::source::MAX_BUFFERED_READ
    {
        let offset = window.map(|(offset, _)| offset).unwrap_or(0);
        let length = window
            .map(|(_, length)| length)
            .unwrap_or_else(|| src.len() - offset);
        let bytes = src.read_vec(offset, length)?;
        let messages = email::parse_file(&bytes, &options, &path_str)?;
        let total = messages.len();
        email::EmailScanResult {
            source: path_str.clone(),
            messages,
            total,
            truncated: false,
            warnings: Vec::new(),
        }
    } else {
        email::scan(&*src, &options)
            .with_context(|| format!("could not parse email from {}", args.source.display()))?
    };
    result.source = path_str;
    if json {
        print_json(&result)?;
    } else {
        println!(
            "email on {}: {} messages (truncated={})",
            args.source.display(),
            result.total,
            result.truncated
        );
        for message in &result.messages {
            println!(
                "  message {}  offset={:#x}  from={}  subject={}  attachments={}  carved={}",
                message.location,
                message.offset,
                message.from.as_deref().unwrap_or("-"),
                message.subject.as_deref().unwrap_or("-"),
                message.attachments.len(),
                message.carved
            );
        }
        for warning in &result.warnings {
            println!("  warning: {warning}");
        }
    }
    Ok(EXIT_OK)
}

/// Inspect document metadata in OOXML, ODF, and legacy OLE compound files.
fn cmd_docmeta(args: DocMetaArgs, json: bool) -> anyhow::Result<u8> {
    let src = open_source_cli(&args.source)
        .with_context(|| format!("could not open source {}", args.source.display()))?;
    let offset = parse_bytes(&args.offset, "offset")?;
    if offset > src.len() {
        bail!(
            "offset {offset} is beyond the end of the source ({} bytes)",
            src.len()
        );
    }
    let length = parse_bytes(&args.length, "length")?.min(src.len() - offset);
    let bytes = src.read_vec(offset, length)?;
    let metadata = docmeta::inspect_bytes(&bytes, &args.source.display().to_string(), offset);
    if json {
        print_json(&metadata)?;
    } else {
        let field = |name: &str, value: Option<&str>| {
            if let Some(value) = value {
                println!("  {name:<20} {value}");
            }
        };
        println!(
            "document metadata on {} at offset {offset}: format={} has_metadata={}",
            args.source.display(),
            metadata.format,
            metadata.has_metadata()
        );
        field("title", metadata.title.as_deref());
        field("subject", metadata.subject.as_deref());
        field("creator", metadata.creator.as_deref());
        field("last_modified_by", metadata.last_modified_by.as_deref());
        field("description", metadata.description.as_deref());
        field("keywords", metadata.keywords.as_deref());
        field("created", metadata.created.as_deref());
        field("modified", metadata.modified.as_deref());
        field("application", metadata.application.as_deref());
        field("app_version", metadata.app_version.as_deref());
        field("company", metadata.company.as_deref());
        field("manager", metadata.manager.as_deref());
        field("template", metadata.template.as_deref());
        field("revision", metadata.revision.as_deref());
        field("doc_type", metadata.doc_type.as_deref());
        for (key, value) in &metadata.custom_properties {
            println!("  custom {key:<13} {value}");
        }
        for warning in &metadata.warnings {
            println!("  warning: {warning}");
        }
    }
    Ok(EXIT_OK)
}
