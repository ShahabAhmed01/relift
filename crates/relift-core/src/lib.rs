//! Relift recovery core.
//!
//! The public design rule of this crate is simple: recovery code can only ever
//! see a [`source::ReadOnlySource`]. That trait exposes no write operation, so a
//! scanner cannot accidentally modify the media it is examining. All writes go
//! through the explicit recovery / imaging modules, which validate their
//! destination first.

#![forbid(unsafe_op_in_unsafe_fn)]
#![warn(missing_debug_implementations)]

pub mod aff4;
pub mod apfs_unlock;
pub mod bitlocker;
pub mod browser;
pub mod candidate;
pub mod carve;
pub mod case;
pub mod content;
pub mod dedup;
pub mod devices;
pub mod dmg;
pub mod docmeta;
pub mod email;
pub mod encryption;
pub mod engines;
pub mod entropy;
pub mod error;
pub mod ewf;
pub mod exif;
pub mod fill;
pub mod filter;
pub mod find;
pub mod fragment_graph;
pub mod fragmented_carve;
pub mod fs;
pub mod fscheck;
pub mod heic_carve;
pub mod luks;
pub mod mkv_carve;
pub mod ooxml_carve;
pub mod sevenz_carve;
pub mod veracrypt;

#[cfg(any(target_os = "linux", target_os = "macos", test))]
pub mod fuse_mount;

pub mod fuzzy;
pub mod hash;
pub mod hashdb;
pub mod health;
pub mod imaging;
pub mod locales;
pub mod lvm2;
pub mod lznt1;
pub mod map_recovery;
pub mod mapfile;
pub mod metadata_naming;
pub mod mobile_backup;
pub mod mov_carve;
pub mod ole_cfs;
pub mod parallels;
pub mod partitions;
pub mod pdf_structure;
pub mod photo_forensics;
pub mod preview;
pub mod raid;
pub mod raw_carve;
mod read_cache;
pub mod riff_carve;
pub mod readback;
pub mod recover;
pub mod recovery_list;
pub mod registry;
pub mod repair;
pub mod report;
mod report_pdf;
pub mod rescue;
pub mod rescue_domain;
pub mod safety;
pub mod salvage;
pub mod scan;
pub mod session;
pub mod source;
pub mod sqlite;
pub mod ssd_trim;
pub mod timeline;
pub mod triage;
pub mod util;
pub mod virtual_disk;
pub mod vss;
pub mod winart;
pub mod winartifacts;
pub mod yara;

pub use candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState, Extent, RecoveryMethod,
    Segment,
};
pub use encryption::{
    unlock as unlock_volume, unlock_apfs_filevault, unlock_veracrypt, Credentials, DecryptedSource,
    EncryptionKind, UnlockedVolume, VolumeKey,
};
pub use error::{Error, Result};
pub use partitions::{
    plan_partition_repair, read_partition_table, repair_partition_table, scan_lost_partitions,
    PartitionRepairPlan, PartitionScheme, PartitionTable, RepairAction, RepairActionKind, Volume,
};
pub use source::{BufferSource, FileSource, ReadOnlySource, SourceIdentity, WindowReader};
pub use virtual_disk::{
    open_forensic_image, open_virtual_disk, open_virtual_disk_chain, VirtualDiskFormat,
    VirtualDiskInfo, VirtualDiskReader,
};

/// Tool version recorded in sessions and reports.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Session / report schema version.
pub const SCHEMA_VERSION: u32 = 1;

#[cfg(test)]
mod end_to_end_tests;
