//! Virtual disk image format support.
//!
//! The normal opener exposes experimental, fixture-tested raw, EWF/E01/S01,
//! VHD/VHDX, QCOW2, and VDI readers. VMDK, DMG/UDIF, AFF4, and Parallels are
//! quarantined. Required backing files must open successfully; unsupported
//! differencing layouts fail closed instead of substituting parent data with zeros.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::error::{Error, Result};
use crate::source::{derive_virtual_fingerprint, FileSource, ReadOnlySource, SourceIdentity};

/// Supported virtual disk formats
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VirtualDiskFormat {
    #[default]
    Raw,
    Vhd,
    Vhdx,
    Vmdk,
    Qcow,
    Qcow2,
    Vdi,
    Dmg,
    Parallels,
    /// EnCase Expert Witness Format (`.E01`/`.S01` segment sets).
    Ewf,
    /// Advanced Forensic Format 4 container.
    Aff4,
}

impl VirtualDiskFormat {
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_lowercase();
        match ext.as_str() {
            "vhd" => Some(Self::Vhd),
            "vhdx" => Some(Self::Vhdx),
            "vmdk" => Some(Self::Vmdk),
            "qcow" => Some(Self::Qcow),
            "qcow2" => Some(Self::Qcow2),
            "vdi" => Some(Self::Vdi),
            "dmg" | "sparsebundle" | "sparseimage" => Some(Self::Dmg),
            "hdd" | "hds" => Some(Self::Parallels),
            "e01" | "ex01" | "s01" | "l01" => Some(Self::Ewf),
            "aff" | "afm" | "afd" | "aff4" => Some(Self::Aff4),
            "img" | "dd" | "raw" | "001" => Some(Self::Raw),
            _ => None,
        }
    }

    pub fn extensions(&self) -> &'static [&'static str] {
        match self {
            Self::Vhd => &["vhd"],
            Self::Vhdx => &["vhdx"],
            Self::Vmdk => &["vmdk"],
            Self::Qcow => &["qcow"],
            Self::Qcow2 => &["qcow2"],
            Self::Vdi => &["vdi"],
            Self::Dmg => &["dmg", "sparsebundle", "sparseimage"],
            Self::Parallels => &["hdd", "hds"],
            Self::Ewf => &["e01", "ex01", "s01", "l01"],
            Self::Aff4 => &["aff", "afm", "afd", "aff4"],
            Self::Raw => &["img", "dd", "raw", "001"],
        }
    }
}

/// Virtual disk metadata
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct VirtualDiskInfo {
    pub format: VirtualDiskFormat,
    pub virtual_size: u64,
    pub physical_size: u64,
    pub block_size: u64,
    pub sector_size: u32,
    pub parent: Option<PathBuf>, // For differencing/snapshot disks
    pub children: Vec<PathBuf>,  // For snapshot chains
    pub description: String,
    pub uuid: Option<String>,
    pub is_sparse: bool,
    pub is_compressed: bool,
    pub is_encrypted: bool,
}

/// Trait for virtual disk readers
pub trait VirtualDiskReader: ReadOnlySource {
    fn info(&self) -> &VirtualDiskInfo;
    fn format(&self) -> VirtualDiskFormat;
}

fn inherited_virtual_identity(
    file: &FileSource,
    virtual_size: u64,
    fingerprint: &str,
) -> SourceIdentity {
    let mut identity = file.identity();
    identity.size = virtual_size;
    identity.fingerprint = fingerprint.to_string();
    identity
}

/// Adapter that exposes a virtual disk reader through the generic source trait
/// without relying on trait upcasting.
pub struct VirtualDiskSource {
    inner: Box<dyn VirtualDiskReader>,
}

impl std::fmt::Debug for VirtualDiskSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VirtualDiskSource")
            .field("format", &self.inner.format())
            .field("info", self.inner.info())
            .finish()
    }
}

impl VirtualDiskSource {
    pub fn open(path: &Path) -> Result<Self> {
        Ok(Self {
            inner: open_virtual_disk(path)?,
        })
    }

    pub fn new(inner: Box<dyn VirtualDiskReader>) -> Self {
        Self { inner }
    }
}

impl ReadOnlySource for VirtualDiskSource {
    fn len(&self) -> u64 {
        self.inner.len()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn identity(&self) -> SourceIdentity {
        self.inner.identity()
    }

    fn description(&self) -> crate::source::SourceDescription {
        self.inner.description()
    }

    fn is_same_file(&self, file: &std::fs::File) -> Result<bool> {
        self.inner.is_same_file(file)
    }
}

impl VirtualDiskReader for VirtualDiskSource {
    fn info(&self) -> &VirtualDiskInfo {
        self.inner.info()
    }

    fn format(&self) -> VirtualDiskFormat {
        self.inner.format()
    }
}

/// Open a virtual disk image, auto-detecting format
// Raw disk reader wrapper for raw images
struct RawDiskReader {
    file: FileSource,
    info: VirtualDiskInfo,
}

impl RawDiskReader {
    fn open(path: &Path) -> Result<Self> {
        let file = FileSource::open(path)?;
        let info = VirtualDiskInfo {
            format: VirtualDiskFormat::Raw,
            virtual_size: file.len(),
            physical_size: file.len(),
            block_size: 512,
            sector_size: 512,
            parent: None,
            children: Vec::new(),
            description: "Raw disk image".into(),
            uuid: None,
            is_sparse: false,
            is_compressed: false,
            is_encrypted: false,
        };
        Ok(Self { file, info })
    }
}

impl ReadOnlySource for RawDiskReader {
    fn len(&self) -> u64 {
        self.file.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.file.read_at(offset, buf)
    }

    fn read_vec(&self, offset: u64, len: u64) -> Result<Vec<u8>> {
        self.file.read_vec(offset, len)
    }

    fn identity(&self) -> SourceIdentity {
        self.file.identity()
    }

    fn description(&self) -> crate::source::SourceDescription {
        self.file.description()
    }
}

impl VirtualDiskReader for RawDiskReader {
    fn info(&self) -> &VirtualDiskInfo {
        &self.info
    }
    fn format(&self) -> VirtualDiskFormat {
        VirtualDiskFormat::Raw
    }
}

pub fn open_virtual_disk(path: &Path) -> Result<Box<dyn VirtualDiskReader>> {
    let mut qcow_state = QcowOpenState::default();
    open_virtual_disk_with_qcow_state(path, &mut qcow_state)
}

fn open_virtual_disk_with_qcow_state(
    path: &Path,
    qcow_state: &mut QcowOpenState,
) -> Result<Box<dyn VirtualDiskReader>> {
    let format = VirtualDiskFormat::from_path(path).ok_or_else(|| {
        Error::invalid(format!("Unknown virtual disk format: {}", path.display()))
    })?;

    match format {
        VirtualDiskFormat::Vhd => {
            VhdReader::open(path).map(|r| Box::new(r) as Box<dyn VirtualDiskReader>)
        }
        VirtualDiskFormat::Vhdx => {
            VhdxReader::open(path).map(|r| Box::new(r) as Box<dyn VirtualDiskReader>)
        }
        VirtualDiskFormat::Vmdk
        | VirtualDiskFormat::Aff4
        | VirtualDiskFormat::Dmg
        | VirtualDiskFormat::Parallels => Err(Error::Unsupported(format!(
            "{format:?} reading is quarantined pending real-format conformance validation; convert a copy to raw with a validated external tool"
        ))),
        VirtualDiskFormat::Qcow | VirtualDiskFormat::Qcow2 => QcowReader::open_with_state(path, qcow_state)
            .map(|r| Box::new(r) as Box<dyn VirtualDiskReader>),
        VirtualDiskFormat::Vdi => {
            VdiReader::open(path).map(|r| Box::new(r) as Box<dyn VirtualDiskReader>)
        }
        VirtualDiskFormat::Ewf => {
            crate::ewf::EwfReader::open(path).map(|r| Box::new(r) as Box<dyn VirtualDiskReader>)
        }
        VirtualDiskFormat::Raw => {
            RawDiskReader::open(path).map(|r| Box::new(r) as Box<dyn VirtualDiskReader>)
        }
    }
}

/// Open a virtual disk and each declared ancestor, ordered child first.
///
/// QCOW2 readers already resolve their own backing chain. This enumeration API
/// reopens each level for inspection, preserves the same cycle/depth limits, and
/// never treats a one-element vector as proof that a declared parent was read.
pub fn open_virtual_disk_chain(path: &Path) -> Result<Vec<Box<dyn VirtualDiskReader>>> {
    let mut chain = Vec::new();
    let mut seen = HashSet::new();
    let mut current = path.to_path_buf();
    loop {
        let canonical = std::fs::canonicalize(&current).map_err(|error| Error::Io {
            offset: 0,
            source: error,
        })?;
        if !seen.insert(canonical) {
            return Err(Error::Corrupt(format!(
                "virtual-disk backing cycle detected at {}",
                current.display()
            )));
        }
        if chain.len() > QCOW_MAX_BACKING_DEPTH {
            return Err(Error::Corrupt(format!(
                "virtual-disk chain has more than {QCOW_MAX_BACKING_DEPTH} backing images"
            )));
        }
        let reader = open_virtual_disk(&current)?;
        let parent = reader.info().parent.clone();
        chain.push(reader);
        let Some(parent) = parent else {
            break;
        };
        current = if parent.is_absolute() {
            parent
        } else {
            current
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(parent)
        };
    }
    Ok(chain)
}

fn format_uuid(bytes: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[3], bytes[2], bytes[1], bytes[0],
        bytes[5], bytes[4],
        bytes[7], bytes[6],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

// ============================================================================
// Shared binary helpers
// ============================================================================

fn u16_le(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([data[at], data[at + 1]])
}

fn u32_le(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

fn u64_le(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([
        data[at],
        data[at + 1],
        data[at + 2],
        data[at + 3],
        data[at + 4],
        data[at + 5],
        data[at + 6],
        data[at + 7],
    ])
}

fn u32_be(data: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

fn u64_be(data: &[u8], at: usize) -> u64 {
    u64::from_be_bytes([
        data[at],
        data[at + 1],
        data[at + 2],
        data[at + 3],
        data[at + 4],
        data[at + 5],
        data[at + 6],
        data[at + 7],
    ])
}

/// CRC-32C (Castagnoli), as used by VHDX. The checksum is computed with the
/// stored checksum field zeroed; the caller handles that substitution.
fn crc32c(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    crc ^ 0xFFFF_FFFF
}

fn crc32c_valid(data: &[u8]) -> bool {
    if data.len() < 8 {
        return false;
    }
    let stored = u32_le(data, 4);
    let mut copy = data.to_vec();
    copy[4..8].fill(0);
    crc32c(&copy) == stored
}

// ============================================================================
// VHD (Virtual Hard Disk) - Original Hyper-V format
// ============================================================================

struct VhdReader {
    file: FileSource,
    info: VirtualDiskInfo,
    fingerprint: String,
    disk_type: u32,
    block_size: u64,
    /// Sector bitmap size for dynamic disks, rounded up to a 512-byte sector.
    bitmap_size: u64,
    bat: Vec<u32>,
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
struct VhdFooter {
    cookie: [u8; 8],
    features: u32,
    file_format_version: u32,
    data_offset: u64,
    time_stamp: u32,
    creator_app: [u8; 4],
    creator_version: u32,
    creator_host_os: [u8; 4],
    original_size: u64,
    current_size: u64,
    disk_geometry: [u8; 4],
    disk_type: u32,
    checksum: u32,
    unique_id: [u8; 16],
    saved_state: u8,
    reserved: [u8; 427],
}

impl VhdReader {
    fn open(path: &Path) -> Result<Self> {
        let file = FileSource::open(path)?;
        let file_len = file.len();
        if file_len < 512 {
            return Err(Error::Corrupt("VHD file too small for footer".into()));
        }

        let footer_data = file.read_vec(file_len - 512, 512)?;
        if &footer_data[0..8] != b"conectix" {
            return Err(Error::Corrupt("Invalid VHD footer cookie".into()));
        }
        if !Self::verify_checksum(&footer_data) {
            return Err(Error::Corrupt("VHD footer checksum mismatch".into()));
        }
        let footer = Self::parse_footer(&footer_data)?;
        let disk_type = footer.disk_type;
        let virtual_size = footer.current_size;
        if virtual_size == 0 {
            return Err(Error::Corrupt("VHD reports a zero virtual size".into()));
        }

        let mut block_size = 2 * 1024 * 1024u64;
        let mut bat = Vec::new();
        match disk_type {
            2 => {
                // Fixed disk: the virtual disk starts at byte 0 and is followed
                // by a 512-byte footer.
                if virtual_size > file_len.saturating_sub(512) {
                    return Err(Error::Corrupt(format!(
                        "VHD fixed disk claims {virtual_size} bytes but only {} data bytes are present",
                        file_len.saturating_sub(512)
                    )));
                }
            }
            3 => {
                // Dynamic disk: footer copy at 0, dynamic header at 512, BAT at
                // the dynamic header's table offset, blocks after the BAT.
                let dynamic = file.read_vec(512, 1024)?;
                if &dynamic[0..8] != b"cxsparse" {
                    return Err(Error::Corrupt(
                        "VHD dynamic disk header is missing the cxsparse cookie".into(),
                    ));
                }
                let table_offset = u64_be(&dynamic, 16);
                let max_entries = u32_be(&dynamic, 28) as usize;
                let declared_block_size = u32_be(&dynamic, 32) as u64;
                if declared_block_size < 512
                    || !declared_block_size.is_power_of_two()
                    || !declared_block_size.is_multiple_of(512)
                {
                    return Err(Error::Corrupt(format!(
                        "VHD dynamic disk has invalid block size {declared_block_size}"
                    )));
                }
                block_size = declared_block_size;
                let needed = virtual_size.div_ceil(block_size) as usize;
                if max_entries < needed || max_entries > 16_777_216 {
                    return Err(Error::Corrupt(format!(
                        "VHD BAT has {max_entries} entries, but {needed} are required"
                    )));
                }
                let bat_bytes = (max_entries as u64)
                    .checked_mul(4)
                    .ok_or_else(|| Error::Corrupt("VHD BAT size overflow".into()))?;
                let bat_data = file.read_vec(table_offset, bat_bytes)?;
                bat = bat_data
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| u32_be(c, 0))
                    .collect();
            }
            4 => {
                return Err(Error::NotImplemented(
                    "VHD differencing disks require a parent chain; flatten the chain with \
                     `qemu-img convert` and scan the flattened image"
                        .into(),
                ));
            }
            other => {
                return Err(Error::Corrupt(format!(
                    "Unsupported VHD disk type {other} (expected 2, 3, or 4)"
                )));
            }
        }

        let info = VirtualDiskInfo {
            format: VirtualDiskFormat::Vhd,
            virtual_size,
            physical_size: file_len,
            block_size,
            sector_size: 512,
            parent: None,
            children: Vec::new(),
            description: match disk_type {
                2 => "VHD fixed disk".to_string(),
                _ => "VHD dynamic disk".to_string(),
            },
            uuid: Some(format_uuid(&footer.unique_id)),
            is_sparse: disk_type == 3,
            is_compressed: false,
            is_encrypted: false,
        };

        let bitmap_size = if disk_type == 3 {
            ((block_size / (8 * 512)) + 511) & !511
        } else {
            0
        };

        let mut reader = Self {
            file,
            info,
            fingerprint: String::new(),
            disk_type,
            block_size,
            bitmap_size,
            bat,
        };
        reader.fingerprint = derive_virtual_fingerprint(&reader, "vhd")?;
        Ok(reader)
    }

    fn parse_footer(data: &[u8]) -> Result<VhdFooter> {
        if data.len() < 512 {
            return Err(Error::Corrupt("VHD footer too small".into()));
        }
        Ok(VhdFooter {
            cookie: data[0..8].try_into().unwrap(),
            features: u32_be(data, 8),
            file_format_version: u32_be(data, 12),
            data_offset: u64_be(data, 16),
            time_stamp: u32_be(data, 24),
            creator_app: data[28..32].try_into().unwrap(),
            creator_version: u32_be(data, 32),
            creator_host_os: data[36..40].try_into().unwrap(),
            original_size: u64_be(data, 40),
            current_size: u64_be(data, 48),
            disk_geometry: data[56..60].try_into().unwrap(),
            disk_type: u32_be(data, 60),
            checksum: u32_be(data, 64),
            unique_id: data[68..84].try_into().unwrap(),
            saved_state: data[84],
            reserved: data[85..512].try_into().unwrap(),
        })
    }

    fn verify_checksum(data: &[u8]) -> bool {
        if data.len() < 512 {
            return false;
        }
        let mut sum: u32 = 0;
        for (i, byte) in data.iter().take(512).enumerate() {
            if (64..68).contains(&i) {
                continue;
            }
            sum = sum.wrapping_add(*byte as u32);
        }
        !sum == u32_be(data, 64)
    }
}

impl ReadOnlySource for VhdReader {
    fn len(&self) -> u64 {
        self.info.virtual_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.info.virtual_size {
            return Ok(0);
        }
        let want = buf.len().min((self.info.virtual_size - offset) as usize);
        if self.disk_type == 2 {
            return self.file.read_at(offset, &mut buf[..want]);
        }

        let mut done = 0usize;
        while done < want {
            let current = offset + done as u64;
            let block_index = current / self.block_size;
            let in_block = current % self.block_size;
            let chunk = ((self.block_size - in_block) as usize).min(want - done);
            let entry = self
                .bat
                .get(block_index as usize)
                .copied()
                .unwrap_or(0xFFFF_FFFF);

            if entry == 0xFFFF_FFFF {
                buf[done..done + chunk].fill(0);
                done += chunk;
                continue;
            }

            // Each dynamic block starts with a sector bitmap (rounded up to a
            // 512-byte sector) that records which sectors in the block have
            // been written.
            let block_file_offset = entry as u64 * 512;
            let bitmap = self.file.read_vec(block_file_offset, self.bitmap_size)?;
            let data_offset = block_file_offset + self.bitmap_size + in_block;
            let n = self
                .file
                .read_at(data_offset, &mut buf[done..done + chunk])?;
            if n < chunk {
                buf[done + n..done + chunk].fill(0);
            }

            let first_sector = (in_block / 512) as usize;
            let sectors = chunk.div_ceil(512);
            for s in 0..sectors {
                let bit = first_sector + s;
                let allocated = bit / 8 < bitmap.len() && (bitmap[bit / 8] & (1 << (bit % 8))) != 0;
                if !allocated {
                    let start = (s * 512).min(chunk);
                    let end = ((s + 1) * 512).min(chunk);
                    buf[done + start..done + end].fill(0);
                }
            }
            done += chunk;
        }
        Ok(done)
    }

    fn identity(&self) -> SourceIdentity {
        inherited_virtual_identity(&self.file, self.info.virtual_size, &self.fingerprint)
    }

    fn description(&self) -> crate::source::SourceDescription {
        crate::source::SourceDescription {
            identity: self.identity(),
            sector_size: 512,
            read_only: true,
            warnings: vec![format!(
                "VHD virtual disk: {} bytes virtual, {} bytes physical",
                self.info.virtual_size, self.info.physical_size
            )],
        }
    }
}

impl VirtualDiskReader for VhdReader {
    fn info(&self) -> &VirtualDiskInfo {
        &self.info
    }
    fn format(&self) -> VirtualDiskFormat {
        VirtualDiskFormat::Vhd
    }
}

// ============================================================================
// VHDX (Hyper-V Virtual Hard Disk v2)
// ============================================================================

const VHDX_HEADER1_OFFSET: u64 = 0x1_0000;
const VHDX_HEADER2_OFFSET: u64 = 0x2_0000;
const VHDX_REGION_TABLE1_OFFSET: u64 = 0x3_0000;
const VHDX_REGION_TABLE2_OFFSET: u64 = 0x4_0000;
const VHDX_HEADER_SIZE: u64 = 4096;
const VHDX_REGION_TABLE_SIZE: u64 = 65536;
const VHDX_BAT_STATE_MASK: u64 = 0x7;
const VHDX_BAT_FILE_OFFSET_MASK: u64 = 0xFFFF_FFFF_FFF0_0000;
const VHDX_BAT_FULLY_PRESENT: u64 = 6;
const VHDX_BAT_PARTIALLY_PRESENT: u64 = 7;
const VHDX_SB_PRESENT: u64 = 6;

const VHDX_BAT_GUID: [u8; 16] = [
    0x66, 0x77, 0xC2, 0x2D, 0xF6, 0x23, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08,
];
const VHDX_METADATA_GUID: [u8; 16] = [
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E,
];
const VHDX_FILE_PARAMETERS_GUID: [u8; 16] = [
    0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B,
];
const VHDX_VIRTUAL_SIZE_GUID: [u8; 16] = [
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8,
];
const VHDX_LOGICAL_SECTOR_GUID: [u8; 16] = [
    0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F,
];
const VHDX_PHYSICAL_SECTOR_GUID: [u8; 16] = [
    0xC7, 0x48, 0xA3, 0xCD, 0x5D, 0x44, 0x71, 0x44, 0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56,
];
const VHDX_VIRTUAL_DISK_ID_GUID: [u8; 16] = [
    0xAB, 0x12, 0xCA, 0xBE, 0xE6, 0xB2, 0x23, 0x45, 0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46,
];
const VHDX_PARENT_LOCATOR_GUID: [u8; 16] = [
    0x2D, 0x5F, 0xD3, 0xA8, 0x0B, 0xB3, 0x4D, 0x45, 0xAB, 0xF7, 0xD3, 0xD8, 0x48, 0x34, 0xAB, 0x0C,
];

struct VhdxReader {
    file: FileSource,
    info: VirtualDiskInfo,
    fingerprint: String,
    block_size: u64,
    chunk_ratio: u64,
    _block_count: u64,
    bat: Vec<u64>,
    logical_sector_size: u32,
    physical_sector_size: u32,
    has_parent: bool,
    warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
struct VhdxHeader {
    sequence: u64,
    file_write_guid: [u8; 16],
    data_write_guid: [u8; 16],
    log_guid: [u8; 16],
    log_length: u32,
    log_offset: u64,
}

#[derive(Debug, Clone, Copy)]
struct VhdxRegionEntry {
    guid: [u8; 16],
    file_offset: u64,
    length: u32,
    required: u32,
}

#[derive(Debug, Clone)]
struct VhdxMetadata {
    virtual_size: u64,
    block_size: u32,
    logical_sector_size: u32,
    physical_sector_size: u32,
    virtual_disk_id: [u8; 16],
    leave_allocated: bool,
    has_parent: bool,
    warnings: Vec<String>,
}

impl VhdxReader {
    fn open(path: &Path) -> Result<Self> {
        let file = FileSource::open(path)?;
        let file_len = file.len();
        if file_len < VHDX_REGION_TABLE2_OFFSET + VHDX_REGION_TABLE_SIZE {
            return Err(Error::Corrupt(
                "VHDX file is too small for its headers".into(),
            ));
        }

        let identifier = file.read_vec(0, 8)?;
        if &identifier != b"vhdxfile" {
            return Err(Error::Corrupt("Invalid VHDX file identifier".into()));
        }

        let (header, mut warnings) = Self::read_current_header(&file)?;
        let (regions, region_warnings) = Self::read_region_table(&file)?;
        warnings.extend(region_warnings);

        let bat_region = regions
            .iter()
            .find(|r| r.guid == VHDX_BAT_GUID)
            .copied()
            .ok_or_else(|| Error::Corrupt("VHDX BAT region is missing".into()))?;
        let metadata_region = regions
            .iter()
            .find(|r| r.guid == VHDX_METADATA_GUID)
            .copied()
            .ok_or_else(|| Error::Corrupt("VHDX metadata region is missing".into()))?;

        for region in &regions {
            if region.required != 0
                && region.guid != VHDX_BAT_GUID
                && region.guid != VHDX_METADATA_GUID
            {
                return Err(Error::NotImplemented(format!(
                    "VHDX requires an unsupported region (GUID {})",
                    format_uuid(&region.guid)
                )));
            }
        }

        let metadata = Self::read_metadata(&file, &metadata_region)?;
        warnings.extend(metadata.warnings.iter().cloned());
        if metadata.virtual_size == 0 {
            return Err(Error::Corrupt(
                "VHDX virtual disk size metadata is missing".into(),
            ));
        }
        if metadata.block_size == 0
            || metadata.block_size < 1024 * 1024
            || metadata.block_size > 256 * 1024 * 1024
            || !(metadata.block_size as u64).is_power_of_two()
        {
            return Err(Error::Corrupt(format!(
                "VHDX block size {} is invalid",
                metadata.block_size
            )));
        }
        let logical_sector_size = match metadata.logical_sector_size {
            0 => 512,
            512 | 4096 => metadata.logical_sector_size,
            other => {
                return Err(Error::Corrupt(format!(
                    "VHDX logical sector size {other} is not supported"
                )))
            }
        };
        let physical_sector_size = match metadata.physical_sector_size {
            0 => 4096,
            512 | 4096 => metadata.physical_sector_size,
            other => {
                return Err(Error::Corrupt(format!(
                    "VHDX physical sector size {other} is not supported"
                )))
            }
        };

        let block_size = metadata.block_size as u64;
        let chunk_ratio = (8_388_608u64 * logical_sector_size as u64) / block_size;
        if chunk_ratio == 0 {
            return Err(Error::Corrupt("VHDX chunk ratio is zero".into()));
        }
        let block_count = metadata.virtual_size.div_ceil(block_size);
        // Sector bitmap entries are interleaved after every full chunk. A
        // non-differencing disk does not need a bitmap for a trailing partial
        // chunk; a differencing disk reserves a full chunk plus its bitmap.
        let bat_entries = if metadata.has_parent {
            block_count
                .div_ceil(chunk_ratio)
                .checked_mul(chunk_ratio + 1)
                .ok_or_else(|| Error::Corrupt("VHDX BAT entry count overflow".into()))?
        } else {
            block_count
                .checked_add(block_count.saturating_sub(1) / chunk_ratio)
                .ok_or_else(|| Error::Corrupt("VHDX BAT entry count overflow".into()))?
        };
        let bat_bytes = bat_entries
            .checked_mul(8)
            .ok_or_else(|| Error::Corrupt("VHDX BAT size overflow".into()))?;
        if bat_bytes > bat_region.length as u64 {
            return Err(Error::Corrupt(format!(
                "VHDX BAT region is {} bytes, but {bat_bytes} are required",
                bat_region.length
            )));
        }
        if bat_region.file_offset.saturating_add(bat_bytes) > file_len {
            return Err(Error::Corrupt(
                "VHDX BAT extends past the end of the file".into(),
            ));
        }
        let bat_data = file.read_vec(bat_region.file_offset, bat_bytes)?;
        let bat = bat_data
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64_le(c, 0))
            .collect();

        if !header.log_guid.iter().all(|&b| b == 0) && header.log_length > 0 {
            warnings.push(format!(
                "VHDX has a non-empty log at {:#x} ({} bytes); Relift reads the on-disk \
                 structures without replaying the log. Quiesce the VM and convert the image with \
                 qemu-img if the log matters.",
                header.log_offset, header.log_length
            ));
        }
        if metadata.has_parent {
            return Err(Error::NotImplemented(
                "VHDX differencing disks require parent-chain reads; flatten the chain with qemu-img instead of treating missing parent blocks as zeros"
                    .into(),
            ));
        }

        let info = VirtualDiskInfo {
            format: VirtualDiskFormat::Vhdx,
            virtual_size: metadata.virtual_size,
            physical_size: file_len,
            block_size,
            sector_size: logical_sector_size,
            parent: None,
            children: Vec::new(),
            description: if metadata.has_parent {
                "VHDX differencing disk".to_string()
            } else if metadata.leave_allocated {
                "VHDX fixed disk".to_string()
            } else {
                "VHDX dynamic disk".to_string()
            },
            uuid: Some(format_uuid(&metadata.virtual_disk_id)),
            is_sparse: !metadata.leave_allocated,
            is_compressed: false,
            is_encrypted: false,
        };

        let mut reader = Self {
            file,
            info,
            fingerprint: String::new(),
            block_size,
            chunk_ratio,
            _block_count: block_count,
            bat,
            logical_sector_size,
            physical_sector_size,
            has_parent: metadata.has_parent,
            warnings,
        };
        reader.fingerprint = derive_virtual_fingerprint(&reader, "vhdx")?;
        Ok(reader)
    }

    fn read_current_header(file: &FileSource) -> Result<(VhdxHeader, Vec<String>)> {
        let mut valid = Vec::new();
        let mut warnings = Vec::new();
        for (index, offset) in [VHDX_HEADER1_OFFSET, VHDX_HEADER2_OFFSET]
            .iter()
            .enumerate()
        {
            let data = file.read_vec(*offset, VHDX_HEADER_SIZE)?;
            if &data[0..4] != b"head" {
                warnings.push(format!(
                    "VHDX header {} has an invalid signature",
                    index + 1
                ));
                continue;
            }
            if !crc32c_valid(&data) {
                warnings.push(format!(
                    "VHDX header {} failed its CRC-32C check",
                    index + 1
                ));
                continue;
            }
            let version = u16_le(&data, 66);
            if version != 1 {
                warnings.push(format!(
                    "VHDX header {} has unsupported version {version}",
                    index + 1
                ));
                continue;
            }
            valid.push(VhdxHeader {
                sequence: u64_le(&data, 8),
                file_write_guid: data[16..32].try_into().unwrap(),
                data_write_guid: data[32..48].try_into().unwrap(),
                log_guid: data[48..64].try_into().unwrap(),
                log_length: u32_le(&data, 68),
                log_offset: u64_le(&data, 72),
            });
        }
        match valid.len() {
            0 => Err(Error::Corrupt(
                "no valid VHDX header (both copies failed validation)".into(),
            )),
            1 => Ok((valid[0], warnings)),
            _ => {
                if valid[0].sequence > valid[1].sequence {
                    Ok((valid[0], warnings))
                } else if valid[1].sequence > valid[0].sequence {
                    Ok((valid[1], warnings))
                } else if valid[0].file_write_guid == valid[1].file_write_guid
                    && valid[0].data_write_guid == valid[1].data_write_guid
                {
                    Ok((valid[0], warnings))
                } else {
                    Err(Error::Corrupt(
                        "VHDX headers have equal sequence numbers but different contents".into(),
                    ))
                }
            }
        }
    }

    fn read_region_table(file: &FileSource) -> Result<(Vec<VhdxRegionEntry>, Vec<String>)> {
        let mut warnings = Vec::new();
        for (index, offset) in [VHDX_REGION_TABLE1_OFFSET, VHDX_REGION_TABLE2_OFFSET]
            .iter()
            .enumerate()
        {
            let data = file.read_vec(*offset, VHDX_REGION_TABLE_SIZE)?;
            if &data[0..4] != b"regi" {
                warnings.push(format!(
                    "VHDX region table {} has an invalid signature",
                    index + 1
                ));
                continue;
            }
            if !crc32c_valid(&data) {
                warnings.push(format!(
                    "VHDX region table {} failed its CRC-32C check",
                    index + 1
                ));
                continue;
            }
            let count = u32_le(&data, 8) as usize;
            if count > 2047 {
                warnings.push(format!(
                    "VHDX region table {} declares {count} entries (maximum 2047)",
                    index + 1
                ));
                continue;
            }
            let mut entries = Vec::with_capacity(count);
            for i in 0..count {
                let at = 16 + i * 32;
                entries.push(VhdxRegionEntry {
                    guid: data[at..at + 16].try_into().unwrap(),
                    file_offset: u64_le(&data, at + 16),
                    length: u32_le(&data, at + 24),
                    required: u32_le(&data, at + 28),
                });
            }
            return Ok((entries, warnings));
        }
        Err(Error::Corrupt(
            "no valid VHDX region table (both copies failed validation)".into(),
        ))
    }

    fn read_metadata(file: &FileSource, region: &VhdxRegionEntry) -> Result<VhdxMetadata> {
        if region.length < 65536 {
            return Err(Error::Corrupt("VHDX metadata region is too small".into()));
        }
        if region.file_offset.saturating_add(region.length as u64) > file.len() {
            return Err(Error::Corrupt(
                "VHDX metadata region extends past the end of the file".into(),
            ));
        }
        let data = file.read_vec(region.file_offset, region.length as u64)?;
        if &data[0..8] != b"metadata" {
            return Err(Error::Corrupt(
                "VHDX metadata table is missing the metadata signature".into(),
            ));
        }
        let count = u16_le(&data, 10) as usize;
        if count > 2047 {
            return Err(Error::Corrupt(format!(
                "VHDX metadata table declares {count} entries"
            )));
        }

        let mut metadata = VhdxMetadata {
            virtual_size: 0,
            block_size: 0,
            logical_sector_size: 0,
            physical_sector_size: 0,
            virtual_disk_id: [0u8; 16],
            leave_allocated: false,
            has_parent: false,
            warnings: Vec::new(),
        };

        for i in 0..count {
            let at = 32 + i * 32;
            if at + 32 > data.len() {
                return Err(Error::Corrupt("VHDX metadata table is truncated".into()));
            }
            let id: [u8; 16] = data[at..at + 16].try_into().unwrap();
            let item_offset = u32_le(&data, at + 16) as usize;
            let item_length = u32_le(&data, at + 20) as usize;
            let flags = u32_le(&data, at + 24);
            if item_length == 0 {
                continue;
            }
            let end = item_offset
                .checked_add(item_length)
                .ok_or_else(|| Error::Corrupt("VHDX metadata item offset overflow".into()))?;
            if item_offset < 65536 || end > data.len() {
                return Err(Error::Corrupt(format!(
                    "VHDX metadata item at {item_offset}..{end} lies outside the metadata region"
                )));
            }
            let item = &data[item_offset..end];

            match id {
                VHDX_FILE_PARAMETERS_GUID => {
                    if item.len() < 8 {
                        return Err(Error::Corrupt(
                            "VHDX file parameters item is too short".into(),
                        ));
                    }
                    metadata.block_size = u32_le(item, 0);
                    let file_flags = u32_le(item, 4);
                    metadata.leave_allocated = file_flags & 1 != 0;
                    metadata.has_parent = file_flags & 2 != 0;
                }
                VHDX_VIRTUAL_SIZE_GUID => {
                    if item.len() < 8 {
                        return Err(Error::Corrupt("VHDX virtual size item is too short".into()));
                    }
                    metadata.virtual_size = u64_le(item, 0);
                }
                VHDX_LOGICAL_SECTOR_GUID => {
                    if item.len() < 4 {
                        return Err(Error::Corrupt(
                            "VHDX logical sector size item is too short".into(),
                        ));
                    }
                    metadata.logical_sector_size = u32_le(item, 0);
                }
                VHDX_PHYSICAL_SECTOR_GUID => {
                    if item.len() < 4 {
                        return Err(Error::Corrupt(
                            "VHDX physical sector size item is too short".into(),
                        ));
                    }
                    metadata.physical_sector_size = u32_le(item, 0);
                }
                VHDX_VIRTUAL_DISK_ID_GUID => {
                    if item.len() < 16 {
                        return Err(Error::Corrupt(
                            "VHDX virtual disk ID item is too short".into(),
                        ));
                    }
                    metadata.virtual_disk_id.copy_from_slice(&item[..16]);
                }
                VHDX_PARENT_LOCATOR_GUID => {}
                _ if flags & 4 != 0 => {
                    return Err(Error::NotImplemented(format!(
                        "VHDX requires unsupported metadata item {}",
                        format_uuid(&id)
                    )));
                }
                _ => {}
            }
        }
        Ok(metadata)
    }

    fn read_block(&self, block_index: u64, in_block: u64, out: &mut [u8]) -> Result<()> {
        let chunk_index = block_index / self.chunk_ratio;
        let payload_index = block_index + chunk_index;
        let entry = self.bat.get(payload_index as usize).copied().unwrap_or(0);
        let state = entry & VHDX_BAT_STATE_MASK;
        let file_offset = entry & VHDX_BAT_FILE_OFFSET_MASK;

        match state {
            VHDX_BAT_FULLY_PRESENT => {
                if file_offset == 0 {
                    out.fill(0);
                    return Ok(());
                }
                let n = self.file.read_at(file_offset + in_block, out)?;
                if n < out.len() {
                    out[n..].fill(0);
                }
                Ok(())
            }
            VHDX_BAT_PARTIALLY_PRESENT => {
                if file_offset == 0 {
                    out.fill(0);
                    return Ok(());
                }
                let n = self.file.read_at(file_offset + in_block, out)?;
                if n < out.len() {
                    out[n..].fill(0);
                }
                if !self.has_parent {
                    // A non-differencing disk has no sector bitmap entry for a
                    // trailing partial chunk, so there is nothing to mask.
                    return Ok(());
                }
                let sb_index = chunk_index * (self.chunk_ratio + 1) + self.chunk_ratio;
                let sb_entry = self.bat.get(sb_index as usize).copied().unwrap_or(0);
                if sb_entry & VHDX_BAT_STATE_MASK != VHDX_SB_PRESENT {
                    // No bitmap and no parent reader: the safe interpretation is
                    // that only the bytes actually read are trustworthy.
                    out.fill(0);
                    return Ok(());
                }
                let sb_offset = sb_entry & VHDX_BAT_FILE_OFFSET_MASK;
                if sb_offset == 0 {
                    out.fill(0);
                    return Ok(());
                }
                let bitmap = self.file.read_vec(sb_offset, 1024 * 1024)?;
                let sector_size = self.logical_sector_size as u64;
                let first_sector = (block_index % self.chunk_ratio)
                    * (self.block_size / sector_size)
                    + in_block / sector_size;
                let sectors = out.len().div_ceil(sector_size as usize);
                for s in 0..sectors {
                    let bit = first_sector + s as u64;
                    let allocated = bit / 8 < bitmap.len() as u64
                        && (bitmap[(bit / 8) as usize] & (1 << (bit % 8))) != 0;
                    if !allocated {
                        let start = (s * sector_size as usize).min(out.len());
                        let end = ((s + 1) * sector_size as usize).min(out.len());
                        out[start..end].fill(0);
                    }
                }
                Ok(())
            }
            _ => {
                // NOT_PRESENT, UNDEFINED, ZERO, and UNMAPPED all read as zeros
                // unless a parent chain is available (which this reader does not
                // apply).
                out.fill(0);
                Ok(())
            }
        }
    }
}

impl ReadOnlySource for VhdxReader {
    fn len(&self) -> u64 {
        self.info.virtual_size
    }

    fn sector_size(&self) -> u32 {
        self.logical_sector_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.info.virtual_size {
            return Ok(0);
        }
        let want = buf.len().min((self.info.virtual_size - offset) as usize);
        let mut done = 0usize;
        while done < want {
            let current = offset + done as u64;
            let block_index = current / self.block_size;
            let in_block = current % self.block_size;
            let chunk = ((self.block_size - in_block) as usize).min(want - done);
            self.read_block(block_index, in_block, &mut buf[done..done + chunk])?;
            done += chunk;
        }
        Ok(done)
    }

    fn identity(&self) -> SourceIdentity {
        inherited_virtual_identity(&self.file, self.info.virtual_size, &self.fingerprint)
    }

    fn description(&self) -> crate::source::SourceDescription {
        crate::source::SourceDescription {
            identity: self.identity(),
            sector_size: self.logical_sector_size,
            read_only: true,
            warnings: {
                let mut warnings = self.warnings.clone();
                warnings.push(format!(
                    "VHDX virtual disk: {} bytes virtual, {} bytes physical, block size {}, \
                     logical sector size {}, physical sector size {}",
                    self.info.virtual_size,
                    self.info.physical_size,
                    self.block_size,
                    self.logical_sector_size,
                    self.physical_sector_size
                ));
                warnings
            },
        }
    }
}

impl VirtualDiskReader for VhdxReader {
    fn info(&self) -> &VirtualDiskInfo {
        &self.info
    }
    fn format(&self) -> VirtualDiskFormat {
        VirtualDiskFormat::Vhdx
    }
}

// ============================================================================
// VMDK (VMware Virtual Machine Disk)
// ============================================================================

// Quarantined research code is intentionally not constructed by the normal opener.
#[allow(dead_code)]
struct VmdkReader {
    file: FileSource,
    info: VirtualDiskInfo,
    fingerprint: String,
    descriptor: VmdkDescriptor,
    extent_files: Vec<FileSource>,
    grain_size: u64,
    grain_table_entries: u64,
    grain_tables: Vec<Vec<u64>>, // Per extent
    is_sparse: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct VmdkDescriptor {
    version: u32,
    create_type: String,
    cid: u32,
    parent_cid: u32,
    parent_filename: String,
    num_sectors: u64,
    sector_size: u32,
    extent_lines: Vec<VmdkExtent>,
    geometry: VmdkGeometry,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct VmdkExtent {
    size_sectors: u64,
    type_: String,
    filename: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct VmdkGeometry {
    cylinders: u32,
    heads: u32,
    sectors: u32,
}

#[allow(dead_code)]
impl VmdkReader {
    fn open(path: &Path) -> Result<Self> {
        let file = FileSource::open(path)?;
        let file_len = file.len();
        let data = file.read_vec(0, file_len.min(1024 * 1024))?;

        // Check if it's a monolithic flat VMDK (no descriptor)
        if data.len() >= 4 && &data[0..4] == b"KDMV" {
            // Sparse extent header
            return Self::open_sparse_extent(file, path);
        }

        // Text descriptor format
        let text = String::from_utf8_lossy(&data);
        let descriptor = Self::parse_descriptor(&text)?;

        if descriptor.extent_lines.iter().any(|extent| {
            !extent.type_.eq_ignore_ascii_case("FLAT")
                && !extent.type_.eq_ignore_ascii_case("SPARSE")
        }) {
            return Err(Error::NotImplemented(
                "VMDK extent type is not supported".into(),
            ));
        }

        let mut extent_files = Vec::new();
        let mut total_sectors = 0u64;

        for extent in &descriptor.extent_lines {
            let extent_path = if extent.filename.is_empty() || extent.filename == ".." {
                path.to_path_buf()
            } else {
                path.parent()
                    .unwrap_or(Path::new(""))
                    .join(&extent.filename)
            };
            extent_files.push(FileSource::open(&extent_path)?);
            total_sectors += extent.size_sectors;
        }

        let mut reader = Self {
            file,
            info: VirtualDiskInfo::default(),
            fingerprint: String::new(),
            descriptor: descriptor.clone(),
            extent_files,
            grain_size: 0,
            grain_table_entries: 0,
            grain_tables: Vec::new(),
            is_sparse: descriptor.create_type.contains("sparse")
                || descriptor.create_type.contains("streamOptimized"),
        };

        // For sparse VMDKs, read grain tables
        if reader.is_sparse {
            reader.read_grain_tables()?;
        }

        reader.info.format = VirtualDiskFormat::Vmdk;
        reader.info.virtual_size = total_sectors * descriptor.sector_size as u64;
        reader.info.physical_size = file_len;
        reader.info.sector_size = descriptor.sector_size;
        reader.info.block_size = reader.grain_size;
        reader.info.description = format!("VMDK ({})", descriptor.create_type);
        reader.info.is_sparse = reader.is_sparse;
        reader.info.parent = if descriptor.parent_filename.is_empty() {
            None
        } else {
            Some(PathBuf::from(&descriptor.parent_filename))
        };
        reader.fingerprint = derive_virtual_fingerprint(&reader, "vmdk")?;

        Ok(reader)
    }

    fn open_sparse_extent(file: FileSource, _path: &Path) -> Result<Self> {
        // Monolithic sparse VMDK - header at start
        let file_len = file.len();
        let header_data = file.read_vec(0, 1024)?;
        if header_data.len() < 1024 {
            return Err(Error::Corrupt("VMDK sparse header too small".into()));
        }

        // KDMV header
        if &header_data[0..4] != b"KDMV" {
            return Err(Error::Corrupt("Invalid VMDK sparse header".into()));
        }

        let _version = u32::from_le_bytes(header_data[4..8].try_into().unwrap());
        let _flags = u32::from_le_bytes(header_data[8..12].try_into().unwrap());
        let capacity = u64::from_le_bytes(header_data[12..20].try_into().unwrap());
        let grain_size = u64::from_le_bytes(header_data[20..28].try_into().unwrap());
        let descriptor_offset = u64::from_le_bytes(header_data[28..36].try_into().unwrap());
        let descriptor_size = u64::from_le_bytes(header_data[36..44].try_into().unwrap());
        let num_gtes_per_gt = u32::from_le_bytes(header_data[44..48].try_into().unwrap());
        let rgd_offset = u64::from_le_bytes(header_data[48..56].try_into().unwrap());
        let gd_offset = u64::from_le_bytes(header_data[56..64].try_into().unwrap());
        let _over_head = u64::from_le_bytes(header_data[64..72].try_into().unwrap());
        let _uncompressed_grain_size = u64::from_le_bytes(header_data[72..80].try_into().unwrap());

        // Read embedded descriptor
        let desc_data = file.read_vec(descriptor_offset, descriptor_size)?;
        let desc_text = String::from_utf8_lossy(&desc_data);
        let descriptor = Self::parse_descriptor(&desc_text)?;

        let mut reader = Self {
            file,
            info: VirtualDiskInfo::default(),
            fingerprint: String::new(),
            descriptor: descriptor.clone(),
            extent_files: Vec::new(),
            grain_size,
            grain_table_entries: num_gtes_per_gt as u64,
            grain_tables: Vec::new(),
            is_sparse: true,
        };

        // Read grain directory and grain tables
        reader.read_grain_directory_and_tables(gd_offset, rgd_offset)?;

        reader.info.format = VirtualDiskFormat::Vmdk;
        reader.info.virtual_size = capacity * descriptor.sector_size as u64;
        reader.info.physical_size = file_len;
        reader.info.sector_size = descriptor.sector_size;
        reader.info.block_size = grain_size * descriptor.sector_size as u64;
        reader.info.description = "VMDK (monolithic sparse)".into();
        reader.info.is_sparse = true;
        reader.fingerprint = derive_virtual_fingerprint(&reader, "vmdk")?;

        Ok(reader)
    }

    fn parse_descriptor(text: &str) -> Result<VmdkDescriptor> {
        let mut desc = VmdkDescriptor {
            version: 1,
            create_type: "monolithicFlat".into(),
            cid: 0,
            parent_cid: 0xffffffff,
            parent_filename: String::new(),
            num_sectors: 0,
            sector_size: 512,
            extent_lines: Vec::new(),
            geometry: VmdkGeometry {
                cylinders: 0,
                heads: 0,
                sectors: 0,
            },
        };

        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            if let Some((key, value)) = line.split_once('=') {
                let key = key.trim();
                let value = value.trim().trim_matches('"');
                match key {
                    "version" => desc.version = value.parse().unwrap_or(1),
                    "CID" => {
                        desc.cid =
                            u32::from_str_radix(value.trim_start_matches("0x"), 16).unwrap_or(0)
                    }
                    "parentCID" => {
                        desc.parent_cid = u32::from_str_radix(value.trim_start_matches("0x"), 16)
                            .unwrap_or(0xffffffff)
                    }
                    "parentFileNameHint" => desc.parent_filename = value.into(),
                    "createType" => desc.create_type = value.into(),
                    "RW" => {
                        // RW 12345 FLAT "filename" 0
                        let parts: Vec<&str> = value.split_whitespace().collect();
                        if parts.len() >= 4 {
                            let size_sectors = parts[0].parse().unwrap_or(0);
                            let type_ = parts[1].into();
                            let filename = parts[2].trim_matches('"').into();
                            desc.extent_lines.push(VmdkExtent {
                                size_sectors,
                                type_,
                                filename,
                            });
                            desc.num_sectors += size_sectors;
                        }
                    }
                    "geometry" => {
                        let parts: Vec<&str> = value.split_whitespace().collect();
                        if parts.len() >= 3 {
                            desc.geometry.cylinders = parts[0].parse().unwrap_or(0);
                            desc.geometry.heads = parts[1].parse().unwrap_or(0);
                            desc.geometry.sectors = parts[2].parse().unwrap_or(0);
                        }
                    }
                    "sectorSize" => desc.sector_size = value.parse().unwrap_or(512),
                    _ => {}
                }
            }
        }

        Ok(desc)
    }

    fn read_grain_tables(&mut self) -> Result<()> {
        // For each extent file, read its grain table
        for extent_file in &self.extent_files {
            // VMDK sparse extent has header at start
            let header = extent_file.read_vec(0, 1024)?;
            if header.len() < 1024 {
                continue;
            }
            if &header[0..4] != b"KDMV" {
                continue;
            }

            self.grain_size = u64::from_le_bytes(header[20..28].try_into().unwrap());
            self.grain_table_entries =
                u32::from_le_bytes(header[44..48].try_into().unwrap()) as u64;
            let gd_offset = u64::from_le_bytes(header[56..64].try_into().unwrap());

            // Read grain directory
            let gd_size = (self.grain_table_entries / 512) * 8; // Each GT covers 512 grains
            let gd_data = extent_file.read_vec(gd_offset, gd_size)?;

            // Concatenate all grain tables into a single table per extent
            let mut combined_gt = Vec::new();
            for i in 0..(gd_data.len() / 8) {
                let gt_offset = u64::from_le_bytes(gd_data[i * 8..i * 8 + 8].try_into().unwrap());
                if gt_offset == 0 {
                    continue; // Skip empty
                }
                let gt_data = extent_file.read_vec(gt_offset, self.grain_table_entries * 8)?;
                for j in 0..self.grain_table_entries as usize {
                    let grain_offset =
                        u64::from_le_bytes(gt_data[j * 8..j * 8 + 8].try_into().unwrap());
                    combined_gt.push(grain_offset);
                }
            }
            self.grain_tables.push(combined_gt);
        }
        Ok(())
    }

    fn read_grain_directory_and_tables(&mut self, gd_offset: u64, _rgd_offset: u64) -> Result<()> {
        // Read grain directory
        let gd_data = self.file.read_vec(gd_offset, 512)?;
        let mut combined_gt = Vec::new();
        for i in 0..(gd_data.len() / 8) {
            let gt_offset = u64::from_le_bytes(gd_data[i * 8..i * 8 + 8].try_into().unwrap());
            if gt_offset == 0 {
                continue;
            }
            let gt_data = self
                .file
                .read_vec(gt_offset, self.grain_table_entries * 8)?;
            for j in 0..self.grain_table_entries as usize {
                let grain_offset =
                    u64::from_le_bytes(gt_data[j * 8..j * 8 + 8].try_into().unwrap());
                combined_gt.push(grain_offset);
            }
        }
        self.grain_tables = vec![combined_gt];
        Ok(())
    }
}

impl ReadOnlySource for VmdkReader {
    fn len(&self) -> u64 {
        self.info.virtual_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.info.virtual_size {
            return Ok(0);
        }

        let wanted = buf.len().min((self.info.virtual_size - offset) as usize);

        // For non-sparse (flat) VMDK, just read from extent files
        if !self.is_sparse {
            return self.read_flat(offset, &mut buf[..wanted]);
        }

        // Sparse VMDK - use grain tables
        self.read_sparse(offset, &mut buf[..wanted])
    }

    fn identity(&self) -> SourceIdentity {
        let mut identity =
            inherited_virtual_identity(&self.file, self.info.virtual_size, &self.fingerprint);
        // Multi-extent VMDKs are backed by several files that may live on
        // different volumes; each extent contributes its storage ID.
        for extent in &self.extent_files {
            if let Some(id) = extent.identity().storage_id {
                if !identity.backing_storage_ids.contains(&id) {
                    identity.backing_storage_ids.push(id);
                }
            }
        }
        identity
    }

    fn description(&self) -> crate::source::SourceDescription {
        crate::source::SourceDescription {
            identity: self.identity(),
            sector_size: self.descriptor.sector_size,
            read_only: true,
            warnings: {
                let mut warnings = vec![format!(
                    "VMDK virtual disk: {} bytes virtual",
                    self.info.virtual_size
                )];
                if let Some(parent) = &self.info.parent {
                    warnings.push(format!(
                        "VMDK is a differencing disk whose parent {parent:?} is not opened; \
                         blocks that live only in the parent are read as zeros. Flatten the \
                         chain with qemu-img or VMware tools before scanning."
                    ));
                }
                warnings
            },
        }
    }
}

#[allow(dead_code)]
impl VmdkReader {
    fn read_flat(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let _sector_size = self.descriptor.sector_size as u64;
        let mut total_read = 0;
        let mut remaining = buf.len();
        let mut buf_offset = 0;
        let mut current_offset = offset;

        for extent_file in &self.extent_files {
            let extent_len = extent_file.len();
            if current_offset >= extent_len {
                current_offset -= extent_len;
                continue;
            }

            let to_read = remaining.min((extent_len - current_offset) as usize);
            let n =
                extent_file.read_at(current_offset, &mut buf[buf_offset..buf_offset + to_read])?;
            buf_offset += n;
            remaining -= n;
            total_read += n;
            current_offset = 0;

            if remaining == 0 || n < to_read {
                break;
            }
        }

        Ok(total_read)
    }

    fn read_sparse(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let grain_bytes = self.grain_size * self.descriptor.sector_size as u64;
        let mut total_read = 0;
        let mut remaining = buf.len();
        let mut buf_offset = 0;
        let mut current_offset = offset;

        while remaining > 0 {
            let grain_index = current_offset / grain_bytes;
            let grain_offset = current_offset % grain_bytes;

            if self.grain_tables.is_empty() || grain_index >= self.grain_tables[0].len() as u64 {
                // Beyond grain tables - zero fill
                let to_fill = remaining.min((grain_bytes - grain_offset) as usize);
                buf[buf_offset..buf_offset + to_fill].fill(0);
                buf_offset += to_fill;
                remaining -= to_fill;
                current_offset += to_fill as u64;
                continue;
            }

            let grain_entry = self.grain_tables[0][grain_index as usize];
            if grain_entry == 0 || grain_entry == 0xFFFFFFFFFFFFFFFF {
                // Unallocated - zero fill
                let to_fill = remaining.min((grain_bytes - grain_offset) as usize);
                buf[buf_offset..buf_offset + to_fill].fill(0);
                buf_offset += to_fill;
                remaining -= to_fill;
                current_offset += to_fill as u64;
                continue;
            }

            // Grain data is at grain_entry * sector_size
            let absolute_offset = grain_entry * self.descriptor.sector_size as u64 + grain_offset;
            let to_read = remaining.min((grain_bytes - grain_offset) as usize);
            let n = self
                .file
                .read_at(absolute_offset, &mut buf[buf_offset..buf_offset + to_read])?;

            buf_offset += n;
            remaining -= n;
            current_offset += n as u64;
            total_read += n;

            if n < to_read {
                break;
            }
        }

        Ok(total_read)
    }
}

#[allow(dead_code)]
impl VirtualDiskReader for VmdkReader {
    fn info(&self) -> &VirtualDiskInfo {
        &self.info
    }
    fn format(&self) -> VirtualDiskFormat {
        VirtualDiskFormat::Vmdk
    }
}

// ============================================================================
// QCOW2 (QEMU Copy On Write v2)
// ============================================================================

const QCOW2_MAGIC: u32 = 0x5146_49FB;
const QCOW1_MAGIC: u32 = 0x5146_49FA;
const QCOW_L1_OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
const QCOW_L2_OFFSET_MASK: u64 = 0x00FF_FFFF_FFFF_FE00;
const QCOW_OFLAG_COMPRESSED: u64 = 1 << 62;
const QCOW_OFLAG_ZERO: u64 = 1;
const QCOW_MAX_BACKING_DEPTH: usize = 8;

#[derive(Default)]
struct QcowOpenState {
    active: Vec<PathBuf>,
}

impl QcowOpenState {
    fn enter(&mut self, path: &Path) -> Result<()> {
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if self.active.contains(&canonical) {
            return Err(Error::Corrupt(format!(
                "QCOW2 backing-file cycle detected at {}",
                path.display()
            )));
        }
        if self.active.len() > QCOW_MAX_BACKING_DEPTH {
            return Err(Error::Corrupt(format!(
                "QCOW2 backing-file chain has more than {QCOW_MAX_BACKING_DEPTH} backing images"
            )));
        }
        self.active.push(canonical);
        Ok(())
    }

    fn leave(&mut self) {
        self.active.pop();
    }
}

struct QcowReader {
    file: FileSource,
    info: VirtualDiskInfo,
    fingerprint: String,
    cluster_bits: u8,
    cluster_size: u64,
    l1: Vec<u64>,
    l2_cache: Mutex<Option<(u64, Vec<u64>)>>,
    compressed_cache: Mutex<Option<(u64, Vec<u8>)>>,
    backing: Option<Box<dyn VirtualDiskReader>>,
    warnings: Vec<String>,
}

impl QcowReader {
    #[cfg(test)]
    fn open(path: &Path) -> Result<Self> {
        let mut state = QcowOpenState::default();
        Self::open_with_state(path, &mut state)
    }

    fn open_with_state(path: &Path, state: &mut QcowOpenState) -> Result<Self> {
        state.enter(path)?;
        let result = Self::open_inner(path, state);
        state.leave();
        result
    }

    fn open_inner(path: &Path, state: &mut QcowOpenState) -> Result<Self> {
        let file = FileSource::open(path)?;
        let file_len = file.len();
        if file_len < 72 {
            return Err(Error::Corrupt("QCOW header is too small".into()));
        }
        let header_len = file_len.min(112) as usize;
        let header = file.read_vec(0, header_len as u64)?;
        let magic = u32_be(&header, 0);
        if magic == QCOW1_MAGIC {
            return Err(Error::NotImplemented(
                "QCOW version 1 is not supported; convert it with `qemu-img convert -O qcow2`"
                    .into(),
            ));
        }
        if magic != QCOW2_MAGIC {
            return Err(Error::Corrupt("Invalid QCOW magic".into()));
        }
        let version = u32_be(&header, 4);
        if version != 2 && version != 3 {
            return Err(Error::Corrupt(format!(
                "Unsupported QCOW2 version {version}"
            )));
        }
        let backing_offset = u64_be(&header, 8);
        let backing_size = u32_be(&header, 16) as usize;
        let cluster_bits = header[20];
        if !(9..=21).contains(&cluster_bits) {
            return Err(Error::Corrupt(format!(
                "Invalid QCOW2 cluster_bits {cluster_bits}"
            )));
        }
        let cluster_size = 1u64 << cluster_bits;
        let virtual_size = u64_be(&header, 24);
        if virtual_size == 0 {
            return Err(Error::Corrupt("QCOW2 virtual size is zero".into()));
        }
        let crypt_method = u32_be(&header, 32);
        if crypt_method != 0 {
            return Err(Error::NotImplemented(format!(
                "QCOW2 image is encrypted (crypt method {crypt_method}); decryption requires \
                 credentials and is not implemented"
            )));
        }
        let l1_size = u32_be(&header, 36);
        let l1_offset = u64_be(&header, 40);
        if l1_size == 0 || l1_size > 4 * 1024 * 1024 {
            return Err(Error::Corrupt(format!(
                "QCOW2 L1 table size {l1_size} is invalid"
            )));
        }
        let l1_bytes = l1_size as u64 * 8;
        if l1_offset
            .checked_add(l1_bytes)
            .is_none_or(|end| end > file_len)
        {
            return Err(Error::Corrupt(
                "QCOW2 L1 table lies outside the file".into(),
            ));
        }

        let mut warnings = Vec::new();
        let incompatible = if version >= 3 && header.len() >= 80 {
            u64_be(&header, 72)
        } else {
            0
        };
        if incompatible & 0x1 != 0 {
            warnings.push(
                "QCOW2 dirty bit is set; the image may have inconsistent refcounts. Relift reads \
                 only, so the guest data mapping is unaffected."
                    .to_string(),
            );
        }
        if incompatible & 0x2 != 0 {
            warnings.push("QCOW2 corrupt bit is set; metadata may be damaged".to_string());
        }
        if incompatible & 0x4 != 0 {
            return Err(Error::NotImplemented(
                "QCOW2 external data files are not supported; convert with qemu-img".into(),
            ));
        }
        if incompatible & 0x10 != 0 {
            return Err(Error::NotImplemented(
                "QCOW2 extended L2 entries are not supported; convert with qemu-img".into(),
            ));
        }
        if incompatible & !0x1F != 0 {
            return Err(Error::NotImplemented(format!(
                "QCOW2 uses unsupported incompatible features {incompatible:#x}"
            )));
        }
        let compression_type = if version >= 3 && header.len() >= 108 {
            u32_be(&header, 104)
        } else {
            0
        };
        if incompatible & 0x8 != 0 && compression_type != 0 {
            return Err(Error::NotImplemented(format!(
                "QCOW2 compression type {compression_type} is not supported (only deflate)"
            )));
        }

        let l1_data = file.read_vec(l1_offset, l1_bytes)?;
        let l1 = l1_data
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64_be(c, 0))
            .collect();

        let mut backing = None;
        let mut backing_path = None;
        if backing_offset != 0 || backing_size != 0 {
            if backing_offset == 0 || backing_size == 0 || backing_size > 1023 {
                return Err(Error::Corrupt(format!(
                    "QCOW2 backing file header is invalid (offset {backing_offset:#x}, size {backing_size})"
                )));
            }
            if backing_offset
                .checked_add(backing_size as u64)
                .is_none_or(|end| end > file_len)
            {
                return Err(Error::Corrupt(
                    "QCOW2 backing file name lies outside the image".into(),
                ));
            }
            let name_bytes = file.read_vec(backing_offset, backing_size as u64)?;
            let name = String::from_utf8_lossy(&name_bytes)
                .trim_end_matches('\0')
                .to_string();
            if name.is_empty() {
                return Err(Error::Corrupt("QCOW2 backing file name is empty".into()));
            }
            let resolved = path.parent().unwrap_or_else(|| Path::new(".")).join(&name);
            backing_path = Some(resolved.clone());
            let reader = match VirtualDiskFormat::from_path(&resolved) {
                Some(_) => open_virtual_disk_with_qcow_state(&resolved, state),
                None => RawDiskReader::open(&resolved)
                    .map(|reader| Box::new(reader) as Box<dyn VirtualDiskReader>),
            }
            .map_err(|error| {
                Error::Corrupt(format!(
                    "QCOW2 backing file {} could not be opened: {error}",
                    resolved.display()
                ))
            })?;
            backing = Some(reader);
        }

        let info = VirtualDiskInfo {
            format: VirtualDiskFormat::Qcow2,
            virtual_size,
            physical_size: file_len,
            block_size: cluster_size,
            sector_size: 512,
            parent: backing_path,
            children: Vec::new(),
            description: format!("QCOW2 v{version} ({} byte clusters)", cluster_size),
            uuid: None,
            is_sparse: true,
            is_compressed: false,
            is_encrypted: false,
        };

        let mut reader = Self {
            file,
            info,
            fingerprint: String::new(),
            cluster_bits,
            cluster_size,
            l1,
            l2_cache: Mutex::new(None),
            compressed_cache: Mutex::new(None),
            backing,
            warnings,
        };
        reader.fingerprint = derive_virtual_fingerprint(&reader, "qcow2")?;
        Ok(reader)
    }

    fn l2_table(&self, offset: u64) -> Result<Vec<u64>> {
        {
            let cache = self
                .l2_cache
                .lock()
                .map_err(|_| Error::Other("QCOW2 L2 cache lock poisoned".into()))?;
            if let Some((cached_offset, table)) = cache.as_ref() {
                if *cached_offset == offset {
                    return Ok(table.clone());
                }
            }
        }
        let data = self.file.read_vec(offset, self.cluster_size)?;
        let table: Vec<u64> = data
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64_be(c, 0))
            .collect();
        let mut cache = self
            .l2_cache
            .lock()
            .map_err(|_| Error::Other("QCOW2 L2 cache lock poisoned".into()))?;
        *cache = Some((offset, table.clone()));
        Ok(table)
    }

    fn read_backing(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        if let Some(backing) = &self.backing {
            let n = backing.read_at(offset, out)?;
            if n < out.len() {
                out[n..].fill(0);
            }
        } else {
            out.fill(0);
        }
        Ok(())
    }

    fn decompress_cluster(&self, cluster_index: u64, entry: u64) -> Result<Vec<u8>> {
        {
            let cache = self
                .compressed_cache
                .lock()
                .map_err(|_| Error::Other("QCOW2 compressed cache lock poisoned".into()))?;
            if let Some((cached_index, data)) = cache.as_ref() {
                if *cached_index == cluster_index {
                    return Ok(data.clone());
                }
            }
        }
        let x = 62u32
            .checked_sub(self.cluster_bits as u32 - 8)
            .ok_or_else(|| {
                Error::Corrupt("QCOW2 compressed cluster descriptor is invalid".into())
            })?;
        if x >= 62 {
            return Err(Error::Corrupt(
                "QCOW2 compressed cluster descriptor has no offset bits".into(),
            ));
        }
        let host_offset = entry & ((1u64 << x) - 1);
        let sector_count = ((entry >> x) & ((1u64 << (62 - x)) - 1)) + 1;
        // The field counts sectors beyond the sector that contains the
        // unaligned start offset, so trim the leading partial sector.
        let byte_len = sector_count
            .checked_mul(512)
            .and_then(|bytes| bytes.checked_sub(host_offset & 511))
            .ok_or_else(|| Error::Corrupt("QCOW2 compressed cluster size overflow".into()))?;
        if byte_len > 64 * 1024 * 1024 {
            return Err(Error::Corrupt(format!(
                "QCOW2 compressed cluster claims {byte_len} bytes"
            )));
        }
        let compressed = self.file.read_vec(host_offset, byte_len)?;
        let mut decoder = flate2::read::DeflateDecoder::new(&compressed[..]);
        let mut out = Vec::with_capacity(self.cluster_size as usize);
        decoder
            .read_to_end(&mut out)
            .map_err(|error| Error::Corrupt(format!("QCOW2 deflate stream is invalid: {error}")))?;
        if out.len() < self.cluster_size as usize {
            out.resize(self.cluster_size as usize, 0);
        } else if out.len() > self.cluster_size as usize {
            out.truncate(self.cluster_size as usize);
        }
        let mut cache = self
            .compressed_cache
            .lock()
            .map_err(|_| Error::Other("QCOW2 compressed cache lock poisoned".into()))?;
        *cache = Some((cluster_index, out.clone()));
        Ok(out)
    }
}

impl ReadOnlySource for QcowReader {
    fn len(&self) -> u64 {
        self.info.virtual_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.info.virtual_size {
            return Ok(0);
        }
        let want = buf.len().min((self.info.virtual_size - offset) as usize);
        let l2_entries = self.cluster_size / 8;
        let mut done = 0usize;
        while done < want {
            let current = offset + done as u64;
            let cluster_index = current / self.cluster_size;
            let in_cluster = current % self.cluster_size;
            let chunk = ((self.cluster_size - in_cluster) as usize).min(want - done);
            let l1_index = (cluster_index / l2_entries) as usize;
            let l2_index = (cluster_index % l2_entries) as usize;
            let l1_entry = self.l1.get(l1_index).copied().unwrap_or(0);
            let l2_offset = l1_entry & QCOW_L1_OFFSET_MASK;
            if l2_offset == 0 {
                self.read_backing(current, &mut buf[done..done + chunk])?;
                done += chunk;
                continue;
            }
            let l2 = self.l2_table(l2_offset)?;
            let entry = l2.get(l2_index).copied().unwrap_or(0);
            if entry & QCOW_OFLAG_COMPRESSED != 0 {
                let cluster = self.decompress_cluster(cluster_index, entry)?;
                let start = in_cluster as usize;
                buf[done..done + chunk].copy_from_slice(&cluster[start..start + chunk]);
            } else {
                let host_offset = entry & QCOW_L2_OFFSET_MASK;
                if entry & QCOW_OFLAG_ZERO != 0 {
                    // A zero cluster must read as zeros even when a backing
                    // file exists.
                    buf[done..done + chunk].fill(0);
                } else if host_offset == 0 {
                    self.read_backing(current, &mut buf[done..done + chunk])?;
                } else {
                    let n = self
                        .file
                        .read_at(host_offset + in_cluster, &mut buf[done..done + chunk])?;
                    if n < chunk {
                        buf[done + n..done + chunk].fill(0);
                    }
                }
            }
            done += chunk;
        }
        Ok(done)
    }

    fn identity(&self) -> SourceIdentity {
        let mut identity =
            inherited_virtual_identity(&self.file, self.info.virtual_size, &self.fingerprint);
        // Every backing image is a separate file that may live on another
        // volume. Include the complete inherited chain so output placement
        // refuses to overlap any ancestor, not just the immediate parent.
        if let Some(backing) = &self.backing {
            let backing_identity = backing.identity();
            if let Some(id) = backing_identity.storage_id {
                if !identity.backing_storage_ids.contains(&id) {
                    identity.backing_storage_ids.push(id);
                }
            }
            for id in backing_identity.backing_storage_ids {
                if !identity.backing_storage_ids.contains(&id) {
                    identity.backing_storage_ids.push(id);
                }
            }
        }
        identity
    }

    fn description(&self) -> crate::source::SourceDescription {
        crate::source::SourceDescription {
            identity: self.identity(),
            sector_size: 512,
            read_only: true,
            warnings: {
                let mut warnings = self.warnings.clone();
                warnings.push(format!(
                    "QCOW2 virtual disk: {} bytes virtual, {} bytes physical, {} byte clusters",
                    self.info.virtual_size, self.info.physical_size, self.cluster_size
                ));
                warnings
            },
        }
    }
}

impl VirtualDiskReader for QcowReader {
    fn info(&self) -> &VirtualDiskInfo {
        &self.info
    }
    fn format(&self) -> VirtualDiskFormat {
        VirtualDiskFormat::Qcow2
    }
}

// ============================================================================
// VDI (VirtualBox Disk Image)
// ============================================================================

struct VdiReader {
    file: FileSource,
    info: VirtualDiskInfo,
    fingerprint: String,
    header: VdiHeader,
    block_map: Vec<u32>,
}

#[derive(Debug, Clone)]
struct VdiHeader {
    block_size: u32,
    data_offset: u64,
    sector_size: u32,
    warnings: Vec<String>,
}

impl VdiReader {
    fn open(path: &Path) -> Result<Self> {
        let file = FileSource::open(path)?;
        let file_len = file.len();
        if file_len < 512 {
            return Err(Error::Corrupt("VDI header is too small".into()));
        }
        let header_data = file.read_vec(0, 512)?;
        if u32_le(&header_data, 64) != 0xBEDA_107F {
            return Err(Error::Corrupt("Invalid VDI signature value".into()));
        }
        let version = u32_le(&header_data, 68);
        let major = version >> 16;
        if major != 1 {
            return Err(Error::NotImplemented(format!(
                "VDI header version {major}.{} is not supported",
                version & 0xFFFF
            )));
        }

        let image_type = u32_le(&header_data, 76);
        let description = String::from_utf8_lossy(&header_data[84..340])
            .trim_end_matches('\0')
            .to_string();
        let block_map_offset = u32_le(&header_data, 340) as u64;
        let data_offset = u32_le(&header_data, 344) as u64;
        let sector_size = u32_le(&header_data, 360);
        let disk_size = u64_le(&header_data, 368);
        let block_size = u32_le(&header_data, 376);
        let block_extra = u32_le(&header_data, 380);
        let blocks = u32_le(&header_data, 384);
        let uuid: [u8; 16] = header_data[392..408].try_into().unwrap();

        if disk_size == 0 {
            return Err(Error::Corrupt("VDI reports a zero disk size".into()));
        }
        if block_size < 512
            || !block_size.is_power_of_two()
            || !block_size.is_multiple_of(512)
            || block_size > 256 * 1024 * 1024
        {
            return Err(Error::Corrupt(format!(
                "VDI block size {block_size} is invalid"
            )));
        }
        if sector_size != 0 && (sector_size < 512 || !sector_size.is_power_of_two()) {
            return Err(Error::Corrupt(format!(
                "VDI sector size {sector_size} is invalid"
            )));
        }
        let required_blocks = disk_size.div_ceil(block_size as u64);
        if (blocks as u64) < required_blocks {
            return Err(Error::Corrupt(format!(
                "VDI header declares {blocks} blocks, but {required_blocks} are required"
            )));
        }
        let map_bytes = (blocks as u64)
            .checked_mul(4)
            .ok_or_else(|| Error::Corrupt("VDI block map size overflow".into()))?;
        if block_map_offset
            .checked_add(map_bytes)
            .is_none_or(|end| end > file_len)
        {
            return Err(Error::Corrupt("VDI block map lies outside the file".into()));
        }
        let block_map_data = file.read_vec(block_map_offset, map_bytes)?;
        let block_map = block_map_data
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32_le(c, 0))
            .collect();

        let warnings = Vec::new();
        if image_type == 3 || image_type == 4 {
            return Err(Error::NotImplemented(
                "VDI undo/differencing images require parent-chain reads; attach the parent in VirtualBox or convert the chain with VBoxManage instead of treating missing parent blocks as zeros"
                    .into(),
            ));
        }
        if image_type != 1 && image_type != 2 && image_type != 3 && image_type != 4 {
            return Err(Error::Corrupt(format!(
                "Unsupported VDI image type {image_type}"
            )));
        }
        if block_extra != 0 {
            return Err(Error::NotImplemented(format!(
                "VDI block_extra={block_extra} is not supported; per-block metadata changes the \
                 data layout, so convert the image with VBoxManage before reading it"
            )));
        }

        let info = VirtualDiskInfo {
            format: VirtualDiskFormat::Vdi,
            virtual_size: disk_size,
            physical_size: file_len,
            block_size: block_size as u64,
            sector_size: if sector_size == 0 { 512 } else { sector_size },
            parent: None,
            children: Vec::new(),
            description: format!(
                "VDI (type {}, {})",
                match image_type {
                    1 => "dynamic",
                    2 => "fixed",
                    3 => "undo",
                    4 => "differencing",
                    _ => "unknown",
                },
                if description.is_empty() {
                    "no description"
                } else {
                    &description
                }
            ),
            uuid: Some(format_uuid(&uuid)),
            is_sparse: image_type != 2,
            is_compressed: false,
            is_encrypted: false,
        };

        let mut reader = Self {
            file,
            info,
            fingerprint: String::new(),
            header: VdiHeader {
                block_size,
                data_offset,
                sector_size: if sector_size == 0 { 512 } else { sector_size },
                warnings,
            },
            block_map,
        };
        reader.fingerprint = derive_virtual_fingerprint(&reader, "vdi")?;
        Ok(reader)
    }
}

impl ReadOnlySource for VdiReader {
    fn len(&self) -> u64 {
        self.info.virtual_size
    }

    fn sector_size(&self) -> u32 {
        self.header.sector_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.info.virtual_size {
            return Ok(0);
        }
        let want = buf.len().min((self.info.virtual_size - offset) as usize);
        let block_size = self.header.block_size as u64;
        let mut done = 0usize;
        while done < want {
            let current = offset + done as u64;
            let block_index = current / block_size;
            let in_block = current % block_size;
            let chunk = ((block_size - in_block) as usize).min(want - done);
            let entry = self
                .block_map
                .get(block_index as usize)
                .copied()
                .unwrap_or(0xFFFF_FFFF);
            if entry >= 0xFFFF_FFFE {
                buf[done..done + chunk].fill(0);
            } else {
                let block_offset = self.header.data_offset + entry as u64 * block_size + in_block;
                let n = self
                    .file
                    .read_at(block_offset, &mut buf[done..done + chunk])?;
                if n < chunk {
                    buf[done + n..done + chunk].fill(0);
                }
            }
            done += chunk;
        }
        Ok(done)
    }

    fn identity(&self) -> SourceIdentity {
        inherited_virtual_identity(&self.file, self.info.virtual_size, &self.fingerprint)
    }

    fn description(&self) -> crate::source::SourceDescription {
        crate::source::SourceDescription {
            identity: self.identity(),
            sector_size: self.header.sector_size,
            read_only: true,
            warnings: {
                let mut warnings = self.header.warnings.clone();
                warnings.push(format!(
                    "VDI virtual disk: {} bytes virtual, {} bytes physical, {} byte blocks",
                    self.info.virtual_size, self.info.physical_size, self.header.block_size
                ));
                warnings
            },
        }
    }
}

impl VirtualDiskReader for VdiReader {
    fn info(&self) -> &VirtualDiskInfo {
        &self.info
    }
    fn format(&self) -> VirtualDiskFormat {
        VirtualDiskFormat::Vdi
    }
}

// ============================================================================
// Forensic Image Formats (E01/Ex01, AFF4)
// ============================================================================

/// Open forensic image formats (E01/Ex01, AFF4)
pub fn open_forensic_image(path: &Path) -> Result<Box<dyn VirtualDiskReader>> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "e01" | "ex01" | "s01" | "l01" => open_ewf(path),
        "aff" | "afm" | "afd" | "aff4" => open_aff(path),
        _ => Err(Error::invalid("Unknown forensic image format")),
    }
}

fn open_ewf(path: &Path) -> Result<Box<dyn VirtualDiskReader>> {
    crate::ewf::EwfReader::open(path).map(|r| Box::new(r) as Box<dyn VirtualDiskReader>)
}

fn open_aff(path: &Path) -> Result<Box<dyn VirtualDiskReader>> {
    crate::aff4::Aff4Reader::open(path).map(|r| Box::new(r) as Box<dyn VirtualDiskReader>)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::{tempdir, NamedTempFile};

    struct IdentityOnlyReader {
        identity: SourceIdentity,
        info: VirtualDiskInfo,
    }

    impl ReadOnlySource for IdentityOnlyReader {
        fn len(&self) -> u64 {
            0
        }

        fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize> {
            Ok(0)
        }

        fn identity(&self) -> SourceIdentity {
            self.identity.clone()
        }
    }

    impl VirtualDiskReader for IdentityOnlyReader {
        fn info(&self) -> &VirtualDiskInfo {
            &self.info
        }

        fn format(&self) -> VirtualDiskFormat {
            VirtualDiskFormat::Raw
        }
    }

    #[test]
    fn vhd_fixed_disk() {
        let mut file = NamedTempFile::new().unwrap();
        let mut disk = vec![0u8; 10 * 1024 * 1024]; // 10 MB including the 512-byte footer
        let virtual_size = (disk.len() - 512) as u64;

        // Write some test data at offset 1 MB
        let test_data = b"TEST DATA IN VHD FIXED DISK";
        disk[1024 * 1024..1024 * 1024 + test_data.len()].copy_from_slice(test_data);

        // Write VHD footer at end
        let footer_start = disk.len() - 512;
        let mut footer = [0u8; 512];
        footer[0..8].copy_from_slice(b"conectix");
        footer[8..12].copy_from_slice(&0u32.to_be_bytes()); // features
        footer[12..16].copy_from_slice(&0x00010000u32.to_be_bytes()); // version
        footer[16..24].copy_from_slice(&0xFFFFFFFFFFFFFFFFu64.to_be_bytes()); // data_offset (fixed)
        footer[24..28].copy_from_slice(&0u32.to_be_bytes()); // timestamp
        footer[28..32].copy_from_slice(b"test"); // creator_app
        footer[32..36].copy_from_slice(&0u32.to_be_bytes()); // creator_version
        footer[36..40].copy_from_slice(b"Wi2k"); // creator_host_os
        footer[40..48].copy_from_slice(&virtual_size.to_be_bytes()); // original_size
        footer[48..56].copy_from_slice(&virtual_size.to_be_bytes()); // current_size
        footer[56..60].copy_from_slice(&[0, 0, 0, 0]); // geometry
        footer[60..64].copy_from_slice(&2u32.to_be_bytes()); // disk_type = fixed
        footer[68..84].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]); // UUID
        footer[84] = 0; // saved_state
                        // reserved already zero

        // Compute checksum (skip checksum field at 64-67)
        let mut sum: u32 = 0;
        for (i, byte) in footer.iter().enumerate() {
            if (64..68).contains(&i) {
                continue;
            }
            sum = sum.wrapping_add(*byte as u32);
        }
        footer[64..68].copy_from_slice(&(!sum).to_be_bytes());

        disk[footer_start..footer_start + 512].copy_from_slice(&footer);

        file.write_all(&disk).unwrap();
        file.flush().unwrap();

        // Verify checksum by reading back
        let src = FileSource::open(file.path()).unwrap();
        let file_len = src.len();
        let footer_data = src.read_vec(file_len - 512, 512).unwrap();
        let mut verify_sum: u32 = 0;
        for (i, byte) in footer_data.iter().enumerate() {
            if (64..68).contains(&i) {
                continue;
            }
            verify_sum = verify_sum.wrapping_add(*byte as u32);
        }
        let stored_checksum = u32::from_be_bytes(footer_data[64..68].try_into().unwrap());
        assert_eq!(
            !verify_sum, stored_checksum,
            "Checksum mismatch: computed={:x}, stored={:x}",
            !verify_sum, stored_checksum
        );

        let reader = VhdReader::open(file.path()).unwrap();
        assert_eq!(reader.info.virtual_size, virtual_size);
        assert!(!reader.info.is_sparse);

        // Read test data
        let test_data = b"TEST DATA IN VHD FIXED DISK";
        let mut buf = vec![0u8; test_data.len()];
        let n = reader.read_at(1024 * 1024, &mut buf).unwrap();
        assert_eq!(n, test_data.len());
        assert_eq!(&buf, test_data);
    }

    // ------------------------------------------------------------------
    // Fixture helpers
    // ------------------------------------------------------------------

    fn put_u32_be(buf: &mut [u8], at: usize, value: u32) {
        buf[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn put_u64_be(buf: &mut [u8], at: usize, value: u64) {
        buf[at..at + 8].copy_from_slice(&value.to_be_bytes());
    }

    fn put_u32_le(buf: &mut [u8], at: usize, value: u32) {
        buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u16_le(buf: &mut [u8], at: usize, value: u16) {
        buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64_le(buf: &mut [u8], at: usize, value: u64) {
        buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn finish_vhd_footer(footer: &mut [u8; 512]) {
        footer[64..68].fill(0);
        let mut sum = 0u32;
        for &byte in footer.iter() {
            sum = sum.wrapping_add(byte as u32);
        }
        footer[64..68].copy_from_slice(&(!sum).to_be_bytes());
    }

    fn vhd_footer(disk_type: u32, virtual_size: u64) -> [u8; 512] {
        let mut footer = [0u8; 512];
        footer[0..8].copy_from_slice(b"conectix");
        put_u32_be(&mut footer, 8, 2); // features: reserved + temp
        put_u32_be(&mut footer, 12, 0x0001_0000);
        put_u64_be(&mut footer, 16, u64::MAX); // fixed-disk sentinel
        footer[28..32].copy_from_slice(b"test");
        footer[36..40].copy_from_slice(b"Wi2k");
        put_u64_be(&mut footer, 40, virtual_size);
        put_u64_be(&mut footer, 48, virtual_size);
        put_u32_be(&mut footer, 60, disk_type);
        footer[68..84].copy_from_slice(&[0x10; 16]);
        finish_vhd_footer(&mut footer);
        footer
    }

    fn set_crc32c(buf: &mut [u8]) {
        buf[4..8].fill(0);
        let crc = crc32c(buf);
        buf[4..8].copy_from_slice(&crc.to_le_bytes());
    }

    // ------------------------------------------------------------------
    // VHD dynamic
    // ------------------------------------------------------------------

    #[test]
    fn vhd_dynamic_disk_honours_bat_and_sector_bitmap() {
        const BLOCK: usize = 2 * 1024 * 1024;
        const VIRTUAL: u64 = 6 * 1024 * 1024;
        const BLOCK0_OFFSET: usize = 4 * 512; // BAT lives at sector 3
        const BLOCK2_OFFSET: usize = BLOCK0_OFFSET + 512 + BLOCK;

        let mut disk = vec![0u8; BLOCK2_OFFSET + 512 + BLOCK + 512];
        disk[0..512].copy_from_slice(&vhd_footer(3, VIRTUAL));

        // Dynamic header at sector 1.
        let dyn_at = 512;
        disk[dyn_at..dyn_at + 8].copy_from_slice(b"cxsparse");
        put_u64_be(&mut disk, dyn_at + 8, u64::MAX); // data_offset
        put_u64_be(&mut disk, dyn_at + 16, 3 * 512); // table_offset
        put_u32_be(&mut disk, dyn_at + 24, 0x0001_0000);
        put_u32_be(&mut disk, dyn_at + 28, 3); // max_table_entries
        put_u32_be(&mut disk, dyn_at + 32, BLOCK as u32);
        let mut sum = 0u32;
        for byte in &disk[dyn_at..dyn_at + 1024] {
            sum = sum.wrapping_add(*byte as u32);
        }
        put_u32_be(&mut disk, dyn_at + 36, !sum);

        // BAT: block 0 and block 2 allocated, block 1 unallocated.
        put_u32_be(&mut disk, 3 * 512, (BLOCK0_OFFSET / 512) as u32);
        put_u32_be(&mut disk, 3 * 512 + 4, 0xFFFF_FFFF);
        put_u32_be(&mut disk, 3 * 512 + 8, (BLOCK2_OFFSET / 512) as u32);

        // Block 0: bitmap marks every sector allocated except sector 5.
        let bitmap = &mut disk[BLOCK0_OFFSET..BLOCK0_OFFSET + 512];
        bitmap.fill(0xFF);
        bitmap[0] &= !(1 << 5);
        disk[BLOCK0_OFFSET + 512..BLOCK0_OFFSET + 512 + BLOCK].fill(0xAB);

        // Block 2: fully allocated, different pattern.
        disk[BLOCK2_OFFSET..BLOCK2_OFFSET + 512].fill(0xFF);
        disk[BLOCK2_OFFSET + 512..BLOCK2_OFFSET + 512 + BLOCK].fill(0xCD);

        let footer_at = disk.len() - 512;
        disk[footer_at..].copy_from_slice(&vhd_footer(3, VIRTUAL));

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&disk).unwrap();
        file.flush().unwrap();

        let reader = VhdReader::open(file.path()).unwrap();
        assert_eq!(reader.info.virtual_size, VIRTUAL);
        assert_eq!(reader.block_size, BLOCK as u64);
        assert_eq!(reader.bitmap_size, 512);

        let mut buf = [0u8; 32];
        reader.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, [0xAB; 32]);

        // Sector 5 is marked unallocated in the bitmap.
        let mut sector = [0xFFu8; 512];
        reader.read_at(5 * 512, &mut sector).unwrap();
        assert_eq!(sector, [0u8; 512]);

        // Block 1 has no BAT entry.
        let mut unallocated = [0xFFu8; 512];
        reader
            .read_at(BLOCK as u64 + 100, &mut unallocated)
            .unwrap();
        assert_eq!(unallocated, [0u8; 512]);

        // Read spanning the block 0 / block 1 boundary.
        let mut span = [0u8; 32];
        reader.read_at(BLOCK as u64 - 16, &mut span).unwrap();
        assert_eq!(&span[..16], &[0xAB; 16]);
        assert_eq!(&span[16..], &[0u8; 16]);

        let mut block2 = [0u8; 64];
        reader.read_at(4 * 1024 * 1024, &mut block2).unwrap();
        assert_eq!(block2, [0xCD; 64]);

        // Reads past the virtual end return nothing.
        assert_eq!(reader.read_at(VIRTUAL, &mut buf).unwrap(), 0);
    }

    // ------------------------------------------------------------------
    // VHDX
    // ------------------------------------------------------------------

    #[test]
    fn vhdx_dynamic_disk_reads_bat_payload_and_states() {
        const BLOCK: usize = 1024 * 1024;
        const VIRTUAL: u64 = 4 * BLOCK as u64;
        const BAT_OFFSET: usize = 1024 * 1024;
        const METADATA_OFFSET: usize = 2 * 1024 * 1024;
        const FILE_SIZE: usize = 5 * 1024 * 1024;

        let mut disk = vec![0u8; FILE_SIZE];
        disk[0..8].copy_from_slice(b"vhdxfile");

        for header_at in [64 * 1024usize, 128 * 1024] {
            let header = &mut disk[header_at..header_at + 4096];
            header[0..4].copy_from_slice(b"head");
            put_u64_le(header, 8, 1);
            header[16..32].fill(0x21);
            header[32..48].fill(0x22);
            put_u16_le(header, 64, 0); // log version
            put_u16_le(header, 66, 1); // version
            put_u32_le(header, 68, 0); // log length
            put_u64_le(header, 72, 0); // log offset
            set_crc32c(header);
        }

        for table_at in [192 * 1024usize, 256 * 1024] {
            let table = &mut disk[table_at..table_at + 65536];
            table[0..4].copy_from_slice(b"regi");
            put_u32_le(table, 8, 2);
            table[16..32].copy_from_slice(&VHDX_BAT_GUID);
            put_u64_le(table, 32, BAT_OFFSET as u64);
            put_u32_le(table, 40, 1024 * 1024);
            put_u32_le(table, 44, 1);
            table[48..64].copy_from_slice(&VHDX_METADATA_GUID);
            put_u64_le(table, 64, METADATA_OFFSET as u64);
            put_u32_le(table, 72, 1024 * 1024);
            put_u32_le(table, 76, 1);
            set_crc32c(table);
        }

        // Metadata table with the five items Relift consumes.
        let meta = &mut disk[METADATA_OFFSET..METADATA_OFFSET + 1024 * 1024];
        meta[0..8].copy_from_slice(b"metadata");
        put_u16_le(meta, 10, 5);
        let items: [([u8; 16], usize, usize); 5] = [
            (VHDX_FILE_PARAMETERS_GUID, 65536, 8),
            (VHDX_VIRTUAL_SIZE_GUID, 65544, 8),
            (VHDX_LOGICAL_SECTOR_GUID, 65552, 4),
            (VHDX_PHYSICAL_SECTOR_GUID, 65556, 4),
            (VHDX_VIRTUAL_DISK_ID_GUID, 65560, 16),
        ];
        for (index, (guid, offset, length)) in items.iter().enumerate() {
            let at = 32 + index * 32;
            meta[at..at + 16].copy_from_slice(guid);
            put_u32_le(meta, at + 16, *offset as u32);
            put_u32_le(meta, at + 20, *length as u32);
        }
        put_u32_le(meta, 65536, BLOCK as u32);
        put_u32_le(meta, 65540, 0); // dynamic, no parent
        put_u64_le(meta, 65544, VIRTUAL);
        put_u32_le(meta, 65552, 512);
        put_u32_le(meta, 65556, 4096);
        meta[65560..65576].fill(0x33);

        // BAT: block 0 fully present, block 1 not present, block 2 fully
        // present, block 3 explicitly zero. A dynamic disk needs no sector
        // bitmap entry for the trailing partial chunk.
        let payload_offsets = [3 * 1024 * 1024usize, 4 * 1024 * 1024];
        put_u64_le(&mut disk, BAT_OFFSET, payload_offsets[0] as u64 | 6);
        put_u64_le(&mut disk, BAT_OFFSET + 8, 0);
        put_u64_le(&mut disk, BAT_OFFSET + 16, payload_offsets[1] as u64 | 6);
        put_u64_le(&mut disk, BAT_OFFSET + 24, 2);

        disk[payload_offsets[0]..payload_offsets[0] + BLOCK].fill(0x11);
        disk[payload_offsets[1]..payload_offsets[1] + BLOCK].fill(0x33);

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&disk).unwrap();
        file.flush().unwrap();

        let mut differencing_disk = disk.clone();
        put_u32_le(
            &mut differencing_disk,
            METADATA_OFFSET + 65540,
            2, // has-parent: inherited blocks must not become synthetic zeros
        );
        let mut differencing = NamedTempFile::new().unwrap();
        differencing.write_all(&differencing_disk).unwrap();
        differencing.flush().unwrap();
        let error = VhdxReader::open(differencing.path()).err().unwrap();
        assert!(matches!(&error, Error::NotImplemented(_)), "{error}");
        assert!(error.to_string().contains("parent-chain"), "{error}");

        let reader = VhdxReader::open(file.path()).unwrap();
        assert_eq!(reader.info.virtual_size, VIRTUAL);
        assert_eq!(reader.block_size, BLOCK as u64);
        assert_eq!(reader.logical_sector_size, 512);
        assert_eq!(reader.physical_sector_size, 4096);
        assert_eq!(reader.bat.len(), 4);

        let mut buf = [0u8; 64];
        reader.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, [0x11; 64]);

        // Spans block 0 into not-present block 1.
        let mut span = [0u8; 64];
        reader.read_at(BLOCK as u64 - 32, &mut span).unwrap();
        assert_eq!(&span[..32], &[0x11; 32]);
        assert_eq!(&span[32..], &[0u8; 32]);

        let mut block2 = [0u8; 32];
        reader.read_at(2 * BLOCK as u64, &mut block2).unwrap();
        assert_eq!(block2, [0x33; 32]);

        // Block 3 is marked ZERO and must not expose stale file data.
        let mut block3 = [0xFFu8; 32];
        reader.read_at(3 * BLOCK as u64, &mut block3).unwrap();
        assert_eq!(block3, [0u8; 32]);
    }

    // ------------------------------------------------------------------
    // QCOW2
    // ------------------------------------------------------------------

    fn minimal_qcow2_image(backing_name: Option<&str>) -> Vec<u8> {
        const CLUSTER: usize = 512;

        let mut disk = vec![0u8; 2 * CLUSTER];
        put_u32_be(&mut disk, 0, QCOW2_MAGIC);
        put_u32_be(&mut disk, 4, 3);
        disk[20] = 9; // cluster_bits
        put_u64_be(&mut disk, 24, CLUSTER as u64);
        put_u32_be(&mut disk, 36, 1); // one zero L1 entry: inherit the whole cluster
        put_u64_be(&mut disk, 40, CLUSTER as u64);
        put_u32_be(&mut disk, 96, 4);
        put_u32_be(&mut disk, 100, 104);
        if let Some(name) = backing_name {
            assert!(name.len() <= 1023);
            put_u64_be(&mut disk, 8, 112);
            put_u32_be(&mut disk, 16, name.len() as u32);
            disk[112..112 + name.len()].copy_from_slice(name.as_bytes());
        }
        disk
    }

    fn write_minimal_qcow2(path: &Path, backing_name: Option<&str>) {
        std::fs::write(path, minimal_qcow2_image(backing_name)).unwrap();
    }

    fn write_qcow2_chain(directory: &Path, images: usize) -> PathBuf {
        for index in (0..images).rev() {
            let backing = (index + 1 < images).then(|| format!("{}.qcow2", index + 1));
            write_minimal_qcow2(
                &directory.join(format!("{index}.qcow2")),
                backing.as_deref(),
            );
        }
        directory.join("0.qcow2")
    }

    #[test]
    fn qcow2_identity_includes_every_backing_ancestor() {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&minimal_qcow2_image(None)).unwrap();
        file.flush().unwrap();
        let mut reader = QcowReader::open(file.path()).unwrap();

        let mut backing_identity = reader.file.identity();
        backing_identity.storage_id = Some("parent-volume".into());
        backing_identity.backing_storage_ids = vec![
            "grandparent-volume".into(),
            "great-grandparent-volume".into(),
            "grandparent-volume".into(),
        ];
        reader.backing = Some(Box::new(IdentityOnlyReader {
            identity: backing_identity,
            info: VirtualDiskInfo::default(),
        }));

        let identity = reader.identity();
        assert_eq!(
            identity.backing_storage_ids,
            [
                "parent-volume",
                "grandparent-volume",
                "great-grandparent-volume"
            ]
        );
    }

    #[test]
    fn qcow2_missing_ancestor_fails_open_instead_of_zero_filling() {
        let directory = tempdir().unwrap();
        write_minimal_qcow2(
            &directory.path().join("parent.qcow2"),
            Some("missing.qcow2"),
        );
        write_minimal_qcow2(&directory.path().join("root.qcow2"), Some("parent.qcow2"));

        let error = QcowReader::open(&directory.path().join("root.qcow2"))
            .err()
            .unwrap();
        let message = error.to_string();
        assert!(message.contains("could not be opened"), "{message}");
        assert!(message.contains("missing.qcow2"), "{message}");
    }

    #[test]
    fn qcow2_backing_cycle_is_rejected_across_nested_opens() {
        let directory = tempdir().unwrap();
        write_minimal_qcow2(&directory.path().join("a.qcow2"), Some("b.qcow2"));
        write_minimal_qcow2(&directory.path().join("b.qcow2"), Some("a.qcow2"));

        let error = QcowReader::open(&directory.path().join("a.qcow2"))
            .err()
            .unwrap();
        assert!(error.to_string().contains("cycle detected"), "{error}");
    }

    #[test]
    fn qcow2_backing_depth_limit_spans_the_whole_chain() {
        let allowed = tempdir().unwrap();
        let allowed_root = write_qcow2_chain(allowed.path(), QCOW_MAX_BACKING_DEPTH + 1);
        assert!(QcowReader::open(&allowed_root).is_ok());

        let too_deep = tempdir().unwrap();
        let too_deep_root = write_qcow2_chain(too_deep.path(), QCOW_MAX_BACKING_DEPTH + 2);
        let error = QcowReader::open(&too_deep_root).err().unwrap();
        assert!(
            error.to_string().contains("more than 8 backing images"),
            "{error}"
        );
    }

    #[test]
    fn chain_api_enumerates_every_qcow2_ancestor_child_first() {
        let directory = tempdir().unwrap();
        let root = write_qcow2_chain(directory.path(), 3);
        let chain = open_virtual_disk_chain(&root).unwrap();
        assert_eq!(chain.len(), 3);
        assert!(chain
            .iter()
            .all(|reader| reader.format() == VirtualDiskFormat::Qcow2));
        assert_eq!(
            chain[0].info().parent.as_deref().and_then(Path::file_name),
            Some(std::ffi::OsStr::new("1.qcow2"))
        );
        assert_eq!(
            chain[1].info().parent.as_deref().and_then(Path::file_name),
            Some(std::ffi::OsStr::new("2.qcow2"))
        );
        assert_eq!(chain[2].info().parent, None);
    }

    #[test]
    fn qcow2_reads_allocated_compressed_and_backing_clusters() {
        const CLUSTER_BITS: u8 = 16;
        const CLUSTER: usize = 1 << CLUSTER_BITS;
        const VIRTUAL: u64 = 4 * CLUSTER as u64;

        let backing = NamedTempFile::new().unwrap();
        let mut backing_data = vec![0u8; 4 * CLUSTER];
        backing_data.fill(0xBB);
        backing.as_file().write_all(&backing_data).unwrap();
        backing.as_file().flush().unwrap();
        let backing_name = backing
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();

        let l1_offset = CLUSTER;
        let l2_offset = 2 * CLUSTER;
        let data0 = 3 * CLUSTER;
        let data1 = 4 * CLUSTER;
        let compressed_at = 5 * CLUSTER;
        let mut disk = vec![0u8; 6 * CLUSTER];

        put_u32_be(&mut disk, 0, 0x5146_49FB);
        put_u32_be(&mut disk, 4, 3);
        put_u64_be(&mut disk, 8, 112); // backing file name offset
        put_u32_be(&mut disk, 16, backing_name.len() as u32);
        disk[20] = CLUSTER_BITS;
        put_u64_be(&mut disk, 24, VIRTUAL);
        put_u32_be(&mut disk, 32, 0); // crypt method
        put_u32_be(&mut disk, 36, 1); // l1_size
        put_u64_be(&mut disk, 40, l1_offset as u64);
        put_u64_be(&mut disk, 48, 0); // refcount table
        put_u32_be(&mut disk, 56, 0);
        put_u32_be(&mut disk, 60, 0);
        put_u64_be(&mut disk, 64, 0);
        put_u64_be(&mut disk, 72, 0); // incompatible features
        put_u64_be(&mut disk, 80, 0);
        put_u64_be(&mut disk, 88, 0);
        put_u32_be(&mut disk, 96, 4);
        put_u32_be(&mut disk, 100, 104);
        disk[112..112 + backing_name.len()].copy_from_slice(backing_name.as_bytes());

        put_u64_be(&mut disk, l1_offset, l2_offset as u64 | (1u64 << 63));

        // Compressed payload for guest cluster 3.
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        let compressed_source = vec![0xDDu8; CLUSTER];
        encoder.write_all(&compressed_source).unwrap();
        let compressed = encoder.finish().unwrap();
        assert!(compressed.len() < 512);
        disk[compressed_at..compressed_at + compressed.len()].copy_from_slice(&compressed);

        let x = 62 - (CLUSTER_BITS as u32 - 8);
        assert!(compressed_at < (1usize << x));
        // One 512-byte sector is enough; the sector-count field is zero.
        let compressed_entry = (1u64 << 62) | compressed_at as u64;

        put_u64_be(&mut disk, l2_offset, data0 as u64 | (1u64 << 63));
        put_u64_be(&mut disk, l2_offset + 8, data1 as u64 | (1u64 << 63));
        put_u64_be(&mut disk, l2_offset + 16, 0); // backing file
        put_u64_be(&mut disk, l2_offset + 24, compressed_entry);

        disk[data0..data0 + CLUSTER].fill(0xAA);
        disk[data1..data1 + CLUSTER].fill(0xCC);

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&disk).unwrap();
        file.flush().unwrap();

        let reader = QcowReader::open(file.path()).unwrap();
        assert_eq!(reader.info.virtual_size, VIRTUAL);
        assert_eq!(reader.cluster_size, CLUSTER as u64);
        assert!(reader.backing.is_some());

        let mut buf = [0u8; 64];
        reader.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, [0xAA; 64]);

        reader.read_at(CLUSTER as u64, &mut buf).unwrap();
        assert_eq!(buf, [0xCC; 64]);

        reader.read_at(2 * CLUSTER as u64, &mut buf).unwrap();
        assert_eq!(buf, [0xBB; 64]);

        reader.read_at(3 * CLUSTER as u64, &mut buf).unwrap();
        assert_eq!(buf, [0xDD; 64]);

        // Spanning cluster 0 into cluster 1.
        let mut span = [0u8; 64];
        reader.read_at(CLUSTER as u64 - 32, &mut span).unwrap();
        assert_eq!(&span[..32], &[0xAA; 32]);
        assert_eq!(&span[32..], &[0xCC; 32]);

        assert_eq!(reader.read_at(VIRTUAL, &mut buf).unwrap(), 0);
    }

    // ------------------------------------------------------------------
    // VDI
    // ------------------------------------------------------------------

    fn minimal_vdi_image(block_extra: u32) -> Vec<u8> {
        const BLOCK: usize = 512;
        const DATA_OFFSET: usize = 1024;

        let mut disk = vec![0u8; DATA_OFFSET + BLOCK];
        let banner = b"<<< QEMU VM Virtual Disk Image >>>\n";
        disk[..banner.len()].copy_from_slice(banner);
        put_u32_le(&mut disk, 64, 0xBEDA_107F);
        put_u32_le(&mut disk, 68, 0x0001_0001);
        put_u32_le(&mut disk, 72, 0x180);
        put_u32_le(&mut disk, 76, 1); // dynamic
        put_u32_le(&mut disk, 340, 512); // block map
        put_u32_le(&mut disk, 344, DATA_OFFSET as u32);
        put_u32_le(&mut disk, 360, 512);
        put_u64_le(&mut disk, 368, BLOCK as u64);
        put_u32_le(&mut disk, 376, BLOCK as u32);
        put_u32_le(&mut disk, 380, block_extra);
        put_u32_le(&mut disk, 384, 1);
        put_u32_le(&mut disk, 388, 1);
        put_u32_le(&mut disk, 512, 0);
        disk[DATA_OFFSET..].fill(0x5A);
        disk
    }

    #[test]
    fn vdi_rejects_nonzero_block_extra() {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&minimal_vdi_image(16)).unwrap();
        file.flush().unwrap();

        let error = VdiReader::open(file.path()).err().unwrap();
        assert!(matches!(&error, Error::NotImplemented(_)), "{error}");
        assert!(error.to_string().contains("block_extra=16"), "{error}");
    }

    #[test]
    fn vdi_differencing_images_fail_instead_of_zero_filling_parent_data() {
        let mut disk = minimal_vdi_image(0);
        put_u32_le(&mut disk, 76, 4);
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&disk).unwrap();
        file.flush().unwrap();
        let error = VdiReader::open(file.path()).err().unwrap();
        assert!(matches!(&error, Error::NotImplemented(_)), "{error}");
        assert!(error.to_string().contains("parent-chain"), "{error}");
    }

    #[test]
    fn vdi_dynamic_disk_uses_block_numbers_not_offsets() {
        const BLOCK: usize = 1024 * 1024;
        const DISK_SIZE: u64 = 3 * BLOCK as u64;
        const DATA_OFFSET: usize = 1024;

        let mut disk = vec![0u8; DATA_OFFSET + 3 * BLOCK];
        let banner = b"<<< QEMU VM Virtual Disk Image >>>\n";
        disk[..banner.len()].copy_from_slice(banner);
        put_u32_le(&mut disk, 64, 0xBEDA_107F);
        put_u32_le(&mut disk, 68, 0x0001_0001);
        put_u32_le(&mut disk, 72, 0x180);
        put_u32_le(&mut disk, 76, 1); // dynamic
        put_u32_le(&mut disk, 80, 0);
        disk[84..90].copy_from_slice(b"test\0\0");
        put_u32_le(&mut disk, 340, 512); // block map
        put_u32_le(&mut disk, 344, DATA_OFFSET as u32);
        put_u32_le(&mut disk, 360, 512);
        put_u64_le(&mut disk, 368, DISK_SIZE);
        put_u32_le(&mut disk, 376, BLOCK as u32);
        put_u32_le(&mut disk, 380, 0);
        put_u32_le(&mut disk, 384, 3);
        put_u32_le(&mut disk, 388, 2);
        disk[392..408].fill(0x44);

        put_u32_le(&mut disk, 512, 0);
        put_u32_le(&mut disk, 516, 0xFFFF_FFFF);
        put_u32_le(&mut disk, 520, 2);

        disk[DATA_OFFSET..DATA_OFFSET + BLOCK].fill(0x5A);
        disk[DATA_OFFSET + 2 * BLOCK..DATA_OFFSET + 3 * BLOCK].fill(0x6B);

        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&disk).unwrap();
        file.flush().unwrap();

        let reader = VdiReader::open(file.path()).unwrap();
        assert_eq!(reader.info.virtual_size, DISK_SIZE);
        assert_eq!(reader.info.block_size, BLOCK as u64);

        let mut buf = [0u8; 64];
        reader.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, [0x5A; 64]);

        // Block 1 is unallocated.
        let mut unallocated = [0xFFu8; 64];
        reader
            .read_at(BLOCK as u64 + 512, &mut unallocated)
            .unwrap();
        assert_eq!(unallocated, [0u8; 64]);

        // Block 2 must resolve via block number 2, not byte offset 2.
        let mut block2 = [0u8; 64];
        reader.read_at(2 * BLOCK as u64, &mut block2).unwrap();
        assert_eq!(block2, [0x6B; 64]);

        // Spanning block 0 into unallocated block 1.
        let mut span = [0u8; 64];
        reader.read_at(BLOCK as u64 - 32, &mut span).unwrap();
        assert_eq!(&span[..32], &[0x5A; 32]);
        assert_eq!(&span[32..], &[0u8; 32]);
    }
}
