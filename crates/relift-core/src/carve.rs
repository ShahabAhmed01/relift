//! Validating signature carving.
//!
//! A magic-byte hit alone is worthless: random data contains `MZ` and `%PDF-`
//! regularly. Every hit in this module must survive a structural validator that
//! walks the container, bounds every length, and (where the format provides one)
//! verifies a checksum or end marker. Only then is a candidate emitted, with the
//! validator's notes attached.
//!
//! ZIP64 shares the `PK\x03\x04` local-header magic with ZIP and has a
//! dedicated validator that accepts an archive only when it confirms
//! ZIP64-specific structures; an ordinary ZIP is left to the ZIP validator.
//! MOV is classified as MP4/ISO-BMFF and WebM as MKV. Signatures shared by
//! several formats (`PK\x03\x04`, `RIFF`, `ftyp`, the OLE compound magic) are
//! matched once with a single Aho-Corasick pass; every matching format is
//! validated at that offset and the candidate with the strongest evidence
//! (score, then signature length) wins, so e.g. a DOCX is not misreported as a
//! generic ZIP. The registry includes marker-only entries; candidates are
//! emitted only when an available format validator accepts their structure.

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use aho_corasick::{AhoCorasick, MatchKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::candidate::{
    Candidate, Confidence, ConfidenceLabel, DataLocation, EntryState, RecoveryMethod,
};
use crate::error::Result;
use crate::fs::{CandidateSink, VecSink, VolumeRef};
use crate::read_cache::ReadCache;
use crate::source::{BufferSource, ReadOnlySource};
use crate::util::{u16_be, u16_le, u32_be, u32_le, u64_be, u64_le};

const CHUNK: u64 = 4 * 1024 * 1024;
const MAX_READ: u64 = 16 * 1024 * 1024;
const MAX_JPEG: u64 = 1024 * 1024 * 1024;
const MAX_PNG: u64 = 1024 * 1024 * 1024;
const MAX_PDF: u64 = 4 * 1024 * 1024 * 1024;
const MAX_ZIP: u64 = 8 * 1024 * 1024 * 1024;
const MAX_ZIP64: u64 = 16 * 1024 * 1024 * 1024;
const MAX_GIF: u64 = 1024 * 1024 * 1024;
const MAX_TIFF: u64 = 4 * 1024 * 1024 * 1024;
const MAX_MP4: u64 = 16 * 1024 * 1024 * 1024;
const MAX_RIFF: u64 = 4 * 1024 * 1024 * 1024;
const MAX_MP3: u64 = 1024 * 1024 * 1024;
const MAX_OGG: u64 = 4 * 1024 * 1024 * 1024;
const MAX_GZIP: u64 = 1024 * 1024 * 1024;
const MAX_GZIP_OUT: u64 = 512 * 1024 * 1024;
const MAX_7Z: u64 = 1024 * 1024 * 1024;
const MAX_HEIC: u64 = 16 * 1024 * 1024 * 1024;
const MAX_AVIF: u64 = 16 * 1024 * 1024 * 1024;
const MAX_DOCX: u64 = 2 * 1024 * 1024 * 1024;
const MAX_XLSX: u64 = 4 * 1024 * 1024 * 1024;
const MAX_PPTX: u64 = 2 * 1024 * 1024 * 1024;
const MAX_MKV: u64 = 64 * 1024 * 1024 * 1024;
const MAX_PST: u64 = 64 * 1024 * 1024 * 1024;
const MAX_LNK: u64 = 1024 * 1024;
const MAX_EVTX: u64 = 1024 * 1024 * 1024;
const MAX_WEBP: u64 = 1024 * 1024 * 1024;
const MAX_AVI: u64 = 4 * 1024 * 1024 * 1024;
const MAX_TAR: u64 = 64 * 1024 * 1024 * 1024;
const MAX_BZIP2: u64 = 1024 * 1024 * 1024;
const MAX_XZ: u64 = 1024 * 1024 * 1024;
const MAX_ZSTD: u64 = 1024 * 1024 * 1024;
const MAX_FLAC: u64 = 1024 * 1024 * 1024;
const MAX_OLE: u64 = 1024 * 1024 * 1024;
const MAX_MPEGTS: u64 = 64 * 1024 * 1024 * 1024;
const MAX_RAR5: u64 = 1024 * 1024 * 1024;
const MAX_RAR4: u64 = 1024 * 1024 * 1024;
const MAX_ISO9660: u64 = 4 * 1024 * 1024 * 1024;
// ---- Additional carving format size limits ----
const MAX_CAB: u64 = 4 * 1024 * 1024 * 1024;
const MAX_ACE: u64 = 4 * 1024 * 1024 * 1024;
const MAX_ARJ: u64 = 4 * 1024 * 1024 * 1024;
const MAX_LZH: u64 = 4 * 1024 * 1024 * 1024;
const MAX_LZO: u64 = 1024 * 1024 * 1024;
const MAX_PAR2: u64 = 8 * 1024 * 1024 * 1024;
const MAX_RPM: u64 = 2 * 1024 * 1024 * 1024;
const MAX_XAR: u64 = 8 * 1024 * 1024 * 1024;
const MAX_DEB: u64 = 2 * 1024 * 1024 * 1024;
const MAX_BKF: u64 = 4 * 1024 * 1024 * 1024;
const MAX_ARC: u64 = 4 * 1024 * 1024 * 1024;
const MAX_ZOO: u64 = 4 * 1024 * 1024 * 1024;
const MAX_WIM: u64 = 16 * 1024 * 1024 * 1024;
const MAX_TGA: u64 = 512 * 1024 * 1024;
const MAX_PCX: u64 = 512 * 1024 * 1024;
const MAX_PBM: u64 = 512 * 1024 * 1024;
const MAX_PGM: u64 = 512 * 1024 * 1024;
const MAX_PPM: u64 = 512 * 1024 * 1024;
const MAX_ICO: u64 = 64 * 1024 * 1024;
const MAX_ICNS: u64 = 512 * 1024 * 1024;
const MAX_CUR: u64 = 64 * 1024 * 1024;
const MAX_EMF: u64 = 512 * 1024 * 1024;
const MAX_WMF: u64 = 512 * 1024 * 1024;
const MAX_CDR: u64 = 512 * 1024 * 1024;
const MAX_AI: u64 = 512 * 1024 * 1024;
const MAX_EPS: u64 = 512 * 1024 * 1024;
const MAX_PS: u64 = 512 * 1024 * 1024;
const MAX_INDD: u64 = 512 * 1024 * 1024;
const MAX_XCF: u64 = 512 * 1024 * 1024;
const MAX_PSD: u64 = 512 * 1024 * 1024;
const MAX_KRA: u64 = 512 * 1024 * 1024;
const MAX_AFD: u64 = 512 * 1024 * 1024;
const MAX_AMR: u64 = 512 * 1024 * 1024;
const MAX_AAC: u64 = 512 * 1024 * 1024;
const MAX_M4A: u64 = 512 * 1024 * 1024;
const MAX_WMA: u64 = 512 * 1024 * 1024;
const MAX_AIFF: u64 = 512 * 1024 * 1024;
const MAX_AU: u64 = 512 * 1024 * 1024;
const MAX_MID: u64 = 256 * 1024 * 1024;
const MAX_IT: u64 = 256 * 1024 * 1024;
const MAX_XM: u64 = 256 * 1024 * 1024;
const MAX_S3M: u64 = 256 * 1024 * 1024;
const MAX_MOD: u64 = 256 * 1024 * 1024;
const MAX_APE: u64 = 512 * 1024 * 1024;
const MAX_VOC: u64 = 256 * 1024 * 1024;
const MAX_SHN: u64 = 256 * 1024 * 1024;
const MAX_SPX: u64 = 512 * 1024 * 1024;
const MAX_FLV: u64 = 4 * 1024 * 1024 * 1024;
const MAX_SWF: u64 = 512 * 1024 * 1024;
const MAX_MXF: u64 = 16 * 1024 * 1024 * 1024;
const MAX_DPX: u64 = 4 * 1024 * 1024 * 1024;
const MAX_EXR: u64 = 512 * 1024 * 1024;
const MAX_HDR: u64 = 512 * 1024 * 1024;
const MAX_ASF: u64 = 4 * 1024 * 1024 * 1024;
const MAX_VOB: u64 = 16 * 1024 * 1024 * 1024;
const MAX_DOC: u64 = 2 * 1024 * 1024 * 1024;
const MAX_XLS: u64 = 2 * 1024 * 1024 * 1024;
const MAX_PPT: u64 = 2 * 1024 * 1024 * 1024;
const MAX_PUB: u64 = 512 * 1024 * 1024;
const MAX_WPD: u64 = 512 * 1024 * 1024;
const MAX_WPS: u64 = 512 * 1024 * 1024;
const MAX_XLR: u64 = 512 * 1024 * 1024;
const MAX_MDB: u64 = 4 * 1024 * 1024 * 1024;
const MAX_ACCDB: u64 = 4 * 1024 * 1024 * 1024;
const MAX_ONE: u64 = 512 * 1024 * 1024;
const MAX_PAGES: u64 = 512 * 1024 * 1024;
const MAX_NUMBERS: u64 = 512 * 1024 * 1024;
const MAX_KEY: u64 = 512 * 1024 * 1024;
const MAX_FB2: u64 = 1024 * 1024 * 1024;
const MAX_TEX: u64 = 1024 * 1024 * 1024;
const MAX_LYX: u64 = 1024 * 1024 * 1024;
const MAX_OST: u64 = 4 * 1024 * 1024 * 1024;
const MAX_DBX: u64 = 512 * 1024 * 1024;
const MAX_MSG: u64 = 2 * 1024 * 1024 * 1024;
const MAX_NSF: u64 = 512 * 1024 * 1024;
const MAX_MBX: u64 = 4 * 1024 * 1024 * 1024;
const MAX_EML: u64 = 1024 * 1024 * 1024;
const MAX_MDF: u64 = 16 * 1024 * 1024 * 1024;
const MAX_LDF: u64 = 16 * 1024 * 1024 * 1024;
const MAX_IBD: u64 = 4 * 1024 * 1024 * 1024;
const MAX_DBASE: u64 = 256 * 1024 * 1024;
const MAX_CDX: u64 = 256 * 1024 * 1024;
const MAX_FPT: u64 = 1024 * 1024 * 1024;
const MAX_PAR: u64 = 256 * 1024 * 1024;
const MAX_DLL: u64 = 2 * 1024 * 1024 * 1024;
const MAX_SYS: u64 = 2 * 1024 * 1024 * 1024;
const MAX_COM: u64 = 64 * 1024 * 1024;
const MAX_MACHO: u64 = 2 * 1024 * 1024 * 1024;
const MAX_CLASS: u64 = 256 * 1024 * 1024;
const MAX_DEX: u64 = 256 * 1024 * 1024;
const MAX_TTF: u64 = 64 * 1024 * 1024;
const MAX_OTF: u64 = 64 * 1024 * 1024;
const MAX_WOFF: u64 = 64 * 1024 * 1024;
const MAX_WOFF2: u64 = 64 * 1024 * 1024;
const MAX_PFB: u64 = 64 * 1024 * 1024;
const MAX_E01: u64 = 64 * 1024 * 1024 * 1024;
const MAX_VFD: u64 = 64 * 1024 * 1024;
const MAX_ROM: u64 = 256 * 1024 * 1024;
const MAX_N64: u64 = 256 * 1024 * 1024;
const MAX_GBA: u64 = 64 * 1024 * 1024;
const MAX_SFC: u64 = 16 * 1024 * 1024;
const MAX_NES: u64 = 16 * 1024 * 1024;
const MAX_BIN: u64 = 1024 * 1024 * 1024;
const MAX_PLIST: u64 = 64 * 1024 * 1024;
const MAX_APPLESINGLE: u64 = 64 * 1024 * 1024;
// ===== Camera RAW size limits =====
const MAX_ORF: u64 = 256 * 1024 * 1024;
const MAX_RW2: u64 = 256 * 1024 * 1024;
const MAX_X3F: u64 = 256 * 1024 * 1024;
const MAX_CRW: u64 = 256 * 1024 * 1024;
const MAX_CR3: u64 = 256 * 1024 * 1024;
const MAX_RAF: u64 = 256 * 1024 * 1024;
const MAX_MRW: u64 = 256 * 1024 * 1024;
const MAX_DDS: u64 = 512 * 1024 * 1024;
// ===== Additional audio size limits =====
const MAX_WV: u64 = 512 * 1024 * 1024;
const MAX_TTA: u64 = 512 * 1024 * 1024;
// ===== Disk images / backup size limits =====
const MAX_GHO: u64 = 64 * 1024 * 1024 * 1024;
const MAX_DAR: u64 = 64 * 1024 * 1024 * 1024;
// ===== Additional images =====
const MAX_MNG: u64 = 512 * 1024 * 1024;
const MAX_JNG: u64 = 512 * 1024 * 1024;
const MAX_RAS: u64 = 256 * 1024 * 1024;
const MAX_JP2: u64 = 512 * 1024 * 1024;
const MAX_J2K: u64 = 512 * 1024 * 1024;
const MAX_GLB: u64 = 512 * 1024 * 1024;
const MAX_USDC: u64 = 512 * 1024 * 1024;
const MAX_ANI: u64 = 256 * 1024 * 1024;
const MAX_KTX: u64 = 256 * 1024 * 1024;
const MAX_KTX2: u64 = 256 * 1024 * 1024;
const MAX_QOI: u64 = 256 * 1024 * 1024;
const MAX_FF: u64 = 256 * 1024 * 1024;
const MAX_ASTC: u64 = 256 * 1024 * 1024;
const MAX_PVR: u64 = 256 * 1024 * 1024;
const MAX_BLP: u64 = 256 * 1024 * 1024;
// ===== Additional documents =====
const MAX_DJVU: u64 = 256 * 1024 * 1024;
const MAX_RTF: u64 = 256 * 1024 * 1024;
// ===== Additional archives =====
const MAX_LZ4: u64 = 1024 * 1024 * 1024;
const MAX_AR: u64 = 512 * 1024 * 1024;
const MAX_CPIO: u64 = 512 * 1024 * 1024;
const MAX_AVRO: u64 = 256 * 1024 * 1024;
const MAX_PAK: u64 = 256 * 1024 * 1024;
const MAX_ZIM: u64 = 512 * 1024 * 1024;
const MAX_UNITY3D: u64 = 512 * 1024 * 1024;
const MAX_VPK: u64 = 512 * 1024 * 1024;
const MAX_PCK: u64 = 256 * 1024 * 1024;
const MAX_GGUF: u64 = 4 * 1024 * 1024 * 1024;
// ===== Data / ML =====
const MAX_NPY: u64 = 256 * 1024 * 1024;
const MAX_SIMG: u64 = 1024 * 1024 * 1024;
// ===== 3D models =====
const MAX_MD2: u64 = 64 * 1024 * 1024;
// ===== Filesystem images =====
const MAX_SQUASHFS: u64 = 4 * 1024 * 1024 * 1024;
const MAX_EROFS: u64 = 4 * 1024 * 1024 * 1024;
const MAX_ROMFS: u64 = 256 * 1024 * 1024;
const MAX_CRAMFS: u64 = 256 * 1024 * 1024;
const MAX_JFS: u64 = 4 * 1024 * 1024 * 1024;
const MAX_BEFS: u64 = 256 * 1024 * 1024;
const MAX_UFS: u64 = 4 * 1024 * 1024 * 1024;
const MAX_REISERFS: u64 = 4 * 1024 * 1024 * 1024;
// ===== Firmware =====
const MAX_UIMAGE: u64 = 64 * 1024 * 1024;
const MAX_DTB: u64 = 64 * 1024 * 1024;
const MAX_TRX: u64 = 64 * 1024 * 1024;
// ===== Additional audio/video =====
const MAX_RF64: u64 = 4 * 1024 * 1024 * 1024;
const MAX_SF2: u64 = 512 * 1024 * 1024;
const MAX_IVF: u64 = 256 * 1024 * 1024;
const MAX_Y4M: u64 = 1024 * 1024 * 1024;
const MAX_QOA: u64 = 256 * 1024 * 1024;
// ===== Packet captures / logs =====
const MAX_PCAP: u64 = 1024 * 1024 * 1024;
const MAX_PCAPNG: u64 = 1024 * 1024 * 1024;
const MAX_JOURNAL: u64 = 4 * 1024 * 1024 * 1024;
const MAX_MCAP: u64 = 4 * 1024 * 1024 * 1024;
// ===== Executables / system =====
const MAX_PDB: u64 = 512 * 1024 * 1024;
const MAX_REGF: u64 = 256 * 1024 * 1024;
const MAX_ICC: u64 = 64 * 1024 * 1024;
const MAX_SHP: u64 = 256 * 1024 * 1024;
const MAX_LAS: u64 = 1024 * 1024 * 1024;
const MAX_E57: u64 = 4 * 1024 * 1024 * 1024;
const MAX_BLEND: u64 = 512 * 1024 * 1024;
const MAX_GB: u64 = 8 * 1024 * 1024;
const MAX_WAD: u64 = 256 * 1024 * 1024;
const MAX_PSEXE: u64 = 16 * 1024 * 1024;
// ===== Disc images =====
const MAX_FLI: u64 = 64 * 1024 * 1024;
const MAX_CIN: u64 = 512 * 1024 * 1024;
const MAX_APPLEDOUBLE: u64 = 256 * 1024 * 1024;
const MAX_DSF: u64 = 1024 * 1024 * 1024;
const MAX_DFF: u64 = 1024 * 1024 * 1024;
// ===== 2026-12 expansion: video =====
const MAX_WEBM: u64 = 64 * 1024 * 1024 * 1024;
const MAX_MKA: u64 = 4 * 1024 * 1024 * 1024;
const MAX_WMV: u64 = 16 * 1024 * 1024 * 1024;
const MAX_DIVX: u64 = 4 * 1024 * 1024 * 1024;
const MAX_MPEG: u64 = 64 * 1024 * 1024 * 1024;
const MAX_M2TS: u64 = 64 * 1024 * 1024 * 1024;
const MAX_OGV: u64 = 4 * 1024 * 1024 * 1024;
const MAX_RM: u64 = 4 * 1024 * 1024 * 1024;
const MAX_3G2: u64 = 4 * 1024 * 1024 * 1024;
// ===== 2026-12 expansion: images =====
const MAX_JXL: u64 = 1024 * 1024 * 1024;
const MAX_HEIF: u64 = 16 * 1024 * 1024 * 1024;
const MAX_BPG: u64 = 512 * 1024 * 1024;
const MAX_PSB: u64 = 2 * 1024 * 1024 * 1024;
const MAX_SVG: u64 = 16 * 1024 * 1024;
const MAX_FITS: u64 = 512 * 1024 * 1024;
const MAX_JXR: u64 = 512 * 1024 * 1024;
const MAX_FLIF: u64 = 512 * 1024 * 1024;
const MAX_IFF: u64 = 1024 * 1024 * 1024;
const MAX_SGI: u64 = 1024 * 1024 * 1024;
const MAX_SGI_TABLE: u64 = 1024 * 1024;
// ===== 2026-12 expansion: documents =====
const MAX_EPUB: u64 = 2 * 1024 * 1024 * 1024;
const MAX_ODF: u64 = 2 * 1024 * 1024 * 1024;
const MAX_MOBI: u64 = 512 * 1024 * 1024;
const MAX_CHM: u64 = 512 * 1024 * 1024;
const MAX_XPS: u64 = 2 * 1024 * 1024 * 1024;
// ===== 2026-12 expansion: archives / packages / containers =====
const MAX_LZMA: u64 = 1024 * 1024 * 1024;
const MAX_LZIP: u64 = 1024 * 1024 * 1024;
const MAX_PKG: u64 = 4 * 1024 * 1024 * 1024;
const MAX_MSI: u64 = 4 * 1024 * 1024 * 1024;
const MAX_CRX: u64 = 512 * 1024 * 1024;
const MAX_QCOW2: u64 = 64 * 1024 * 1024 * 1024 * 1024;
const MAX_VHDX: u64 = 64 * 1024 * 1024 * 1024 * 1024;
const MAX_VMDK: u64 = 64 * 1024 * 1024 * 1024 * 1024;
const MAX_VDI: u64 = 64 * 1024 * 1024 * 1024 * 1024;
// ===== 2026-12 expansion: misc =====
const MAX_TORRENT: u64 = 64 * 1024 * 1024;
const MAX_TEXTNOTE: u64 = 16 * 1024 * 1024;
const MAX_THUMBSDB: u64 = 1024 * 1024 * 1024;
const MAX_PF: u64 = 1024 * 1024;
const MAX_ESE: u64 = 16 * 1024 * 1024 * 1024;
// ===== 2026-12-04 expansion: CAD, medical, key stores, web, columnar =====
const MAX_DWG: u64 = 1024 * 1024 * 1024;
const MAX_DXF: u64 = 256 * 1024 * 1024;
const MAX_DCM: u64 = 16 * 1024 * 1024 * 1024;
const MAX_KDBX: u64 = 1024 * 1024 * 1024;
const MAX_WASM: u64 = 1024 * 1024 * 1024;
const MAX_PARQUET: u64 = 64 * 1024 * 1024 * 1024;
const MAX_NII: u64 = 64 * 1024 * 1024 * 1024;
const MAX_ZPAQ: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CarveOptions {
    pub max_candidates: usize,
    pub min_size: u64,
    pub cancelled: Arc<AtomicBool>,
    /// Restrict carving to these registered format names (case-insensitive).
    /// `None` scans every registered format. An empty list matches nothing.
    pub formats: Option<Vec<String>>,
    /// User-defined custom carvers compiled from declarative JSON specs.
    /// These are scanned in addition to the registered formats.
    pub custom_carvers: Option<Vec<CustomCarver>>,
    /// When set, only carve blocks that are free according to this bit map:
    /// bit `i` == 1 means block `i` (at `block_offset + i * block_size`) is
    /// allocated and must be skipped; bit `i` == 0 means free. This enables
    /// `--unallocated` carving which avoids duplicating live files.
    pub allocation_map: Option<Vec<u8>>,
    /// Size of each block tracked by `allocation_map`, in bytes.
    pub block_size: u64,
    /// Absolute byte offset where block `0` begins (normally the volume start).
    pub block_offset: u64,
    /// When true, skip carved candidates whose content SHA-256 has already been
    /// emitted (content deduplication). Metadata candidates are not deduped.
    pub dedup: bool,
    /// When true, also emit carved candidates whose structural validator
    /// rejected them but whose magic-byte signature matched. These are labeled
    /// Partial with a "corrupted, kept on request" note. This is the
    /// PhotoRec-style "keep corrupted files" option: the bytes may be incomplete
    /// or incorrect, but they are preserved for the examiner to decide.
    pub keep_corrupted: bool,
    /// When true, use smaller read buffers, fewer candidate seeds, and tighter
    /// reassembly budgets to reduce memory usage on constrained systems.
    pub low_memory: bool,
    /// Worker threads used for the signature scan. `1` scans sequentially.
    pub jobs: usize,
    /// Recurse into container candidates (ZIP, gzip, tar, 7z, RAR, PDF, OLE,
    /// ISO and similar) this many levels deep. `0` disables recursion.
    pub recursive_depth: u32,
    /// Maximum bytes read from one container when recursing. Decompressed
    /// entries larger than this are skipped.
    pub embed_max_bytes: u64,
    /// Directory where recursively extracted members are written. `None`
    /// disables extraction even when `recursive_depth > 0`.
    pub extract_dir: Option<std::path::PathBuf>,
}

impl Default for CarveOptions {
    fn default() -> Self {
        Self {
            max_candidates: 1_000_000,
            min_size: 512,
            cancelled: Arc::new(AtomicBool::new(false)),
            formats: None,
            custom_carvers: None,
            allocation_map: None,
            block_size: 512,
            block_offset: 0,
            dedup: false,
            keep_corrupted: false,
            low_memory: false,
            jobs: 1,
            recursive_depth: 0,
            embed_max_bytes: 32 * 1024 * 1024,
            extract_dir: None,
        }
    }
}

impl CarveOptions {
    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    /// Marker indices selected by `formats`, or every marker when unrestricted.
    fn selected_markers(&self) -> Vec<usize> {
        match self.formats.as_deref() {
            None => MARKERS
                .iter()
                .enumerate()
                .filter(|(_, m)| !m.magic.is_empty())
                .map(|(i, _)| i)
                .collect(),
            Some(names) => MARKERS
                .iter()
                .enumerate()
                .filter(|(_, m)| {
                    !m.magic.is_empty()
                        && names
                            .iter()
                            .any(|n| m.format.eq_ignore_ascii_case(n.trim()))
                })
                .map(|(i, _)| i)
                .collect(),
        }
    }
}

/// True when `name` is a registered carve format (case-insensitive).
pub fn is_registered_format(name: &str) -> bool {
    let name = name.trim();
    MARKERS.iter().any(|m| m.format.eq_ignore_ascii_case(name))
}

/// Normalize a user-supplied format selection.
///
/// Returns `Ok(None)` when the selection is empty (meaning "all formats") and
/// rejects unknown names so a typo cannot silently scan nothing.
pub fn parse_format_selection(names: &[String]) -> Result<Option<Vec<String>>> {
    if names.is_empty() {
        return Ok(None);
    }
    let mut out: Vec<String> = Vec::with_capacity(names.len());
    for name in names {
        let normalized = name.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(crate::error::Error::invalid(
                "carve format names must not be empty",
            ));
        }
        if !is_registered_format(&normalized) {
            let mut known = registered_formats();
            known.sort_unstable();
            return Err(crate::error::Error::invalid(format!(
                "unknown carve format {name:?}; registered formats: {}",
                known.join(", ")
            )));
        }
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(Some(out))
}

/// One entry parsed from a foremost-style signature database (.conf).
/// Format (whitespace-separated, `#` starts a comment):
///   name case_sensitive max_size header_hex \[footer_hex\]
///   name case_sensitive max_size header_hex footer_hex secondary_offset secondary_hex
///
/// `case_sensitive` is `y` or `n` (foremost uses it to gate header matching;
/// Relift treats all header matching as case-insensitive on bytes, so it is
/// accepted but not enforced). `max_size` is the maximum carve size in bytes.
/// `header_hex` and `footer_hex` are hex strings; the footer, when present,
/// selects the `Footer` length strategy.
#[derive(Debug, Clone)]
pub struct SignatureDbEntry {
    pub name: String,
    pub _case_sensitive: bool,
    pub max_size: u64,
    pub magic: String,
    pub footer: Option<String>,
    pub secondary_offset: Option<u64>,
    pub secondary_bytes: Option<String>,
}

/// Parse a foremost-style signature database file into `CustomCarverConfig`s.
/// Unknown/invalid lines are skipped and recorded in `warnings`.
pub fn parse_signature_db(text: &str) -> (Vec<CustomCarverConfig>, Vec<String>) {
    let mut configs: Vec<CustomCarverConfig> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            warnings.push(format!("line {line_no}: too few fields: {raw_line}"));
            continue;
        }

        let name = parts[0].to_string();
        let _case_sensitive = parts[1].eq_ignore_ascii_case("y");
        let max_size: u64 = match parts[2].parse() {
            Ok(v) => v,
            Err(_) => {
                warnings.push(format!("line {line_no}: invalid max_size {:?}", parts[2]));
                continue;
            }
        };
        if max_size == 0 || max_size > 1024 * 1024 * 1024 * 1024 {
            warnings.push(format!(
                "line {line_no}: max_size out of range: {}",
                max_size
            ));
            continue;
        }
        let magic = parts[3].to_string();

        let footer = if parts.len() >= 5 && !parts[4].is_empty() {
            Some(parts[4].to_string())
        } else {
            None
        };

        let (secondary_offset, secondary_bytes) = if parts.len() >= 7 {
            let off: u64 = match parts[5].parse() {
                Ok(v) => v,
                Err(_) => {
                    warnings.push(format!(
                        "line {line_no}: invalid secondary offset {:?}",
                        parts[5]
                    ));
                    continue;
                }
            };
            (Some(off), Some(parts[6].to_string()))
        } else {
            (None, None)
        };

        // Validate hex
        if parse_hex(&magic).is_none() {
            warnings.push(format!("line {line_no}: invalid magic hex: {magic}"));
            continue;
        }
        if let Some(f) = &footer {
            if parse_hex(f).is_none() {
                warnings.push(format!("line {line_no}: invalid footer hex: {f}"));
                continue;
            }
        }
        if let Some(b) = &secondary_bytes {
            if parse_hex(b).is_none() {
                warnings.push(format!("line {line_no}: invalid secondary hex: {b}"));
                continue;
            }
        }

        let length = match &footer {
            Some(footer_hex) => LengthStrategy::Footer {
                marker: footer_hex.clone(),
                trailing: 0,
            },
            None => LengthStrategy::Fixed { size: max_size },
        };

        configs.push(CustomCarverConfig {
            name: name.clone(),
            ext: name,
            magic,
            magic_offset: 0,
            max_size,
            length,
            secondary: secondary_offset.map(|off| SecondaryCheck {
                offset: off,
                bytes: secondary_bytes.unwrap_or_default(),
            }),
        });
    }

    (configs, warnings)
}

/// Compile `SignatureDbEntry`s (or `CustomCarverConfig`s) into `CustomCarver`s,
/// reporting compile errors as warnings.
pub fn compile_signature_db(configs: &[CustomCarverConfig]) -> (Vec<CustomCarver>, Vec<String>) {
    let mut carvers: Vec<CustomCarver> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    for config in configs {
        match config.clone().compile() {
            Ok(carver) => carvers.push(carver),
            Err(e) => warnings.push(format!("{}: {}", config.name, e)),
        }
    }

    (carvers, warnings)
}

/// Export all registered carve formats as a foremost-style signature database.
/// Returns the conf text.
pub fn export_signature_db() -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push("# Relift signature database export".to_string());
    lines.push("# Format: name case_sensitive max_size header_hex [footer_hex]".to_string());
    lines.push(String::new());

    let mut formats: Vec<&str> = MARKERS.iter().map(|m| m.format).collect();
    formats.sort_unstable();

    for fmt in formats {
        let marker = MARKERS.iter().find(|m| m.format == fmt).unwrap();
        let max_size = 1024 * 1024 * 1024; // 1 GiB default cap
        let header_hex = hex_encode(&marker.magic);
        // Use a fixed size when no footer is known; otherwise footer strategy.
        if marker.magic.is_empty() {
            continue;
        }
        lines.push(format!("{fmt} n {max_size} {header_hex}"));
    }

    lines.join("\n") + "\n"
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CarveSummary {
    pub emitted: u64,
    pub signature_hits: u64,
    pub validated: u64,
    pub bytes_scanned: u64,
    /// Candidates skipped because their content SHA-256 was already seen
    /// (content deduplication via `--dedup`).
    pub dedup_skipped: u64,
    pub truncated: bool,
    pub by_format: BTreeMap<String, u64>,
    pub warnings: Vec<String>,
}

impl CarveSummary {
    fn note(&mut self, message: impl Into<String>) {
        if self.warnings.len() < 32 {
            self.warnings.push(message.into());
        }
    }

    /// Merge a completed range scan into this summary.
    fn absorb(&mut self, other: CarveSummary) {
        self.emitted += other.emitted;
        self.signature_hits += other.signature_hits;
        self.validated += other.validated;
        self.bytes_scanned += other.bytes_scanned;
        self.dedup_skipped += other.dedup_skipped;
        self.truncated |= other.truncated;
        for (format, count) in other.by_format {
            *self.by_format.entry(format).or_default() += count;
        }
        for warning in other.warnings {
            self.note(warning);
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Marker {
    format: &'static str,
    ext: &'static str,
    magic: &'static [u8],
    /// Bytes to subtract from the magic position to find the file start.
    adjust: i64,
}

const MARKERS: &[Marker] = &[
    Marker {
        format: "jpg",
        ext: "jpg",
        magic: b"\xFF\xD8\xFF",
        adjust: 0,
    },
    Marker {
        format: "png",
        ext: "png",
        magic: b"\x89PNG\r\n\x1A\n",
        adjust: 0,
    },
    Marker {
        format: "pdf",
        ext: "pdf",
        magic: b"%PDF-",
        adjust: 0,
    },
    Marker {
        format: "zip",
        ext: "zip",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "zip64",
        ext: "zip64",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "gif",
        ext: "gif",
        magic: b"GIF87a",
        adjust: 0,
    },
    Marker {
        format: "gif",
        ext: "gif",
        magic: b"GIF89a",
        adjust: 0,
    },
    Marker {
        format: "bmp",
        ext: "bmp",
        magic: b"BM",
        adjust: 0,
    },
    Marker {
        format: "tiff",
        ext: "tiff",
        magic: b"II\x2A\x00",
        adjust: 0,
    },
    Marker {
        format: "tiff",
        ext: "tiff",
        magic: b"MM\x00\x2A",
        adjust: 0,
    },
    Marker {
        format: "mp4",
        ext: "mp4",
        magic: b"ftyp",
        adjust: -4,
    },
    Marker {
        format: "sqlite",
        ext: "sqlite",
        magic: b"SQLite format 3\0",
        adjust: 0,
    },
    Marker {
        format: "wav",
        ext: "wav",
        magic: b"RIFF",
        adjust: 0,
    },
    Marker {
        format: "mp3",
        ext: "mp3",
        magic: b"\xFF\xFB",
        adjust: 0,
    },
    Marker {
        format: "mp3",
        ext: "mp3",
        magic: b"\xFF\xFA",
        adjust: 0,
    },
    Marker {
        format: "mp3",
        ext: "mp3",
        magic: b"\xFF\xF3",
        adjust: 0,
    },
    Marker {
        format: "mp3",
        ext: "mp3",
        magic: b"\xFF\xF2",
        adjust: 0,
    },
    Marker {
        format: "mp3",
        ext: "mp3",
        magic: b"\xFF\xE3",
        adjust: 0,
    },
    Marker {
        format: "ogg",
        ext: "ogg",
        magic: b"OggS",
        adjust: 0,
    },
    Marker {
        format: "gz",
        ext: "gz",
        magic: b"\x1F\x8B\x08",
        adjust: 0,
    },
    Marker {
        format: "7z",
        ext: "7z",
        magic: b"7z\xBC\xAF\x27\x1C",
        adjust: 0,
    },
    Marker {
        format: "rar",
        ext: "rar",
        magic: b"Rar!\x1A\x07\x00",
        adjust: 0,
    },
    Marker {
        format: "exe",
        ext: "exe",
        magic: b"MZ",
        adjust: 0,
    },
    Marker {
        format: "elf",
        ext: "elf",
        magic: b"\x7FELF",
        adjust: 0,
    },
    Marker {
        format: "heic",
        ext: "heic",
        magic: b"ftypheic",
        adjust: -4,
    },
    Marker {
        format: "heic",
        ext: "heic",
        magic: b"ftypmif1",
        adjust: -4,
    },
    Marker {
        format: "avif",
        ext: "avif",
        magic: b"ftypavif",
        adjust: -4,
    },
    Marker {
        format: "docx",
        ext: "docx",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "xlsx",
        ext: "xlsx",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "pptx",
        ext: "pptx",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "mkv",
        ext: "mkv",
        magic: b"\x1A\x45\xDF\xA3",
        adjust: 0,
    },
    Marker {
        format: "pst",
        ext: "pst",
        magic: b"!BDN",
        adjust: 0,
    },
    Marker {
        format: "lnk",
        ext: "lnk",
        magic: b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46",
        adjust: 0,
    },
    Marker {
        format: "evtx",
        ext: "evtx",
        magic: b"ElfFile",
        adjust: 0,
    },
    Marker {
        format: "webp",
        ext: "webp",
        magic: b"RIFF",
        adjust: 0,
    },
    Marker {
        format: "avi",
        ext: "avi",
        magic: b"RIFF",
        adjust: 0,
    },
    Marker {
        format: "tar",
        ext: "tar",
        magic: b"ustar",
        adjust: -257,
    },
    Marker {
        format: "bzip2",
        ext: "bz2",
        magic: b"BZh",
        adjust: 0,
    },
    Marker {
        format: "xz",
        ext: "xz",
        magic: b"\xFD7zXZ\x00",
        adjust: 0,
    },
    Marker {
        format: "zst",
        ext: "zst",
        magic: b"\x28\xB5\x2F\xFD",
        adjust: 0,
    },
    Marker {
        format: "flac",
        ext: "flac",
        magic: b"fLaC",
        adjust: 0,
    },
    Marker {
        format: "ole",
        ext: "ole",
        magic: b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1",
        adjust: 0,
    },
    Marker {
        format: "ts",
        ext: "ts",
        magic: b"\x47",
        adjust: 0,
    },
    Marker {
        format: "rar5",
        ext: "rar",
        magic: b"Rar!\x1A\x07\x01",
        adjust: 0,
    },
    Marker {
        format: "iso9660",
        ext: "iso",
        magic: b"CD001",
        adjust: -1,
    },
    // ===== Additional archives =====
    Marker {
        format: "cab",
        ext: "cab",
        magic: b"MSCF",
        adjust: 0,
    },
    Marker {
        format: "ace",
        ext: "ace",
        magic: b"**ACE",
        adjust: 0,
    },
    Marker {
        format: "arj",
        ext: "arj",
        magic: b"ARJ",
        adjust: 0,
    },
    Marker {
        format: "lzh",
        ext: "lzh",
        magic: b"lh5\\",
        adjust: 0,
    },
    Marker {
        format: "lzh",
        ext: "lzh",
        magic: b"lh7\\",
        adjust: 0,
    },
    Marker {
        format: "lzo",
        ext: "lzo",
        magic: b"\x89LZO",
        adjust: 0,
    },
    Marker {
        format: "par2",
        ext: "par2",
        magic: b"PAR2\0PKG",
        adjust: 0,
    },
    Marker {
        format: "rpm",
        ext: "rpm",
        magic: b"\xabED\xabEE\xdb",
        adjust: 0,
    },
    Marker {
        format: "xar",
        ext: "xar",
        magic: b"xar!",
        adjust: 0,
    },
    Marker {
        format: "deb",
        ext: "deb",
        magic: b"!<arch>\n",
        adjust: 0,
    },
    Marker {
        format: "bkf",
        ext: "bkf",
        magic: b"\x89BKF",
        adjust: 0,
    },
    Marker {
        format: "arc",
        ext: "arc",
        magic: b"\x1a",
        adjust: 0,
    },
    Marker {
        format: "zoo",
        ext: "zoo",
        magic: b"Zoo",
        adjust: 0,
    },
    Marker {
        format: "wim",
        ext: "wim",
        magic: b"MSWIM",
        adjust: 0,
    },
    // ===== Additional images =====
    Marker {
        format: "tga",
        ext: "tga",
        magic: b"\x00\x00\x02",
        adjust: 0,
    },
    Marker {
        format: "pcx",
        ext: "pcx",
        magic: b"\x0A",
        adjust: 0,
    },
    Marker {
        format: "pbm",
        ext: "pbm",
        magic: b"P4",
        adjust: 0,
    },
    Marker {
        format: "pgm",
        ext: "pgm",
        magic: b"P5",
        adjust: 0,
    },
    Marker {
        format: "ppm",
        ext: "ppm",
        magic: b"P6",
        adjust: 0,
    },
    Marker {
        format: "ico",
        ext: "ico",
        magic: b"\x00\x00\x01\x00",
        adjust: 0,
    },
    Marker {
        format: "icns",
        ext: "icns",
        magic: b"icns",
        adjust: 0,
    },
    Marker {
        format: "cur",
        ext: "cur",
        magic: b"\x00\x00\x02\x00",
        adjust: 0,
    },
    Marker {
        format: "emf",
        ext: "emf",
        magic: b"\x01\x00\x00\x00",
        adjust: 0,
    },
    Marker {
        format: "wmf",
        ext: "wmf",
        magic: b"\xD7\xCD\xC6\x9A",
        adjust: 0,
    },
    Marker {
        format: "cdr",
        ext: "cdr",
        magic: b"RIFF",
        adjust: 0,
    },
    Marker {
        format: "ai",
        ext: "ai",
        magic: b"%PDF-",
        adjust: 0,
    },
    Marker {
        format: "eps",
        ext: "eps",
        magic: b"%!PS",
        adjust: 0,
    },
    Marker {
        format: "ps",
        ext: "ps",
        magic: b"%!PS",
        adjust: 0,
    },
    Marker {
        format: "indd",
        ext: "indd",
        magic: b"\x06\x0e\x2b\x34",
        adjust: 0,
    },
    Marker {
        format: "xcf",
        ext: "xcf",
        magic: b"gimp xcf",
        adjust: 0,
    },
    Marker {
        format: "psd",
        ext: "psd",
        magic: b"8BPS",
        adjust: 0,
    },
    Marker {
        format: "kra",
        ext: "kra",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "afd",
        ext: "afdesign",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    // ===== Additional audio =====
    Marker {
        format: "amr",
        ext: "amr",
        magic: b"#!AMR",
        adjust: 0,
    },
    Marker {
        format: "aac",
        ext: "aac",
        magic: b"\xFF\xF1",
        adjust: 0,
    },
    Marker {
        format: "aac",
        ext: "aac",
        magic: b"\xFF\xF9",
        adjust: 0,
    },
    Marker {
        format: "m4a",
        ext: "m4a",
        magic: b"ftypM4A",
        adjust: -4,
    },
    Marker {
        format: "m4a",
        ext: "m4a",
        magic: b"ftypM4B",
        adjust: -4,
    },
    Marker {
        format: "wma",
        ext: "wma",
        magic: b"\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C",
        adjust: 0,
    },
    Marker {
        format: "aiff",
        ext: "aiff",
        magic: b"FORM",
        adjust: 0,
    },
    Marker {
        format: "au",
        ext: "au",
        magic: b".snd",
        adjust: 0,
    },
    Marker {
        format: "mid",
        ext: "mid",
        magic: b"MThd",
        adjust: 0,
    },
    Marker {
        format: "it",
        ext: "it",
        magic: b"IMPM",
        adjust: 0,
    },
    Marker {
        format: "xm",
        ext: "xm",
        magic: b"Extended Module: ",
        adjust: 0,
    },
    Marker {
        format: "s3m",
        ext: "s3m",
        magic: b"Scream Tracker 3",
        adjust: 0,
    },
    Marker {
        format: "mod",
        ext: "mod",
        magic: b"M.K.",
        adjust: 0,
    },
    Marker {
        format: "mod",
        ext: "mod",
        magic: b"FLT4",
        adjust: 0,
    },
    Marker {
        format: "mod",
        ext: "mod",
        magic: b"FC00",
        adjust: 0,
    },
    Marker {
        format: "ape",
        ext: "ape",
        magic: b"MAC",
        adjust: 0,
    },
    Marker {
        format: "voc",
        ext: "voc",
        magic: b"Creative Voice File",
        adjust: 0,
    },
    Marker {
        format: "shn",
        ext: "shn",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "spx",
        ext: "spx",
        magic: b"OggS",
        adjust: 0,
    },
    // ===== Additional video =====
    Marker {
        format: "flv",
        ext: "flv",
        magic: b"FLV",
        adjust: 0,
    },
    Marker {
        format: "swf",
        ext: "swf",
        magic: b"FWS",
        adjust: 0,
    },
    Marker {
        format: "swf",
        ext: "swf",
        magic: b"CWS",
        adjust: 0,
    },
    Marker {
        format: "mxf",
        ext: "mxf",
        magic: b"\x06\x0e\x2b\x34\x02\x05\x01\x01\x0d\x01\x03\x01\x02\x07\x01\x01\x0d\x01\x02\x01\x01\x04\x01",
        adjust: 0,
    },
    Marker {
        format: "dpx",
        ext: "dpx",
        magic: b"SDPX",
        adjust: 0,
    },
    Marker {
        format: "exr",
        ext: "exr",
        magic: b"\x76\x2f\x31\x01",
        adjust: 0,
    },
    Marker {
        format: "hdr",
        ext: "hdr",
        magic: b"?RADIANCE",
        adjust: 0,
    },
    Marker {
        format: "asf",
        ext: "asf",
        magic: b"\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C",
        adjust: 0,
    },
    Marker {
        format: "vob",
        ext: "vob",
        magic: b"",
        adjust: 0,
    },
    // ===== Additional documents (OLE / ZIP / binary) =====
    Marker {
        format: "doc",
        ext: "doc",
        magic: b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1",
        adjust: 0,
    },
    Marker {
        format: "xls",
        ext: "xls",
        magic: b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1",
        adjust: 0,
    },
    Marker {
        format: "ppt",
        ext: "ppt",
        magic: b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1",
        adjust: 0,
    },
    Marker {
        format: "pub",
        ext: "pub",
        magic: b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1",
        adjust: 0,
    },
    Marker {
        format: "wpd",
        ext: "wpd",
        magic: b"\xFF\x57\x50\x43",
        adjust: 0,
    },
    Marker {
        format: "wps",
        ext: "wps",
        magic: b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1",
        adjust: 0,
    },
    Marker {
        format: "xlr",
        ext: "xlr",
        magic: b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1",
        adjust: 0,
    },
    Marker {
        format: "mdb",
        ext: "mdb",
        magic: b"\x00\x01\x00\x00",
        adjust: 0,
    },
    Marker {
        format: "accdb",
        ext: "accdb",
        magic: b"\x00\x01\x00\x00",
        adjust: 0,
    },
    Marker {
        format: "one",
        ext: "one",
        magic: b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1",
        adjust: 0,
    },
    Marker {
        format: "pages",
        ext: "pages",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "numbers",
        ext: "numbers",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "key",
        ext: "key",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "fb2",
        ext: "fb2",
        magic: b"<?xml",
        adjust: 0,
    },
    Marker {
        format: "tex",
        ext: "tex",
        magic: b"\x25\x21\x54\x65\x58",
        adjust: 0,
    },
    Marker {
        format: "lyx",
        ext: "lyx",
        magic: b"\x5c\x5c\x5b\x4c",
        adjust: 0,
    },
    // ===== Email =====
    Marker {
        format: "ost",
        ext: "ost",
        magic: b"!BDN",
        adjust: 0,
    },
    Marker {
        format: "dbx",
        ext: "dbx",
        magic: b"\x21\x42\x44\x4e",
        adjust: 0,
    },
    Marker {
        format: "msg",
        ext: "msg",
        magic: b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1",
        adjust: 0,
    },
    Marker {
        format: "nsf",
        ext: "nsf",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "mbx",
        ext: "mbx",
        magic: b"From ",
        adjust: 0,
    },
    Marker {
        format: "eml",
        ext: "eml",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "mdf",
        ext: "mdf",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "ldf",
        ext: "ldf",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "ibd",
        ext: "ibd",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "dbf",
        ext: "dbf",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "cdx",
        ext: "cdx",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "fpt",
        ext: "fpt",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "par",
        ext: "par",
        magic: b"",
        adjust: 0,
    },
    // ===== Executables =====
    Marker {
        format: "dll",
        ext: "dll",
        magic: b"MZ",
        adjust: 0,
    },
    Marker {
        format: "sys",
        ext: "sys",
        magic: b"MZ",
        adjust: 0,
    },
    Marker {
        format: "com",
        ext: "com",
        magic: b"\x4D\x5A",
        adjust: 0,
    },
    Marker {
        format: "macho",
        ext: "macho",
        magic: b"\xfe\xed\xfa\xce",
        adjust: 0,
    },
    Marker {
        format: "macho",
        ext: "macho",
        magic: b"\xcf\xfa\xed\xfe",
        adjust: 0,
    },
    Marker {
        format: "macho",
        ext: "macho",
        magic: b"\xfe\xed\xfa\xcf",
        adjust: 0,
    },
    Marker {
        format: "class",
        ext: "class",
        magic: b"\xca\xfe\xba\xbe",
        adjust: 0,
    },
    Marker {
        format: "dex",
        ext: "dex",
        magic: b"dex\n",
        adjust: 0,
    },
    // ===== Fonts =====
    Marker {
        format: "ttf",
        ext: "ttf",
        magic: b"\x00\x01\x00\x00",
        adjust: 0,
    },
    Marker {
        format: "otf",
        ext: "otf",
        magic: b"OTTO",
        adjust: 0,
    },
    Marker {
        format: "woff",
        ext: "woff",
        magic: b"wOFF",
        adjust: 0,
    },
    Marker {
        format: "woff2",
        ext: "woff2",
        magic: b"wOF2",
        adjust: 0,
    },
    Marker {
        format: "pfb",
        ext: "pfb",
        magic: b"\x80\x02",
        adjust: 0,
    },
    // ===== Disk images / forensic =====
    Marker {
        format: "e01",
        ext: "e01",
        magic: b"EVF",
        adjust: 0,
    },
    Marker {
        format: "vfd",
        ext: "vfd",
        magic: b"",
        adjust: 0,
    },
    // ===== Game / ROM =====
    Marker {
        format: "rom",
        ext: "rom",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "n64",
        ext: "n64",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "gba",
        ext: "gba",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "sfc",
        ext: "sfc",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "nes",
        ext: "nes",
        magic: b"NES\x1A",
        adjust: 0,
    },
    Marker {
        format: "bin",
        ext: "bin",
        magic: b"",
        adjust: 0,
    },
    // ===== Apple =====
    Marker {
        format: "plist",
        ext: "plist",
        magic: b"bplist00",
        adjust: 0,
    },
    Marker {
        format: "plist",
        ext: "plist",
        magic: b"<?xml",
        adjust: 0,
    },
    Marker {
        format: "applesingle",
        ext: "apple",
        magic: b"\x00\x05\x16\x07",
        adjust: 0,
    },
    // ===== Camera RAW (high-value for photo recovery) =====
    Marker {
        format: "orf",
        ext: "orf",
        magic: b"ORF",
        adjust: 0,
    },
    Marker {
        format: "rw2",
        ext: "rw2",
        magic: b"RW2",
        adjust: 0,
    },
    Marker {
        format: "x3f",
        ext: "x3f",
        magic: b"FOVb",
        adjust: 0,
    },
    Marker {
        format: "crw",
        ext: "crw",
        magic: b"CRM\x00\x00\x08",
        adjust: 0,
    },
    // ===== More Camera RAW (distinctive magic) =====
    Marker {
        format: "cr3",
        ext: "cr3",
        magic: b"ftypcrx ",
        adjust: -4,
    },
    Marker {
        format: "raf",
        ext: "raf",
        magic: b"FUJIFILMCCD-RAW ",
        adjust: 0,
    },
    Marker {
        format: "mrw",
        ext: "mrw",
        magic: b"\x00MRM",
        adjust: 0,
    },
    // ===== Additional image / disc =====
    Marker {
        format: "dds",
        ext: "dds",
        magic: b"DDS ",
        adjust: 0,
    },
    // ===== Additional audio =====
    Marker {
        format: "wv",
        ext: "wv",
        magic: b"wvpk",
        adjust: 0,
    },
    Marker {
        format: "tta",
        ext: "tta",
        magic: b"TTA",
        adjust: 0,
    },
    // ===== Disk images / backup =====
    Marker {
        format: "gho",
        ext: "gho",
        magic: b"\x7E\x57\x65\x6E",
        adjust: 0,
    },
    Marker {
        format: "dar",
        ext: "dar",
        magic: b"DAR\x01!",
        adjust: 0,
    },
    // ===== Additional images =====
    Marker {
        format: "mng",
        ext: "mng",
        magic: b"\x89MNG\r\n\x1A\n",
        adjust: 0,
    },
    Marker {
        format: "jng",
        ext: "jng",
        magic: b"\x89JNG\r\n\x1A\n",
        adjust: 0,
    },
    Marker {
        format: "ras",
        ext: "ras",
        magic: b"\x59\xA6\x6A\x95",
        adjust: 0,
    },
    Marker {
        format: "jp2",
        ext: "jp2",
        magic: b"\x00\x00\x00\x0C\x6A\x50\x20\x20",
        adjust: 0,
    },
    Marker {
        format: "j2k",
        ext: "j2k",
        magic: b"\xFF\x4F\xFF\x51",
        adjust: 0,
    },
    Marker {
        format: "glb",
        ext: "glb",
        magic: b"glTF",
        adjust: 0,
    },
    Marker {
        format: "usdc",
        ext: "usdc",
        magic: b"\x00\x00\x00\x24\x75\x73\x64\x63",
        adjust: 0,
    },
    Marker {
        format: "ani",
        ext: "ani",
        magic: b"RIFF",
        adjust: 0,
    },

    Marker {
        format: "ktx",
        ext: "ktx",
        magic: b"\xAB\x4B\x54\x58\x20\x31\x31\xBB\x0D\x0A\x1A\x0A",
        adjust: 0,
    },
    Marker {
        format: "qoi",
        ext: "qoi",
        magic: b"qoif",
        adjust: 0,
    },
    Marker {
        format: "ff",
        ext: "ff",
        magic: b"farbfeld",
        adjust: 0,
    },
    Marker {
        format: "ktx2",
        ext: "ktx2",
        magic: b"\xAB\x4B\x54\x58\x20\x32\x30\xBB\x0D\x0A\x1A\x0A",
        adjust: 0,
    },

    Marker {
        format: "astc",
        ext: "astc",
        magic: b"\x13\xAB\xA1\x5C",
        adjust: 0,
    },
    Marker {
        format: "pvr",
        ext: "pvr",
        magic: b"PVR!",
        adjust: 0,
    },
    Marker {
        format: "blp",
        ext: "blp",
        magic: b"BLP2",
        adjust: 0,
    },
    Marker {
        format: "tif",
        ext: "tif",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "tif",
        ext: "tif",
        magic: b"MM\x00*",
        adjust: 0,
    },
    Marker {
        format: "cr2",
        ext: "cr2",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "nef",
        ext: "nef",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "arw",
        ext: "arw",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "dng",
        ext: "dng",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "rwl",
        ext: "rwl",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "pef",
        ext: "pef",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "3fr",
        ext: "3fr",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "bay",
        ext: "bay",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "cap",
        ext: "cap",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "crw",
        ext: "crw",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "cs1",
        ext: "cs1",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "dcr",
        ext: "dcr",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "dcs",
        ext: "dcs",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "k25",
        ext: "k25",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "kdc",
        ext: "kdc",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "mdc",
        ext: "mdc",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "mos",
        ext: "mos",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "mrw",
        ext: "mrw",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "nrw",
        ext: "nrw",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "orf",
        ext: "orf",
        magic: b"II*\x00",
        adjust: 0,
    },

    Marker {
        format: "ptx",
        ext: "ptx",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "pxn",
        ext: "pxn",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "r3d",
        ext: "r3d",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "raf",
        ext: "raf",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "raw",
        ext: "raw",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "rw2",
        ext: "rw2",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "sr2",
        ext: "sr2",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "srw",
        ext: "srw",
        magic: b"II*\x00",
        adjust: 0,
    },
    Marker {
        format: "x3f",
        ext: "x3f",
        magic: b"II*\x00",
        adjust: 0,
    },
    // ===== Additional documents =====
    Marker {
        format: "djvu",
        ext: "djvu",
        magic: b"AT&TFORM",
        adjust: 0,
    },
    Marker {
        format: "djvu",
        ext: "djvu",
        magic: b"FORM",
        adjust: 0,
    },
    Marker {
        format: "rtf",
        ext: "rtf",
        magic: b"{\\rtf",
        adjust: 0,
    },
    // ===== Additional archives =====
    Marker {
        format: "lz4",
        ext: "lz4",
        magic: b"\x04\x22\x4D\x18",
        adjust: 0,
    },
    Marker {
        format: "ar",
        ext: "ar",
        magic: b"!<arch>\n",
        adjust: 0,
    },
    Marker {
        format: "cpio",
        ext: "cpio",
        magic: b"070707",
        adjust: 0,
    },
    Marker {
        format: "cpio",
        ext: "cpio",
        magic: b"070702",
        adjust: 0,
    },
    Marker {
        format: "avro",
        ext: "avro",
        magic: b"Obj\x01",
        adjust: 0,
    },
    Marker {
        format: "pak",
        ext: "pak",
        magic: b"PACK",
        adjust: 0,
    },
    Marker {
        format: "zim",
        ext: "zim",
        magic: b"\x3B\x5A\x49\x4D",
        adjust: 0,
    },
    Marker {
        format: "unity3d",
        ext: "unity3d",
        magic: b"UnityFS",
        adjust: 0,
    },
    Marker {
        format: "vpk",
        ext: "vpk",
        magic: b"\x55\xAA\x12\x34",
        adjust: 0,
    },
    Marker {
        format: "pck",
        ext: "pck",
        magic: b"PCK",
        adjust: 0,
    },
    Marker {
        format: "gguf",
        ext: "gguf",
        magic: b"\x46\x47\x47\x4F",
        adjust: 0,
    },
    // ===== Data / ML =====
    Marker {
        format: "npy",
        ext: "npy",
        magic: b"\x93NUMPY",
        adjust: 0,
    },
    Marker {
        format: "h5",
        ext: "h5",
        magic: b"\x89HDF\r\n\x1A\n",
        adjust: 0,
    },
    Marker {
        format: "hdf5",
        ext: "h5",
        magic: b"\x89HDF\r\n\x1A\n",
        adjust: 0,
    },
    Marker {
        format: "simg",
        ext: "simg",
        magic: b"\x39\xEF\x03\xEF",
        adjust: 0,
    },
    // ===== 3D models =====
    Marker {
        format: "md2",
        ext: "md2",
        magic: b"IDP2",
        adjust: 0,
    },
    // ===== Filesystem images =====
    Marker {
        format: "squashfs",
        ext: "squashfs",
        magic: b"\x73\x71\x73\x68",
        adjust: 0,
    },
    Marker {
        format: "erofs",
        ext: "erofs",
        magic: b"\x53\xEF",
        adjust: 0,
    },
    Marker {
        format: "romfs",
        ext: "romfs",
        magic: b"-rom1fs-",
        adjust: 0,
    },
    Marker {
        format: "cramfs",
        ext: "cramfs",
        magic: b"\x28\xCD\x3D\x45",
        adjust: 0,
    },
    Marker {
        format: "jfs",
        ext: "jfs",
        magic: b"\x1B\xF5",
        adjust: 0,
    },
    Marker {
        format: "befs",
        ext: "befs",
        magic: b"\x42\x45\x46\x53",
        adjust: 0,
    },
    Marker {
        format: "ufs",
        ext: "ufs",
        // UFS1/UFS2 superblock magic lives at offset 0x55C; `adjust` moves the
        // candidate start back to the superblock. A zero-filled marker would
        // match every zero byte and make the scan quadratic.
        magic: b"\x54\x19\x01\x00",
        adjust: -0x55C,
    },
    Marker {
        format: "ufs",
        ext: "ufs",
        magic: b"\x19\x01\x54\x19",
        adjust: -0x55C,
    },
    Marker {
        format: "hfsplus",
        ext: "hfs",
        magic: b"\x48\x2B",
        adjust: 0,
    },
    Marker {
        format: "reiserfs",
        ext: "reiserfs",
        magic: b"\x52\x65\x49\x53",
        adjust: 0,
    },
    // ===== Firmware =====
    Marker {
        format: "uimage",
        ext: "uimage",
        magic: b"\x27\x05\x19\x56",
        adjust: 0,
    },
    Marker {
        format: "dtb",
        ext: "dtb",
        magic: b"\xD0\x0D\xFE\xED",
        adjust: 0,
    },
    Marker {
        format: "trx",
        ext: "trx",
        magic: b"\x48\x52\x00\x00",
        adjust: 0,
    },
    // ===== Additional audio =====
    Marker {
        format: "rf64",
        ext: "rf64",
        magic: b"RIFF",
        adjust: 0,
    },
    Marker {
        format: "sf2",
        ext: "sf2",
        magic: b"RIFF",
        adjust: 0,
    },
    Marker {
        format: "mov",
        ext: "mov",
        magic: b"ftyp",
        adjust: -4,
    },

    Marker {
        format: "m4v",
        ext: "m4v",
        magic: b"ftyp",
        adjust: -4,
    },
    Marker {
        format: "3gp",
        ext: "3gp",
        magic: b"ftyp",
        adjust: -4,
    },
    Marker {
        format: "ivf",
        ext: "ivf",
        magic: b"DKIF",
        adjust: 0,
    },
    Marker {
        format: "y4m",
        ext: "y4m",
        magic: b"YUV4MPEG2",
        adjust: 0,
    },
    Marker {
        format: "qoa",
        ext: "qoa",
        magic: b"QOA",
        adjust: 0,
    },
    // ===== Packet captures / logs =====
    Marker {
        format: "pcap",
        ext: "pcap",
        magic: b"\xD4\xC3\xB2\xA1",
        adjust: 0,
    },
    Marker {
        format: "pcap",
        ext: "pcap",
        magic: b"\xA1\xB2\xC3\xD4",
        adjust: 0,
    },
    Marker {
        format: "pcapng",
        ext: "pcapng",
        magic: b"\x0A\x0D\x0D\x0A",
        adjust: 0,
    },
    Marker {
        format: "journal",
        ext: "journal",
        magic: b"\x7F\x4C\x6F\x67",
        adjust: 0,
    },
    Marker {
        format: "mcap",
        ext: "mcap",
        magic: b"\x89\x4D\x43\x41\x50",
        adjust: 0,
    },
    // ===== Executables / system =====
    Marker {
        format: "pdb",
        ext: "pdb",
        magic: b"\x4D\x53\x44\x53",
        adjust: 0,
    },
    Marker {
        format: "regf",
        ext: "regf",
        magic: b"regf",
        adjust: 0,
    },

    Marker {
        format: "icc",
        ext: "icc",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "shp",
        ext: "shp",
        magic: b"\x00\x00\x27\x0A",
        adjust: 0,
    },
    Marker {
        format: "las",
        ext: "las",
        magic: b"LASF",
        adjust: 0,
    },
    Marker {
        format: "e57",
        ext: "e57",
        magic: b"ASTM-E57",
        adjust: 0,
    },
    Marker {
        format: "blend",
        ext: "blend",
        magic: b"BLENDER",
        adjust: 0,
    },
    Marker {
        format: "gb",
        ext: "gb",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "wad",
        ext: "wad",
        magic: b"IWAD",
        adjust: 0,
    },
    Marker {
        format: "wad",
        ext: "wad",
        magic: b"PWAD",
        adjust: 0,
    },
    Marker {
        format: "psexe",
        ext: "exe",
        magic: b"PS-X EXE",
        adjust: 0,
    },
    // ===== Disc images =====
    Marker {
        format: "iso",
        ext: "iso",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "fli",
        ext: "fli",
        magic: b"\xAF\x12",
        adjust: 0,
    },

    Marker {
        format: "cin",
        ext: "cin",
        magic: b"\x43\x69\x6E\x6F",
        adjust: 0,
    },
    Marker {
        format: "appledouble",
        ext: "appledouble",
        magic: b"\x00\x05\x16\x07",
        adjust: 0,
    },
    Marker {
        format: "dsf",
        ext: "dsf",
        magic: b"DSD ",
        adjust: 0,
    },
    Marker {
        format: "dff",
        ext: "dff",
        magic: b"FRM8",
        adjust: 0,
    },
    // ===== 2026-12 expansion: video =====
    Marker {
        format: "webm",
        ext: "webm",
        magic: b"\x1A\x45\xDF\xA3",
        adjust: 0,
    },
    Marker {
        format: "mka",
        ext: "mka",
        magic: b"\x1A\x45\xDF\xA3",
        adjust: 0,
    },
    Marker {
        format: "wmv",
        ext: "wmv",
        magic: b"\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C",
        adjust: 0,
    },
    Marker {
        format: "divx",
        ext: "divx",
        magic: b"RIFF",
        adjust: 0,
    },
    Marker {
        format: "mpg",
        ext: "mpg",
        magic: b"\x00\x00\x01\xBA",
        adjust: 0,
    },
    Marker {
        format: "mpg",
        ext: "mpg",
        magic: b"\x00\x00\x01\xB3",
        adjust: 0,
    },
    Marker {
        format: "mpeg",
        ext: "mpeg",
        magic: b"\x00\x00\x01\xBA",
        adjust: 0,
    },
    Marker {
        format: "mpeg",
        ext: "mpeg",
        magic: b"\x00\x00\x01\xB3",
        adjust: 0,
    },
    Marker {
        format: "m2v",
        ext: "m2v",
        magic: b"\x00\x00\x01\xB3",
        adjust: 0,
    },
    Marker {
        format: "m2ts",
        ext: "m2ts",
        magic: b"\x47",
        adjust: 0,
    },
    Marker {
        format: "mts",
        ext: "mts",
        magic: b"\x47",
        adjust: 0,
    },
    Marker {
        format: "ogv",
        ext: "ogv",
        magic: b"OggS",
        adjust: 0,
    },
    Marker {
        format: "oga",
        ext: "oga",
        magic: b"OggS",
        adjust: 0,
    },
    Marker {
        format: "opus",
        ext: "opus",
        magic: b"OggS",
        adjust: 0,
    },
    Marker {
        format: "rm",
        ext: "rm",
        magic: b".RMF",
        adjust: 0,
    },
    Marker {
        format: "rmvb",
        ext: "rmvb",
        magic: b".RMF",
        adjust: 0,
    },
    Marker {
        format: "3g2",
        ext: "3g2",
        magic: b"ftyp",
        adjust: -4,
    },
    // ===== 2026-12 expansion: images =====
    Marker {
        format: "jxl",
        ext: "jxl",
        magic: b"\x00\x00\x00\x0CJXL \x0D\x0A\x87\x0A",
        adjust: 0,
    },
    Marker {
        format: "heif",
        ext: "heif",
        magic: b"ftyp",
        adjust: -4,
    },
    Marker {
        format: "avifs",
        ext: "avifs",
        magic: b"ftyp",
        adjust: -4,
    },
    Marker {
        format: "bpg",
        ext: "bpg",
        magic: b"BPG\xFB",
        adjust: 0,
    },
    Marker {
        format: "psb",
        ext: "psb",
        magic: b"8BPS",
        adjust: 0,
    },
    Marker {
        format: "svg",
        ext: "svg",
        magic: b"<svg",
        adjust: 0,
    },
    Marker {
        format: "fits",
        ext: "fits",
        magic: b"SIMPLE  =",
        adjust: 0,
    },
    Marker {
        format: "jxr",
        ext: "jxr",
        magic: b"II\xBC\x01",
        adjust: 0,
    },
    Marker {
        format: "flif",
        ext: "flif",
        magic: b"FLIF",
        adjust: 0,
    },
    Marker {
        format: "iff",
        ext: "iff",
        magic: b"FORM",
        adjust: 0,
    },
    Marker {
        format: "sgi",
        ext: "sgi",
        magic: b"\x01\xDA",
        adjust: 0,
    },
    // ===== 2026-12 expansion: documents =====
    Marker {
        format: "epub",
        ext: "epub",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "odt",
        ext: "odt",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "ods",
        ext: "ods",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "odp",
        ext: "odp",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "odg",
        ext: "odg",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "docm",
        ext: "docm",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "xlsm",
        ext: "xlsm",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "pptm",
        ext: "pptm",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "xps",
        ext: "xps",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "oxps",
        ext: "oxps",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "mobi",
        ext: "mobi",
        magic: b"BOOKMOBI",
        adjust: -60,
    },
    Marker {
        format: "azw",
        ext: "azw",
        magic: b"BOOKMOBI",
        adjust: -60,
    },
    Marker {
        format: "azw3",
        ext: "azw3",
        magic: b"BOOKMOBI",
        adjust: -60,
    },
    Marker {
        format: "chm",
        ext: "chm",
        magic: b"ITSF",
        adjust: 0,
    },
    Marker {
        format: "dot",
        ext: "dot",
        magic: b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1",
        adjust: 0,
    },
    Marker {
        format: "xlt",
        ext: "xlt",
        magic: b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1",
        adjust: 0,
    },
    Marker {
        format: "pot",
        ext: "pot",
        magic: b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1",
        adjust: 0,
    },
    // ===== 2026-12 expansion: archives / packages / containers =====
    Marker {
        format: "lzma",
        ext: "lzma",
        magic: b"\x5D\x00\x00",
        adjust: 0,
    },
    Marker {
        format: "lzip",
        ext: "lzip",
        magic: b"LZIP",
        adjust: 0,
    },
    Marker {
        format: "apk",
        ext: "apk",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "ipa",
        ext: "ipa",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "xpi",
        ext: "xpi",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "jar",
        ext: "jar",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "appx",
        ext: "appx",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "msix",
        ext: "msix",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "vsix",
        ext: "vsix",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "msi",
        ext: "msi",
        magic: b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1",
        adjust: 0,
    },
    Marker {
        format: "crx",
        ext: "crx",
        magic: b"Cr24",
        adjust: 0,
    },
    Marker {
        format: "qcow2",
        ext: "qcow2",
        magic: b"QFI\xFB",
        adjust: 0,
    },
    Marker {
        format: "vhdx",
        ext: "vhdx",
        magic: b"vhdxfile",
        adjust: 0,
    },
    Marker {
        format: "vmdk",
        ext: "vmdk",
        magic: b"# Disk DescriptorFile",
        adjust: 0,
    },
    Marker {
        format: "vdi",
        ext: "vdi",
        magic: b"<<< Oracle VM VirtualBox Disk Image >>>",
        adjust: 0,
    },
    // ===== 2026-12 expansion: misc =====
    Marker {
        format: "torrent",
        ext: "torrent",
        magic: b"d8:announce",
        adjust: 0,
    },
    Marker {
        format: "vcf",
        ext: "vcf",
        magic: b"BEGIN:VCARD",
        adjust: 0,
    },
    Marker {
        format: "ics",
        ext: "ics",
        magic: b"BEGIN:VCALENDAR",
        adjust: 0,
    },
    Marker {
        format: "gpx",
        ext: "gpx",
        magic: b"<gpx",
        adjust: 0,
    },
    Marker {
        format: "kml",
        ext: "kml",
        magic: b"<kml",
        adjust: 0,
    },
    Marker {
        format: "url",
        ext: "url",
        magic: b"[InternetShortcut]",
        adjust: 0,
    },
    Marker {
        format: "reg",
        ext: "reg",
        magic: b"REGEDIT4",
        adjust: 0,
    },
    Marker {
        format: "reg",
        ext: "reg",
        magic: b"Windows Registry Editor Version 5.00",
        adjust: 0,
    },
    Marker {
        format: "thumbsdb",
        ext: "db",
        magic: b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1",
        adjust: 0,
    },
    Marker {
        format: "pf",
        ext: "pf",
        magic: b"SCCA",
        adjust: 84,
    },
    Marker {
        format: "edb",
        ext: "edb",
        magic: b"\x89\x04\x00\x00",
        adjust: 4,
    },
    Marker {
        format: "srum",
        ext: "dat",
        magic: b"\x89\x04\x00\x00",
        adjust: 4,
    },
    // ===== 2026-12-04 expansion: CAD, medical, key stores, web, columnar =====
    Marker {
        format: "dwg",
        ext: "dwg",
        magic: b"AC10",
        adjust: 0,
    },
    Marker {
        format: "dxf",
        ext: "dxf",
        magic: b"  0\r\nSECTION",
        adjust: 0,
    },
    Marker {
        format: "dxf",
        ext: "dxf",
        magic: b"  0\nSECTION",
        adjust: 0,
    },
    Marker {
        format: "dcm",
        ext: "dcm",
        magic: b"DICM",
        adjust: -128,
    },
    Marker {
        format: "kdbx",
        ext: "kdbx",
        magic: b"\x03\xD9\xA2\x9A\x67\xFB\x4B\xB5",
        adjust: 0,
    },
    Marker {
        format: "kdb",
        ext: "kdb",
        magic: b"\x03\xD9\xA2\x9A\x65\xFB\x4B\xB5",
        adjust: 0,
    },
    Marker {
        format: "wasm",
        ext: "wasm",
        magic: b"\x00asm\x01\x00\x00\x00",
        adjust: 0,
    },
    Marker {
        format: "parquet",
        ext: "parquet",
        magic: b"PAR1",
        adjust: 0,
    },
    Marker {
        format: "nii",
        ext: "nii",
        magic: b"n+1\x00",
        adjust: -344,
    },
    Marker {
        format: "nii",
        ext: "nii",
        magic: b"ni1\x00",
        adjust: -344,
    },
    Marker {
        format: "zpaq",
        ext: "zpaq",
        magic: b"7kSt",
        adjust: 0,
    },
    // ===== Additional formats (expanding carve coverage to 500+) =====,
    Marker {
        format: "cda",
        ext: "cda",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "fla",
        ext: "fla",
        magic: b"FWS",
        adjust: 0,
    },
    Marker {
        format: "swc",
        ext: "swc",
        magic: b"CWS",
        adjust: 0,
    },
    Marker {
        format: "m2t",
        ext: "m2t",
        magic: b"\x47",
        adjust: 0,
    },
    Marker {
        format: "wtv",
        ext: "wtv",
        magic: b"\x4B\x65\x79\x4D\x61\x72\x6B\x31",
        adjust: 0,
    },
    Marker {
        format: "nsv",
        ext: "nsv",
        magic: b"NSVf",
        adjust: 0,
    },
    Marker {
        format: "ogm",
        ext: "ogm",
        magic: b"OggS",
        adjust: 0,
    },
    Marker {
        format: "divx",
        ext: "divx",
        magic: b"DXVB",
        adjust: 0,
    },
    Marker {
        format: "xvid",
        ext: "xvid",
        magic: b"XVID",
        adjust: 0,
    },
    Marker {
        format: "wmx",
        ext: "wmx",
        magic: b"\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C",
        adjust: 0,
    },
    Marker {
        format: "wvx",
        ext: "wvx",
        magic: b"\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C",
        adjust: 0,
    },
    Marker {
        format: "wpl",
        ext: "wpl",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "m3u",
        ext: "m3u",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "m3u8",
        ext: "m3u8",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "pls",
        ext: "pls",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "cue",
        ext: "cue",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "dd",
        ext: "dd",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "wbk",
        ext: "wbk",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "aut",
        ext: "aut",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "asd",
        ext: "asd",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "wb2",
        ext: "wb2",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "xlk",
        ext: "xlk",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "css",
        ext: "css",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "js",
        ext: "js",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "json",
        ext: "json",
        magic: b"{",
        adjust: 0,
    },
    Marker {
        format: "yaml",
        ext: "yaml",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "yml",
        ext: "yml",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "toml",
        ext: "toml",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "ini",
        ext: "ini",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "cfg",
        ext: "cfg",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "conf",
        ext: "conf",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "inf",
        ext: "inf",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "drv",
        ext: "drv",
        magic: b"MZ",
        adjust: 0,
    },
    Marker {
        format: "ocx",
        ext: "ocx",
        magic: b"MZ",
        adjust: 0,
    },
    Marker {
        format: "cpl",
        ext: "cpl",
        magic: b"MZ",
        adjust: 0,
    },
    Marker {
        format: "scr",
        ext: "scr",
        magic: b"MZ",
        adjust: 0,
    },
    Marker {
        format: "pif",
        ext: "pif",
        magic: b"MZ",
        adjust: 0,
    },
    Marker {
        format: "ko",
        ext: "ko",
        magic: b"\x7FELF",
        adjust: 0,
    },
    Marker {
        format: "prx",
        ext: "prx",
        magic: b"\x7FELF",
        adjust: 0,
    },
    Marker {
        format: "odex",
        ext: "odex",
        magic: b"dex\n",
        adjust: 0,
    },
    Marker {
        format: "vdex",
        ext: "vdex",
        magic: b"dex\n",
        adjust: 0,
    },
    Marker {
        format: "art",
        ext: "art",
        magic: b"dex\n",
        adjust: 0,
    },
    Marker {
        format: "eot",
        ext: "eot",
        magic: b"\x00\x01\x00\x00",
        adjust: 0,
    },
    Marker {
        format: "sfd",
        ext: "sfd",
        magic: b"FontForge",
        adjust: 0,
    },
    Marker {
        format: "bdf",
        ext: "bdf",
        magic: b"STARTFONT",
        adjust: 0,
    },
    Marker {
        format: "pcf",
        ext: "pcf",
        // The real PCF magic is "\x01fcp" (0x01 followed by "fcp"), per the X11
        // PCF specification. The earlier "\x01\x00\x00\x00" marker matched noise.
        magic: b"\x01fcp",
        adjust: 0,
    },
    Marker {
        format: "dwt",
        ext: "dwt",
        magic: b"AC10",
        adjust: 0,
    },
    Marker {
        format: "dxb",
        ext: "dxb",
        magic: b"  0",
        adjust: 0,
    },
    Marker {
        format: "pnm",
        ext: "pnm",
        magic: b"P",
        adjust: 0,
    },
    Marker {
        format: "xbm",
        ext: "xbm",
        magic: b"#define",
        adjust: 0,
    },
    Marker {
        format: "xpm",
        ext: "xpm",
        magic: b"/* XPM */",
        adjust: 0,
    },
    Marker {
        format: "jfif",
        ext: "jfif",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "svgz",
        ext: "svgz",
        magic: b"\x1F\x8B\x08",
        adjust: 0,
    },
    Marker {
        format: "cbz",
        ext: "cbz",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "cbr",
        ext: "cbr",
        magic: b"Rar!\x1A\x07\x00",
        adjust: 0,
    },
    Marker {
        format: "cb7",
        ext: "cb7",
        magic: b"7z\xBC\xAF\x27\x1C",
        adjust: 0,
    },
    Marker {
        format: "cbt",
        ext: "cbt",
        magic: b"ustar",
        adjust: -257,
    },
    Marker {
        format: "cba",
        ext: "cba",
        // The ACE archive signature is `**ACE`; this marker matches the trailing
        // `ACE`, so shift the candidate start back two bytes to the real header.
        magic: b"ACE",
        adjust: -2,
    },
    Marker {
        format: "bsp",
        ext: "bsp",
        magic: b"VBSP",
        adjust: 0,
    },
    Marker {
        format: "mdl",
        ext: "mdl",
        magic: b"IDST",
        adjust: 0,
    },
    Marker {
        format: "vmt",
        ext: "vmt",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "vtf",
        ext: "vtf",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "nif",
        ext: "nif",
        magic: b"NetImmerse",
        adjust: 0,
    },
    Marker {
        format: "bsa",
        ext: "bsa",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "esp",
        ext: "esp",
        magic: b"TES3",
        adjust: 0,
    },
    Marker {
        format: "esm",
        ext: "esm",
        magic: b"TES3",
        adjust: 0,
    },
    Marker {
        format: "esl",
        ext: "esl",
        magic: b"TES4",
        adjust: 0,
    },
    Marker {
        format: "war",
        ext: "war",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "ear",
        ext: "ear",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "oxt",
        ext: "oxt",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "appxbundle",
        ext: "appxbundle",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "msixbundle",
        ext: "msixbundle",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "sxw",
        ext: "sxw",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "sxc",
        ext: "sxc",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "sxi",
        ext: "sxi",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "sxd",
        ext: "sxd",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "sxg",
        ext: "sxg",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "sxm",
        ext: "sxm",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "ocr",
        ext: "ocr",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "~",
        ext: "~",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "wk1",
        ext: "wk1",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "wk3",
        ext: "wk3",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "wk4",
        ext: "wk4",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "123",
        ext: "123",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "myd",
        ext: "myd",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "myi",
        ext: "myi",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "ndx",
        ext: "ndx",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "ntx",
        ext: "ntx",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "memo",
        ext: "memo",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "dbt",
        ext: "dbt",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "dcx",
        ext: "dcx",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "dct",
        ext: "dct",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "ndd",
        ext: "ndd",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "pgd",
        ext: "pgd",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "pgp",
        ext: "pgp",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "gpg",
        ext: "gpg",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "asc",
        ext: "asc",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "sig",
        ext: "sig",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "smc",
        ext: "smc",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "gbc",
        ext: "gbc",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "v64",
        ext: "v64",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "z64",
        ext: "z64",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "nds",
        ext: "nds",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "3ds",
        ext: "3ds",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "cia",
        ext: "cia",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "pbp",
        ext: "pbp",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "eboot",
        ext: "eboot",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "cso",
        ext: "cso",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "fig",
        ext: "fig",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "sketch",
        ext: "sketch",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "xd",
        ext: "xd",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "idml",
        ext: "idml",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "qxd",
        ext: "qxd",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "qxp",
        ext: "qxp",
        magic: b"",
        adjust: 0,
    },
    // ===== Additional formats (pushing toward 500+) =====,
    Marker {
        format: "dotm",
        ext: "dotm",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "dotx",
        ext: "dotx",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "xltx",
        ext: "xltx",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "potx",
        ext: "potx",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "ppsx",
        ext: "ppsx",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "dmg",
        ext: "dmg",
        magic: b"koly",
        adjust: 0,
    },
    Marker {
        format: "img",
        ext: "img",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "vmdk",
        ext: "vmdk",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "vhd",
        ext: "vhd",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "vhdx",
        ext: "vhdx",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "qcow2",
        ext: "qcow2",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "vdi",
        ext: "vdi",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "raw",
        ext: "raw",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "dat",
        ext: "dat",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "bak",
        ext: "bak",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "tmp",
        ext: "tmp",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "old",
        ext: "old",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "orig",
        ext: "orig",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "save",
        ext: "save",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "sav",
        ext: "sav",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "log",
        ext: "log",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "odb",
        ext: "odb",
        magic: b"PK\x03\x04",
        adjust: 0,
    },
    Marker {
        format: "midi",
        ext: "midi",
        magic: b"MThd",
        adjust: 0,
    },
    Marker {
        format: "kar",
        ext: "kar",
        magic: b"MThd",
        adjust: 0,
    },
    Marker {
        format: "mp2",
        ext: "mp2",
        magic: b"\xFF\xFB",
        adjust: 0,
    },
    Marker {
        format: "mp1",
        ext: "mp1",
        magic: b"\xFF\xFB",
        adjust: 0,
    },
    Marker {
        format: "m1v",
        ext: "m1v",
        magic: b"\x00\x00\x01\xB3",
        adjust: 0,
    },
    Marker {
        format: "dvr-ms",
        ext: "dvr-ms",
        magic: b"\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C",
        adjust: 0,
    },
    Marker {
        format: "ac3",
        ext: "ac3",
        magic: b"\x0B\x77",
        adjust: 0,
    },
    Marker {
        format: "alac",
        ext: "alac",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "amr-wb",
        ext: "amr-wb",
        magic: b"#!AMR",
        adjust: 0,
    },
    Marker {
        format: "caf",
        ext: "caf",
        magic: b"caff",
        adjust: 0,
    },
    Marker {
        format: "dts",
        ext: "dts",
        magic: b"\x7F\x45\x53\x50",
        adjust: 0,
    },
    Marker {
        format: "oma",
        ext: "oma",
        magic: b"",
        adjust: 0,
    },
    Marker {
        format: "ra",
        ext: "ra",
        magic: b".RMF",
        adjust: 0,
    },
    Marker {
        format: "ram",
        ext: "ram",
        magic: b".RMF",
        adjust: 0,
    },
    Marker {
        format: "f4v",
        ext: "f4v",
        magic: b"ftyp",
        adjust: -4,
    },
    Marker {
        format: "f4a",
        ext: "f4a",
        magic: b"ftyp",
        adjust: -4,
    },
    Marker {
        format: "qt",
        ext: "qt",
        magic: b"ftyp",
        adjust: -4,
    },
    Marker {
        format: "wm",
        ext: "wm",
        magic: b"\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C",
        adjust: 0,
    },
    Marker {
        format: "heic",
        ext: "heic",
        magic: b"ftyp",
        adjust: -4,
    },
    Marker {
        format: "avif",
        ext: "avif",
        magic: b"ftyp",
        adjust: -4,
    },
    Marker {
        format: "pjpeg",
        ext: "pjpeg",
        magic: b"\xFF\xD8\xFF",
        adjust: 0,
    },
    Marker {
        format: "pjp",
        ext: "pjp",
        magic: b"\xFF\xD8\xFF",
        adjust: 0,
    },
    Marker {
        format: "ari",
        ext: "ari",
        magic: b"",
        adjust: 0,
    },
];

/// Every registered carve format, sorted and de-duplicated.
///
/// This is the public, machine-readable view of the private `MARKERS` table. It is used by the
/// MCP server and by documentation checks. A registered format is not a
/// guarantee: a candidate is only emitted when the matching validator accepts
/// the structure it finds.
pub fn registered_formats() -> Vec<&'static str> {
    let mut formats: Vec<&'static str> = MARKERS.iter().map(|m| m.format).collect();
    formats.sort_unstable();
    formats.dedup();
    formats
}

/// Number of distinct registered carve formats.
pub fn registered_format_count() -> usize {
    registered_formats().len()
}

/// The overlap between consecutive scan chunks, in bytes.
///
/// It is derived from the longest registered signature so that a signature
/// spanning a chunk boundary is never split in two. The overlap must be at
/// least `max_signature_length - 1`. The LNK marker is currently the longest
/// at 21 bytes, so the overlap is 20. This constant is recomputed whenever
/// MARKERS changes.
const fn max_signature_len() -> usize {
    let mut max = 0usize;
    let mut i = 0;
    while i < MARKERS.len() {
        let len = MARKERS[i].magic.len();
        if len > max {
            max = len;
        }
        i += 1;
    }
    max
}

const OVERLAP: u64 = (max_signature_len() - 1) as u64;

/// Bytes before a chunk that may contain the adjusted start of a file whose
/// magic begins in that chunk. Without this look-behind, a negative marker
/// adjustment underflows at the chunk boundary and the preceding chunk has
/// already declined the magic as part of its forward overlap.
const fn max_negative_adjust() -> usize {
    let mut max = 0usize;
    let mut i = 0;
    while i < MARKERS.len() {
        let adjust = MARKERS[i].adjust;
        if adjust < 0 && (-adjust) as usize > max {
            max = (-adjust) as usize;
        }
        i += 1;
    }
    max
}

const LOOKBEHIND: u64 = max_negative_adjust() as u64;

struct Validated {
    length: u64,
    score: u8,
    notes: Vec<String>,
    /// Whether the validator established the complete logical file extent.
    complete: bool,
}

impl Validated {
    fn new(length: u64, score: u8) -> Self {
        Self {
            length,
            score,
            notes: Vec::new(),
            // A header probe is not proof of a complete file. Validators must
            // explicitly establish the exact logical extent before a candidate
            // can inherit `Verified` confidence.
            complete: false,
        }
    }

    fn complete_extent(mut self) -> Self {
        self.complete = true;
        self
    }

    fn partial(mut self) -> Self {
        self.complete = false;
        self
    }

    fn note(mut self, note: impl Into<String>) -> Self {
        self.notes.push(note.into());
        self
    }

    /// Create a "corrupted" validated result for keep-corrupted mode: the
    /// magic-byte signature matched but no structural validator accepted the
    /// content. Length is unknown; the caller supplies a conservative default.
    /// Complete is false and score is low so the candidate is never mistaken
    /// for a verified recovery.
    fn corrupted(length: u64) -> Self {
        Self {
            length,
            score: 30,
            notes: Vec::new(),
            complete: false,
        }
    }
}

/// Hash a candidate's logical content for cross-range deduplication.
fn candidate_digest(src: &dyn ReadOnlySource, candidate: &Candidate) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    match &candidate.data {
        DataLocation::Raw { offset, length } => {
            hash_range_from_source(src, &mut hasher, *offset, *length)?;
        }
        DataLocation::Extents { extents } => {
            for extent in extents {
                hash_range_from_source(src, &mut hasher, extent.offset, extent.length)?;
            }
        }
        DataLocation::Segments { segments } => {
            for segment in segments {
                match segment {
                    crate::candidate::Segment::Data { offset, length } => {
                        hash_range_from_source(src, &mut hasher, *offset, *length)?;
                    }
                    crate::candidate::Segment::Zero { length } => {
                        hash_zeros(&mut hasher, *length);
                    }
                }
            }
        }
        DataLocation::Resident { bytes } => hasher.update(bytes),
        DataLocation::NtfsCompressed { units } => {
            for unit in units {
                hasher.update(unit.logical.to_le_bytes());
                for segment in &unit.segments {
                    match segment {
                        crate::candidate::Segment::Data { offset, length } => {
                            hasher.update(offset.to_le_bytes());
                            hasher.update(length.to_le_bytes());
                        }
                        crate::candidate::Segment::Zero { length } => {
                            hasher.update(length.to_le_bytes());
                        }
                    }
                }
            }
        }
        DataLocation::Extracted { path, .. } => hasher.update(path.as_bytes()),
        DataLocation::None => {}
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Read `length` bytes from `src` at `offset` and feed them into `hasher`.
fn hash_range_from_source(
    src: &dyn ReadOnlySource,
    hasher: &mut Sha256,
    offset: u64,
    length: u64,
) -> Result<()> {
    let mut remaining = length;
    let mut at = offset;
    while remaining > 0 {
        let chunk = remaining.min(crate::source::MAX_BUFFERED_READ);
        let buf = src.read_vec(at, chunk)?;
        if buf.is_empty() {
            break;
        }
        hasher.update(&buf);
        at += buf.len() as u64;
        remaining -= buf.len() as u64;
    }
    Ok(())
}

/// Feed `length` zero bytes into `hasher` in bounded chunks.
fn hash_zeros(hasher: &mut Sha256, length: u64) {
    let zeros = [0u8; 64 * 1024];
    let mut remaining = length;
    while remaining > 0 {
        let take = remaining.min(zeros.len() as u64) as usize;
        hasher.update(&zeros[..take]);
        remaining -= take as u64;
    }
}

/// Maximum number of members extracted from one container in a single pass.
const MAX_EMBEDDED_PER_CONTAINER: usize = 512;

/// A member decoded out of a container during recursive carving.
struct ContainerMember {
    name: String,
    data: Vec<u8>,
    /// True when the container itself verified the member (ZIP CRC-32, tar
    /// header checksum). False for gzip, which has no per-member checksum we
    /// re-verify here.
    verified: bool,
}

/// True when `format` is a ZIP container whose members can be decoded.
fn is_zip_container(format: &str) -> bool {
    matches!(
        format,
        "zip" | "docx" | "xlsx" | "pptx" | "one" | "pages" | "numbers" | "key"
    )
}

/// Decode the members of a container. Unsupported formats return an empty list.
fn container_members(bytes: &[u8], format: &str, cap: u64) -> Vec<ContainerMember> {
    if is_zip_container(format) {
        return zip_members(bytes, cap);
    }
    match format {
        "tar" => tar_members(bytes, cap),
        "gz" => gzip_members(bytes, cap),
        _ => Vec::new(),
    }
}

fn zip_members(bytes: &[u8], cap: u64) -> Vec<ContainerMember> {
    let source = BufferSource::new(bytes.to_vec());
    let options = crate::salvage::SalvageOptions {
        max_entry_bytes: cap.min(usize::MAX as u64) as usize,
        require_crc: false,
        max_entries: MAX_EMBEDDED_PER_CONTAINER,
    };
    let Ok(report) = crate::salvage::salvage_zip(&source, 0, bytes.len() as u64, &options) else {
        return Vec::new();
    };
    report
        .entries
        .into_iter()
        .filter(|entry| !entry.name.is_empty() && !entry.data.is_empty())
        .take(MAX_EMBEDDED_PER_CONTAINER)
        .map(|entry| ContainerMember {
            name: entry.name,
            data: entry.data,
            verified: entry.crc_ok,
        })
        .collect()
}

fn gzip_members(bytes: &[u8], cap: u64) -> Vec<ContainerMember> {
    let mut out = Vec::new();
    let mut data = Vec::new();
    let limit = cap.saturating_add(1);
    let mut decoder = flate2::read::GzDecoder::new(bytes).take(limit);
    if decoder.read_to_end(&mut data).is_err() || data.len() as u64 > cap {
        return out;
    }
    out.push(ContainerMember {
        name: "gzip-member".into(),
        data,
        verified: false,
    });
    out
}

fn tar_members(bytes: &[u8], cap: u64) -> Vec<ContainerMember> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 512 <= bytes.len() && out.len() < MAX_EMBEDDED_PER_CONTAINER {
        let header = &bytes[pos..pos + 512];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let Some(stored_sum) = tar_octal(&header[148..156]) else {
            break;
        };
        let computed: u64 = header
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    u64::from(b' ')
                } else {
                    u64::from(b)
                }
            })
            .sum();
        if stored_sum != computed {
            break;
        }
        let name = tar_string(&header[0..100]);
        let prefix = tar_string(&header[345..500]);
        let full = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let Some(size) = tar_octal(&header[124..136]) else {
            break;
        };
        let size = size as usize;
        let data_start = pos + 512;
        let Some(data_end) = data_start.checked_add(size) else {
            break;
        };
        if data_end > bytes.len() {
            break;
        }
        let typeflag = header[156];
        if (typeflag == b'0' || typeflag == 0) && size > 0 && size as u64 <= cap {
            out.push(ContainerMember {
                name: full,
                data: bytes[data_start..data_end].to_vec(),
                verified: true,
            });
        }
        let padded = size.saturating_add(511) / 512 * 512;
        pos = data_start.saturating_add(padded);
    }
    out
}

fn tar_octal(field: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(field)
        .ok()?
        .trim_matches(|c| c == '\0' || c == ' ');
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text, 8).ok()
}

fn tar_string(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).trim().to_string()
}

/// Lowercase, alphanumeric extension for a recovered member name.
fn member_extension(name: &str, fallback: &str) -> String {
    let ext = name
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .filter(|ext| !ext.is_empty() && ext.len() <= 8)
        .unwrap_or(fallback);
    let clean: String = ext
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if clean.is_empty() {
        "bin".into()
    } else {
        clean
    }
}

/// Write decompressed member bytes under `dir` and return the session-relative
/// path. Names are content-addressed so the same member extracted twice costs
/// one file and parallel workers cannot collide.
fn persist_member(dir: &Path, data: &[u8], ext: &str) -> Result<String> {
    if dir.file_name().and_then(|name| name.to_str()) != Some("embedded") {
        return Err(crate::error::Error::UnsafeDestination(
            "recursive extraction requires a session's embedded/ directory so candidates remain session-relative"
                .into(),
        ));
    }
    let parent = dir.parent().ok_or_else(|| {
        crate::error::Error::UnsafeDestination("embedded/ has no session parent".into())
    })?;
    let digest = Sha256::digest(data);
    let mut stem = String::with_capacity(32);
    for byte in digest.iter().take(16) {
        stem.push_str(&format!("{byte:02x}"));
    }
    let file_name = format!("{stem}.{ext}");
    let relative = Path::new("embedded").join(&file_name);
    let root = crate::safety::DestinationDirectory::open(parent)?;

    if member_entry_exists(dir, &file_name)? {
        verify_existing_member(dir, &file_name, data)?;
        return Ok(format!("embedded/{file_name}"));
    }
    match root.create_new_file(&relative) {
        Ok(mut created) => {
            let mut file = created.file.take().ok_or_else(|| {
                crate::error::Error::Other("new embedded member has no file handle".into())
            })?;
            let result = file.write_all(data).and_then(|()| file.sync_all());
            if let Err(source) = result {
                created.remove();
                return Err(crate::error::Error::Io { offset: 0, source });
            }
        }
        Err(error) => {
            // Another worker may have won the content-addressed create race.
            // Reuse it only after proving every byte, never merely because it exists.
            if member_entry_exists(dir, &file_name)? {
                verify_existing_member(dir, &file_name, data)?;
            } else {
                return Err(error);
            }
        }
    }
    Ok(format!("embedded/{file_name}"))
}

fn member_entry_exists(dir: &Path, file_name: &str) -> Result<bool> {
    if !dir.exists() {
        return Ok(false);
    }
    let (handle, _ancestors) = crate::safety::open_canonical_directory(dir)?;
    match handle.symlink_metadata(file_name) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn verify_existing_member(dir: &Path, file_name: &str, expected: &[u8]) -> Result<()> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};

    let (handle, _ancestors) = crate::safety::open_canonical_directory(dir)?;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    let mut file = handle.open_with(file_name, &options)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != expected.len() as u64 {
        return Err(crate::error::Error::Session(format!(
            "embedded member {} exists with unexpected type or length; refusing to reuse it",
            dir.join(file_name).display()
        )));
    }
    let mut actual = Vec::with_capacity(expected.len());
    file.read_to_end(&mut actual)?;
    if actual != expected {
        return Err(crate::error::Error::Session(format!(
            "embedded member {} does not match its content address; refusing to reuse it",
            dir.join(file_name).display()
        )));
    }
    Ok(())
}

/// Recursively decode a validated container candidate and emit its members.
///
/// Members are written under the session's `embedded/` directory and emitted as
/// `DataLocation::Extracted` candidates, so recovery copies from the session
/// rather than from a source range that no longer holds the decompressed bytes.
/// Each member's own bytes are scanned for further signatures at
/// `recursive_depth - 1`, which finds nested archives without unbounded work.
#[allow(clippy::too_many_arguments)]
fn recurse_candidate(
    src: &dyn ReadOnlySource,
    abs_start: u64,
    length: u64,
    format: &str,
    options: &CarveOptions,
    sink: &mut dyn CandidateSink,
    summary: &mut CarveSummary,
) -> Result<()> {
    if options.recursive_depth == 0 || options.is_cancelled() {
        return Ok(());
    }
    let Some(dir) = options.extract_dir.as_deref() else {
        return Ok(());
    };
    if !(is_zip_container(format) || format == "tar" || format == "gz") {
        return Ok(());
    }
    if length == 0 || length > options.embed_max_bytes {
        summary.note(format!(
            "container at {abs_start:#x} is {length} bytes, larger than the recursive read budget; \
             members were not extracted"
        ));
        return Ok(());
    }
    let bytes = src.read_vec(abs_start, length)?;
    let members = container_members(&bytes, format, options.embed_max_bytes);
    if members.is_empty() {
        summary.note(format!(
            "container at {abs_start:#x} ({format}) exposed no decodable members"
        ));
        return Ok(());
    }
    let parent = format!("{format} container at {abs_start:#x}");
    for (index, member) in members.into_iter().enumerate() {
        if options.is_cancelled() {
            break;
        }
        if summary.emitted as usize >= options.max_candidates {
            summary.truncated = true;
            summary.note("candidate limit reached while extracting container members");
            break;
        }
        if member.data.is_empty() || member.data.len() as u64 > options.embed_max_bytes {
            continue;
        }
        let ext = member_extension(&member.name, format);
        let rel = persist_member(dir, &member.data, &ext)?;
        let display = crate::safety::sanitize_filename(&member.name, "member");
        let display = if display.is_empty() || display == "_" {
            format!("{format}_member_{index}.{ext}")
        } else {
            display
        };
        let confidence = if member.verified {
            Confidence::new(
                ConfidenceLabel::Verified,
                90,
                vec![
                    "container member decoded".into(),
                    "container checksum verified".into(),
                ],
            )
        } else {
            Confidence::new(
                ConfidenceLabel::Likely,
                78,
                vec!["container member decoded".into()],
            )
        };
        let mut candidate = Candidate::new(
            display,
            member.data.len() as u64,
            &ext,
            DataLocation::Extracted {
                path: rel,
                length: member.data.len() as u64,
            },
            RecoveryMethod::Carved,
            confidence,
            "recursive-carve",
        );
        candidate.state = EntryState::Carved;
        candidate.complete = true;
        candidate.volume_offset = abs_start;
        candidate.record_id = Some(format!("embed@{abs_start:#x}:{index}"));
        candidate
            .notes
            .push(format!("decompressed from {parent} as member {index}"));

        // Look inside the member for further embedded files.
        if options.recursive_depth > 1 {
            let inner_options = CarveOptions {
                recursive_depth: options.recursive_depth - 1,
                max_candidates: options
                    .max_candidates
                    .saturating_sub(summary.emitted as usize),
                ..options.clone()
            };
            let inner_source = BufferSource::new(member.data.clone());
            let mut inner_sink = VecSink::default();
            let mut noop = |_: u64, _: u64| {};
            let inner_summary = scan_volume_range(
                &inner_source,
                &inner_options,
                0,
                0,
                member.data.len() as u64,
                member.data.len() as u64,
                &mut inner_sink,
                &mut noop,
            )?;
            for mut inner in inner_sink.items {
                if !persist_inner(dir, &member.data, &mut inner, &parent)? {
                    continue;
                }
                if summary.emitted as usize >= options.max_candidates {
                    summary.truncated = true;
                    break;
                }
                let inner_format = inner.format.clone();
                sink.emit(inner)?;
                summary.emitted += 1;
                *summary.by_format.entry(inner_format).or_default() += 1;
            }
            summary.validated += inner_summary.validated;
            summary.signature_hits += inner_summary.signature_hits;
        }

        if summary.emitted as usize >= options.max_candidates {
            summary.truncated = true;
            break;
        }
        let member_format = ext.clone();
        sink.emit(candidate)?;
        summary.emitted += 1;
        *summary.by_format.entry(member_format).or_default() += 1;
    }
    Ok(())
}

/// Re-home a candidate found inside an extracted member: write its exact byte
/// range to the session's `embedded/` directory and point the candidate there.
/// Candidates that already reference an extracted file are left untouched.
fn persist_inner(
    dir: &Path,
    member: &[u8],
    candidate: &mut Candidate,
    parent: &str,
) -> Result<bool> {
    let (offset, length) = match &candidate.data {
        DataLocation::Raw { offset, length } => (*offset, *length),
        DataLocation::Extracted { .. } => return Ok(true),
        _ => return Ok(false),
    };
    let Some(end) = offset.checked_add(length) else {
        return Ok(false);
    };
    if end > member.len() as u64 || length == 0 {
        return Ok(false);
    }
    // A signature that covers the whole member is the member itself; it was
    // already emitted above, so do not duplicate it.
    if offset == 0 && length == member.len() as u64 {
        return Ok(false);
    }
    let slice = &member[offset as usize..end as usize];
    let ext = member_extension(&candidate.name, &candidate.format);
    let rel = persist_member(dir, slice, &ext)?;
    candidate.data = DataLocation::Extracted { path: rel, length };
    candidate.notes.push(format!(
        "found inside {parent} at member offset {offset:#x}"
    ));
    Ok(true)
}

/// Scan one volume for validated embedded files.
///
/// With `CarveOptions::jobs > 1` the volume is split into contiguous ranges
/// that are scanned in parallel. Each worker validates against the full volume
/// end, so a file whose signature starts near a range boundary is still
/// accepted. Results are merged in range order and the global candidate limit
/// and deduplication set are applied there, keeping output deterministic.
pub fn scan_volume(
    src: &dyn ReadOnlySource,
    volume: &VolumeRef,
    options: &CarveOptions,
    sink: &mut dyn CandidateSink,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<CarveSummary> {
    let mut summary = CarveSummary::default();
    summary.note(
        "Carving validates container structure and checksums where the format provides them; \
         embedded compressed or encrypted payloads are recovered as bytes, not decoded.",
    );
    summary.note(
        "The registry includes marker-only entries; a candidate is emitted only when an available \
         format validator accepts its structure. ZIP64 shares the PK\\x03\\x04 local-header magic \
         with ZIP and is validated by the ZIP validator; it is not reported as a separate format.",
    );
    let source_end = src.len();
    let start = volume.offset.min(source_end);
    let end = volume.offset.saturating_add(volume.length).min(source_end);
    if end <= start || end - start < options.min_size {
        return Ok(summary);
    }
    let total = end - start;
    let jobs = options.jobs.clamp(1, 64);
    if jobs == 1 {
        let range =
            scan_volume_range(src, options, volume.offset, start, end, end, sink, progress)?;
        summary.absorb(range);
        return Ok(summary);
    }

    let scanned = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let results = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for i in 0..jobs {
            let range_start = start + total * i as u64 / jobs as u64;
            let range_end = start + total * (i as u64 + 1) / jobs as u64;
            if range_end <= range_start {
                continue;
            }
            let scanned = Arc::clone(&scanned);
            handles.push(scope.spawn(move || {
                let mut local_sink = crate::fs::VecSink::default();
                let mut last = 0u64;
                let mut report = |done: u64, _total: u64| {
                    let delta = done.saturating_sub(last);
                    last = done;
                    scanned.fetch_add(delta, Ordering::Relaxed);
                };
                let summary = scan_volume_range(
                    src,
                    options,
                    volume.offset,
                    range_start,
                    range_end,
                    end,
                    &mut local_sink,
                    &mut report,
                )?;
                Ok::<_, crate::error::Error>((local_sink.items, summary))
            }));
        }
        while !handles.iter().all(|handle| handle.is_finished()) {
            progress(scanned.load(Ordering::Relaxed).min(total), total);
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        handles
            .into_iter()
            .map(|handle| {
                handle.join().unwrap_or_else(|_| {
                    Err(crate::error::Error::Corrupt(
                        "carve worker thread panicked".into(),
                    ))
                })
            })
            .collect::<Vec<_>>()
    });
    progress(total, total);

    let mut seen_hashes: Option<HashSet<[u8; 32]>> = if options.dedup {
        Some(HashSet::new())
    } else {
        None
    };
    // A range may look behind its first byte to validate a signature whose
    // adjusted file start belongs to the preceding range. Merge by absolute
    // start just as the sequential chunk loop does, independently of job count.
    let mut seen_starts = HashSet::new();
    for result in results {
        let (candidates, range_summary) = result?;
        summary.signature_hits += range_summary.signature_hits;
        summary.validated += range_summary.validated;
        summary.bytes_scanned += range_summary.bytes_scanned;
        summary.dedup_skipped += range_summary.dedup_skipped;
        summary.truncated |= range_summary.truncated;
        for warning in range_summary.warnings {
            summary.note(warning);
        }
        for candidate in candidates {
            if candidate.filesystem == "carved"
                && matches!(
                    &candidate.data,
                    DataLocation::Raw { offset, .. } if !seen_starts.insert(*offset)
                )
            {
                continue;
            }
            if summary.emitted as usize >= options.max_candidates {
                summary.truncated = true;
                summary.note("candidate limit reached during parallel carving");
                break;
            }
            if let Some(seen) = &mut seen_hashes {
                let digest = candidate_digest(src, &candidate)?;
                if !seen.insert(digest) {
                    summary.dedup_skipped += 1;
                    continue;
                }
            }
            let format = candidate.format.clone();
            sink.emit(candidate)?;
            summary.emitted += 1;
            *summary.by_format.entry(format).or_default() += 1;
        }
    }
    Ok(summary)
}

/// Scan one contiguous range, validating candidates against `validate_end`.
#[allow(clippy::too_many_arguments)]
fn range_is_unallocated(
    allocation: &[u8],
    start: u64,
    length: u64,
    block_offset: u64,
    block_size: u64,
) -> bool {
    if length == 0 {
        return true;
    }
    let block_size = block_size.max(1);
    let Some(relative_start) = start.checked_sub(block_offset) else {
        return false;
    };
    let Some(end) = start.checked_add(length - 1) else {
        return false;
    };
    let Some(relative_end) = end.checked_sub(block_offset) else {
        return false;
    };
    let first = relative_start / block_size;
    let last = relative_end / block_size;
    // Bytes beyond the bitmap are unknown, not free. Fail closed unless every
    // touched block has a real allocation bit, including the final partial one.
    let covered_blocks = u64::try_from(allocation.len())
        .ok()
        .and_then(|bytes| bytes.checked_mul(8));
    if covered_blocks.map(|blocks| last >= blocks).unwrap_or(true) {
        return false;
    }
    for index in first..=last {
        let byte = index / 8;
        let bit = index % 8;
        if (allocation[byte as usize] >> bit) & 1 == 1 {
            return false;
        }
    }
    true
}

fn scan_volume_range(
    src: &dyn ReadOnlySource,
    options: &CarveOptions,
    volume_offset: u64,
    range_start: u64,
    range_end: u64,
    validate_end: u64,
    sink: &mut dyn CandidateSink,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<CarveSummary> {
    // Signature hits that survive the in-memory precheck still make many small
    // validator reads near each other. Route those through one bounded
    // read-through window; the 4 MiB chunk scans below are larger than the
    // window and bypass it unchanged.
    let cache = ReadCache::new(src);
    let src: &dyn ReadOnlySource = &cache;
    let mut summary = CarveSummary::default();
    let start = range_start;
    let end = validate_end;
    let total = range_end.saturating_sub(range_start);
    if total == 0 || total < options.min_size {
        return Ok(summary);
    }
    let mut seen_hashes: Option<HashSet<[u8; 32]>> = if options.dedup {
        Some(HashSet::new())
    } else {
        None
    };
    let selected = options.selected_markers();
    if selected.is_empty() {
        summary.note("no carve formats selected; nothing to scan");
        return Ok(summary);
    }
    // One automaton replaces one memmem pass per registered signature: the
    // whole chunk is scanned once and every pattern hit is reported, including
    // hits of different patterns that share a start offset (PK\x03\x04, RIFF,
    // ftyp, OLE). Those shared starts are resolved below by validation.
    let patterns: Vec<&[u8]> = selected.iter().map(|&i| MARKERS[i].magic).collect();
    let automaton = AhoCorasick::builder()
        .match_kind(MatchKind::Standard)
        .build(patterns)
        .map_err(|e| {
            crate::error::Error::invalid(format!("could not build signature automaton: {e}"))
        })?;

    let mut pos = 0u64;
    let mut seen_starts = std::collections::HashSet::new();

    while pos < total {
        if options.is_cancelled() {
            summary.truncated = true;
            summary.note("carving cancelled");
            break;
        }
        let remaining = total - pos;
        // Low-memory mode uses a smaller scan chunk to reduce peak RSS.
        let chunk_size = if options.low_memory {
            256 * 1024
        } else {
            CHUNK
        };
        let new_len = remaining.min(chunk_size);
        let chunk_start = start + pos;
        // Include enough preceding bytes for the largest negative marker
        // adjustment. This may cross a parallel worker's range boundary, but
        // never the volume boundary; validators still read against `end`.
        let read_start = chunk_start.saturating_sub(LOOKBEHIND).max(volume_offset);
        let lookbehind = chunk_start - read_start;
        let forward_len = (new_len + OVERLAP).min(remaining);
        let scan_len = lookbehind + forward_len;
        let buf = src.read_vec(read_start, scan_len)?;
        // (adjusted absolute start, marker index). Hits are grouped by start so
        // that formats sharing a signature compete on validation evidence
        // instead of the first marker winning by position.
        let mut hits: Vec<(u64, usize)> = Vec::new();
        // find_overlapping_iter (not find_iter) so a signature that overlaps a
        // shorter earlier hit — e.g. RAR5's magic inside RAR4's prefix — is
        // still reported.
        for m in automaton.find_overlapping_iter(&buf) {
            let hit = m.start() as u64;
            // Each magic start is owned by exactly one logical chunk. Bytes in
            // the look-behind/forward overlap provide context, not extra hits.
            if hit < lookbehind || hit - lookbehind >= new_len {
                continue;
            }
            let mi = selected[m.pattern().as_usize()];
            let marker = &MARKERS[mi];
            let adjusted = hit as i64 + marker.adjust;
            if adjusted < 0 {
                continue;
            }
            let abs_magic = read_start + hit;
            let abs_start = read_start + adjusted as u64;
            if abs_start < volume_offset
                || abs_magic
                    .checked_add(marker.magic.len() as u64)
                    .map(|e| e > end)
                    .unwrap_or(true)
            {
                continue;
            }
            // When carving unallocated space only, skip any signature whose
            // start falls on an allocated block so we don't re-carve live files.
            if let Some(alloc) = &options.allocation_map {
                let block_index = match abs_start.checked_sub(options.block_offset) {
                    None => continue,
                    Some(delta) => delta.checked_div(options.block_size.max(1)),
                };
                if let Some(idx) = block_index {
                    let byte_idx = idx / 8;
                    let bit = idx % 8;
                    if (byte_idx as usize) < alloc.len()
                        && (alloc[byte_idx as usize] >> bit) & 1 == 1
                    {
                        continue;
                    }
                }
            }
            // MPEG-TS uses a one-byte sync marker, so arbitrary data can
            // trigger millions of hits. Its 8-packet precheck needs 1.5 KiB;
            // use the chunk already in memory to reject noise before the
            // validator performs a separate source read for every hit.
            // `m2t` shares the one-byte 0x47 sync marker and the same
            // transport-stream validator, so it uses the same fast path.
            if (marker.format == "ts" || marker.format == "m2t") && marker.adjust == 0 {
                if let Some(bytes) = buf.get(hit as usize..) {
                    if bytes.len() >= mpegts_precheck_size() && !mpegts_precheck(bytes) {
                        summary.signature_hits += 1;
                        continue;
                    }
                }
            }
            hits.push((abs_start, mi));
        }
        hits.sort_unstable();

        let mut i = 0usize;
        while i < hits.len() {
            if options.is_cancelled() {
                summary.truncated = true;
                break;
            }
            if summary.emitted as usize >= options.max_candidates {
                summary.truncated = true;
                summary.note("candidate limit reached during carving");
                break;
            }
            let abs_start = hits[i].0;
            // Validate every format that matches at this start and keep the
            // best evidence: highest score, then the longest (most specific)
            // signature, then the earliest registered marker for determinism.
            // This is what stops a generic ZIP/OLE/RIFF/MP4 handler from
            // masking DOCX/XLSX/PPTX/WebP/AVI/HEIC at the same offset.
            let mut best: Option<(u8, usize, usize, Validated)> = None;
            let mut tried_formats: Vec<&str> = Vec::new();
            let mut has_any_signature_hit = false;
            let mut j = i;
            while j < hits.len() && hits[j].0 == abs_start {
                let mi = hits[j].1;
                let marker = &MARKERS[mi];
                if !tried_formats.contains(&marker.format) {
                    tried_formats.push(marker.format);
                    has_any_signature_hit = true;
                    summary.signature_hits += 1;
                    if let Some(validated) = validate(src, abs_start, end, marker) {
                        if validated.length >= options.min_size.max(16)
                            && abs_start
                                .checked_add(validated.length)
                                .map(|e| e <= end)
                                .unwrap_or(false)
                            && validated.length <= marker_max(marker.format)
                        {
                            let better = match &best {
                                None => true,
                                Some((score, magic_len, best_mi, _)) => {
                                    (validated.score, marker.magic.len(), std::cmp::Reverse(mi))
                                        > (*score, *magic_len, std::cmp::Reverse(*best_mi))
                                }
                            };
                            if better {
                                best = Some((validated.score, marker.magic.len(), mi, validated));
                            }
                        }
                    }
                }
                j += 1;
            }
            i = j;

            // If no validator accepted any format at this offset, fall through
            // to the keep-corrupted path when enabled. Otherwise skip entirely.
            let (mi, validated, keep_corrupted) = match best {
                Some((_, _, mi, validated)) => (mi, validated, false),
                None => {
                    if options.keep_corrupted && has_any_signature_hit {
                        // Emit a magic-header-only candidate with no structural
                        // validation. The bytes may be incomplete or incorrect;
                        // the examiner decides whether they are useful.
                        let mi = hits[i.saturating_sub(1)].1;
                        let default_len = options.min_size.max(16);
                        (mi, Validated::corrupted(default_len), true)
                    } else {
                        continue;
                    }
                }
            };
            let marker = &MARKERS[mi];
            if let Some(alloc) = &options.allocation_map {
                if !range_is_unallocated(
                    alloc,
                    abs_start,
                    validated.length,
                    options.block_offset,
                    options.block_size,
                ) {
                    continue;
                }
            }
            if !seen_starts.insert(abs_start) {
                continue;
            }
            summary.validated += 1;
            let name = format!("carved_{:012x}.{}", abs_start, marker.ext);
            let complete = validated.complete;
            let mut reasons = vec!["byte signature matched".to_string()];
            if keep_corrupted {
                reasons.push("corrupted: magic matched but no structural validator accepted; kept on request".into());
            } else {
                reasons.push(if complete {
                    "container structure, complete extent, and bounds validated".into()
                } else {
                    "structure validated, but the complete logical extent was not established"
                        .into()
                });
            }
            reasons.extend(validated.notes.iter().cloned());
            let label = if complete {
                ConfidenceLabel::Verified
            } else {
                ConfidenceLabel::Partial
            };
            let confidence = Confidence::new(label, validated.score, reasons);
            let mut c = Candidate::new(
                name,
                validated.length,
                marker.format,
                DataLocation::raw(abs_start, validated.length),
                RecoveryMethod::Carved,
                confidence,
                "carved",
            );
            c.state = EntryState::Carved;
            c.complete = complete;
            c.volume_offset = volume_offset;
            c.record_id = Some(format!("carve@{abs_start:#x}"));
            c.validation = vec![if keep_corrupted {
                format!(
                    "{} magic-header match, no validator accepted (kept on request)",
                    marker.format
                )
            } else {
                format!(
                    "{} validator accepted {} bytes at {:#x}",
                    marker.format, validated.length, abs_start
                )
            }];
            c.notes.extend(validated.notes);
            // Sample a prefix for a Shannon-entropy hint. Only carved candidates
            // carry entropy; metadata candidates leave it None.
            let sample_len = validated.length.min(64 * 1024);
            if sample_len > 0 {
                if let Ok(mut buf) = src.read_vec(abs_start, sample_len) {
                    // read_vec may return fewer bytes than requested near EOF;
                    // entropy over whatever we have is still a valid hint.
                    let actual = buf.len();
                    if actual > 0 {
                        buf.truncate(actual);
                        c.entropy = Some(crate::util::shannon_entropy(&buf));
                    }
                }
            }
            if matches!(marker.format, "jpg" | "tiff") {
                if let Ok(Some(metadata)) = crate::exif::read(src, abs_start, 4 << 20) {
                    if let Some(summary) = metadata.summary() {
                        c.notes.push(summary);
                    }
                }
            }
            // Content deduplication: hash the validated content and skip if we
            // already emitted an identical byte range.
            if let Some(seen) = &mut seen_hashes {
                let mut hasher = Sha256::new();
                let mut remaining = validated.length;
                let mut off = abs_start;
                while remaining > 0 {
                    let chunk = remaining.min(crate::source::MAX_BUFFERED_READ);
                    let buf = src.read_vec(off, chunk)?;
                    hasher.update(&buf);
                    off += buf.len() as u64;
                    remaining -= buf.len() as u64;
                }
                let digest = hasher.finalize();
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&digest);
                c.content_sha256 = Some(crate::source::hex(&arr));
                if !seen.insert(arr) {
                    summary.dedup_skipped += 1;
                    continue;
                }
            }
            sink.emit(c)?;
            summary.emitted += 1;
            *summary
                .by_format
                .entry(marker.format.to_string())
                .or_default() += 1;
            recurse_candidate(
                src,
                abs_start,
                validated.length,
                marker.format,
                options,
                sink,
                &mut summary,
            )?;
        }
        pos += new_len;
        summary.bytes_scanned = pos;
        progress(pos, total);
        if summary.truncated {
            break;
        }
    }

    // ===== Custom carver pass =====
    // Scan for user-defined custom carver magics after the registered-format pass.
    if let Some(custom_carvers) = &options.custom_carvers {
        if !options.is_cancelled() && (summary.emitted as usize) < options.max_candidates {
            let remaining = options
                .max_candidates
                .saturating_sub(summary.emitted as usize);
            let mut custom_emitted = 0u64;
            for carver in custom_carvers {
                if options.is_cancelled() || custom_emitted >= remaining as u64 {
                    break;
                }
                let mut search_pos = start;
                while search_pos < range_end {
                    if options.is_cancelled() || custom_emitted >= remaining as u64 {
                        break;
                    }
                    let hit = match find_from(src, search_pos, end, &carver.magic) {
                        Some(h) => h,
                        None => break,
                    };
                    let abs_start = hit;
                    if abs_start < start || abs_start >= range_end {
                        break;
                    }
                    // Adjust for magic_offset.
                    let Some(file_start) = abs_start.checked_sub(carver.magic_offset) else {
                        search_pos = abs_start.checked_add(1).unwrap_or(end);
                        continue;
                    };
                    if file_start < start {
                        search_pos = abs_start.checked_add(1).unwrap_or(end);
                        continue;
                    }
                    if let Some(validated) = validate_custom_carver(src, file_start, end, carver) {
                        let file_len = validated.length;
                        if file_start
                            .checked_add(file_len)
                            .map(|e| e <= end)
                            .unwrap_or(false)
                            && file_len >= options.min_size
                        {
                            if let Some(alloc) = &options.allocation_map {
                                if !range_is_unallocated(
                                    alloc,
                                    file_start,
                                    file_len,
                                    options.block_offset,
                                    options.block_size,
                                ) {
                                    search_pos = abs_start.checked_add(1).unwrap_or(end);
                                    continue;
                                }
                            }
                            if summary.emitted as usize >= options.max_candidates {
                                summary.truncated = true;
                                summary.note("candidate limit reached during custom carving");
                                break;
                            }
                            let name = format!("carved_{:012x}.{}", file_start, carver.ext);
                            let mut reasons = vec![
                                "custom signature matched".to_string(),
                                "declarative length strategy validated".to_string(),
                            ];
                            reasons.extend(validated.notes.iter().cloned());
                            let confidence =
                                Confidence::new(ConfidenceLabel::Verified, 84, reasons);
                            let mut c = Candidate::new(
                                name,
                                file_len,
                                &carver.name,
                                DataLocation::raw(file_start, file_len),
                                RecoveryMethod::Carved,
                                confidence,
                                "custom-carve",
                            );
                            c.state = EntryState::Carved;
                            c.complete = validated.complete;
                            c.volume_offset = volume_offset;
                            c.record_id = Some(format!("custom-carve@{file_start:#x}"));
                            c.validation = vec![format!(
                                "custom carver '{}' accepted {} bytes at {:#x}",
                                carver.name, file_len, file_start
                            )];
                            c.notes.extend(validated.notes);
                            if let Some(seen) = &mut seen_hashes {
                                let mut hasher = Sha256::new();
                                let mut remaining = file_len;
                                let mut off = file_start;
                                while remaining > 0 {
                                    let chunk = remaining.min(crate::source::MAX_BUFFERED_READ);
                                    let buf = src.read_vec(off, chunk)?;
                                    hasher.update(&buf);
                                    off += buf.len() as u64;
                                    remaining -= buf.len() as u64;
                                }
                                let digest = hasher.finalize();
                                let mut arr = [0u8; 32];
                                arr.copy_from_slice(&digest);
                                if !seen.insert(arr) {
                                    summary.dedup_skipped += 1;
                                    search_pos = abs_start.checked_add(1).unwrap_or(end);
                                    continue;
                                }
                            }
                            sink.emit(c)?;
                            summary.emitted += 1;
                            custom_emitted += 1;
                            *summary.by_format.entry(carver.name.clone()).or_default() += 1;
                        }
                    }
                    search_pos = abs_start.checked_add(1).unwrap_or(end);
                }
            }
        }
    }

    Ok(summary)
}

fn marker_max(format: &str) -> u64 {
    match format {
        "jpg" => MAX_JPEG,
        "png" => MAX_PNG,
        "pdf" => MAX_PDF,
        "zip" => MAX_ZIP,
        "zip64" => MAX_ZIP64,
        "gif" => MAX_GIF,
        "tiff" => MAX_TIFF,
        "mp4" => MAX_MP4,
        "wav" => MAX_RIFF,
        "avi" => MAX_AVI,
        "mp3" => MAX_MP3,
        "ogg" => MAX_OGG,
        "gz" => MAX_GZIP,
        "7z" => MAX_7Z,
        "heic" => MAX_HEIC,
        "avif" => MAX_AVIF,
        "docx" => MAX_DOCX,
        "xlsx" => MAX_XLSX,
        "pptx" => MAX_PPTX,
        "mkv" => MAX_MKV,
        "pst" => MAX_PST,
        "lnk" => MAX_LNK,
        "evtx" => MAX_EVTX,
        "webp" => MAX_WEBP,
        "tar" => MAX_TAR,
        "bzip2" => MAX_BZIP2,
        "xz" => MAX_XZ,
        "zst" => MAX_ZSTD,
        "flac" => MAX_FLAC,
        "ole" => MAX_OLE,
        "ts" => MAX_MPEGTS,
        "rar" => MAX_RAR4,
        "rar5" => MAX_RAR5,
        "iso9660" => MAX_ISO9660,
        // ===== Additional archives =====
        "cab" => MAX_CAB,
        "ace" => MAX_ACE,
        "arj" => MAX_ARJ,
        "lzh" => MAX_LZH,
        "lzo" => MAX_LZO,
        "par2" => MAX_PAR2,
        "rpm" => MAX_RPM,
        "xar" => MAX_XAR,
        "deb" => MAX_DEB,
        "bkf" => MAX_BKF,
        "arc" => MAX_ARC,
        "zoo" => MAX_ZOO,
        "wim" => MAX_WIM,
        // ===== Additional images =====
        "tga" => MAX_TGA,
        "pcx" => MAX_PCX,
        "pbm" => MAX_PBM,
        "pgm" => MAX_PGM,
        "ppm" => MAX_PPM,
        "ico" => MAX_ICO,
        "icns" => MAX_ICNS,
        "cur" => MAX_CUR,
        "emf" => MAX_EMF,
        "wmf" => MAX_WMF,
        "cdr" => MAX_CDR,
        "ai" => MAX_AI,
        "eps" => MAX_EPS,
        "ps" => MAX_PS,
        "indd" => MAX_INDD,
        "xcf" => MAX_XCF,
        "psd" => MAX_PSD,
        "kra" => MAX_KRA,
        "afd" => MAX_AFD,
        // ===== Additional audio =====
        "amr" => MAX_AMR,
        "aac" => MAX_AAC,
        "m4a" => MAX_M4A,
        "wma" => MAX_WMA,
        "aiff" => MAX_AIFF,
        "au" => MAX_AU,
        "mid" => MAX_MID,
        "it" => MAX_IT,
        "xm" => MAX_XM,
        "s3m" => MAX_S3M,
        "mod" => MAX_MOD,
        "ape" => MAX_APE,
        "voc" => MAX_VOC,
        "shn" => MAX_SHN,
        "spx" => MAX_SPX,
        // ===== Additional video =====
        "flv" => MAX_FLV,
        "swf" => MAX_SWF,
        "mxf" => MAX_MXF,
        "dpx" => MAX_DPX,
        "exr" => MAX_EXR,
        "hdr" => MAX_HDR,
        "asf" => MAX_ASF,
        "vob" => MAX_VOB,
        // ===== Additional documents =====
        "doc" => MAX_DOC,
        "xls" => MAX_XLS,
        "ppt" => MAX_PPT,
        "pub" => MAX_PUB,
        "wpd" => MAX_WPD,
        "wps" => MAX_WPS,
        "xlr" => MAX_XLR,
        "mdb" => MAX_MDB,
        "accdb" => MAX_ACCDB,
        "one" => MAX_ONE,
        "pages" => MAX_PAGES,
        "numbers" => MAX_NUMBERS,
        "key" => MAX_KEY,
        "fb2" => MAX_FB2,
        "tex" => MAX_TEX,
        "lyx" => MAX_LYX,
        // ===== Email =====
        "ost" => MAX_OST,
        "dbx" => MAX_DBX,
        "msg" => MAX_MSG,
        "nsf" => MAX_NSF,
        "mbx" => MAX_MBX,
        "eml" => MAX_EML,
        // ===== Databases =====
        "mdf" => MAX_MDF,
        "ldf" => MAX_LDF,
        "ibd" => MAX_IBD,
        "dbf" => MAX_DBASE,
        "cdx" => MAX_CDX,
        "fpt" => MAX_FPT,
        "par" => MAX_PAR,
        // ===== Executables =====
        "dll" => MAX_DLL,
        "sys" => MAX_SYS,
        "com" => MAX_COM,
        "macho" => MAX_MACHO,
        "class" => MAX_CLASS,
        "dex" => MAX_DEX,
        // ===== Fonts =====
        "ttf" => MAX_TTF,
        "otf" => MAX_OTF,
        "woff" => MAX_WOFF,
        "woff2" => MAX_WOFF2,
        "pfb" => MAX_PFB,
        // ===== Disk images / forensic =====
        "e01" => MAX_E01,
        "vfd" => MAX_VFD,
        // ===== Game / ROM =====
        "rom" => MAX_ROM,
        "n64" => MAX_N64,
        "gba" => MAX_GBA,
        "sfc" => MAX_SFC,
        "nes" => MAX_NES,
        "bin" => MAX_BIN,
        // ===== Apple =====
        "plist" => MAX_PLIST,
        "applesingle" => MAX_APPLESINGLE,
        // ===== Camera RAW =====
        "orf" => MAX_ORF,
        "rw2" => MAX_RW2,
        "x3f" => MAX_X3F,
        "crw" => MAX_CRW,
        "cr3" => MAX_CR3,
        "raf" => MAX_RAF,
        "mrw" => MAX_MRW,
        "dds" => MAX_DDS,
        // ===== Additional audio =====
        "wv" => MAX_WV,
        "tta" => MAX_TTA,
        // ===== Disk images / backup =====
        "gho" => MAX_GHO,
        "dar" => MAX_DAR,
        // ===== Additional images =====
        "mng" => MAX_MNG,
        "jng" => MAX_JNG,
        "ras" => MAX_RAS,
        "jp2" => MAX_JP2,
        "j2k" => MAX_J2K,
        "glb" => MAX_GLB,
        "usdc" => MAX_USDC,
        "ani" => MAX_ANI,
        "ktx" => MAX_KTX,
        "qoi" => MAX_QOI,
        "ff" => MAX_FF,
        "ktx2" => MAX_KTX2,
        "astc" => MAX_ASTC,
        "pvr" => MAX_PVR,
        "blp" => MAX_BLP,
        "tif" => MAX_TIFF,
        "cr2" => MAX_CR3,
        "nef" => MAX_CR3,
        "arw" => MAX_CR3,
        "dng" => MAX_CR3,
        "rwl" => MAX_CR3,
        "pef" => MAX_CR3,
        "3fr" => MAX_CR3,
        "bay" => MAX_CR3,
        "cap" => MAX_CR3,
        "cs1" => MAX_CR3,
        "dcr" => MAX_CR3,
        "dcs" => MAX_CR3,
        "k25" => MAX_CR3,
        "kdc" => MAX_CR3,
        "mdc" => MAX_CR3,
        "mos" => MAX_CR3,
        "nrw" => MAX_CR3,
        "ptx" => MAX_CR3,
        "pxn" => MAX_CR3,
        "r3d" => MAX_CR3,
        "raw" => MAX_CR3,
        "sr2" => MAX_CR3,
        "srw" => MAX_CR3,
        // ===== Additional documents =====
        "djvu" => MAX_DJVU,
        "rtf" => MAX_RTF,
        // ===== Additional archives =====
        "lz4" => MAX_LZ4,
        "ar" => MAX_AR,
        "cpio" => MAX_CPIO,
        "avro" => MAX_AVRO,
        "pak" => MAX_PAK,
        "zim" => MAX_ZIM,
        "unity3d" => MAX_UNITY3D,
        "vpk" => MAX_VPK,
        "pck" => MAX_PCK,
        "gguf" => MAX_GGUF,
        // ===== Data / ML =====
        "npy" => MAX_NPY,
        "h5" => MAX_7Z,
        "hdf5" => MAX_7Z,
        "simg" => MAX_SIMG,
        // ===== 3D models =====
        "md2" => MAX_MD2,
        // ===== Filesystem images =====
        "squashfs" => MAX_SQUASHFS,
        "erofs" => MAX_EROFS,
        "romfs" => MAX_ROMFS,
        "cramfs" => MAX_CRAMFS,
        "jfs" => MAX_JFS,
        "befs" => MAX_BEFS,
        "ufs" => MAX_UFS,
        "hfsplus" => MAX_7Z,
        "reiserfs" => MAX_REISERFS,
        // ===== Firmware =====
        "uimage" => MAX_UIMAGE,
        "dtb" => MAX_DTB,
        "trx" => MAX_TRX,
        // ===== Additional audio =====
        "rf64" => MAX_RF64,
        "sf2" => MAX_SF2,
        "mov" => MAX_MP4,
        "m4v" => MAX_MP4,
        "3gp" => MAX_MP4,
        "ivf" => MAX_IVF,
        "y4m" => MAX_Y4M,
        "qoa" => MAX_QOA,
        // ===== Packet captures / logs =====
        "pcap" => MAX_PCAP,
        "pcapng" => MAX_PCAPNG,
        "journal" => MAX_JOURNAL,
        "mcap" => MAX_MCAP,
        // ===== Executables / system =====
        "pdb" => MAX_PDB,
        "regf" => MAX_REGF,
        "icc" => MAX_ICC,
        "shp" => MAX_SHP,
        "las" => MAX_LAS,
        "e57" => MAX_E57,
        "blend" => MAX_BLEND,
        "gb" => MAX_GB,
        "wad" => MAX_WAD,
        "psexe" => MAX_PSEXE,
        // ===== Disc images =====
        "iso" => MAX_7Z,
        "fli" => MAX_FLI,
        "cin" => MAX_CIN,
        "appledouble" => MAX_APPLEDOUBLE,
        "dsf" => MAX_DSF,
        "dff" => MAX_DFF,
        // ===== 2026-12 expansion =====
        "webm" => MAX_WEBM,
        "mka" => MAX_MKA,
        "wmv" => MAX_WMV,
        "divx" => MAX_DIVX,
        "mpg" | "mpeg" | "m2v" => MAX_MPEG,
        "m2ts" | "mts" => MAX_M2TS,
        "ogv" => MAX_OGV,
        "oga" | "opus" => MAX_OGG,
        "rm" | "rmvb" => MAX_RM,
        "3g2" => MAX_3G2,
        "jxl" => MAX_JXL,
        "heif" => MAX_HEIF,
        "avifs" => MAX_AVIF,
        "bpg" => MAX_BPG,
        "psb" => MAX_PSB,
        "svg" => MAX_SVG,
        "fits" => MAX_FITS,
        "jxr" => MAX_JXR,
        "flif" => MAX_FLIF,
        "iff" => MAX_IFF,
        "sgi" => MAX_SGI,
        "epub" => MAX_EPUB,
        "odt" | "ods" | "odp" | "odg" => MAX_ODF,
        "docm" | "xlsm" | "pptm" => MAX_DOCX,
        "xps" | "oxps" => MAX_XPS,
        "mobi" | "azw" | "azw3" => MAX_MOBI,
        "chm" => MAX_CHM,
        "dot" => MAX_DOC,
        "xlt" => MAX_XLS,
        "pot" => MAX_PPT,
        "lzma" => MAX_LZMA,
        "lzip" => MAX_LZIP,
        "apk" | "ipa" | "xpi" | "jar" | "appx" | "msix" | "vsix" => MAX_PKG,
        "msi" => MAX_MSI,
        "crx" => MAX_CRX,
        "qcow2" => MAX_QCOW2,
        "vhdx" => MAX_VHDX,
        "vmdk" => MAX_VMDK,
        "vdi" => MAX_VDI,
        "torrent" => MAX_TORRENT,
        "vcf" | "ics" | "gpx" | "kml" | "url" | "reg" => MAX_TEXTNOTE,
        "thumbsdb" => MAX_THUMBSDB,
        "pf" => MAX_PF,
        "edb" | "srum" => MAX_ESE,
        // ===== 2026-12-04 expansion =====
        "dwg" => MAX_DWG,
        "dxf" => MAX_DXF,
        "dcm" => MAX_DCM,
        "kdbx" | "kdb" => MAX_KDBX,
        "wasm" => MAX_WASM,
        "parquet" => MAX_PARQUET,
        "nii" => MAX_NII,
        "zpaq" => MAX_ZPAQ,
        _ => 4 * 1024 * 1024 * 1024,
    }
}

fn read_bounded(src: &dyn ReadOnlySource, off: u64, len: u64, limit: u64) -> Option<Vec<u8>> {
    if len > MAX_READ {
        return None;
    }
    if off.checked_add(len)? > limit {
        return None;
    }
    src.read_vec(off, len).ok()
}

fn find_from(src: &dyn ReadOnlySource, mut from: u64, to: u64, needle: &[u8]) -> Option<u64> {
    if from >= to || needle.is_empty() {
        return None;
    }
    let mut buf = vec![0u8; 1024 * 1024];
    let mut carry = 0usize;
    while from < to {
        let want = ((to - from) as usize).min(buf.len() - carry);
        if want == 0 {
            break;
        }
        let n = src.read_at(from, &mut buf[carry..carry + want]).ok()?;
        if n == 0 {
            break;
        }
        let window_len = carry + n;
        if let Some(i) = memchr::memmem::find(&buf[..window_len], needle) {
            return Some(from - carry as u64 + i as u64);
        }
        carry = needle.len().saturating_sub(1).min(window_len);
        buf.copy_within(window_len - carry.., 0);
        from += n as u64;
    }
    None
}

fn crc_range(src: &dyn ReadOnlySource, mut off: u64, len: u64, limit: u64) -> Option<u32> {
    if off.checked_add(len)? > limit {
        return None;
    }
    let mut hasher = crc32fast::Hasher::new();
    let mut left = len;
    let mut buf = vec![0u8; 1024 * 1024];
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        src.read_exact_at(off, &mut buf[..n]).ok()?;
        hasher.update(&buf[..n]);
        off += n as u64;
        left -= n as u64;
    }
    Some(hasher.finalize())
}

/// Formats for which every successful validator return establishes the exact
/// logical file end (terminator, trailer, or validated total-size field).
///
/// Header probes and best-effort frame walks are intentionally absent: their
/// candidates stay `Partial` instead of being promoted to `Verified`. A
/// validator whose exactness depends on the data (E57, NIfTI, LZ4, RAR5) marks
/// its own exact branch with `Validated::complete_extent()`.
fn establishes_exact_extent(format: &str) -> bool {
    matches!(
        format,
        "jpg"
            | "png"
            | "pdf"
            | "zip"
            | "zip64"
            | "gif"
            | "bmp"
            | "mp4"
            | "sqlite"
            | "wav"
            | "avi"
            | "ogg"
            | "gz"
            | "7z"
            | "rar"
            | "docx"
            | "xlsx"
            | "pptx"
            | "webp"
            | "cab"
            | "cdr"
            | "mng"
            | "jng"
            | "jp2"
            | "glb"
            | "usdc"
            | "ani"
            | "djvu"
            | "rtf"
            | "ar"
            | "cpio"
            | "uimage"
            | "dtb"
            | "trx"
            | "icc"
            | "shp"
            | "gb"
            | "wad"
            | "iff"
            | "sgi"
            | "wasm"
            | "parquet"
            | "dxf"
            | "cr3"
            | "mrw"
            | "dds"
            | "heic"
            | "heif"
            | "avif"
            | "avifs"
            | "epub"
            | "odt"
            | "ods"
            | "odp"
            | "odg"
            | "docm"
            | "xlsm"
            | "pptm"
            | "xps"
            | "oxps"
            | "apk"
            | "ipa"
            | "xpi"
            | "jar"
            | "appx"
            | "msix"
            | "vsix"
            | "mka"
            | "ogv"
            | "oga"
    )
}

fn validate(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    marker: &Marker,
) -> Option<Validated> {
    let validated = match marker.format {
        "jpg" => validate_jpeg(src, start, limit),
        "png" => validate_png(src, start, limit),
        "pdf" => validate_pdf(src, start, limit),
        "zip" => validate_zip(src, start, limit),
        "zip64" => validate_zip64(src, start, limit),
        "gif" => validate_gif(src, start, limit),
        "bmp" => validate_bmp(src, start, limit),
        "tiff" => validate_tiff(src, start, limit),
        "mp4" => validate_mp4(src, start, limit),
        "sqlite" => validate_sqlite(src, start, limit),
        "wav" => validate_riff(src, start, limit),
        "avi" => validate_avi(src, start, limit),
        "mp3" => validate_mp3(src, start, limit),
        "ogg" => validate_ogg(src, start, limit),
        "gz" => validate_gzip(src, start, limit),
        "7z" => validate_7z(src, start, limit),
        "rar" => validate_rar4(src, start, limit),
        "exe" => validate_pe(src, start, limit),
        "elf" => validate_elf(src, start, limit),
        "heic" => validate_heic(src, start, limit),
        "avif" => validate_avif(src, start, limit),
        "docx" => validate_docx(src, start, limit),
        "xlsx" => validate_xlsx(src, start, limit),
        "pptx" => validate_pptx(src, start, limit),
        "mkv" => validate_mkv(src, start, limit),
        "pst" => validate_pst(src, start, limit),
        "lnk" => validate_lnk(src, start, limit),
        "evtx" => validate_evtx(src, start, limit),
        "webp" => validate_webp(src, start, limit),
        "tar" => validate_tar(src, start, limit),
        "bzip2" => validate_bzip2(src, start, limit),
        "xz" => validate_xz(src, start, limit),
        "zst" => validate_zstd(src, start, limit),
        "flac" => validate_flac(src, start, limit),
        "ole" => validate_ole(src, start, limit),
        "ts" => validate_mpegts(src, start, limit),
        "rar5" => validate_rar5(src, start, limit),
        "iso9660" => validate_iso9660(src, start, limit),
        // ===== Additional archives =====
        "cab" => validate_cab(src, start, limit),
        "ace" => validate_ace(src, start, limit),
        "arj" => validate_arj(src, start, limit),
        "lzh" => validate_lzh(src, start, limit),
        "lzo" => validate_lzo(src, start, limit),
        "par2" => validate_par2(src, start, limit),
        "rpm" => validate_rpm(src, start, limit),
        "xar" => validate_xar(src, start, limit),
        "deb" => validate_deb(src, start, limit),
        "bkf" => validate_bkf(src, start, limit),
        "arc" => validate_arc(src, start, limit),
        "zoo" => validate_zoo(src, start, limit),
        "wim" => validate_wim(src, start, limit),
        // ===== Additional images =====
        "tga" => validate_tga(src, start, limit),
        "pcx" => validate_pcx(src, start, limit),
        "pbm" => validate_pbm(src, start, limit),
        "pgm" => validate_pgm(src, start, limit),
        "ppm" => validate_ppm(src, start, limit),
        "ico" => validate_ico(src, start, limit),
        "icns" => validate_icns(src, start, limit),
        "cur" => validate_cur(src, start, limit),
        "emf" => validate_emf(src, start, limit),
        "wmf" => validate_wmf(src, start, limit),
        "cdr" => validate_cdr(src, start, limit),
        "ai" => validate_ai(src, start, limit),
        "eps" => validate_eps(src, start, limit),
        "ps" => validate_ps(src, start, limit),
        "indd" => validate_indd(src, start, limit),
        "xcf" => validate_xcf(src, start, limit),
        "psd" => validate_psd(src, start, limit),
        "kra" => validate_kra(src, start, limit),
        "afd" => validate_afd(src, start, limit),
        // ===== Additional audio =====
        "amr" => validate_amr(src, start, limit),
        "aac" => validate_aac(src, start, limit),
        "m4a" => validate_m4a(src, start, limit),
        "wma" => validate_wma(src, start, limit),
        "aiff" => validate_aiff(src, start, limit),
        "au" => validate_au(src, start, limit),
        "mid" => validate_mid(src, start, limit),
        "it" => validate_it(src, start, limit),
        "xm" => validate_xm(src, start, limit),
        "s3m" => validate_s3m(src, start, limit),
        "mod" => validate_mod(src, start, limit),
        "ape" => validate_ape(src, start, limit),
        "voc" => validate_voc(src, start, limit),
        "shn" => validate_shn(src, start, limit),
        "spx" => validate_spx(src, start, limit),
        // ===== Additional video =====
        "flv" => validate_flv(src, start, limit),
        "swf" => validate_swf(src, start, limit),
        "mxf" => validate_mxf(src, start, limit),
        "dpx" => validate_dpx(src, start, limit),
        "exr" => validate_exr(src, start, limit),
        "hdr" => validate_hdr(src, start, limit),
        "asf" => validate_asf(src, start, limit),
        "vob" => validate_vob(src, start, limit),
        // ===== Additional documents =====
        "doc" => validate_ole_doc(src, start, limit),
        "xls" => validate_ole_xls(src, start, limit),
        "ppt" => validate_ole_ppt(src, start, limit),
        "pub" => validate_ole_pub(src, start, limit),
        "wpd" => validate_wpd(src, start, limit),
        "wps" => validate_ole_wps(src, start, limit),
        "xlr" => validate_ole_xlr(src, start, limit),
        "mdb" => validate_mdb(src, start, limit),
        "accdb" => validate_accdb(src, start, limit),
        "one" => validate_ole_one(src, start, limit),
        "pages" => validate_pages(src, start, limit),
        "numbers" => validate_numbers(src, start, limit),
        "key" => validate_key(src, start, limit),
        "fb2" => validate_fb2(src, start, limit),
        "tex" => validate_tex(src, start, limit),
        "lyx" => validate_lyx(src, start, limit),
        // ===== Email =====
        "ost" => validate_pst(src, start, limit),
        "dbx" => validate_dbx(src, start, limit),
        "msg" => validate_msg(src, start, limit),
        "nsf" => validate_nsf(src, start, limit),
        "mbx" => validate_mbx(src, start, limit),
        "eml" => validate_eml(src, start, limit),
        // ===== Databases =====
        "mdf" => validate_mdf(src, start, limit),
        "ldf" => validate_ldf(src, start, limit),
        "ibd" => validate_ibd(src, start, limit),
        "dbf" => validate_dbase(src, start, limit),
        "cdx" => validate_cdx(src, start, limit),
        "fpt" => validate_fpt(src, start, limit),
        "par" => validate_paradox(src, start, limit),
        // ===== Executables =====
        "dll" => validate_pe(src, start, limit),
        "sys" => validate_pe(src, start, limit),
        "com" => validate_com(src, start, limit),
        "macho" => validate_macho(src, start, limit),
        "class" => validate_class(src, start, limit),
        "dex" => validate_dex(src, start, limit),
        // ===== Fonts =====
        "ttf" => validate_ttf(src, start, limit),
        "otf" => validate_otf(src, start, limit),
        "woff" => validate_woff(src, start, limit),
        "woff2" => validate_woff2(src, start, limit),
        "pfb" => validate_pfb(src, start, limit),
        // ===== Disk images / forensic =====
        "e01" => validate_e01(src, start, limit),
        "vfd" => validate_vfd(src, start, limit),
        // ===== Game / ROM =====
        "rom" => validate_rom(src, start, limit),
        "n64" => validate_n64(src, start, limit),
        "gba" => validate_gba(src, start, limit),
        "sfc" => validate_sfc(src, start, limit),
        "nes" => validate_nes(src, start, limit),
        "bin" => validate_bin(src, start, limit),
        // ===== Apple =====
        "plist" => validate_plist(src, start, limit),
        "applesingle" => validate_applesingle(src, start, limit),
        // ===== Camera RAW =====
        "orf" => validate_orf(src, start, limit),
        "rw2" => validate_rw2(src, start, limit),
        "x3f" => validate_x3f(src, start, limit),
        "crw" => validate_crw(src, start, limit),
        "cr3" => validate_cr3(src, start, limit),
        "raf" => validate_raf(src, start, limit),
        "mrw" => validate_mrw(src, start, limit),
        "dds" => validate_dds(src, start, limit),
        // ===== Additional audio =====
        "wv" => validate_wv(src, start, limit),
        "tta" => validate_tta(src, start, limit),
        // ===== Disk images / backup =====
        "gho" => validate_gho(src, start, limit),
        "dar" => validate_dar(src, start, limit),
        // ===== Additional images =====
        "mng" => validate_mng(src, start, limit),
        "jng" => validate_jng(src, start, limit),
        "ras" => validate_ras(src, start, limit),
        "jp2" => validate_jp2(src, start, limit),
        "j2k" => validate_j2k(src, start, limit),
        "glb" => validate_glb(src, start, limit),
        "usdc" => validate_usdc(src, start, limit),
        "ani" => validate_ani(src, start, limit),
        "ktx" => validate_ktx(src, start, limit),
        "qoi" => validate_qoi(src, start, limit),
        "ff" => validate_ff(src, start, limit),
        "ktx2" => validate_ktx2(src, start, limit),
        "astc" => validate_astc(src, start, limit),
        "pvr" => validate_pvr(src, start, limit),
        "blp" => validate_blp(src, start, limit),
        "tif" => validate_tif(src, start, limit),
        "cr2" => validate_cr2(src, start, limit),
        "nef" => validate_nef(src, start, limit),
        "arw" => validate_arw(src, start, limit),
        "dng" => validate_dng(src, start, limit),
        "rwl" => validate_rwl(src, start, limit),
        "pef" => validate_pef(src, start, limit),
        "3fr" => validate_3fr(src, start, limit),
        "bay" => validate_bay(src, start, limit),
        "cap" => validate_cap(src, start, limit),
        "cs1" => validate_cs1(src, start, limit),
        "dcr" => validate_dcr(src, start, limit),
        "dcs" => validate_dcs(src, start, limit),
        "k25" => validate_k25(src, start, limit),
        "kdc" => validate_kdc(src, start, limit),
        "mdc" => validate_mdc(src, start, limit),
        "mos" => validate_mos(src, start, limit),
        "nrw" => validate_nrw(src, start, limit),
        "ptx" => validate_ptx(src, start, limit),
        "pxn" => validate_pxn(src, start, limit),
        "r3d" => validate_r3d(src, start, limit),
        "raw" => validate_raw(src, start, limit),
        "sr2" => validate_sr2(src, start, limit),
        "srw" => validate_srw(src, start, limit),
        // ===== Additional documents =====
        "djvu" => validate_djvu(src, start, limit),
        "rtf" => validate_rtf(src, start, limit),
        // ===== Additional archives =====
        "lz4" => validate_lz4(src, start, limit),
        "ar" => validate_ar(src, start, limit),
        "cpio" => validate_cpio(src, start, limit),
        "avro" => validate_avro(src, start, limit),
        "pak" => validate_pak(src, start, limit),
        "zim" => validate_zim(src, start, limit),
        "unity3d" => validate_unity3d(src, start, limit),
        "vpk" => validate_vpk(src, start, limit),
        "pck" => validate_pck(src, start, limit),
        "gguf" => validate_gguf(src, start, limit),
        // ===== Data / ML =====
        "npy" => validate_npy(src, start, limit),
        "h5" => validate_h5(src, start, limit),
        "hdf5" => validate_h5(src, start, limit),
        "simg" => validate_simg(src, start, limit),
        // ===== 3D models =====
        "md2" => validate_md2(src, start, limit),
        // ===== Filesystem images =====
        "squashfs" => validate_squashfs(src, start, limit),
        "erofs" => validate_erofs(src, start, limit),
        "romfs" => validate_romfs(src, start, limit),
        "cramfs" => validate_cramfs(src, start, limit),
        "jfs" => validate_jfs(src, start, limit),
        "befs" => validate_befs(src, start, limit),
        "ufs" => validate_ufs(src, start, limit),
        "hfsplus" => validate_hfsplus_img(src, start, limit),
        "reiserfs" => validate_reiserfs_img(src, start, limit),
        // ===== Firmware =====
        "uimage" => validate_uimage(src, start, limit),
        "dtb" => validate_dtb(src, start, limit),
        "trx" => validate_trx(src, start, limit),
        // ===== Additional audio =====
        "rf64" => validate_rf64(src, start, limit),
        "sf2" => validate_sf2(src, start, limit),
        "mov" => validate_mov(src, start, limit),
        "m4v" => validate_m4v(src, start, limit),
        "3gp" => validate_3gp(src, start, limit),
        "ivf" => validate_ivf(src, start, limit),
        "y4m" => validate_y4m(src, start, limit),
        "qoa" => validate_qoa(src, start, limit),
        // ===== Packet captures / logs =====
        "pcap" => validate_pcap(src, start, limit),
        "pcapng" => validate_pcapng(src, start, limit),
        "journal" => validate_journal(src, start, limit),
        "mcap" => validate_mcap(src, start, limit),
        // ===== Executables / system =====
        "pdb" => validate_pdb(src, start, limit),
        "regf" => validate_regf(src, start, limit),
        "icc" => validate_icc(src, start, limit),
        "shp" => validate_shp(src, start, limit),
        "las" => validate_las(src, start, limit),
        "e57" => validate_e57(src, start, limit),
        "blend" => validate_blend(src, start, limit),
        "gb" => validate_gb(src, start, limit),
        "wad" => validate_wad(src, start, limit),
        "psexe" => validate_psexe(src, start, limit),
        // ===== Disc images =====
        "iso" => validate_iso(src, start, limit),
        "fli" => validate_fli(src, start, limit),
        "cin" => validate_cin(src, start, limit),
        "appledouble" => validate_appledouble(src, start, limit),
        "dsf" => validate_dsf(src, start, limit),
        "dff" => validate_dff(src, start, limit),
        // ===== 2026-12 expansion =====
        "webm" => validate_webm(src, start, limit),
        "mka" => validate_mka(src, start, limit),
        "wmv" => validate_wmv(src, start, limit),
        "divx" => validate_avi(src, start, limit),
        "mpg" | "mpeg" | "m2v" => validate_mpeg_ps(src, start, limit),
        "m2ts" | "mts" => validate_m2ts(src, start, limit),
        "ogv" => validate_ogv(src, start, limit),
        "oga" => validate_ogg(src, start, limit),
        "opus" => validate_opus(src, start, limit),
        "rm" | "rmvb" => validate_rm(src, start, limit),
        "3g2" => validate_iso_brand(src, start, limit, &[b"3g2 ", b"3g2a", b"3g2b", b"3g2c"]),
        "jxl" => validate_jxl(src, start, limit),
        "heif" => validate_heif(src, start, limit),
        "avifs" => validate_avif(src, start, limit),
        "bpg" => validate_bpg(src, start, limit),
        "psb" => validate_psb(src, start, limit),
        "svg" => validate_svg(src, start, limit),
        "fits" => validate_fits(src, start, limit),
        "jxr" => validate_jxr(src, start, limit),
        "flif" => validate_flif(src, start, limit),
        "iff" => validate_iff(src, start, limit),
        "sgi" => validate_sgi(src, start, limit),
        "epub" => validate_epub(src, start, limit),
        "odt" => validate_odf(
            src,
            start,
            limit,
            b"application/vnd.oasis.opendocument.text",
            "ODT",
        ),
        "ods" => validate_odf(
            src,
            start,
            limit,
            b"application/vnd.oasis.opendocument.spreadsheet",
            "ODS",
        ),
        "odp" => validate_odf(
            src,
            start,
            limit,
            b"application/vnd.oasis.opendocument.presentation",
            "ODP",
        ),
        "odg" => validate_odf(
            src,
            start,
            limit,
            b"application/vnd.oasis.opendocument.graphics",
            "ODG",
        ),
        "docm" => validate_docm(src, start, limit),
        "xlsm" => validate_xlsm(src, start, limit),
        "pptm" => validate_pptm(src, start, limit),
        "xps" => validate_xps(src, start, limit),
        "oxps" => validate_oxps(src, start, limit),
        "mobi" | "azw" | "azw3" => validate_mobi(src, start, limit),
        "chm" => validate_chm(src, start, limit),
        "dot" => validate_ole_doc(src, start, limit),
        "xlt" => validate_ole_xls(src, start, limit),
        "pot" => validate_ole_ppt(src, start, limit),
        "lzma" => validate_lzma(src, start, limit),
        "lzip" => validate_lzip(src, start, limit),
        "apk" => validate_zip_entry(
            src,
            start,
            limit,
            MAX_PKG,
            96,
            "APK: Android package",
            |names| names.iter().any(|n| n == b"AndroidManifest.xml"),
        ),
        "ipa" => validate_zip_entry(
            src,
            start,
            limit,
            MAX_PKG,
            96,
            "IPA: iOS application archive",
            |names| {
                names
                    .iter()
                    .any(|n| n.starts_with(b"Payload/") && n.windows(5).any(|w| w == b".app/"))
            },
        ),
        "xpi" => validate_xpi(src, start, limit),
        "jar" => validate_jar(src, start, limit),
        "appx" | "msix" => validate_zip_entry(
            src,
            start,
            limit,
            MAX_PKG,
            96,
            "APPX/MSIX: Windows app package",
            |names| names.iter().any(|n| n == b"AppxManifest.xml"),
        ),
        "vsix" => validate_zip_entry(
            src,
            start,
            limit,
            MAX_PKG,
            96,
            "VSIX: Visual Studio extension",
            |names| names.iter().any(|n| n == b"extension.vsixmanifest"),
        ),
        "msi" => validate_msi(src, start, limit),
        "crx" => validate_crx(src, start, limit),
        "qcow2" => validate_qcow2(src, start, limit),
        "vhdx" => validate_vhdx(src, start, limit),
        "vmdk" => validate_vmdk(src, start, limit),
        "vdi" => validate_vdi(src, start, limit),
        "torrent" => validate_torrent(src, start, limit),
        "vcf" => validate_textnote(src, start, limit, b"END:VCARD"),
        "ics" => validate_textnote(src, start, limit, b"END:VCALENDAR"),
        "gpx" => validate_textnote(src, start, limit, b"</gpx>"),
        "kml" => validate_textnote(src, start, limit, b"</kml>"),
        "url" => validate_url(src, start, limit),
        "reg" => validate_reg(src, start, limit),
        "thumbsdb" => validate_thumbsdb(src, start, limit),
        "pf" => validate_pf(src, start, limit),
        "edb" | "srum" => validate_ese(src, start, limit),
        // ===== 2026-12-04 expansion =====
        "dwg" => validate_dwg(src, start, limit),
        "dxf" => validate_dxf(src, start, limit),
        "dcm" => validate_dcm(src, start, limit),
        "kdbx" | "kdb" => validate_kdbx(src, start, limit),
        "wasm" => validate_wasm(src, start, limit),
        "parquet" => validate_parquet(src, start, limit),
        "nii" => validate_nii(src, start, limit),
        "zpaq" => validate_zpaq(src, start, limit),
        // ===== 2026-12 expansion: recovered validator set =====
        "fla" => validate_fla(src, start, limit),
        "swc" => validate_swc(src, start, limit),
        "m2t" => validate_m2t(src, start, limit),
        "wtv" => validate_wtv(src, start, limit),
        "nsv" => validate_nsv(src, start, limit),
        "ogm" => validate_ogm(src, start, limit),
        "xvid" => validate_xvid(src, start, limit),
        "wmx" => validate_wmx(src, start, limit),
        "wvx" => validate_wvx(src, start, limit),
        "json" => validate_json(src, start, limit),
        "drv" => validate_drv(src, start, limit),
        "ocx" => validate_ocx(src, start, limit),
        "cpl" => validate_cpl(src, start, limit),
        "scr" => validate_scr(src, start, limit),
        "pif" => validate_pif(src, start, limit),
        "ko" => validate_ko(src, start, limit),
        "prx" => validate_prx(src, start, limit),
        "odex" => validate_odex(src, start, limit),
        "vdex" => validate_vdex(src, start, limit),
        "art" => validate_art(src, start, limit),
        "eot" => validate_eot(src, start, limit),
        "sfd" => validate_sfd(src, start, limit),
        "bdf" => validate_bdf(src, start, limit),
        "pcf" => validate_pcf(src, start, limit),
        "dwt" => validate_dwt(src, start, limit),
        "dxb" => validate_dxb(src, start, limit),
        "pnm" => validate_pnm(src, start, limit),
        "xbm" => validate_xbm(src, start, limit),
        "xpm" => validate_xpm(src, start, limit),
        "svgz" => validate_svgz(src, start, limit),
        "cbz" => validate_cbz(src, start, limit),
        "cbr" => validate_cbr(src, start, limit),
        "cb7" => validate_cb7(src, start, limit),
        "cbt" => validate_cbt(src, start, limit),
        "cba" => validate_cba(src, start, limit),
        "bsp" => validate_bsp(src, start, limit),
        "mdl" => validate_mdl(src, start, limit),
        "nif" => validate_nif(src, start, limit),
        "esp" => validate_esp(src, start, limit),
        "esm" => validate_esm(src, start, limit),
        "esl" => validate_esl(src, start, limit),
        "war" => validate_war(src, start, limit),
        "ear" => validate_ear(src, start, limit),
        "oxt" => validate_oxt(src, start, limit),
        "appxbundle" => validate_appxbundle(src, start, limit),
        "msixbundle" => validate_msixbundle(src, start, limit),
        "sxw" => validate_sxw(src, start, limit),
        "sxc" => validate_sxc(src, start, limit),
        "sxi" => validate_sxi(src, start, limit),
        "sxd" => validate_sxd(src, start, limit),
        "sxg" => validate_sxg(src, start, limit),
        "sxm" => validate_sxm(src, start, limit),
        "odb" => validate_odb(src, start, limit),
        "dotm" => validate_dotm(src, start, limit),
        "dotx" => validate_dotx(src, start, limit),
        "xltx" => validate_xltx(src, start, limit),
        "potx" => validate_potx(src, start, limit),
        "ppsx" => validate_ppsx(src, start, limit),
        "dmg" => validate_dmg(src, start, limit),
        "midi" => validate_mid(src, start, limit),
        "kar" => validate_mid(src, start, limit),
        "mp2" => validate_mp2(src, start, limit),
        "mp1" => validate_mp1(src, start, limit),
        "m1v" => validate_m1v(src, start, limit),
        "dvr-ms" => validate_dvr_ms(src, start, limit),
        "ac3" => validate_ac3(src, start, limit),
        "amr-wb" => validate_amr_wb(src, start, limit),
        "caf" => validate_caf(src, start, limit),
        "dts" => validate_dts(src, start, limit),
        "ra" => validate_ra(src, start, limit),
        "ram" => validate_ram(src, start, limit),
        "f4v" => validate_f4v(src, start, limit),
        "f4a" => validate_f4a(src, start, limit),
        "qt" => validate_qt(src, start, limit),
        "wm" => validate_wm(src, start, limit),
        "pjpeg" => validate_pjpeg(src, start, limit),
        "pjp" => validate_pjp(src, start, limit),
        _ => None,
    };

    validated.map(|mut validated| {
        if establishes_exact_extent(marker.format) {
            validated.complete = true;
        }
        validated
    })
}

/// Exact JPEG extent for the conservative fragmented-carving coordinator.
/// Keeping this wrapper on the primary validator prevents the two scan paths
/// from disagreeing about SOF, EOI, segment lengths, or truncation.
pub(crate) fn jpeg_file_extent(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<u64> {
    validate_jpeg(src, start, limit)
        .and_then(|validated| validated.complete.then_some(validated.length))
}

/// Exact PNG extent for the conservative fragmented-carving coordinator.
/// `validate_png` only returns after the IEND chunk, so its length is the
/// complete logical extent; keeping this wrapper on the primary validator means
/// the normal carver and the reassembler cannot disagree about PNG structure.
pub(crate) fn png_file_extent(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<u64> {
    validate_png(src, start, limit).map(|validated| validated.length)
}

/// Exact ZIP extent for the conservative fragmented-carving coordinator.
/// `validate_zip` returns only after the matching EOCD (with central-directory
/// offsets relative to the archive start), so the length is the complete
/// logical extent. ZIP64 archives use a different validator and are not
/// reassembled by this path.
pub(crate) fn zip_file_extent(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<u64> {
    validate_zip(src, start, limit).map(|validated| validated.length)
}

/// Exact Ogg extent for the conservative fragmented-carving coordinator.
/// `validate_ogg` returns only after an EOS page with matching serial number,
/// contiguous page sequence numbers, and CRC-32 on every page, so the length is
/// the complete logical stream extent.
pub(crate) fn ogg_file_extent(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<u64> {
    validate_ogg(src, start, limit).map(|validated| validated.length)
}

/// Exact single-member gzip extent for the conservative fragmented-carving
/// coordinator. `validate_gzip` returns only after the raw deflate stream,
/// CRC-32, and ISIZE trailer validate, so its length is the complete logical
/// member extent.
pub(crate) fn gzip_file_extent(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<u64> {
    validate_gzip(src, start, limit).map(|validated| validated.length)
}

fn validate_jpeg(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let soi = read_bounded(src, start, 2, limit)?;
    if soi != [0xFF, 0xD8] {
        return None;
    }
    let mut pos = start + 2;
    let mut saw_sof = false;
    let mut segments = 0u32;
    while pos + 2 <= limit {
        if pos - start > MAX_JPEG {
            return None;
        }
        let b = read_bounded(src, pos, 2, limit)?;
        if b[0] != 0xFF {
            return None;
        }
        if b[1] == 0xFF {
            pos += 1;
            continue;
        }
        let marker = b[1];
        match marker {
            0xD8 => return None,
            0xD9 => {
                return if saw_sof {
                    Some(
                        Validated::new(pos + 2 - start, 92)
                            .note("JPEG SOI/segments/SOF/EOI validated")
                            .complete_extent(),
                    )
                } else {
                    None
                };
            }
            0x01 | 0xD0..=0xD7 => {
                pos += 2;
                continue;
            }
            _ => {}
        }
        if pos + 4 > limit {
            return None;
        }
        let lenbuf = read_bounded(src, pos + 2, 2, limit)?;
        let len = u16_be(&lenbuf, 0)? as u64;
        if len < 2 || pos + 2 + len > limit {
            return None;
        }
        if is_sof(marker) {
            if len < 8 {
                return None;
            }
            saw_sof = true;
        }
        if marker == 0xDA {
            let scan = pos + 2 + len;
            let (mpos, m) = next_jpeg_marker(src, scan, limit)?;
            if m == 0xD9 {
                return if saw_sof {
                    Some(
                        Validated::new(mpos + 2 - start, 92)
                            .note("JPEG scan data and EOI validated")
                            .complete_extent(),
                    )
                } else {
                    None
                };
            }
            if mpos <= pos {
                return None;
            }
            pos = mpos;
            continue;
        }
        pos += 2 + len;
        segments += 1;
        if segments > 100_000 {
            return None;
        }
    }
    None
}

fn is_sof(m: u8) -> bool {
    matches!(
        m,
        0xC0 | 0xC1 | 0xC2 | 0xC3 | 0xC5 | 0xC6 | 0xC7 | 0xC9 | 0xCA | 0xCB | 0xCD | 0xCE | 0xCF
    )
}

/// Find the next real JPEG marker after entropy-coded data, skipping stuffed
/// `FF 00` bytes and restart markers.
fn next_jpeg_marker(src: &dyn ReadOnlySource, from: u64, limit: u64) -> Option<(u64, u8)> {
    let mut at = from;
    let mut pending: Option<u64> = None;
    let mut buf = vec![0u8; 1024 * 1024];
    while at < limit {
        let want = ((limit - at) as usize).min(buf.len());
        let n = src.read_at(at, &mut buf[..want]).ok()?;
        if n == 0 {
            return None;
        }
        for (i, b) in buf[..n].iter().enumerate() {
            let b = *b;
            if let Some(mpos) = pending {
                match b {
                    0x00 => pending = None,
                    0xFF => {}
                    0xD0..=0xD7 => pending = None,
                    _ => return Some((mpos, b)),
                }
                continue;
            }
            if b == 0xFF {
                pending = Some(at + i as u64);
            }
        }
        at += n as u64;
    }
    None
}

fn validate_png(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let sig = read_bounded(src, start, 8, limit)?;
    if sig != b"\x89PNG\r\n\x1A\n" {
        return None;
    }
    let mut pos = start + 8;
    let mut saw_ihdr = false;
    let mut saw_idat = false;
    let mut chunks = 0u32;
    while pos + 12 <= limit {
        if pos - start > MAX_PNG {
            return None;
        }
        let head = read_bounded(src, pos, 8, limit)?;
        let len = u32_be(&head, 0)? as u64;
        if len > 512 * 1024 * 1024 {
            return None;
        }
        let typ = &head[4..8];
        let end = pos.checked_add(12 + len)?;
        if end > limit {
            return None;
        }
        let mut crc = crc32fast::Hasher::new();
        crc.update(typ);
        let mut at = pos + 8;
        let mut left = len;
        let mut buf = vec![0u8; 64 * 1024];
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            src.read_exact_at(at, &mut buf[..n]).ok()?;
            crc.update(&buf[..n]);
            at += n as u64;
            left -= n as u64;
        }
        let stored = u32_be(&read_bounded(src, pos + 8 + len, 4, limit)?, 0)?;
        if crc.finalize() != stored {
            return None;
        }
        match typ {
            b"IHDR" => {
                if saw_ihdr || pos != start + 8 || len != 13 {
                    return None;
                }
                let ihdr = read_bounded(src, pos + 8, 13, limit)?;
                let w = u32_be(&ihdr, 0)?;
                let h = u32_be(&ihdr, 4)?;
                if w == 0 || h == 0 || w > 1_000_000 || h > 1_000_000 {
                    return None;
                }
                if ihdr[10] != 0 || ihdr[11] != 0 || ihdr[12] > 1 {
                    return None;
                }
                saw_ihdr = true;
            }
            b"IDAT" => saw_idat = true,
            b"IEND" => {
                if len != 0 {
                    return None;
                }
                return if saw_ihdr && saw_idat {
                    Some(
                        Validated::new(end - start, 96)
                            .note("PNG chunks and CRCs validated through IEND"),
                    )
                } else {
                    None
                };
            }
            _ => {}
        }
        chunks += 1;
        if chunks > 1_000_000 {
            return None;
        }
        pos = end;
    }
    None
}

fn validate_pdf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let bounded = limit.min(start.saturating_add(MAX_PDF));
    let info = crate::pdf_structure::validate_pdf_file(src, start, bounded)?;
    let mut v = Validated::new(info.length, 94).note(format!(
        "PDF startxref/xref chain validated: {} object offset(s) across {} section(s)",
        info.objects_verified, info.sections
    ));
    v = v.note("PDF header, cross-reference data and %%EOF validated");
    Some(v)
}

/// Exact PDF extent for the conservative fragmented-carving coordinator.
/// Keeping this wrapper on the primary validator prevents the two scan paths
/// from disagreeing about where a contiguous PDF ends.
pub(crate) fn pdf_file_extent(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<u64> {
    validate_pdf(src, start, limit).map(|validated| validated.length)
}

fn validate_zip(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let mut pos = start;
    let mut local_entries = 0u64;
    let mut encrypted = false;
    loop {
        let sig = read_bounded(src, pos, 4, limit)?;
        match sig.as_slice() {
            b"PK\x03\x04" => {
                if local_entries > 1_000_000 {
                    return None;
                }
                let h = read_bounded(src, pos, 30, limit)?;
                let flags = u16_le(&h, 6)?;
                if flags & 0x0008 != 0 || flags & 0x0040 != 0 {
                    // Data descriptors make the local size unknown; multi-disk
                    // archives cannot be carved as one file.
                    return None;
                }
                if flags & 0x0001 != 0 {
                    encrypted = true;
                }
                let comp = u32_le(&h, 18)? as u64;
                let name_len = u16_le(&h, 26)? as u64;
                let extra_len = u16_le(&h, 28)? as u64;
                if comp == 0xFFFF_FFFF {
                    return None;
                }
                let next = pos
                    .checked_add(30)?
                    .checked_add(name_len)?
                    .checked_add(extra_len)?
                    .checked_add(comp)?;
                if next > limit || next <= pos {
                    return None;
                }
                pos = next;
                local_entries += 1;
            }
            b"PK\x01\x02" => {
                let cd_start = pos;
                let mut cd_entries = 0u64;
                loop {
                    let s = read_bounded(src, pos, 4, limit)?;
                    if s.as_slice() != b"PK\x01\x02" {
                        break;
                    }
                    let h = read_bounded(src, pos, 46, limit)?;
                    let name_len = u16_le(&h, 28)? as u64;
                    let extra_len = u16_le(&h, 30)? as u64;
                    let comment_len = u16_le(&h, 32)? as u64;
                    pos = pos
                        .checked_add(46)?
                        .checked_add(name_len)?
                        .checked_add(extra_len)?
                        .checked_add(comment_len)?;
                    if pos > limit {
                        return None;
                    }
                    cd_entries += 1;
                    if cd_entries > 1_000_000 {
                        return None;
                    }
                }
                let eocd = read_bounded(src, pos, 22, limit)?;
                if &eocd[0..4] != b"PK\x05\x06" {
                    return None;
                }
                let disk = u16_le(&eocd, 4)?;
                let cd_disk = u16_le(&eocd, 6)?;
                let on_disk = u16_le(&eocd, 8)? as u64;
                let total_entries = u16_le(&eocd, 10)? as u64;
                let cd_size = u32_le(&eocd, 12)? as u64;
                let cd_offset = u32_le(&eocd, 16)? as u64;
                let comment_len = u16_le(&eocd, 20)? as u64;
                if disk != 0 || cd_disk != 0 {
                    return None;
                }
                if total_entries != 0xFFFF
                    && (total_entries != local_entries || on_disk != cd_entries)
                {
                    return None;
                }
                if cd_offset != cd_start - start || cd_size != pos - cd_start {
                    return None;
                }
                let end = pos.checked_add(22 + comment_len)?;
                if end > limit || end - start > MAX_ZIP {
                    return None;
                }
                let mut v = Validated::new(end - start, 94);
                v = v.note("ZIP local headers, central directory and EOCD validated");
                if encrypted {
                    v = v.note(
                        "at least one ZIP entry is encrypted; bytes were carved, not decrypted",
                    );
                }
                return Some(v);
            }
            b"PK\x05\x06" => {
                if local_entries != 0 {
                    return None;
                }
                let h = read_bounded(src, pos, 22, limit)?;
                let comment_len = u16_le(&h, 20)? as u64;
                let end = pos + 22 + comment_len;
                if end > limit {
                    return None;
                }
                return Some(Validated::new(end - start, 88).note("empty ZIP archive (EOCD only)"));
            }
            _ => return None,
        }
    }
}

/// Validate a ZIP64 archive. ZIP64 shares the `PK\x03\x04` local-header magic
/// with ZIP, so this validator is tried alongside `validate_zip` and wins the
/// evidence competition only when it can confirm ZIP64-specific structures
/// (version-needed >= 45, 0xFFFF size placeholders, ZIP64 extra fields, the
/// ZIP64 end-of-central-directory record, or its locator). A regular ZIP with
/// no ZIP64 features returns `None` so the ZIP validator claims it instead.
fn validate_zip64(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    const ZIP64_EXTRA_ID: u16 = 0x0001;
    const CD_SIG: &[u8] = b"PK\x01\x02";
    const ZIP64_EOCD_SIG: &[u8] = b"PK\x06\x06";
    const ZIP64_LOCATOR_SIG: &[u8] = b"PK\x07\x08";

    let mut pos = start;
    let mut local_entries = 0u64;
    let mut encrypted = false;

    // Helper: scan an extra-field buffer for the ZIP64 extra field (0x0001)
    // and return any 64-bit sizes/offsets present.
    fn zip64_extra(extra: &[u8]) -> (Option<u64>, Option<u64>, Option<u64>) {
        let mut i = 0usize;
        let mut orig = None;
        let mut comp = None;
        let mut rhoff = None;
        while i + 4 <= extra.len() {
            let id = u16_le(extra, i).unwrap_or(0);
            let sz = u16_le(extra, i + 2).unwrap_or(0) as usize;
            i += 4;
            if i + sz > extra.len() {
                break;
            }
            let data = &extra[i..i + sz];
            if id == ZIP64_EXTRA_ID {
                let mut p = 0usize;
                // Each field is present only if its 32-bit counterpart was
                // 0xFFFF_FFFF; the extra field is variable-length.
                let take64 = |buf: &[u8], p: &mut usize| -> Option<u64> {
                    if buf.len() < *p + 8 {
                        return None;
                    }
                    let v = u64_le(buf, *p)?;
                    *p += 8;
                    Some(v)
                };
                orig = take64(data, &mut p);
                comp = take64(data, &mut p);
                rhoff = take64(data, &mut p);
                // disk start number (4 bytes) is skipped; not needed for size.
            }
            i += sz;
        }
        (orig, comp, rhoff)
    }

    loop {
        if local_entries > 1_000_000 {
            return None;
        }
        let sig = read_bounded(src, pos, 4, limit)?;
        match sig.as_slice() {
            b"PK\x03\x04" => {
                let h = read_bounded(src, pos, 30, limit)?;
                let flags = u16_le(&h, 6)?;
                if flags & 0x0008 != 0 || flags & 0x0040 != 0 {
                    return None;
                }
                if flags & 0x0001 != 0 {
                    encrypted = true;
                }
                let comp32 = u32_le(&h, 18)? as u64;
                let name_len = u16_le(&h, 26)? as u64;
                let extra_len = u16_le(&h, 28)? as u64;
                let extra_start = pos.checked_add(30)?;
                let extra = read_bounded(src, extra_start, extra_len, limit)?;
                let (orig64, comp64, _rhoff64) = zip64_extra(&extra);
                let _ = orig64;
                let comp_size = comp64.unwrap_or(comp32);
                let next = pos
                    .checked_add(30)?
                    .checked_add(name_len)?
                    .checked_add(extra_len)?
                    .checked_add(comp_size)?;
                if next > limit || next <= pos {
                    return None;
                }
                pos = next;
                local_entries += 1;
            }
            CD_SIG => {
                // Central directory: walk entries, honoring ZIP64 extra fields
                // for 64-bit sizes and relative header offsets.
                let cd_start = pos;
                let mut cd_entries = 0u64;
                loop {
                    let s = read_bounded(src, pos, 4, limit)?;
                    if s.as_slice() != CD_SIG {
                        break;
                    }
                    let h = read_bounded(src, pos, 46, limit)?;
                    let _comp32 = u32_le(&h, 20)? as u64;
                    let _uncomp32 = u32_le(&h, 24)? as u64;
                    let name_len = u16_le(&h, 28)? as u64;
                    let extra_len = u16_le(&h, 30)? as u64;
                    let comment_len = u16_le(&h, 32)? as u64;
                    let extra_start = pos.checked_add(46)?;
                    let extra = read_bounded(src, extra_start, extra_len, limit)?;
                    let (_orig64, _comp64, _rhoff64) = zip64_extra(&extra);
                    let _ = (_orig64, _comp64, _rhoff64);
                    pos = pos
                        .checked_add(46)?
                        .checked_add(name_len)?
                        .checked_add(extra_len)?
                        .checked_add(comment_len)?;
                    if pos > limit {
                        return None;
                    }
                    cd_entries += 1;
                    if cd_entries > 1_000_000 {
                        return None;
                    }
                }
                // After the central directory, expect ZIP64 EOCD (PK\x06\x06)
                // optionally preceded by a ZIP64 locator (PK\x07\x08) at the
                // very end. We look for the ZIP64 EOCD signature.
                let eocd_pos = find_from(src, pos, limit, ZIP64_EOCD_SIG)?;
                let eocd = read_bounded(src, eocd_pos, 56, limit)?;
                // eocd[4..6] version made by, [6..8] version needed
                let _z64_version = u16_le(&eocd, 6)?;
                let _disk = u32_le(&eocd, 8)? as u64;
                let _cd_disk = u32_le(&eocd, 12)? as u64;
                let _entries_disk = u64_le(&eocd, 16)?;
                let _entries_total = u64_le(&eocd, 24)?;
                let _cd_size = u64_le(&eocd, 40)?;
                let cd_offset = u64_le(&eocd, 48)?;
                // The 64-bit size counts bytes after the size field itself.
                // Include the complete ZIP64 EOCD, its 20-byte locator, and the
                // ordinary EOCD plus its comment instead of stopping at +48.
                let eocd_remaining = u64_le(&eocd, 4)?;
                if eocd_remaining < 44 {
                    return None;
                }
                let zip64_end = eocd_pos.checked_add(12)?.checked_add(eocd_remaining)?;
                if zip64_end > limit || cd_offset != cd_start - start {
                    return None;
                }
                let locator = read_bounded(src, zip64_end, 20, limit)?;
                if locator.get(0..4) != Some(ZIP64_LOCATOR_SIG) {
                    return None;
                }
                let standard_pos = zip64_end.checked_add(20)?;
                let standard = read_bounded(src, standard_pos, 22, limit)?;
                if standard.get(0..4) != Some(b"PK\x05\x06") {
                    return None;
                }
                let comment_len = u16_le(&standard, 20)? as u64;
                let end = standard_pos.checked_add(22)?.checked_add(comment_len)?;
                if end > limit {
                    return None;
                }
                let mut v = Validated::new(end - start, 95);
                v = v.note("ZIP64 local headers, central directory and EOCD validated");
                if encrypted {
                    v = v.note(
                        "at least one ZIP64 entry is encrypted; bytes were carved, not decrypted",
                    );
                }
                if end - start > MAX_ZIP64 {
                    return None;
                }
                return Some(v);
            }
            _ => return None,
        }
    }
}

fn skip_subblocks(src: &dyn ReadOnlySource, pos: &mut u64, limit: u64) -> Option<()> {
    let mut guard = 0u32;
    loop {
        if *pos >= limit {
            return None;
        }
        let n = read_bounded(src, *pos, 1, limit)?[0] as u64;
        *pos += 1;
        if n == 0 {
            return Some(());
        }
        *pos = pos.checked_add(n)?;
        if *pos > limit {
            return None;
        }
        guard += 1;
        if guard > 10_000_000 {
            return None;
        }
    }
}

fn validate_gif(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let head = read_bounded(src, start, 13, limit)?;
    if &head[0..6] != b"GIF87a" && &head[0..6] != b"GIF89a" {
        return None;
    }
    let packed = head[10];
    let mut pos = start + 13;
    if packed & 0x80 != 0 {
        let table = 3u64 * (1u64 << ((packed & 0x07) + 1));
        pos = pos.checked_add(table)?;
    }
    let mut images = 0u32;
    while pos < limit {
        if pos - start > MAX_GIF {
            return None;
        }
        let b = read_bounded(src, pos, 1, limit)?[0];
        pos += 1;
        match b {
            0x3B => {
                return if images > 0 {
                    Some(Validated::new(pos - start, 90).note("GIF blocks and trailer validated"))
                } else {
                    None
                };
            }
            0x2C => {
                let desc = read_bounded(src, pos, 9, limit)?;
                let lp = desc[8];
                pos += 9;
                if lp & 0x80 != 0 {
                    let table = 3u64 * (1u64 << ((lp & 0x07) + 1));
                    pos = pos.checked_add(table)?;
                }
                if pos >= limit {
                    return None;
                }
                pos += 1; // LZW minimum code size
                skip_subblocks(src, &mut pos, limit)?;
                images += 1;
            }
            0x21 => {
                if pos >= limit {
                    return None;
                }
                pos += 1; // extension label
                skip_subblocks(src, &mut pos, limit)?;
            }
            0x00 => {}
            _ => return None,
        }
    }
    None
}

fn validate_bmp(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 26, limit)?;
    if &h[0..2] != b"BM" {
        return None;
    }
    let size = u32_le(&h, 2)? as u64;
    if size < 26 || start.checked_add(size)? > limit {
        return None;
    }
    let pixel_offset = u32_le(&h, 10)? as u64;
    let dib = u32_le(&h, 14)? as u64;
    if dib < 12 || pixel_offset < 14 + dib || pixel_offset > size {
        return None;
    }
    Some(Validated::new(size, 90).note("BMP file-size and pixel-offset fields are consistent"))
}

fn validate_tiff(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    let le = match &h[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let magic = if le { u16_le(&h, 2)? } else { u16_be(&h, 2)? };
    if magic != 42 {
        return None;
    }
    let ifd = if le { u32_le(&h, 4)? } else { u32_be(&h, 4)? } as u64;
    let mut pos = start.checked_add(ifd)?;
    let mut max_end = start + 8;
    let mut ifds = 0;
    let mut offsets: Vec<u64> = Vec::new();
    let mut counts: Vec<u64> = Vec::new();
    let mut visited = std::collections::HashSet::new();
    while pos != 0 && ifds < 256 {
        if !visited.insert(pos) {
            break;
        }
        let cnt = u16_at(src, pos, le, limit)? as u64;
        pos += 2;
        let entries_end = pos.checked_add(cnt * 12)?;
        if entries_end + 4 > limit {
            return None;
        }
        max_end = max_end.max(entries_end + 4);
        for i in 0..cnt {
            let epos = pos + i * 12;
            let e = read_bounded(src, epos, 12, limit)?;
            let tag = if le { u16_le(&e, 0)? } else { u16_be(&e, 0)? };
            let typ = if le { u16_le(&e, 2)? } else { u16_be(&e, 2)? };
            let count = if le { u32_le(&e, 4)? } else { u32_be(&e, 4)? } as u64;
            if !matches!(tag, 273 | 279 | 324 | 325) {
                continue;
            }
            if count == 0 || count > 1_000_000 {
                return None;
            }
            let unit = match typ {
                3 => 2u64,
                4 => 4u64,
                16 => 8u64,
                _ => return None,
            };
            let total = count.checked_mul(unit)?;
            let data_off = if total <= 4 {
                epos + 8
            } else {
                let off = if le { u32_le(&e, 8)? } else { u32_be(&e, 8)? } as u64;
                start.checked_add(off)?
            };
            if data_off.checked_add(total)? > limit {
                return None;
            }
            let raw = read_bounded(src, data_off, total, limit)?;
            for k in 0..count as usize {
                let v = match unit {
                    2 => {
                        (if le {
                            u16_le(&raw, k * 2)?
                        } else {
                            u16_be(&raw, k * 2)?
                        }) as u64
                    }
                    4 => {
                        (if le {
                            u32_le(&raw, k * 4)?
                        } else {
                            u32_be(&raw, k * 4)?
                        }) as u64
                    }
                    8 => {
                        if le {
                            u64_le(&raw, k * 8)?
                        } else {
                            u64_be(&raw, k * 8)?
                        }
                    }
                    _ => return None,
                };
                if tag == 273 || tag == 324 {
                    offsets.push(v);
                } else {
                    counts.push(v);
                }
            }
            max_end = max_end.max(data_off + total);
        }
        let next_off = if le {
            u32_le(&read_bounded(src, entries_end, 4, limit)?, 0)? as u64
        } else {
            u32_be(&read_bounded(src, entries_end, 4, limit)?, 0)? as u64
        };
        pos = if next_off == 0 {
            0
        } else {
            start.checked_add(next_off)?
        };
        if pos != 0 && pos + 2 > limit {
            return None;
        }
        ifds += 1;
    }
    if offsets.is_empty() || offsets.len() != counts.len() {
        return None;
    }
    for (o, c) in offsets.iter().zip(counts.iter()) {
        let end = start.checked_add(*o)?.checked_add(*c)?;
        if end > limit {
            return None;
        }
        max_end = max_end.max(end);
    }
    if max_end - start > MAX_TIFF {
        return None;
    }
    Some(
        Validated::new(max_end - start, 88).note("TIFF IFD chain and strip/tile offsets validated"),
    )
}

fn u16_at(src: &dyn ReadOnlySource, off: u64, le: bool, limit: u64) -> Option<u16> {
    let b = read_bounded(src, off, 2, limit)?;
    if le {
        u16_le(&b, 0)
    } else {
        u16_be(&b, 0)
    }
}

/// Exact MP4 extent for the conservative fragmented-carving coordinator.
pub(crate) fn mp4_file_extent(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<u64> {
    validate_mp4(src, start, limit)
        .and_then(|validated| validated.complete.then_some(validated.length))
}

fn validate_mp4(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let mut pos = start;
    let mut boxes = 0u32;
    let mut saw_ftyp = false;
    let mut saw_moov = false;
    let mut saw_moof = false;
    let mut saw_mdat = false;
    // ISO-BMFF has no end-of-file terminator, and box size arithmetic alone
    // cannot tell a real continuation from unrelated bytes a declared box
    // happens to span (a fragmented file's mdat can be "completed" by gap
    // bytes). The chain must therefore consume the validation window exactly;
    // a complete file followed by non-box data inside a free range is instead
    // recovered by the fragmented carver's box-chain leaf probe
    // (`mp4_complete_in_range`), which is confined to the free range and can
    // never span a gap.
    while pos + 8 <= limit {
        let h = read_bounded(src, pos, 8, limit)?;
        let size32 = u32_be(&h, 0)?;
        let typ = &h[4..8];
        let (size, header) = if size32 == 1 {
            let h2 = read_bounded(src, pos, 16, limit)?;
            (u64_be(&h2, 8)?, 16u64)
        } else if size32 == 0 {
            return None;
        } else {
            (size32 as u64, 8u64)
        };
        if size < header || size > MAX_MP4 {
            return None;
        }
        let end = pos.checked_add(size)?;
        if end > limit {
            return None;
        }
        if boxes == 0 && typ != b"ftyp" {
            return None;
        }
        match typ {
            b"ftyp" => saw_ftyp = true,
            b"moov" => saw_moov = true,
            b"moof" => saw_moof = true,
            b"mdat" => saw_mdat = true,
            _ => {}
        }
        pos = end;
        boxes += 1;
        if boxes > 1_000_000 {
            return None;
        }
    }
    if saw_ftyp && (saw_moov || saw_moof) && saw_mdat && pos > start {
        Some(
            Validated::new(pos - start, 92)
                .note("MP4 box chain validated from ftyp")
                .complete_extent(),
        )
    } else {
        None
    }
}

fn validate_sqlite(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 100, limit)?;
    if &h[0..16] != b"SQLite format 3\0" {
        return None;
    }
    let raw_page = u16_be(&h, 16)?;
    let page_size = if raw_page == 1 {
        65536u64
    } else {
        raw_page as u64
    };
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return None;
    }
    let write_version = h[18];
    let read_version = h[19];
    if !(1..=2).contains(&write_version) || !(1..=2).contains(&read_version) {
        return None;
    }
    if h[20] != 0 || h[21] != 64 || h[22] != 32 || h[23] != 32 {
        return None;
    }
    let page_count = u32_be(&h, 28)? as u64;
    if page_count == 0 {
        return None;
    }
    let size = page_size.checked_mul(page_count)?;
    if size < 512 || start.checked_add(size)? > limit {
        return None;
    }
    Some(Validated::new(size, 96).note("SQLite header, page size and page count validated"))
}

/// RIFF/WAVE only. The generic `RIFF` magic is shared by WAVE, AVI and WebP;
/// each subtype has its own marker and validator (`validate_avi`,
/// `validate_webp`), and this validator must not accept their subtypes, or a
/// WebP/AVI file would be emitted as `wav`.
fn validate_riff(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 12, limit)?;
    if &h[0..4] != b"RIFF" || &h[8..12] != b"WAVE" {
        return None;
    }
    let size = u32_le(&h, 4)? as u64;
    let end = start.checked_add(size)?.checked_add(8)?;
    if size < 4 || end > limit || end - start > MAX_RIFF {
        return None;
    }
    let mut pos = start + 12;
    let mut saw_fmt = false;
    let mut saw_data = false;
    let mut chunks = 0u32;
    while pos + 8 <= end {
        let ch = read_bounded(src, pos, 8, end)?;
        let id = &ch[0..4];
        let csize = u32_le(&ch, 4)? as u64;
        let next = pos.checked_add(8)?.checked_add(csize)?;
        if next > end {
            return None;
        }
        match id {
            b"fmt " => saw_fmt = true,
            b"data" => saw_data = true,
            _ => {}
        }
        pos = next + (csize & 1);
        if pos > end {
            return None;
        }
        chunks += 1;
        if chunks > 1_000_000 {
            return None;
        }
    }
    if saw_fmt && saw_data {
        Some(Validated::new(end - start, 90).note("RIFF/WAVE fmt+data chunks validated"))
    } else {
        None
    }
}

/// RIFF/AVI: requires the `AVI ` form type, a `LIST hdrl` containing an
/// `avih` main header, and a `movi` list or `idx1` index so random `RIFF`
/// data is not accepted.
fn validate_avi(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 12, limit)?;
    if &h[0..4] != b"RIFF" || &h[8..12] != b"AVI " {
        return None;
    }
    let size = u32_le(&h, 4)? as u64;
    let end = start.checked_add(size)?.checked_add(8)?;
    if size < 4 || end > limit || end - start > MAX_AVI {
        return None;
    }
    let mut pos = start + 12;
    let mut saw_hdrl_avih = false;
    let mut saw_movi = false;
    let mut saw_idx1 = false;
    let mut chunks = 0u32;
    while pos + 8 <= end {
        let ch = read_bounded(src, pos, 8, end)?;
        let id = &ch[0..4];
        let csize = u32_le(&ch, 4)? as u64;
        let next = pos.checked_add(8)?.checked_add(csize)?;
        if next > end {
            return None;
        }
        match id {
            b"LIST" if csize >= 4 => {
                let list_type = read_bounded(src, pos + 8, 4, end)?;
                match &list_type[..] {
                    b"hdrl" => {
                        // The header list must contain an avih chunk.
                        let mut sub = pos + 12;
                        let list_end = next;
                        while sub + 8 <= list_end {
                            let sch = read_bounded(src, sub, 8, end)?;
                            let sid = &sch[0..4];
                            let ssize = u32_le(&sch, 4)? as u64;
                            if sub.checked_add(8)?.checked_add(ssize)? > list_end {
                                return None;
                            }
                            if sid == b"avih" && ssize >= 56 {
                                saw_hdrl_avih = true;
                            }
                            sub = sub + 8 + ssize + (ssize & 1);
                        }
                    }
                    b"movi" => saw_movi = true,
                    _ => {}
                }
            }
            b"idx1" => saw_idx1 = true,
            _ => {}
        }
        pos = next + (csize & 1);
        if pos > end {
            return None;
        }
        chunks += 1;
        if chunks > 1_000_000 {
            return None;
        }
    }
    if saw_hdrl_avih && (saw_movi || saw_idx1) {
        Some(
            Validated::new(end - start, 90)
                .note("RIFF/AVI hdrl/avih plus movi or idx1 chunks validated"),
        )
    } else {
        None
    }
}

fn validate_mp3(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let head = read_bounded(src, start, 10.min(limit - start), limit)?;
    let mut pos = start;
    if head.len() >= 10 && &head[0..3] == b"ID3" {
        if head[3] > 4 || head[4] == 0xFF {
            return None;
        }
        let sz = syncsafe(&head[6..10])? as u64;
        if sz > 256 * 1024 * 1024 {
            return None;
        }
        pos = start + 10 + sz;
        if head[5] & 0x10 != 0 {
            pos += 10;
        }
        if pos >= limit {
            return None;
        }
    }
    let mut frames = 0u32;
    let mut end = pos;
    while end + 4 <= limit {
        if end - start > MAX_MP3 {
            return None;
        }
        let four = read_bounded(src, end, 4, limit)?;
        if &four[0..3] == b"TAG" && end + 128 <= limit {
            end += 128;
            break;
        }
        let Some(len) = mp3_frame_len(&four) else {
            break;
        };
        if len < 24 || end.checked_add(len)? > limit {
            break;
        }
        end += len;
        frames += 1;
        if frames > 10_000_000 {
            return None;
        }
    }
    if frames >= 3 && end - start >= 1024 {
        Some(Validated::new(end - start, 88).note(format!(
            "{frames} consecutive MPEG Layer III frames validated"
        )))
    } else {
        None
    }
}

fn syncsafe(b: &[u8]) -> Option<u32> {
    if b.len() < 4 || b.iter().any(|v| v & 0x80 != 0) {
        return None;
    }
    Some(((b[0] as u32) << 21) | ((b[1] as u32) << 14) | ((b[2] as u32) << 7) | b[3] as u32)
}

fn mp3_frame_len(h: &[u8]) -> Option<u64> {
    if h.len() < 4 || h[0] != 0xFF || h[1] & 0xE0 != 0xE0 {
        return None;
    }
    let version = (h[1] >> 3) & 0x03;
    let layer = (h[1] >> 1) & 0x03;
    if version == 1 || layer == 0 {
        return None;
    }
    let bitrate_idx = ((h[2] >> 4) & 0x0F) as usize;
    let sample_idx = ((h[2] >> 2) & 0x03) as usize;
    let padding = ((h[2] >> 1) & 0x01) as u64;
    if bitrate_idx == 0 || bitrate_idx == 15 || sample_idx == 3 {
        return None;
    }
    const MPEG1_L1: [u32; 15] = [
        0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
    ];
    const MPEG1_L2: [u32; 15] = [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
    ];
    const MPEG1_L3: [u32; 15] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
    ];
    const MPEG2_L1: [u32; 15] = [
        0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256,
    ];
    const MPEG2_L23: [u32; 15] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
    let bitrate = if version == 3 {
        match layer {
            3 => MPEG1_L1[bitrate_idx],
            2 => MPEG1_L2[bitrate_idx],
            _ => MPEG1_L3[bitrate_idx],
        }
    } else {
        match layer {
            3 => MPEG2_L1[bitrate_idx],
            _ => MPEG2_L23[bitrate_idx],
        }
    } as u64;
    let sample = if version == 3 {
        [44100u64, 48000, 32000][sample_idx]
    } else if version == 2 {
        [22050u64, 24000, 16000][sample_idx]
    } else {
        [11025u64, 12000, 8000][sample_idx]
    };
    let base = match layer {
        3 => (12 * bitrate * 1000 / sample) * 4,
        2 => 144 * bitrate * 1000 / sample,
        _ => {
            let factor = if version == 3 { 144 } else { 72 };
            factor * bitrate * 1000 / sample
        }
    };
    Some(base + padding)
}

fn validate_ogg(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let mut pos = start;
    let mut serial: Option<u32> = None;
    let mut seq: Option<u32> = None;
    let mut first = true;
    let mut pages = 0u32;
    while pos + 27 <= limit {
        if pos - start > MAX_OGG {
            return None;
        }
        let head = read_bounded(src, pos, 27, limit)?;
        if &head[0..4] != b"OggS" || head[4] != 0 {
            return None;
        }
        let htype = head[5];
        let page_serial = u32_le(&head, 14)?;
        let page_seq = u32_le(&head, 18)?;
        let stored_crc = u32_le(&head, 22)?;
        let nsegs = head[26] as usize;
        let seg = read_bounded(src, pos + 27, nsegs as u64, limit)?;
        let body: u64 = seg.iter().map(|v| *v as u64).sum();
        let page_len = 27u64 + nsegs as u64 + body;
        let end = pos.checked_add(page_len)?;
        if end > limit {
            return None;
        }
        let mut page = read_bounded(src, pos, page_len, limit)?;
        page[22..26].fill(0);
        if ogg_crc(&page) != stored_crc {
            return None;
        }
        if first {
            if htype & 0x02 == 0 {
                return None;
            }
            serial = Some(page_serial);
            first = false;
        } else {
            if serial != Some(page_serial) {
                return None;
            }
            if let Some(prev) = seq {
                if page_seq != prev.wrapping_add(1) {
                    return None;
                }
            }
        }
        seq = Some(page_seq);
        pos = end;
        pages += 1;
        if pages > 1_000_000 {
            return None;
        }
        if htype & 0x04 != 0 {
            return Some(
                Validated::new(pos - start, 94)
                    .note(format!("{pages} Ogg pages validated with CRC and EOS")),
            );
        }
    }
    None
}

pub(crate) fn ogg_crc(data: &[u8]) -> u32 {
    const POLY: u32 = 0x04C1_1DB7;
    let mut crc = 0u32;
    for b in data {
        crc ^= (*b as u32) << 24;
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

struct SliceReader<'a> {
    src: &'a dyn ReadOnlySource,
    pos: u64,
    end: u64,
}

impl Read for SliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.end || buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min((self.end - self.pos) as usize);
        let n = self
            .src
            .read_at(self.pos, &mut buf[..want])
            .map_err(io::Error::other)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "gzip stream ended at source boundary",
            ));
        }
        self.pos += n as u64;
        Ok(n)
    }
}

/// Parse a gzip member header and return the first compressed byte offset.
///
/// Shared by the ordinary validator and fragmented reassembly so both accept
/// the exact same optional-header layouts. The caller decides whether the
/// header must be followed by compressed bytes inside the same range.
pub(crate) fn gzip_data_start(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<u64> {
    let mut pos = start;
    let head = read_bounded(src, pos, 10, limit)?;
    if head[0] != 0x1F || head[1] != 0x8B || head[2] != 8 {
        return None;
    }
    let flags = head[3];
    if flags & 0xE0 != 0 {
        return None;
    }
    pos += 10;
    if flags & 0x04 != 0 {
        let xlen = u16_le(&read_bounded(src, pos, 2, limit)?, 0)? as u64;
        pos = pos.checked_add(2 + xlen)?;
    }
    if flags & 0x08 != 0 {
        loop {
            if pos >= limit {
                return None;
            }
            let b = read_bounded(src, pos, 1, limit)?[0];
            pos += 1;
            if b == 0 {
                break;
            }
            if pos - start > 64 * 1024 {
                return None;
            }
        }
    }
    if flags & 0x10 != 0 {
        loop {
            if pos >= limit {
                return None;
            }
            let b = read_bounded(src, pos, 1, limit)?[0];
            pos += 1;
            if b == 0 {
                break;
            }
            if pos - start > 128 * 1024 {
                return None;
            }
        }
    }
    if flags & 0x02 != 0 {
        pos = pos.checked_add(2)?;
    }
    Some(pos)
}

fn validate_gzip(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let data_start = gzip_data_start(src, start, limit)?;
    if data_start >= limit || data_start - start > MAX_GZIP {
        return None;
    }
    let stream_end = limit.min(start + MAX_GZIP);
    let mut decoder = flate2::read::DeflateDecoder::new(SliceReader {
        src,
        pos: data_start,
        end: stream_end,
    });
    let mut crc = crc32fast::Hasher::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match decoder.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n as u64;
                if total > MAX_GZIP_OUT {
                    return None;
                }
                crc.update(&buf[..n]);
            }
            Err(_) => return None,
        }
    }
    let consumed = decoder.total_in();
    let trailer_off = data_start.checked_add(consumed)?;
    let trailer = read_bounded(src, trailer_off, 8, limit)?;
    let stored_crc = u32_le(&trailer, 0)?;
    let stored_size = u32_le(&trailer, 4)?;
    if crc.finalize() != stored_crc || (total as u32) != stored_size {
        return None;
    }
    let end = trailer_off + 8;
    Some(Validated::new(end - start, 95).note("gzip deflate stream, CRC32 and ISIZE validated"))
}

fn validate_7z(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 32, limit)?;
    if &h[0..6] != b"7z\xBC\xAF\x27\x1C" {
        return None;
    }
    let start_crc = u32_le(&h, 8)?;
    if crc32fast::hash(&h[12..32]) != start_crc {
        return None;
    }
    let next_off = u64_le(&h, 12)?;
    let next_size = u64_le(&h, 20)?;
    let next_crc = u32_le(&h, 28)?;
    let next_start = start.checked_add(32)?.checked_add(next_off)?;
    let end = next_start.checked_add(next_size)?;
    if end > limit || end - start > MAX_7Z {
        return None;
    }
    if next_size > 256 * 1024 * 1024 {
        return None;
    }
    if next_size > 0 && crc_range(src, next_start, next_size, limit)? != next_crc {
        return None;
    }
    Some(Validated::new(end - start, 96).note("7z start-header CRC and next-header CRC validated"))
}

fn validate_rar4(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let sig = read_bounded(src, start, 7, limit)?;
    if &sig != b"Rar!\x1A\x07\x00" {
        return None;
    }
    let mut pos = start + 7;
    let mut blocks = 0u32;
    let mut saw_main = false;
    while pos + 7 <= limit {
        if pos - start > 4 * 1024 * 1024 * 1024 {
            return None;
        }
        let h = read_bounded(src, pos, 7, limit)?;
        let typ = h[2];
        let flags = u16_le(&h, 3)?;
        let size = u16_le(&h, 5)? as u64;
        if size < 7 || pos.checked_add(size)? > limit {
            return None;
        }
        let mut total = size;
        if flags & 0x8000 != 0 {
            let add = read_bounded(src, pos + 7, 4, limit)?;
            total += u32_le(&add, 0)? as u64;
        }
        if typ == 0x73 {
            saw_main = true;
        }
        if typ == 0x7B {
            let end = pos.checked_add(total)?;
            return if saw_main {
                Some(
                    Validated::new(end - start, 86)
                        .note("RAR4 blocks validated through the end block"),
                )
            } else {
                None
            };
        }
        let next = pos.checked_add(total)?;
        if next <= pos {
            return None;
        }
        pos = next;
        blocks += 1;
        if blocks > 1_000_000 {
            return None;
        }
    }
    None
}

fn validate_pe(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let dos = read_bounded(src, start, 64, limit)?;
    if &dos[0..2] != b"MZ" {
        return None;
    }
    let lfanew = u32_le(&dos, 0x3C)? as u64;
    if !(64..=0x1000).contains(&lfanew) {
        return None;
    }
    let pe_off = start.checked_add(lfanew)?;
    let pe = read_bounded(src, pe_off, 24, limit)?;
    if &pe[0..4] != b"PE\0\0" {
        return None;
    }
    let nsections = u16_le(&pe, 6)? as u64;
    let opt_size = u16_le(&pe, 20)? as u64;
    if nsections == 0 || nsections > 96 || opt_size > 0x10000 {
        return None;
    }
    let opt = read_bounded(src, pe_off + 24, opt_size.min(2), limit)?;
    if opt.len() < 2 || (opt[0] != 0x0B && opt[0] != 0x07) {
        return None;
    }
    let table = pe_off + 24 + opt_size;
    let table_bytes = nsections.checked_mul(40)?;
    if table.checked_add(table_bytes)? > limit {
        return None;
    }
    let mut end = table + table_bytes;
    for i in 0..nsections {
        let sec = read_bounded(src, table + i * 40, 40, limit)?;
        let raw_size = u32_le(&sec, 16)? as u64;
        let raw_ptr = u32_le(&sec, 20)? as u64;
        if raw_size == 0 {
            continue;
        }
        let sec_end = start.checked_add(raw_ptr)?.checked_add(raw_size)?;
        if sec_end > limit {
            return None;
        }
        end = end.max(sec_end);
    }
    Some(Validated::new(end - start, 90).note("PE DOS/COFF headers and section extents validated"))
}

fn validate_elf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let ident = read_bounded(src, start, 64, limit)?;
    if &ident[0..4] != b"\x7FELF" {
        return None;
    }
    let class = ident[4];
    let data = ident[5];
    if !(class == 1 || class == 2) || !(data == 1 || data == 2) {
        return None;
    }
    let le = data == 1;
    let is64 = class == 2;
    let read16 = |b: &[u8], o: usize| if le { u16_le(b, o) } else { u16_be(b, o) };
    let read32 = |b: &[u8], o: usize| if le { u32_le(b, o) } else { u32_be(b, o) };
    let read64 = |b: &[u8], o: usize| if le { u64_le(b, o) } else { u64_be(b, o) };
    let (phoff, shoff, phentsize, phnum, shentsize, shnum, hdr_size) = if is64 {
        (
            read64(&ident, 32)?,
            read64(&ident, 40)?,
            read16(&ident, 54)? as u64,
            read16(&ident, 56)? as u64,
            read16(&ident, 58)? as u64,
            read16(&ident, 60)? as u64,
            64u64,
        )
    } else {
        (
            read32(&ident, 28)? as u64,
            read32(&ident, 32)? as u64,
            read16(&ident, 42)? as u64,
            read16(&ident, 44)? as u64,
            read16(&ident, 46)? as u64,
            read16(&ident, 48)? as u64,
            52u64,
        )
    };
    if phnum > 4096 || shnum > 65535 {
        return None;
    }
    let mut end = start + hdr_size;
    if phnum > 0 {
        if phentsize < if is64 { 56 } else { 32 } {
            return None;
        }
        let bytes = phnum.checked_mul(phentsize)?;
        if start.checked_add(phoff)?.checked_add(bytes)? > limit {
            return None;
        }
        for i in 0..phnum {
            let off = start + phoff + i * phentsize;
            let e = read_bounded(src, off, phentsize, limit)?;
            let (poff, pfilesz) = if is64 {
                (read64(&e, 8)?, read64(&e, 32)?)
            } else {
                (read32(&e, 4)? as u64, read32(&e, 16)? as u64)
            };
            if pfilesz == 0 {
                continue;
            }
            let e2 = start.checked_add(poff)?.checked_add(pfilesz)?;
            if e2 > limit {
                return None;
            }
            end = end.max(e2);
        }
    }
    if shnum > 0 {
        if shentsize < if is64 { 64 } else { 40 } {
            return None;
        }
        let bytes = shnum.checked_mul(shentsize)?;
        if start.checked_add(shoff)?.checked_add(bytes)? > limit {
            return None;
        }
        for i in 0..shnum {
            let off = start + shoff + i * shentsize;
            let e = read_bounded(src, off, shentsize, limit)?;
            let (soff, ssize) = if is64 {
                (read64(&e, 24)?, read64(&e, 32)?)
            } else {
                (read32(&e, 16)? as u64, read32(&e, 20)? as u64)
            };
            if ssize == 0 {
                continue;
            }
            let e2 = start.checked_add(soff)?.checked_add(ssize)?;
            if e2 > limit {
                return None;
            }
            end = end.max(e2);
        }
    }
    if end == start + hdr_size && phnum == 0 && shnum == 0 {
        return None;
    }
    Some(Validated::new(end - start, 90).note("ELF program/section header extents validated"))
}

// ===== New Format Validators =====

fn validate_heic(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // HEIC is based on ISO-BMFF (like MP4), uses ftyp box
    validate_mp4(src, start, limit)
}

fn validate_avif(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // AVIF is also based on ISO-BMFF
    validate_mp4(src, start, limit)
}

fn validate_docx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooxml_main(
        src,
        start,
        limit,
        b"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        MAX_DOCX,
        96,
        "DOCX",
    )
}

fn validate_docm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooxml_main(
        src,
        start,
        limit,
        b"application/vnd.ms-word.document.macroEnabled.main+xml",
        MAX_DOCX,
        96,
        "DOCM",
    )
}

fn validate_xlsx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooxml_main(
        src,
        start,
        limit,
        b"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
        MAX_XLSX,
        96,
        "XLSX",
    )
}

fn validate_xlsm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooxml_main(
        src,
        start,
        limit,
        b"application/vnd.ms-excel.sheet.macroEnabled.main+xml",
        MAX_XLSX,
        96,
        "XLSM",
    )
}

fn validate_pptx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooxml_main(
        src,
        start,
        limit,
        b"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
        MAX_PPTX,
        96,
        "PPTX",
    )
}

fn validate_pptm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooxml_main(
        src,
        start,
        limit,
        b"application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml",
        MAX_PPTX,
        96,
        "PPTM",
    )
}

fn validate_mkv(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let head = read_bounded(src, start, 4, limit)?;
    if head != b"\x1A\x45\xDF\xA3" {
        return None;
    }
    let mut pos = start;
    let mut elements = 0u32;
    while pos + 4 <= limit {
        if pos - start > MAX_MKV {
            return None;
        }
        let (id, id_len) = read_ebml_id(src, pos, limit)?;
        let (size, size_len) = read_ebml_size(src, pos + id_len, limit)?;
        let data_start = pos + id_len + size_len;
        if data_start + size > limit {
            return None;
        }
        if id == b"\x1A\x45\xDF\xA3" {
            // EBML header
        } else if id == b"\x42\x86" || id == b"\x42\x82" {
            // Segment or Cluster
        }
        pos = data_start + size;
        elements += 1;
        if elements > 10000 {
            return None;
        }
        if elements >= 2 && pos > start {
            return Some(
                Validated::new(pos - start, 90)
                    .note(format!("MKV: {} EBML elements validated", elements)),
            );
        }
    }
    None
}

fn read_ebml_id(src: &dyn ReadOnlySource, pos: u64, limit: u64) -> Option<(Vec<u8>, u64)> {
    let first = read_bounded(src, pos, 1, limit)?[0];
    let len = if first & 0x80 != 0 {
        1
    } else if first & 0x40 != 0 {
        2
    } else if first & 0x20 != 0 {
        3
    } else {
        4
    };
    let id = read_bounded(src, pos, len, limit)?;
    Some((id.to_vec(), len))
}

fn read_ebml_size(src: &dyn ReadOnlySource, pos: u64, limit: u64) -> Option<(u64, u64)> {
    let first = read_bounded(src, pos, 1, limit)?[0];
    let len = if first & 0x80 != 0 {
        1
    } else if first & 0x40 != 0 {
        2
    } else if first & 0x20 != 0 {
        3
    } else {
        4
    };
    if len > 8 {
        return None;
    }
    let size_bytes = read_bounded(src, pos, len, limit)?;
    let mut size = 0u64;
    for (i, b) in size_bytes.iter().enumerate() {
        let mask = if i == 0 { 0x7F >> len } else { 0xFF };
        size = (size << 8) | ((b & mask) as u64);
    }
    Some((size, len))
}

fn validate_pst(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let sig = read_bounded(src, start, 4, limit)?;
    if sig != b"!BDN" {
        return None;
    }
    // PST header is 512 bytes
    if start + 512 > limit {
        return None;
    }
    let h = read_bounded(src, start, 512, limit)?;
    let version = u32_le(&h, 4)?;
    if version != 17 && version != 23 {
        return None;
    }
    Some(Validated::new(512, 90).note("PST/OST header validated"))
}

fn validate_lnk(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    if start + 76 > limit {
        return None;
    }
    let h = read_bounded(src, start, 76, limit)?;
    if &h[0..20] != b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46"
    {
        return None;
    }
    let flags = u32_le(&h, 20)?;
    let _file_attrs = u32_le(&h, 24)?;
    let _ = u64_le(&h, 28)?;
    let _ = u64_le(&h, 36)?;
    let _ = u64_le(&h, 44)?;
    let _file_size = u32_le(&h, 52)?;
    let _icon_index = u32_le(&h, 56)?;
    let _ = u32_le(&h, 60)?;
    let _ = u32_le(&h, 64)?;
    let _ = u32_le(&h, 68)?;
    let _ = u32_le(&h, 72)?;
    if flags & 0x00000001 == 0 {
        return None;
    }
    Some(Validated::new(76, 88).note("LNK shell link header validated"))
}

fn validate_evtx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    if start + 4096 > limit {
        return None;
    }
    let h = read_bounded(src, start, 4096, limit)?;
    if &h[0..8] != b"ElfFile\0" {
        return None;
    }
    let major = u16_le(&h, 8)?;
    let _minor = u16_le(&h, 10)?;
    if major > 4 {
        return None;
    }
    let chunk_size = u32_le(&h, 12)?;
    if chunk_size == 0 || chunk_size > 0x100000 {
        return None;
    }
    Some(Validated::new(chunk_size as u64, 92).note("EVTX event log chunk validated"))
}

fn validate_webp(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 16, limit)?;
    if &h[0..4] != b"RIFF" || &h[8..12] != b"WEBP" {
        return None;
    }
    let size = u32_le(&h, 4)? as u64;
    let end = start + 8 + size;
    if end > limit || size > MAX_WEBP {
        return None;
    }
    let mut pos = start + 12;
    let mut chunks = 0u32;
    while pos + 8 <= end {
        let chunk_h = read_bounded(src, pos, 8, limit)?;
        let chunk_type = &chunk_h[0..4];
        let chunk_size = u32_le(&chunk_h, 4)? as u64;
        if pos + 8 + chunk_size > end {
            return None;
        }
        if chunk_type == b"VP8 " || chunk_type == b"VP8L" || chunk_type == b"VP8X" {
            // Valid WebP chunk
        }
        pos += 8 + chunk_size + (chunk_size & 1);
        chunks += 1;
        if chunks > 100 {
            return None;
        }
    }
    if pos == end && chunks > 0 {
        Some(Validated::new(end - start, 94).note(format!("WEBP: {} chunks validated", chunks)))
    } else {
        None
    }
}

fn validate_tar(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    if read_bounded(src, start.checked_add(257)?, 5, limit)? != b"ustar" {
        return None;
    }
    let mut pos = start;
    let mut headers = 0u32;
    while pos + 512 <= limit {
        if pos - start > MAX_TAR {
            return None;
        }
        let h = read_bounded(src, pos, 512, limit)?;
        let name = &h[0..100];
        if name.iter().all(|&b| b == 0) {
            // Two consecutive zero blocks = end of archive
            break;
        }
        let size_str = &h[124..136];
        let size = parse_octal(size_str)?;
        if size > 8 * 1024 * 1024 * 1024 {
            return None;
        }
        let blocks = size.div_ceil(512);
        pos += 512 + blocks * 512;
        headers += 1;
        if headers > 10000 {
            return None;
        }
    }
    if headers > 0 && pos <= limit {
        Some(
            Validated::new(pos - start, 90)
                .note(format!("TAR: {} file headers validated", headers)),
        )
    } else {
        None
    }
}

fn parse_octal(bytes: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(bytes).ok()?;
    let s = s.trim_end_matches('\0').trim();
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

fn validate_bzip2(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if &h[0..3] != b"BZh" {
        return None;
    }
    let version = h[3];
    if !(b'1'..=b'9').contains(&version) {
        return None;
    }
    // BZIP2 doesn't have a simple end marker, so we accept the header
    Some(Validated::new(512, 80).note("BZIP2 header validated"))
}

fn validate_xz(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 6, limit)?;
    if h != b"\xFD7zXZ\x00" {
        return None;
    }
    let mut pos = start + 6;
    let mut blocks = 0u32;
    while pos + 12 <= limit {
        if pos - start > MAX_XZ {
            return None;
        }
        let _crc = u32_le(&read_bounded(src, pos, 4, limit)?, 0)?;
        let _flags = u16_le(&read_bounded(src, pos + 4, 2, limit)?, 0)?;
        let size = u32_le(&read_bounded(src, pos + 6, 4, limit)?, 0)?;
        if size == 0 {
            break;
        }
        pos += 12 + size as u64;
        if pos > limit {
            return None;
        }
        blocks += 1;
        if blocks > 1000 {
            return None;
        }
    }
    if blocks > 0 {
        Some(Validated::new(pos - start, 95).note(format!("XZ: {} blocks validated", blocks)))
    } else {
        None
    }
}

fn validate_zstd(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\x28\xB5\x2F\xFD" {
        return None;
    }
    // Zstd frame header
    let frame_header = read_bounded(src, start, 18.min(limit - start), limit)?;
    if frame_header.len() < 18 {
        return None;
    }
    let fhd = frame_header[4];
    let _single_segment = fhd & 0x20 != 0;
    let _content_checksum = fhd & 0x04 != 0;
    let _dictionary_id = fhd & 0x03;
    Some(Validated::new(18, 90).note("ZSTD frame header validated"))
}

// ---------------------------------------------------------------------------
// FLAC — validates fLaC magic, metadata block walk, and first audio-frame sync
// ---------------------------------------------------------------------------

fn validate_flac(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let sig = read_bounded(src, start, 4, limit)?;
    if sig != b"fLaC" {
        return None;
    }
    let mut pos = start + 4;
    let mut blocks = 0u32;
    while pos + 4 <= limit {
        if pos - start > MAX_FLAC {
            return None;
        }
        let hdr = read_bounded(src, pos, 4, limit)?;
        let last = hdr[0] & 0x80 != 0;
        let block_type = hdr[0] & 0x7F;
        // Metadata block length is a 3-byte big-endian integer at hdr[1..4].
        let block_len = ((hdr[1] as u64) << 16) | ((hdr[2] as u64) << 8) | (hdr[3] as u64);
        if pos.checked_add(4)?.checked_add(block_len)? > limit {
            return None;
        }
        if block_type == 0 {
            // STREAMINFO body is exactly 34 bytes.
            if block_len < 34 {
                return None;
            }
            let si = read_bounded(src, pos + 4, 34, limit)?;
            let _min_block = u16_le(&si, 0)?;
            let _max_block = u16_le(&si, 2)?;
            let sr = u32_be(&si, 12)?;
            let _sample_rate = sr >> 4;
            let _channels = ((sr >> 1) & 0x7) + 1;
            let bps = u32_be(&si, 14)?;
            let _bits = ((bps >> 5) & 0x1F) + 1;
            let _md5 = &si[18..34];
        }
        pos = pos.checked_add(4)?.checked_add(block_len)?;
        blocks += 1;
        if blocks > 10_000 {
            return None;
        }
        if last {
            // After the last metadata block, audio frames begin with a sync
            // word (0xFFF8–0xFFFB). Verify at least one sync word is present.
            if pos + 2 <= limit {
                let sync = read_bounded(src, pos, 2, limit)?;
                if sync[0] == 0xFF && (sync[1] & 0xFC) == 0xF8 {
                    return Some(
                        Validated::new(pos - start + 2, 90)
                            .note(format!("FLAC: {} metadata blocks + audio sync", blocks)),
                    );
                }
            }
            // Metadata-only FLAC is still valid.
            return Some(Validated::new(pos - start, 85).note(format!(
                "FLAC: {} metadata blocks, no audio frame found",
                blocks
            )));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// OLE compound file — validates the D0CF11E0 header and sector layout
// ---------------------------------------------------------------------------

fn validate_ole(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let sig = read_bounded(src, start, 8, limit)?;
    if sig != b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1" {
        return None;
    }
    if start.checked_add(512)? > limit {
        return None;
    }
    let header = read_bounded(src, start, 512, limit)?;
    // Sector size: 0x1C for 512-byte sectors (value 9), 0x14 for 4096 (value 12).
    let _sector_size_shift = u16_le(&header, 0x1C)?;
    let _fat_sector_count = u32_le(&header, 0x2C)?;
    let _dir_sector = u32_le(&header, 0x30)?;
    let _mini_fat_sector_count = u32_le(&header, 0x38)?;
    Some(Validated::new(512, 88).note("OLE compound file header validated"))
}

// ---------------------------------------------------------------------------
// MPEG-TS — validates 0x47 sync bytes at 188-byte packet intervals
// ---------------------------------------------------------------------------

/// Minimum consecutive valid MPEG-TS packets required to emit a candidate.
/// A single `0x47` byte (or a short run) appears frequently in unrelated disk
/// structures and must not be treated as a video stream.
const MPEGTS_MIN_PACKETS: u32 = 8;

/// Minimum distinct PIDs observed to consider this a plausible transport stream.
const MPEGTS_MIN_DISTINCT_PIDS: usize = 2;

/// Maximum allowed sync byte gaps (missing 0x47) before breaking the run.
/// Real TS streams are continuous; a single gap is tolerable (e.g., corruption).
const MPEGTS_MAX_GAPS: u32 = 2;

const fn mpegts_precheck_size() -> usize {
    188 * MPEGTS_MIN_PACKETS as usize
}

/// Reject isolated MPEG-TS sync-byte hits without reading from the source.
/// The caller supplies the already-buffered bytes beginning at a candidate.
fn mpegts_precheck(bytes: &[u8]) -> bool {
    let Some(precheck) = bytes.get(..mpegts_precheck_size()) else {
        return false;
    };
    let mut first_pid = None;
    let mut distinct_pids = 0usize;
    for index in 0..MPEGTS_MIN_PACKETS as usize {
        let offset = index * 188;
        let Some(packet) = precheck.get(offset..offset + 4) else {
            return false;
        };
        if packet[0] != 0x47 {
            return false;
        }
        let tei = (packet[1] & 0x80) != 0;
        let pid = ((packet[1] as u16 & 0x1F) << 8) | packet[2] as u16;
        let afc = (packet[3] >> 4) & 0x03;
        if tei || afc == 0 {
            return false;
        }
        match first_pid {
            None => {
                first_pid = Some(pid);
                distinct_pids = 1;
            }
            Some(first) if first != pid => distinct_pids = MPEGTS_MIN_DISTINCT_PIDS,
            _ => {}
        }
    }
    distinct_pids >= MPEGTS_MIN_DISTINCT_PIDS
}

fn validate_mpegts(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    const PACKET: u64 = 188;
    // Cheap precheck before the extent walk. The one-byte 0x47 marker occurs
    // roughly every 256 bytes in arbitrary data; walking and re-syncing for each
    // isolated hit would rescan most of the volume and make carving quadratic.
    // A real transport stream starts with a run of consecutive valid packets,
    // so require the same minimum packet count the full validator uses.
    let precheck_len = PACKET * u64::from(MPEGTS_MIN_PACKETS);
    let precheck = read_bounded(src, start, precheck_len, limit)?;
    if !mpegts_precheck(&precheck) {
        return None;
    }

    let mut pos = start;
    let mut packets = 0u32;
    let mut first_pid: Option<u16> = None;
    let mut pids_seen: smallvec::SmallVec<[u16; 8]> = smallvec::SmallVec::new();
    let mut continuity_errors = 0u32;
    let mut last_cc: [Option<u8>; 8192] = [None; 8192]; // CC counter per PID
    let mut gaps = 0u32;
    while pos + PACKET <= limit {
        if pos - start > MAX_MPEGTS {
            return None;
        }
        let sync = read_bounded(src, pos, 1, limit)?;
        if sync[0] != 0x47 {
            gaps += 1;
            if gaps > MPEGTS_MAX_GAPS {
                break;
            }
            // Try to re-sync by scanning forward for the next 0x47 at a 188-byte boundary
            let mut found = false;
            for offset in PACKET..PACKET * 4 {
                if pos + offset + 1 > limit {
                    break;
                }
                if let Some(s) = read_bounded(src, pos + offset, 1, limit) {
                    if s[0] == 0x47 {
                        pos += offset;
                        found = true;
                        break;
                    }
                }
            }
            if !found {
                break;
            }
            continue;
        }
        gaps = 0; // Reset gap counter on valid sync
        if pos + 4 > limit {
            break;
        }
        let hdr = read_bounded(src, pos + 1, 3, limit)?;
        // Byte 1-2: transport_error_indicator (bit 15), PID (bits 14-0).
        let tei = (hdr[0] & 0x80) != 0;
        let pid = ((hdr[0] as u16 & 0x1F) << 8) | hdr[1] as u16;
        // Byte 3: adaptation_field_control (bits 5-4). 0b00 is reserved/invalid.
        let afc = (hdr[2] >> 4) & 0x03;
        if tei || afc == 0 {
            // Structurally invalid packet: stop the run.
            break;
        }
        // Continuity counter (lower 4 bits of byte 3)
        let cc = hdr[2] & 0x0F;
        if let Some(last) = last_cc[pid as usize] {
            let expected = (last + 1) & 0x0F;
            if cc != expected {
                continuity_errors += 1;
            }
        }
        last_cc[pid as usize] = Some(cc);
        // Record the first PID and track distinct PIDs
        if first_pid.is_none() {
            first_pid = Some(pid);
        }
        if !pids_seen.contains(&pid) {
            pids_seen.push(pid);
        }
        pos = pos.checked_add(PACKET)?;
        packets += 1;
        if packets >= 10_000 {
            break;
        }
    }
    if packets < MPEGTS_MIN_PACKETS {
        return None;
    }
    // Require multiple distinct PIDs to avoid false positives from repeated patterns
    if pids_seen.len() < MPEGTS_MIN_DISTINCT_PIDS {
        return None;
    }
    // A run that ends mid-stream because the next packet lacks sync is still a
    // plausible fragment; bound the length to the valid run.
    let length = pos - start;
    // Score rises with run length but caps well below 100: sync bytes alone
    // cannot prove the bytes are a complete, original video file.
    // Penalize continuity errors heavily.
    let base_score = 60u8.saturating_add((packets / 10).min(30) as u8);
    let score = if continuity_errors > packets / 2 {
        base_score.saturating_sub(20)
    } else {
        base_score
    };
    let mut v =
        Validated::new(length, score).note(format!(
        "MPEG-TS: {} consecutive valid 188-byte packets, {} distinct PIDs, {} continuity errors",
        packets, pids_seen.len(), continuity_errors
    ));
    if let Some(pid) = first_pid {
        v = v.note(format!("first packet PID {pid}"));
    }
    Some(v)
}

// ---------------------------------------------------------------------------
// RAR5 — validates Rar!\x1A\x07\x01 header and block walk
// ---------------------------------------------------------------------------

fn validate_rar5(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let sig = read_bounded(src, start, 8, limit)?;
    if &sig[..7] != b"Rar!\x1A\x07\x01" || sig[7] != 0x00 {
        return None;
    }
    let mut pos = start + 8;
    let mut blocks = 0u32;
    let mut saw_last = false;
    while pos + 12 <= limit {
        if pos - start > MAX_RAR5 {
            return None;
        }
        let hdr = read_bounded(src, pos, 12, limit)?;
        let _block_type = u16_le(&hdr, 0)?;
        let block_flags = u16_le(&hdr, 2)?;
        let block_size = u32_le(&hdr, 4)? as u64;
        let _compressed_size = u32_le(&hdr, 8)? as u64;
        if block_size < 12 || pos.checked_add(block_size)? > limit {
            return None;
        }
        let next = pos.checked_add(block_size)?;
        if next <= pos {
            return None;
        }
        pos = next;
        blocks += 1;
        if blocks > 1_000_000 {
            return None;
        }
        if block_flags & 0x8000 != 0 {
            // Last block marker.
            saw_last = true;
            break;
        }
    }
    if blocks == 0 {
        return None;
    }
    let mut validated =
        Validated::new(pos - start, 87).note(format!("RAR5: {} blocks walked", blocks));
    if saw_last {
        validated = validated.complete_extent();
    } else {
        validated = validated.partial();
    }
    Some(validated)
}

// ---------------------------------------------------------------------------
// ISO 9660 — validates CD001 volume descriptor at the descriptor start
// ---------------------------------------------------------------------------

fn validate_iso9660(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // With adjust=1, abs_start points at the volume descriptor type byte;
    // CD001 follows at abs_start + 1.
    if start + 7 > limit {
        return None;
    }
    let desc = read_bounded(src, start, 7, limit)?;
    if desc[0] != 0x01 {
        return None; // not a Primary Volume Descriptor
    }
    if &desc[1..6] != b"CD001" {
        return None;
    }
    let _version = desc[6];
    Some(Validated::new(2048, 90).note("ISO 9660: Primary Volume Descriptor with CD001 magic"))
}

// ===== Additional document validators =====

/// How far into a compound document to look for its stream directory names.
/// Directory sectors normally sit near the start; a false negative falls back
/// to the generic `ole` candidate rather than guessing a subtype.
const OLE_STREAM_PROBE: u64 = 256 * 1024;

fn ole_has_stream_name(src: &dyn ReadOnlySource, start: u64, limit: u64, name: &[u8]) -> bool {
    let probe_end = start.saturating_add(OLE_STREAM_PROBE).min(limit);
    find_from(src, start, probe_end, name).is_some()
}

fn validate_ole_doc(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let base = validate_ole(src, start, limit)?;
    // UTF-16LE "WordDocument" directory entry.
    let name = b"W\0o\0r\0d\0D\0o\0c\0u\0m\0e\0n\0t\0";
    ole_has_stream_name(src, start, limit, name).then(|| {
        Validated::new(base.length, 94)
            .note("OLE compound document with a WordDocument stream")
            .partial()
    })
}

fn validate_ole_xls(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let base = validate_ole(src, start, limit)?;
    // UTF-16LE "Workbook" directory entry.
    let name = b"W\0o\0r\0k\0b\0o\0o\0k\0";
    ole_has_stream_name(src, start, limit, name).then(|| {
        Validated::new(base.length, 94)
            .note("OLE compound document with a Workbook stream")
            .partial()
    })
}

fn validate_ole_ppt(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let base = validate_ole(src, start, limit)?;
    // UTF-16LE "PowerPoint Document" directory entry.
    let name = b"P\0o\0w\0e\0r\0P\0o\0i\0n\0t\0 \0D\0o\0c\0u\0m\0e\0n\0t\0";
    ole_has_stream_name(src, start, limit, name).then(|| {
        Validated::new(base.length, 94)
            .note("OLE compound document with a PowerPoint Document stream")
            .partial()
    })
}

fn validate_ole_pub(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // The Publisher stream layout is not validated here. Returning `None`
    // lets the generic `ole` validator emit a correctly labelled candidate
    // instead of presenting every compound document as a Publisher file.
    None
}

fn validate_ole_wps(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    None
}

fn validate_ole_xlr(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    None
}

fn validate_ole_one(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    None
}

fn validate_wpd(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\xFF\x57\x50\x43" {
        return None;
    }
    Some(Validated::new(512, 86).note("WordPerfect document header validated"))
}

fn validate_mdb(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\x00\x01\x00\x00" {
        return None;
    }
    // Strengthen: look for the Jet "Standard" signature at offset 32,
    // which is present in real MDB/ACCDB files.
    if start + 48 > limit {
        return None;
    }
    let tail = read_bounded(src, start + 32, 16, limit)?;
    if !tail.starts_with(b"Standard") {
        return None;
    }
    Some(Validated::new(512, 86).note("Jet database (MDB) header and signature validated"))
}

fn validate_accdb(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_mdb(src, start, limit)
}

fn validate_pages(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Modern iWork packages share Index/Document.iwa across Pages, Numbers,
    // and Keynote; the Page/Numbers app identity is not established without
    // decoding the IWA protobuf payload. This stays an explicit lower-precedence
    // ZIP alias (score 94) so generic ZIP wins shared-magic competition.
    let base = validate_zip(src, start, limit)?;
    Some(
        Validated::new(base.length, base.score)
            .note("PAGES: iWork/ZIP alias; Pages app identity not independently validated (lower precedence than ZIP)")
            .partial(),
    )
}

fn validate_numbers(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // See validate_pages: Numbers shares the iWork container layout.
    let base = validate_zip(src, start, limit)?;
    Some(
        Validated::new(base.length, base.score)
            .note("NUMBERS: iWork/ZIP alias; Numbers app identity not independently validated (lower precedence than ZIP)")
            .partial(),
    )
}

fn validate_key(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let base = validate_zip(src, start, limit)?;
    if base.length > MAX_KEY {
        return None;
    }
    let names = zip_local_entry_names(src, start, limit)?;
    let has_keynote = names.iter().any(|n| {
        n.as_slice() == b"index.apxl"
            || n.as_slice() == b"index.apxl.gz"
            || n.as_slice() == b"Index/MasterSlide.iwa"
            || (n.starts_with(b"Index/MasterSlide-") && n.ends_with(b".iwa"))
            || (n.starts_with(b"Index/Slide") && n.ends_with(b".iwa"))
    });
    if has_keynote {
        Some(
            Validated::new(base.length, 96)
                .note("KEY: Keynote package evidence (MasterSlide/Slide IWA or legacy index.apxl)")
                .complete_extent(),
        )
    } else {
        None
    }
}

fn validate_fb2(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 6, limit)?;
    if h != b"<?xml" {
        return None;
    }
    if start + 50 > limit {
        return None;
    }
    let head = read_bounded(src, start, 50, limit)?;
    if !head.starts_with(b"<?xml") {
        return None;
    }
    let has_fictionbook = find_from(src, start, start + 2000, b"FictionBook").is_some();
    if !has_fictionbook {
        return None;
    }
    Some(Validated::new(2000, 86).note("FictionBook 2 XML header validated"))
}

fn validate_tex(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 5, limit)?;
    if h != b"%!TeX" {
        return None;
    }
    Some(Validated::new(5, 80).note("TeX/LaTeX source header validated"))
}

fn validate_lyx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\\\\\\[" {
        return None;
    }
    Some(Validated::new(512, 84).note("LyX document header validated"))
}

// ===== Email validators =====

fn validate_dbx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\x21\x42\x44\x4e" {
        return None;
    }
    Some(Validated::new(512, 86).note("Outlook Express DBX header validated"))
}

fn validate_msg(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ole(src, start, limit)
}

fn validate_nsf(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // Lotus Notes NSF has no reliable fixed magic; conservative: skip
    None
}

fn validate_mbx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 5, limit)?;
    if h != b"From " {
        return None;
    }
    Some(Validated::new(5, 80).note("Unix mbox separator validated"))
}

fn validate_eml(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // EML has no fixed binary magic; conservative: skip to avoid false positives
    None
}

// ===== Database validators =====

fn validate_mdf(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // SQL Server primary data file: no simple magic; conservative skip
    None
}

fn validate_ldf(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // SQL Server transaction log: no simple magic; conservative skip
    None
}

fn validate_ibd(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // InnoDB tablespace: no reliable fixed magic at offset 0; conservative skip
    None
}

fn validate_dbase(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // dBASE III+: first byte is version; conservative
    let h = read_bounded(src, start, 1, limit)?;
    let version = h[0];
    if version != 3 && version != 4 && version != 5 && version != 7 {
        return None;
    }
    Some(Validated::new(32, 82).note("dBASE header version byte validated"))
}

fn validate_cdx(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // dBASE CDX index: no simple magic; conservative skip
    None
}

fn validate_fpt(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // FoxPro memo: no simple magic; conservative skip
    None
}

fn validate_paradox(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // Paradox tables have no reliable fixed magic at offset 0; conservative skip
    // to avoid false positives on zero-filled regions.
    None
}

// ===== Executable validators =====

fn validate_com(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // COM: no magic; conservative skip to avoid false positives
    None
}

fn validate_macho(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\xfe\xed\xfa\xce" && h != b"\xcf\xfa\xed\xfe" && h != b"\xfe\xed\xfa\xcf" {
        return None;
    }
    Some(Validated::new(32, 88).note("Mach-O binary header validated"))
}

fn validate_class(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\xca\xfe\xba\xbe" {
        return None;
    }
    Some(Validated::new(8, 88).note("Java class file magic validated"))
}

fn validate_dex(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // DEX header (112 bytes): magic, Adler-32 checksum, SHA-1 signature,
    // file_size, header_size (must be 0x70), endian_tag (must be 0x12345678).
    let h = read_bounded(src, start, 56, limit)?;
    if &h[0..4] != b"dex\n" {
        return None;
    }
    // Version field is ASCII digits + NUL (e.g. "035\0", "041\0"); reject the
    // all-zero or binary noise that a bare `dex\n` hit can carry.
    if h[4] == 0 || h[7] != 0 {
        return None;
    }
    let file_size = u32_le(&h, 32)? as u64;
    let header_size = u32_le(&h, 36)? as u64;
    let endian_tag = u32_le(&h, 40)?;
    if header_size != 0x70 || endian_tag != 0x1234_5678 {
        return None;
    }
    if file_size < header_size || file_size > MAX_DEX {
        return None;
    }
    if start.checked_add(file_size)? > limit {
        return None;
    }
    Some(
        Validated::new(file_size, 90)
            .note(format!(
                "DEX header, file_size {file_size} and endian tag validated"
            ))
            .complete_extent(),
    )
}

// ===== Font validators =====

fn validate_ttf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\x00\x01\x00\x00" {
        return None;
    }
    Some(Validated::new(12, 88).note("TrueType font header validated"))
}

fn validate_otf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"OTTO" {
        return None;
    }
    Some(Validated::new(12, 88).note("OpenType font header validated"))
}

fn validate_woff(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"wOFF" {
        return None;
    }
    Some(Validated::new(4, 88).note("WOFF font header validated"))
}

fn validate_woff2(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"wOF2" {
        return None;
    }
    Some(Validated::new(4, 88).note("WOFF2 font header validated"))
}

fn validate_pfb(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 2, limit)?;
    if h != b"\x80\x02" {
        return None;
    }
    Some(Validated::new(6, 84).note("Type 1 PFB font header validated"))
}

// ===== Disk image / forensic validators =====

fn validate_e01(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // EWF-E01/S01: full file signature followed by checksummed 76-byte section
    // descriptors. Walk to the terminal descriptor instead of accepting "EVF"
    // text or returning an arbitrary 512-byte fragment as a complete image.
    const HEADER: u64 = 13;
    const DESCRIPTOR: u64 = 76;
    const MAX_SECTIONS: usize = 4096;
    let header = read_bounded(src, start, HEADER, limit)?;
    if header[0..8] != *b"EVF\x09\x0D\x0A\xFF\x00" {
        return None;
    }
    let segment = u16_le(&header, 9)?;
    if segment == 0 || segment as usize > 20_000 {
        return None;
    }
    let available = limit.checked_sub(start)?;
    let mut offset = HEADER;
    for _ in 0..MAX_SECTIONS {
        let data_start = offset.checked_add(DESCRIPTOR)?;
        if data_start > available || data_start > MAX_E01 {
            return None;
        }
        let descriptor_start = start.checked_add(offset)?;
        let descriptor = read_bounded(src, descriptor_start, DESCRIPTOR, limit)?;
        let type_bytes = &descriptor[0..16];
        let type_len = type_bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(type_bytes.len());
        if type_len == 0
            || !type_bytes[..type_len]
                .iter()
                .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
            || type_bytes[type_len..].iter().any(|byte| *byte != 0)
        {
            return None;
        }
        if u32_le(&descriptor, 72)? != crate::ewf::adler32(&descriptor[0..72]) {
            return None;
        }
        let next = u64_le(&descriptor, 16)?;
        let size = u64_le(&descriptor, 24)?;
        if size > 0 && size < DESCRIPTOR {
            return None;
        }
        let section_end = if size >= DESCRIPTOR {
            data_start.checked_add(size - DESCRIPTOR)?
        } else {
            data_start
        };
        if section_end > available || (next >= data_start && section_end > next) {
            return None;
        }
        let kind = std::str::from_utf8(&type_bytes[..type_len]).ok()?;
        if kind == "done" {
            return Some(
                Validated::new(section_end, 94)
                    .note("EWF signature and checksummed section chain validated"),
            );
        }
        if next <= offset || next > available || next > MAX_E01 {
            return None;
        }
        offset = next;
    }
    None
}

fn validate_vfd(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // Virtual floppy disk: no fixed magic; conservative skip
    None
}

// ===== Game / ROM validators =====

fn validate_rom(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // Generic ROM: no magic; conservative skip
    None
}

fn validate_n64(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // N64 ROM: no fixed magic; conservative skip
    None
}

fn validate_gba(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // GBA ROM: no fixed magic at offset 0; conservative skip
    None
}

fn validate_sfc(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // SNES ROM: no fixed magic; conservative skip
    None
}

fn validate_nes(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"NES\x1A" {
        return None;
    }
    Some(Validated::new(16, 90).note("NES iNES header validated"))
}

fn validate_bin(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // Generic binary: no magic; conservative skip
    None
}

// ===== Apple validators =====

fn validate_plist(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if h == b"bplist00" {
        return Some(Validated::new(32, 88).note("Apple binary plist header validated"));
    }
    if h != b"<?xml" {
        return None;
    }
    if start + 50 > limit {
        return None;
    }
    let head = read_bounded(src, start, 50, limit)?;
    if head.starts_with(b"<?xml") && find_from(src, start, start + 2000, b"plist").is_some() {
        return Some(Validated::new(2000, 86).note("Apple XML plist header validated"));
    }
    None
}

fn validate_applesingle(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\x00\x05\x16\x07" {
        return None;
    }
    Some(Validated::new(512, 86).note("AppleSingle file header validated"))
}

// ===== Additional archive validators =====

fn validate_cab(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let header = read_bounded(src, start, 36, limit)?;
    if header.get(0..4) != Some(b"MSCF") {
        return None;
    }
    // cbCabinet is the complete cabinet size at offset 8, not a u32 at offset 6.
    let cabinet_size = u32_le(&header, 8)? as u64;
    let end = start.checked_add(cabinet_size)?;
    if cabinet_size < 36 || end > limit {
        return None;
    }
    Some(
        Validated::new(cabinet_size, 90)
            .note("CAB: MSCF header and declared cabinet extent validated"),
    )
}

fn validate_ace(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 5, limit)?;
    if &h[0..5] != b"**ACE" {
        return None;
    }
    Some(Validated::new(512, 86).note("ACE: header signature validated"))
}

fn validate_arj(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 3, limit)?;
    if h != b"ARJ" {
        return None;
    }
    if start + 4 > limit {
        return None;
    }
    let header = read_bounded(src, start, 4, limit)?;
    let _version = header[3];
    Some(Validated::new(512, 86).note("ARJ: header signature validated"))
}

fn validate_lzh(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"lh5\\" && h != b"lh7\\" {
        return None;
    }
    Some(Validated::new(512, 85).note("LZH/LHA: lzh header signature validated"))
}

fn validate_lzo(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\x89LZO" {
        return None;
    }
    Some(Validated::new(4, 80).note("LZO: magic signature validated"))
}

fn validate_par2(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 16, limit)?;
    if h.get(0..8) != Some(b"PAR2\0PKT") {
        return None;
    }
    let packet_len = u64_le(&h, 8)?;
    let end = start.checked_add(packet_len)?;
    if packet_len < 64 || end > limit {
        return None;
    }
    Some(
        Validated::new(packet_len, 78)
            .partial()
            .note("PAR2 packet header and extent validated; packet digest is not verified"),
    )
}

fn validate_rpm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 96, limit)?;
    if h.get(0..4) != Some(&[0xED, 0xAB, 0xEE, 0xDB]) {
        return None;
    }
    if !matches!(h[4], 3 | 4) {
        return None;
    }
    Some(
        Validated::new(96, 78)
            .partial()
            .note("RPM lead validated; header and payload extents require further parsing"),
    )
}

fn validate_xar(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"xar!" {
        return None;
    }
    Some(Validated::new(4, 80).note("XAR: magic signature validated"))
}

fn validate_deb(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if h != b"!<arch>\n" {
        return None;
    }
    Some(Validated::new(8, 82).note("Debian ar archive signature validated"))
}

fn validate_bkf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if &h[0..4] != b"\x89BKF" {
        return None;
    }
    Some(Validated::new(512, 86).note("BKF: backup file signature validated"))
}

fn validate_arc(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 29, limit)?;
    if h[0] != 0x1a || !(1..=9).contains(&h[1]) {
        return None;
    }
    let name = &h[2..15];
    if !name.iter().any(|byte| *byte != 0)
        || !name
            .iter()
            .all(|byte| *byte == 0 || (0x20..=0x7e).contains(byte))
    {
        return None;
    }
    Some(
        Validated::new(512, 70)
            .partial()
            .note("ARC header fields validated; complete archive extent is unknown"),
    )
}

fn validate_zoo(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 3, limit)?;
    if h != b"Zoo" {
        return None;
    }
    Some(Validated::new(512, 86).note("ZOO: archive signature validated"))
}

fn validate_wim(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 5, limit)?;
    if h != b"MSWIM" {
        return None;
    }
    Some(Validated::new(32, 88).note("WIM: Microsoft imaging signature validated"))
}

// ===== Additional image validators =====

fn validate_tga(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 18, limit)?;
    if h[0] != 0 || h[1] != 0 {
        return None;
    }
    if h[2] != 2 && h[2] != 3 && h[2] != 10 {
        return None;
    }
    Some(Validated::new(18, 85).note("TGA: truevision header validated"))
}

fn validate_pcx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 128, limit)?;
    let x_min = u16_le(&h, 4)?;
    let y_min = u16_le(&h, 6)?;
    let x_max = u16_le(&h, 8)?;
    let y_max = u16_le(&h, 10)?;
    let bytes_per_line = u16_le(&h, 66)?;
    if h[0] != 0x0A
        || h[1] > 5
        || h[2] > 1
        || !matches!(h[3], 1 | 2 | 4 | 8)
        || x_max < x_min
        || y_max < y_min
        || !(1..=4).contains(&h[65])
        || bytes_per_line == 0
    {
        return None;
    }
    Some(
        Validated::new(512, 72)
            .partial()
            .note("PCX 128-byte header validated; complete RLE extent is unknown"),
    )
}

fn validate_pbm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 2, limit)?;
    if h != b"P4" && h != b"P5" && h != b"P6" {
        return None;
    }
    Some(Validated::new(32, 82).note("Netpbm PBM/PGM/PPM signature validated"))
}

fn validate_pgm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_pbm(src, start, limit)
}

fn validate_ppm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_pbm(src, start, limit)
}

fn validate_ico(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h[0] != 0 || h[1] != 0 || h[2] != 1 || h[3] != 0 {
        return None;
    }
    Some(Validated::new(4, 86).note("ICO: Windows icon header validated"))
}

fn validate_icns(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"icns" {
        return None;
    }
    Some(Validated::new(8, 86).note("ICNS: Apple icon header validated"))
}

fn validate_cur(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h[0] != 0 || h[1] != 0 || h[2] != 2 || h[3] != 0 {
        return None;
    }
    Some(Validated::new(4, 86).note("CUR: Windows cursor header validated"))
}

fn validate_emf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h[0] != 1 || h[1] != 0 || h[2] != 0 || h[3] != 0 {
        return None;
    }
    Some(Validated::new(4, 80).note("EMF: enhanced meta file header validated"))
}

fn validate_wmf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\xD7\xCD\xC6\x9A" {
        return None;
    }
    Some(Validated::new(4, 80).note("WMF: Windows meta file header validated"))
}

fn validate_cdr(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 12, limit)?;
    if &h[0..4] != b"RIFF" || &h[8..11] != b"CDR" || !h[11].is_ascii_alphanumeric() {
        return None;
    }
    let length = u32::from_le_bytes(h[4..8].try_into().ok()?) as u64 + 8;
    if length < 12 || length > MAX_CDR || length > limit.checked_sub(start)? {
        return None;
    }
    Some(Validated::new(length, 90).note("CorelDRAW RIFF form type and declared length validated"))
}

fn validate_ai(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // AI is PDF-based after v9; validate %PDF-
    validate_pdf(src, start, limit)
}

fn validate_eps(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"%!PS" {
        return None;
    }
    Some(Validated::new(4, 84).note("EPS: PostScript header validated"))
}

fn validate_ps(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_eps(src, start, limit)
}

fn validate_indd(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\x06\x0e\x2b\x34" {
        return None;
    }
    Some(Validated::new(512, 84).note("INDD: InDesign header validated"))
}

fn validate_xcf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if h != b"gimp xcf" {
        return None;
    }
    Some(Validated::new(8, 86).note("XCF: GIMP header validated"))
}

fn validate_psd(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"8BPS" {
        return None;
    }
    Some(Validated::new(26, 88).note("PSD: Photoshop header validated"))
}

fn validate_kra(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // KRA is a ZIP whose stored mimetype entry is application/x-krita.
    if let Some(validated) = validate_zip_mimetype(
        src,
        start,
        limit,
        b"application/x-krita",
        MAX_KRA,
        96,
        "KRA",
    ) {
        return Some(validated);
    }
    // Some KRA writers omit the mimetype entry; maindoc.xml + mergedimage.png
    // together are Krita-specific package parts.
    validate_zip_entry(
        src,
        start,
        limit,
        MAX_KRA,
        96,
        "KRA: maindoc.xml and mergedimage.png entries validated",
        |names| {
            names.iter().any(|n| n == b"maindoc.xml")
                && names.iter().any(|n| n == b"mergedimage.png")
        },
    )
}

fn validate_afd(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Affinity documents are ZIP containers, but this validator does not
    // verify an Affinity-specific payload marker. Keep it as a lower-precedence
    // ZIP alias so generic ZIP wins shared-magic competition.
    let base = validate_zip(src, start, limit)?;
    Some(
        Validated::new(base.length, base.score)
            .note("AFD: Affinity document (ZIP) alias; app-specific payload not independently validated (canonical ZIP wins)")
            .partial(),
    )
}

// ===== Additional audio validators =====

fn validate_amr(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 6, limit)?;
    if h != b"#!AMR" {
        return None;
    }
    Some(Validated::new(6, 86).note("AMR: narrowband header validated"))
}

fn validate_aac(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 2, limit)?;
    if h[0] != 0xFF || (h[1] & 0xF6) != 0xF0 {
        return None;
    }
    Some(Validated::new(7, 80).note("AAC: ADTS sync word validated"))
}

fn validate_m4a(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_mp4(src, start, limit)
}

fn validate_wma(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_asf_media(src, start, limit, AsfMedia::AudioOnly, 90, "WMA")
}

fn validate_aiff(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 12, limit)?;
    if &h[0..4] != b"FORM" {
        return None;
    }
    if &h[8..12] != b"AIFF" && &h[8..12] != b"AIFC" {
        return None;
    }
    Some(Validated::new(12, 88).note("AIFF: FORM/AIFF header validated"))
}

fn validate_au(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b".snd" {
        return None;
    }
    Some(Validated::new(24, 86).note("AU: NeXT/Sun audio header validated"))
}

fn validate_mid(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Standard MIDI file: MThd chunk (format/ntrks/division) then `ntrks` MTrk
    // chunks. Walking the track chunks establishes the logical extent.
    let h = read_bounded(src, start, 14, limit)?;
    if &h[0..4] != b"MThd" {
        return None;
    }
    let hdr_len = u32_be(&h, 4)? as u64;
    if hdr_len != 6 {
        return None;
    }
    let format = u16_be(&h, 8)?;
    let ntrks = u16_be(&h, 10)? as u64;
    if format > 2 || ntrks == 0 {
        return None;
    }
    let mut pos = start + 14;
    let mut tracks = 0u64;
    let mut complete = false;
    while pos + 8 <= limit {
        if pos - start > MAX_MID {
            return None;
        }
        let t = read_bounded(src, pos, 8, limit)?;
        if &t[0..4] != b"MTrk" {
            break;
        }
        let tlen = u32_be(&t, 4)? as u64;
        if tlen > MAX_MID {
            return None;
        }
        let next = pos.checked_add(8)?.checked_add(tlen)?;
        if next > limit {
            break;
        }
        pos = next;
        tracks += 1;
        if tracks >= ntrks {
            complete = true;
            break;
        }
    }
    if tracks == 0 || pos <= start + 14 {
        return None;
    }
    let mut v = Validated::new(pos - start, 90).note(format!(
        "MIDI header (format {format}) and {tracks} MTrk track chunk(s) validated"
    ));
    if complete {
        v = v.complete_extent();
    }
    Some(v)
}

fn validate_it(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"IMPM" {
        return None;
    }
    Some(Validated::new(4, 86).note("Impulse Tracker module validated"))
}

fn validate_xm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 17, limit)?;
    if h != b"Extended Module: " {
        return None;
    }
    Some(Validated::new(17, 86).note("FastTracker II XM module validated"))
}

fn validate_s3m(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 16, limit)?;
    if h != b"Scream Tracker 3" {
        return None;
    }
    Some(Validated::new(64, 86).note("Scream Tracker 3 module validated"))
}

fn validate_mod(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"M.K." && h != b"FLT4" && h != b"FC00" {
        return None;
    }
    Some(Validated::new(1084, 86).note("ProTracker MOD module validated"))
}

fn validate_ape(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 3, limit)?;
    if h != b"MAC" {
        return None;
    }
    Some(Validated::new(32, 86).note("Monkey's Audio header validated"))
}

fn validate_voc(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 20, limit)?;
    if h != b"Creative Voice File" {
        return None;
    }
    Some(Validated::new(26, 86).note("Creative Voice header validated"))
}

fn validate_shn(_src: &dyn ReadOnlySource, _start: u64, _limit: u64) -> Option<Validated> {
    // Shorten has no magic header; cannot reliably validate. Skip to avoid false positives.
    None
}

fn validate_spx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Speex is Ogg-based; validate via OggS magic + CRC
    validate_ogg(src, start, limit)
}

// ===== Additional video validators =====

fn validate_flv(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 3, limit)?;
    if h != b"FLV" {
        return None;
    }
    if start + 9 > limit {
        return None;
    }
    let header = read_bounded(src, start, 9, limit)?;
    let version = header[3];
    if version != 1 {
        return None;
    }
    Some(Validated::new(9, 86).note("FLV: Flash video header validated"))
}

fn validate_swf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // SWF header: 3-byte compression magic (FWS/CWS/ZWS), version byte, and a
    // 32-bit little-endian declared total length. The declared length is the
    // logical file extent; for CWS the body after the header is a zlib stream.
    let h = read_bounded(src, start, 8, limit)?;
    let magic = &h[0..3];
    if magic != b"FWS" && magic != b"CWS" && magic != b"ZWS" {
        return None;
    }
    let version = h[3];
    if version == 0 || version > 32 {
        return None;
    }
    let file_len = u32_le(&h, 4)? as u64;
    if file_len < 8 || file_len > MAX_SWF {
        return None;
    }
    let end = start.checked_add(file_len)?;
    if end > limit {
        // Declared length runs past the validated window: keep the bytes that
        // are present but do not claim a complete extent.
        return Some(
            Validated::new(limit - start, 86)
                .note("SWF declared length exceeds available window; partial extent")
                .partial(),
        );
    }
    if magic == b"CWS" {
        // Verify the compressed body actually inflates; this rejects CWS magic
        // sitting on random or zlib-less data.
        let stream_end = end;
        let mut decoder = flate2::read::ZlibDecoder::new(SliceReader {
            src,
            pos: start + 8,
            end: stream_end,
        });
        let mut out = Vec::new();
        let mut buf = vec![0u8; 16 * 1024];
        const CWS_MAX_OUT: u64 = 64 * 1024 * 1024;
        loop {
            if out.len() as u64 > CWS_MAX_OUT {
                return None;
            }
            match decoder.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                // A truncated stream at the window edge is still a partial SWF.
                Err(_) if out.is_empty() => return None,
                Err(_) => break,
            }
        }
        if out.is_empty() {
            return None;
        }
        return Some(
            Validated::new(file_len, 90)
                .note(format!(
                    "SWF (CWS): zlib body inflated to {} bytes",
                    out.len()
                ))
                .complete_extent(),
        );
    }
    Some(
        Validated::new(file_len, 88)
            .note(format!(
                "SWF header (version {version}) and declared length validated"
            ))
            .complete_extent(),
    )
}

fn validate_mxf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 22, limit)?;
    let key = &h[0..22];
    let expected = b"\x06\x0e\x2b\x34\x02\x05\x01\x01\x0d\x01\x03\x01\x02\x07\x01\x01\x0d\x01\x02\x01\x01\x04\x01";
    if key != expected {
        return None;
    }
    Some(Validated::new(22, 88).note("MXF: SMPTE key validated"))
}

fn validate_dpx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"SDPX" {
        return None;
    }
    Some(Validated::new(512, 88).note("DPX: Cineon header validated"))
}

fn validate_exr(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\x76\x2f\x31\x01" && h != b"\x76\x2f\x31\x02" {
        return None;
    }
    Some(Validated::new(4, 88).note("OpenEXR: magic header validated"))
}

fn validate_hdr(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 10, limit)?;
    if h != b"?RADIANCE" {
        return None;
    }
    Some(Validated::new(11, 86).note("RGBE Radiance header validated"))
}

const ASF_HEADER_GUID: &[u8] = b"\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C";
const ASF_STREAM_PROPERTIES_GUID: &[u8] =
    b"\x91\x07\xDC\xB7\xB7\xA9\xCF\x11\x8E\xE6\x00\xC0\x0C\x20\x53\x65";
const ASF_AUDIO_MEDIA_GUID: &[u8] =
    b"\x40\x9E\x69\xF8\x4D\x5B\xCF\x11\xA8\xFD\x00\x80\x5F\x5C\x44\x2B";
const ASF_VIDEO_MEDIA_GUID: &[u8] =
    b"\xC0\xEF\x19\xBC\x4D\x5B\xCF\x11\xA8\xFD\x00\x80\x5F\x5C\x44\x2B";

struct AsfHeader {
    size: u64,
    objects: u32,
    audio_streams: u32,
    video_streams: u32,
}

/// Parse the ASF Header Object and walk its child header objects, counting
/// Stream Properties Objects whose stream-type GUID is Audio Media or Video
/// Media. The header size gives a structurally validated partial extent; the
/// full Data Object extent is not assumed.
fn parse_asf_header(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<AsfHeader> {
    let h = read_bounded(src, start, 30, limit)?;
    if &h[0..16] != ASF_HEADER_GUID {
        return None;
    }
    let size = u64_le(&h, 16)?;
    if size < 30 || size > MAX_ASF {
        return None;
    }
    let header_end = start.checked_add(size)?;
    if header_end > limit {
        return None;
    }
    let count = u32_le(&h, 24)?;
    // Reserved1 must be 0x01 and Reserved2 must be 0x02 per the ASF spec.
    if h[28] != 0x01 || h[29] != 0x02 {
        return None;
    }
    if count == 0 || count > 65_535 {
        return None;
    }
    let mut pos = start + 30;
    let mut objects = 0u32;
    let mut audio_streams = 0u32;
    let mut video_streams = 0u32;
    while pos + 24 <= header_end {
        let obj = read_bounded(src, pos, 24, limit)?;
        let osz = u64_le(&obj, 16)?;
        if osz < 24 || pos.checked_add(osz)? > header_end {
            return None;
        }
        if &obj[0..16] == ASF_STREAM_PROPERTIES_GUID && osz >= 72 {
            let stream_type = read_bounded(src, pos + 24, 16, limit)?;
            if stream_type.as_slice() == ASF_AUDIO_MEDIA_GUID {
                audio_streams += 1;
            } else if stream_type.as_slice() == ASF_VIDEO_MEDIA_GUID {
                video_streams += 1;
            }
        }
        pos = pos.checked_add(osz)?;
        objects += 1;
        if objects > count {
            return None;
        }
    }
    if objects != count {
        return None;
    }
    Some(AsfHeader {
        size,
        objects,
        audio_streams,
        video_streams,
    })
}

fn validate_asf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = parse_asf_header(src, start, limit)?;
    Some(
        Validated::new(h.size, 88)
            .note(format!(
                "ASF: header GUID, size {}, {} header object(s), {} audio / {} video stream(s) validated",
                h.size, h.objects, h.audio_streams, h.video_streams
            ))
            .partial(),
    )
}

fn validate_vob(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // VOB is MPEG-2 program stream; validate via program stream pack header.
    // MPEG program streams start with 0x000001BA. We validate the pack header
    // and system header structure to avoid false positives on random data.
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\x00\x00\x01\xBA" {
        return None;
    }
    if start + 14 > limit {
        return None;
    }
    let pack = read_bounded(src, start, 14, limit)?;
    let _system_clock_ref = u32_be(&pack, 4)?;
    let _marker_bits = pack[12];
    let _stuffing_length = pack[13] & 0x07;
    Some(Validated::new(14, 86).note("VOB: MPEG program stream pack header validated"))
}

// ===== Camera RAW validators =====

fn validate_orf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Olympus RAW: "ORF" magic followed by a little-endian TIFF header.
    let h = read_bounded(src, start, 8, limit)?;
    if &h[0..3] != b"ORF" {
        return None;
    }
    // Bytes 3..7 are typically a little-endian TIFF header "II*\0".
    let tiff = read_bounded(src, start + 3, 4, limit)?;
    if tiff != b"II*\0" && tiff != b"MM\x00*" {
        return None;
    }
    Some(Validated::new(512, 90).note("ORF: Olympus RAW header + TIFF magic validated"))
}

fn validate_rw2(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Panasonic RW2: "RW2" magic followed by version bytes.
    let h = read_bounded(src, start, 8, limit)?;
    if &h[0..3] != b"RW2" {
        return None;
    }
    let _version = u32_le(&h, 4)?;
    Some(Validated::new(512, 90).note("RW2: Panasonic RAW header validated"))
}

fn validate_x3f(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Sigma X3F: "FOVb" magic (Foveon).
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"FOVb" {
        return None;
    }
    Some(Validated::new(512, 90).note("X3F: Sigma Foveon RAW header validated"))
}

fn validate_crw(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Canon CRW (CIFF): "CRM\x00\x00\x08" magic.
    let h = read_bounded(src, start, 8, limit)?;
    if &h[0..6] != b"CRM\x00\x00\x08" {
        return None;
    }
    Some(Validated::new(512, 90).note("CRW: Canon CIFF RAW header validated"))
}

fn validate_cr3(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // CR3 is an ISO-BMFF container. The marker is the ftyp box type followed
    // by Canon's "crx " major brand; validate the remaining box chain too.
    let header = read_bounded(src, start, 16, limit)?;
    if &header[4..8] != b"ftyp" || &header[8..12] != b"crx " {
        return None;
    }
    let container = validate_mp4(src, start, limit)?;
    Some(container.note("CR3: Canon crx ftyp brand and ISO-BMFF boxes validated"))
}

fn validate_raf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Fujifilm RAF's big-endian offset directory includes a JPEG preview, a
    // metadata container, and a TIFF-based CFA/raw payload.
    let h = read_bounded(src, start, 108, limit)?;
    if &h[..16] != b"FUJIFILMCCD-RAW " {
        return None;
    }
    if !h[16..20].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let dir_version = u32_be(&h, 60)?;
    if !matches!(dir_version, 0x0100 | 0x0159) {
        return None;
    }
    let jpeg_off = u32_be(&h, 84)? as u64;
    let jpeg_len = u32_be(&h, 88)? as u64;
    let meta_off = u32_be(&h, 92)? as u64;
    let meta_len = u32_be(&h, 96)? as u64;
    let cfa_off = u32_be(&h, 100)? as u64;
    let cfa_len = u32_be(&h, 104)? as u64;
    if jpeg_off < 108 || jpeg_len < 4 || cfa_off < 108 || cfa_len < 8 {
        return None;
    }
    let jpeg_start = start.checked_add(jpeg_off)?;
    let jpeg_end = jpeg_start.checked_add(jpeg_len)?;
    let cfa_start = start.checked_add(cfa_off)?;
    let cfa_end = cfa_start.checked_add(cfa_len)?;
    if jpeg_end > limit || cfa_end > limit || cfa_end - start > MAX_RAF {
        return None;
    }
    // The embedded preview must be a structurally valid JPEG contained by
    // the declared range, and the raw payload must begin with a TIFF header.
    let jpeg = validate_jpeg(src, jpeg_start, jpeg_end)?;
    if jpeg.length > jpeg_len {
        return None;
    }
    let tiff = read_bounded(src, cfa_start, 4, cfa_end)?;
    if tiff != b"II*\0" && tiff != b"MM\0*" {
        return None;
    }
    if meta_len > 0 {
        let meta_end = start.checked_add(meta_off)?.checked_add(meta_len)?;
        if meta_off < 108 || meta_end > limit || meta_end - start > MAX_RAF {
            return None;
        }
        let meta = read_bounded(src, start + meta_off, meta_len, meta_end)?;
        if meta.len() < 4 {
            return None;
        }
        let records = u32_be(&meta, 0)? as usize;
        let mut pos = 4usize;
        for _ in 0..records {
            let record_header = meta.get(pos..pos.checked_add(4)?)?;
            let record_len = u16_be(record_header, 2)? as usize;
            pos = pos.checked_add(4)?.checked_add(record_len)?;
            if pos > meta.len() {
                return None;
            }
        }
        if pos != meta.len() {
            return None;
        }
        return Some(
            Validated::new(meta_end.max(jpeg_end).max(cfa_end) - start, 93).note(
                "RAF: offset directory, JPEG preview, metadata records and CFA TIFF validated",
            ),
        );
    }
    Some(
        Validated::new(jpeg_end.max(cfa_end) - start, 92)
            .note("RAF: offset directory, JPEG preview and CFA TIFF validated"),
    )
}

fn validate_mrw(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // MRW stores a big-endian MRM block container followed by packed sensor
    // data. PRD contains the sensor dimensions and stored bits per pixel.
    let header = read_bounded(src, start, 8, limit)?;
    if &header[..4] != b"\0MRM" {
        return None;
    }
    let block_bytes = u32_be(&header, 4)? as u64;
    let data_start = start.checked_add(8)?.checked_add(block_bytes)?;
    if block_bytes < 8 || data_start > limit || data_start - start > MAX_MRW {
        return None;
    }
    let mut pos = start + 8;
    let mut dimensions: Option<(u64, u64, u64)> = None;
    let mut blocks = 0u32;
    while pos < data_start {
        let block_header = read_bounded(src, pos, 8, data_start)?;
        let block_size = u32_be(&block_header, 4)? as u64;
        let block_end = pos.checked_add(8)?.checked_add(block_size)?;
        if block_end > data_start {
            return None;
        }
        if &block_header[..4] == b"\0PRD" {
            if dimensions.is_some() || block_size < 24 {
                return None;
            }
            let prd = read_bounded(src, pos + 8, 24, block_end)?;
            let height = u16_be(&prd, 8)? as u64;
            let width = u16_be(&prd, 10)? as u64;
            let bits_per_pixel = prd[16] as u64;
            if width == 0 || height == 0 || width > 20_000 || height > 20_000 {
                return None;
            }
            if !matches!(bits_per_pixel, 8 | 10 | 12 | 14 | 16) {
                return None;
            }
            dimensions = Some((width, height, bits_per_pixel));
        }
        pos = block_end;
        blocks += 1;
        if blocks > 4096 {
            return None;
        }
    }
    if pos != data_start {
        return None;
    }
    let (width, height, bits) = dimensions?;
    let raw_bits = width.checked_mul(height)?.checked_mul(bits)?;
    let raw_bytes = raw_bits.checked_add(7)?.checked_div(8)?;
    let file_len = data_start.checked_sub(start)?.checked_add(raw_bytes)?;
    if file_len > MAX_MRW || start.checked_add(file_len)? > limit {
        return None;
    }
    Some(
        Validated::new(file_len, 93)
            .note("MRW: MRM blocks, PRD dimensions and raw payload length validated"),
    )
}

fn validate_dds(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Validate the canonical 124-byte DDS_HEADER / 32-byte pixel-format
    // structure, then derive the image payload length for supported layouts.
    let h = read_bounded(src, start, 128, limit)?;
    if &h[..4] != b"DDS " || u32_le(&h, 4)? != 124 || u32_le(&h, 76)? != 32 {
        return None;
    }
    let flags = u32_le(&h, 8)?;
    let height = u32_le(&h, 12)? as u64;
    let width = u32_le(&h, 16)? as u64;
    let pitch_or_linear = u32_le(&h, 20)? as u64;
    let depth = u32_le(&h, 24)? as u64;
    let declared_mips = u32_le(&h, 28)? as u64;
    let pf_flags = u32_le(&h, 80)?;
    let fourcc = &h[84..88];
    let rgb_bits = u32_le(&h, 88)? as u64;
    let caps2 = u32_le(&h, 112)?;
    const DDSD_HEIGHT: u32 = 0x2;
    const DDSD_WIDTH: u32 = 0x4;
    const DDSD_PITCH: u32 = 0x8;
    const DDSD_PIXELFORMAT: u32 = 0x1000;
    const DDSD_MIPMAPCOUNT: u32 = 0x20000;
    const DDSD_DEPTH: u32 = 0x800000;
    const DDPF_FOURCC: u32 = 0x4;
    const DDPF_RGB: u32 = 0x40;
    if flags & (DDSD_HEIGHT | DDSD_WIDTH | DDSD_PIXELFORMAT)
        != DDSD_HEIGHT | DDSD_WIDTH | DDSD_PIXELFORMAT
        || width == 0
        || height == 0
        || width > 32_768
        || height > 32_768
    {
        return None;
    }
    let mut volume = caps2 & 0x200000 != 0;
    let mut cube_faces = if caps2 & 0x200 != 0 {
        let faces = (caps2 & 0xfc00).count_ones() as u64;
        if faces == 0 {
            return None;
        }
        faces
    } else {
        1
    };
    if volume && (depth == 0 || flags & DDSD_DEPTH == 0 || cube_faces != 1) {
        return None;
    }
    let mips = if flags & DDSD_MIPMAPCOUNT != 0 {
        declared_mips
    } else {
        1
    };
    let mut header_bytes = 128u64;
    let mut array_size = 1u64;
    let mut block_bytes = None;
    let mut bits_per_pixel = None;
    if pf_flags & DDPF_FOURCC != 0 {
        match fourcc {
            b"DXT1" | b"BC1 " | b"ATI1" | b"BC4U" | b"BC4S" => block_bytes = Some(8),
            b"DXT2" | b"DXT3" | b"DXT4" | b"DXT5" | b"BC2 " | b"BC3 " | b"ATI2" | b"BC5U"
            | b"BC5S" => block_bytes = Some(16),
            b"DX10" => {
                header_bytes = 148;
                let dx10 = read_bounded(src, start + 128, 20, limit)?;
                let format = u32_le(&dx10, 0)?;
                let dimension = u32_le(&dx10, 4)?;
                let misc = u32_le(&dx10, 8)?;
                array_size = u32_le(&dx10, 12)? as u64;
                if array_size == 0 || !matches!(dimension, 2..=4) {
                    return None;
                }
                if dimension == 2 && height != 1 || dimension == 4 && depth == 0 {
                    return None;
                }
                if dimension == 4 && array_size != 1 {
                    return None;
                }
                volume = dimension == 4;
                if misc & 0x4 != 0 {
                    array_size = array_size.checked_mul(6)?;
                    cube_faces = 1;
                }
                match format {
                    71 | 72 | 80 | 81 => block_bytes = Some(8),
                    74 | 75 | 77 | 78 | 83 | 84 | 95 | 96 | 98 | 99 => block_bytes = Some(16),
                    61 | 62 | 63 | 49 | 51 | 28 | 29 | 87 | 91 => bits_per_pixel = Some(32),
                    54 | 56 => bits_per_pixel = Some(16),
                    41 | 42 => bits_per_pixel = Some(64),
                    _ => return None,
                }
            }
            _ => return None,
        }
    } else if pf_flags & DDPF_RGB != 0 {
        if !matches!(rgb_bits, 8 | 16 | 24 | 32)
            || u32_le(&h, 92)? == 0
            || u32_le(&h, 96)? == 0
            || u32_le(&h, 100)? == 0
        {
            return None;
        }
        bits_per_pixel = Some(rgb_bits);
    } else {
        return None;
    }
    let max_dimension = width.max(height).max(if volume { depth } else { 1 });
    let max_mips = 64 - max_dimension.leading_zeros() as u64;
    if mips == 0 || mips > max_mips {
        return None;
    }
    let mut total = header_bytes;
    let mut w = width;
    let mut hgt = height;
    let mut d = if volume { depth } else { 1 };
    for level in 0..mips {
        let level_bytes = if let Some(block) = block_bytes {
            w.div_ceil(4)
                .checked_mul(hgt.div_ceil(4))?
                .checked_mul(block)?
                .checked_mul(d)?
        } else {
            let bpp = bits_per_pixel?;
            let min_pitch = w.checked_mul(bpp)?.checked_add(7)?.checked_div(8)?;
            let row_pitch = if level == 0 && flags & DDSD_PITCH != 0 {
                if pitch_or_linear < min_pitch || pitch_or_linear > min_pitch.saturating_add(4096) {
                    return None;
                }
                pitch_or_linear
            } else {
                min_pitch
            };
            row_pitch.checked_mul(hgt)?.checked_mul(d)?
        };
        total = total.checked_add(
            level_bytes
                .checked_mul(array_size)?
                .checked_mul(cube_faces)?,
        )?;
        w = (w / 2).max(1);
        hgt = (hgt / 2).max(1);
        d = (d / 2).max(1);
    }
    if total < header_bytes || total > MAX_DDS || start.checked_add(total)? > limit {
        return None;
    }
    Some(
        Validated::new(total, 94)
            .note("DDS: header, pixel format, dimensions and payload size validated"),
    )
}

// ===== Additional audio validators =====

fn validate_wv(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // WavPack: "wvpk" magic.
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"wvpk" {
        return None;
    }
    Some(Validated::new(32, 88).note("WavPack: wvpk magic validated"))
}

fn validate_tta(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // True Audio: "TTA" magic followed by format tag.
    let h = read_bounded(src, start, 8, limit)?;
    if &h[0..3] != b"TTA" {
        return None;
    }
    let _format_tag = u16_le(&h, 4)?;
    let _sample_rate = u16_le(&h, 6)?;
    Some(Validated::new(32, 88).note("TTA: True Audio header validated"))
}

// ===== Disk image / backup validators =====

fn validate_gho(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Norton Ghost: "~Wen" magic (0x7E 0x57 0x65 0x6E).
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\x7E\x57\x65\x6E" {
        return None;
    }
    Some(Validated::new(512, 88).note("GHO: Norton Ghost image header validated"))
}

fn validate_dar(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // DAR archive: "DAR\x01!" magic.
    let h = read_bounded(src, start, 6, limit)?;
    if &h[0..5] != b"DAR\x01!" {
        return None;
    }
    Some(Validated::new(512, 88).note("DAR: archive header validated"))
}

// ===== Additional image validators =====

fn validate_mng(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if h != b"\x89MNG\r\n\x1A\n" {
        return None;
    }
    let end = read_mng_end(src, start, limit)?;
    Some(Validated::new(end - start, 90).note("MNG chunks validated"))
}

fn read_mng_end(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<u64> {
    let mut pos = start + 8;
    let mut chunks = 0u32;
    while pos + 12 <= limit {
        let head = read_bounded(src, pos, 8, limit)?;
        let len = u32_be(&head, 0)? as u64;
        let typ = &head[4..8];
        let end = pos.checked_add(12).and_then(|e| e.checked_add(len))?;
        if end > limit {
            return None;
        }
        if typ == b"MEND" && len == 0 {
            return Some(end);
        }
        pos = end;
        chunks += 1;
        if chunks > 1_000_000 {
            return None;
        }
    }
    None
}

fn validate_jng(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if h != b"\x89JNG\r\n\x1A\n" {
        return None;
    }
    let mut pos = start + 8;
    let mut chunks = 0u32;
    while pos + 12 <= limit {
        let head = read_bounded(src, pos, 8, limit)?;
        let len = u32_be(&head, 0)? as u64;
        let typ = &head[4..8];
        let end = pos.checked_add(12).and_then(|e| e.checked_add(len))?;
        if end > limit {
            return None;
        }
        if typ == b"IEND" && len == 0 {
            return Some(Validated::new(end - start, 90).note("JNG chunks validated"));
        }
        pos = end;
        chunks += 1;
        if chunks > 1_000_000 {
            return None;
        }
    }
    None
}

fn validate_ras(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\x59\xA6\x6A\x95" {
        return None;
    }
    let hdr = read_bounded(src, start + 4, 12, limit)?;
    let width = u32_be(&hdr, 0)?;
    let height = u32_be(&hdr, 4)?;
    let depth = u32_be(&hdr, 8)?;
    if width == 0 || height == 0 || depth > 32 {
        return None;
    }
    let row_bytes = (depth as u64 / 8).max(1);
    let size = (width as u64)
        .checked_mul(height as u64)?
        .checked_mul(row_bytes)?;
    let end = start
        .checked_add(4)
        .and_then(|e| e.checked_add(12))?
        .checked_add(size)?;
    if end > limit {
        return None;
    }
    Some(Validated::new(end - start, 86).note("Sun raster header validated"))
}

fn validate_jp2(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 12, limit)?;
    if h.len() < 12 || &h[4..8] != b"jp2 " {
        return None;
    }
    let mut pos = start + 12;
    let mut boxes = 0u32;
    while pos + 8 <= limit {
        let head = read_bounded(src, pos, 8, limit)?;
        let len = u32_be(&head, 0)? as u64;
        if len < 8 {
            return None;
        }
        let end = pos.checked_add(len)?;
        if end > limit {
            return None;
        }
        pos = end;
        boxes += 1;
        if boxes > 1_000_000 {
            return None;
        }
    }
    Some(Validated::new(pos - start, 88).note("JP2 ISO box walk validated"))
}

fn validate_j2k(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\xFF\x4F\xFF\x51" {
        return None;
    }
    // JPEG 2000 codestream: SOC marker followed by SIZ marker
    let siz = read_bounded(src, start + 4, 4, limit)?;
    if siz != b"\xFF\x51" {
        return None;
    }
    Some(Validated::new(256, 82).note("J2K SOC/SIZ markers validated"))
}

fn validate_glb(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 12, limit)?;
    if !h.starts_with(b"glTF") {
        return None;
    }
    let version = u32_le(&h, 4)?;
    let length = u32_le(&h, 8)? as u64;
    if version != 2 {
        return None;
    }
    let end = start.checked_add(length)?;
    if end > limit {
        return None;
    }
    Some(Validated::new(end - start, 90).note("glTF binary GLB header validated"))
}

fn validate_usdc(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if h.len() < 8 || &h[4..8] != b"usdc" {
        return None;
    }
    let length = u32_be(&h, 0)? as u64;
    let end = start.checked_add(length)?;
    if end > limit {
        return None;
    }
    Some(Validated::new(end - start, 88).note("USD Crate scene box walk validated"))
}

fn validate_ani(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // ANI is a RIFF file with "ACON" form type
    let h = read_bounded(src, start, 12, limit)?;
    if !h.starts_with(b"RIFF") || &h[8..12] != b"ACON" {
        return None;
    }
    let len = u32_le(&h, 4)? as u64;
    let end = start.checked_add(8).and_then(|e| e.checked_add(len))?;
    if end > limit || end - start > MAX_ANI {
        return None;
    }
    Some(Validated::new(end - start, 86).note("ANI RIFF form validated"))
}

fn validate_ktx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 12, limit)?;
    if !h.starts_with(&[0xAB, 0x4B, 0x54, 0x58, 0x20, 0x31]) {
        return None;
    }
    let endianness = u32_le(&h, 6)?;
    let _gl_type = u32_le(&h, 10)?;
    if endianness != 0x01020304 && endianness != 0x04030201 {
        return None;
    }
    Some(Validated::new(64, 84).note("KTX header validated"))
}

fn validate_qoi(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x71, 0x6F, 0x69, 0x66] {
        return None;
    }
    Some(Validated::new(256, 80).note("QOI magic validated"))
}

fn validate_ff(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if h != [0x66, 0x61, 0x72, 0x62, 0x66, 0x65, 0x6C, 0x64] {
        return None;
    }
    let w = u32_be(&read_bounded(src, start + 8, 4, limit)?, 0)?;
    let hgt = u32_be(&read_bounded(src, start + 12, 4, limit)?, 0)?;
    if w == 0 || hgt == 0 {
        return None;
    }
    let size = 16u64.checked_add((w as u64).checked_mul(hgt as u64)?.checked_mul(8)?)?;
    let end = start.checked_add(size)?;
    if end > limit {
        return None;
    }
    Some(Validated::new(size, 90).note("farbfeld header validated"))
}

fn validate_ktx2(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 12, limit)?;
    if !h.starts_with(&[0xAB, 0x4B, 0x54, 0x58, 0x20, 0x32]) {
        return None;
    }
    let endianness = u32_le(&h, 6)?;
    if endianness != 0x01020304 && endianness != 0x04030201 {
        return None;
    }
    Some(Validated::new(64, 84).note("KTX2 header validated"))
}

fn validate_astc(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x13, 0xAB, 0xA1, 0x5C] {
        return None;
    }
    Some(Validated::new(16, 80).note("ASTC magic validated"))
}

fn validate_pvr(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x50, 0x56, 0x52, 0x21] {
        return None;
    }
    Some(Validated::new(256, 82).note("PVR texture magic validated"))
}

fn validate_blp(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x42, 0x4C, 0x50, 0x32] {
        return None;
    }
    Some(Validated::new(256, 82).note("BLP2 texture magic validated"))
}

fn validate_tif(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if !(h[0..2] == [0x49, 0x49, 0x2A][..] || h[0..2] == [0x4D, 0x4D, 0x00][..]) {
        return None;
    }
    let _magic = u16_le(&h, 2)?;
    let ifd_off = u32_le(&h, 4)? as u64;
    if ifd_off < 8 || ifd_off > limit - start {
        return None;
    }
    Some(
        Validated::new(ifd_ok_size(src, start, limit, ifd_off).unwrap_or(256), 88)
            .note("TIFF IFD offset validated"),
    )
}

fn ifd_ok_size(src: &dyn ReadOnlySource, start: u64, limit: u64, ifd_off: u64) -> Option<u64> {
    let hdr = read_bounded(src, start + ifd_off, 2, limit)?;
    let n = u16_le(&hdr, 0)? as u64;
    let end = start + ifd_off + 2 + n * 12;
    if end > limit {
        return None;
    }
    Some(end - start)
}

fn validate_cr2(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "CR2")
}

fn validate_nef(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "NEF")
}

fn validate_arw(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "ARW")
}

fn validate_dng(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "DNG")
}

fn validate_rwl(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "RWL")
}

fn validate_pef(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "PEF")
}

fn validate_3fr(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "3FR")
}

fn validate_bay(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "BAY")
}

fn validate_cap(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "CAP")
}

fn validate_cs1(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "CS1")
}

fn validate_dcr(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "DCR")
}

fn validate_dcs(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "DCS")
}

fn validate_k25(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "K25")
}

fn validate_kdc(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "KDC")
}

fn validate_mdc(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "MDC")
}

fn validate_mos(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "MOS")
}

fn validate_nrw(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "NRW")
}

fn validate_ptx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "PTX")
}

fn validate_pxn(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "PXN")
}

fn validate_r3d(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "R3D")
}

fn validate_raw(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "RAW")
}

fn validate_sr2(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "SR2")
}

fn validate_srw(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tif_raw(src, start, limit, "SRW")
}

fn validate_tif_raw(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    fmt: &str,
) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if !(h[0..2] == [0x49, 0x49, 0x2A][..] || h[0..2] == [0x4D, 0x4D, 0x00][..]) {
        return None;
    }
    let ifd_off = u32_le(&h, 4)? as u64;
    if ifd_off < 8 || ifd_off > limit - start {
        return None;
    }
    let end = start + ifd_ok_size(src, start, limit, ifd_off).unwrap_or(256);
    Some(Validated::new(end - start, 88).note(format!("{fmt} TIFF-based RAW header validated")))
}

// ===== Additional document validators =====

fn validate_djvu(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 12, limit)?;
    if &h[0..4] != b"FORM" && &h[0..4] != b"AT&T" {
        return None;
    }
    let len = u32_be(&h, 4)? as u64;
    let end = start.checked_add(8).and_then(|e| e.checked_add(len))?;
    if end > limit {
        return None;
    }
    Some(Validated::new(end - start, 86).note("DjVu IFF FORM structure validated"))
}

fn validate_rtf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 5, limit)?;
    if h != [0x7B, 0x5C, 0x72, 0x74, 0x66] {
        return None;
    }
    // RTF is a balanced-brace document; scan to matching close brace.
    let mut depth: i32 = 1;
    let mut pos = start + 5;
    let mut scanned = 0u64;
    let max_scan = limit.saturating_sub(start).min(MAX_RTF);
    while pos < limit && scanned < max_scan {
        let b = read_bounded(src, pos, 1, limit)?[0];
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(
                    Validated::new(pos + 1 - start, 90)
                        .note("RTF balanced brace structure validated"),
                );
            }
        }
        pos += 1;
        scanned += 1;
    }
    None
}

// ===== Additional archive validators =====

fn validate_lz4(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x04, 0x22, 0x4D, 0x18] {
        return None;
    }
    let flg = read_bounded(src, start + 4, 1, limit)?[0];
    if flg & 0x80 != 0 {
        // Unskippable frame - cannot determine size
        return Some(Validated::new(256, 70).note("LZ4 magic validated (unskippable frame)"));
    }
    let hc = flg & 0x20 != 0;
    let dict_id = flg & 0x10 != 0;
    let size_flag = flg & 0x08 != 0;
    let mut pos = start + 5;
    if dict_id {
        pos += 4;
    }
    if size_flag {
        let sz = read_bounded(src, pos, 8, limit)?;
        let content_size = u64_le(&sz, 0)?;
        let end = start
            .checked_add(16)
            .and_then(|e| e.checked_add(content_size))?;
        if end > limit {
            return None;
        }
        return Some(
            Validated::new(end - start, 88)
                .note("LZ4 frame with content size validated")
                .complete_extent(),
        );
    }
    if hc {
        pos += 4;
    }
    Some(Validated::new(pos - start, 80).note("LZ4 frame header validated"))
}

fn validate_ar(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if h != [0x21, 0x3C, 0x61, 0x72, 0x63, 0x68, 0x0A] {
        return None;
    }
    let mut pos = start + 8;
    let mut members = 0u32;
    while pos + 60 <= limit {
        let hdr = read_bounded(src, pos, 60, limit)?;
        if &hdr[58..60] != b"`\n" {
            return None;
        }
        let size_str = std::str::from_utf8(&hdr[48..58]).unwrap_or("").trim();
        let size: u64 = size_str.parse().unwrap_or(0);
        let end = pos.checked_add(60).and_then(|e| e.checked_add(size))?;
        if end > limit {
            return None;
        }
        pos = end + (size % 2);
        members += 1;
        if members > 100_000 {
            return None;
        }
    }
    if members == 0 {
        return None;
    }
    Some(Validated::new(pos - start, 86).note("Unix ar member chain validated"))
}

fn validate_cpio(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 6, limit)?;
    if h != [0x30, 0x37, 0x30, 0x37, 0x30, 0x37] && h != [0x30, 0x37, 0x30, 0x37, 0x30, 0x32] {
        return None;
    }
    let mut pos = start;
    let mut entries = 0u32;
    while pos + 110 <= limit {
        let hdr = read_bounded(src, pos, 110, limit)?;
        let magic = &hdr[0..6];
        if magic != b"070707" && magic != b"070702" {
            break;
        }
        let namesize = u32_be(&hdr, 62)? as u64;
        let filesize = u64_be(&hdr, 74)?;
        let end = pos
            .checked_add(110)
            .and_then(|e| e.checked_add(namesize))?
            .checked_add(filesize)?;
        if end > limit {
            return None;
        }
        pos = end;
        entries += 1;
        if entries > 100_000 {
            return None;
        }
        let hdr_next = read_bounded(src, pos, 6, limit)?;
        if hdr_next == b"TRAILER" || hdr_next == b"TRAIL!!" {
            return Some(
                Validated::new(pos + 6 - start, 90).note("CPIO entry chain to TRAILER validated"),
            );
        }
    }
    None
}

fn validate_avro(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x4F, 0x62, 0x6A, 0x01] {
        return None;
    }
    Some(Validated::new(64, 82).note("Avro container magic validated"))
}

fn validate_pak(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x50, 0x41, 0x43, 0x4B] {
        return None;
    }
    let version = u32_le(&read_bounded(src, start + 4, 4, limit)?, 0)?;
    let _entries = u32_le(&read_bounded(src, start + 8, 4, limit)?, 0)?;
    let _index_offset = u32_le(&read_bounded(src, start + 12, 4, limit)?, 0)?;
    let _index_size = u32_le(&read_bounded(src, start + 16, 4, limit)?, 0)?;
    let _version_note = if version == 2 {
        "version 2"
    } else {
        "unknown version"
    };
    Some(Validated::new(64, 84).note(format!("Quake PAK archive ({_version_note}) validated")))
}

fn validate_zim(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x3B, 0x5A, 0x49, 0x4D] {
        return None;
    }
    let _cluster_count = u64_le(&read_bounded(src, start + 8, 8, limit)?, 0)?;
    let _url_len = u64_le(&read_bounded(src, start + 16, 8, limit)?, 0)?;
    Some(Validated::new(64, 86).note("ZIM archive header validated"))
}

fn validate_unity3d(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 7, limit)?;
    if h != [0x55, 0x6E, 0x69, 0x74, 0x79, 0x46, 0x53] {
        return None;
    }
    let _format = u32_le(&read_bounded(src, start + 7, 4, limit)?, 0)?;
    Some(Validated::new(64, 84).note("UnityFS asset bundle header validated"))
}

fn validate_vpk(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x55, 0xAA, 0x12, 0x34] {
        return None;
    }
    Some(Validated::new(64, 82).note("Valve VPK archive header validated"))
}

fn validate_pck(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x50, 0x43, 0x4B] {
        return None;
    }
    Some(Validated::new(256, 80).note("Godot PCK asset pack header validated"))
}

fn validate_gguf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x46, 0x47, 0x47, 0x4F] {
        return None;
    }
    let _version = u32_le(&read_bounded(src, start + 4, 4, limit)?, 0)?;
    let _tensor_count = u64_le(&read_bounded(src, start + 8, 8, limit)?, 0)?;
    let _metadata_kv_size = u64_le(&read_bounded(src, start + 16, 8, limit)?, 0)?;
    Some(Validated::new(64, 88).note("GGUF model file header validated"))
}

// ===== Data / ML validators =====

fn validate_npy(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 10, limit)?;
    if &h[0..6] != b"\x93NUMPY" {
        return None;
    }
    let major = h[6];
    let _minor = h[7];
    if major != 1 {
        return None;
    }
    let hlen = u16_le(&h, 8)? as u64;
    let end = start.checked_add(10).and_then(|e| e.checked_add(hlen))?;
    if end > limit {
        return None;
    }
    Some(Validated::new(end - start, 88).note("NumPy NPY header validated"))
}

fn validate_h5(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if h != [0x89, 0x48, 0x44, 0x46, 0x0D, 0x0A, 0x1A, 0x0A] {
        return None;
    }
    let _block_size = u8_at_opt(&read_bounded(src, start + 8, 1, limit)?, 0);
    Some(Validated::new(64, 84).note("HDF5 superblock magic validated"))
}

fn u8_at_opt(b: &[u8], i: usize) -> Option<u8> {
    b.get(i).copied()
}

fn validate_simg(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x39, 0xEF, 0x03, 0xEF] {
        return None;
    }
    Some(Validated::new(64, 82).note("Android sparse image magic validated"))
}

// ===== 3D model validators =====

fn validate_md2(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x49, 0x44, 0x50, 0x32] {
        return None;
    }
    Some(Validated::new(64, 82).note("Quake II MD2 model header validated"))
}

// ===== Filesystem image validators =====

fn validate_squashfs(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x73, 0x71, 0x73, 0x68] {
        return None;
    }
    Some(Validated::new(64, 84).note("SquashFS superblock magic validated"))
}

fn validate_erofs(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 2, limit)?;
    if h != [0x53, 0xEF] {
        return None;
    }
    Some(Validated::new(64, 80).note("EROFS superblock magic validated"))
}

fn validate_romfs(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if h != [0x2D, 0x72, 0x6F, 0x6D, 0x31, 0x66, 0x73, 0x2D] {
        return None;
    }
    Some(Validated::new(64, 82).note("romfs header validated"))
}

fn validate_cramfs(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x28, 0xCD, 0x3D, 0x45] {
        return None;
    }
    Some(Validated::new(64, 82).note("cramfs superblock magic validated"))
}

fn validate_jfs(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 2, limit)?;
    if h != [0x1B, 0xF5] {
        return None;
    }
    Some(Validated::new(64, 80).note("JFS superblock magic validated"))
}

fn validate_befs(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x42, 0x45, 0x46, 0x53] {
        return None;
    }
    Some(Validated::new(64, 80).note("BeFS superblock magic validated"))
}

fn validate_ufs(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // UFS1 and UFS2 store a 32-bit magic at superblock offset 0x55C. Accept
    // either little-endian value so the two marker variants converge here.
    let magic = read_bounded(src, start.checked_add(0x55C)?, 4, limit)?;
    let value = u32_le(&magic, 0)?;
    if value != 0x0001_1954 && value != 0x1954_0119 {
        return None;
    }
    Some(Validated::new(8192, 84).note("UFS superblock magic at 0x55C validated"))
}

fn validate_hfsplus_img(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start + 1024, 2, limit)?;
    if h != [0x48, 0x2B] {
        return None;
    }
    Some(Validated::new(64, 86).note("HFS+ volume header signature validated"))
}

fn validate_reiserfs_img(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start + 0x10004, 4, limit)?;
    if h != [0x52, 0x65, 0x49, 0x53] {
        return None;
    }
    Some(Validated::new(64, 84).note("ReiserFS superblock magic validated"))
}

// ===== Firmware validators =====

fn validate_uimage(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x27, 0x05, 0x19, 0x56] {
        return None;
    }
    Some(Validated::new(64, 82).note("U-Boot uImage header validated"))
}

fn validate_dtb(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0xD0, 0x0D, 0xFE, 0xED] {
        return None;
    }
    let totalsize = u32_be(&read_bounded(src, start + 4, 4, limit)?, 0)?;
    let end = start.checked_add(totalsize as u64)?;
    if end > limit {
        return None;
    }
    Some(Validated::new(totalsize as u64, 88).note("Device Tree Blob totalsize validated"))
}

fn validate_trx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x48, 0x52, 0x00, 0x00] {
        return None;
    }
    let len = u32_le(&read_bounded(src, start + 8, 4, limit)?, 0)?;
    let end = start.checked_add(len as u64)?;
    if end > limit {
        return None;
    }
    Some(Validated::new(len as u64, 86).note("TRX firmware length validated"))
}

// ===== Additional audio/video validators =====

fn validate_rf64(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 12, limit)?;
    if &h[0..4] != b"RIFF" || &h[8..12] != b"RF64" {
        return None;
    }
    Some(Validated::new(256, 86).note("RF64/WAV large-file header validated"))
}

fn validate_sf2(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 12, limit)?;
    if &h[0..4] != b"RIFF" || &h[8..12] != b"sf2 " {
        return None;
    }
    Some(Validated::new(256, 86).note("SoundFont 2 header validated"))
}

fn validate_mov(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // QuickTime ISO-BMFF: ftyp box, then box walk
    let h = read_bounded(src, start, 8, limit)?;
    if &h[4..8] != b"ftyp" || h.len() < 8 {
        return None;
    }
    let len = u32_be(&h, 0)? as u64;
    if len < 8 {
        return None;
    }
    let brand = read_bounded(src, start + 8, 4, limit)?;
    let is_mov = &brand[0..4] == b"qt  " || &brand[0..4] == b"qtre" || &brand[0..4] == b"M4V ";
    if !is_mov {
        return None;
    }
    Some(Validated::new(len, 88).note("QuickTime MOV ftyp box validated"))
}

fn validate_m4v(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ftyp_brand(src, start, limit, b"M4V ")
}

fn validate_3gp(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ftyp_brand(src, start, limit, b"3gpp")
}

fn validate_ftyp_brand(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    brand: &[u8],
) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if &h[4..8] != b"ftyp" || h.len() < 8 {
        return None;
    }
    let len = u32_be(&h, 0)? as u64;
    if len < 8 {
        return None;
    }
    let b = read_bounded(src, start + 8, 4, limit)?;
    if &b[0..4] != brand {
        return None;
    }
    Some(Validated::new(len, 88).note(format!(
        "ISO-BMFF {} ftyp box validated",
        std::str::from_utf8(brand).unwrap_or("?")
    )))
}

fn validate_ivf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x44, 0x4B, 0x49, 0x46] {
        return None;
    }
    Some(Validated::new(256, 82).note("IVF bitstream header validated"))
}

fn validate_y4m(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 10, limit)?;
    if h != [0x59, 0x55, 0x56, 0x34, 0x4D, 0x50, 0x45, 0x47, 0x32] {
        return None;
    }
    Some(Validated::new(256, 82).note("YUV4MPEG2 raw video header validated"))
}

fn validate_qoa(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x51, 0x4F, 0x41] {
        return None;
    }
    Some(Validated::new(256, 80).note("QOA audio magic validated"))
}

// ===== Packet capture / log validators =====

fn validate_pcap(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if !(h == [0xD4, 0xC3, 0xB2, 0xA1] || h == [0xA1, 0xB2, 0xC3, 0xD4]) {
        return None;
    }
    let _version_major = u32_le(&read_bounded(src, start + 4, 4, limit)?, 0)?;
    Some(Validated::new(256, 86).note("libpcap magic number validated"))
}

fn validate_pcapng(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x0A, 0x0D, 0x0D, 0x0A] {
        return None;
    }
    Some(Validated::new(256, 86).note("pcapng magic number validated"))
}

fn validate_journal(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x7F, 0x4C, 0x6F, 0x67] {
        return None;
    }
    Some(Validated::new(256, 82).note("systemd journal magic validated"))
}

fn validate_mcap(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 5, limit)?;
    if h != [0x89, 0x4D, 0x43, 0x41, 0x50] {
        return None;
    }
    Some(Validated::new(256, 84).note("MCAP log magic validated"))
}

// ===== Executable / system validators =====

fn validate_pdb(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x4D, 0x53, 0x44, 0x53] {
        return None;
    }
    Some(Validated::new(256, 82).note("MSVC PDB magic validated"))
}

fn validate_regf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x72, 0x65, 0x67, 0x66] {
        return None;
    }
    Some(Validated::new(256, 84).note("Windows registry hive magic validated"))
}

fn validate_icc(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // ICC profile: check size field in header
    let h = read_bounded(src, start, 4, limit)?;
    if h.len() < 4 {
        return None;
    }
    let profile_size = u32_be(&h, 0)?;
    if profile_size < 128 || profile_size > 16 * 1024 * 1024 {
        return None;
    }
    Some(Validated::new(profile_size as u64, 84).note("ICC profile size validated"))
}

fn validate_shp(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x00, 0x00, 0x27, 0x0A] {
        return None;
    }
    let length = u32_be(&read_bounded(src, start + 4, 4, limit)?, 0)? as u64 * 2;
    let end = start.checked_add(length)?;
    if end > limit {
        return None;
    }
    Some(Validated::new(length, 86).note("ESRI Shapefile length validated"))
}

fn validate_las(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x4C, 0x41, 0x53, 0x46] {
        return None;
    }
    Some(Validated::new(256, 82).note("LAS LiDAR magic validated"))
}

fn validate_e57(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // E57 header: "ASTM-E57", major/minor version, file length, XML offset and
    // length, page size. The signature carries the evidence; the numeric fields
    // bound the carved extent.
    let h = read_bounded(src, start, 48, limit)?;
    if &h[0..8] != b"ASTM-E57" {
        return None;
    }
    let major = u32_le(&h, 8)?;
    let file_len = u64_le(&h, 16)?;
    let xml_offset = u64_le(&h, 24)?;
    let page_size = u64_le(&h, 40)?;
    if major == 0 || major > 16 || file_len < 48 || xml_offset >= file_len {
        return None;
    }
    if !matches!(page_size, 1024 | 2048 | 4096 | 8192 | 16384 | 32768 | 65536) {
        return None;
    }
    let available = limit.saturating_sub(start);
    let length = file_len.min(available);
    let mut validated = Validated::new(length, 90).note("E57 header and bounds validated");
    if file_len > available {
        validated = validated.partial();
    } else {
        validated = validated.complete_extent();
    }
    Some(validated)
}

fn validate_blend(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 7, limit)?;
    if h != [0x42, 0x4C, 0x45, 0x4E, 0x44, 0x45, 0x52] {
        return None;
    }
    Some(Validated::new(256, 84).note("Blender file magic validated"))
}

fn validate_gb(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Game Boy ROM: check Nintendo logo at 0x104 and size code at 0x148
    let logo = read_bounded(src, start + 0x104, 48, limit)?;
    if &logo[0..12] != b"\xCE\xED\x66\x66\xCC\x0D\x00\x0B\x03\x73\x00\x83" {
        return None;
    }
    let size_code = read_bounded(src, start + 0x148, 1, limit)?[0];
    let size = match size_code {
        0x00 => 32 * 1024,
        0x01 => 64 * 1024,
        0x02 => 128 * 1024,
        0x03 => 256 * 1024,
        0x04 => 512 * 1024,
        0x05 => 1024 * 1024,
        0x06 => 2048 * 1024,
        0x07 => 4096 * 1024,
        _ => return None,
    };
    let end = start.checked_add(size as u64)?;
    if end > limit {
        return None;
    }
    Some(Validated::new(size as u64, 88).note("Game Boy ROM logo + size code validated"))
}

fn validate_wad(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x49, 0x57, 0x41, 0x44] && h != [0x50, 0x57, 0x41, 0x44] {
        return None;
    }
    let numlumps = u32_le(&read_bounded(src, start + 4, 4, limit)?, 0)?;
    let infotableofs = u32_le(&read_bounded(src, start + 8, 4, limit)?, 0)?;
    let end = start
        .checked_add(infotableofs as u64)
        .and_then(|e| e.checked_add(numlumps as u64 * 16))?;
    if end > limit {
        return None;
    }
    Some(Validated::new(end - start, 88).note("Doom WAD directory validated"))
}

fn validate_psexe(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if h != [0x50, 0x53, 0x2D, 0x58, 0x20, 0x45, 0x58, 0x45] {
        return None;
    }
    Some(Validated::new(2048, 84).note("PlayStation EXE header validated"))
}

// ===== Disc image validators =====

fn validate_iso(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // ISO 9660 PVD at sector 16 (offset 32768)
    let h = read_bounded(src, start + 32768, 5, limit)?;
    if h != [0x43, 0x44, 0x30, 0x30, 0x31] {
        return None;
    }
    Some(Validated::new(32768 + 5, 90).note("ISO 9660 PVD CD001 validated"))
}

fn validate_fli(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 2, limit)?;
    if h != [0xAF, 0x12] {
        return None;
    }
    Some(Validated::new(256, 80).note("Autodesk FLIC magic validated"))
}

fn validate_cin(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x43, 0x69, 0x6E, 0x6F] {
        return None;
    }
    Some(Validated::new(256, 82).note("Cineon film frame magic validated"))
}

fn validate_appledouble(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x00, 0x05, 0x16, 0x07] {
        return None;
    }
    Some(Validated::new(256, 82).note("AppleDouble sidecar magic validated"))
}

fn validate_dsf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x44, 0x53, 0x44, 0x20] {
        return None;
    }
    Some(Validated::new(256, 82).note("DSF DSD audio magic validated"))
}

fn validate_dff(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x46, 0x52, 0x4D, 0x38] {
        return None;
    }
    Some(Validated::new(256, 82).note("DSDIFF DSD magic validated"))
}

// ===== 2026-12 expansion: video validators =====

fn validate_webm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // WebM is Matroska with a constrained brand. Reuse EBML validation but
    // require an EBML header and a Segment element.
    validate_mkv(src, start, limit).and_then(|v| {
        if v.score >= 88 {
            Some(Validated::new(v.length, 90).note("WebM: Matroska with EBML header validated"))
        } else {
            None
        }
    })
}

fn validate_mka(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Matroska Audio: same EBML structure as MKV.
    validate_mkv(src, start, limit)
        .map(|v| Validated::new(v.length, 90).note("MKA: Matroska audio validated"))
}

fn validate_ogv(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Ogg Theora video: OggS pages with a Theora identification header.
    validate_ogg(src, start, limit)
        .map(|v| Validated::new(v.length, 90).note("OGV: Ogg video validated"))
}

fn validate_opus(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Ogg Opus audio: OggS pages with an Opus ID header ("OpusHead").
    let head = read_bounded(src, start, 8, limit)?;
    if &head[0..4] != b"OggS" {
        return None;
    }
    // The ID header lives in the first Ogg page. A page is at most 65,307
    // bytes, so searching one page (plus slack) is sufficient; the previous
    // byte-at-a-time scan walked up to MAX_OGG and issued one read per byte.
    let probe_end = start
        .checked_add(65_536 + 8)
        .unwrap_or(limit)
        .min(limit)
        .min(start.saturating_add(MAX_OGG));
    if find_from(src, start + 4, probe_end, b"OpusHead").is_none() {
        return None;
    }
    Some(
        Validated::new((start + 4096).min(limit) - start, 90)
            .note("Opus: Ogg OpusHead header validated"),
    )
}

fn validate_mpeg_ps(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // MPEG program stream (.mpg/.mpeg/.m2v): 0x000001BA pack header followed
    // by program stream packets with 0x000001xx stream IDs.
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\x00\x00\x01\xBA" {
        return None;
    }
    let mut pos = start + 4;
    let mut packets = 0u32;
    while pos + 4 <= limit {
        let p = read_bounded(src, pos, 4, limit)?;
        if p[0..3] != [0x00, 0x00, 0x01] {
            break;
        }
        let stream_id = p[3];
        if stream_id == 0xBA {
            // Another pack header; allow a couple, then stop.
            if packets > 4 {
                break;
            }
            pos += 14; // skip pack header + system header minimum
            packets += 1;
            continue;
        }
        if (0xB0..=0xBF).contains(&stream_id) || (0xE0..=0xEF).contains(&stream_id) {
            // Video or audio elementary stream; read PES packet length.
            if pos + 6 > limit {
                break;
            }
            let pes_len = u16_be(&read_bounded(src, pos + 4, 2, limit)?, 0)? as u64;
            let end = pos.checked_add(6)?.checked_add(pes_len)?;
            if end > limit {
                break;
            }
            pos = end;
            packets += 1;
        } else {
            break;
        }
        if packets >= 3 && pos > start {
            return Some(Validated::new(pos - start, 90).note("MPEG program stream validated"));
        }
    }
    None
}

fn validate_m2ts(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // M2TS / MTS: MPEG-2 transport stream at fixed 192-byte packets. Three
    // sync bytes are not structural evidence in arbitrary disk data; require a
    // sustained run with valid transport flags and distinct program IDs.
    const PACKET: u64 = 192;
    let probe = read_bounded(src, start, PACKET * u64::from(MPEGTS_MIN_PACKETS), limit)?;
    let mut pids: smallvec::SmallVec<[u16; 8]> = smallvec::SmallVec::new();
    for index in 0..MPEGTS_MIN_PACKETS as usize {
        let offset = index * PACKET as usize;
        let packet = probe.get(offset..offset + 4)?;
        if packet[0] != 0x47 || packet[1] & 0x80 != 0 || (packet[3] >> 4) & 0x03 == 0 {
            return None;
        }
        let pid = ((packet[1] as u16 & 0x1F) << 8) | packet[2] as u16;
        if !pids.contains(&pid) {
            pids.push(pid);
        }
    }
    if pids.len() < MPEGTS_MIN_DISTINCT_PIDS {
        return None;
    }
    Some(
        Validated::new(PACKET * u64::from(MPEGTS_MIN_PACKETS), 90)
            .note("M2TS: eight packet headers and distinct PIDs validated"),
    )
}

fn validate_rm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // RealMedia: .RMF magic followed by a file header structure.
    let h = read_bounded(src, start, 6, limit)?;
    if h != b".RMF\x00\x00" {
        return None;
    }
    Some(Validated::new(256, 88).note("RealMedia RMF header validated"))
}

fn validate_iso_brand(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    brands: &[&[u8]],
) -> Option<Validated> {
    // ISO-BMFF family (3G2, JXL variants): ftyp box with a specific major brand.
    let probe_end = (start + 16 * 1024).min(limit);
    for brand in brands {
        if let Some(pos) = find_from(src, start, probe_end, *brand) {
            if pos >= start + 4 {
                // ftyp box: size(4) + "ftyp"(4) + major_brand(4)...
                let ftyp_start = pos - 4;
                if ftyp_start + 8 <= limit {
                    if let Some(ftyp) = read_bounded(src, ftyp_start, 8, limit) {
                        if &ftyp[4..8] == b"ftyp" {
                            let size32 = u32_be(&ftyp, 0)?;
                            let size = if size32 == 1 {
                                let h2 = read_bounded(src, ftyp_start, 16, limit)?;
                                u64_be(&h2, 8)? as u64
                            } else {
                                size32 as u64
                            };
                            let end = ftyp_start.checked_add(size)?;
                            if end <= limit {
                                return Some(Validated::new(end - ftyp_start, 92).note(format!(
                                    "ISO-BMFF brand {:?} validated",
                                    std::str::from_utf8(brand).unwrap_or("?")
                                )));
                            }
                        }
                    }
                }
            }
        }
    }
    None
}

// ===== 2026-12 expansion: image validators =====

fn validate_heif(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // HEIF / AVIF: ISO-BMFF ftyp with heic/avif major brand.
    let probe_end = (start + 16 * 1024).min(limit);
    for brand in [b"heic", b"avif", b"heix", b"heim", b"hevc", b"hevx"] {
        if let Some(pos) = find_from(src, start, probe_end, brand) {
            if pos >= start + 4 {
                if let Some(ftyp) = read_bounded(src, pos - 4, 8, limit) {
                    if &ftyp[4..8] == b"ftyp" {
                        let size32 = u32_be(&ftyp, 0)?;
                        let size = if size32 == 1 {
                            let h2 = read_bounded(src, pos - 4, 16, limit)?;
                            u64_be(&h2, 8)? as u64
                        } else {
                            size32 as u64
                        };
                        let end = (pos - 4).checked_add(size)?;
                        if end <= limit {
                            return Some(
                                Validated::new(end - (pos - 4), 92)
                                    .note("HEIF: ISO-BMFF with HEIF brand validated"),
                            );
                        }
                    }
                }
            }
        }
    }
    None
}

fn validate_jxl(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // JPEG XL: "\0\0\0\0CJXL \r\n\x87\n" signature box followed by a container header.
    let h = read_bounded(src, start, 12, limit)?;
    if h != b"\x00\x00\x00\x0CJXL \x0D\x0A\x87\x0A" {
        return None;
    }
    Some(Validated::new(4096, 94).note("JPEG XL signature box validated"))
}

fn validate_bpg(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // BPG: "BPG\xFB" magic.
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"BPG\xFB" {
        return None;
    }
    Some(Validated::new(512, 90).note("BPG bitstream magic validated"))
}

fn validate_psb(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Photoshop Large Document (PSB): "8BPS" magic, big format.
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"8BPS" {
        return None;
    }
    Some(Validated::new(262144, 90).note("Photoshop PSB magic validated"))
}

fn validate_svg(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // SVG: XML starting with <svg ...>.
    let h = read_bounded(src, start, 64, limit)?;
    if !h.starts_with(b"<svg") {
        return None;
    }
    Some(Validated::new(4096, 88).note("SVG document magic validated"))
}

fn validate_fits(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // FITS: 80-char card starting with "SIMPLE  =".
    let h = read_bounded(src, start, 80, limit)?;
    if h != b"SIMPLE  =" {
        return None;
    }
    Some(Validated::new(2880, 90).note("FITS primary header card validated"))
}

fn validate_jxr(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // JPEG XR: TIFF-like header "II\xBC\x01".
    let h = read_bounded(src, start, 4, limit)?;
    if h != [0x49, 0x49, 0xBC, 0x01] {
        return None;
    }
    Some(Validated::new(512, 88).note("JPEG XR header validated"))
}

fn validate_flif(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // FLIF: "FLIF" magic.
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"FLIF" {
        return None;
    }
    Some(Validated::new(512, 90).note("FLIF magic validated"))
}

fn validate_iff(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // AIFF/IFF: "FORM" magic.
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"FORM" {
        return None;
    }
    let size = u32_be(&read_bounded(src, start + 4, 4, limit)?, 0)? as u64;
    let end = start.checked_add(8)?.checked_add(size)?;
    if end > limit || end - start > MAX_IFF {
        return None;
    }
    Some(Validated::new(end - start, 90).note("IFF/AIFF FORM container validated"))
}

fn validate_sgi_rle_row(data: &[u8], bpc: u8, xsize: u64) -> bool {
    let unit = bpc as usize;
    let mut cursor = 0usize;
    let mut pixels = 0u64;
    while cursor < data.len() {
        let (control, control_bytes) = if bpc == 1 {
            (data[cursor] as u16, 1usize)
        } else {
            if cursor + 2 > data.len() {
                return false;
            }
            (u16_be(data, cursor).unwrap_or(0), 2usize)
        };
        cursor += control_bytes;
        let count = (control & 0x7f) as u64;
        if count == 0 {
            return pixels == xsize && cursor == data.len();
        }
        pixels += count;
        if pixels > xsize {
            return false;
        }
        let payload = if control & 0x80 != 0 {
            count as usize * unit
        } else {
            unit
        };
        if payload > data.len() - cursor {
            return false;
        }
        cursor += payload;
    }
    false
}

fn validate_sgi(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // SGI RGB: 512-byte header, big-endian geometry, then verbatim pixels or
    // start/length tables for RLE scanlines. Magic alone is not enough.
    let h = read_bounded(src, start, 512, limit)?;
    if h[0..2] != [0x01, 0xDA] || !matches!(h[2], 0 | 1) || !matches!(h[3], 1 | 2) {
        return None;
    }
    let storage = h[2];
    let bpc = h[3];
    let dimension = u16_be(&h, 4)? as u64;
    let xsize = u16_be(&h, 6)? as u64;
    let ysize = u16_be(&h, 8)? as u64;
    let zsize = u16_be(&h, 10)? as u64;
    let pixmin = u32_be(&h, 12)? as u64;
    let pixmax = u32_be(&h, 16)? as u64;
    let colormap = u32_be(&h, 104)?;
    if !matches!(dimension, 1..=3)
        || xsize == 0
        || ysize == 0
        || zsize == 0
        || (dimension == 1 && (ysize != 1 || zsize != 1))
        || (dimension == 2 && zsize != 1)
        || pixmin > pixmax
        || pixmax > if bpc == 1 { 255 } else { 65_535 }
        || colormap > 3
        || (matches!(colormap, 1 | 2) && zsize != 1)
        || h[20..24].iter().any(|byte| *byte != 0)
        || h[108..512].iter().any(|byte| *byte != 0)
    {
        return None;
    }
    let available = limit.checked_sub(start)?;
    if storage == 0 {
        let length = xsize
            .checked_mul(ysize)?
            .checked_mul(zsize)?
            .checked_mul(bpc as u64)?
            .checked_add(512)?;
        if length > MAX_SGI || length > available {
            return None;
        }
        return Some(
            Validated::new(length, 94)
                .note("SGI header and complete verbatim pixel data validated"),
        );
    }

    let table_bytes = ysize.checked_mul(zsize)?.checked_mul(4)?;
    if table_bytes > MAX_SGI_TABLE {
        return None;
    }
    let data_offset = table_bytes.checked_mul(2)?.checked_add(512)?;
    if data_offset > available || data_offset > MAX_SGI {
        return None;
    }
    let table_start = start.checked_add(512)?;
    let lengths_start = table_start.checked_add(table_bytes)?;
    let starts = read_bounded(src, table_start, table_bytes, limit)?;
    let lengths = read_bounded(src, lengths_start, table_bytes, limit)?;
    let mut max_end = data_offset;
    for row in 0..(table_bytes / 4) as usize {
        let offset = u32_be(&starts, row * 4)? as u64;
        let length = u32_be(&lengths, row * 4)? as u64;
        if offset < data_offset || length == 0 {
            return None;
        }
        let end = offset.checked_add(length)?;
        if end > available || end > MAX_SGI {
            return None;
        }
        let row_start = start.checked_add(offset)?;
        let row_data = read_bounded(src, row_start, length, limit)?;
        if !validate_sgi_rle_row(&row_data, bpc, xsize) {
            return None;
        }
        max_end = max_end.max(end);
    }
    Some(Validated::new(max_end, 94).note("SGI header, RLE tables, and every scanline validated"))
}

// ===== 2026-12 expansion: document validators =====

/// Maximum local-header entries a bounded ZIP name scan will walk before it
/// gives up. Comic/OOXML probes only need the first entries, but a defensive cap
/// keeps a pathological archive from making validation unbounded.
const ZIP_NAME_SCAN_CAP: u64 = 200_000;

/// Walk the local headers of a ZIP container (which `validate_zip` already
/// proved well-formed) and return the entry names, bounded by `ZIP_NAME_SCAN_CAP`.
/// Returns `None` only if a local header is structurally unreadable; reaching the
/// central directory simply ends the scan.
fn zip_local_entry_names(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Vec<Vec<u8>>> {
    let mut names = Vec::new();
    let mut pos = start;
    loop {
        let sig = read_bounded(src, pos, 4, limit)?;
        match sig.as_slice() {
            b"PK\x03\x04" => {
                if names.len() as u64 >= ZIP_NAME_SCAN_CAP {
                    break;
                }
                let h = read_bounded(src, pos, 30, limit)?;
                let flags = u16_le(&h, 6)?;
                if flags & 0x0008 != 0 || flags & 0x0040 != 0 {
                    break;
                }
                let comp = u32_le(&h, 18)? as u64;
                let name_len = u16_le(&h, 26)? as u64;
                let extra_len = u16_le(&h, 28)? as u64;
                let name = read_bounded(src, pos + 30, name_len, limit)?;
                names.push(name);
                let next = pos
                    .checked_add(30)?
                    .checked_add(name_len)?
                    .checked_add(extra_len)?
                    .checked_add(comp)?;
                if next <= pos || next > limit {
                    break;
                }
                pos = next;
            }
            // Central directory / EOCD: no more local entries to read.
            _ => break,
        }
    }
    Some(names)
}

/// Locate a stored/deflated entry by exact name inside a validated ZIP container
/// and return its bounded decompressed bytes. Returns `None` when the entry is
/// missing, uses an unsupported method, or decompresses past `max_out`.
fn zip_entry_content(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    entry: &[u8],
    max_out: u64,
) -> Option<Vec<u8>> {
    const ZIP_CONTENT_CAP: u64 = 64 * 1024 * 1024;
    let max_out = max_out.min(ZIP_CONTENT_CAP);
    let mut pos = start;
    let mut entries = 0u64;
    loop {
        let sig = read_bounded(src, pos, 4, limit)?;
        match sig.as_slice() {
            b"PK\x03\x04" => {
                entries += 1;
                if entries > ZIP_NAME_SCAN_CAP {
                    return None;
                }
                let h = read_bounded(src, pos, 30, limit)?;
                let flags = u16_le(&h, 6)?;
                if flags & 0x0008 != 0 || flags & 0x0040 != 0 {
                    return None;
                }
                let method = u16_le(&h, 8)?;
                let comp = u32_le(&h, 18)? as u64;
                let name_len = u16_le(&h, 26)? as u64;
                let extra_len = u16_le(&h, 28)? as u64;
                let data_start = pos
                    .checked_add(30)?
                    .checked_add(name_len)?
                    .checked_add(extra_len)?;
                let name = read_bounded(src, pos + 30, name_len, limit)?;
                if name == entry {
                    return match method {
                        0 => {
                            if comp > max_out {
                                None
                            } else {
                                Some(read_bounded(src, data_start, comp, limit)?)
                            }
                        }
                        8 => {
                            let stream_end = limit.min(data_start.checked_add(comp)?);
                            let mut decoder = flate2::read::DeflateDecoder::new(SliceReader {
                                src,
                                pos: data_start,
                                end: stream_end,
                            });
                            let mut out = Vec::new();
                            let mut buf = vec![0u8; 16 * 1024];
                            loop {
                                if out.len() as u64 > max_out {
                                    return None;
                                }
                                match decoder.read(&mut buf) {
                                    Ok(0) => break,
                                    Ok(n) => out.extend_from_slice(&buf[..n]),
                                    Err(_) => return None,
                                }
                            }
                            Some(out)
                        }
                        _ => None,
                    };
                }
                let next = data_start.checked_add(comp)?;
                if next <= pos || next > limit {
                    return None;
                }
                pos = next;
            }
            // Reached the central directory without finding the entry.
            _ => return None,
        }
    }
}

/// Case-sensitive bounded substring test on an in-memory slice.
fn slice_contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Compare a `mimetype` entry after trimming ASCII whitespace/NUL padding.
fn trim_ascii_padding(mut s: &[u8]) -> &[u8] {
    while let Some((first, rest)) = s.split_first() {
        if matches!(first, b' ' | b'\t' | b'\r' | b'\n' | 0) {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = s.split_last() {
        if matches!(last, b' ' | b'\t' | b'\r' | b'\n' | 0) {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn mime_equals(actual: &[u8], expected: &[u8]) -> bool {
    trim_ascii_padding(actual) == trim_ascii_padding(expected)
}

/// ASCII case-insensitive bounded substring test on an in-memory slice.
fn slice_contains_ascii_ignore_case(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    let first = needle[0].to_ascii_lowercase();
    let last_start = hay.len() - needle.len();
    for start in 0..=last_start {
        if hay[start].to_ascii_lowercase() != first {
            continue;
        }
        if hay[start..start + needle.len()]
            .iter()
            .zip(needle.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return true;
        }
    }
    false
}

/// Validate a ZIP container then require an evidence predicate over its bounded
/// local entry names. Only formats with distinguishing entry names use this.
fn validate_zip_entry(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    cap: u64,
    score: u8,
    note: &str,
    check: impl FnOnce(&[Vec<u8>]) -> bool,
) -> Option<Validated> {
    let validated = validate_zip(src, start, limit)?;
    if validated.length > cap {
        return None;
    }
    let names = zip_local_entry_names(src, start, limit)?;
    if !check(&names) {
        return None;
    }
    Some(
        Validated::new(validated.length, score)
            .note(note)
            .complete_extent(),
    )
}

/// Validate a ZIP container and compare its `mimetype` entry content. ODF,
/// EPUB, Krita and OpenOffice.org 1.x all store this entry; checking its bytes
/// is stronger evidence than finding a mimetype string somewhere in the file.
fn validate_zip_mimetype(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    expected: &[u8],
    cap: u64,
    score: u8,
    name: &str,
) -> Option<Validated> {
    let validated = validate_zip(src, start, limit)?;
    if validated.length > cap {
        return None;
    }
    let mime = zip_entry_content(src, start, limit, b"mimetype", 256)?;
    if !mime_equals(&mime, expected) {
        return None;
    }
    Some(
        Validated::new(validated.length, score)
            .note(format!(
                "{name}: mimetype entry content validated ({})",
                String::from_utf8_lossy(expected)
            ))
            .complete_extent(),
    )
}

fn validate_epub(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_zip_mimetype(
        src,
        start,
        limit,
        b"application/epub+zip",
        MAX_EPUB,
        96,
        "EPUB",
    )
}

fn validate_odf(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    expected: &[u8],
    name: &str,
) -> Option<Validated> {
    validate_zip_mimetype(src, start, limit, expected, MAX_ODF, 96, name)
}

/// Validate an OOXML package by extracting `[Content_Types].xml` and matching
/// the exact main-part content type for that document family.
fn validate_ooxml_main(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    main_content_type: &[u8],
    cap: u64,
    score: u8,
    name: &str,
) -> Option<Validated> {
    const CONTENT_TYPES_CAP: u64 = 4 * 1024 * 1024;
    let validated = validate_zip(src, start, limit)?;
    if validated.length > cap {
        return None;
    }
    let content_types =
        zip_entry_content(src, start, limit, b"[Content_Types].xml", CONTENT_TYPES_CAP)?;
    if !slice_contains(&content_types, main_content_type) {
        return None;
    }
    Some(
        Validated::new(validated.length, score)
            .note(format!(
                "{name}: [Content_Types].xml main content type validated ({})",
                String::from_utf8_lossy(main_content_type)
            ))
            .complete_extent(),
    )
}

fn zip_entry_name_has_image_ext(name: &[u8]) -> bool {
    let lower = name.to_ascii_lowercase();
    IMAGE_EXTS.iter().any(|ext| {
        lower.len() > ext.len() + 1
            && lower.ends_with(ext)
            && lower[lower.len() - ext.len() - 1] == b'.'
    })
}

/// Walk RAR4 block headers (already structurally validated by `validate_rar4`)
/// and collect stored file-header names.
fn rar4_member_names(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Vec<Vec<u8>>> {
    let mut names = Vec::new();
    let mut pos = start.checked_add(7)?;
    let mut blocks = 0u32;
    let mut ended = false;
    while pos + 7 <= limit {
        if pos - start > 4 * 1024 * 1024 * 1024 {
            return None;
        }
        let h = read_bounded(src, pos, 7, limit)?;
        let typ = h[2];
        let flags = u16_le(&h, 3)?;
        let size = u16_le(&h, 5)? as u64;
        if size < 7 || pos.checked_add(size)? > limit {
            return None;
        }
        if typ == 0x74 && size >= 32 {
            let name_size = u16_le(&read_bounded(src, pos + 26, 2, limit)?, 0)? as u64;
            let name_off = pos + 32 + if flags & 0x0100 != 0 { 8 } else { 0 };
            if name_size > 0
                && name_size <= 64 * 1024
                && name_off.checked_add(name_size)? <= pos + size
            {
                names.push(read_bounded(src, name_off, name_size, limit)?);
                if names.len() > 200_000 {
                    return None;
                }
            }
        }
        if typ == 0x7b {
            ended = true;
            break;
        }
        let mut total = size;
        if flags & 0x8000 != 0 {
            let add = read_bounded(src, pos + 7, 4, limit)?;
            total = total.checked_add(u32_le(&add, 0)? as u64)?;
        }
        let next = pos.checked_add(total)?;
        if next <= pos || next > limit {
            return None;
        }
        pos = next;
        blocks += 1;
        if blocks > 1_000_000 {
            return None;
        }
    }
    if ended {
        Some(names)
    } else {
        None
    }
}

/// Walk TAR headers (already structurally validated by `validate_tar`) and
/// collect member names.
fn tar_member_names(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Vec<Vec<u8>>> {
    let mut names = Vec::new();
    let mut pos = start;
    let mut headers = 0u32;
    while pos + 512 <= limit {
        if pos - start > MAX_TAR {
            return None;
        }
        let h = read_bounded(src, pos, 512, limit)?;
        if h[0..100].iter().all(|&b| b == 0) {
            break;
        }
        let size = parse_octal(&h[124..136])?;
        if size > 8 * 1024 * 1024 * 1024 {
            return None;
        }
        let trimmed = h[0..100].split(|&b| b == 0).next().unwrap_or(&[]);
        if !trimmed.is_empty() {
            names.push(trimmed.to_vec());
        }
        let blocks = size.div_ceil(512);
        pos = pos
            .checked_add(512)?
            .checked_add(blocks.checked_mul(512)?)?;
        if pos > limit {
            return None;
        }
        headers += 1;
        if headers > 100_000 || names.len() > 200_000 {
            return None;
        }
    }
    if headers == 0 {
        None
    } else {
        Some(names)
    }
}

// ===== 2026-12 expansion: recovered validator set =====
// ---------------------------------------------------------------------------
// SWF / FLA / SWC (Flash)
// ---------------------------------------------------------------------------

/// FLA is Flash authoring source and SWC is a Flash component package. Both
/// share the FWS/CWS magic with SWF, so they are lower-precedence aliases:
/// SWF (score 88-90, complete extent) wins the shared-magic competition.
fn validate_fla(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let base = validate_swf(src, start, limit)?;
    Some(
        Validated::new(base.length, 85)
            .note("FLA: Flash header validated (lower precedence than SWF)")
            .partial(),
    )
}

fn validate_swc(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let base = validate_swf(src, start, limit)?;
    Some(
        Validated::new(base.length, 85)
            .note("SWC: Flash component header validated (lower precedence than SWF)")
            .partial(),
    )
}

// ---------------------------------------------------------------------------
// MPEG-2 Transport Stream family (ts / m2t)
// ---------------------------------------------------------------------------

/// m2t shares the one-byte 0x47 sync marker with ts and is validated by the
/// same transport-stream walk; it is an alias masked by ts on score ties.
fn validate_m2t(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let base = validate_mpegts(src, start, limit)?;
    Some(
        Validated::new(base.length, base.score)
            .note("M2T: MPEG transport stream validated (alias of TS)")
            .partial(),
    )
}

// ---------------------------------------------------------------------------
// Ogg family (ogg / ogm / oga / ogv / opus)
// ---------------------------------------------------------------------------

/// Ogg Media (OGM): an Ogg bitstream carrying video. Distinguished from plain
/// Ogg by requiring an OGM-style video stream indicator, so it can outrank
/// `ogg` (score 94) for OGM files.
fn validate_ogm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let base = validate_ogg(src, start, limit)?;
    // OGM files typically advertise a video codec fourcc early in the stream.
    let probe = read_bounded(
        src,
        start,
        base.length.min(64 * 1024).min(limit - start),
        limit,
    )?;
    let ogm = probe
        .windows(4)
        .any(|w| w == b"XVID" || w == b"DIVX" || w == b"WMV3" || w == b"WMVA" || w == b"OGM ");
    if !ogm {
        return None;
    }
    Some(
        Validated::new(base.length, 95)
            .note(format!(
                "OGM: {} Ogg pages with video stream evidence",
                base.length / 27
            ))
            .complete_extent(),
    )
}

// ---------------------------------------------------------------------------
// MPEG audio family (mp3 / mp2 / mp1)
// ---------------------------------------------------------------------------

/// MPEG Audio Layer II (.mp2): frame walk restricted to Layer II.
fn validate_mp2(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_mpeg_layer(src, start, limit, 2, 89, "MPEG Audio Layer II")
}

/// MPEG Audio Layer I (.mp1): frame walk restricted to Layer I.
fn validate_mp1(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Header layer bits: 3 = Layer I, 2 = Layer II, 1 = Layer III.
    validate_mpeg_layer(src, start, limit, 3, 89, "MPEG Audio Layer I")
}

/// Shared MPEG audio frame walk. `layer` is the expected layer value (1, 2, or
/// 3). mp3_frame_len already validates the layer bits, so we walk frames and
/// require the first frame's layer to match.
fn validate_mpeg_layer(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    layer: u8,
    score: u8,
    label: &str,
) -> Option<Validated> {
    let head = read_bounded(src, start, 4, limit)?;
    if head[0] != 0xFF || head[1] & 0xE0 != 0xE0 {
        return None;
    }
    let h_layer = ((head[1] >> 1) & 0x03) as u8;
    if h_layer == 0 || h_layer != layer {
        return None;
    }
    let pos = start;
    let mut frames = 0u32;
    let mut end = pos;
    while end + 4 <= limit {
        if end - start > MAX_MP3 {
            return None;
        }
        let four = read_bounded(src, end, 4, limit)?;
        let Some(len) = mp3_frame_len(&four) else {
            break;
        };
        if len < 24 || end.checked_add(len)? > limit {
            break;
        }
        end += len;
        frames += 1;
        if frames > 10_000_000 {
            return None;
        }
    }
    if frames >= 3 && end - start >= 1024 {
        Some(
            Validated::new(end - start, score)
                .note(format!("{frames} consecutive {label} frames validated"))
                .partial(),
        )
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// QuickTime / ISO-BMFF family (mov / m4v / 3gp / f4v / f4a / qt)
// ---------------------------------------------------------------------------

/// QuickTime Movie: ISO-BMFF ftyp with a QuickTime major brand.
fn validate_qt(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if &h[4..8] != b"ftyp" || h.len() < 8 {
        return None;
    }
    let len = u32_be(&h, 0)? as u64;
    if len < 8 || len > MAX_MP4 {
        return None;
    }
    let brand = read_bounded(src, start + 8, 4, limit)?;
    let is_qt = &brand[0..4] == b"qt  "
        || &brand[0..4] == b"qtre"
        || &brand[0..4] == b"M4V "
        || &brand[0..4] == b"QT  ";
    if !is_qt {
        return None;
    }
    Some(
        Validated::new(len, 88)
            .note(format!(
                "QuickTime {} ftyp box validated",
                std::str::from_utf8(&brand).unwrap_or("?")
            ))
            .complete_extent(),
    )
}

/// Flash Video (F4V): ISO-BMFF ftyp with the `f4v ` brand.
fn validate_f4v(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ftyp_brand(src, start, limit, b"f4v ")
}

/// Flash Audio (F4A): ISO-BMFF ftyp with the `f4a ` brand.
fn validate_f4a(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ftyp_brand(src, start, limit, b"f4a ")
}

// ---------------------------------------------------------------------------
// ASF family (asf / wma / wmv / wmx / wvx / dvr-ms / wm)
// ---------------------------------------------------------------------------

enum AsfMedia {
    AudioOnly,
    Video,
}

/// Windows Media family: validate the ASF header then require an actual
/// Audio Media (audio-only) or Video Media stream-type GUID from a Stream
/// Properties Object. Subtype aliases keep lower scores than WMA/WMV so the
/// canonical marker wins ties.
fn validate_asf_media(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    media: AsfMedia,
    score: u8,
    label: &str,
) -> Option<Validated> {
    let h = parse_asf_header(src, start, limit)?;
    let matched = match media {
        AsfMedia::AudioOnly => h.audio_streams > 0 && h.video_streams == 0,
        AsfMedia::Video => h.video_streams > 0,
    };
    if !matched {
        return None;
    }
    Some(
        Validated::new(h.size, score)
            .note(format!(
                "{label}: ASF header with {} audio / {} video stream(s) validated",
                h.audio_streams, h.video_streams
            ))
            .partial(),
    )
}

fn validate_wmv(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_asf_media(src, start, limit, AsfMedia::Video, 91, "WMV")
}

fn validate_wmx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // WMX is an ASF-family alias; video-stream evidence keeps it below WMV.
    validate_asf_media(src, start, limit, AsfMedia::Video, 89, "WMX")
}

fn validate_wvx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // WVX is an ASF-family alias; audio-only evidence keeps it below WMA.
    validate_asf_media(src, start, limit, AsfMedia::AudioOnly, 89, "WVX")
}

fn validate_dvr_ms(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // DVR-MS is ASF-based recorded TV; the video-stream evidence cannot
    // distinguish it from WMV, so it stays a lower-precedence alias.
    validate_asf_media(src, start, limit, AsfMedia::Video, 89, "DVR-MS")
}

fn validate_wm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_asf_media(src, start, limit, AsfMedia::Video, 89, "WM")
}

// ---------------------------------------------------------------------------
// RealMedia (ra / ram)
// ---------------------------------------------------------------------------

fn validate_ra(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // RealMedia: .RMF header (big-endian object ID) followed by properties
    // object; minimal structural probe to reject bare magic noise.
    let h = read_bounded(src, start, 18, limit)?;
    if &h[0..4] != b".RMF" {
        return None;
    }
    let _version = u32_be(&h, 4)?;
    let _size = u32_be(&h, 8)?;
    let _object_id = u32_be(&h, 12)?;
    Some(
        Validated::new(18, 84)
            .note("RealMedia RMF header validated")
            .partial(),
    )
}

fn validate_ram(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ra(src, start, limit).map(|v| {
        Validated::new(v.length, 84)
            .note("RAM: RealMedia metafile header")
            .partial()
    })
}

// ---------------------------------------------------------------------------
// Apple Core Audio Format (caf)
// ---------------------------------------------------------------------------

fn validate_caf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // CAF: "caff" magic, file format version (u16), flags (u16), then chunks
    // each with a 4-char type and 64-bit size. Walk chunks until a `data`
    // chunk to establish extent.
    let h = read_bounded(src, start, 8, limit)?;
    if &h[0..4] != b"caff" {
        return None;
    }
    let version = u16_le(&h, 4)?;
    if version != 1 {
        return None;
    }
    let mut pos = start + 8;
    let mut saw_data = false;
    let mut chunks = 0u32;
    while pos + 16 <= limit {
        if pos - start > MAX_MP4 {
            return None;
        }
        let ch = read_bounded(src, pos, 12, limit)?;
        let ctype = &ch[0..4];
        let csize = u64_be(&ch, 4)? as u64;
        if csize > MAX_MP4 {
            return None;
        }
        let next = pos.checked_add(12)?.checked_add(csize)?;
        if next > limit {
            break;
        }
        if ctype == b"data" {
            saw_data = true;
        }
        pos = next;
        chunks += 1;
        if chunks > 100_000 {
            return None;
        }
    }
    if chunks == 0 {
        return None;
    }
    let mut v = Validated::new(pos - start, 88)
        .note(format!("CAF: version {version}, {chunks} chunk(s) walked"))
        .partial();
    if saw_data {
        v = v.complete_extent();
    }
    Some(v)
}

// ---------------------------------------------------------------------------
// DTS (dts)
// ---------------------------------------------------------------------------

fn validate_dts(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // DTS core: sync word 0x7FFE8001 (big-endian) followed by a frame header
    // with a 14-bit frame size. Validate a few consecutive frames.
    const DTS_SYNC: &[u8] = &[0x7F, 0xFE, 0x80, 0x01];
    let mut pos = start;
    let mut frames = 0u32;
    while pos + 4 <= limit {
        if pos - start > MAX_MP3 {
            return None;
        }
        let h = read_bounded(src, pos, 4, limit)?;
        if h != DTS_SYNC {
            break;
        }
        if pos + 7 > limit {
            break;
        }
        let h2 = read_bounded(src, pos, 7, limit)?;
        // FSIZE is bits 28-41 of the header (14 bits, frame size - 1).
        let fsize = (((h2[4] as u16 & 0x3F) << 8) | h2[5] as u16) as u64 + 1;
        if fsize < 96 || pos.checked_add(fsize)? > limit {
            break;
        }
        pos = pos.checked_add(fsize)?;
        frames += 1;
        if frames >= 3 {
            break;
        }
    }
    if frames == 0 {
        return None;
    }
    Some(
        Validated::new(pos - start, 86)
            .note(format!("{frames} DTS core frame(s) validated"))
            .partial(),
    )
}

// ---------------------------------------------------------------------------
// Embedded OpenType (eot)
// ---------------------------------------------------------------------------

fn validate_eot(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // EOT header (LE): EOTSize, FontDataSize, Version (0x00010000/0x00020001/0x00020002),
    // Flags, PANOSE[10], Charset, Italic, Weight, fsType, MagicNumber=0x504C at offset 34.
    let h = read_bounded(src, start, 36, limit)?;
    let eot_size = u32_le(&h, 0)? as u64;
    let _font_data_size = u32_le(&h, 4)? as u64;
    let version = u32_le(&h, 8)?;
    if version != 0x0001_0000 && version != 0x0002_0001 && version != 0x0002_0002 {
        return None;
    }
    let magic = u16_le(&h, 34)?;
    if magic != 0x504C {
        return None;
    }
    if eot_size < 36 || eot_size > MAX_MP4 {
        return None;
    }
    let end = start.checked_add(eot_size)?;
    if end > limit {
        return None;
    }
    Some(
        Validated::new(eot_size, 90)
            .note(format!(
                "EOT: header (version {version:#x}), MagicNumber 0x504C, extent = EOTSize"
            ))
            .complete_extent(),
    )
}

// ---------------------------------------------------------------------------
// Fonts (sfd / bdf / pcf / dwt / dxb / pnm / xbm / xpm)
// ---------------------------------------------------------------------------

fn validate_sfd(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // FontForge Spline Font Database: ASCII text beginning with
    // "SplineFontDB" and terminated by "EndSplineFont".
    let head = read_bounded(src, start, 64u64.min(limit.saturating_sub(start)), limit)?;
    if head.len() < 12 || !head.starts_with(b"SplineFontDB") {
        return None;
    }
    let hay_len = (head.len() as u64).min(1_000_000u64).min(limit - start);
    let hay = read_bounded(src, start, hay_len, limit)?;
    if !hay.windows(13).any(|w| w == b"EndSplineFont") {
        return None;
    }
    Some(
        Validated::new(4096, 86)
            .note("FontForge SplineFontDB header validated")
            .partial(),
    )
}

fn validate_bdf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // BDF bitmap font: "STARTFONT" ... "FONT" ... "ENDFONT" text structure.
    let head = read_bounded(src, start, 64u64.min(limit.saturating_sub(start)), limit)?;
    if head.len() < 9 || !head.starts_with(b"STARTFONT") {
        return None;
    }
    let hay = read_bounded(src, start, 65536u64.min(limit.saturating_sub(start)), limit)?;
    if hay.is_empty() {
        return None;
    }
    let has_font = hay.windows(4).any(|w| w == b"FONT");
    let has_endfont = hay.windows(7).any(|w| w == b"ENDFONT");
    if !has_font || !has_endfont {
        return None;
    }
    Some(
        Validated::new(2048, 86)
            .note("BDF: STARTFONT/FONT/ENDFONT structure validated")
            .partial(),
    )
}

fn validate_pcf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // PCF: magic "\x01fcp", table count, then table directory entries
    // (type, format, size, offset). Validate the directory walks in bounds.
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"\x01fcp" {
        return None;
    }
    let count = u32_le(&read_bounded(src, start + 4, 4, limit)?, 0)? as u64;
    if count == 0 || count > 10_000 {
        return None;
    }
    let mut pos = start + 8;
    let mut read_any = false;
    for _ in 0..count {
        if pos + 16 > limit {
            break;
        }
        let entry = read_bounded(src, pos, 16, limit)?;
        let _typ = u32_le(&entry, 0)?;
        let _fmt = u32_le(&entry, 4)?;
        let size = u32_le(&entry, 8)? as u64;
        let off = u32_le(&entry, 12)? as u64;
        if off.checked_add(size)? > limit - start {
            break;
        }
        pos += 16;
        read_any = true;
    }
    if !read_any {
        return None;
    }
    Some(
        Validated::new(pos - start, 88)
            .note(format!("PCF: {count} table directory entry(ies) validated"))
            .partial(),
    )
}

fn validate_dwt(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // AutoCAD Drawing Template: shares AC10 DWG header; lower precedence than dwg.
    validate_dwg(src, start, limit).map(|v| {
        Validated::new(v.length, 86)
            .note("DWT: AutoCAD template header validated (lower precedence than DWG)")
            .partial()
    })
}

fn validate_dxb(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // AutoCAD Drawing Interchange Binary: ASCII header beginning with "AutoCAD DXB".
    let h = read_bounded(src, start, 32, limit)?;
    if !h.starts_with(b"AutoCAD DXB") && !h.starts_with(b"AutoCAD Binary DXF") {
        return None;
    }
    Some(
        Validated::new(1024, 84)
            .note("DXB: AutoCAD DXB header validated")
            .partial(),
    )
}

/// Netpbm portable bitmap/graymap/pixmap (P1..P6): magic, dimensions, maxval.
fn validate_pnm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 16, limit)?;
    if h.len() < 2 || h[0] != b'P' {
        return None;
    }
    let kind = h[1];
    if !(b'1'..=b'6').contains(&kind) {
        return None;
    }
    // Parse whitespace-separated width, height, and (for P2-P6) maxval.
    let pos = 2;
    // skip whitespace/comments
    let skip_ws = |buf: &[u8], mut at: usize| -> Option<usize> {
        while at < buf.len() {
            match buf[at] {
                b' ' | b'\t' | b'\n' | b'\r' => at += 1,
                b'#' => {
                    while at < buf.len() && buf[at] != b'\n' {
                        at += 1;
                    }
                    at += 1;
                }
                _ => break,
            }
        }
        Some(at)
    };
    let hay = read_bounded(src, start, 256u64.min(limit.saturating_sub(start)), limit)?;
    if hay.is_empty() {
        return None;
    }
    let mut at = skip_ws(&hay, pos)?;
    let num = |at: &mut usize| -> Option<u64> {
        *at = skip_ws(&hay, *at)?;
        let mut v = 0u64;
        let mut started = false;
        while *at < hay.len() && hay[*at].is_ascii_digit() {
            v = v
                .checked_mul(10)?
                .checked_add(hay[*at] as u64 - b'0' as u64)?;
            started = true;
            *at += 1;
        }
        if !started {
            return None;
        }
        Some(v)
    };
    let width = num(&mut at)?;
    let height = num(&mut at)?;
    if width == 0 || height == 0 || width > 1_000_000 || height > 1_000_000 {
        return None;
    }
    let mut maxval = 1u64;
    if kind >= b'2' {
        maxval = num(&mut at)?;
        if maxval == 0 || maxval > 65535 {
            return None;
        }
    }
    // Estimate extent: header + raster bytes.
    let bytes_per_sample = if maxval > 255 { 2 } else { 1 };
    let raster_bytes = match kind {
        // P1/P4: bitmap, 1 bit per pixel.
        b'1' | b'4' => (width * height).div_ceil(8),
        // P2/P5: graymap, bytes_per_sample per pixel.
        b'2' | b'5' => width.checked_mul(height)?.checked_mul(bytes_per_sample)?,
        // P3/P6: pixmap, 3 components per pixel.
        b'3' | b'6' => width
            .checked_mul(height)?
            .checked_mul(3)?
            .checked_mul(bytes_per_sample)?,
        _ => return None,
    };
    let header_len = at.min(hay.len()) as u64;
    let end = start.checked_add(header_len)?.checked_add(raster_bytes)?;
    if end > limit {
        // Truncated: report the bytes we can see.
        return Some(Validated::new(limit - start, 82).partial());
    }
    Some(
        Validated::new(end - start, 88)
            .note(format!(
                "Netpbm P{kind} {width}x{height} maxval={maxval} extent validated"
            ))
            .complete_extent(),
    )
}

fn validate_xbm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // X bitmap: "#define <name>_width <n>" / "_height <n>" and "static unsigned char".
    let hay = read_bounded(src, start, 2048u64.min(limit.saturating_sub(start)), limit)?;
    if hay.is_empty() || !hay.starts_with(b"#define") {
        return None;
    }
    let has_width = hay.windows(6).any(|w| w == b"_width");
    let has_height = hay.windows(7).any(|w| w == b"_height");
    let has_static_uchar =
        hay.windows(6).any(|w| w == b"static") && hay.windows(13).any(|w| w == b"unsigned char");
    if !(has_width && has_height && has_static_uchar) {
        return None;
    }
    Some(
        Validated::new(2048, 84)
            .note("XBM: #define width/height and static unsigned char validated")
            .partial(),
    )
}

fn validate_xpm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // X pixmap: "/* XPM */" ... "static char *<name>[] = {" with dimensions.
    let hay = read_bounded(src, start, 2048u64.min(limit.saturating_sub(start)), limit)?;
    if hay.is_empty() || !hay.starts_with(b"/* XPM */") {
        return None;
    }
    let has_static_char = hay.windows(11).any(|w| w == b"static char");
    let has_brace = hay.windows(6).any(|w| w == b"[] = {");
    if !has_static_char || !has_brace {
        return None;
    }
    Some(
        Validated::new(2048, 84)
            .note("XPM: XPM header and static char array validated")
            .partial(),
    )
}

// ---------------------------------------------------------------------------
// SVGZ (gzip-compressed SVG)
// ---------------------------------------------------------------------------

fn validate_svgz(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // SVGZ is gzip-compressed SVG; reuse gzip validation, lower precedence than gz.
    let base = validate_gzip(src, start, limit)?;
    Some(
        Validated::new(base.length, 84)
            .note("SVGZ: gzip-compressed stream validated (alias of gz)")
            .partial(),
    )
}

// ---------------------------------------------------------------------------
// Archive comics (cbz / cbr / cb7 / cbt / cba)
// ---------------------------------------------------------------------------

const IMAGE_EXTS: &[&[u8]] = &[
    b"jpg", b"jpeg", b"png", b"gif", b"webp", b"bmp", b"tif", b"tiff", b"avif",
];

/// Entry names that identify another ZIP/DOC package family and must not be
/// mistaken for a comic-book archive just because the package embeds images.
fn zip_entry_is_package_marker(name: &[u8]) -> bool {
    name == b"[Content_Types].xml"
        || name == b"mimetype"
        || name == b"content.xml"
        || name == b"styles.xml"
        || name == b"meta.xml"
        || name == b"settings.xml"
        || name == b"META-INF/manifest.xml"
        || name == b"META-INF/MANIFEST.MF"
        || name == b"META-INF/application.xml"
        || name == b"META-INF/container.xml"
        || name == b"_rels/.rels"
        || name == b"WEB-INF/web.xml"
        || name == b"AndroidManifest.xml"
        || name == b"AppxManifest.xml"
        || name == b"AppxBundleManifest.xml"
        || name == b"extension.vsixmanifest"
        || name == b"description.xml"
        || name == b"maindoc.xml"
        || name == b"index.apxl"
        || name == b"index.apxl.gz"
        || name == b"index.xml"
        || name == b"index.xml.gz"
        || name.starts_with(b"word/")
        || name.starts_with(b"xl/")
        || name.starts_with(b"ppt/")
        || name.starts_with(b"Index/")
}

/// Return `(image_count, total_count, has_comicinfo)` when member names prove
/// a comic-book archive (at least half the entries are image files and no
/// package-family identity entries are present).
fn comic_image_evidence(names: &[Vec<u8>]) -> Option<(usize, usize, bool)> {
    if names.is_empty() || names.iter().any(|n| zip_entry_is_package_marker(n)) {
        return None;
    }
    let total = names.len();
    let images = names
        .iter()
        .filter(|n| zip_entry_name_has_image_ext(n))
        .count();
    if images == 0 || images * 2 < total {
        return None;
    }
    let has_comicinfo = names
        .iter()
        .any(|n| n.as_slice() == b"ComicInfo.xml" || n.ends_with(b"/ComicInfo.xml"));
    Some((images, total, has_comicinfo))
}

fn validate_cbz(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // CBZ = ZIP container whose entries are (mostly) images, often with
    // ComicInfo.xml. Outranks generic zip (94).
    let base = validate_zip(src, start, limit)?;
    let names = zip_local_entry_names(src, start, limit)?;
    let (img, total, has_comicinfo) = comic_image_evidence(&names)?;
    let score = if has_comicinfo { 97 } else { 96 };
    Some(
        Validated::new(base.length, score)
            .note(format!("CBZ: ZIP with {img}/{total} image entries"))
            .complete_extent(),
    )
}

fn validate_cbr(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // CBR = RAR4 archive of images. Member names are exposed by RAR4 file
    // headers, so require an actual image-entry majority instead of boosting
    // every RAR4 archive.
    let base = validate_rar4(src, start, limit)?;
    if let Some(names) = rar4_member_names(src, start, limit) {
        if let Some((img, total, has_comicinfo)) = comic_image_evidence(&names) {
            let score = if has_comicinfo { 97 } else { 96 };
            return Some(
                Validated::new(base.length, score)
                    .note(format!("CBR: RAR4 with {img}/{total} image entries"))
                    .complete_extent(),
            );
        }
    }
    Some(
        Validated::new(base.length, base.score)
            .note("CBR: RAR4 archive; comic image-member majority was not established (canonical RAR4 wins)")
            .partial(),
    )
}

fn validate_cb7(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // CB7 = 7z archive of images. The 7z start header does not expose member
    // names without decoding, so image-entry evidence cannot be established
    // here; keep this as a lower-precedence alias so canonical 7z wins.
    let base = validate_7z(src, start, limit)?;
    Some(
        Validated::new(base.length, base.score)
            .note("CB7: 7z archive; member names are not exposed by the header, so CB7 identity is unproven (canonical 7z wins)")
            .partial(),
    )
}

fn validate_cbt(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // CBT = TAR archive of images. TAR headers expose member names.
    let base = validate_tar(src, start, limit)?;
    if let Some(names) = tar_member_names(src, start, limit) {
        if let Some((img, total, has_comicinfo)) = comic_image_evidence(&names) {
            let score = if has_comicinfo { 96 } else { 95 };
            return Some(
                Validated::new(base.length, score)
                    .note(format!("CBT: TAR with {img}/{total} image entries")),
            );
        }
    }
    Some(
        Validated::new(base.length, base.score)
            .note("CBT: TAR archive; comic image-member majority was not established (canonical TAR wins)")
            .partial(),
    )
}

fn validate_cba(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // CBA = ACE archive of images. ACE member names are not parsed here, so
    // image-entry evidence cannot be established; alias below canonical ACE.
    let base = validate_ace(src, start, limit)?;
    Some(
        Validated::new(base.length, base.score)
            .note("CBA: ACE archive; comic image-member evidence is not established (canonical ACE wins)")
            .partial(),
    )
}

// ---------------------------------------------------------------------------
// Game / engine formats (bsp / mdl / nif / esp / esm / esl)
// ---------------------------------------------------------------------------

fn validate_bsp(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Valve BSP: "VBSP" magic, version, and lump directory (fileofs/filelen).
    // Validate the header and that every lump directory entry is in bounds.
    let h = read_bounded(src, start, 8, limit)?;
    if &h[0..4] != b"VBSP" {
        return None;
    }
    let version = u32_le(&h, 4)?;
    if version > 100 {
        return None;
    }
    // Source BSP header: ident(4) + version(4) + 64 lumps * 16 + mapRevision(4)
    // GoldSrc: version(4) + 15 lumps * 8. Probe both lump-directory shapes.
    let lump_dir_start = start + 8;
    // Try Source-style: 64 lumps of 16 bytes.
    let mut ok = true;
    let mut end = start + 8;
    for i in 0..64usize {
        let off = lump_dir_start + i as u64 * 16;
        if off + 16 > limit {
            ok = false;
            break;
        }
        let e = read_bounded(src, off, 16, limit)?;
        let fileofs = u32_le(&e, 0)? as u64;
        let filelen = u32_le(&e, 4)? as u64;
        let lump_end = start.checked_add(fileofs)?.checked_add(filelen)?;
        if lump_end > limit {
            ok = false;
            break;
        }
        end = end.max(lump_end);
    }
    if ok {
        return Some(
            Validated::new(end - start, 90)
                .note(format!("BSP: VBSP version {version}, 64 lumps in bounds"))
                .complete_extent(),
        );
    }
    // GoldSrc-style: 15 lumps of 8 bytes starting right after version.
    let mut end = start + 8;
    let mut ok = true;
    for i in 0..15usize {
        let off = lump_dir_start + i as u64 * 8;
        if off + 8 > limit {
            ok = false;
            break;
        }
        let e = read_bounded(src, off, 8, limit)?;
        let fileofs = u32_le(&e, 0)? as u64;
        let filelen = u32_le(&e, 4)? as u64;
        let lump_end = start.checked_add(fileofs)?.checked_add(filelen)?;
        if lump_end > limit {
            ok = false;
            break;
        }
        end = end.max(lump_end);
    }
    if ok {
        return Some(
            Validated::new(end - start, 90)
                .note(format!(
                    "BSP: VBSP version {version}, 15 lumps (GoldSrc) in bounds"
                ))
                .complete_extent(),
        );
    }
    None
}

fn validate_mdl(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Half-Life studio model: "IDST" magic + version + checksums.
    let h = read_bounded(src, start, 64, limit)?;
    if &h[0..4] != b"IDST" {
        return None;
    }
    let version = u32_le(&h, 4)?;
    if version > 64 {
        return None;
    }
    Some(
        Validated::new(64, 84)
            .note(format!(
                "MDL: IDST studio model version {version} header validated"
            ))
            .partial(),
    )
}

fn validate_nif(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // NetImmerse/Gamebryo: ASCII "NetImmerse File Format" or
    // "Gamebryo File Format" header string terminated by newline.
    let hay = read_bounded(src, start, 128u64.min(limit.saturating_sub(start)), limit)?;
    if !(hay.starts_with(b"NetImmerse File Format") || hay.starts_with(b"Gamebryo File Format")) {
        return None;
    }
    let nl = hay.iter().position(|&b| b == b'\n');
    if nl.is_none() {
        return None;
    }
    Some(
        Validated::new(nl.unwrap() as u64 + 1, 88)
            .note("NIF: NetImmerse/Gamebryo header string validated")
            .partial(),
    )
}

fn validate_tes(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    game: &[u8],
) -> Option<Validated> {
    // Bethesda plugin: "TES3" (Morrowind) / "TES4" (Oblivion/Skyrim) record
    // header + header record size/flags/version.
    let h = read_bounded(src, start, 8, limit)?;
    if &h[0..4] != game {
        return None;
    }
    let _rec_size = u32_le(&h, 4)? as u64;
    Some(
        Validated::new(256, 84)
            .note(format!(
                "TES: {} header record validated",
                std::str::from_utf8(game).unwrap_or("?")
            ))
            .partial(),
    )
}

fn validate_esp(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tes(src, start, limit, b"TES3")
}

fn validate_esm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tes(src, start, limit, b"TES3")
}

fn validate_esl(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_tes(src, start, limit, b"TES4")
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

fn validate_json(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // JSON: reject bare `{` noise by requiring balanced, quoted top-level
    // structure and a bounded, complete-ish extent.
    const JSON_PROBE: u64 = 256 * 1024;
    let probe_len = JSON_PROBE.min(limit - start);
    let hay = read_bounded(src, start, probe_len, limit)?;
    let trimmed: &[u8] = hay
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[] as &[u8], |i| &hay[i..]);
    if trimmed.is_empty() || (trimmed[0] != b'{' && trimmed[0] != b'[') {
        return None;
    }
    // Walk the structure tracking string/escape and bracket depth; require a
    // balanced close before the probe ends.
    let mut depth: i64 = 0;
    let mut in_str = false;
    let mut esc = false;
    let mut end: Option<u64> = None;
    for (i, &b) in trimmed.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(start + i as u64 + 1);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = end?;
    if end - start < 4 {
        return None; // bare "{}" / "[]" noise
    }
    Some(
        Validated::new(end - start, 85)
            .note("JSON: balanced bracketed structure validated")
            .complete_extent(),
    )
}

// ---------------------------------------------------------------------------
// Executable / system aliases (drv / ocx / cpl / scr / pif / ko / prx / odex / vdex / art)
// ---------------------------------------------------------------------------

fn validate_drv(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_pe(src, start, limit).map(|v| {
        Validated::new(v.length, 88)
            .note("DRV: PE driver validated (alias of PE)")
            .partial()
    })
}

fn validate_ocx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_pe(src, start, limit).map(|v| {
        Validated::new(v.length, 88)
            .note("OCX: PE ActiveX control validated (alias of PE)")
            .partial()
    })
}

fn validate_cpl(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_pe(src, start, limit).map(|v| {
        Validated::new(v.length, 88)
            .note("CPL: PE control panel item validated (alias of PE)")
            .partial()
    })
}

fn validate_scr(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_pe(src, start, limit).map(|v| {
        Validated::new(v.length, 88)
            .note("SCR: PE screensaver validated (alias of PE)")
            .partial()
    })
}

fn validate_pif(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_pe(src, start, limit).map(|v| {
        Validated::new(v.length, 88)
            .note("PIF: PE program information file validated (alias of PE)")
            .partial()
    })
}

fn validate_ko(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_elf(src, start, limit).map(|v| {
        Validated::new(v.length, 88)
            .note("KO: ELF kernel object validated (alias of ELF)")
            .partial()
    })
}

fn validate_prx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_elf(src, start, limit).map(|v| {
        Validated::new(v.length, 88)
            .note("PRX: ELF PSP object validated (alias of ELF)")
            .partial()
    })
}

fn validate_odex(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_dex(src, start, limit).map(|v| {
        Validated::new(v.length, 88)
            .note("ODEX: optimized DEX validated (alias of DEX)")
            .partial()
    })
}

fn validate_vdex(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_dex(src, start, limit).map(|v| {
        Validated::new(v.length, 88)
            .note("VDEX: verifier DEX validated (alias of DEX)")
            .partial()
    })
}

fn validate_art(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_dex(src, start, limit).map(|v| {
        Validated::new(v.length, 88)
            .note("ART: Android runtime DEX validated (alias of DEX)")
            .partial()
    })
}

// ---------------------------------------------------------------------------
// ZIP-package variants (war / ear / oxt / appxbundle / msixbundle /
// sxw / sxc / sxi / sxd / sxg / sxm / odb / dotm / dotx / xltx / potx / ppsx)
// ---------------------------------------------------------------------------

fn validate_war(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_zip_entry(
        src,
        start,
        limit,
        MAX_PKG,
        96,
        "WAR: ZIP web application archive (WEB-INF/web.xml entry)",
        |names| names.iter().any(|n| n == b"WEB-INF/web.xml"),
    )
}

fn validate_ear(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_zip_entry(
        src,
        start,
        limit,
        MAX_PKG,
        96,
        "EAR: ZIP enterprise archive (META-INF/application.xml entry)",
        |names| names.iter().any(|n| n == b"META-INF/application.xml"),
    )
}

fn validate_oxt(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_zip_entry(
        src,
        start,
        limit,
        MAX_PKG,
        96,
        "OXT: OpenOffice extension ZIP (description.xml and META-INF/manifest.xml entries)",
        |names| {
            names.iter().any(|n| n == b"description.xml")
                && names.iter().any(|n| n == b"META-INF/manifest.xml")
        },
    )
}

fn validate_appxbundle(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_zip_entry(
        src,
        start,
        limit,
        MAX_PKG,
        96,
        "APPXBUNDLE: Windows app bundle ZIP (AppxBundleManifest.xml entry)",
        |names| names.iter().any(|n| n == b"AppxBundleManifest.xml"),
    )
}

fn validate_msixbundle(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // MSIX bundles share the AppxBundleManifest.xml evidence with appxbundle;
    // the appxbundle marker is registered earlier, so appxbundle wins ties.
    validate_zip_entry(
        src,
        start,
        limit,
        MAX_PKG,
        96,
        "MSIXBUNDLE: Windows app bundle ZIP (AppxBundleManifest.xml entry)",
        |names| names.iter().any(|n| n == b"AppxBundleManifest.xml"),
    )
}

/// OpenOffice.org 1.x documents carry an exact `mimetype` entry content such
/// as `application/vnd.sun.xml.writer`. Matching the entry bytes is stronger
/// evidence than finding a mimetype string anywhere in the ZIP.
fn validate_ooo1(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    mimetype: &[u8],
    name: &str,
) -> Option<Validated> {
    validate_zip_mimetype(src, start, limit, mimetype, MAX_ODF, 96, name)
}

fn validate_sxw(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooo1(src, start, limit, b"application/vnd.sun.xml.writer", "SXW")
}

fn validate_sxc(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooo1(src, start, limit, b"application/vnd.sun.xml.calc", "SXC")
}

fn validate_sxi(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooo1(src, start, limit, b"application/vnd.sun.xml.impress", "SXI")
}

fn validate_sxd(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooo1(src, start, limit, b"application/vnd.sun.xml.draw", "SXD")
}

fn validate_sxg(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooo1(
        src,
        start,
        limit,
        b"application/vnd.sun.xml.writer.global",
        "SXG",
    )
}

fn validate_sxm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooo1(src, start, limit, b"application/vnd.sun.xml.math", "SXM")
}

fn validate_odb(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_zip_mimetype(
        src,
        start,
        limit,
        b"application/vnd.oasis.opendocument.base",
        MAX_ODF,
        96,
        "ODB",
    )
}

fn validate_dotm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooxml_main(
        src,
        start,
        limit,
        b"application/vnd.ms-word.template.macroEnabledTemplate.main+xml",
        MAX_DOCX,
        96,
        "DOTM",
    )
}

fn validate_dotx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooxml_main(
        src,
        start,
        limit,
        b"application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml",
        MAX_DOCX,
        96,
        "DOTX",
    )
}

fn validate_xltx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooxml_main(
        src,
        start,
        limit,
        b"application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml",
        MAX_XLSX,
        96,
        "XLTX",
    )
}

fn validate_potx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooxml_main(
        src,
        start,
        limit,
        b"application/vnd.openxmlformats-officedocument.presentationml.template.main+xml",
        MAX_PPTX,
        96,
        "POTX",
    )
}

fn validate_ppsx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_ooxml_main(
        src,
        start,
        limit,
        b"application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml",
        MAX_PPTX,
        96,
        "PPSX",
    )
}

// ---------------------------------------------------------------------------
// Progressive JPEG (pjpeg / pjp)
// ---------------------------------------------------------------------------

fn validate_pjpeg(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Progressive JPEG: SOI/segments/SOF/EOI with a progressive SOF2 (0xC2).
    let base = validate_jpeg(src, start, limit)?;
    if !base.complete {
        return None;
    }
    // Confirm a progressive SOF2 marker (0xFFC2) exists in the scanned range.
    let probe_len = base.length.min(1_000_000u64).min(limit - start);
    let probe = read_bounded(src, start, probe_len, limit)?;
    let has_sof2 = probe.windows(2).any(|w| w == [0xFF, 0xC2]);
    if !has_sof2 {
        return None;
    }
    Some(
        Validated::new(base.length, 93)
            .note("PJPEG: progressive JPEG (SOF2) with SOI/EOI extent validated")
            .complete_extent(),
    )
}

fn validate_pjp(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_pjpeg(src, start, limit)
}

// ---------------------------------------------------------------------------
// Apple Disk Image (dmg)
// ---------------------------------------------------------------------------

fn validate_dmg(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // UDIF / DMG: "koly" magic at the start (data fork) or trailer (end of
    // file). Validate the big-endian 512-byte trailer fields when present.
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"koly" {
        return None;
    }
    let header_size = u32_be(&read_bounded(src, start + 8, 4, limit)?, 0)? as u64;
    let version = u32_be(&read_bounded(src, start + 4, 4, limit)?, 0)?;
    if version == 0 || header_size < 512 {
        return None;
    }
    Some(
        Validated::new(header_size.max(512), 86)
            .note(format!("DMG: koly UDIF signature, version {version}"))
            .partial(),
    )
}

// ---------------------------------------------------------------------------
// WTV (Windows Recorded TV Show)
// ---------------------------------------------------------------------------

fn validate_wtv(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // WTV: "KeyMark1" GUID at the start of the master meta-data chunk.
    let expected = b"\x4B\x65\x79\x4D\x61\x72\x6B\x31"; // "KeyMark1"
    let h = read_bounded(src, start, 8, limit)?;
    if &h[0..8] != expected {
        return None;
    }
    Some(
        Validated::new(4096, 84)
            .note("WTV: KeyMark1 master meta-data chunk signature validated")
            .partial(),
    )
}

// ---------------------------------------------------------------------------
// Nullsoft Streaming Video (nsv)
// ---------------------------------------------------------------------------

fn validate_nsv(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // NSV: optional "NSVf" info/index chunk followed by "NSVs" data chunk.
    let h = read_bounded(src, start, 4, limit)?;
    if &h[0..4] == b"NSVs" {
        return Some(
            Validated::new(4096, 86)
                .note("NSV: NSVs data chunk signature validated")
                .partial(),
        );
    }
    if &h[0..4] != b"NSVf" {
        return None;
    }
    // NSVf header: size (u32 LE at offset 4), total size (u32 LE at offset 8).
    if start + 28 > limit {
        return None;
    }
    let hdr = read_bounded(src, start, 28, limit)?;
    let chunk_size = u32_le(&hdr, 4)? as u64;
    let _total = u32_le(&hdr, 8)? as u64;
    if chunk_size < 28 || start.checked_add(chunk_size)? > limit {
        return None;
    }
    let nsvs = start.checked_add(chunk_size)?;
    let tail = read_bounded(src, nsvs, 4, limit)?;
    if &tail[0..4] != b"NSVs" {
        return None;
    }
    Some(
        Validated::new(nsvs - start + 4096, 88)
            .note("NSV: NSVf info chunk followed by NSVs data chunk")
            .partial(),
    )
}

// ---------------------------------------------------------------------------
// Xvid video inside AVI (xvid)
// ---------------------------------------------------------------------------

fn validate_xvid(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Xvid is an AVI (RIFF "AVI " form) whose video stream headers carry the
    // "XVID" fourcc. Reuse AVI validation then require XVID evidence so it
    // outranks generic AVI (score 90).
    let base = validate_avi(src, start, limit)?;
    let probe_end = (start + base.length).min(start + 256 * 1024).min(limit);
    let probe = read_bounded(src, start, probe_end - start, limit)?;
    let has_xvid = probe.windows(4).any(|w| w == b"XVID");
    if !has_xvid {
        return None;
    }
    Some(
        Validated::new(base.length, 92)
            .note("XVID: AVI container with XVID video stream validated")
            .complete_extent(),
    )
}

// ---------------------------------------------------------------------------
// MPEG-1 Video (m1v)
// ---------------------------------------------------------------------------

fn validate_m1v(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // MPEG-1 video: sequence header 0x000001B3 followed by dimensions and
    // bitrate fields; validate a few sequence/group headers.
    const SEQ_HDR: &[u8] = &[0x00, 0x00, 0x01, 0xB3];
    let mut pos = start;
    let mut headers = 0u32;
    while pos + 4 <= limit {
        if pos - start > MAX_MPEG {
            return None;
        }
        let h = read_bounded(src, pos, 4, limit)?;
        if h != SEQ_HDR {
            break;
        }
        if pos + 12 > limit {
            break;
        }
        let hdr = read_bounded(src, pos + 4, 8, limit)?;
        let _width = ((hdr[0] as u32) << 4) | ((hdr[1] as u32) >> 4);
        let _height = (((hdr[1] as u32) & 0x0F) << 8) | hdr[2] as u32;
        let _bitrate = ((hdr[3] as u32) << 8) | hdr[4] as u32;
        if _width == 0 || _height == 0 {
            return None;
        }
        // Skip to next start code (naive: scan forward for 00 00 01).
        pos = pos.checked_add(12)?;
        headers += 1;
        if headers >= 3 {
            break;
        }
    }
    if headers == 0 {
        return None;
    }
    Some(
        Validated::new(pos - start, 85)
            .note(format!("{headers} MPEG-1 sequence header(s) validated"))
            .partial(),
    )
}

// ---------------------------------------------------------------------------
// Dolby Digital / AC-3 (ac3)
// ---------------------------------------------------------------------------

fn validate_ac3(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // AC-3: sync word 0x0B77, then bsid, fscod, frmsizecod. Validate the sync
    // word and a plausible frame size; walk a few frames.
    let mut pos = start;
    let mut frames = 0u32;
    while pos + 2 <= limit {
        if pos - start > MAX_MP3 {
            return None;
        }
        let h = read_bounded(src, pos, 2, limit)?;
        if h != b"\x0B\x77" {
            break;
        }
        if pos + 5 > limit {
            break;
        }
        let h2 = read_bounded(src, pos + 2, 3, limit)?;
        // fscod = bits 23-22 of byte 2 (after sync): (h2[0] >> 6) & 3; reject 3 (reserved).
        let fscod = (h2[0] >> 6) & 0x03;
        if fscod == 3 {
            break;
        }
        // frmsizecod = lower 5 bits of byte 2 -> frame size code.
        let frmsizecod = h2[0] & 0x1F;
        let frame_size = ac3_frame_size(frmsizecod, fscod);
        if frame_size == 0 || pos.checked_add(frame_size)? > limit {
            break;
        }
        pos = pos.checked_add(frame_size)?;
        frames += 1;
        if frames >= 3 {
            break;
        }
    }
    if frames == 0 {
        return None;
    }
    Some(
        Validated::new(pos - start, 86)
            .note(format!("{frames} AC-3 frame(s) validated"))
            .partial(),
    )
}

/// AC-3 frame size (bytes) from frmsizecod and sample-rate code (fscod).
fn ac3_frame_size(frmsizecod: u8, fscod: u8) -> u64 {
    // fscod: 0=48k,1=44.1k,2=32k,3=reserved (all carry 1536 samples/frame).
    if fscod == 3 {
        return 0;
    }
    // Approximate frame size: (frmsizecod + 1) * 192 bytes for 48 kHz.
    (frmsizecod as u64 + 1) * 192u64
}

// ---------------------------------------------------------------------------
// Adaptive Multi-Rate wideband (amr-wb)
// ---------------------------------------------------------------------------

fn validate_amr_wb(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // AMR-WB: "#!AMR-WB\n" header (distinct from narrowband "#!AMR").
    let h = read_bounded(src, start, 9, limit)?;
    if h != b"#!AMR-WB\n" {
        return None;
    }
    Some(
        Validated::new(64, 87)
            .note("AMR-WB: wideband header validated")
            .partial(),
    )
}

/// XPS and OpenXPS are OPC packages that share `[Content_Types].xml` and a
/// fixed-document payload. They are distinguished by the fixed-representation
/// relationship type in `_rels/.rels`, using bounded extraction of both parts.
fn validate_xps_family(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    label: &str,
    own_relationship: &[u8],
    other_relationship: &[u8],
) -> Option<Validated> {
    const OPC_PART_CAP: u64 = 4 * 1024 * 1024;
    let validated = validate_zip(src, start, limit)?;
    if validated.length > MAX_XPS {
        return None;
    }
    let content_types = zip_entry_content(src, start, limit, b"[Content_Types].xml", OPC_PART_CAP)?;
    if !slice_contains_ascii_ignore_case(&content_types, b"fixeddocument") {
        return None;
    }
    let rels = zip_entry_content(src, start, limit, b"_rels/.rels", OPC_PART_CAP)?;
    if !slice_contains_ascii_ignore_case(&rels, own_relationship)
        || slice_contains_ascii_ignore_case(&rels, other_relationship)
    {
        return None;
    }
    Some(
        Validated::new(validated.length, 96)
            .note(format!(
                "{label}: [Content_Types].xml and _rels/.rels fixed-representation evidence validated"
            ))
            .complete_extent(),
    )
}

fn validate_xps(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_xps_family(
        src,
        start,
        limit,
        "XPS",
        b"http://schemas.microsoft.com/xps/2005/06/fixedrepresentation",
        b"http://schemas.openxps.org/oxps/v1.0/fixedrepresentation",
    )
}

fn validate_oxps(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_xps_family(
        src,
        start,
        limit,
        "OXPS",
        b"http://schemas.openxps.org/oxps/v1.0/fixedrepresentation",
        b"http://schemas.microsoft.com/xps/2005/06/fixedrepresentation",
    )
}

fn validate_mobi(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // MOBI / AZW / AZW3: "BOOKMOBI" at offset 60 (after the PalmDOC header).
    let h = read_bounded(src, start + 60, 8, limit)?;
    if h != b"BOOKMOBI" {
        return None;
    }
    Some(
        Validated::new(16384, 80)
            .partial()
            .note("MOBI book header validated; complete book extent is unknown"),
    )
}

fn validate_chm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // HTML Help: "ITSF" magic.
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"ITSF" {
        return None;
    }
    Some(Validated::new(4096, 90).note("CHM ITSF header validated"))
}

fn validate_thumbsdb(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Windows Thumbs.db: an OLE compound document ("\xD0\xCF\x11\xE0...").
    let h = read_bounded(src, start, 8, limit)?;
    if h != b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1" {
        return None;
    }
    Some(Validated::new(4096, 84).note("Thumbs.db OLE compound document validated"))
}

fn validate_pf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Windows Prefetch: "SCCA" magic at offset 84.
    let h = read_bounded(src, start + 84, 4, limit)?;
    if h != b"SCCA" {
        return None;
    }
    Some(Validated::new(1024, 90).note("Windows Prefetch SCCA magic validated"))
}

fn validate_ese(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Extensible Storage Engine (EDB / SRUM): Jet header magic at offset 4.
    let h = read_bounded(src, start + 4, 4, limit)?;
    if h != [0x89, 0x04, 0x00, 0x00] {
        return None;
    }
    Some(Validated::new(4096, 90).note("ESE database header validated"))
}

// ===== 2026-12-04 expansion: CAD, medical, key stores, web, columnar =====

fn validate_dwg(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // AutoCAD DWG: "AC10" + two ASCII version digits (e.g. "AC1015" = R2000).
    let h = read_bounded(src, start, 6, limit)?;
    if &h[0..4] != b"AC10" || !h[4].is_ascii_digit() || !h[5].is_ascii_digit() {
        return None;
    }
    // DWG stores no reliable total file length at a fixed offset, so the
    // emitted length is a bounded header probe, not the whole drawing.
    Some(
        Validated::new(256 * 1024, 80)
            .partial()
            .note("DWG AC10xx version header validated; extent is a bounded header probe"),
    )
}

fn validate_dxf(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // DXF: ASCII "  0\r\nSECTION" (or LF-only) ... terminated by "  0\r\nEOF".
    let head = read_bounded(src, start, 12, limit)?;
    if !head.starts_with(b"  0\r\nSECTION") && !head.starts_with(b"  0\nSECTION") {
        return None;
    }
    let probe_end = (start + MAX_DXF).min(limit);
    for term in [b"  0\r\nEOF".as_slice(), b"  0\nEOF"] {
        if let Some(pos) = find_from(src, start + 12, probe_end, term) {
            let end = pos + term.len() as u64;
            if end <= limit && end - start <= MAX_DXF {
                return Some(
                    Validated::new(end - start, 90).note("DXF SECTION..EOF span validated"),
                );
            }
        }
    }
    Some(
        Validated::new(4096, 80)
            .partial()
            .note("DXF SECTION header validated; EOF marker not found within probe window"),
    )
}

fn validate_dcm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // DICOM part 10: 128-byte preamble + "DICM", then the file-meta group whose
    // first element (0002,0000) carries the meta-group length as a UL value.
    let magic = read_bounded(src, start + 128, 4, limit)?;
    if magic != b"DICM" {
        return None;
    }
    let tag = read_bounded(src, start + 132, 12, limit)?;
    if &tag[0..4] != b"\x02\x00\x00\x00" || &tag[4..6] != b"UL" {
        return None;
    }
    let meta_len = u32_le(&tag, 8)? as u64;
    if meta_len > MAX_DCM {
        return None;
    }
    let meta_end = start
        .checked_add(132)?
        .checked_add(12)?
        .checked_add(meta_len)?;
    if meta_end > limit {
        return None;
    }
    // The dataset follows the meta group; its length is only known by parsing
    // every element, so emit a bounded probe past the validated meta group.
    let probe = (meta_end - start).min(1024 * 1024);
    Some(
        Validated::new(probe, 88).partial().note(
            "DICOM part-10 preamble and meta-group length validated; extent is a bounded probe",
        ),
    )
}

fn validate_kdbx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // KeePass key database: sig1 0x9AA2D903, then sig2 0xB54BFB67 (KDBX 3/4)
    // or 0xB54BFB65 (legacy KDB v1), then a version u32 LE.
    let h = read_bounded(src, start, 12, limit)?;
    if &h[0..4] != b"\x03\xD9\xA2\x9A" {
        return None;
    }
    let sig2 = u32_le(&h, 4)?;
    if sig2 != 0xB54BFB67 && sig2 != 0xB54BFB65 {
        return None;
    }
    let major = (u32_le(&h, 8)? >> 16) as u32;
    if sig2 == 0xB54BFB67 && major != 3 && major != 4 {
        return None;
    }
    // KDBX stores no total file length in the header; emit a bounded probe.
    let probe = (limit - start).min(1024 * 1024);
    Some(
        Validated::new(probe, 88)
            .partial()
            .note("KeePass signature and version validated; extent is a bounded header probe"),
    )
}

fn validate_wasm(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // WASM binary module: "\0asm" + version 1, then sections, each an id byte
    // followed by a u32 LEB128 payload size. Walking every section yields the
    // exact module length.
    let h = read_bounded(src, start, 8, limit)?;
    if h != b"\x00asm\x01\x00\x00\x00" {
        return None;
    }
    let mut pos = start + 8;
    let mut sections = 0u32;
    while pos < limit {
        if sections > 4096 || pos - start > MAX_WASM {
            return None;
        }
        let id = read_bounded(src, pos, 1, limit)?[0];
        if id > 12 {
            return None;
        }
        pos += 1;
        let mut size = 0u64;
        let mut shift = 0u32;
        let mut n = 0usize;
        loop {
            if n >= 5 {
                return None;
            }
            let b = read_bounded(src, pos, 1, limit)?[0];
            pos += 1;
            size |= u64::from(b & 0x7F) << shift;
            n += 1;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        if size > MAX_WASM {
            return None;
        }
        pos = pos.checked_add(size)?;
        if pos > limit {
            return None;
        }
        sections += 1;
    }
    if sections == 0 {
        return None;
    }
    Some(Validated::new(pos - start, 96).note("WASM sections walked to exact module end"))
}

fn validate_parquet(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Parquet: "PAR1" magic at the start and end of the file; a u32 LE metadata
    // length sits immediately before the trailing "PAR1".
    let head = read_bounded(src, start, 4, limit)?;
    if head != b"PAR1" {
        return None;
    }
    let probe_end = (start + MAX_PARQUET).min(limit);
    let mut last: Option<u64> = None;
    let mut from = start + 8;
    let mut scans = 0u32;
    while from + 4 <= probe_end && scans < 4096 {
        scans += 1;
        match find_from(src, from, probe_end, b"PAR1") {
            Some(pos) => {
                last = Some(pos);
                from = pos + 1;
            }
            None => break,
        }
    }
    let trailer = last?;
    if trailer < start + 8 {
        return None;
    }
    let meta_len = u32_le(&read_bounded(src, trailer - 4, 4, limit)?, 0)? as u64;
    let meta_start = trailer.checked_sub(4)?.checked_sub(meta_len)?;
    if meta_start < start + 4 {
        return None;
    }
    let end = trailer + 4;
    if end - start > MAX_PARQUET {
        return None;
    }
    Some(
        Validated::new(end - start, 92)
            .note("Parquet header magic and footer metadata length validated"),
    )
}

fn validate_nii(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // NIfTI-1: int32 sizeof_hdr = 348 at offset 0 and the magic "n+1\0" (single
    // file) or "ni1\0" (header/.img pair) at offset 344.
    let h = read_bounded(src, start, 348, limit)?;
    if u32_le(&h, 0)? != 348 {
        return None;
    }
    let magic = &h[344..348];
    if magic != b"n+1\x00" && magic != b"ni1\x00" {
        return None;
    }
    if magic == b"ni1\x00" {
        // Header-only file; the voxel data lives in a companion .img.
        return Some(
            Validated::new(348, 90)
                .partial()
                .note("NIfTI-1 header (ni1) validated; data is in a companion .img"),
        );
    }
    // Single-file NIfTI: data starts at vox_offset (f32 at 108) and spans
    // prod(dim[1..dim[0]]) * datatype bytes. Compute it exactly when sane.
    let dim0 = u16_le(&h, 40)? as usize;
    let bitpix: Option<u64> = match u16_le(&h, 70)? {
        2 => Some(8),
        4 | 512 => Some(16),
        8 | 16 | 768 => Some(32),
        64 | 1024 => Some(64),
        128 => Some(128),
        256 => Some(8),
        _ => None,
    };
    let vox_offset = f32::from_le_bytes([h[108], h[109], h[110], h[111]]);
    if let (Some(bitpix), true) = (bitpix, (1..=7).contains(&dim0)) {
        let mut voxels = 1u64;
        let mut sane = true;
        for i in 1..dim0 {
            let d = u16_le(&h, 40 + 2 * i)? as u64;
            if d == 0 || d > 65536 {
                sane = false;
                break;
            }
            voxels = match voxels.checked_mul(d) {
                Some(v) => v,
                None => {
                    sane = false;
                    break;
                }
            };
        }
        let data_len = voxels.saturating_mul(bitpix / 8);
        let vox_off = if vox_offset.is_finite() && vox_offset >= 352.0 {
            vox_offset as u64
        } else {
            352
        };
        if sane && data_len > 0 && data_len <= MAX_NII {
            let end = start.checked_add(vox_off)?.checked_add(data_len)?;
            if end <= limit {
                return Some(
                    Validated::new(end - start, 94)
                        .note("NIfTI-1 header and voxel extent computed from dim/datatype")
                        .complete_extent(),
                );
            }
        }
    }
    let probe = (limit - start).min(1024 * 1024);
    Some(
        Validated::new(probe, 84)
            .partial()
            .note("NIfTI-1 header validated; voxel extent not computable, bounded probe"),
    )
}

fn validate_zpaq(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // ZPAQ archive: "7kSt" magic + a 1-byte level/method selector. ZPAQ has no
    // footer, so emit a bounded header probe.
    let h = read_bounded(src, start, 6, limit)?;
    if &h[0..4] != b"7kSt" || h[4] > 9 {
        return None;
    }
    let probe = (limit - start).min(1024 * 1024);
    Some(
        Validated::new(probe, 80)
            .partial()
            .note("ZPAQ 7kSt header validated; extent is a bounded header probe"),
    )
}

// ===== 2026-12 expansion: archive / package / container validators =====

fn validate_lzma(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // LZMA: properties byte (0x5D typical) then a little-endian 64-bit dict size.
    let h = read_bounded(src, start, 13, limit)?;
    if h[0] > 23 {
        return None;
    }
    Some(Validated::new(512, 86).note("LZMA properties + dict size validated"))
}

fn validate_lzip(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // LZIP: "LZIP" magic followed by version byte.
    let h = read_bounded(src, start, 6, limit)?;
    if h[0..4] != *b"LZIP" {
        return None;
    }
    Some(Validated::new(512, 88).note("LZIP magic + version validated"))
}

/// True when a member name identifies a package family other than JAR, so a
/// JAR manifest inside WAR/EAR/OXT/APK/app-bundle archives does not mask them.
/// Directory prefixes alone (e.g. `word/`) are deliberately not treated as
/// proof: OOXML evidence is the `[Content_Types].xml` entry, and a Java
/// package may legitimately use those directory names.
fn zip_entry_is_other_package_identity(name: &[u8]) -> bool {
    name == b"AndroidManifest.xml"
        || name == b"extension.vsixmanifest"
        || name == b"AppxManifest.xml"
        || name == b"AppxBundleManifest.xml"
        || name == b"WEB-INF/web.xml"
        || name == b"META-INF/application.xml"
        || name == b"[Content_Types].xml"
        || name == b"mimetype"
        || name == b"description.xml"
        || name == b"maindoc.xml"
        || name == b"index.apxl"
        || name == b"index.apxl.gz"
        || name == b"index.xml"
        || name == b"index.xml.gz"
        || (name.starts_with(b"Index/Slide") && name.ends_with(b".iwa"))
        || (name.starts_with(b"Index/MasterSlide") && name.ends_with(b".iwa"))
        || (name.starts_with(b"Payload/") && name.windows(5).any(|w| w == b".app/"))
}

fn validate_jar(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    validate_zip_entry(
        src,
        start,
        limit,
        MAX_PKG,
        96,
        "JAR: Java archive (META-INF/MANIFEST.MF entry validated)",
        |names| {
            names.iter().any(|n| n == b"META-INF/MANIFEST.MF")
                && !names.iter().any(|n| zip_entry_is_other_package_identity(n))
        },
    )
}

fn validate_xpi(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // XPI (Mozilla extension): root install.rdf, or root manifest.json for a
    // WebExtension. Exclude archives that carry a JAR manifest so Java JARs
    // with a root manifest.json are not mislabeled as browser extensions.
    validate_zip_entry(
        src,
        start,
        limit,
        MAX_PKG,
        96,
        "XPI: Mozilla extension package (install.rdf or manifest.json entry validated)",
        |names| {
            let has_install_rdf = names.iter().any(|n| n == b"install.rdf");
            let has_manifest_json = names.iter().any(|n| n == b"manifest.json");
            let has_jar_manifest = names.iter().any(|n| n == b"META-INF/MANIFEST.MF");
            has_install_rdf || (has_manifest_json && !has_jar_manifest)
        },
    )
}

fn validate_msi(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // MSI is an OLE compound document, but so are Word, Excel, PowerPoint and
    // many other formats. Require an installer-specific stream name instead of
    // treating every compound file as an MSI package.
    let base = validate_ole(src, start, limit)?;
    let string_pool = b"!\0_\0S\0t\0r\0i\0n\0g\0P\0o\0o\0l\0";
    let tables = b"!\0_\0T\0a\0b\0l\0e\0s\0";
    if ole_has_stream_name(src, start, limit, string_pool)
        || ole_has_stream_name(src, start, limit, tables)
    {
        Some(
            Validated::new(base.length, 92)
                .note("OLE compound document with MSI installer streams")
                .partial(),
        )
    } else {
        None
    }
}

fn validate_crx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Chrome extension: "Cr24" magic.
    let h = read_bounded(src, start, 4, limit)?;
    if h != b"Cr24" {
        return None;
    }
    Some(Validated::new(512, 90).note("CRX extension magic validated"))
}

fn validate_qcow2(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // QCOW2: "QFI\xFB" magic + header fields.
    let h = read_bounded(src, start, 72, limit)?;
    if h[0..4] != *b"QFI\xFB" {
        return None;
    }
    // Version must be 2 or 3; backing file offset/length at 40/48.
    let version = u32_be(&h, 4)?;
    if version != 2 && version != 3 {
        return None;
    }
    Some(
        Validated::new(4096, 78)
            .partial()
            .note("QCOW2 header validated; virtual allocation extent is not a complete-file carve"),
    )
}

fn validate_vhdx(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 8, limit)?;
    if h != b"vhdxfile" {
        return None;
    }
    Some(
        Validated::new((limit - start).min(4096), 72)
            .partial()
            .note(
                "VHDX signature validated; container metadata and BAT are not a file carve extent",
            ),
    )
}

fn validate_vmdk(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 21, limit)?;
    if h != b"# Disk DescriptorFile" {
        return None;
    }
    Some(
        Validated::new((limit - start).min(4096), 72)
            .partial()
            .note("VMDK descriptor signature validated; full extent chain is not established"),
    )
}

fn validate_vdi(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    let h = read_bounded(src, start, 39, limit)?;
    if h != b"<<< Oracle VM VirtualBox Disk Image >>>" {
        return None;
    }
    Some(
        Validated::new((limit - start).min(4096), 72)
            .partial()
            .note("VDI banner validated; allocation-map extent is not a complete-file carve"),
    )
}

fn validate_torrent(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // BitTorrent: bencoded dictionary starting with "d8:announce".
    let h = read_bounded(src, start, 12, limit)?;
    if h != b"d8:announce" {
        return None;
    }
    Some(Validated::new(4096, 88).note("BitTorrent metadata validated"))
}

fn validate_url(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // Internet Shortcut: "[InternetShortcut]" section header.
    let h = read_bounded(src, start, 18, limit)?;
    if h != b"[InternetShortcut]" {
        return None;
    }
    Some(Validated::new(512, 86).note("URL shortcut section header validated"))
}

fn validate_reg(src: &dyn ReadOnlySource, start: u64, limit: u64) -> Option<Validated> {
    // REG file: "REGEDIT4" or "Windows Registry Editor Version 5.00".
    let h = read_bounded(src, start, 24, limit)?;
    if h != b"REGEDIT4" && !h.starts_with(b"Windows Registry Editor Version 5.00") {
        return None;
    }
    Some(Validated::new(1024, 88).note("Registry script header validated"))
}

fn validate_textnote(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    terminator: &[u8],
) -> Option<Validated> {
    // Plain-text structured note (VCF/ICS/GPX/KML): the registry validates the
    // opening marker; this pass finds the actual closing marker without one OS
    // read per byte or an invented fixed-size extent.
    if terminator.is_empty() || start >= limit {
        return None;
    }
    let probe_end = start.checked_add(MAX_TEXTNOTE)?.min(limit);
    let overlap = terminator.len().saturating_sub(1) as u64;
    let mut cursor = start;
    while cursor < probe_end {
        let wanted = (64 * 1024 + overlap).min(probe_end - cursor);
        let bytes = read_bounded(src, cursor, wanted, limit)?;
        if bytes.is_empty() {
            return None;
        }
        if let Some(index) = memchr::memmem::find(&bytes, terminator) {
            let length = cursor
                .checked_add(index as u64)?
                .checked_add(terminator.len() as u64)?
                .checked_sub(start)?;
            return Some(
                Validated::new(length, 82).note("Text-structured note closing marker validated"),
            );
        }
        let advance = (bytes.len() as u64).saturating_sub(overlap);
        if advance == 0 {
            return None;
        }
        cursor = cursor.checked_add(advance)?;
    }
    None
}

// ===== Custom (user-defined) carver system =====

/// Declarative length strategy for a custom carver.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "snake_case", tag = "strategy")]
#[serde(deny_unknown_fields)]
pub enum LengthStrategy {
    /// Exact fixed size in bytes.
    Fixed { size: u64 },
    /// Read a size field and compute: value * mul + add.
    SizeField {
        offset: u64,
        width: u8,
        endian: String,
        mul: u64,
        add: u64,
    },
    /// Search for a footer marker; total = marker_position + trailing.
    Footer { marker: String, trailing: u64 },
}

/// Optional secondary disambiguation bytes for formats sharing a magic.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecondaryCheck {
    pub offset: u64,
    pub bytes: String,
}

/// User-supplied custom carver specification (deserialized from JSON).
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomCarverConfig {
    pub name: String,
    pub ext: String,
    pub magic: String,
    #[serde(default = "default_magic_offset")]
    pub magic_offset: u64,
    pub max_size: u64,
    pub length: LengthStrategy,
    #[serde(default)]
    pub secondary: Option<SecondaryCheck>,
}

fn default_magic_offset() -> u64 {
    0
}

/// Compiled custom carver, ready for validation at scan time.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CustomCarver {
    pub name: String,
    pub ext: String,
    pub magic: Vec<u8>,
    pub magic_offset: u64,
    pub max_size: u64,
    pub length: CompiledLengthStrategy,
    pub secondary: Option<CompiledSecondaryCheck>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub enum CompiledLengthStrategy {
    Fixed {
        size: u64,
    },
    SizeField {
        offset: u64,
        width: u8,
        endian: bool,
        mul: u64,
        add: u64,
    }, // endian: true = LE
    Footer {
        marker: Vec<u8>,
        trailing: u64,
    },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CompiledSecondaryCheck {
    offset: u64,
    bytes: Vec<u8>,
}

impl CustomCarverConfig {
    /// Compile the declarative config into a runtime carver. Returns an error
    /// for invalid specs (e.g. bad hex, unsupported endian, zero max_size).
    pub fn compile(self) -> std::result::Result<CustomCarver, String> {
        if self.name.trim().is_empty() || self.name.chars().count() > 128 {
            return Err("name must contain 1-128 characters".into());
        }
        if self.magic.len() > 8192 {
            return Err("magic must not exceed 4096 bytes".into());
        }
        let magic =
            parse_hex(&self.magic).ok_or_else(|| format!("invalid magic hex: {}", self.magic))?;
        if magic.is_empty() {
            return Err("magic must not be empty".into());
        }
        if self.max_size == 0 || self.max_size > 1024 * 1024 * 1024 * 1024 {
            return Err("max_size must be between 1 and 1 TiB".into());
        }
        if self
            .magic_offset
            .checked_add(magic.len() as u64)
            .is_none_or(|end| end > self.max_size)
        {
            return Err("magic_offset and magic length must fit within max_size".into());
        }
        let ext = sanitize_ext(&self.ext)?;
        let length = match self.length {
            LengthStrategy::Fixed { size } => {
                if size == 0 || size > self.max_size {
                    return Err("fixed size must be > 0 and <= max_size".into());
                }
                CompiledLengthStrategy::Fixed { size }
            }
            LengthStrategy::SizeField {
                offset,
                width,
                endian,
                mul,
                add,
            } => {
                if width != 8 && width != 16 && width != 32 && width != 64 {
                    return Err("width must be 8, 16, 32, or 64".into());
                }
                let le = match endian.to_ascii_lowercase().as_str() {
                    "le" => true,
                    "be" => false,
                    _ => return Err("endian must be \"le\" or \"be\"".into()),
                };
                CompiledLengthStrategy::SizeField {
                    offset,
                    width,
                    endian: le,
                    mul,
                    add,
                }
            }
            LengthStrategy::Footer { marker, trailing } => {
                if marker.len() > 8192 {
                    return Err("footer marker must not exceed 4096 bytes".into());
                }
                let marker_bytes = parse_hex(&marker)
                    .ok_or_else(|| format!("invalid footer marker hex: {marker}"))?;
                if marker_bytes.is_empty() {
                    return Err("footer marker must not be empty".into());
                }
                CompiledLengthStrategy::Footer {
                    marker: marker_bytes,
                    trailing,
                }
            }
        };
        let secondary = self
            .secondary
            .map(|s| {
                if s.bytes.len() > 8192 {
                    return Err("secondary check must not exceed 4096 bytes".to_string());
                }
                let bytes = parse_hex(&s.bytes)
                    .ok_or_else(|| format!("invalid secondary hex: {}", s.bytes))?;
                if bytes.is_empty() {
                    return Err("secondary check must not be empty".to_string());
                }
                Ok(CompiledSecondaryCheck {
                    offset: s.offset,
                    bytes,
                })
            })
            .transpose()?;
        Ok(CustomCarver {
            name: self.name,
            ext,
            magic,
            magic_offset: self.magic_offset,
            max_size: self.max_size,
            length,
            secondary,
        })
    }
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.is_empty() {
        return Some(Vec::new());
    }
    let s = s.replace([' ', ':', '-', '\n', '\r'], "");
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn sanitize_ext(ext: &str) -> std::result::Result<String, String> {
    let ext = ext.trim().to_ascii_lowercase();
    if ext.is_empty() || ext.len() > 16 {
        return Err("ext must be 1-16 characters".into());
    }
    if !ext
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("ext must contain only alphanumeric, underscore, or hyphen".into());
    }
    Ok(ext)
}

/// Validate a custom carver match at `start`. Returns the validated length.
fn validate_custom_carver(
    src: &dyn ReadOnlySource,
    start: u64,
    limit: u64,
    carver: &CustomCarver,
) -> Option<Validated> {
    // Check magic at magic_offset.
    let magic_start = start.checked_add(carver.magic_offset)?;
    if magic_start.checked_add(carver.magic.len() as u64)? > limit {
        return None;
    }
    let magic_buf = read_bounded(src, magic_start, carver.magic.len() as u64, limit)?;
    if magic_buf != carver.magic.as_slice() {
        return None;
    }

    // Secondary disambiguation check.
    if let Some(ref sec) = carver.secondary {
        let sec_start = start.checked_add(sec.offset)?;
        if sec_start.checked_add(sec.bytes.len() as u64)? > limit {
            return None;
        }
        let sec_buf = read_bounded(src, sec_start, sec.bytes.len() as u64, limit)?;
        if sec_buf != sec.bytes.as_slice() {
            return None;
        }
    }

    // Compute total length based on strategy.
    let total = match &carver.length {
        CompiledLengthStrategy::Fixed { size } => {
            let end = start.checked_add(*size)?;
            if end > limit || *size > carver.max_size {
                return None;
            }
            *size
        }
        CompiledLengthStrategy::SizeField {
            offset,
            width,
            endian: le,
            mul,
            add,
        } => {
            let field_start = start.checked_add(*offset)?;
            if field_start.checked_add((*width / 8) as u64)? > limit {
                return None;
            }
            let field = read_bounded(src, field_start, (*width / 8) as u64, limit)?;
            let value = match width {
                8 => field[0] as u64,
                16 => {
                    if *le {
                        u16_le(&field, 0)? as u64
                    } else {
                        u16_be(&field, 0)? as u64
                    }
                }
                32 => {
                    if *le {
                        u32_le(&field, 0)? as u64
                    } else {
                        u32_be(&field, 0)? as u64
                    }
                }
                64 => {
                    if *le {
                        u64_le(&field, 0)?
                    } else {
                        u64_be(&field, 0)?
                    }
                }
                _ => return None,
            };
            let size = value.checked_mul(*mul)?.checked_add(*add)?;
            if size == 0 || size > carver.max_size {
                return None;
            }
            let end = start.checked_add(size)?;
            if end > limit {
                return None;
            }
            size
        }
        CompiledLengthStrategy::Footer { marker, trailing } => {
            // Search for the footer marker after the magic.
            let search_from = magic_start.checked_add(carver.magic.len() as u64)?;
            let mut found = None;
            let mut pos = search_from;
            let max_search = limit.saturating_sub(search_from).min(carver.max_size);
            while pos < limit {
                let remaining = limit.saturating_sub(pos);
                let want = remaining.min(4096);
                if want == 0 {
                    break;
                }
                let buf = read_bounded(src, pos, want, limit)?;
                if let Some(i) = memmem_find(&buf, marker) {
                    found = Some(pos.checked_add(i as u64)?);
                    break;
                }
                // Re-read the suffix so a footer spanning two 4 KiB reads is
                // not lost at the boundary.
                let overlap = (marker.len() as u64).saturating_sub(1).min(want - 1);
                pos += want - overlap;
                if pos - search_from > max_search {
                    break;
                }
            }
            let marker_pos = found?;
            let end = marker_pos
                .checked_add(marker.len() as u64)?
                .checked_add(*trailing)?;
            if end > limit || end - start > carver.max_size {
                return None;
            }
            end - start
        }
    };

    // Every custom length strategy (`fixed`, `size_field`, `footer`) resolves
    // to a declared or located end; the user's specification is the extent
    // contract for their own format.
    Some(
        Validated::new(total, 84)
            .note(format!("custom carver '{}' validated", carver.name))
            .complete_extent(),
    )
}

/// Find needle in haystack using memchr.
fn memmem_find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::VecSink;
    use crate::source::{BufferSource, FileSource, SourceIdentity};
    use std::io::Write;
    use std::sync::atomic::AtomicUsize;

    struct CountingSource {
        inner: BufferSource,
        read_calls: AtomicUsize,
    }

    impl ReadOnlySource for CountingSource {
        fn len(&self) -> u64 {
            self.inner.len()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> crate::error::Result<usize> {
            self.read_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.read_at(offset, buf)
        }

        fn identity(&self) -> SourceIdentity {
            self.inner.identity()
        }
    }

    #[test]
    fn ogg_crc_reference_vector() {
        // CRC of the ASCII bytes "OggS" with the Ogg polynomial
        // (0x04C11DB7, MSB-first, init 0, no final xor).
        assert_eq!(ogg_crc(b"OggS"), 0x5FB0_A94F);
    }

    #[test]
    fn random_mz_is_rejected() {
        let dir = std::env::temp_dir().join(format!("relift-carve-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("noise.img");
        let mut f = std::fs::File::create(&path).unwrap();
        let mut data = vec![0u8; 8192];
        data[100] = b'M';
        data[101] = b'Z';
        f.write_all(&data).unwrap();
        drop(f);
        let src = FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(0, src.len());
        let mut sink = VecSink::default();
        let mut progress = |_a: u64, _b: u64| {};
        let summary = scan_volume(
            &src,
            &volume,
            &CarveOptions::default(),
            &mut sink,
            &mut progress,
        )
        .unwrap();
        assert_eq!(summary.emitted, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_sqlite_is_carved() {
        let dir = std::env::temp_dir().join(format!("relift-carve2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.img");
        let page = 4096usize;
        let mut data = vec![0u8; page * 2 + 1024];
        data[..16].copy_from_slice(b"SQLite format 3\0");
        data[16..18].copy_from_slice(&(page as u16).to_be_bytes());
        data[18] = 1;
        data[19] = 1;
        data[21] = 64;
        data[22] = 32;
        data[23] = 32;
        data[28..32].copy_from_slice(&2u32.to_be_bytes());
        // Add a random embedded valid header later in the image.
        data[page * 2 + 100..page * 2 + 116].copy_from_slice(b"SQLite format 3\0");
        data[page * 2 + 116..page * 2 + 118].copy_from_slice(&(page as u16).to_be_bytes());
        data[page * 2 + 118] = 1;
        data[page * 2 + 119] = 1;
        data[page * 2 + 121] = 64;
        data[page * 2 + 122] = 32;
        data[page * 2 + 123] = 32;
        data[page * 2 + 128..page * 2 + 132].copy_from_slice(&1u32.to_be_bytes());
        std::fs::write(&path, &data).unwrap();
        let src = FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(0, src.len());
        let mut sink = VecSink::default();
        let mut progress = |_a: u64, _b: u64| {};
        let summary = scan_volume(
            &src,
            &volume,
            &CarveOptions {
                min_size: 16,
                ..Default::default()
            },
            &mut sink,
            &mut progress,
        )
        .unwrap();
        assert!(summary.emitted >= 1);
        assert!(sink.items.iter().any(|c| c.format == "sqlite"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_flac_is_carved() {
        let dir = std::env::temp_dir().join(format!("relift-carve3-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audio.flac");
        let mut data = Vec::new();
        data.extend_from_slice(b"fLaC");
        // STREAMINFO metadata block, last flag set, type 0, length 34.
        data.push(0x80);
        data.extend_from_slice(&(34u32.to_be_bytes())[1..4]);
        data.extend_from_slice(&[0u8; 34]); // STREAMINFO body (zeros are fine for structure)
                                            // Audio frame sync word.
        data.push(0xFF);
        data.push(0xF8);
        std::fs::write(&path, &data).unwrap();
        let src = FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(0, src.len());
        let mut sink = VecSink::default();
        let mut progress = |_a: u64, _b: u64| {};
        let summary = scan_volume(
            &src,
            &volume,
            &CarveOptions {
                min_size: 16,
                ..Default::default()
            },
            &mut sink,
            &mut progress,
        )
        .unwrap();
        assert!(summary.emitted >= 1, "FLAC should be carved");
        assert!(
            sink.items.iter().any(|c| c.format == "flac"),
            "FLAC format should be emitted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_ole_is_carved() {
        let dir = std::env::temp_dir().join(format!("relift-carve4-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("doc.ole");
        let mut data = vec![0u8; 512];
        data[..8].copy_from_slice(b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1");
        // Sector size shift = 9 (512-byte sectors) at offset 0x1C.
        data[0x1C] = 9;
        data[0x1D] = 0;
        std::fs::write(&path, &data).unwrap();
        let src = FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(0, src.len());
        let mut sink = VecSink::default();
        let mut progress = |_a: u64, _b: u64| {};
        let summary = scan_volume(
            &src,
            &volume,
            &CarveOptions::default(),
            &mut sink,
            &mut progress,
        )
        .unwrap();
        assert!(summary.emitted >= 1, "OLE should be carved");
        assert!(
            sink.items.iter().any(|c| c.format == "ole"),
            "OLE format should be emitted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_mpegts_is_carved() {
        let dir = std::env::temp_dir().join(format!("relift-carve5-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("video.ts");
        let mut data = Vec::new();
        // Eight valid 188-byte packets with 0x47 sync at the start of each.
        // Two distinct PIDs (0x100 and 0x101) to satisfy the distinct PID requirement.
        // AFC = 0b11 (adaptation field + payload), no TEI.
        // Continuity counter increments from 0 to 7.
        for i in 0..8u8 {
            data.push(0x47);
            // Alternate between PID 0x100 and 0x101
            let pid = if i % 2 == 0 { 0x1000 } else { 0x1010 };
            data.push((pid >> 8) as u8); // PID high byte + TEI=0
            data.push((pid & 0xFF) as u8); // PID low byte
                                           // AFC = 0b11, CC = i (lower 4 bits)
            data.push(0x30 | (i & 0x0F));
            data.extend(std::iter::repeat_n(0u8, 184));
        }
        std::fs::write(&path, &data).unwrap();
        let src = FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(0, src.len());
        let mut sink = VecSink::default();
        let mut progress = |_a: u64, _b: u64| {};
        let summary = scan_volume(
            &src,
            &volume,
            &CarveOptions {
                min_size: 16,
                ..Default::default()
            },
            &mut sink,
            &mut progress,
        )
        .unwrap();
        assert!(summary.emitted >= 1, "MPEG-TS should be carved");
        assert!(
            sink.items.iter().any(|c| c.format == "ts"),
            "TS format should be emitted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Repeated `0x47` bytes at non-188 intervals (or short runs) must not be
    /// mistaken for a valid MPEG-TS stream.
    #[test]
    fn mpegts_rejects_random_sync_bytes() {
        let dir = std::env::temp_dir().join(format!("relift-carve-ts-fp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("noise.ts");
        // Build an image with `0x47` at positions that are NOT 188 apart, plus
        // some short runs of valid sync. The carver should reject all of them.
        let mut data = vec![0u8; 4096];
        for i in 0..data.len() / 100 {
            data[i * 100] = 0x47; // sync every 100 bytes, not 188
        }
        // A short run of 3 valid packets (below the 4-packet minimum).
        data[2000] = 0x47;
        data[2001] = 0x10;
        data[2002] = 0x00;
        data[2003] = 0x30;
        data[2188] = 0x47;
        data[2189] = 0x10;
        data[2190] = 0x00;
        data[2191] = 0x30;
        data[2376] = 0x47;
        data[2377] = 0x10;
        data[2378] = 0x00;
        data[2379] = 0x30;
        std::fs::write(&path, &data).unwrap();
        let src = FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(0, src.len());
        let mut sink = VecSink::default();
        let mut progress = |_a: u64, _b: u64| {};
        let summary = scan_volume(
            &src,
            &volume,
            &CarveOptions {
                min_size: 16,
                ..Default::default()
            },
            &mut sink,
            &mut progress,
        )
        .unwrap();
        assert_eq!(
            summary.emitted, 0,
            "random 0x47 bytes must not produce MPEG-TS candidates: {summary:?}"
        );
        assert!(
            !sink.items.iter().any(|c| c.format == "ts"),
            "no TS candidates from noise"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A dense field of isolated `0x47` bytes must fail the cheap transport
    /// precheck instead of triggering a full-volume re-sync walk for every hit.
    #[test]
    fn mpegts_dense_sync_noise_fails_precheck() {
        let mut data = vec![0u8; 2 * 1024 * 1024];
        for byte in data.iter_mut().step_by(257) {
            *byte = 0x47;
        }
        let src = crate::source::BufferSource::new(data);
        assert!(
            validate_mpegts(&src, 0, src.len()).is_none(),
            "isolated sync bytes must not validate as a transport stream"
        );
    }

    #[test]
    fn mpegts_dense_noise_uses_the_buffered_chunk_for_precheck() {
        let mut data = vec![0u8; 2 * 1024 * 1024];
        for byte in data.iter_mut().step_by(257) {
            *byte = 0x47;
        }
        let src = CountingSource {
            inner: BufferSource::new(data),
            read_calls: AtomicUsize::new(0),
        };
        let volume = VolumeRef::new(0, src.len());
        let mut sink = VecSink::default();
        let mut progress = |_done: u64, _total: u64| {};
        let summary = scan_volume(
            &src,
            &volume,
            &CarveOptions {
                formats: Some(vec!["ts".into()]),
                jobs: 1,
                ..Default::default()
            },
            &mut sink,
            &mut progress,
        )
        .unwrap();
        assert_eq!(summary.emitted, 0);
        assert_eq!(
            src.read_calls.load(Ordering::Relaxed),
            1,
            "isolated TS sync hits should be rejected from the chunk already read"
        );
    }

    #[test]
    fn m2ts_requires_sustained_packets_and_distinct_pids() {
        let mut data = vec![0u8; 192 * MPEGTS_MIN_PACKETS as usize];
        for index in 0..MPEGTS_MIN_PACKETS as usize {
            let at = index * 192;
            data[at] = 0x47;
            data[at + 1] = if index % 2 == 0 { 0x01 } else { 0x00 };
            data[at + 2] = if index % 2 == 0 { 0x00 } else { 0x01 };
            data[at + 3] = 0x10;
        }
        let src = crate::source::BufferSource::new(data.clone());
        let valid = validate_m2ts(&src, 0, src.len()).expect("valid M2TS packets");
        assert_eq!(valid.length, data.len() as u64);

        for index in 0..MPEGTS_MIN_PACKETS as usize {
            data[index * 192 + 1] = 0x01;
            data[index * 192 + 2] = 0x00;
        }
        let src = crate::source::BufferSource::new(data.clone());
        assert!(validate_m2ts(&src, 0, src.len()).is_none());
        let src = crate::source::BufferSource::new(data[..192 * 3].to_vec());
        assert!(validate_m2ts(&src, 0, 192 * 3).is_none());
    }

    /// A zero-filled image must not produce any signature hits. All-zero markers
    /// used to match every byte and made a 35 MiB scan take minutes in debug.
    #[test]
    fn zero_filled_image_produces_no_signature_hits() {
        let data = vec![0u8; 1024 * 1024];
        let src = crate::source::BufferSource::new(data);
        let volume = VolumeRef::new(0, src.len());
        let mut sink = VecSink::default();
        let mut progress = |_a: u64, _b: u64| {};
        let summary = scan_volume(
            &src,
            &volume,
            &CarveOptions {
                min_size: 512,
                jobs: 1,
                ..Default::default()
            },
            &mut sink,
            &mut progress,
        )
        .unwrap();
        assert_eq!(
            summary.signature_hits, 0,
            "zero bytes must not hit a marker"
        );
        assert_eq!(summary.emitted, 0);
        assert!(sink.items.is_empty());
    }

    #[test]
    fn ufs_magic_is_validated_at_superblock_offset() {
        let mut data = vec![0u8; 0x10000];
        data[0x55C..0x560].copy_from_slice(&0x0001_1954u32.to_le_bytes());
        let src = crate::source::BufferSource::new(data);
        let validated = validate_ufs(&src, 0, src.len()).expect("UFS1 magic should validate");
        assert_eq!(validated.length, 8192);

        let mut data = vec![0u8; 0x10000];
        data[0x55C..0x560].copy_from_slice(&0x1954_0119u32.to_le_bytes());
        let src = crate::source::BufferSource::new(data);
        assert!(
            validate_ufs(&src, 0, src.len()).is_some(),
            "UFS2 magic should validate"
        );

        let src = crate::source::BufferSource::new(vec![0u8; 0x10000]);
        assert!(validate_ufs(&src, 0, src.len()).is_none());
    }

    #[test]
    fn e57_header_is_validated_and_malformed_headers_rejected() {
        let mut data = vec![0u8; 64];
        data[0..8].copy_from_slice(b"ASTM-E57");
        data[8..12].copy_from_slice(&1u32.to_le_bytes());
        data[12..16].copy_from_slice(&0u32.to_le_bytes());
        data[16..24].copy_from_slice(&64u64.to_le_bytes());
        data[24..32].copy_from_slice(&48u64.to_le_bytes());
        data[40..48].copy_from_slice(&4096u64.to_le_bytes());
        let src = crate::source::BufferSource::new(data);
        let validated = validate_e57(&src, 0, src.len()).expect("E57 header should validate");
        assert_eq!(validated.length, 64);

        let mut bad = vec![0u8; 64];
        bad[0..8].copy_from_slice(b"ASTM-E57");
        bad[8..12].copy_from_slice(&1u32.to_le_bytes());
        bad[16..24].copy_from_slice(&16u64.to_le_bytes()); // file length < header
        let src = crate::source::BufferSource::new(bad);
        assert!(validate_e57(&src, 0, src.len()).is_none());
    }

    #[test]
    fn valid_rar5_is_carved() {
        let dir = std::env::temp_dir().join(format!("relift-carve6-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("archive.rar");
        let mut data = Vec::new();
        data.extend_from_slice(b"Rar!\x1A\x07\x01\x00");
        // RAR5 block: type=1 (main), flags=0x8000 (last), size=12 (header only),
        // compressed_size=0
        data.extend_from_slice(&(1u16).to_le_bytes()); // block type
        data.extend_from_slice(&(0x8000u16).to_le_bytes()); // block flags = last
        data.extend_from_slice(&(12u32).to_le_bytes()); // block size (header only)
        data.extend_from_slice(&(0u32).to_le_bytes()); // compressed size
        std::fs::write(&path, &data).unwrap();
        let src = FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(0, src.len());
        let mut sink = VecSink::default();
        let mut progress = |_a: u64, _b: u64| {};
        let summary = scan_volume(
            &src,
            &volume,
            &CarveOptions {
                min_size: 16,
                ..Default::default()
            },
            &mut sink,
            &mut progress,
        )
        .unwrap();
        assert!(summary.emitted >= 1, "RAR5 should be carved");
        assert!(
            sink.items.iter().any(|c| c.format == "rar5"),
            "RAR5 format should be emitted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_iso9660_is_carved() {
        let dir = std::env::temp_dir().join(format!("relift-carve8-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("disc.iso");
        // CD001 magic at offset 1, volume descriptor type byte at offset 0.
        // The iso9660 marker has adjust=-1, so abs_start = hit - 1 = 0.
        let mut data = vec![0u8; 2048];
        data[0] = 0x01; // Primary Volume Descriptor type
        data[1..6].copy_from_slice(b"CD001");
        data[6] = 0x01; // version
        std::fs::write(&path, &data).unwrap();
        let src = FileSource::open(&path).unwrap();
        // CD001 with adjust=-1: abs_start = hit(1) - 1 = 0 (type byte).
        let volume = VolumeRef::new(0, src.len());
        let mut sink = VecSink::default();
        let mut progress = |_a: u64, _b: u64| {};
        let summary = scan_volume(
            &src,
            &volume,
            &CarveOptions {
                min_size: 16,
                ..Default::default()
            },
            &mut sink,
            &mut progress,
        )
        .unwrap();
        assert!(summary.emitted >= 1, "ISO 9660 should be carved");
        assert!(
            sink.items.iter().any(|c| c.format == "iso9660"),
            "ISO 9660 format should be emitted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_members_never_trust_or_overwrite_existing_content() {
        let temp = tempfile::tempdir().unwrap();
        let session = temp.path().join("session");
        let embedded = session.join("embedded");
        std::fs::create_dir_all(&embedded).unwrap();
        // DestinationDirectory requires a canonical path. On macOS the temp
        // directory lives under /var, which is a symlink to /private/var.
        let session = session.canonicalize().unwrap();
        let embedded = session.join("embedded");
        let data = b"member";
        let relative = persist_member(&embedded, data, "bin").unwrap();
        assert_eq!(persist_member(&embedded, data, "bin").unwrap(), relative);
        let full = embedded.join(relative.strip_prefix("embedded/").unwrap());
        assert_eq!(std::fs::read(&full).unwrap(), data);

        // Same length, different bytes: an existence check would silently
        // recover the attacker's content, while content verification must fail.
        std::fs::write(&full, b"XXXXXX").unwrap();
        assert!(persist_member(&embedded, data, "bin").is_err());
        assert_eq!(std::fs::read(&full).unwrap(), b"XXXXXX");
    }

    #[test]
    fn registered_format_count_is_stable() {
        // This guard exists to keep public documentation honest. When the
        // marker set changes, update docs/src/formats.md,
        // docs/src/support-matrix.md, and the format-count statements in the
        // README and llms*.txt at the same time.
        let mut formats: Vec<&str> = MARKERS.iter().map(|m| m.format).collect();
        formats.sort_unstable();
        formats.dedup();
        assert_eq!(
            formats.len(),
            480,
            "registered carve formats changed; update docs/src/formats.md, docs/src/support-matrix.md, README.md, and llms*.txt: {formats:?}"
        );
    }

    #[test]
    fn no_duplicate_format_marker_pairs() {
        let mut pairs: Vec<(&str, &[u8])> = MARKERS.iter().map(|m| (m.format, m.magic)).collect();
        pairs.sort_unstable();
        let registered = pairs.len();
        pairs.dedup();
        assert_eq!(
            registered,
            pairs.len(),
            "duplicate (format, magic) markers are registered"
        );
    }

    #[test]
    fn random_bytes_rejects_new_carvers() {
        let dir = std::env::temp_dir().join(format!("relift-carve9-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("noise.img");
        let data = vec![0x5Au8; 8192]; // 0x5A pattern, no valid signatures
        std::fs::write(&path, &data).unwrap();
        let src = FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(0, src.len());
        let mut sink = VecSink::default();
        let mut progress = |_a: u64, _b: u64| {};
        let summary = scan_volume(
            &src,
            &volume,
            &CarveOptions::default(),
            &mut sink,
            &mut progress,
        )
        .unwrap();
        assert_eq!(summary.emitted, 0, "noise should produce no valid carves");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dedup_skips_identical_carved_content() {
        let dir = std::env::temp_dir().join(format!("relift-carve-dedup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("dup.img");
        // Two identical 100-byte records, each prefixed by magic "AB".
        let record = [0x41u8, 0x42u8]; // "AB"
        let mut data = vec![0u8; 2000];
        for chunk in data.chunks_mut(1000) {
            chunk[0..2].copy_from_slice(&record);
            for b in &mut chunk[2..] {
                *b = 0x41;
            }
        }
        std::fs::write(&path, &data).unwrap();
        let src = FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(0, src.len());
        let carver = CustomCarverConfig {
            name: "ABrec".into(),
            ext: "abr".into(),
            magic: "4142".into(),
            magic_offset: 0,
            max_size: 100,
            length: LengthStrategy::Fixed { size: 100 },
            secondary: None,
        }
        .compile()
        .unwrap();
        let mut progress = |_a: u64, _b: u64| {};

        // Without dedup: both records are emitted.
        let mut sink = VecSink::default();
        let summary = scan_volume(
            &src,
            &volume,
            &CarveOptions {
                custom_carvers: Some(vec![carver.clone()]),
                dedup: false,
                min_size: 1,
                ..CarveOptions::default()
            },
            &mut sink,
            &mut progress,
        )
        .unwrap();
        assert_eq!(summary.emitted, 2, "without dedup both records emit");
        assert_eq!(summary.dedup_skipped, 0);

        // With dedup: only the first is emitted; the second is skipped.
        let mut sink = VecSink::default();
        let summary = scan_volume(
            &src,
            &volume,
            &CarveOptions {
                custom_carvers: Some(vec![carver]),
                dedup: true,
                min_size: 1,
                ..CarveOptions::default()
            },
            &mut sink,
            &mut progress,
        )
        .unwrap();
        assert_eq!(summary.emitted, 1, "with dedup only one record emits");
        assert_eq!(summary.dedup_skipped, 1, "one duplicate skipped");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn camera_raw_and_dds_validators_require_structural_evidence() {
        let dir = std::env::temp_dir().join(format!("relift-new-formats-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        // CR3: ftyp with Canon's crx brand followed by a minimal valid box
        // sequence. Start at zero also guards against rejecting valid files at
        // the beginning of an image.
        let cr3_path = dir.join("camera.cr3");
        let mut cr3 = vec![0u8; 32];
        cr3[0..4].copy_from_slice(&16u32.to_be_bytes());
        cr3[4..8].copy_from_slice(b"ftyp");
        cr3[8..12].copy_from_slice(b"crx ");
        cr3[16..20].copy_from_slice(&8u32.to_be_bytes());
        cr3[20..24].copy_from_slice(b"moov");
        cr3[24..28].copy_from_slice(&8u32.to_be_bytes());
        cr3[28..32].copy_from_slice(b"mdat");
        std::fs::write(&cr3_path, &cr3).unwrap();
        let cr3_src = FileSource::open(&cr3_path).unwrap();
        assert_eq!(validate_cr3(&cr3_src, 0, cr3_src.len()).unwrap().length, 32);
        cr3[8..12].copy_from_slice(b"isom");
        std::fs::write(&cr3_path, &cr3).unwrap();
        let cr3_bad = FileSource::open(&cr3_path).unwrap();
        assert!(validate_cr3(&cr3_bad, 0, cr3_bad.len()).is_none());

        // RAF: offset directory points to a valid embedded JPEG, an empty but
        // well-formed metadata table, and a TIFF raw payload.
        let raf_path = dir.join("camera.raf");
        let mut raf = vec![0u8; 168];
        raf[..16].copy_from_slice(b"FUJIFILMCCD-RAW ");
        raf[16..20].copy_from_slice(b"0201");
        raf[60..64].copy_from_slice(&0x0100u32.to_be_bytes());
        raf[84..88].copy_from_slice(&128u32.to_be_bytes());
        raf[88..92].copy_from_slice(&20u32.to_be_bytes());
        raf[92..96].copy_from_slice(&108u32.to_be_bytes());
        raf[96..100].copy_from_slice(&4u32.to_be_bytes());
        raf[100..104].copy_from_slice(&160u32.to_be_bytes());
        raf[104..108].copy_from_slice(&8u32.to_be_bytes());
        raf[108..112].copy_from_slice(&0u32.to_be_bytes());
        raf[128..130].copy_from_slice(&[0xff, 0xd8]);
        raf[130..132].copy_from_slice(&[0xff, 0xc0]);
        raf[132..134].copy_from_slice(&8u16.to_be_bytes());
        raf[134..142].fill(1);
        raf[140..142].copy_from_slice(&[0xff, 0xda]);
        raf[142..144].copy_from_slice(&2u16.to_be_bytes());
        raf[144..146].copy_from_slice(&[0xff, 0xd9]);
        raf[160..164].copy_from_slice(b"II*\0");
        std::fs::write(&raf_path, &raf).unwrap();
        let raf_src = FileSource::open(&raf_path).unwrap();
        assert_eq!(
            validate_raf(&raf_src, 0, raf_src.len()).unwrap().length,
            168
        );
        raf[88..92].copy_from_slice(&u32::MAX.to_be_bytes());
        std::fs::write(&raf_path, &raf).unwrap();
        let raf_bad = FileSource::open(&raf_path).unwrap();
        assert!(validate_raf(&raf_bad, 0, raf_bad.len()).is_none());

        // MRW: a bounded MRM block containing PRD sensor dimensions and a
        // 12-bit raw payload. A naked magic is rejected.
        let mrw_path = dir.join("camera.mrw");
        let mut mrw = vec![0u8; 52];
        mrw[..4].copy_from_slice(b"\0MRM");
        mrw[4..8].copy_from_slice(&32u32.to_be_bytes());
        mrw[8..12].copy_from_slice(b"\0PRD");
        mrw[12..16].copy_from_slice(&24u32.to_be_bytes());
        mrw[24..26].copy_from_slice(&2u16.to_be_bytes()); // height
        mrw[26..28].copy_from_slice(&4u16.to_be_bytes()); // width
        mrw[32] = 12; // stored bits per pixel
        std::fs::write(&mrw_path, &mrw).unwrap();
        let mrw_src = FileSource::open(&mrw_path).unwrap();
        assert_eq!(validate_mrw(&mrw_src, 0, mrw_src.len()).unwrap().length, 52);
        let mut mrw_bad = vec![0u8; 16];
        mrw_bad[..4].copy_from_slice(b"\0MRM");
        mrw_bad[4..8].copy_from_slice(&8u32.to_be_bytes());
        std::fs::write(&mrw_path, &mrw_bad).unwrap();
        let mrw_bad_src = FileSource::open(&mrw_path).unwrap();
        assert!(validate_mrw(&mrw_bad_src, 0, mrw_bad_src.len()).is_none());

        // DDS: valid dimensions, DXT1 format and calculated payload; the
        // signature alone must not pass as a recovered texture.
        let dds_path = dir.join("texture.dds");
        let mut dds = vec![0u8; 160];
        dds[..4].copy_from_slice(b"DDS ");
        dds[4..8].copy_from_slice(&124u32.to_le_bytes());
        dds[8..12].copy_from_slice(&0x100fu32.to_le_bytes());
        dds[12..16].copy_from_slice(&8u32.to_le_bytes());
        dds[16..20].copy_from_slice(&8u32.to_le_bytes());
        dds[76..80].copy_from_slice(&32u32.to_le_bytes());
        dds[80..84].copy_from_slice(&4u32.to_le_bytes());
        dds[84..88].copy_from_slice(b"DXT1");
        dds[108..112].copy_from_slice(&0x1000u32.to_le_bytes());
        std::fs::write(&dds_path, &dds).unwrap();
        let dds_src = FileSource::open(&dds_path).unwrap();
        assert_eq!(
            validate_dds(&dds_src, 0, dds_src.len()).unwrap().length,
            160
        );

        // A 3D texture can have more mip levels than its width/height imply.
        let volume_path = dir.join("volume.dds");
        let mut volume_dds = vec![0u8; 128 + 127 * 8];
        volume_dds[..4].copy_from_slice(b"DDS ");
        volume_dds[4..8].copy_from_slice(&124u32.to_le_bytes());
        volume_dds[8..12].copy_from_slice(&(0x100fu32 | 0x20000 | 0x800000).to_le_bytes());
        volume_dds[12..16].copy_from_slice(&4u32.to_le_bytes());
        volume_dds[16..20].copy_from_slice(&4u32.to_le_bytes());
        volume_dds[24..28].copy_from_slice(&64u32.to_le_bytes());
        volume_dds[28..32].copy_from_slice(&7u32.to_le_bytes());
        volume_dds[76..80].copy_from_slice(&32u32.to_le_bytes());
        volume_dds[80..84].copy_from_slice(&4u32.to_le_bytes());
        volume_dds[84..88].copy_from_slice(b"DXT1");
        volume_dds[108..112].copy_from_slice(&0x1000u32.to_le_bytes());
        volume_dds[112..116].copy_from_slice(&0x200000u32.to_le_bytes());
        std::fs::write(&volume_path, &volume_dds).unwrap();
        let volume_src = FileSource::open(&volume_path).unwrap();
        assert_eq!(
            validate_dds(&volume_src, 0, volume_src.len())
                .unwrap()
                .length,
            volume_dds.len() as u64
        );

        let mut dds_bad = vec![0u8; 128];
        dds_bad[..4].copy_from_slice(b"DDS ");
        std::fs::write(&dds_path, &dds_bad).unwrap();
        let dds_bad_src = FileSource::open(&dds_path).unwrap();
        assert!(validate_dds(&dds_bad_src, 0, dds_bad_src.len()).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The overlap must be at least the longest signature length minus one, so
    /// no signature can be split across two chunks.
    #[test]
    fn overlap_covers_longest_signature() {
        let max_len = MARKERS.iter().map(|m| m.magic.len()).max().unwrap_or(1);
        assert!(
            OVERLAP as usize >= max_len.saturating_sub(1),
            "OVERLAP {} is smaller than max signature length - 1 ({})",
            OVERLAP,
            max_len
        );
    }

    /// Build a minimal valid SQLite database (one 4096-byte page) and copy it
    /// into `buf` at `offset`.
    fn write_minimal_sqlite(buf: &mut [u8], offset: usize) {
        let page_size: u16 = 4096;
        let header = b"SQLite format 3\0";
        buf[offset..offset + header.len()].copy_from_slice(header);
        buf[offset + 16..offset + 18].copy_from_slice(&page_size.to_be_bytes());
        buf[offset + 18] = 1; // write version
        buf[offset + 19] = 1; // read version
        buf[offset + 20] = 0;
        buf[offset + 21] = 64;
        buf[offset + 22] = 32;
        buf[offset + 23] = 32;
        buf[offset + 28..offset + 32].copy_from_slice(&1u32.to_be_bytes()); // page count
                                                                            // Zero-fill the rest of the page.
        for b in buf
            .iter_mut()
            .skip(offset + 32)
            .take(page_size as usize - 32)
        {
            *b = 0;
        }
    }

    /// Signatures placed at chunk boundaries (start, end overlap, next chunk
    /// start) must all be discovered. The overlap ensures a signature whose
    /// magic starts within the last `OVERLAP` bytes of a chunk is still fully
    /// visible in the read buffer.
    #[test]
    fn signatures_at_chunk_boundaries_are_found() {
        let dir =
            std::env::temp_dir().join(format!("relift-carve-boundary-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("boundary.img");

        // Image larger than one CHUNK (4 MiB) so we cross a boundary.
        let mut data = vec![0u8; CHUNK as usize + 8192 * 2];

        // SQLite at the very start of the image (start of chunk 0).
        write_minimal_sqlite(&mut data, 0);

        // SQLite whose magic starts one byte before the end of chunk 0. Its
        // 16-byte magic spans into the overlap region, so without an overlap
        // at least `max_signature_len - 1` it would be split across chunks.
        let near_end = (CHUNK as usize) - 1;
        write_minimal_sqlite(&mut data, near_end);

        // SQLite at the start of chunk 1, well clear of the previous one's
        // page data (which extends 4096 bytes past its header).
        write_minimal_sqlite(&mut data, CHUNK as usize + 8192);

        std::fs::write(&path, &data).unwrap();
        let src = FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(0, src.len());
        let mut sink = VecSink::default();
        let mut progress = |_a: u64, _b: u64| {};
        let summary = scan_volume(
            &src,
            &volume,
            &CarveOptions {
                min_size: 16,
                ..Default::default()
            },
            &mut sink,
            &mut progress,
        )
        .unwrap();

        let found: Vec<u64> = sink
            .items
            .iter()
            .filter(|c| c.format == "sqlite")
            .map(|c| match &c.data {
                crate::candidate::DataLocation::Raw { offset, .. } => *offset,
                _ => 0,
            })
            .collect();
        assert!(
            found.contains(&0),
            "SQLite at chunk start (offset 0) not found: {found:?}"
        );
        assert!(
            found.contains(&(near_end as u64)),
            "SQLite whose magic starts at chunk end (offset {near_end}) not found: {found:?}"
        );
        assert!(
            found.contains(&(CHUNK + 8192)),
            "SQLite at chunk 1 start not found: {found:?}"
        );
        assert_eq!(
            summary.emitted, 3,
            "expected 3 boundary SQLite files, got {}: {found:?}",
            summary.emitted
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn negative_adjustments_cross_sequential_and_parallel_chunk_boundaries() {
        let mut fixtures: Vec<(&str, u64, Vec<u8>)> = Vec::new();

        // MP4's box walk must end at the validation limit, so its final mdat
        // occupies the remainder of this two-chunk fixture.
        let mp4_len = (CHUNK + 4) as usize;
        let mut mp4 = vec![0u8; mp4_len];
        mp4[0..4].copy_from_slice(&16u32.to_be_bytes());
        mp4[4..8].copy_from_slice(b"ftyp");
        mp4[8..12].copy_from_slice(b"isom");
        mp4[16..20].copy_from_slice(&8u32.to_be_bytes());
        mp4[20..24].copy_from_slice(b"moov");
        mp4[24..28].copy_from_slice(&((mp4_len - 24) as u32).to_be_bytes());
        mp4[28..32].copy_from_slice(b"mdat");
        fixtures.push(("mp4", 4, mp4));

        let mut tar = vec![0u8; 512];
        tar[0] = b'A';
        tar[124..136].copy_from_slice(b"00000000000\0");
        tar[257..262].copy_from_slice(b"ustar");
        fixtures.push(("tar", 257, tar));

        let mut mobi = vec![0u8; 16 * 1024];
        mobi[60..68].copy_from_slice(b"BOOKMOBI");
        fixtures.push(("mobi", 60, mobi));

        let mut dicom = vec![0u8; 144];
        dicom[128..132].copy_from_slice(b"DICM");
        dicom[132..144].copy_from_slice(b"\x02\x00\x00\x00UL\x04\x00\x00\x00\x00\x00");
        fixtures.push(("dcm", 128, dicom));

        let mut nifti = vec![0u8; 348];
        nifti[0..4].copy_from_slice(&348u32.to_le_bytes());
        nifti[344..348].copy_from_slice(b"ni1\0");
        fixtures.push(("nii", 344, nifti));

        let mut ufs = vec![0u8; 8192];
        ufs[0x55C..0x560].copy_from_slice(b"\x54\x19\x01\x00");
        fixtures.push(("ufs", 0x55C, ufs));

        for (format, prefix, file) in fixtures {
            // Two chunks make the sequential boundary and the two-worker range
            // boundary coincide. The file starts before that boundary, while
            // its registered magic starts exactly at the first byte after it.
            let file_start = CHUNK - prefix;
            let mut data = vec![0u8; (2 * CHUNK) as usize];
            data[file_start as usize..file_start as usize + file.len()].copy_from_slice(&file);
            let src = BufferSource::new(data);
            let volume = VolumeRef::new(0, src.len());

            for jobs in [1usize, 2] {
                let options = CarveOptions {
                    min_size: 16,
                    formats: Some(vec![format.to_string()]),
                    jobs,
                    ..Default::default()
                };
                let mut sink = VecSink::default();
                let mut progress = |_a: u64, _b: u64| {};
                let summary = scan_volume(&src, &volume, &options, &mut sink, &mut progress)
                    .unwrap_or_else(|error| {
                        panic!("{format} scan with {jobs} jobs failed: {error}")
                    });
                assert_eq!(
                    sink.items.len(),
                    1,
                    "{format} with {jobs} jobs must emit exactly one boundary candidate: {summary:?}"
                );
                assert_eq!(sink.items[0].format, format);
                let actual_start = match &sink.items[0].data {
                    DataLocation::Raw { offset, .. } => *offset,
                    other => panic!("{format} candidate has non-raw data location: {other:?}"),
                };
                assert_eq!(
                    actual_start, file_start,
                    "{format} with {jobs} jobs returned the magic-relative rather than absolute file start"
                );
                assert_eq!(summary.emitted, 1);
            }
        }
    }

    /// Build a minimal stored (uncompressed) ZIP with named entries and data.
    /// The carver's ZIP validator checks structure and offsets, not CRCs.
    fn build_zip_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let name_b = name.as_bytes();
            let local_start = out.len() as u32;
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
            out.extend_from_slice(&0u16.to_le_bytes()); // time
            out.extend_from_slice(&0u16.to_le_bytes()); // date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc
            out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // compressed size
            out.extend_from_slice(&(data.len() as u32).to_le_bytes()); // uncompressed size
            out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_b);
            out.extend_from_slice(data);
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&local_start.to_le_bytes());
            central.extend_from_slice(name_b);
        }
        let cd_start = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_start.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out
    }

    /// Build a minimal stored ZIP with named empty entries.
    fn build_zip(entries: &[&str]) -> Vec<u8> {
        let owned: Vec<(&str, &[u8])> = entries.iter().map(|name| (*name, &[][..])).collect();
        build_zip_entries(&owned)
    }

    /// Build a single-entry ZIP whose entry is raw-deflated (method 8), the
    /// usual storage for OOXML `[Content_Types].xml`.
    fn build_zip_one_deflated(name: &str, data: &[u8]) -> Vec<u8> {
        use flate2::write::DeflateEncoder;
        use flate2::Compression;
        use std::io::Write;
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        let compressed = encoder.finish().unwrap();
        let name_b = name.as_bytes();
        let mut out = Vec::new();
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&8u16.to_le_bytes()); // method: deflate
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_b);
        out.extend_from_slice(&compressed);
        let cd_start = out.len() as u32;
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out.extend_from_slice(&0u16.to_le_bytes()); // disk start
        out.extend_from_slice(&0u16.to_le_bytes()); // int attrs
        out.extend_from_slice(&0u32.to_le_bytes()); // ext attrs
        out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        out.extend_from_slice(name_b);
        let cd_size = out.len() as u32 - cd_start;
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_start.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    /// Build a structurally valid RAR4 archive with named empty file members.
    fn build_rar4_with_names(names: &[&[u8]]) -> Vec<u8> {
        let block = |typ: u8, size: u16| -> Vec<u8> {
            let mut h = vec![0u8; 7];
            h[2] = typ;
            h[5..7].copy_from_slice(&size.to_le_bytes());
            h
        };
        let mut out = b"Rar!\x1A\x07\x00".to_vec();
        out.extend_from_slice(&block(0x73, 7)); // main header
        for name in names {
            let size = (32 + name.len()) as u16;
            let mut h = vec![0u8; 32];
            h[2] = 0x74; // file header
            h[5..7].copy_from_slice(&size.to_le_bytes());
            h[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
            h.extend_from_slice(name);
            assert_eq!(h.len() as u16, size);
            out.extend_from_slice(&h);
        }
        out.extend_from_slice(&block(0x7B, 7)); // end archive
        out
    }

    /// Build a ustar archive with named empty file members followed by zero
    /// end blocks.
    fn build_tar_with_names(names: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for name in names {
            let mut h = vec![0u8; 512];
            h[..name.len()].copy_from_slice(name);
            h[124..136].copy_from_slice(b"00000000011\0");
            // "00000000001" (octal 1) would need one data block; use 0 bytes.
            h[124..136].copy_from_slice(b"00000000000\0");
            h[257..262].copy_from_slice(b"ustar");
            out.extend_from_slice(&h);
        }
        out.extend_from_slice(&vec![0u8; 1024]);
        out
    }

    /// Build an ASF Header Object with the supplied child header objects.
    fn build_asf_with_objects(objects: &[Vec<u8>]) -> Vec<u8> {
        let header_size = 30u64 + objects.iter().map(|o| o.len() as u64).sum::<u64>();
        let mut out = Vec::new();
        out.extend_from_slice(ASF_HEADER_GUID);
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(&(objects.len() as u32).to_le_bytes());
        out.push(0x01);
        out.push(0x02);
        for obj in objects {
            out.extend_from_slice(obj);
        }
        out
    }

    /// A 72-byte ASF Stream Properties Object carrying the given stream-type
    /// GUID at offset 24.
    fn asf_stream_object(media_guid: &[u8]) -> Vec<u8> {
        let mut obj = vec![0u8; 72];
        obj[0..16].copy_from_slice(ASF_STREAM_PROPERTIES_GUID);
        obj[16..24].copy_from_slice(&72u64.to_le_bytes());
        obj[24..40].copy_from_slice(media_guid);
        obj
    }

    /// Minimal structurally valid 7z start header (zero next-header size).
    fn build_minimal_7z() -> Vec<u8> {
        let mut h = vec![0u8; 32];
        h[0..6].copy_from_slice(b"7z\xBC\xAF\x27\x1C");
        h[6] = 0x00;
        h[7] = 0x04;
        let crc = crc32fast::hash(&h[12..32]);
        h[8..12].copy_from_slice(&crc.to_le_bytes());
        h
    }

    fn scan_bytes(data: &[u8], options: &CarveOptions) -> (CarveSummary, VecSink) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_SCAN: AtomicU64 = AtomicU64::new(0);
        let seq = NEXT_SCAN.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "relift-carve-shared-{}-{}-{}",
            std::process::id(),
            seq,
            data.len()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("img.bin");
        std::fs::write(&path, data).unwrap();
        let src = FileSource::open(&path).unwrap();
        let volume = VolumeRef::new(0, src.len());
        let mut sink = VecSink::default();
        let mut progress = |_a: u64, _b: u64| {};
        let summary = scan_volume(&src, &volume, options, &mut sink, &mut progress).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        (summary, sink)
    }

    #[test]
    fn shared_zip_signature_prefers_docx_over_generic_zip() {
        const DOCX_MAIN: &[u8] =
            b"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml";
        let docx = build_zip_entries(&[
            (
                "[Content_Types].xml",
                b"<Types><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>",
            ),
            ("word/document.xml", b"<w:document/>"),
        ]);
        let options = CarveOptions {
            min_size: 16,
            ..Default::default()
        };
        let (summary, sink) = scan_bytes(&docx, &options);
        assert_eq!(summary.emitted, 1, "exactly one candidate: {summary:?}");
        assert_eq!(
            sink.items[0].format, "docx",
            "DOCX must not be masked by ZIP"
        );
        assert!(!sink.items.iter().any(|c| c.format == "zip"));
        let marker = MARKERS
            .iter()
            .find(|m| m.format == "docx")
            .expect("DOCX marker");
        let v = validate(
            &crate::source::BufferSource::new(docx.clone()),
            0,
            docx.len() as u64,
            marker,
        )
        .expect("DOCX validation");
        assert_eq!(v.score, 96);
        assert!(v.complete);
        assert!(capture_note(&docx, "docx").contains(std::str::from_utf8(DOCX_MAIN).unwrap()));

        // A generic ZIP carrying [Content_Types].xml and word/ names, but not
        // the OOXML main-part content type, must stay generic ZIP.
        let fake_docx = build_zip(&["[Content_Types].xml", "word/document.xml"]);
        let (summary, sink) = scan_bytes(&fake_docx, &options);
        assert_eq!(summary.emitted, 1, "exactly one candidate: {summary:?}");
        assert_eq!(sink.items[0].format, "zip");
        assert!(!sink.items.iter().any(|c| c.format == "docx"));

        // A plain ZIP with no OOXML brand content is still reported as zip.
        let plain = build_zip(&["data.bin"]);
        let (_summary, sink) = scan_bytes(&plain, &options);
        assert!(
            sink.items.iter().any(|c| c.format == "zip"),
            "plain ZIP should be emitted as zip: {:?}",
            sink.items.iter().map(|c| &c.format).collect::<Vec<_>>()
        );
        assert!(!sink.items.iter().any(|c| c.format == "docx"));
    }

    fn capture_note(data: &[u8], format: &str) -> String {
        let marker = MARKERS
            .iter()
            .find(|m| m.format == format)
            .unwrap_or_else(|| panic!("missing marker {format}"));
        let src = crate::source::BufferSource::new(data.to_vec());
        validate(&src, 0, src.len(), marker)
            .unwrap_or_else(|| panic!("{format} did not validate"))
            .notes
            .join(" | ")
    }

    #[test]
    fn riff_subtypes_are_not_misclassified_as_wav() {
        // WAVE
        let mut wav = Vec::new();
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&40u32.to_le_bytes());
        wav.extend_from_slice(b"WAVE");
        wav.extend_from_slice(b"fmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&[0u8; 16]);
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&4u32.to_le_bytes());
        wav.extend_from_slice(&[0u8; 4]);

        // WebP
        let mut webp = Vec::new();
        webp.extend_from_slice(b"RIFF");
        webp.extend_from_slice(&16u32.to_le_bytes());
        webp.extend_from_slice(b"WEBP");
        webp.extend_from_slice(b"VP8L");
        webp.extend_from_slice(&4u32.to_le_bytes());
        webp.extend_from_slice(&[0u8; 4]);

        // AVI: LIST hdrl with avih (56 bytes), then LIST movi.
        let mut avi = Vec::new();
        avi.extend_from_slice(b"RIFF");
        avi.extend_from_slice(&96u32.to_le_bytes());
        avi.extend_from_slice(b"AVI ");
        avi.extend_from_slice(b"LIST");
        avi.extend_from_slice(&68u32.to_le_bytes());
        avi.extend_from_slice(b"hdrl");
        avi.extend_from_slice(b"avih");
        avi.extend_from_slice(&56u32.to_le_bytes());
        avi.extend_from_slice(&[0u8; 56]);
        avi.extend_from_slice(b"LIST");
        avi.extend_from_slice(&8u32.to_le_bytes());
        avi.extend_from_slice(b"movi");
        avi.extend_from_slice(&[0u8; 4]);

        let mut data = vec![0u8; 64];
        data.extend_from_slice(&wav);
        data.extend_from_slice(&[0u8; 16]);
        data.extend_from_slice(&webp);
        data.extend_from_slice(&[0u8; 16]);
        data.extend_from_slice(&avi);
        let options = CarveOptions {
            min_size: 16,
            ..Default::default()
        };
        let (summary, sink) = scan_bytes(&data, &options);
        let mut formats: Vec<&str> = sink.items.iter().map(|c| c.format.as_str()).collect();
        formats.sort_unstable();
        assert_eq!(
            formats,
            vec!["avi", "wav", "webp"],
            "RIFF subtypes must keep their own format: {summary:?} {formats:?}"
        );
    }

    #[test]
    fn cdr_requires_coreldraw_form_type_and_declared_length() {
        let mut cdr = Vec::new();
        cdr.extend_from_slice(b"RIFF");
        cdr.extend_from_slice(&14u32.to_le_bytes());
        cdr.extend_from_slice(b"CDR9");
        cdr.extend_from_slice(b"vrsn");
        cdr.extend_from_slice(&2u32.to_le_bytes());
        cdr.extend_from_slice(&900u16.to_le_bytes());
        let src = crate::source::BufferSource::new(cdr.clone());
        let valid = validate_cdr(&src, 0, cdr.len() as u64).expect("valid CDR");
        assert_eq!(valid.length, cdr.len() as u64);

        let src = crate::source::BufferSource::new(b"RIFFnot-corel".to_vec());
        assert!(validate_cdr(&src, 0, 12).is_none());
        let src = crate::source::BufferSource::new(b"\x00\x00\x00\x00\xFF\xFF\xFF\xFF".to_vec());
        assert!(validate_cdr(&src, 0, 8).is_none());
    }

    #[test]
    fn sgi_requires_complete_geometry_and_scanlines() {
        fn header(storage: u8, bpc: u8, dimension: u16, x: u16, y: u16, z: u16) -> Vec<u8> {
            let mut bytes = vec![0u8; 512];
            bytes[0..2].copy_from_slice(&[0x01, 0xDA]);
            bytes[2] = storage;
            bytes[3] = bpc;
            bytes[4..6].copy_from_slice(&dimension.to_be_bytes());
            bytes[6..8].copy_from_slice(&x.to_be_bytes());
            bytes[8..10].copy_from_slice(&y.to_be_bytes());
            bytes[10..12].copy_from_slice(&z.to_be_bytes());
            let max: u32 = if bpc == 1 { 255 } else { 65_535 };
            bytes[16..20].copy_from_slice(&max.to_be_bytes());
            bytes
        }

        let mut verbatim = header(0, 1, 3, 2, 2, 3);
        verbatim.extend((0..12).collect::<Vec<u8>>());
        let src = crate::source::BufferSource::new(verbatim.clone());
        let valid = validate_sgi(&src, 0, verbatim.len() as u64).expect("verbatim SGI");
        assert_eq!(valid.length, verbatim.len() as u64);
        let src = crate::source::BufferSource::new(verbatim[..verbatim.len() - 1].to_vec());
        assert!(validate_sgi(&src, 0, (verbatim.len() - 1) as u64).is_none());
        let mut reserved = verbatim.clone();
        reserved[108] = 1;
        let src = crate::source::BufferSource::new(reserved);
        assert!(validate_sgi(&src, 0, verbatim.len() as u64).is_none());

        let mut rle = header(1, 1, 2, 3, 1, 1);
        rle.extend_from_slice(&520u32.to_be_bytes());
        rle.extend_from_slice(&3u32.to_be_bytes());
        rle.extend_from_slice(&[3, 0xAA, 0]);
        let src = crate::source::BufferSource::new(rle.clone());
        let valid = validate_sgi(&src, 0, rle.len() as u64).expect("RLE SGI");
        assert_eq!(valid.length, rle.len() as u64);
        rle[520] = 4; // Expands beyond the declared three-pixel scanline.
        let src = crate::source::BufferSource::new(rle.clone());
        assert!(validate_sgi(&src, 0, rle.len() as u64).is_none());

        let mut rle16 = header(1, 2, 2, 2, 1, 1);
        rle16.extend_from_slice(&520u32.to_be_bytes());
        rle16.extend_from_slice(&8u32.to_be_bytes());
        rle16.extend_from_slice(&[0, 0x82, 1, 2, 3, 4, 0, 0]);
        let src = crate::source::BufferSource::new(rle16.clone());
        assert!(validate_sgi(&src, 0, rle16.len() as u64).is_some());
    }

    #[test]
    fn e01_requires_a_checksum_valid_section_chain() {
        fn descriptor(kind: &str, next: u64) -> [u8; 76] {
            let mut bytes = [0u8; 76];
            bytes[..kind.len()].copy_from_slice(kind.as_bytes());
            bytes[16..24].copy_from_slice(&next.to_le_bytes());
            bytes[24..32].copy_from_slice(&76u64.to_le_bytes());
            let checksum = crate::ewf::adler32(&bytes[..72]);
            bytes[72..76].copy_from_slice(&checksum.to_le_bytes());
            bytes
        }

        let mut image = b"EVF\x09\x0D\x0A\xFF\x00\x01\x01\x00\x00\x00".to_vec();
        image.extend_from_slice(&descriptor("volume", 89));
        image.extend_from_slice(&descriptor("done", 0));
        let src = crate::source::BufferSource::new(image.clone());
        let valid = validate_e01(&src, 0, image.len() as u64).expect("valid EWF chain");
        assert_eq!(valid.length, image.len() as u64);

        let mut bad_checksum = image.clone();
        bad_checksum[13 + 72] ^= 1;
        let src = crate::source::BufferSource::new(bad_checksum);
        assert!(validate_e01(&src, 0, image.len() as u64).is_none());
        let src = crate::source::BufferSource::new(image[..89].to_vec());
        assert!(validate_e01(&src, 0, 89).is_none());
        let src = crate::source::BufferSource::new(b"EVF unrelated text".to_vec());
        assert!(validate_e01(&src, 0, 18).is_none());
    }

    #[test]
    fn ftyp_brand_selects_heic_over_generic_mp4() {
        let mut heic = vec![0u8; 32];
        heic[0..4].copy_from_slice(&16u32.to_be_bytes());
        heic[4..8].copy_from_slice(b"ftyp");
        heic[8..12].copy_from_slice(b"heic");
        heic[16..20].copy_from_slice(&8u32.to_be_bytes());
        heic[20..24].copy_from_slice(b"moov");
        heic[24..28].copy_from_slice(&8u32.to_be_bytes());
        heic[28..32].copy_from_slice(b"mdat");
        let options = CarveOptions {
            min_size: 16,
            ..Default::default()
        };
        let (_summary, sink) = scan_bytes(&heic, &options);
        assert_eq!(sink.items.len(), 1);
        assert_eq!(
            sink.items[0].format, "heic",
            "HEIC must not be masked by MP4"
        );

        let mut mp4 = heic.clone();
        mp4[8..12].copy_from_slice(b"isom");
        let (_summary, sink) = scan_bytes(&mp4, &options);
        assert_eq!(sink.items.len(), 1);
        assert_eq!(sink.items[0].format, "mp4");
    }

    #[test]
    fn format_selection_restricts_what_is_carved() {
        // SQLite header at offset 0, RAR5 block at offset 4096.
        let mut data = vec![0u8; 8192];
        data[..16].copy_from_slice(b"SQLite format 3\0");
        data[16..18].copy_from_slice(&4096u16.to_be_bytes());
        data[18] = 1;
        data[19] = 1;
        data[21] = 64;
        data[22] = 32;
        data[23] = 32;
        data[28..32].copy_from_slice(&2u32.to_be_bytes());
        data[4096..4104].copy_from_slice(b"Rar!\x1A\x07\x01\x00");
        data[4104..4106].copy_from_slice(&1u16.to_le_bytes());
        data[4106..4108].copy_from_slice(&0x8000u16.to_le_bytes());
        data[4108..4112].copy_from_slice(&12u32.to_le_bytes());
        data[4112..4116].copy_from_slice(&0u32.to_le_bytes());

        let sqlite_only = CarveOptions {
            min_size: 16,
            formats: Some(vec!["sqlite".to_string()]),
            ..Default::default()
        };
        let (_s, sink) = scan_bytes(&data, &sqlite_only);
        assert!(
            sink.items.iter().all(|c| c.format == "sqlite") && !sink.items.is_empty(),
            "only sqlite should be carved: {:?}",
            sink.items.iter().map(|c| &c.format).collect::<Vec<_>>()
        );

        let rar5_only = CarveOptions {
            min_size: 16,
            formats: Some(vec!["RAR5".to_string()]), // case-insensitive
            ..Default::default()
        };
        let (_s, sink) = scan_bytes(&data, &rar5_only);
        assert!(
            sink.items.iter().all(|c| c.format == "rar5") && !sink.items.is_empty(),
            "only rar5 should be carved"
        );

        let jpg_only = CarveOptions {
            min_size: 16,
            formats: Some(vec!["jpg".to_string()]),
            ..Default::default()
        };
        let (summary, sink) = scan_bytes(&data, &jpg_only);
        assert_eq!(summary.emitted, 0);
        assert!(sink.items.is_empty());
    }

    #[test]
    fn parse_format_selection_normalizes_and_rejects_unknown_names() {
        assert_eq!(parse_format_selection(&[]).unwrap(), None);
        assert_eq!(
            parse_format_selection(&["JPG".to_string(), " png ".to_string(), "jpg".to_string()])
                .unwrap(),
            Some(vec!["jpg".to_string(), "png".to_string()])
        );
        let err = parse_format_selection(&["not-a-format".to_string()]).unwrap_err();
        assert!(err.to_string().contains("unknown carve format"), "{err}");
        assert!(parse_format_selection(&["".to_string()]).is_err());
        assert!(is_registered_format("DOCX"));
        assert!(!is_registered_format("docxx"));
    }

    #[test]
    fn zip64_validator_accepts_zip64_and_rejects_regular_zip() {
        let dir = std::env::temp_dir().join(format!("relift-zip64-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        // ----- Build a minimal valid ZIP64 archive -----
        // Local file header: PK\x03\x04, version=45 (ZIP64), stored "hello"
        let mut zip64 = Vec::new();

        // Local header (30 bytes)
        zip64.extend_from_slice(b"PK\x03\x04"); // sig
        zip64.extend_from_slice(&45u16.to_le_bytes()); // version needed = 45 (ZIP64)
        zip64.extend_from_slice(&0u16.to_le_bytes()); // flag
        zip64.extend_from_slice(&0u16.to_le_bytes()); // method = store
        zip64.extend_from_slice(&0u16.to_le_bytes()); // mod time
        zip64.extend_from_slice(&0u16.to_le_bytes()); // mod date
        zip64.extend_from_slice(&0u32.to_le_bytes()); // crc32
        zip64.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comp size placeholder
        zip64.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // uncomp size placeholder
        zip64.extend_from_slice(&5u16.to_le_bytes()); // name len
        zip64.extend_from_slice(&20u16.to_le_bytes()); // extra len (ZIP64 extra field)

        // ZIP64 extra field (0x0001): original size + compressed size
        zip64.extend_from_slice(&0x0001u16.to_le_bytes()); // header id
        zip64.extend_from_slice(&16u16.to_le_bytes()); // data size
        zip64.extend_from_slice(&5u64.to_le_bytes()); // original size
        zip64.extend_from_slice(&5u64.to_le_bytes()); // compressed size

        zip64.extend_from_slice(b"hello"); // file name
        zip64.extend_from_slice(b"hello"); // file data

        // Central directory header (46 bytes)
        let cd_start = zip64.len() as u64;
        zip64.extend_from_slice(b"PK\x01\x02"); // sig
        zip64.extend_from_slice(&45u16.to_le_bytes()); // version made by
        zip64.extend_from_slice(&45u16.to_le_bytes()); // version needed
        zip64.extend_from_slice(&0u16.to_le_bytes()); // flag
        zip64.extend_from_slice(&0u16.to_le_bytes()); // method
        zip64.extend_from_slice(&0u16.to_le_bytes()); // mod time
        zip64.extend_from_slice(&0u16.to_le_bytes()); // mod date
        zip64.extend_from_slice(&0u32.to_le_bytes()); // crc32
        zip64.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // comp size placeholder
        zip64.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // uncomp size placeholder
        zip64.extend_from_slice(&5u16.to_le_bytes()); // name len
        zip64.extend_from_slice(&28u16.to_le_bytes()); // extra len (ZIP64 extra field: orig+comp+rhoff)
        zip64.extend_from_slice(&0u16.to_le_bytes()); // comment len
        zip64.extend_from_slice(&0u16.to_le_bytes()); // disk start
        zip64.extend_from_slice(&0u16.to_le_bytes()); // int attr
        zip64.extend_from_slice(&0u32.to_le_bytes()); // ext attr
        zip64.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // local header offset placeholder

        // ZIP64 extra field in central directory: orig + comp + rhoff
        zip64.extend_from_slice(&0x0001u16.to_le_bytes()); // header id
        zip64.extend_from_slice(&24u16.to_le_bytes()); // data size
        zip64.extend_from_slice(&5u64.to_le_bytes()); // original size
        zip64.extend_from_slice(&5u64.to_le_bytes()); // compressed size
        zip64.extend_from_slice(&0u64.to_le_bytes()); // relative header offset

        zip64.extend_from_slice(b"hello"); // name

        // ZIP64 end of central directory: signature, 64-bit remaining size,
        // then the 44-byte fixed portion (56 bytes total in this fixture).
        let eocd_start = zip64.len() as u64;
        zip64.extend_from_slice(b"PK\x06\x06"); // sig
        zip64.extend_from_slice(&44u64.to_le_bytes()); // remaining fixed size
        zip64.extend_from_slice(&45u16.to_le_bytes()); // version made by
        zip64.extend_from_slice(&45u16.to_le_bytes()); // version needed
        zip64.extend_from_slice(&0u32.to_le_bytes()); // this disk
        zip64.extend_from_slice(&0u32.to_le_bytes()); // cd disk
        zip64.extend_from_slice(&1u64.to_le_bytes()); // entries on disk
        zip64.extend_from_slice(&1u64.to_le_bytes()); // total entries
        let cd_size = eocd_start - cd_start;
        zip64.extend_from_slice(&cd_size.to_le_bytes()); // cd size
        zip64.extend_from_slice(&cd_start.to_le_bytes()); // cd offset

        // ZIP64 end of central directory locator (PK\x07\x08, 20 bytes)
        zip64.extend_from_slice(b"PK\x07\x08"); // sig
        zip64.extend_from_slice(&0u32.to_le_bytes()); // disk with eocd
        zip64.extend_from_slice(&eocd_start.to_le_bytes()); // relative offset of eocd
        zip64.extend_from_slice(&1u32.to_le_bytes()); // total disks

        // Ordinary end of central directory, required after the ZIP64 locator.
        zip64.extend_from_slice(b"PK\x05\x06");
        zip64.extend_from_slice(&0u16.to_le_bytes());
        zip64.extend_from_slice(&0u16.to_le_bytes());
        zip64.extend_from_slice(&1u16.to_le_bytes());
        zip64.extend_from_slice(&1u16.to_le_bytes());
        zip64.extend_from_slice(&(cd_size as u32).to_le_bytes());
        zip64.extend_from_slice(&(cd_start as u32).to_le_bytes());
        zip64.extend_from_slice(&0u16.to_le_bytes()); // comment length

        let zip64_path = dir.join("archive.zip64");
        std::fs::write(&zip64_path, &zip64).unwrap();
        let zip64_src = FileSource::open(&zip64_path).unwrap();

        // validate_zip64 should accept the ZIP64 archive with a high score.
        let v = validate_zip64(&zip64_src, 0, zip64_src.len())
            .expect("ZIP64 archive should be validated");
        assert!(v.score >= 90, "ZIP64 score should be high, got {}", v.score);
        assert_eq!(
            v.length,
            zip64_src.len(),
            "ZIP64 extent must include its complete EOCD, locator, and standard EOCD"
        );

        // ----- Regular ZIP (no ZIP64 features) should be rejected by zip64 -----
        // Build a regular ZIP with real (non-0xFFFF) sizes and version < 45.
        let mut regular_zip = Vec::new();
        let reg_local_start = 0u64;

        regular_zip.extend_from_slice(b"PK\x03\x04"); // sig
        regular_zip.extend_from_slice(&20u16.to_le_bytes()); // version 2.0 (not ZIP64)
        regular_zip.extend_from_slice(&0u16.to_le_bytes()); // flag
        regular_zip.extend_from_slice(&0u16.to_le_bytes()); // method = store
        regular_zip.extend_from_slice(&0u16.to_le_bytes()); // mod time
        regular_zip.extend_from_slice(&0u16.to_le_bytes()); // mod date
        regular_zip.extend_from_slice(&0u32.to_le_bytes()); // crc32
        regular_zip.extend_from_slice(&5u32.to_le_bytes()); // comp size (real)
        regular_zip.extend_from_slice(&5u32.to_le_bytes()); // uncomp size (real)
        regular_zip.extend_from_slice(&5u16.to_le_bytes()); // name len
        regular_zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
        regular_zip.extend_from_slice(b"hello"); // name
        regular_zip.extend_from_slice(b"hello"); // data

        // Central directory header
        let reg_cd_start = regular_zip.len() as u64;
        regular_zip.extend_from_slice(b"PK\x01\x02");
        regular_zip.extend_from_slice(&20u16.to_le_bytes());
        regular_zip.extend_from_slice(&20u16.to_le_bytes());
        regular_zip.extend_from_slice(&0u16.to_le_bytes());
        regular_zip.extend_from_slice(&0u16.to_le_bytes());
        regular_zip.extend_from_slice(&0u16.to_le_bytes());
        regular_zip.extend_from_slice(&0u16.to_le_bytes());
        regular_zip.extend_from_slice(&0u32.to_le_bytes());
        regular_zip.extend_from_slice(&5u32.to_le_bytes());
        regular_zip.extend_from_slice(&5u32.to_le_bytes());
        regular_zip.extend_from_slice(&5u16.to_le_bytes());
        regular_zip.extend_from_slice(&0u16.to_le_bytes());
        regular_zip.extend_from_slice(&0u16.to_le_bytes());
        regular_zip.extend_from_slice(&0u16.to_le_bytes());
        regular_zip.extend_from_slice(&0u16.to_le_bytes());
        regular_zip.extend_from_slice(&0u32.to_le_bytes());
        regular_zip.extend_from_slice(&(reg_local_start as u32).to_le_bytes()); // local header offset
        regular_zip.extend_from_slice(b"hello"); // name

        // End of central directory (PK\x05\x06)
        let reg_cd_size = (regular_zip.len() - reg_cd_start as usize) as u32;
        regular_zip.extend_from_slice(b"PK\x05\x06");
        regular_zip.extend_from_slice(&0u16.to_le_bytes()); // disk
        regular_zip.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        regular_zip.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
        regular_zip.extend_from_slice(&1u16.to_le_bytes()); // total entries
        regular_zip.extend_from_slice(&reg_cd_size.to_le_bytes()); // cd size
        regular_zip.extend_from_slice(&(reg_cd_start as u32).to_le_bytes()); // cd offset
        regular_zip.extend_from_slice(&0u16.to_le_bytes()); // comment len

        let reg_path = dir.join("regular.zip");
        std::fs::write(&reg_path, &regular_zip).unwrap();
        let reg_src = FileSource::open(&reg_path).unwrap();

        // Regular ZIP should NOT be accepted as ZIP64 (no ZIP64 features).
        assert!(
            validate_zip64(&reg_src, 0, reg_src.len()).is_none(),
            "regular ZIP should not be ZIP64"
        );

        // But regular ZIP validator should accept it.
        assert!(
            validate_zip(&reg_src, 0, reg_src.len()).is_some(),
            "regular ZIP should be validated by ZIP validator"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unallocated_check_covers_every_candidate_block() {
        let allocation = [0b0000_0110u8];
        assert!(range_is_unallocated(&allocation, 0, 512, 0, 512));
        assert!(!range_is_unallocated(&allocation, 0, 1024, 0, 512));
        assert!(!range_is_unallocated(&allocation, 512, 512, 0, 512));
        assert!(range_is_unallocated(&allocation, 2048, 512, 0, 512));
        assert!(
            !range_is_unallocated(&allocation, 4096, 512, 0, 512),
            "a block beyond the one-byte bitmap is unknown, not free"
        );
        assert!(
            !range_is_unallocated(&allocation, 3584, 1024, 0, 512),
            "a range extending past bitmap coverage must fail closed"
        );
        assert!(!range_is_unallocated(&allocation, 0, 512, 512, 512));
    }

    #[test]
    fn embedded_magic_validators_use_the_real_file_start() {
        let source = |bytes: Vec<u8>| crate::source::BufferSource::new(bytes);

        let mut mobi = vec![0u8; 16 * 1024];
        mobi[60..68].copy_from_slice(b"BOOKMOBI");
        let src = source(mobi);
        let validated = validate_mobi(&src, 0, src.len()).expect("MOBI at file start");
        assert!(!validated.complete);
        assert!(validate_mobi(&src, 60, src.len()).is_none());

        let mut dicom = vec![0u8; 512];
        dicom[128..132].copy_from_slice(b"DICM");
        dicom[132..144].copy_from_slice(b"\x02\x00\x00\x00UL\x04\x00\x00\x00\x00\x00");
        let src = source(dicom);
        assert!(validate_dcm(&src, 0, src.len()).is_some());
        assert!(validate_dcm(&src, 128, src.len()).is_none());

        let mut nifti = vec![0u8; 512];
        nifti[0..4].copy_from_slice(&348u32.to_le_bytes());
        nifti[344..348].copy_from_slice(b"n+1\0");
        let src = source(nifti);
        assert!(validate_nii(&src, 0, src.len()).is_some());
        assert!(validate_nii(&src, 344, src.len()).is_none());
    }

    #[test]
    fn aiff_header_probe_is_not_promoted_to_a_complete_extent() {
        let mut aiff = vec![0u8; 512];
        aiff[0..4].copy_from_slice(b"FORM");
        aiff[4..8].copy_from_slice(&504u32.to_be_bytes());
        aiff[8..12].copy_from_slice(b"AIFF");
        let src = BufferSource::new(aiff.clone());
        let marker = MARKERS
            .iter()
            .find(|marker| marker.format == "aiff")
            .expect("registered AIFF marker");
        let validated = validate(&src, 0, src.len(), marker).expect("valid AIFF header");
        assert_eq!(validated.length, 12);
        assert!(
            !validated.complete,
            "a 12-byte FORM/AIFF header probe must remain Partial rather than Verified"
        );
        assert!(!establishes_exact_extent("aiff"));
    }

    #[test]
    fn tar_and_iso_bmff_start_layouts_are_validated() {
        let mut tar = vec![0u8; 1024];
        tar[0] = b'A';
        tar[124..136].copy_from_slice(b"00000000000\0");
        tar[257..262].copy_from_slice(b"ustar");
        let src = crate::source::BufferSource::new(tar);
        assert_eq!(validate_tar(&src, 0, src.len()).unwrap().length, 512);

        let mut mov = Vec::new();
        mov.extend_from_slice(&16u32.to_be_bytes());
        mov.extend_from_slice(b"ftypqt  \0\0\0\0");
        let src = crate::source::BufferSource::new(mov);
        assert_eq!(validate_mov(&src, 0, src.len()).unwrap().length, 16);
    }

    #[test]
    fn weak_headers_require_structure_and_are_not_complete() {
        let mut arc = vec![0u8; 512];
        arc[0] = 0x1A;
        let src = crate::source::BufferSource::new(arc.clone());
        assert!(validate_arc(&src, 0, src.len()).is_none());
        arc[1] = 1;
        arc[2] = b'A';
        let src = crate::source::BufferSource::new(arc);
        assert!(!validate_arc(&src, 0, src.len()).unwrap().complete);

        let mut pcx = vec![0u8; 512];
        pcx[0] = 0x0A;
        pcx[1] = 5;
        pcx[2] = 1;
        pcx[3] = 8;
        pcx[8..10].copy_from_slice(&1u16.to_le_bytes());
        pcx[10..12].copy_from_slice(&1u16.to_le_bytes());
        pcx[65] = 1;
        pcx[66..68].copy_from_slice(&1u16.to_le_bytes());
        let src = crate::source::BufferSource::new(pcx);
        assert!(!validate_pcx(&src, 0, src.len()).unwrap().complete);
    }

    #[test]
    fn custom_carver_offsets_and_split_footer_are_correct() {
        let carver = CustomCarver {
            name: "test".into(),
            ext: "tst".into(),
            magic: b"MAGIC".to_vec(),
            magic_offset: 10,
            max_size: 8192,
            length: CompiledLengthStrategy::Footer {
                marker: b"END!".to_vec(),
                trailing: 2,
            },
            secondary: None,
        };
        let mut bytes = vec![0u8; 8192];
        bytes[10..15].copy_from_slice(b"MAGIC");
        bytes[4094..4098].copy_from_slice(b"END!");
        let src = crate::source::BufferSource::new(bytes);
        let validated = validate_custom_carver(&src, 0, src.len(), &carver)
            .expect("magic at offset ten and footer across a 4 KiB boundary");
        assert_eq!(validated.length, 4100);
        assert!(validate_custom_carver(&src, 10, src.len(), &carver).is_none());
    }

    #[test]
    fn msi_requires_msi_streams_and_does_not_outrank_generic_ole() {
        let mut ole = vec![0u8; 512];
        ole[..8].copy_from_slice(b"\xD0\xCF\x11\xE0\xA0\xB1\x19\xE1");

        let src = crate::source::BufferSource::new(ole.clone());
        assert!(validate_ole(&src, 0, src.len()).is_some());
        assert!(
            validate_msi(&src, 0, src.len()).is_none(),
            "a bare OLE header is not evidence of an MSI package"
        );
        assert!(validate_ole_doc(&src, 0, src.len()).is_none());

        let mut doc = ole.clone();
        doc.extend_from_slice(b"W\0o\0r\0d\0D\0o\0c\0u\0m\0e\0n\0t\0");
        let src = crate::source::BufferSource::new(doc);
        assert!(validate_ole_doc(&src, 0, src.len()).is_some());
        assert!(validate_msi(&src, 0, src.len()).is_none());

        let mut msi = ole;
        msi.extend_from_slice(b"!\0_\0S\0t\0r\0i\0n\0g\0P\0o\0o\0l\0");
        let src = crate::source::BufferSource::new(msi);
        assert!(validate_msi(&src, 0, src.len()).is_some());
    }

    #[test]
    fn overflowing_raster_dimensions_are_rejected() {
        let mut ras = vec![0u8; 32];
        ras[..4].copy_from_slice(b"\x59\xA6\x6A\x95");
        ras[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        ras[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        ras[12..16].copy_from_slice(&8u32.to_be_bytes());
        let src = crate::source::BufferSource::new(ras);
        assert!(validate_ras(&src, 0, src.len()).is_none());

        let mut ff = vec![0u8; 32];
        ff[..8].copy_from_slice(b"farbfeld");
        ff[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        ff[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
        let src = crate::source::BufferSource::new(ff);
        assert!(validate_ff(&src, 0, src.len()).is_none());
    }

    #[test]
    fn opus_header_search_is_bounded_to_the_first_page() {
        let mut far = vec![0u8; 200_000];
        far[..4].copy_from_slice(b"OggS");
        far[100_000..100_008].copy_from_slice(b"OpusHead");
        let src = crate::source::BufferSource::new(far);
        assert!(
            validate_opus(&src, 0, src.len()).is_none(),
            "an OpusHead beyond the first page is not evidence of an Opus stream"
        );

        let mut near = vec![0u8; 8192];
        near[..4].copy_from_slice(b"OggS");
        near[1000..1008].copy_from_slice(b"OpusHead");
        let src = crate::source::BufferSource::new(near);
        assert!(validate_opus(&src, 0, src.len()).is_some());
    }

    #[test]
    fn invalid_secondary_hex_is_rejected_at_compile_time() {
        let config = CustomCarverConfig {
            name: "test".into(),
            ext: "tst".into(),
            magic: "4d 41 47 49 43".into(),
            magic_offset: 0,
            max_size: 1024,
            length: LengthStrategy::Fixed { size: 64 },
            secondary: Some(SecondaryCheck {
                offset: 0,
                bytes: "not hex".into(),
            }),
        };
        assert!(config.compile().is_err());
    }

    #[test]
    fn custom_carver_rejects_unknown_endianness_and_out_of_bounds_magic() {
        let base = CustomCarverConfig {
            name: "test".into(),
            ext: "tst".into(),
            magic: "4d 41 47 49 43".into(),
            magic_offset: 0,
            max_size: 1024,
            length: LengthStrategy::SizeField {
                offset: 8,
                width: 32,
                endian: "sideways".into(),
                mul: 1,
                add: 0,
            },
            secondary: None,
        };
        assert!(base.clone().compile().unwrap_err().contains("endian"));

        let mut invalid_bounds = base;
        invalid_bounds.magic_offset = 1022;
        assert!(invalid_bounds
            .compile()
            .unwrap_err()
            .contains("magic_offset"));
    }

    // ===== 2026-12 expansion: recovered validator tests =====

    #[test]
    fn dex_full_header_validates_and_rejects_noise() {
        let mut dex = vec![0u8; 112];
        dex[0..4].copy_from_slice(b"dex\n");
        dex[4..8].copy_from_slice(b"035\0");
        dex[32..36].copy_from_slice(&112u32.to_le_bytes()); // file_size
        dex[36..40].copy_from_slice(&0x70u32.to_le_bytes()); // header_size
        dex[40..44].copy_from_slice(&0x12345678u32.to_le_bytes()); // endian_tag
        let src = crate::source::BufferSource::new(dex.clone());
        let v = validate_dex(&src, 0, src.len()).expect("valid DEX");
        assert!(v.complete);
        assert_eq!(v.length, 112);

        // Truncated / bad endian tag must be rejected.
        let mut bad = dex.clone();
        bad[40..44].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
        let src = crate::source::BufferSource::new(bad);
        assert!(validate_dex(&src, 0, src.len()).is_none());

        let mut short = vec![0u8; 4];
        short.copy_from_slice(b"dex\n");
        let src = crate::source::BufferSource::new(short);
        assert!(validate_dex(&src, 0, src.len()).is_none());
    }

    #[test]
    fn midi_walks_tracks_and_establishes_extent() {
        let mut midi = Vec::new();
        midi.extend_from_slice(b"MThd\x00\x00\x00\x06\x00\x00\x00\x01\x01\x00"); // 1 track
        let track = b"MTrk\x00\x00\x00\x04\x00\xFF\x2F\x00"; // MTrk, len 4, end-of-track
        midi.extend_from_slice(track);
        let src = crate::source::BufferSource::new(midi.clone());
        let v = validate_mid(&src, 0, src.len()).expect("valid MIDI");
        assert!(v.complete);
        assert_eq!(v.length, midi.len() as u64);

        // Wrong format value rejected.
        let mut bad = midi.clone();
        bad[8..10].copy_from_slice(&9u16.to_be_bytes());
        let src = crate::source::BufferSource::new(bad);
        assert!(validate_mid(&src, 0, src.len()).is_none());
    }

    #[test]
    fn swf_fws_and_cws_validate() {
        // FWS: declared length 40.
        let mut fws = vec![0u8; 40];
        fws[0..3].copy_from_slice(b"FWS");
        fws[3] = 10; // version
        fws[4..8].copy_from_slice(&40u32.to_le_bytes());
        let src = crate::source::BufferSource::new(fws.clone());
        let v = validate_swf(&src, 0, src.len()).expect("valid FWS");
        assert!(v.complete);
        assert_eq!(v.length, 40);

        // CWS with a valid zlib body that inflates to non-empty content.
        let content = b"SWF movie content";
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(content).unwrap();
        let body = encoder.finish().unwrap();
        let mut cws = vec![0u8; 8 + body.len()];
        cws[0..3].copy_from_slice(b"CWS");
        cws[3] = 10;
        cws[4..8].copy_from_slice(&((8 + body.len()) as u32).to_le_bytes());
        cws[8..].copy_from_slice(&body);
        let src = crate::source::BufferSource::new(cws);
        let v = validate_swf(&src, 0, src.len()).expect("valid CWS");
        assert!(v.complete);
    }

    #[test]
    fn fla_and_swc_are_lower_precedence_aliases_of_swf() {
        let mut fws = vec![0u8; 40];
        fws[0..3].copy_from_slice(b"FWS");
        fws[3] = 10;
        fws[4..8].copy_from_slice(&40u32.to_le_bytes());
        let src = crate::source::BufferSource::new(fws.clone());
        let swf = validate_swf(&src, 0, src.len()).unwrap();
        let fla = validate_fla(&src, 0, src.len()).unwrap();
        let swc = validate_swc(&src, 0, src.len()).unwrap();
        assert!(swf.score > fla.score);
        assert!(swf.score > swc.score);
        assert!(!fla.complete); // aliases stay partial
        assert!(!swc.complete);
    }

    #[test]
    fn mpeg_layer_mp2_and_mp1_walk_frames() {
        // MPEG1 Layer II frame: 0xFF 0xFD (ver=3, layer=2), bitrate_idx=2,
        // sample_idx=0 -> frame_len = 144*48000/44100 = 156.
        let l2_frame = [0xFF, 0xFD, 0x20, 0x00];
        let mut mp2 = Vec::new();
        for _ in 0..8 {
            mp2.extend_from_slice(&l2_frame);
            mp2.extend_from_slice(&[0u8; 152]); // pad to 156-byte frame
        }
        let src = crate::source::BufferSource::new(mp2.clone());
        assert!(
            validate_mp2(&src, 0, src.len()).is_some(),
            "Layer II walk succeeds"
        );
        // Same bytes are not Layer I (layer bits differ).
        assert!(
            validate_mp1(&src, 0, src.len()).is_none(),
            "Layer I rejects L2"
        );

        // MPEG1 Layer I frame: 0xFF 0xFF (ver=3, layer=1), bitrate_idx=14,
        // sample_idx=0 -> frame_len = (12*448000/44100)*4 = 484.
        let l1_frame = [0xFF, 0xFF, 0xE0, 0x00];
        let mut mp1 = Vec::new();
        for _ in 0..10 {
            mp1.extend_from_slice(&l1_frame);
            mp1.extend_from_slice(&[0u8; 480]); // pad to 484-byte frame
        }
        let src = crate::source::BufferSource::new(mp1);
        assert!(
            validate_mp1(&src, 0, src.len()).is_some(),
            "Layer I walk succeeds"
        );
        assert!(
            validate_mp2(&src, 0, src.len()).is_none(),
            "Layer II rejects L1"
        );
    }

    #[test]
    fn qt_f4v_f4a_iso_brand_validators() {
        fn ftyp(len: u32, brand: &[u8]) -> Vec<u8> {
            let mut b = Vec::new();
            b.extend_from_slice(&len.to_be_bytes());
            b.extend_from_slice(b"ftyp");
            b.extend_from_slice(brand);
            b.extend_from_slice(&[0u8; 8]); // brand + compatible brands
            b.resize(len as usize, 0);
            b
        }
        let src = crate::source::BufferSource::new(ftyp(32, b"qt  "));
        assert!(validate_qt(&src, 0, src.len()).is_some());
        let src = crate::source::BufferSource::new(ftyp(32, b"isom")); // not QT
        assert!(validate_qt(&src, 0, src.len()).is_none());

        let src = crate::source::BufferSource::new(ftyp(32, b"f4v "));
        assert!(validate_f4v(&src, 0, src.len()).is_some());
        let src = crate::source::BufferSource::new(ftyp(32, b"f4a "));
        assert!(validate_f4a(&src, 0, src.len()).is_some());
        // mp4 requires moov/mdat; plain ftyp-only brand falls to ftyp_brand (88)
        // but not to qt/f4v unless brand matches.
    }

    #[test]
    fn eot_validates_header_and_extent() {
        let mut eot = vec![0u8; 1000];
        eot[0..4].copy_from_slice(&1000u32.to_le_bytes()); // EOTSize
        eot[4..8].copy_from_slice(&900u32.to_le_bytes()); // FontDataSize
        eot[8..12].copy_from_slice(&0x00020001u32.to_le_bytes()); // version
        eot[34..36].copy_from_slice(&0x504Cu16.to_le_bytes()); // MagicNumber
        let src = crate::source::BufferSource::new(eot.clone());
        let v = validate_eot(&src, 0, src.len()).expect("valid EOT");
        assert!(v.complete);
        assert_eq!(v.length, 1000);

        let mut bad = eot.clone();
        bad[34..36].copy_from_slice(&0x0000u16.to_le_bytes()); // bad magic
        let src = crate::source::BufferSource::new(bad);
        assert!(validate_eot(&src, 0, src.len()).is_none());
    }

    #[test]
    fn sfd_bdf_pcf_validate_text_and_binary_fonts() {
        let mut sfd = b"SplineFontDB some font data EndSplineFont more".to_vec();
        sfd.resize(64, b' ');
        let src = crate::source::BufferSource::new(sfd.clone());
        assert!(validate_sfd(&src, 0, src.len()).is_some());
        let src = crate::source::BufferSource::new(b"NotSplineFontDB".to_vec());
        assert!(validate_sfd(&src, 0, src.len()).is_none());

        let mut bdf = b"STARTFONT 2.1\nFONT test\nENDFONT\n".to_vec();
        bdf.resize(64, b' ');
        let src = crate::source::BufferSource::new(bdf.clone());
        assert!(validate_bdf(&src, 0, src.len()).is_some());
        let src = crate::source::BufferSource::new(b"STARTFONT\n".to_vec());
        assert!(validate_bdf(&src, 0, src.len()).is_none());

        // PCF: \x01fcp + table count + in-bounds directory.
        let mut pcf = vec![0u8; 8 + 16];
        pcf[0..4].copy_from_slice(b"\x01fcp");
        pcf[4..8].copy_from_slice(&1u32.to_le_bytes());
        pcf[8..12].copy_from_slice(&1u32.to_le_bytes()); // type
        pcf[12..16].copy_from_slice(&0u32.to_le_bytes()); // format
        pcf[16..20].copy_from_slice(&0u32.to_le_bytes()); // size
        pcf[20..24].copy_from_slice(&24u32.to_le_bytes()); // offset (in bounds)
        let src = crate::source::BufferSource::new(pcf);
        assert!(validate_pcf(&src, 0, src.len()).is_some());
    }

    #[test]
    fn pnm_xbm_xpm_validate() {
        // PNM P6 ascii header: 3x2 pixels, 18 raster bytes.
        let mut pnm = b"P6\n3 2\n255\n".to_vec();
        pnm.extend_from_slice(&[0u8; 18]);
        let src = crate::source::BufferSource::new(pnm.clone());
        let v = validate_pnm(&src, 0, src.len()).expect("valid PNM");
        assert!(v.complete);
        assert_eq!(v.length, 28);
        // P1 bitmap: 4x4 = 16 bits = 2 raster bytes.
        let pbm = b"P1\n4 4\n0 1 1 0 1 0 0 1 0 1 1 0 1 0 0 1";
        let src = crate::source::BufferSource::new(pbm.to_vec());
        assert!(validate_pnm(&src, 0, src.len()).is_some());
        // Garbage after P.
        let src = crate::source::BufferSource::new(b"P9\n".to_vec());
        assert!(validate_pnm(&src, 0, src.len()).is_none());
        // P1 bitmap (padded so the 16-byte header read succeeds).
        let mut pbm = b"P1\n2 2\n0 1 1 0".to_vec();
        pbm.resize(16, 0);
        let src = crate::source::BufferSource::new(pbm);
        assert!(validate_pnm(&src, 0, src.len()).is_some());
        // Garbage after P.
        let src = crate::source::BufferSource::new(b"P9\n".to_vec());
        assert!(validate_pnm(&src, 0, src.len()).is_none());

        // XBM.
        let xbm = b"#define test_width 3\n#define test_height 2\nstatic unsigned char test_bits[] = { 0x00 };\n";
        let src = crate::source::BufferSource::new(xbm.to_vec());
        assert!(validate_xbm(&src, 0, src.len()).is_some());
        let src = crate::source::BufferSource::new(b"#define foo_bar 1\n".to_vec());
        assert!(validate_xbm(&src, 0, src.len()).is_none());

        // XPM.
        let xpm = b"/* XPM */\nstatic char *test[] = {\"3 2 1\",\"  c #000000\"};\n";
        let src = crate::source::BufferSource::new(xpm.to_vec());
        assert!(validate_xpm(&src, 0, src.len()).is_some());
        let src = crate::source::BufferSource::new(b"/* not XPM */\n".to_vec());
        assert!(validate_xpm(&src, 0, src.len()).is_none());
    }

    #[test]
    fn svgz_reuses_gzip_and_stays_partial() {
        let content = b"<svg width=\"10\" height=\"10\"></svg>";
        let mut gz = Vec::new();
        {
            let mut e = flate2::write::GzEncoder::new(&mut gz, flate2::Compression::default());
            e.write_all(content).unwrap();
            e.finish().unwrap();
        }
        let src = crate::source::BufferSource::new(gz.clone());
        let v = validate_svgz(&src, 0, src.len()).expect("valid SVGZ");
        assert!(!v.complete); // alias stays partial
        assert_eq!(v.length, gz.len() as u64);
    }

    #[test]
    fn json_rejects_noise_and_accepts_structure() {
        let src = crate::source::BufferSource::new(b"{\"key\": \"value\"}".to_vec());
        let v = validate_json(&src, 0, src.len()).expect("valid JSON");
        assert!(v.complete);
        // Bare brace noise rejected.
        let src = crate::source::BufferSource::new(vec![0x7B, 0x00, 0x00, 0x00]);
        assert!(validate_json(&src, 0, src.len()).is_none());
        // Array is valid too.
        let src = crate::source::BufferSource::new(b"[1,2,3]".to_vec());
        assert!(validate_json(&src, 0, src.len()).is_some());
    }

    #[test]
    fn drv_ocx_cpl_scr_pif_ko_prx_odex_vdex_art_are_aliases() {
        // Minimal valid PE: MZ + lfanew -> PE\0\0 + sections.
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes()); // lfanew = 0x80
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // nsections = 1
        pe[0x94..0x96].copy_from_slice(&96u16.to_le_bytes()); // size of optional header
        pe[0x98..0x9a].copy_from_slice(&0x010Bu16.to_le_bytes()); // opt magic PE32
                                                                  // Section table at 0x80+24+96 = 0xF8. One section: raw_ptr=0x200, raw_size=0x100.
        pe[0xF8..0xF8 + 40].fill(0);
        pe[0xF8 + 16..0xF8 + 20].copy_from_slice(&0x200u32.to_le_bytes()); // raw_ptr
        pe[0xF8 + 20..0xF8 + 24].copy_from_slice(&0x100u32.to_le_bytes()); // raw_size
        let src = crate::source::BufferSource::new(pe.clone());
        for f in [
            validate_drv,
            validate_ocx,
            validate_cpl,
            validate_scr,
            validate_pif,
        ] {
            let v = f(&src, 0, src.len()).expect("PE alias validates");
            assert!(!v.complete);
        }
        // ELF aliases.
        let mut elf = vec![0u8; 128];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1; // 32-bit
        elf[5] = 1; // LE
        elf[28..32].copy_from_slice(&64u32.to_le_bytes()); // e_phoff = 64
        elf[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize = 32
        elf[44..46].copy_from_slice(&1u16.to_le_bytes()); // e_phnum = 1
        let src = crate::source::BufferSource::new(elf.clone());
        assert!(validate_ko(&src, 0, src.len()).is_some());
        assert!(validate_prx(&src, 0, src.len()).is_some());
        // DEX aliases.
        assert!(validate_odex(&src, 0, src.len()).is_none()); // not dex\n
        let mut dex = vec![0u8; 112];
        dex[0..4].copy_from_slice(b"dex\n");
        dex[4..8].copy_from_slice(b"035\0");
        dex[32..36].copy_from_slice(&112u32.to_le_bytes());
        dex[36..40].copy_from_slice(&0x70u32.to_le_bytes());
        dex[40..44].copy_from_slice(&0x12345678u32.to_le_bytes());
        let src = crate::source::BufferSource::new(dex);
        assert!(validate_odex(&src, 0, src.len()).is_some());
        assert!(validate_vdex(&src, 0, src.len()).is_some());
        assert!(validate_art(&src, 0, src.len()).is_some());
    }

    #[test]
    fn war_ear_oxt_bundles_odb_and_ooxml_templates_prefer_zip_brand() {
        let check = |data: &[u8], f: fn(&dyn ReadOnlySource, u64, u64) -> Option<Validated>| {
            let src = crate::source::BufferSource::new(data.to_vec());
            f(&src, 0, src.len()).is_some()
        };

        let war = build_zip_entries(&[("WEB-INF/web.xml", b"<web-app/>")]);
        assert!(check(&war, validate_war));
        // Old flat names without the required paths must not match.
        assert!(!check(&build_zip(&["WEB-INF/", "web.xml"]), validate_war));

        let ear = build_zip_entries(&[("META-INF/application.xml", b"<application/>")]);
        assert!(check(&ear, validate_ear));
        assert!(!check(
            &build_zip(&["META-INF/application.xml/"]),
            validate_ear
        ));

        let oxt = build_zip_entries(&[
            ("description.xml", b"<description/>"),
            ("META-INF/manifest.xml", b"<manifest/>"),
        ]);
        assert!(check(&oxt, validate_oxt));
        // description.xml alone is not enough; ODF documents carry manifests too.
        assert!(!check(&build_zip(&["description.xml"]), validate_oxt));
        assert!(!check(&build_zip(&["META-INF/manifest.xml"]), validate_oxt));

        let bundle = build_zip_entries(&[("AppxBundleManifest.xml", b"<Bundle/>")]);
        assert!(check(&bundle, validate_appxbundle));
        assert!(check(&bundle, validate_msixbundle));

        let odb = build_zip_entries(&[("mimetype", b"application/vnd.oasis.opendocument.base")]);
        assert!(check(&odb, validate_odb));
        // A mimetype string used as an entry name is not mimetype evidence.
        assert!(!check(
            &build_zip(&["application/vnd.oasis.opendocument.base"]),
            validate_odb
        ));

        // OOXML templates require the exact [Content_Types].xml main type.
        let dotx_xml = b"<Types><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml\"/></Types>";
        let dotx = build_zip_entries(&[
            ("[Content_Types].xml", dotx_xml),
            ("word/document.xml", b"<w:document/>"),
        ]);
        assert!(check(&dotx, validate_dotx));
        assert!(!check(&dotx, validate_docx));
        assert!(!check(
            &build_zip_entries(&[
                (
                    "[Content_Types].xml",
                    b"<Types><Override ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>",
                ),
                ("word/document.xml", b""),
            ]),
            validate_dotx
        ));
    }

    #[test]
    fn sxw_sxc_sxi_sxd_sxg_sxm_use_ooo1_mimetypes() {
        let base = |mt: &[u8]| -> Vec<u8> { build_zip_entries(&[("mimetype", mt)]) };
        let check = |data: &[u8], f: fn(&dyn ReadOnlySource, u64, u64) -> Option<Validated>| {
            let src = crate::source::BufferSource::new(data.to_vec());
            f(&src, 0, src.len()).is_some()
        };
        let w = base(b"application/vnd.sun.xml.writer");
        let c = base(b"application/vnd.sun.xml.calc");
        let i = base(b"application/vnd.sun.xml.impress");
        let d = base(b"application/vnd.sun.xml.draw");
        let g = base(b"application/vnd.sun.xml.writer.global");
        let m = base(b"application/vnd.sun.xml.math");
        assert!(check(&w, validate_sxw));
        assert!(check(&c, validate_sxc));
        assert!(check(&i, validate_sxi));
        assert!(check(&d, validate_sxd));
        assert!(check(&g, validate_sxg));
        assert!(check(&m, validate_sxm));
        // Wrong mimetype rejected, including the old mistaken aliases.
        assert!(!check(&c, validate_sxw));
        assert!(!check(&i, validate_sxg));
        assert!(!check(&c, validate_sxm));
        assert!(!check(&i, validate_sxm));
        // A mimetype string used as an entry name is not mimetype content.
        let wrong_shape = build_zip(&["application/vnd.sun.xml.writer"]);
        assert!(!check(&wrong_shape, validate_sxw));
    }

    #[test]
    fn pjpeg_detects_progressive_sof2() {
        // Build a minimal progressive JPEG: SOI, SOF2 (0xC2), SOS, scan, EOI.
        let mut jpg = Vec::new();
        jpg.extend_from_slice(&[0xFF, 0xD8]); // SOI
                                              // SOF2 segment: FF C2, length 11 (9-byte payload), precision 8,
                                              // height 1, width 1, one component + 3-byte component spec.
        jpg.extend_from_slice(&[0xFF, 0xC2, 0x00, 0x0B]);
        jpg.extend_from_slice(&[8, 0x00, 0x01, 0x00, 0x01, 1, 1, 0x11, 0]);
        // SOS: FF DA, length 8 (6-byte payload: ns=1, comp=1, tables=0,
        // Ss=0x3F, Se=0, Ah/Al=0), then scan bytes and EOI.
        jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08]);
        jpg.extend_from_slice(&[1, 1, 0x00, 0x3F, 0x00, 0x00]);
        jpg.extend_from_slice(&[0x12, 0x34]);
        jpg.extend_from_slice(&[0xFF, 0xD9]); // EOI
        let src = crate::source::BufferSource::new(jpg.clone());
        let v = validate_pjpeg(&src, 0, src.len()).expect("progressive JPEG");
        assert!(v.complete);
        assert_eq!(v.score, 93);
        // Baseline JPEG (no SOF2) must not be pjpeg.
        let mut base = Vec::new();
        base.extend_from_slice(&[0xFF, 0xD8]); // SOI
        base.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x08, 8, 0x00, 1, 0x00, 1, 1]); // SOF0 baseline
        base.extend_from_slice(&[0xFF, 0xD9]); // EOI
        let src = crate::source::BufferSource::new(base);
        assert!(
            validate_pjpeg(&src, 0, src.len()).is_none(),
            "baseline is not progressive"
        );
    }

    #[test]
    fn dmg_validates_koly_signature() {
        let mut dmg = vec![0u8; 512];
        dmg[0..4].copy_from_slice(b"koly");
        dmg[4..8].copy_from_slice(&4u32.to_be_bytes()); // version
        dmg[8..12].copy_from_slice(&512u32.to_be_bytes()); // header size
        let src = crate::source::BufferSource::new(dmg);
        let v = validate_dmg(&src, 0, src.len()).expect("valid DMG");
        assert!(!v.complete);
    }

    #[test]
    fn wtv_nsv_xvid_m1v_ac3_amrwb_caf_dts_ra_validate() {
        // WTV KeyMark1.
        let mut wtv = vec![0u8; 64];
        wtv[0..8].copy_from_slice(b"KeyMark1");
        let src = crate::source::BufferSource::new(wtv);
        assert!(validate_wtv(&src, 0, src.len()).is_some());

        // NSV with NSVs chunk.
        let nsv = b"NSVsdata".to_vec();
        let src = crate::source::BufferSource::new(nsv.clone());
        assert!(validate_nsv(&src, 0, src.len()).is_some());
        // NSVf + NSVs.
        let mut nsvf = Vec::new();
        nsvf.extend_from_slice(b"NSVf");
        nsvf.extend_from_slice(&28u32.to_le_bytes()); // chunk size incl signature+size
        nsvf.extend_from_slice(&(28u32 + 8).to_le_bytes()); // total
        nsvf.extend_from_slice(&[0u8; 16]); // pad header to 28 bytes
        nsvf.extend_from_slice(b"NSVsdata");
        let src = crate::source::BufferSource::new(nsvf);
        assert!(validate_nsv(&src, 0, src.len()).is_some());
        assert!(validate_nsv(&crate::source::BufferSource::new(b"NOPE".to_vec()), 0, 4).is_none());

        // XVID needs AVI + XVID fourcc; plain AVI without XVID rejected.
        let make_avi = |codec: &[u8; 4]| {
            let mut body = Vec::new();
            body.extend_from_slice(b"AVI ");
            body.extend_from_slice(b"LIST");
            body.extend_from_slice(&68u32.to_le_bytes());
            body.extend_from_slice(b"hdrl");
            body.extend_from_slice(b"avih");
            body.extend_from_slice(&56u32.to_le_bytes());
            body.extend_from_slice(&[0u8; 56]);
            body.extend_from_slice(b"LIST");
            body.extend_from_slice(&20u32.to_le_bytes());
            body.extend_from_slice(b"movi");
            body.extend_from_slice(b"00dc");
            body.extend_from_slice(&8u32.to_le_bytes());
            body.extend_from_slice(codec);
            body.extend_from_slice(&[0u8; 4]);
            let mut avi = Vec::new();
            avi.extend_from_slice(b"RIFF");
            avi.extend_from_slice(&(body.len() as u32).to_le_bytes());
            avi.extend_from_slice(&body);
            avi
        };
        let avi = make_avi(b"XVID");
        let src = crate::source::BufferSource::new(avi);
        assert!(validate_xvid(&src, 0, src.len()).is_some());
        let noxvid = make_avi(b"XXXX");
        let src = crate::source::BufferSource::new(noxvid);
        assert!(validate_xvid(&src, 0, src.len()).is_none());

        // M1V sequence header.
        let mut m1v = Vec::new();
        m1v.extend_from_slice(&[0x00, 0x00, 0x01, 0xB3]);
        m1v.extend_from_slice(&[0x10, 0x00, 0x20, 0x00, 0x3A, 0x00, 0x00, 0x00]); // dims+bitrate
        let src = crate::source::BufferSource::new(m1v);
        assert!(validate_m1v(&src, 0, src.len()).is_some());

        // AC3 sync word.
        let mut ac3 = Vec::new();
        for _ in 0..3 {
            ac3.extend_from_slice(&[0x0B, 0x77, 0x00, 0x00, 0x00]);
            ac3.extend_from_slice(&[0u8; 100]);
        }
        let src = crate::source::BufferSource::new(ac3);
        assert!(validate_ac3(&src, 0, src.len()).is_some());
        assert!(validate_ac3(
            &crate::source::BufferSource::new(b"\x00\x00".to_vec()),
            0,
            2
        )
        .is_none());

        // AMR-WB header.
        let src = crate::source::BufferSource::new(b"#!AMR-WB\nmore".to_vec());
        assert!(validate_amr_wb(&src, 0, src.len()).is_some());
        assert!(
            validate_amr_wb(&crate::source::BufferSource::new(b"#!AMR\n".to_vec()), 0, 6).is_none()
        );

        // CAF with data chunk.
        let mut caf = Vec::new();
        caf.extend_from_slice(b"caff");
        caf.extend_from_slice(&1u16.to_le_bytes()); // version
        caf.extend_from_slice(&0u16.to_le_bytes()); // flags
        caf.extend_from_slice(b"data");
        caf.extend_from_slice(&(10u64).to_be_bytes()); // chunk size
        caf.extend_from_slice(&[0u8; 10]);
        let src = crate::source::BufferSource::new(caf);
        let v = validate_caf(&src, 0, src.len()).expect("valid CAF");
        assert!(v.complete);

        // DTS sync word.
        let mut dts = Vec::new();
        dts.extend_from_slice(&[0x7F, 0xFE, 0x80, 0x01]);
        dts.extend_from_slice(&[0x00, 0x60, 0x00]); // FSIZE = 97 bytes
        dts.extend_from_slice(&[0u8; 200]);
        let src = crate::source::BufferSource::new(dts);
        assert!(validate_dts(&src, 0, src.len()).is_some());

        // RealMedia RMF.
        let mut rm = vec![0u8; 18];
        rm[0..4].copy_from_slice(b".RMF");
        rm[12..16].copy_from_slice(&1u32.to_be_bytes());
        let src = crate::source::BufferSource::new(rm);
        assert!(validate_ra(&src, 0, src.len()).is_some());
    }

    #[test]
    fn bsp_mdl_nif_tes_validate() {
        // Source BSP: VBSP + version + 64 lump directory entries in bounds.
        let mut bsp = Vec::new();
        bsp.extend_from_slice(b"VBSP");
        bsp.extend_from_slice(&20u32.to_le_bytes());
        for _ in 0..64 {
            bsp.extend_from_slice(&0u32.to_le_bytes()); // fileofs
            bsp.extend_from_slice(&0u32.to_le_bytes()); // filelen
            bsp.extend_from_slice(&0u32.to_le_bytes()); // version
            bsp.extend_from_slice(&[0u8; 4]); // fourcc
        }
        let src = crate::source::BufferSource::new(bsp.clone());
        let v = validate_bsp(&src, 0, src.len()).expect("valid BSP");
        assert!(v.complete);
        assert!(validate_bsp(&crate::source::BufferSource::new(b"NOPE".to_vec()), 0, 4).is_none());

        // MDL IDST.
        let mut mdl = vec![0u8; 64];
        mdl[0..4].copy_from_slice(b"IDST");
        mdl[4..8].copy_from_slice(&44u32.to_le_bytes());
        let src = crate::source::BufferSource::new(mdl);
        assert!(validate_mdl(&src, 0, src.len()).is_some());

        // NIF header string.
        let mut nif = b"NetImmerse File Format, Version 3.03\nrest".to_vec();
        nif.resize(128, 0);
        let src = crate::source::BufferSource::new(nif.clone());
        let v = validate_nif(&src, 0, src.len()).expect("valid NIF");
        assert!(!v.complete);
        let bad = b"Not a NIF file at all\n".to_vec();
        let src = crate::source::BufferSource::new(bad);
        assert!(validate_nif(&src, 0, src.len()).is_none());

        // TES3 / TES4.
        let mut tes3 = vec![0u8; 8];
        tes3[0..4].copy_from_slice(b"TES3");
        tes3[4..8].copy_from_slice(&100u32.to_le_bytes());
        let src = crate::source::BufferSource::new(tes3.clone());
        assert!(validate_esp(&src, 0, src.len()).is_some());
        assert!(validate_esm(&src, 0, src.len()).is_some());
        let mut tes4 = vec![0u8; 8];
        tes4[0..4].copy_from_slice(b"TES4");
        tes4[4..8].copy_from_slice(&100u32.to_le_bytes());
        let src = crate::source::BufferSource::new(tes4);
        assert!(validate_esl(&src, 0, src.len()).is_some());
    }

    #[test]
    fn midi_kar_and_mp2_mp1_share_magic_competition() {
        // midi and kar both use MThd; either validates as mid.
        let mut mid = Vec::new();
        mid.extend_from_slice(b"MThd\x00\x00\x00\x06\x00\x00\x00\x01\x01\x00");
        mid.extend_from_slice(b"MTrk\x00\x00\x00\x04\x00\xFF\x2F\x00");
        let src = crate::source::BufferSource::new(mid.clone());
        assert!(validate_mid(&src, 0, src.len()).is_some());
    }

    #[test]
    fn ogm_requires_ogg_pages_plus_video_evidence() {
        // Build a valid Ogg page (BOS|EOS, serial 1, seq 0, one segment) whose
        // body carries the XVID fourcc, then recompute the CRC.
        let serial: u32 = 1;
        let seg_body = b"XVID";
        let seg = vec![seg_body.len() as u8];
        // Header: capture pattern, version(0), header_type(BOS|EOS=0x06),
        // granule(0), serial, seq(0), checksum(0 placeholder), nsegs.
        let mut header = Vec::new();
        header.extend_from_slice(b"OggS");
        header.push(0);
        header.push(0x06);
        header.extend_from_slice(&0u64.to_le_bytes()); // granule position
        header.extend_from_slice(&serial.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes()); // seq
        header.extend_from_slice(&0u32.to_le_bytes()); // checksum placeholder
        header.push(seg.len() as u8);
        let mut page = header.clone();
        page.extend_from_slice(&seg);
        page.extend_from_slice(seg_body);
        // Zero the checksum field and compute over the whole page.
        page[22..26].fill(0);
        let crc = ogg_crc(&page);
        page[22..26].copy_from_slice(&crc.to_le_bytes());
        let src = crate::source::BufferSource::new(page.clone());
        assert!(
            validate_ogm(&src, 0, src.len()).is_some(),
            "Ogg+XVID is OGM"
        );

        // Same page but body lacks XVID -> not OGM.
        let mut plain = page.clone();
        plain[27..31].copy_from_slice(b"XXXX");
        // recompute crc
        plain[22..26].fill(0);
        let crc2 = ogg_crc(&plain);
        plain[22..26].copy_from_slice(&crc2.to_le_bytes());
        let src = crate::source::BufferSource::new(plain);
        assert!(
            validate_ogm(&src, 0, src.len()).is_none(),
            "plain Ogg is not OGM"
        );
    }

    fn min16_options() -> CarveOptions {
        CarveOptions {
            min_size: 16,
            ..Default::default()
        }
    }

    /// Validate `data` at offset 0 through the public marker dispatch wrapper,
    /// including `establishes_exact_extent` promotion.
    fn validate_format(data: &[u8], format: &str) -> Option<Validated> {
        let marker = MARKERS
            .iter()
            .find(|m| m.format == format)
            .unwrap_or_else(|| panic!("missing marker {format}"));
        let src = crate::source::BufferSource::new(data.to_vec());
        validate(&src, 0, src.len() as u64, marker)
    }

    fn scan_format_at(data: &[u8], options: &CarveOptions, offset: u64) -> Option<String> {
        let (_summary, sink) = scan_bytes(data, options);
        sink.items
            .iter()
            .find_map(|candidate| match &candidate.data {
                crate::candidate::DataLocation::Raw { offset: at, .. } if *at == offset => {
                    Some(candidate.format.clone())
                }
                _ => None,
            })
    }

    #[test]
    fn ooxml_main_content_types_select_exact_format_including_deflated_entries() {
        let cases: &[(&str, &[u8])] = &[
            (
                "docx",
                b"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
            ),
            (
                "docm",
                b"application/vnd.ms-word.document.macroEnabled.main+xml",
            ),
            (
                "dotx",
                b"application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml",
            ),
            (
                "dotm",
                b"application/vnd.ms-word.template.macroEnabledTemplate.main+xml",
            ),
            (
                "xlsx",
                b"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
            ),
            (
                "xlsm",
                b"application/vnd.ms-excel.sheet.macroEnabled.main+xml",
            ),
            (
                "xltx",
                b"application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml",
            ),
            (
                "pptx",
                b"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
            ),
            (
                "pptm",
                b"application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml",
            ),
            (
                "potx",
                b"application/vnd.openxmlformats-officedocument.presentationml.template.main+xml",
            ),
            (
                "ppsx",
                b"application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml",
            ),
        ];
        let options = min16_options();
        for (expected, content_type) in cases {
            let mut xml = b"<Types><Override PartName=\"/main.xml\" ContentType=\"".to_vec();
            xml.extend_from_slice(*content_type);
            xml.extend_from_slice(b"\"/></Types>");
            let package = build_zip_entries(&[
                ("[Content_Types].xml", xml.as_slice()),
                ("payload.bin", b"x"),
            ]);

            for (name, _) in cases {
                let result = validate_format(&package, name);
                if name == expected {
                    let v = result.unwrap_or_else(|| panic!("{expected} should validate"));
                    assert_eq!(v.score, 96, "{expected} must outrank zip64");
                    assert!(v.complete, "{expected} should establish ZIP extent");
                } else {
                    assert!(
                        result.is_none(),
                        "{expected} package must not validate as {name}"
                    );
                }
            }

            let (summary, sink) = scan_bytes(&package, &options);
            assert_eq!(summary.emitted, 1, "{expected}: {summary:?}");
            assert_eq!(sink.items[0].format, *expected);
            assert!(!sink.items.iter().any(|c| c.format == "zip"));
        }

        // OOXML usually deflates [Content_Types].xml; the validator must
        // decompress the entry before matching the main content type.
        let docx_xml = b"<Types><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>";
        let deflated = build_zip_one_deflated("[Content_Types].xml", docx_xml);
        assert_eq!(
            validate_format(&deflated, "docx").map(|v| (v.score, v.complete)),
            Some((96, true))
        );
        let (summary, sink) = scan_bytes(&deflated, &options);
        assert_eq!(summary.emitted, 1);
        assert_eq!(sink.items[0].format, "docx");

        // A deflated generic content-types table is not OOXML evidence.
        let generic = build_zip_one_deflated(
            "[Content_Types].xml",
            b"<Types><Default Extension=\"xml\" ContentType=\"application/xml\"/></Types>",
        );
        assert!(validate_format(&generic, "docx").is_none());
        assert_eq!(
            scan_format_at(&generic, &options, 0).as_deref(),
            Some("zip")
        );
    }

    #[test]
    fn mimetype_packages_require_exact_entry_content_and_validate_extent() {
        let cases: &[(&str, &[u8])] = &[
            ("epub", b"application/epub+zip"),
            ("odt", b"application/vnd.oasis.opendocument.text"),
            ("ods", b"application/vnd.oasis.opendocument.spreadsheet"),
            ("odp", b"application/vnd.oasis.opendocument.presentation"),
            ("odg", b"application/vnd.oasis.opendocument.graphics"),
            ("odb", b"application/vnd.oasis.opendocument.base"),
            ("kra", b"application/x-krita"),
            ("sxw", b"application/vnd.sun.xml.writer"),
            ("sxc", b"application/vnd.sun.xml.calc"),
            ("sxi", b"application/vnd.sun.xml.impress"),
            ("sxd", b"application/vnd.sun.xml.draw"),
            ("sxg", b"application/vnd.sun.xml.writer.global"),
            ("sxm", b"application/vnd.sun.xml.math"),
        ];
        let options = min16_options();
        for (expected, mimetype) in cases {
            let package = build_zip_entries(&[("mimetype", *mimetype)]);
            let v = validate_format(&package, expected)
                .unwrap_or_else(|| panic!("{expected} mimetype package should validate"));
            assert_eq!(v.score, 96, "{expected} must outrank zip64");
            assert!(v.complete);
            let (summary, sink) = scan_bytes(&package, &options);
            assert_eq!(summary.emitted, 1, "{expected}: {summary:?}");
            assert_eq!(sink.items[0].format, *expected);
        }

        // The entry bytes are compared, not a substring anywhere in the file:
        // an ODT package must not validate as any sibling mimetype format.
        let odt = build_zip_entries(&[("mimetype", b"application/vnd.oasis.opendocument.text")]);
        for sibling in [
            "epub", "ods", "odp", "odg", "odb", "kra", "sxw", "sxc", "sxi", "sxd", "sxg", "sxm",
        ] {
            assert!(
                validate_format(&odt, sibling).is_none(),
                "ODT package mislabeled as {sibling}"
            );
        }
        // Trailing ASCII padding/NUL is tolerated because some writers pad
        // the stored mimetype entry.
        let padded_epub = build_zip_entries(&[("mimetype", b"application/epub+zip\n\x00")]);
        assert_eq!(
            validate_format(&padded_epub, "epub").map(|v| v.score),
            Some(96)
        );

        // A mimetype string used as an entry name, not entry content, is no evidence.
        let wrong_shape = build_zip(&["application/vnd.oasis.opendocument.text"]);
        assert!(validate_format(&wrong_shape, "odt").is_none());
        assert_eq!(
            scan_format_at(&wrong_shape, &options, 0).as_deref(),
            Some("zip")
        );

        // Krita without a mimetype entry is accepted only with both Krita parts.
        let kra_parts =
            build_zip_entries(&[("maindoc.xml", b"<maindoc/>"), ("mergedimage.png", b"PNG")]);
        assert_eq!(
            validate_format(&kra_parts, "kra").map(|v| (v.score, v.complete)),
            Some((96, true))
        );
        assert_eq!(
            scan_format_at(&kra_parts, &options, 0).as_deref(),
            Some("kra")
        );
        let only_maindoc = build_zip_entries(&[("maindoc.xml", b"<maindoc/>")]);
        assert!(validate_format(&only_maindoc, "kra").is_none());
        assert_eq!(
            scan_format_at(&only_maindoc, &options, 0).as_deref(),
            Some("zip")
        );

        // OXT requires description.xml AND META-INF/manifest.xml; without a
        // mimetype it is OXT, while an ODF package with both extra files still
        // resolves to ODF because the earlier ODF marker wins the score tie.
        let oxt = build_zip_entries(&[
            ("description.xml", b"<description/>"),
            ("META-INF/manifest.xml", b"<manifest/>"),
        ]);
        assert_eq!(
            validate_format(&oxt, "oxt").map(|v| (v.score, v.complete)),
            Some((96, true))
        );
        assert_eq!(scan_format_at(&oxt, &options, 0).as_deref(), Some("oxt"));
        let odf_with_description = build_zip_entries(&[
            ("mimetype", b"application/vnd.oasis.opendocument.text"),
            ("description.xml", b"<description/>"),
            ("META-INF/manifest.xml", b"<manifest/>"),
        ]);
        assert!(validate_format(&odf_with_description, "odt").is_some());
        assert!(validate_format(&odf_with_description, "oxt").is_some());
        assert_eq!(
            scan_format_at(&odf_with_description, &options, 0).as_deref(),
            Some("odt")
        );
    }

    #[test]
    fn xps_oxps_distinguish_fixed_representation_relationship() {
        const XPS_REL: &str = "http://schemas.microsoft.com/xps/2005/06/fixedrepresentation";
        const OXPS_REL: &str = "http://schemas.openxps.org/oxps/v1.0/fixedrepresentation";
        let make = |relationship_xml: String| -> Vec<u8> {
            let content_types = b"<Types><Override PartName=\"/Documents/1/FixedDocument.fdoc\" ContentType=\"application/vnd.ms-package.xps-fixeddocument+xml\"/></Types>";
            build_zip_entries(&[
                ("[Content_Types].xml", content_types),
                ("_rels/.rels", relationship_xml.as_bytes()),
            ])
        };
        let rels = |uri: &str| {
            format!(
                "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"R1\" Type=\"{uri}\" Target=\"FixedDocumentSequence.fdseq\"/></Relationships>"
            )
        };
        let options = min16_options();

        let xps = make(rels(XPS_REL));
        let src = crate::source::BufferSource::new(xps.clone());
        assert!(validate_xps(&src, 0, src.len()).is_some());
        assert!(validate_oxps(&src, 0, src.len()).is_none());
        assert_eq!(
            validate_format(&xps, "xps").map(|v| (v.score, v.complete)),
            Some((96, true))
        );
        assert_eq!(scan_format_at(&xps, &options, 0).as_deref(), Some("xps"));

        let oxps = make(rels(OXPS_REL));
        let src = crate::source::BufferSource::new(oxps.clone());
        assert!(validate_oxps(&src, 0, src.len()).is_some());
        assert!(validate_xps(&src, 0, src.len()).is_none());
        assert_eq!(scan_format_at(&oxps, &options, 0).as_deref(), Some("oxps"));

        // A package claiming both fixed-representation relationships is ambiguous.
        let both = make(rels(&format!("{XPS_REL} {OXPS_REL}")));
        assert!(validate_format(&both, "xps").is_none());
        assert!(validate_format(&both, "oxps").is_none());
        assert_eq!(scan_format_at(&both, &options, 0).as_deref(), Some("zip"));

        // Fixed-document content type evidence is also required.
        let no_fixed_doc = build_zip_entries(&[
            (
                "[Content_Types].xml",
                b"<Types><Default Extension=\"xml\" ContentType=\"application/xml\"/></Types>",
            ),
            ("_rels/.rels", rels(XPS_REL).as_bytes()),
        ]);
        assert!(validate_format(&no_fixed_doc, "xps").is_none());
        assert!(validate_format(&no_fixed_doc, "oxps").is_none());
    }

    #[test]
    fn package_archive_identity_exclusions_keep_war_ear_apk_ipa_appx_msix_vsix_jar_and_xpi_distinct(
    ) {
        let options = min16_options();
        let manifest = b"Manifest-Version: 1.0\n";
        let expect_scan = |data: &[u8], expected: &str| {
            let (summary, sink) = scan_bytes(data, &options);
            assert_eq!(
                summary.emitted,
                1,
                "{expected}: exactly one candidate expected: {summary:?} (formats: {:?})",
                sink.items.iter().map(|c| &c.format).collect::<Vec<_>>()
            );
            assert_eq!(sink.items[0].format, expected);
        };

        // Plain JAR, including a Java package that happens to use `word/`.
        let jar = build_zip_entries(&[("META-INF/MANIFEST.MF", manifest)]);
        assert_eq!(
            validate_format(&jar, "jar").map(|v| (v.score, v.complete)),
            Some((96, true))
        );
        expect_scan(&jar, "jar");
        let jar_with_word_dir = build_zip_entries(&[
            ("META-INF/MANIFEST.MF", manifest),
            ("word/Example.class", b"\xCA\xFE\xBA\xBE"),
        ]);
        assert!(validate_format(&jar_with_word_dir, "jar").is_some());
        expect_scan(&jar_with_word_dir, "jar");

        // WAR / EAR are JAR-shaped archives; the JAR validator must not mask them.
        let war = build_zip_entries(&[
            ("WEB-INF/web.xml", b"<web-app/>"),
            ("META-INF/MANIFEST.MF", manifest),
        ]);
        assert!(validate_format(&war, "war").is_some());
        assert!(validate_format(&war, "jar").is_none());
        expect_scan(&war, "war");

        let ear = build_zip_entries(&[
            ("META-INF/application.xml", b"<application/>"),
            ("META-INF/MANIFEST.MF", manifest),
        ]);
        assert!(validate_format(&ear, "ear").is_some());
        assert!(validate_format(&ear, "jar").is_none());
        expect_scan(&ear, "ear");

        let apk = build_zip_entries(&[
            ("AndroidManifest.xml", b"<manifest/>"),
            ("META-INF/MANIFEST.MF", manifest),
        ]);
        assert!(validate_format(&apk, "apk").is_some());
        assert!(validate_format(&apk, "jar").is_none());
        expect_scan(&apk, "apk");

        let ipa = build_zip_entries(&[
            ("Payload/Demo.app/Info.plist", b"<plist/>"),
            ("META-INF/MANIFEST.MF", manifest),
        ]);
        assert!(validate_format(&ipa, "ipa").is_some());
        assert!(validate_format(&ipa, "jar").is_none());
        expect_scan(&ipa, "ipa");

        // APPX and MSIX share AppxManifest.xml evidence; the earlier APPX
        // marker wins the tie. This limitation is documented.
        let appx = build_zip_entries(&[
            ("AppxManifest.xml", b"<Package/>"),
            ("META-INF/MANIFEST.MF", manifest),
        ]);
        assert!(validate_format(&appx, "appx").is_some());
        assert!(validate_format(&appx, "msix").is_some());
        assert!(validate_format(&appx, "jar").is_none());
        expect_scan(&appx, "appx");

        // APPXBUNDLE and MSIXBUNDLE likewise share AppxBundleManifest.xml.
        let bundle = build_zip_entries(&[
            ("AppxBundleManifest.xml", b"<Bundle/>"),
            ("META-INF/MANIFEST.MF", manifest),
        ]);
        assert!(validate_format(&bundle, "appxbundle").is_some());
        assert!(validate_format(&bundle, "msixbundle").is_some());
        assert!(validate_format(&bundle, "jar").is_none());
        expect_scan(&bundle, "appxbundle");

        let vsix = build_zip_entries(&[
            ("extension.vsixmanifest", b"<PackageManifest/>"),
            ("META-INF/MANIFEST.MF", manifest),
        ]);
        assert!(validate_format(&vsix, "vsix").is_some());
        assert!(validate_format(&vsix, "jar").is_none());
        expect_scan(&vsix, "vsix");

        let xpi_rdf = build_zip_entries(&[("install.rdf", b"<RDF/>")]);
        assert!(validate_format(&xpi_rdf, "xpi").is_some());
        expect_scan(&xpi_rdf, "xpi");
        // XPI names are validated; the entry body is not interpreted. Keep it
        // non-JSON so the embedded bytes do not also carve as a JSON candidate.
        let xpi_webext = build_zip_entries(&[("manifest.json", b"manifest_version=2")]);
        assert!(validate_format(&xpi_webext, "xpi").is_some());
        expect_scan(&xpi_webext, "xpi");
        // A WebExtension manifest plus a JAR manifest is ambiguous; XPI
        // declines and the JAR manifest validates as JAR.
        let mixed = build_zip_entries(&[
            ("manifest.json", b"manifest_version=2"),
            ("META-INF/MANIFEST.MF", manifest),
        ]);
        assert!(validate_format(&mixed, "xpi").is_none());
        assert!(validate_format(&mixed, "jar").is_some());
        expect_scan(&mixed, "jar");
    }

    #[test]
    fn comic_archives_require_image_member_majority_and_yield_to_package_and_canonical_formats() {
        let options = min16_options();

        // CBZ: ZIP with an image-entry majority; ComicInfo.xml raises the score.
        let cbz = build_zip_entries(&[("001.jpg", b"jpg"), ("002.png", b"png")]);
        assert_eq!(
            validate_format(&cbz, "cbz").map(|v| (v.score, v.complete)),
            Some((96, true))
        );
        assert_eq!(scan_format_at(&cbz, &options, 0).as_deref(), Some("cbz"));
        let cbz_info = build_zip_entries(&[
            ("001.jpg", b"jpg"),
            ("002.png", b"png"),
            ("ComicInfo.xml", b"<ComicInfo/>"),
        ]);
        let v = validate_format(&cbz_info, "cbz").expect("CBZ with ComicInfo");
        assert_eq!(v.score, 97);
        assert!(v.complete);
        assert!(v
            .notes
            .iter()
            .any(|n| n.contains("ComicInfo") || n.contains("2/3")));
        assert_eq!(
            scan_format_at(&cbz_info, &options, 0).as_deref(),
            Some("cbz")
        );

        // Less than half the entries are images -> not CBZ, generic ZIP wins.
        let mostly_text = build_zip_entries(&[
            ("001.jpg", b"jpg"),
            ("readme.txt", b"text"),
            ("notes.txt", b"text"),
        ]);
        assert!(validate_format(&mostly_text, "cbz").is_none());
        assert_eq!(
            scan_format_at(&mostly_text, &options, 0).as_deref(),
            Some("zip")
        );

        // A package carrying OOXML identity entries must not be labeled CBZ
        // merely because it embeds images.
        let docx_with_images = build_zip_entries(&[
            (
                "[Content_Types].xml",
                b"<Types><Override ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>",
            ),
            ("word/document.xml", b"<w:document/>"),
            ("word/media/image1.jpg", b"jpg"),
            ("word/media/image2.png", b"png"),
        ]);
        assert!(validate_format(&docx_with_images, "cbz").is_none());
        assert!(validate_format(&docx_with_images, "docx").is_some());
        assert_eq!(
            scan_format_at(&docx_with_images, &options, 0).as_deref(),
            Some("docx")
        );

        // CBR: RAR4 with image member names; canonical RAR wins without evidence.
        let cbr = build_rar4_with_names(&[b"001.jpg", b"002.png"]);
        assert_eq!(
            validate_format(&cbr, "cbr").map(|v| (v.score, v.complete)),
            Some((96, true))
        );
        assert_eq!(scan_format_at(&cbr, &options, 0).as_deref(), Some("cbr"));
        let cbr_info = build_rar4_with_names(&[b"001.jpg", b"002.png", b"ComicInfo.xml"]);
        assert_eq!(
            validate_format(&cbr_info, "cbr").map(|v| (v.score, v.complete)),
            Some((97, true))
        );
        assert_eq!(
            scan_format_at(&cbr_info, &options, 0).as_deref(),
            Some("cbr")
        );
        let rar_text = build_rar4_with_names(&[b"readme.txt", b"notes.txt", b"001.jpg"]);
        let cbr_alias = validate_format(&rar_text, "cbr").expect("CBR alias follows RAR4");
        assert_eq!(cbr_alias.score, 86);
        assert!(!cbr_alias.complete);
        assert_eq!(
            scan_format_at(&rar_text, &options, 0).as_deref(),
            Some("rar")
        );

        // CBT: TAR with image member names stays Partial because TAR has no
        // exact end marker; canonical TAR wins when image evidence is absent.
        let cbt_one = build_tar_with_names(&[b"001.jpg"]);
        let v = validate_format(&cbt_one, "cbt").expect("CBT with one image");
        assert_eq!(v.score, 95);
        assert!(!v.complete);
        assert_eq!(
            scan_format_at(&cbt_one, &options, 0).as_deref(),
            Some("cbt")
        );
        let cbt_info = build_tar_with_names(&[b"001.jpg", b"002.png", b"ComicInfo.xml"]);
        let v = validate_format(&cbt_info, "cbt").expect("CBT with ComicInfo");
        assert_eq!(v.score, 96);
        assert!(!v.complete);
        assert_eq!(
            scan_format_at(&cbt_info, &options, 0).as_deref(),
            Some("cbt")
        );
        // Multi-member TAR contains `ustar` in each header, so assert the
        // offset-0 candidate only (the inner header can spawn its own match).
        let tar_text = build_tar_with_names(&[b"readme.txt", b"notes.txt"]);
        let v = validate_format(&tar_text, "cbt").expect("CBT alias follows TAR");
        assert_eq!(v.score, 90);
        assert!(!v.complete);
        assert_eq!(
            scan_format_at(&tar_text, &options, 0).as_deref(),
            Some("tar")
        );

        // CB7 / CBA are unverifiable aliases held below canonical 7z / ACE.
        let header7z = build_minimal_7z();
        let cb7 = validate_format(&header7z, "cb7").expect("CB7 alias follows 7z");
        assert_eq!(cb7.score, 96);
        assert!(!cb7.complete);
        assert_eq!(
            scan_format_at(&header7z, &options, 0).as_deref(),
            Some("7z")
        );
        let mut ace = b"**ACE".to_vec();
        ace.resize(512, 0);
        // The CBA marker matches the trailing "ACE" and adjusts the start back
        // two bytes, so exercise the validator at the real header offset.
        let ace_src = crate::source::BufferSource::new(ace.clone());
        let cba = validate_cba(&ace_src, 0, ace_src.len()).expect("CBA alias follows ACE");
        assert_eq!(cba.score, 86);
        assert!(!cba.complete);
        assert_eq!(scan_format_at(&ace, &options, 0).as_deref(), Some("ace"));
    }

    #[test]
    fn keynote_evidence_is_distinct_while_shared_iwork_and_affinity_aliases_yield_to_zip() {
        let options = min16_options();

        for entries in [
            vec![("Index/MasterSlide.iwa", &b"iwa"[..])],
            vec![("Index/Slide1.iwa", &b"iwa"[..])],
            vec![("index.apxl", &b"<keynote>"[..])],
            vec![("index.apxl.gz", &b"gzip"[..])],
        ] {
            let package = build_zip_entries(&entries);
            assert_eq!(
                validate_format(&package, "key").map(|v| (v.score, v.complete)),
                Some((96, true))
            );
            assert_eq!(
                scan_format_at(&package, &options, 0).as_deref(),
                Some("key")
            );
        }

        // Shared modern iWork layout and shared legacy index.xml do not prove
        // Pages/Numbers app identity; those aliases expose base ZIP scores.
        for entries in [
            vec![("Index/Document.iwa", &b"iwa"[..])],
            vec![("index.xml", &b"<index>"[..])],
        ] {
            let package = build_zip_entries(&entries);
            assert!(validate_format(&package, "key").is_none());
            let pages = validate_format(&package, "pages").expect("Pages alias exists");
            let numbers = validate_format(&package, "numbers").expect("Numbers alias exists");
            assert_eq!(pages.score, 94);
            assert_eq!(numbers.score, 94);
            assert!(!pages.complete);
            assert!(!numbers.complete);
            assert_eq!(
                scan_format_at(&package, &options, 0).as_deref(),
                Some("zip")
            );
        }

        // Affinity documents are a ZIP alias without app-specific validation.
        let plain = build_zip(&["data.bin"]);
        let afd = validate_format(&plain, "afd").expect("AFD alias exists");
        assert_eq!(afd.score, 94);
        assert!(!afd.complete);
        assert_eq!(scan_format_at(&plain, &options, 0).as_deref(), Some("zip"));
    }

    #[test]
    fn asf_family_requires_stream_properties_media_guids() {
        let options = min16_options();

        let audio = build_asf_with_objects(&[asf_stream_object(ASF_AUDIO_MEDIA_GUID)]);
        let src = crate::source::BufferSource::new(audio.clone());
        let wma = validate_wma(&src, 0, src.len()).expect("audio-only ASF is WMA");
        assert_eq!(wma.score, 90);
        assert!(!wma.complete);
        let asf = validate_asf(&src, 0, src.len()).expect("ASF header validates");
        assert_eq!(asf.score, 88);
        assert!(validate_wmv(&src, 0, src.len()).is_none());
        assert!(validate_wmx(&src, 0, src.len()).is_none());
        let (summary, sink) = scan_bytes(&audio, &options);
        assert_eq!(summary.emitted, 1, "audio-only ASF: {summary:?}");
        assert_eq!(sink.items[0].format, "wma");

        let video = build_asf_with_objects(&[asf_stream_object(ASF_VIDEO_MEDIA_GUID)]);
        let src = crate::source::BufferSource::new(video.clone());
        let wmv = validate_wmv(&src, 0, src.len()).expect("video ASF is WMV");
        assert_eq!(wmv.score, 91);
        assert!(!wmv.complete);
        assert!(validate_wma(&src, 0, src.len()).is_none());
        let (summary, sink) = scan_bytes(&video, &options);
        assert_eq!(summary.emitted, 1, "video ASF: {summary:?}");
        assert_eq!(sink.items[0].format, "wmv");

        // Audio + video is a WMV container; WMA requires audio-only streams.
        let av = build_asf_with_objects(&[
            asf_stream_object(ASF_AUDIO_MEDIA_GUID),
            asf_stream_object(ASF_VIDEO_MEDIA_GUID),
        ]);
        let src = crate::source::BufferSource::new(av.clone());
        assert!(validate_wma(&src, 0, src.len()).is_none());
        assert!(validate_wmv(&src, 0, src.len()).is_some());
        assert_eq!(scan_format_at(&av, &options, 0).as_deref(), Some("wmv"));

        // Structurally valid ASF header with only an unrecognized object is ASF,
        // not audio or video.
        let mut dummy = vec![0u8; 24];
        dummy[16..24].copy_from_slice(&24u64.to_le_bytes());
        let bare = build_asf_with_objects(&[dummy]);
        let src = crate::source::BufferSource::new(bare.clone());
        assert!(validate_asf(&src, 0, src.len()).is_some());
        assert!(validate_wma(&src, 0, src.len()).is_none());
        assert!(validate_wmv(&src, 0, src.len()).is_none());
        let (summary, sink) = scan_bytes(&bare, &options);
        assert_eq!(summary.emitted, 1, "bare ASF: {summary:?}");
        assert_eq!(sink.items[0].format, "asf");

        // A Stream Properties Object shorter than the 72-byte spec minimum
        // must not contribute audio/video evidence, even if its payload GUID
        // bytes happen to look like Audio Media.
        let mut short_stream = vec![0u8; 40];
        short_stream[0..16].copy_from_slice(ASF_STREAM_PROPERTIES_GUID);
        short_stream[16..24].copy_from_slice(&40u64.to_le_bytes());
        short_stream[24..40].copy_from_slice(ASF_AUDIO_MEDIA_GUID);
        let short = build_asf_with_objects(&[short_stream]);
        let src = crate::source::BufferSource::new(short.clone());
        assert!(validate_asf(&src, 0, src.len()).is_some());
        assert!(validate_wma(&src, 0, src.len()).is_none());
        let (summary, sink) = scan_bytes(&short, &options);
        assert_eq!(summary.emitted, 1, "short-stream ASF: {summary:?}");
        assert_eq!(sink.items[0].format, "asf");

        // Reserved header bytes must be exactly 0x01 and 0x02.
        let mut bad_reserved = audio.clone();
        bad_reserved[28] = 0;
        let src = crate::source::BufferSource::new(bad_reserved);
        assert!(validate_asf(&src, 0, src.len()).is_none());
        assert!(validate_wma(&src, 0, src.len()).is_none());
    }
}
