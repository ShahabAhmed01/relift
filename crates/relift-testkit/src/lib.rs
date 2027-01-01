//! Deterministic filesystem images used by Relift's tests.
//!
//! These are real, structurally valid FAT32 (and later exFAT/NTFS/ext) images
//! built byte by byte. They contain live and deleted files with known content
//! and SHA-256 digests, so recovery is verified by byte comparison rather than
//! by trusting the parser's own output.

use sha2::{Digest, Sha256};

pub mod raid;
pub mod validation;

pub const FAT32_BYTES_PER_SECTOR: u32 = 512;
pub const FAT32_SECTORS_PER_CLUSTER: u32 = 1;
pub const FAT32_RESERVED_SECTORS: u32 = 32;
pub const FAT32_NUM_FATS: u32 = 2;
pub const FAT32_TOTAL_SECTORS: u32 = 69_632;
pub const FAT32_FAT_SECTORS: u32 = 536;
pub const FAT32_CLUSTER_SIZE: u32 = FAT32_BYTES_PER_SECTOR * FAT32_SECTORS_PER_CLUSTER;
pub const FAT32_DATA_START: u64 = (FAT32_RESERVED_SECTORS as u64
    + FAT32_NUM_FATS as u64 * FAT32_FAT_SECTORS as u64)
    * FAT32_BYTES_PER_SECTOR as u64;
pub const FAT32_CLUSTERS: u32 =
    FAT32_TOTAL_SECTORS - FAT32_RESERVED_SECTORS - FAT32_NUM_FATS * FAT32_FAT_SECTORS;

#[derive(Debug, Clone)]
pub struct FixtureFile {
    pub path: String,
    pub data: Vec<u8>,
    pub sha256: String,
    pub deleted: bool,
    /// Whether the FAT chain was kept (true) or zeroed like Windows does.
    pub chain_retained: bool,
    pub first_cluster: u32,
}

impl FixtureFile {
    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }
}

/// A deleted entry whose metadata survives but whose content cannot be located.
#[derive(Debug, Clone)]
pub struct FixtureMetadataOnly {
    pub path: String,
    /// Logical size recorded in metadata, which may exceed the recoverable bytes.
    pub declared_size: u64,
}

#[derive(Debug, Clone)]
pub struct Fat32Fixture {
    pub bytes: Vec<u8>,
    pub files: Vec<FixtureFile>,
    pub deleted_name: String,
    pub live_name: String,
}

impl Fat32Fixture {
    pub fn image(&self) -> &[u8] {
        &self.bytes
    }

    pub fn file(&self, path: &str) -> Option<&FixtureFile> {
        self.files.iter().find(|f| f.path == path)
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn pattern(len: usize, seed: u32) -> Vec<u8> {
    (0..len)
        .map(|i| ((i as u32).wrapping_mul(37).wrapping_add(seed) % 251) as u8)
        .collect()
}

#[derive(Debug, Clone, Copy)]
struct Fragmentation {
    split_clusters: usize,
    gap_clusters: u32,
}

#[derive(Debug, Clone)]
struct Fat32Entry {
    path: String,
    data: Vec<u8>,
    deleted: bool,
    chain_retained: bool,
    fragmentation: Option<Fragmentation>,
}

pub struct Fat32Builder {
    bytes: Vec<u8>,
    fat: Vec<u32>,
    next_cluster: u32,
    entries: Vec<Fat32Entry>,
}

impl Fat32Builder {
    pub fn new() -> Self {
        let total = FAT32_TOTAL_SECTORS as usize * FAT32_BYTES_PER_SECTOR as usize;
        let mut bytes = vec![0u8; total];
        write_boot(&mut bytes);
        let mut fat = vec![0u32; (FAT32_CLUSTERS + 2) as usize];
        fat[0] = 0x0FFF_FFF8;
        fat[1] = 0x0FFF_FFFF;
        fat[2] = 0x0FFF_FFFF; // root directory
        Self {
            bytes,
            fat,
            next_cluster: 3,
            entries: Vec::new(),
        }
    }

    pub(crate) fn alloc(&mut self, data_len: usize) -> Vec<u32> {
        let needed = (data_len.max(1) as u64).div_ceil(FAT32_CLUSTER_SIZE as u64) as u32;
        let mut clusters = Vec::with_capacity(needed as usize);
        for _ in 0..needed {
            let c = self.next_cluster;
            self.next_cluster += 1;
            if c >= FAT32_CLUSTERS + 2 {
                panic!("fat32 fixture exhausted its cluster heap");
            }
            clusters.push(c);
        }
        clusters
    }

    pub fn add_file(&mut self, path: &str, data: Vec<u8>, deleted: bool, chain_retained: bool) {
        self.entries.push(Fat32Entry {
            path: path.to_string(),
            data,
            deleted,
            chain_retained,
            fragmentation: None,
        });
    }

    /// Add a file whose retained FAT chain contains two non-contiguous runs.
    ///
    /// `split_clusters` logical clusters are allocated, then `gap_clusters`
    /// are skipped before the remaining clusters are allocated. This models
    /// fragmentation in the filesystem metadata rather than merely making a
    /// file large enough to span multiple contiguous clusters.
    pub fn add_fragmented_file(
        &mut self,
        path: &str,
        data: Vec<u8>,
        deleted: bool,
        split_clusters: usize,
        gap_clusters: u32,
    ) {
        let needed = data.len().max(1).div_ceil(FAT32_CLUSTER_SIZE as usize);
        assert!(
            split_clusters > 0 && split_clusters < needed,
            "fragment split must leave at least one cluster in each run"
        );
        assert!(gap_clusters > 0, "fragment gap must not be empty");
        self.entries.push(Fat32Entry {
            path: path.to_string(),
            data,
            deleted,
            chain_retained: true,
            fragmentation: Some(Fragmentation {
                split_clusters,
                gap_clusters,
            }),
        });
    }

    fn write_file_data(&mut self, path: &str, data: &[u8], clusters: &[u32]) {
        let mut left = data.len();
        let mut at = 0usize;
        for c in clusters {
            let off = FAT32_DATA_START as usize + (*c as usize - 2) * FAT32_CLUSTER_SIZE as usize;
            let n = left.min(FAT32_CLUSTER_SIZE as usize);
            self.bytes[off..off + n].copy_from_slice(&data[at..at + n]);
            at += n;
            left -= n;
        }
        if left != 0 {
            panic!("fat32 fixture file {path} did not fit its clusters");
        }
    }

    pub fn finalize(mut self) -> Fat32Fixture {
        let mut files = Vec::new();
        let mut root_entries: Vec<[u8; 32]> = Vec::new();
        let mut docs_entries: Vec<[u8; 32]> = Vec::new();
        let docs_cluster = self.alloc(512)[0];
        self.fat[docs_cluster as usize] = 0x0FFF_FFFF;
        root_entries.push(dirent(b"RELIFTTEST ", 0x08, 0, 0));

        // Live root file. Allocate before writing the directory entry so the
        // entry carries the real first cluster and byte length.
        let hello = b"hello from the live root\n".to_vec();
        let hc = self.alloc(hello.len());
        for (i, c) in hc.iter().enumerate() {
            self.fat[*c as usize] = if i + 1 == hc.len() {
                0x0FFF_FFFF
            } else {
                hc[i + 1]
            };
        }
        self.write_file_data("/hello.txt", &hello, &hc);
        let mut hello_set = Vec::new();
        push_entry_set(
            &mut hello_set,
            "hello.txt",
            b"HELLO   TXT",
            0x20,
            hc[0],
            hello.len() as u32,
            false,
        );
        root_entries.extend(hello_set);
        let mut docs_set = Vec::new();
        push_entry_set(
            &mut docs_set,
            "docs",
            b"DOCS       ",
            0x10,
            docs_cluster,
            0,
            false,
        );
        root_entries.extend(docs_set);

        let _dir_entries: Vec<[u8; 32]> = vec![
            dirent(b".          ", 0x10, docs_cluster, 0),
            dirent(b"..         ", 0x10, 0, 0),
        ];

        let mut deleted_name = String::new();
        let mut live_name = String::new();

        let entries = std::mem::take(&mut self.entries);
        for (idx, entry) in entries.into_iter().enumerate() {
            let Fat32Entry {
                path,
                data,
                deleted,
                chain_retained,
                fragmentation,
            } = entry;
            let chain = if let Some(fragmentation) = fragmentation {
                let first_len = fragmentation.split_clusters * FAT32_CLUSTER_SIZE as usize;
                let mut chain = self.alloc(first_len);
                self.next_cluster = self
                    .next_cluster
                    .checked_add(fragmentation.gap_clusters)
                    .expect("fat32 fixture cluster overflow");
                chain.extend(self.alloc(data.len() - first_len));
                chain
            } else {
                self.alloc(data.len())
            };
            for (i, c) in chain.iter().enumerate() {
                self.fat[*c as usize] = if !chain_retained {
                    0
                } else if i + 1 == chain.len() {
                    0x0FFF_FFFF
                } else {
                    chain[i + 1]
                };
            }
            self.write_file_data(&path, &data, &chain);
            let name = path.rsplit('/').next().unwrap_or(&path).to_string();
            let short = short_alias(&name, idx);
            let mut set = Vec::new();
            push_entry_set(
                &mut set,
                &name,
                &short,
                0x20,
                chain[0],
                data.len() as u32,
                deleted,
            );
            if deleted && deleted_name.is_empty() {
                deleted_name = name.clone();
            }
            if !deleted && live_name.is_empty() {
                live_name = name.clone();
            }
            if path.starts_with("/docs/") {
                docs_entries.extend(set);
            } else if path == "/hello.txt" {
                // already emitted above with a hand-built short entry
            } else {
                root_entries.extend(set);
            }
            files.push(FixtureFile {
                path: path.clone(),
                sha256: sha256_hex(&data),
                data,
                deleted,
                chain_retained,
                first_cluster: chain[0],
            });
        }

        root_entries.push([0u8; 32]);
        docs_entries.push([0u8; 32]);
        self.put_directory(2, &root_entries);
        self.put_directory(docs_cluster, &docs_entries);
        self.flush_fat();
        Fat32Fixture {
            bytes: self.bytes,
            files,
            deleted_name,
            live_name,
        }
    }

    fn put_directory(&mut self, cluster: u32, entries: &[[u8; 32]]) {
        let off = FAT32_DATA_START as usize + (cluster as usize - 2) * FAT32_CLUSTER_SIZE as usize;
        for (i, e) in entries.iter().enumerate() {
            let at = off + i * 32;
            self.bytes[at..at + 32].copy_from_slice(e);
        }
    }

    fn flush_fat(&mut self) {
        let fat_off = FAT32_RESERVED_SECTORS as usize * FAT32_BYTES_PER_SECTOR as usize;
        for (i, v) in self.fat.iter().enumerate() {
            let at = fat_off + i * 4;
            if at + 4 <= self.bytes.len() {
                self.bytes[at..at + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
        let copy_off = fat_off + FAT32_FAT_SECTORS as usize * FAT32_BYTES_PER_SECTOR as usize;
        let len = FAT32_FAT_SECTORS as usize * FAT32_BYTES_PER_SECTOR as usize;
        let first = self.bytes[fat_off..fat_off + len].to_vec();
        self.bytes[copy_off..copy_off + len].copy_from_slice(&first);
    }
}

impl Default for Fat32Builder {
    fn default() -> Self {
        Self::new()
    }
}

fn write_boot(bytes: &mut [u8]) {
    bytes[0] = 0xEB;
    bytes[1] = 0x58;
    bytes[2] = 0x90;
    bytes[3..11].copy_from_slice(b"MSWIN4.1");
    bytes[11..13].copy_from_slice(&(FAT32_BYTES_PER_SECTOR as u16).to_le_bytes());
    bytes[13] = FAT32_SECTORS_PER_CLUSTER as u8;
    bytes[14..16].copy_from_slice(&(FAT32_RESERVED_SECTORS as u16).to_le_bytes());
    bytes[16] = FAT32_NUM_FATS as u8;
    bytes[17..19].copy_from_slice(&0u16.to_le_bytes());
    bytes[19..21].copy_from_slice(&0u16.to_le_bytes());
    bytes[21] = 0xF8;
    bytes[22..24].copy_from_slice(&0u16.to_le_bytes());
    bytes[24..26].copy_from_slice(&32u16.to_le_bytes());
    bytes[26..28].copy_from_slice(&64u16.to_le_bytes());
    bytes[28..32].copy_from_slice(&0u32.to_le_bytes());
    bytes[32..36].copy_from_slice(&FAT32_TOTAL_SECTORS.to_le_bytes());
    bytes[36..40].copy_from_slice(&FAT32_FAT_SECTORS.to_le_bytes());
    bytes[40..42].copy_from_slice(&0u16.to_le_bytes());
    bytes[42..44].copy_from_slice(&0u16.to_le_bytes());
    bytes[44..48].copy_from_slice(&2u32.to_le_bytes());
    bytes[48..50].copy_from_slice(&1u16.to_le_bytes());
    bytes[50..52].copy_from_slice(&6u16.to_le_bytes());
    bytes[64] = 0x80;
    bytes[66] = 0x29;
    bytes[67..71].copy_from_slice(&0x5245_4C49u32.to_le_bytes());
    bytes[71..82].copy_from_slice(b"RELIFTTEST ");
    bytes[82..90].copy_from_slice(b"FAT32   ");
    bytes[510] = 0x55;
    bytes[511] = 0xAA;

    // FSInfo at sector 1.
    let fsinfo = FAT32_BYTES_PER_SECTOR as usize;
    bytes[fsinfo..fsinfo + 4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
    bytes[fsinfo + 484..fsinfo + 488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
    bytes[fsinfo + 488..fsinfo + 492].copy_from_slice(&0u32.to_le_bytes());
    bytes[fsinfo + 492..fsinfo + 496].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    bytes[fsinfo + 508..fsinfo + 512].copy_from_slice(&0xAA55_0000u32.to_le_bytes());

    // Backup boot sector at sector 6 and a complete, valid backup FSInfo at
    // sector 7. Keeping all three signatures makes the fixture useful for
    // detecting validators that accidentally check reserved bytes instead.
    let boot = bytes[..512].to_vec();
    let primary_fsinfo = bytes[512..1024].to_vec();
    bytes[6 * 512..7 * 512].copy_from_slice(&boot);
    bytes[7 * 512..8 * 512].copy_from_slice(&primary_fsinfo);
}

fn dirent(name: &[u8; 11], attr: u8, cluster: u32, size: u32) -> [u8; 32] {
    set_entry(name, attr, cluster, 0, 0, size)
}

fn set_entry(
    name: &[u8; 11],
    attr: u8,
    cluster: u32,
    _unused: u32,
    _unused2: u32,
    size: u32,
) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(name);
    e[11] = attr;
    let (date, time) = fat_stamp();
    e[14..16].copy_from_slice(&time.to_le_bytes());
    e[16..18].copy_from_slice(&date.to_le_bytes());
    e[18..20].copy_from_slice(&date.to_le_bytes());
    e[22..24].copy_from_slice(&time.to_le_bytes());
    e[24..26].copy_from_slice(&date.to_le_bytes());
    e[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
    e[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
    e
}

fn fat_stamp() -> (u16, u16) {
    // 2024-01-02 03:04:06
    let date = ((2024u16 - 1980) << 9) | (1 << 5) | 2;
    let time = (3 << 11) | (4 << 5) | (6 / 2);
    (date, time)
}

fn short_alias(name: &str, idx: usize) -> [u8; 11] {
    let upper = name.to_ascii_uppercase();
    let (stem, ext) = match upper.rsplit_once('.') {
        Some((s, e)) => (s, e),
        None => (upper.as_str(), ""),
    };
    let mut out = [b' '; 11];
    let clean: String = stem
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    if clean.len() <= 8 && ext.len() <= 3 {
        for (i, b) in clean.bytes().take(8).enumerate() {
            out[i] = b;
        }
        for (i, b) in ext.bytes().take(3).enumerate() {
            out[8 + i] = b;
        }
    } else {
        let base = format!("FILE{idx:03}");
        for (i, b) in base.bytes().take(8).enumerate() {
            out[i] = b;
        }
        for (i, b) in ext.bytes().take(3).enumerate() {
            out[8 + i] = b;
        }
    }
    out
}

fn lfn_checksum(short: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for b in short {
        sum = sum.rotate_right(1).wrapping_add(*b);
    }
    sum
}

fn short_display(short: &[u8; 11]) -> String {
    let stem = String::from_utf8_lossy(&short[..8]);
    let ext = String::from_utf8_lossy(&short[8..11]);
    let stem = stem.trim_end_matches(' ');
    let ext = ext.trim_end_matches(' ');
    if ext.is_empty() {
        stem.to_string()
    } else {
        format!("{stem}.{ext}")
    }
}

fn push_entry_set(
    out: &mut Vec<[u8; 32]>,
    long_name: &str,
    short: &[u8; 11],
    attr: u8,
    cluster: u32,
    size: u32,
    deleted: bool,
) {
    let checksum = lfn_checksum(short);
    let units: Vec<u16> = long_name.encode_utf16().collect();
    let needs_lfn = units.len() > 13 || long_name != short_display(short);
    let lfn_count = if needs_lfn {
        units.len().div_ceil(13)
    } else {
        0
    };
    if needs_lfn {
        let mut lfn_entries = Vec::new();
        for seq in 1..=lfn_count {
            let mut e = [0u8; 32];
            e[0] = seq as u8 | if seq == lfn_count { 0x40 } else { 0 };
            e[11] = 0x0F;
            e[13] = checksum;
            let start = (seq - 1) * 13;
            for k in 0..13 {
                let u = units
                    .get(start + k)
                    .copied()
                    .unwrap_or(if start + k == units.len() { 0 } else { 0xFFFF });
                let at = match k {
                    0..=4 => 1 + k * 2,
                    5..=10 => 14 + (k - 5) * 2,
                    _ => 28 + (k - 11) * 2,
                };
                e[at..at + 2].copy_from_slice(&u.to_le_bytes());
            }
            lfn_entries.push(e);
        }
        if deleted {
            for e in &mut lfn_entries {
                e[0] = 0xE5;
            }
        }
        for e in lfn_entries.into_iter().rev() {
            out.push(e);
        }
    }
    let mut e = set_entry(short, attr, cluster, 0, 0, size);
    if deleted {
        e[0] = 0xE5;
    }
    out.push(e);
}

/// Build a deterministic 34 MiB FAT32 image. It contains:
///
/// - `/hello.txt` — live
/// - `/docs/report.txt` — live in a subdirectory
/// - `/docs/deleted_notes.txt` — deleted, FAT chain cleared
/// - `/holiday photo 2024.jpg` — deleted, LFN, FAT chain cleared
/// - `/archive.bin` — deleted, FAT chain retained
pub fn fat32_image() -> Fat32Fixture {
    let mut b = Fat32Builder::new();
    b.add_file(
        "/docs/report.txt",
        b"quarterly report: 42\n".to_vec(),
        false,
        true,
    );
    b.add_file(
        "/docs/deleted_notes.txt",
        b"these notes were deleted but the clusters still hold them\n".to_vec(),
        true,
        false,
    );
    b.add_file("/holiday photo 2024.jpg", pattern(4096, 7), true, false);
    b.add_file("/archive.bin", pattern(1536, 19), true, true);
    b.finalize()
}

// ---------------------------------------------------------------------------
// FAT12 / FAT16 fixtures
// ---------------------------------------------------------------------------

pub const FAT_LEGACY_BYTES_PER_SECTOR: u32 = 512;
pub const FAT_LEGACY_SECTORS_PER_CLUSTER: u32 = 1;
pub const FAT_LEGACY_RESERVED_SECTORS: u32 = 1;
pub const FAT_LEGACY_NUM_FATS: u32 = 2;
pub const FAT_LEGACY_CLUSTER_SIZE: u32 =
    FAT_LEGACY_BYTES_PER_SECTOR * FAT_LEGACY_SECTORS_PER_CLUSTER;

pub const FAT12_ROOT_ENTRIES: u32 = 224;
pub const FAT12_FAT_SECTORS: u32 = 4;
pub const FAT12_TOTAL_SECTORS: u32 = 1200;

pub const FAT16_ROOT_ENTRIES: u32 = 512;
pub const FAT16_FAT_SECTORS: u32 = 20;
pub const FAT16_TOTAL_SECTORS: u32 = 4200;

/// Deterministic FAT12 or FAT16 image plus independent file expectations.
#[derive(Debug, Clone)]
pub struct FatLegacyFixture {
    pub bytes: Vec<u8>,
    pub files: Vec<FixtureFile>,
    pub deleted_name: String,
    pub live_name: String,
}

impl FatLegacyFixture {
    pub fn image(&self) -> &[u8] {
        &self.bytes
    }

    pub fn file(&self, path: &str) -> Option<&FixtureFile> {
        self.files.iter().find(|f| f.path == path)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LegacyFatKind {
    Fat12,
    Fat16,
}

impl LegacyFatKind {
    fn root_entries(self) -> u32 {
        match self {
            Self::Fat12 => FAT12_ROOT_ENTRIES,
            Self::Fat16 => FAT16_ROOT_ENTRIES,
        }
    }

    fn fat_sectors(self) -> u32 {
        match self {
            Self::Fat12 => FAT12_FAT_SECTORS,
            Self::Fat16 => FAT16_FAT_SECTORS,
        }
    }

    fn total_sectors(self) -> u32 {
        match self {
            Self::Fat12 => FAT12_TOTAL_SECTORS,
            Self::Fat16 => FAT16_TOTAL_SECTORS,
        }
    }

    fn type_label(self) -> &'static [u8; 8] {
        match self {
            Self::Fat12 => b"FAT12   ",
            Self::Fat16 => b"FAT16   ",
        }
    }

    fn volume_label(self) -> &'static [u8; 11] {
        match self {
            Self::Fat12 => b"RELIFT12   ",
            Self::Fat16 => b"RELIFT16   ",
        }
    }

    fn eoc(self) -> u16 {
        match self {
            Self::Fat12 => 0x0FFF,
            Self::Fat16 => 0xFFFF,
        }
    }

    fn reserved_fat0(self) -> u16 {
        match self {
            Self::Fat12 => 0x0FF8,
            Self::Fat16 => 0xFFF8,
        }
    }

    fn reserved_fat1(self) -> u16 {
        match self {
            Self::Fat12 => 0x0FFF,
            Self::Fat16 => 0xFFFF,
        }
    }
}

#[derive(Debug, Clone)]
struct LegacyFatEntry {
    path: String,
    data: Vec<u8>,
    deleted: bool,
    chain_retained: bool,
    fragmentation: Option<Fragmentation>,
}

struct LegacyFatBuilder {
    kind: LegacyFatKind,
    bytes: Vec<u8>,
    fat: Vec<u16>,
    next_cluster: u32,
    entries: Vec<LegacyFatEntry>,
}

impl LegacyFatBuilder {
    fn new(kind: LegacyFatKind) -> Self {
        let total = kind.total_sectors() as usize * FAT_LEGACY_BYTES_PER_SECTOR as usize;
        let mut bytes = vec![0u8; total];
        write_legacy_fat_boot(&mut bytes, kind);
        let cluster_count = kind.total_sectors()
            - FAT_LEGACY_RESERVED_SECTORS
            - FAT_LEGACY_NUM_FATS * kind.fat_sectors()
            - (kind.root_entries() * 32 / FAT_LEGACY_BYTES_PER_SECTOR);
        match kind {
            LegacyFatKind::Fat12 => {
                assert!(
                    cluster_count < 4085,
                    "FAT12 fixture must stay below the 4085-cluster boundary"
                );
                assert!(
                    (cluster_count as usize + 2) * 3 / 2
                        <= kind.fat_sectors() as usize * FAT_LEGACY_BYTES_PER_SECTOR as usize
                );
            }
            LegacyFatKind::Fat16 => {
                assert!(
                    (4085..65_525).contains(&cluster_count),
                    "FAT16 fixture must remain inside the FAT16 cluster range"
                );
                assert!(
                    (cluster_count as usize + 2) * 2
                        <= kind.fat_sectors() as usize * FAT_LEGACY_BYTES_PER_SECTOR as usize
                );
            }
        }
        let mut fat = vec![0u16; cluster_count as usize + 2];
        fat[0] = kind.reserved_fat0();
        fat[1] = kind.reserved_fat1();
        Self {
            kind,
            bytes,
            fat,
            next_cluster: 2,
            entries: Vec::new(),
        }
    }

    fn cluster_count(&self) -> u32 {
        self.fat.len() as u32 - 2
    }

    fn root_dir_sectors(&self) -> u32 {
        self.kind.root_entries() * 32 / FAT_LEGACY_BYTES_PER_SECTOR
    }

    fn fat_offset(&self) -> usize {
        FAT_LEGACY_RESERVED_SECTORS as usize * FAT_LEGACY_BYTES_PER_SECTOR as usize
    }

    fn root_dir_offset(&self) -> usize {
        (FAT_LEGACY_RESERVED_SECTORS + FAT_LEGACY_NUM_FATS * self.kind.fat_sectors()) as usize
            * FAT_LEGACY_BYTES_PER_SECTOR as usize
    }

    fn data_offset(&self) -> usize {
        self.root_dir_offset()
            + self.root_dir_sectors() as usize * FAT_LEGACY_BYTES_PER_SECTOR as usize
    }

    fn cluster_offset(&self, cluster: u32) -> usize {
        self.data_offset() + (cluster as usize - 2) * FAT_LEGACY_CLUSTER_SIZE as usize
    }

    fn alloc(&mut self, data_len: usize) -> Vec<u32> {
        let needed = (data_len.max(1) as u64).div_ceil(FAT_LEGACY_CLUSTER_SIZE as u64) as u32;
        let mut clusters = Vec::with_capacity(needed as usize);
        for _ in 0..needed {
            let c = self.next_cluster;
            self.next_cluster += 1;
            if c >= self.cluster_count() + 2 {
                panic!("legacy FAT fixture exhausted its cluster heap");
            }
            clusters.push(c);
        }
        clusters
    }

    fn write_clusters(&mut self, path: &str, data: &[u8], clusters: &[u32]) {
        let mut at = 0usize;
        for c in clusters {
            let off = self.cluster_offset(*c);
            let n = data
                .len()
                .saturating_sub(at)
                .min(FAT_LEGACY_CLUSTER_SIZE as usize);
            self.bytes[off..off + n].copy_from_slice(&data[at..at + n]);
            at += n;
        }
        if at != data.len() {
            panic!("legacy FAT fixture file {path} did not fit its clusters");
        }
    }

    fn add_file(&mut self, path: &str, data: Vec<u8>, deleted: bool, chain_retained: bool) {
        self.entries.push(LegacyFatEntry {
            path: path.to_string(),
            data,
            deleted,
            chain_retained,
            fragmentation: None,
        });
    }

    fn add_fragmented_file(
        &mut self,
        path: &str,
        data: Vec<u8>,
        deleted: bool,
        split_clusters: usize,
        gap_clusters: u32,
    ) {
        let needed = data.len().max(1).div_ceil(FAT_LEGACY_CLUSTER_SIZE as usize);
        assert!(
            split_clusters > 0 && split_clusters < needed,
            "fragment split must leave at least one cluster in each run"
        );
        assert!(gap_clusters > 0, "fragment gap must not be empty");
        self.entries.push(LegacyFatEntry {
            path: path.to_string(),
            data,
            deleted,
            chain_retained: true,
            fragmentation: Some(Fragmentation {
                split_clusters,
                gap_clusters,
            }),
        });
    }

    fn flush_fat(&mut self) {
        let fat_bytes = self.kind.fat_sectors() as usize * FAT_LEGACY_BYTES_PER_SECTOR as usize;
        let mut primary = vec![0u8; fat_bytes];
        match self.kind {
            LegacyFatKind::Fat12 => {
                for (index, value) in self.fat.iter().enumerate() {
                    let v = *value & 0x0FFF;
                    let off = index + index / 2;
                    if index % 2 == 0 {
                        primary[off] = (v & 0xFF) as u8;
                        primary[off + 1] = (primary[off + 1] & 0xF0) | ((v >> 8) as u8 & 0x0F);
                    } else {
                        primary[off] = (primary[off] & 0x0F) | (((v & 0x0F) as u8) << 4);
                        primary[off + 1] = (v >> 4) as u8;
                    }
                }
            }
            LegacyFatKind::Fat16 => {
                for (index, value) in self.fat.iter().enumerate() {
                    let at = index * 2;
                    primary[at..at + 2].copy_from_slice(&value.to_le_bytes());
                }
            }
        }
        let fat_off = self.fat_offset();
        self.bytes[fat_off..fat_off + fat_bytes].copy_from_slice(&primary);
        let copy_off = fat_off + fat_bytes;
        self.bytes[copy_off..copy_off + fat_bytes].copy_from_slice(&primary);
    }

    fn write_directory_region(&mut self, offset: usize, entries: &[[u8; 32]]) {
        for (i, e) in entries.iter().enumerate() {
            let at = offset + i * 32;
            assert!(at + 32 <= self.bytes.len(), "directory overflow");
            self.bytes[at..at + 32].copy_from_slice(e);
        }
    }

    fn finalize(mut self) -> FatLegacyFixture {
        let mut root_entries: Vec<[u8; 32]> = Vec::new();
        let mut docs_entries: Vec<[u8; 32]> = Vec::new();
        let mut files = Vec::new();
        root_entries.push(dirent(self.kind.volume_label(), 0x08, 0, 0));

        // Live /docs directory.
        let docs_cluster = self.alloc(FAT_LEGACY_CLUSTER_SIZE as usize)[0];
        self.fat[docs_cluster as usize] = self.kind.eoc();
        push_entry_set(
            &mut root_entries,
            "docs",
            b"DOCS       ",
            0x10,
            docs_cluster,
            0,
            false,
        );

        // Live /hello.txt, allocated before the deleted heap entries so the
        // deleted chains can be checked independently.
        let hello = b"hello from the legacy FAT fixture\n".to_vec();
        let hello_clusters = self.alloc(hello.len());
        self.fat[hello_clusters[0] as usize] = self.kind.eoc();
        self.write_clusters("/hello.txt", &hello, &hello_clusters);
        push_entry_set(
            &mut root_entries,
            "hello.txt",
            b"HELLO   TXT",
            0x20,
            hello_clusters[0],
            hello.len() as u32,
            false,
        );
        files.push(FixtureFile {
            path: "/hello.txt".to_string(),
            sha256: sha256_hex(&hello),
            data: hello,
            deleted: false,
            chain_retained: true,
            first_cluster: hello_clusters[0],
        });

        let mut deleted_name = String::new();
        let mut live_name = "hello.txt".to_string();
        let entries = std::mem::take(&mut self.entries);
        for (idx, entry) in entries.into_iter().enumerate() {
            let LegacyFatEntry {
                path,
                data,
                deleted,
                chain_retained,
                fragmentation,
            } = entry;
            let chain = if let Some(fragmentation) = fragmentation {
                let first_len = fragmentation.split_clusters * FAT_LEGACY_CLUSTER_SIZE as usize;
                let mut chain = self.alloc(first_len);
                self.next_cluster = self
                    .next_cluster
                    .checked_add(fragmentation.gap_clusters)
                    .expect("legacy FAT fixture cluster overflow");
                chain.extend(self.alloc(data.len() - first_len));
                chain
            } else {
                self.alloc(data.len())
            };
            for (i, c) in chain.iter().enumerate() {
                self.fat[*c as usize] = if !chain_retained {
                    0
                } else if i + 1 == chain.len() {
                    self.kind.eoc()
                } else {
                    chain[i + 1] as u16
                };
            }
            self.write_clusters(&path, &data, &chain);
            let name = path.rsplit('/').next().unwrap_or(&path).to_string();
            let short = short_alias(&name, idx);
            let mut set = Vec::new();
            push_entry_set(
                &mut set,
                &name,
                &short,
                0x20,
                chain[0],
                data.len() as u32,
                deleted,
            );
            if path.starts_with("/docs/") {
                docs_entries.extend(set);
            } else {
                root_entries.extend(set);
            }
            if deleted && deleted_name.is_empty() {
                deleted_name = name.clone();
            }
            if !deleted && live_name == "hello.txt" && path != "/hello.txt" {
                live_name = name.clone();
            }
            files.push(FixtureFile {
                path: path.clone(),
                sha256: sha256_hex(&data),
                data,
                deleted,
                chain_retained,
                first_cluster: chain[0],
            });
        }

        // Live /docs/report.txt as well so the directory holds both states.
        let report = b"quarterly report from legacy FAT\n".to_vec();
        let report_cluster = self.alloc(report.len())[0];
        self.fat[report_cluster as usize] = self.kind.eoc();
        self.write_clusters("/docs/report.txt", &report, &[report_cluster]);
        let mut report_set = Vec::new();
        push_entry_set(
            &mut report_set,
            "report.txt",
            b"REPORT  TXT",
            0x20,
            report_cluster,
            report.len() as u32,
            false,
        );
        files.push(FixtureFile {
            path: "/docs/report.txt".to_string(),
            sha256: sha256_hex(&report),
            data: report,
            deleted: false,
            chain_retained: true,
            first_cluster: report_cluster,
        });

        // Root directory is a fixed region; subdirectories are cluster chains.
        let mut root_data = root_entries;
        root_data.push([0u8; 32]);
        let root_offset = self.root_dir_offset();
        assert!(
            root_data.len() <= self.kind.root_entries() as usize,
            "legacy FAT root directory overflow"
        );
        self.write_directory_region(root_offset, &root_data);

        let mut docs_all = vec![
            dirent(b".          ", 0x10, docs_cluster, 0),
            dirent(b"..         ", 0x10, 0, 0),
        ];
        docs_all.extend(report_set);
        docs_all.extend(docs_entries);
        docs_all.push([0u8; 32]);
        assert!(
            docs_all.len() * 32 <= FAT_LEGACY_CLUSTER_SIZE as usize,
            "legacy FAT subdirectory overflow"
        );
        let docs_offset = self.cluster_offset(docs_cluster);
        self.write_directory_region(docs_offset, &docs_all);

        self.flush_fat();
        FatLegacyFixture {
            bytes: self.bytes,
            files,
            deleted_name,
            live_name,
        }
    }
}

fn write_legacy_fat_boot(bytes: &mut [u8], kind: LegacyFatKind) {
    bytes[0] = 0xEB;
    bytes[1] = 0x3C;
    bytes[2] = 0x90;
    bytes[3..11].copy_from_slice(b"MSWIN4.1");
    bytes[11..13].copy_from_slice(&(FAT_LEGACY_BYTES_PER_SECTOR as u16).to_le_bytes());
    bytes[13] = FAT_LEGACY_SECTORS_PER_CLUSTER as u8;
    bytes[14..16].copy_from_slice(&(FAT_LEGACY_RESERVED_SECTORS as u16).to_le_bytes());
    bytes[16] = FAT_LEGACY_NUM_FATS as u8;
    bytes[17..19].copy_from_slice(&(kind.root_entries() as u16).to_le_bytes());
    bytes[19..21].copy_from_slice(&(kind.total_sectors() as u16).to_le_bytes());
    bytes[21] = 0xF8;
    bytes[22..24].copy_from_slice(&(kind.fat_sectors() as u16).to_le_bytes());
    bytes[24..26].copy_from_slice(&32u16.to_le_bytes());
    bytes[26..28].copy_from_slice(&64u16.to_le_bytes());
    bytes[28..32].copy_from_slice(&0u32.to_le_bytes());
    bytes[32..36].copy_from_slice(&0u32.to_le_bytes());
    bytes[36] = 0x80;
    bytes[38] = 0x29;
    bytes[39..43].copy_from_slice(&0x5245_4C49u32.to_le_bytes());
    bytes[43..54].copy_from_slice(kind.volume_label());
    bytes[54..62].copy_from_slice(kind.type_label());
    bytes[510] = 0x55;
    bytes[511] = 0xAA;
}

/// Build a deterministic FAT12 image containing live files and three deleted
/// files: a fragmented multi-cluster file with its FAT chain retained, a
/// two-cluster file with its chain cleared (contiguous assumption), and a
/// deleted subdirectory file. LFN and 8.3 first-character recovery are
/// exercised by the long-named deleted file.
pub fn fat12_image() -> FatLegacyFixture {
    legacy_fat_image(LegacyFatKind::Fat12)
}

/// Build the FAT16 counterpart of [`fat12_image`] with 16-bit FAT entries.
pub fn fat16_image() -> FatLegacyFixture {
    legacy_fat_image(LegacyFatKind::Fat16)
}

fn legacy_fat_image(kind: LegacyFatKind) -> FatLegacyFixture {
    let mut b = LegacyFatBuilder::new(kind);
    b.add_fragmented_file("/archive.bin", pattern(1536, 19), true, 1, 2);
    b.add_file("/holiday photo 2024.jpg", pattern(1024, 7), true, false);
    b.add_file(
        "/docs/deleted_notes.txt",
        b"these notes were deleted but the clusters still hold them\n".to_vec(),
        true,
        false,
    );
    b.finalize()
}

// ---------------------------------------------------------------------------
// exFAT fixture
// ---------------------------------------------------------------------------

pub const EXFAT_BYTES_PER_SECTOR: u32 = 512;
pub const EXFAT_SECTORS_PER_CLUSTER: u32 = 1;
pub const EXFAT_CLUSTER_SIZE: u32 = EXFAT_BYTES_PER_SECTOR * EXFAT_SECTORS_PER_CLUSTER;
pub const EXFAT_FAT_OFFSET: u32 = 24;
pub const EXFAT_FAT_LENGTH: u32 = 33;
pub const EXFAT_HEAP_OFFSET: u32 = EXFAT_FAT_OFFSET + EXFAT_FAT_LENGTH;
pub const EXFAT_CLUSTERS: u32 = 4096;
pub const EXFAT_TOTAL_SECTORS: u32 = EXFAT_HEAP_OFFSET + EXFAT_CLUSTERS;
pub const EXFAT_DATA_START: u64 = EXFAT_HEAP_OFFSET as u64 * EXFAT_BYTES_PER_SECTOR as u64;

#[derive(Debug, Clone)]
pub struct ExfatFixture {
    pub bytes: Vec<u8>,
    pub files: Vec<FixtureFile>,
    pub deleted_name: String,
    pub live_name: String,
}

impl ExfatFixture {
    pub fn image(&self) -> &[u8] {
        &self.bytes
    }

    pub fn file(&self, path: &str) -> Option<&FixtureFile> {
        self.files.iter().find(|f| f.path == path)
    }
}

struct ExfatBuilder {
    bytes: Vec<u8>,
    fat: Vec<u32>,
    next_cluster: u32,
    entries: Vec<(String, Vec<u8>, bool, bool)>, // path, data, deleted, no_fat_chain
}

impl ExfatBuilder {
    fn new() -> Self {
        let total = EXFAT_TOTAL_SECTORS as usize * EXFAT_BYTES_PER_SECTOR as usize;
        let mut bytes = vec![0u8; total];
        write_exfat_boot(&mut bytes);
        let mut fat = vec![0u32; (EXFAT_CLUSTERS + 2) as usize];
        fat[0] = 0xFFFF_FFF8;
        fat[1] = 0xFFFF_FFFF;
        fat[2] = 0xFFFF_FFFF; // root directory
        Self {
            bytes,
            fat,
            next_cluster: 3,
            entries: Vec::new(),
        }
    }

    fn alloc(&mut self, count: u32) -> Vec<u32> {
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let c = self.next_cluster;
            self.next_cluster += 1;
            if c >= EXFAT_CLUSTERS + 2 {
                panic!("exFAT fixture exhausted its cluster heap");
            }
            out.push(c);
        }
        out
    }

    fn write_clusters(&mut self, data: &[u8], clusters: &[u32]) {
        let mut at = 0usize;
        for c in clusters {
            let off = EXFAT_DATA_START as usize + (*c as usize - 2) * EXFAT_CLUSTER_SIZE as usize;
            let n = (data.len() - at).min(EXFAT_CLUSTER_SIZE as usize);
            self.bytes[off..off + n].copy_from_slice(&data[at..at + n]);
            at += n;
            if at >= data.len() {
                break;
            }
        }
    }

    fn write_dir(&mut self, cluster: u32, entries: &[[u8; 32]]) {
        let off = EXFAT_DATA_START as usize + (cluster as usize - 2) * EXFAT_CLUSTER_SIZE as usize;
        for (i, e) in entries.iter().enumerate() {
            let at = off + i * 32;
            self.bytes[at..at + 32].copy_from_slice(e);
        }
    }

    fn flush_fat(&mut self) {
        let fat_off = EXFAT_FAT_OFFSET as usize * EXFAT_BYTES_PER_SECTOR as usize;
        for (i, v) in self.fat.iter().enumerate() {
            let at = fat_off + i * 4;
            if at + 4 <= self.bytes.len() {
                self.bytes[at..at + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
    }

    fn add_file(&mut self, path: &str, data: Vec<u8>, deleted: bool, no_fat_chain: bool) {
        self.entries
            .push((path.to_string(), data, deleted, no_fat_chain));
    }

    fn finalize(mut self) -> ExfatFixture {
        let root_cluster = 2u32;
        // Allocate and write the live root file first.
        let hello = b"hello from exFAT\n".to_vec();
        let hello_clusters = self.alloc(1);
        self.write_clusters(&hello, &hello_clusters);

        // Live subdirectory /docs.
        let docs_cluster = self.alloc(1)[0];
        self.fat[docs_cluster as usize] = 0xFFFF_FFFF;

        let mut root_entries: Vec<[u8; 32]> = Vec::new();
        root_entries.push(exfat_label_entry("RELIFTEXFAT"));

        let mut files: Vec<FixtureFile> = Vec::new();
        files.push(FixtureFile {
            path: "/hello.txt".to_string(),
            sha256: sha256_hex(&hello),
            data: hello.clone(),
            deleted: false,
            chain_retained: true,
            first_cluster: hello_clusters[0],
        });
        exfat_push_set(
            &mut root_entries,
            "hello.txt",
            0x20,
            hello_clusters[0],
            hello.len() as u64,
            false,
            true,
            0,
        );
        exfat_push_set(
            &mut root_entries,
            "docs",
            0x10,
            docs_cluster,
            EXFAT_CLUSTER_SIZE as u64,
            false,
            true,
            0,
        );

        let mut docs_entries: Vec<[u8; 32]> = Vec::new();
        let mut deleted_name = String::new();
        let mut live_name = "hello.txt".to_string();

        let entries = std::mem::take(&mut self.entries);
        for (idx, (path, data, deleted, no_fat_chain)) in entries.into_iter().enumerate() {
            let needed = (data.len() as u64)
                .max(1)
                .div_ceil(EXFAT_CLUSTER_SIZE as u64);
            let clusters = self.alloc(needed as u32);
            for (i, c) in clusters.iter().enumerate() {
                if no_fat_chain {
                    self.fat[*c as usize] = 0;
                } else if deleted {
                    // Windows clears the chain on delete; the data clusters
                    // themselves are left untouched.
                    self.fat[*c as usize] = 0;
                } else if i + 1 == clusters.len() {
                    self.fat[*c as usize] = 0xFFFF_FFFF;
                } else {
                    self.fat[*c as usize] = clusters[i + 1];
                }
            }
            self.write_clusters(&data, &clusters);
            let name = path.rsplit('/').next().unwrap_or(&path).to_string();
            let mut set = Vec::new();
            exfat_push_set(
                &mut set,
                &name,
                0x20,
                clusters[0],
                data.len() as u64,
                deleted,
                no_fat_chain,
                idx as u32,
            );
            if path.starts_with("/docs/") {
                docs_entries.extend(set);
            } else {
                root_entries.extend(set);
            }
            if deleted && deleted_name.is_empty() {
                deleted_name = name.clone();
            }
            if !deleted && live_name == "hello.txt" {
                live_name = name.clone();
            }
            files.push(FixtureFile {
                path: path.clone(),
                sha256: sha256_hex(&data),
                data,
                deleted,
                chain_retained: !deleted || no_fat_chain,
                first_cluster: clusters[0],
            });
        }

        root_entries.push([0u8; 32]);
        docs_entries.push([0u8; 32]);
        self.write_dir(root_cluster, &root_entries);
        self.write_dir(docs_cluster, &docs_entries);
        self.flush_fat();

        ExfatFixture {
            bytes: self.bytes,
            files,
            deleted_name,
            live_name,
        }
    }
}

fn exfat_timestamp() -> u32 {
    ((2024u32 - 1980) << 25) | (1 << 21) | (2 << 16) | (3 << 11) | (4 << 5) | 3
}

fn exfat_label_entry(label: &str) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[0] = 0x83;
    for (i, u) in label.encode_utf16().take(11).enumerate() {
        e[2 + i * 2..4 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    e
}

fn exfat_set_checksum(entries: &[[u8; 32]]) -> u16 {
    let mut sum = 0u16;
    for (index, entry) in entries.iter().enumerate() {
        for (i, b) in entry.iter().enumerate() {
            if index == 0 && (i == 2 || i == 3) {
                continue;
            }
            sum = sum.rotate_right(1).wrapping_add(*b as u16);
        }
    }
    sum
}

// Fixture helper mirroring the exFAT directory-entry fields one-to-one.
#[allow(clippy::too_many_arguments)]
fn exfat_push_set(
    out: &mut Vec<[u8; 32]>,
    name: &str,
    attributes: u16,
    first_cluster: u32,
    data_length: u64,
    deleted: bool,
    no_fat_chain: bool,
    _serial: u32,
) {
    let units: Vec<u16> = name.encode_utf16().collect();
    let name_entries = units.len().div_ceil(15).max(1);
    let secondary = (1 + name_entries) as u8;

    let mut file = [0u8; 32];
    file[0] = if deleted { 0x05 } else { 0x85 };
    file[1] = secondary;
    file[4..6].copy_from_slice(&attributes.to_le_bytes());
    let stamp = exfat_timestamp();
    file[8..12].copy_from_slice(&stamp.to_le_bytes());
    file[12..16].copy_from_slice(&stamp.to_le_bytes());
    file[16..20].copy_from_slice(&stamp.to_le_bytes());

    let mut stream = [0u8; 32];
    stream[0] = if deleted { 0x40 } else { 0xC0 };
    stream[1] = if no_fat_chain { 0x02 } else { 0x00 };
    stream[3] = units.len() as u8;
    stream[8..16].copy_from_slice(&data_length.to_le_bytes());
    stream[20..24].copy_from_slice(&first_cluster.to_le_bytes());
    stream[24..32].copy_from_slice(&data_length.to_le_bytes());

    let mut names: Vec<[u8; 32]> = Vec::new();
    for seq in 0..name_entries {
        let mut e = [0u8; 32];
        e[0] = if deleted { 0x41 } else { 0xC1 };
        for k in 0..15 {
            let idx = seq * 15 + k;
            if idx >= units.len() {
                break;
            }
            let at = 2 + k * 2;
            e[at..at + 2].copy_from_slice(&units[idx].to_le_bytes());
        }
        names.push(e);
    }

    let mut all = Vec::with_capacity(2 + names.len());
    all.push(file);
    all.push(stream);
    all.extend(names);
    let checksum = exfat_set_checksum(&all);
    all[0][2..4].copy_from_slice(&checksum.to_le_bytes());
    out.extend(all);
}

fn write_exfat_boot(bytes: &mut [u8]) {
    bytes[0] = 0xEB;
    bytes[1] = 0x76;
    bytes[2] = 0x90;
    bytes[3..11].copy_from_slice(b"EXFAT   ");
    bytes[64..72].copy_from_slice(&0u64.to_le_bytes());
    bytes[72..80].copy_from_slice(&(EXFAT_TOTAL_SECTORS as u64).to_le_bytes());
    bytes[80..84].copy_from_slice(&EXFAT_FAT_OFFSET.to_le_bytes());
    bytes[84..88].copy_from_slice(&EXFAT_FAT_LENGTH.to_le_bytes());
    bytes[88..92].copy_from_slice(&EXFAT_HEAP_OFFSET.to_le_bytes());
    bytes[92..96].copy_from_slice(&EXFAT_CLUSTERS.to_le_bytes());
    bytes[96..100].copy_from_slice(&2u32.to_le_bytes());
    bytes[100..104].copy_from_slice(&0x5245_4C49u32.to_le_bytes());
    bytes[104..106].copy_from_slice(&0x0100u16.to_le_bytes());
    bytes[106..108].copy_from_slice(&0u16.to_le_bytes());
    bytes[108] = 9; // 512-byte sectors
    bytes[109] = 0; // 1 sector per cluster
    bytes[110] = 1; // one FAT
    bytes[111] = 0x80;
    bytes[112] = 1;
    bytes[510] = 0x55;
    bytes[511] = 0xAA;

    // The 12-sector boot region: main at 0, backup at 12, and a repeating
    // checksum in the last sector of each region.
    let main = bytes[..512].to_vec();
    let backup_off = 12 * 512;
    bytes[backup_off..backup_off + 512].copy_from_slice(&main);

    let mut checksum = 0u32;
    for i in 0..11 {
        for (offset, b) in bytes[i * 512..(i + 1) * 512].iter().enumerate() {
            let index = i * 512 + offset;
            // VolumeFlags and PercentInUse are excluded by the exFAT spec.
            if matches!(index, 106 | 107 | 112) {
                continue;
            }
            checksum = checksum.rotate_right(1).wrapping_add(*b as u32);
        }
    }
    let (chunks, _) = bytes[11 * 512..12 * 512].as_chunks_mut::<4>();
    for chunk in chunks {
        chunk.copy_from_slice(&checksum.to_le_bytes());
    }
    let (chunks, _) = bytes[(backup_off + 11 * 512)..(backup_off + 12 * 512)].as_chunks_mut::<4>();
    for chunk in chunks {
        chunk.copy_from_slice(&checksum.to_le_bytes());
    }
}

/// Build a deterministic exFAT image. It contains:
///
/// - `/hello.txt` — live
/// - `/docs/report.txt` — live in a subdirectory
/// - `/docs/deleted_notes.txt` — deleted, retained contiguous layout
/// - `/holiday photo 2024.jpg` — deleted, multi-entry name, NoFatChain
/// - `/archive.bin` — deleted, FAT chain cleared like Windows leaves it
pub fn exfat_image() -> ExfatFixture {
    let mut b = ExfatBuilder::new();
    b.add_file(
        "/docs/report.txt",
        b"exFAT quarterly report: 42\n".to_vec(),
        false,
        true,
    );
    b.add_file(
        "/docs/deleted_notes.txt",
        b"deleted exFAT notes remain in the cluster heap\n".to_vec(),
        true,
        true,
    );
    b.add_file("/holiday photo 2024.jpg", pattern(4096, 41), true, true);
    b.add_file("/archive.bin", pattern(1536, 67), true, false);
    b.finalize()
}

// ---------------------------------------------------------------------------
// NTFS fixture
// ---------------------------------------------------------------------------

pub const NTFS_BYTES_PER_SECTOR: u32 = 512;
pub const NTFS_SECTORS_PER_CLUSTER: u32 = 1;
pub const NTFS_CLUSTER_SIZE: u32 = NTFS_BYTES_PER_SECTOR * NTFS_SECTORS_PER_CLUSTER;
pub const NTFS_TOTAL_SECTORS: u32 = 2048;
pub const NTFS_MFT_LCN: u64 = 16;
pub const NTFS_MFT_RECORDS: u64 = 64;
pub const NTFS_RECORD_SIZE: u32 = 1024;
pub const NTFS_MFT_CLUSTERS: u64 = 128;
pub const NTFS_FILETIME_2024: u64 = 133_486_382_460_000_000;

#[derive(Debug, Clone)]
pub struct NtfsFixture {
    pub bytes: Vec<u8>,
    pub files: Vec<FixtureFile>,
    pub metadata_only: Vec<FixtureMetadataOnly>,
    pub deleted_name: String,
    pub live_name: String,
}

impl NtfsFixture {
    pub fn image(&self) -> &[u8] {
        &self.bytes
    }

    pub fn file(&self, path: &str) -> Option<&FixtureFile> {
        self.files.iter().find(|f| f.path == path)
    }
}

struct NtfsBuilder {
    bytes: Vec<u8>,
}

impl NtfsBuilder {
    /// Build a zeroed NTFS volume of `total_sectors` sectors with a valid boot
    /// sector. The MFT/data layout written on top is independent of the size.
    fn with_sectors(total_sectors: u32) -> Self {
        let total = total_sectors as usize * NTFS_BYTES_PER_SECTOR as usize;
        let mut bytes = vec![0u8; total];
        write_ntfs_boot_sized(&mut bytes, total_sectors);
        // NTFS keeps a backup copy of the boot sector in the volume's last
        // sector. The metadata/data layout below never touches that sector.
        if total_sectors >= 2 {
            let bps = NTFS_BYTES_PER_SECTOR as usize;
            bytes.copy_within(0..bps, total - bps);
        }
        Self { bytes }
    }

    fn cluster_off(&self, lcn: u64) -> usize {
        (lcn * NTFS_CLUSTER_SIZE as u64) as usize
    }

    fn write_clusters(&mut self, lcn: u64, data: &[u8]) {
        let off = self.cluster_off(lcn);
        self.bytes[off..off + data.len()].copy_from_slice(data);
    }

    fn write_record(&mut self, index: u64, record: Vec<u8>) {
        assert_eq!(record.len(), NTFS_RECORD_SIZE as usize);
        let off = NTFS_MFT_LCN as usize * NTFS_CLUSTER_SIZE as usize
            + index as usize * NTFS_RECORD_SIZE as usize;
        self.bytes[off..off + record.len()].copy_from_slice(&record);
    }
}

fn ntfs_record_base(number: u64, in_use: bool, is_dir: bool, sequence: u16) -> Vec<u8> {
    let mut record = vec![0u8; 56];
    record[0..4].copy_from_slice(b"FILE");
    record[4..6].copy_from_slice(&48u16.to_le_bytes()); // USA offset
    record[6..8].copy_from_slice(&3u16.to_le_bytes()); // 2 sectors + USN
    record[16..18].copy_from_slice(&sequence.to_le_bytes());
    record[18..20].copy_from_slice(&1u16.to_le_bytes());
    record[20..22].copy_from_slice(&56u16.to_le_bytes()); // attributes offset
    let flags = (if in_use { 1u16 } else { 0 }) | (if is_dir { 2 } else { 0 });
    record[22..24].copy_from_slice(&flags.to_le_bytes());
    record[28..32].copy_from_slice(&NTFS_RECORD_SIZE.to_le_bytes());
    record[44..48].copy_from_slice(&(number as u32).to_le_bytes());
    record
}

fn ntfs_finish_record(mut record: Vec<u8>) -> Vec<u8> {
    // End marker.
    record.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    while !record.len().is_multiple_of(8) {
        record.push(0);
    }
    let used = record.len() as u32;
    record.resize(NTFS_RECORD_SIZE as usize, 0);
    record[24..28].copy_from_slice(&used.to_le_bytes());
    // Capture the two sector-tail words, install the update sequence number,
    // and store the originals in the USA array.
    let tail1 = u16::from_le_bytes([record[510], record[511]]);
    let tail2 = u16::from_le_bytes([record[1022], record[1023]]);
    let usn = 1u16;
    record[48..50].copy_from_slice(&usn.to_le_bytes());
    record[50..52].copy_from_slice(&tail1.to_le_bytes());
    record[52..54].copy_from_slice(&tail2.to_le_bytes());
    record[510..512].copy_from_slice(&usn.to_le_bytes());
    record[1022..1024].copy_from_slice(&usn.to_le_bytes());
    record
}

fn ntfs_push_attr(record: &mut Vec<u8>, attr: &[u8]) {
    record.extend_from_slice(attr);
    while !record.len().is_multiple_of(8) {
        record.push(0);
    }
}

fn ntfs_standard_info() -> Vec<u8> {
    let mut value = vec![0u8; 48];
    for at in [0usize, 8, 16, 24] {
        value[at..at + 8].copy_from_slice(&NTFS_FILETIME_2024.to_le_bytes());
    }
    let mut attr = vec![0u8; 24];
    attr[0..4].copy_from_slice(&0x10u32.to_le_bytes());
    attr[4..8].copy_from_slice(&((24 + value.len()) as u32).to_le_bytes());
    attr[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    attr[20..22].copy_from_slice(&24u16.to_le_bytes());
    attr.extend_from_slice(&value);
    attr
}

fn ntfs_file_name(name: &str, parent: u64, real_size: u64, namespace: u8) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let mut value = vec![0u8; 66 + units.len() * 2];
    let parent_ref = parent | (1u64 << 48);
    value[0..8].copy_from_slice(&parent_ref.to_le_bytes());
    for at in [8usize, 16, 24, 32] {
        value[at..at + 8].copy_from_slice(&NTFS_FILETIME_2024.to_le_bytes());
    }
    value[40..48].copy_from_slice(&real_size.to_le_bytes());
    value[48..56].copy_from_slice(&real_size.to_le_bytes());
    value[56..60].copy_from_slice(&0x20u32.to_le_bytes());
    value[64] = units.len() as u8;
    value[65] = namespace;
    for (i, u) in units.iter().enumerate() {
        value[66 + i * 2..68 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    let mut attr = vec![0u8; 24];
    attr[0..4].copy_from_slice(&0x30u32.to_le_bytes());
    attr[4..8].copy_from_slice(&((24 + value.len()) as u32).to_le_bytes());
    attr[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    attr[20..22].copy_from_slice(&24u16.to_le_bytes());
    attr.extend_from_slice(&value);
    attr
}

fn ntfs_resident_data(data: &[u8], named: bool) -> Vec<u8> {
    let name: Vec<u16> = if named {
        "$ALTERNATE".encode_utf16().collect()
    } else {
        Vec::new()
    };
    let mut attr = vec![0u8; 24];
    attr[0..4].copy_from_slice(&0x80u32.to_le_bytes());
    attr[8] = 0;
    attr[9] = name.len() as u8;
    attr[10..12].copy_from_slice(&24u16.to_le_bytes());
    attr[16..20].copy_from_slice(&(data.len() as u32).to_le_bytes());
    let value_off = 24 + name.len() * 2;
    attr[20..22].copy_from_slice(&(value_off as u16).to_le_bytes());
    attr.resize(value_off, 0);
    for (i, u) in name.iter().enumerate() {
        attr[24 + i * 2..26 + i * 2].copy_from_slice(&u.to_le_bytes());
    }
    attr.extend_from_slice(data);
    let len = attr.len() as u32;
    attr[4..8].copy_from_slice(&len.to_le_bytes());
    attr
}

fn ntfs_runlist(runs: &[(u64, Option<u64>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut previous_lcn: i64 = 0;
    for (clusters, lcn) in runs {
        let len_bytes = if *clusters <= 0xFF {
            1
        } else if *clusters <= 0xFFFF {
            2
        } else if *clusters <= 0xFF_FFFF {
            3
        } else {
            4
        };
        match lcn {
            Some(lcn) => {
                let delta = *lcn as i64 - previous_lcn;
                previous_lcn = *lcn as i64;
                let off_bytes = if (-128..=127).contains(&delta) {
                    1
                } else if (-32768..=32767).contains(&delta) {
                    2
                } else if (-8_388_608..=8_388_607).contains(&delta) {
                    3
                } else {
                    4
                };
                out.push((off_bytes << 4) as u8 | len_bytes);
                for i in 0..len_bytes {
                    out.push(((*clusters >> (i * 8)) & 0xFF) as u8);
                }
                let raw = delta as u64;
                for i in 0..off_bytes {
                    out.push(((raw >> (i * 8)) & 0xFF) as u8);
                }
            }
            None => {
                out.push(len_bytes);
                for i in 0..len_bytes {
                    out.push(((*clusters >> (i * 8)) & 0xFF) as u8);
                }
            }
        }
    }
    out.push(0);
    out
}

fn ntfs_nonresident_data(
    runs: &[(u64, Option<u64>)],
    real_size: u64,
    initialized_size: u64,
) -> Vec<u8> {
    let runlist = ntfs_runlist(runs);
    let clusters: u64 = runs.iter().map(|(c, _)| *c).sum();
    let mut attr = vec![0u8; 64];
    attr[0..4].copy_from_slice(&0x80u32.to_le_bytes());
    attr[8] = 1;
    attr[16..24].copy_from_slice(&0u64.to_le_bytes()); // lowest VCN
    attr[24..32].copy_from_slice(&(clusters - 1).to_le_bytes());
    attr[32..34].copy_from_slice(&64u16.to_le_bytes()); // mapping pairs
    attr[40..48].copy_from_slice(&(clusters * NTFS_CLUSTER_SIZE as u64).to_le_bytes());
    attr[48..56].copy_from_slice(&real_size.to_le_bytes());
    attr[56..64].copy_from_slice(&initialized_size.to_le_bytes());
    attr.extend_from_slice(&runlist);
    while !attr.len().is_multiple_of(8) {
        attr.push(0);
    }
    let len = attr.len() as u32;
    attr[4..8].copy_from_slice(&len.to_le_bytes());
    attr
}

/// Mark a non-resident `$DATA` attribute as LZNT1-compressed (flags bit 0).
fn ntfs_compressed_data(runs: &[(u64, Option<u64>)], real_size: u64) -> Vec<u8> {
    let mut attr = ntfs_nonresident_data(runs, real_size, real_size);
    attr[12..14].copy_from_slice(&1u16.to_le_bytes());
    attr
}

/// Two LZNT1 chunks that each expand to 4096 zero bytes. Used by the
/// compressed-NTFS fixture; the whole 8192-byte unit needs only 16 bytes.
fn ntfs_lznt1_zero_unit() -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..2 {
        // Header: compressed chunk, total size 8 -> low bits = 5.
        out.extend_from_slice(&0xb005u16.to_le_bytes());
        // Flag 0x08: three literals then one phrase; phrase 0x0ffa is
        // offset 1, length 4093, which fills the 4096-byte chunk.
        out.extend_from_slice(&[0x08, 0x00, 0x00, 0x00, 0xfa, 0x0f]);
    }
    out
}

fn ntfs_volume_name(label: &str) -> Vec<u8> {
    let units: Vec<u16> = label.encode_utf16().collect();
    let mut value = vec![0u8; units.len() * 2];
    for (i, u) in units.iter().enumerate() {
        value[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    let mut attr = vec![0u8; 24];
    attr[0..4].copy_from_slice(&0x60u32.to_le_bytes());
    attr[4..8].copy_from_slice(&((24 + value.len()) as u32).to_le_bytes());
    attr[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    attr[20..22].copy_from_slice(&24u16.to_le_bytes());
    attr.extend_from_slice(&value);
    attr
}

/// Write an NTFS boot sector for a volume of `total_sectors` sectors. The MFT
/// and data-cluster layout is independent of the volume size, so a larger
/// volume can be built without touching the shared default geometry.
fn write_ntfs_boot_sized(bytes: &mut [u8], total_sectors: u32) {
    bytes[0] = 0xEB;
    bytes[1] = 0x52;
    bytes[2] = 0x90;
    bytes[3..11].copy_from_slice(b"NTFS    ");
    bytes[11..13].copy_from_slice(&(NTFS_BYTES_PER_SECTOR as u16).to_le_bytes());
    bytes[13] = NTFS_SECTORS_PER_CLUSTER as u8;
    bytes[40..48].copy_from_slice(&(total_sectors as u64).to_le_bytes());
    bytes[48..56].copy_from_slice(&NTFS_MFT_LCN.to_le_bytes());
    bytes[56..64].copy_from_slice(&(NTFS_MFT_LCN + NTFS_MFT_CLUSTERS).to_le_bytes());
    bytes[64] = (-10i8) as u8; // 1024-byte MFT record
    bytes[68] = 1; // 512-byte index record when positive
    bytes[72..80].copy_from_slice(&0x5245_4C49_4654_0001u64.to_le_bytes());
    bytes[510] = 0x55;
    bytes[511] = 0xAA;
}

/// Build a deterministic NTFS image with resident and non-resident deleted
/// files, a deleted parent directory, sparse runs and a fragmented runlist.
pub fn ntfs_image() -> NtfsFixture {
    ntfs_image_sized(NTFS_TOTAL_SECTORS)
}

/// [`ntfs_image`] with an explicit total-sector count. All MFT records, data
/// clusters, and ground-truth files are identical regardless of size; a larger
/// `total_sectors` only enlarges the free space past the recorded layout, which
/// lets tests place orphan records far from the MFT (for example, straddling a
/// scanner chunk boundary).
pub fn ntfs_image_sized(total_sectors: u32) -> NtfsFixture {
    let mut b = NtfsBuilder::with_sectors(total_sectors);
    let mut files = Vec::new();
    let mut metadata_only = Vec::new();

    // Record 0: $MFT itself, with a non-resident run over the whole table.
    let mut rec = ntfs_record_base(0, true, false, 1);
    ntfs_push_attr(&mut rec, &ntfs_standard_info());
    ntfs_push_attr(
        &mut rec,
        &ntfs_file_name("$MFT", 5, NTFS_MFT_RECORDS * 1024, 1),
    );
    ntfs_push_attr(
        &mut rec,
        &ntfs_nonresident_data(
            &[(NTFS_MFT_CLUSTERS, Some(NTFS_MFT_LCN))],
            NTFS_MFT_RECORDS * 1024,
            NTFS_MFT_RECORDS * 1024,
        ),
    );
    b.write_record(0, ntfs_finish_record(rec));

    // Record 3: volume name.
    let mut rec = ntfs_record_base(3, true, false, 1);
    ntfs_push_attr(&mut rec, &ntfs_standard_info());
    ntfs_push_attr(&mut rec, &ntfs_file_name("$Volume", 3, 0, 1));
    ntfs_push_attr(&mut rec, &ntfs_volume_name("RELIFTNTFS"));
    b.write_record(3, ntfs_finish_record(rec));

    // Record 5: root directory.
    let mut rec = ntfs_record_base(5, true, true, 1);
    ntfs_push_attr(&mut rec, &ntfs_standard_info());
    ntfs_push_attr(&mut rec, &ntfs_file_name(".", 5, 0, 1));
    b.write_record(5, ntfs_finish_record(rec));

    // Record 16: live /docs directory.
    let mut rec = ntfs_record_base(16, true, true, 1);
    ntfs_push_attr(&mut rec, &ntfs_standard_info());
    ntfs_push_attr(&mut rec, &ntfs_file_name("docs", 5, 0, 1));
    b.write_record(16, ntfs_finish_record(rec));

    // Record 17: live file that must not be emitted by default.
    let live = b"this file is still allocated\n".to_vec();
    let mut rec = ntfs_record_base(17, true, false, 1);
    ntfs_push_attr(&mut rec, &ntfs_standard_info());
    ntfs_push_attr(
        &mut rec,
        &ntfs_file_name("live.txt", 5, live.len() as u64, 1),
    );
    ntfs_push_attr(&mut rec, &ntfs_resident_data(&live, false));
    b.write_record(17, ntfs_finish_record(rec));
    files.push(FixtureFile {
        path: "/live.txt".to_string(),
        sha256: sha256_hex(&live),
        data: live,
        deleted: false,
        chain_retained: true,
        first_cluster: 0,
    });

    // Record 18: deleted resident file.
    let deleted = b"deleted NTFS resident content\n".to_vec();
    let mut rec = ntfs_record_base(18, false, false, 2);
    ntfs_push_attr(&mut rec, &ntfs_standard_info());
    ntfs_push_attr(
        &mut rec,
        &ntfs_file_name("deleted.txt", 5, deleted.len() as u64, 1),
    );
    ntfs_push_attr(&mut rec, &ntfs_resident_data(&deleted, false));
    b.write_record(18, ntfs_finish_record(rec));
    files.push(FixtureFile {
        path: "/deleted.txt".to_string(),
        sha256: sha256_hex(&deleted),
        data: deleted,
        deleted: true,
        chain_retained: true,
        first_cluster: 0,
    });

    // Record 19: deleted non-resident JPEG under /docs.
    let photo = pattern(4096, 83);
    b.write_clusters(200, &photo);
    let mut rec = ntfs_record_base(19, false, false, 3);
    ntfs_push_attr(&mut rec, &ntfs_standard_info());
    ntfs_push_attr(
        &mut rec,
        &ntfs_file_name("photo.jpg", 16, photo.len() as u64, 1),
    );
    ntfs_push_attr(
        &mut rec,
        &ntfs_nonresident_data(&[(8, Some(200))], photo.len() as u64, photo.len() as u64),
    );
    b.write_record(19, ntfs_finish_record(rec));
    files.push(FixtureFile {
        path: "/docs/photo.jpg".to_string(),
        sha256: sha256_hex(&photo),
        data: photo,
        deleted: true,
        chain_retained: true,
        first_cluster: 200,
    });

    // Record 20: deleted sparse file (data, hole, data).
    b.write_clusters(300, &pattern(512, 91));
    b.write_clusters(301, &pattern(512, 92));
    let mut rec = ntfs_record_base(20, false, false, 2);
    ntfs_push_attr(&mut rec, &ntfs_standard_info());
    ntfs_push_attr(&mut rec, &ntfs_file_name("sparse.bin", 5, 1536, 1));
    ntfs_push_attr(
        &mut rec,
        &ntfs_nonresident_data(&[(1, Some(300)), (1, None), (1, Some(301))], 1536, 1536),
    );
    b.write_record(20, ntfs_finish_record(rec));
    let mut sparse_expected = pattern(512, 91);
    sparse_expected.extend(std::iter::repeat_n(0u8, 512));
    sparse_expected.extend(pattern(512, 92));
    files.push(FixtureFile {
        path: "/sparse.bin".to_string(),
        sha256: sha256_hex(&sparse_expected),
        data: sparse_expected,
        deleted: true,
        chain_retained: true,
        first_cluster: 300,
    });

    // Record 21: deleted file whose parent directory is also deleted.
    let hidden = b"a file inside a deleted directory\n".to_vec();
    let mut rec = ntfs_record_base(21, false, false, 2);
    ntfs_push_attr(&mut rec, &ntfs_standard_info());
    ntfs_push_attr(
        &mut rec,
        &ntfs_file_name("hidden.txt", 22, hidden.len() as u64, 1),
    );
    ntfs_push_attr(&mut rec, &ntfs_resident_data(&hidden, false));
    b.write_record(21, ntfs_finish_record(rec));
    files.push(FixtureFile {
        path: "/old dir/hidden.txt".to_string(),
        sha256: sha256_hex(&hidden),
        data: hidden,
        deleted: true,
        chain_retained: true,
        first_cluster: 0,
    });

    // Record 22: deleted directory.
    let mut rec = ntfs_record_base(22, false, true, 2);
    ntfs_push_attr(&mut rec, &ntfs_standard_info());
    ntfs_push_attr(&mut rec, &ntfs_file_name("old dir", 5, 0, 1));
    b.write_record(22, ntfs_finish_record(rec));

    // Record 23: deleted fragmented non-resident file.
    let mut fragmented = pattern(512, 101);
    fragmented.extend(pattern(512, 102));
    b.write_clusters(310, &fragmented[..512]);
    b.write_clusters(320, &fragmented[512..]);
    let mut rec = ntfs_record_base(23, false, false, 4);
    ntfs_push_attr(&mut rec, &ntfs_standard_info());
    ntfs_push_attr(&mut rec, &ntfs_file_name("archive.bin", 5, 1024, 1));
    ntfs_push_attr(
        &mut rec,
        &ntfs_nonresident_data(&[(1, Some(310)), (1, Some(320))], 1024, 1024),
    );
    b.write_record(23, ntfs_finish_record(rec));
    files.push(FixtureFile {
        path: "/archive.bin".to_string(),
        sha256: sha256_hex(&fragmented),
        data: fragmented,
        deleted: true,
        chain_retained: true,
        first_cluster: 310,
    });

    // Record 24: deleted file with no $DATA attribute.
    let mut rec = ntfs_record_base(24, false, false, 2);
    ntfs_push_attr(&mut rec, &ntfs_standard_info());
    ntfs_push_attr(&mut rec, &ntfs_file_name("no-content.bin", 5, 4096, 1));
    b.write_record(24, ntfs_finish_record(rec));
    metadata_only.push(FixtureMetadataOnly {
        path: "/no-content.bin".to_string(),
        declared_size: 4096,
    });

    // Record 25: deleted file with an unnamed stream plus a named alternate
    // data stream ($ALTERNATE). Both must be recovered.
    let main = b"main stream of the deleted file\n".to_vec();
    let ads = b"hidden in the alternate data stream\n".to_vec();
    let mut rec = ntfs_record_base(25, false, false, 2);
    ntfs_push_attr(&mut rec, &ntfs_standard_info());
    ntfs_push_attr(
        &mut rec,
        &ntfs_file_name("streamed.txt", 5, main.len() as u64, 1),
    );
    ntfs_push_attr(&mut rec, &ntfs_resident_data(&main, false));
    ntfs_push_attr(&mut rec, &ntfs_resident_data(&ads, true));
    b.write_record(25, ntfs_finish_record(rec));
    files.push(FixtureFile {
        path: "/streamed.txt".to_string(),
        sha256: sha256_hex(&main),
        data: main,
        deleted: true,
        chain_retained: true,
        first_cluster: 0,
    });
    files.push(FixtureFile {
        path: "/streamed.txt:$ALTERNATE".to_string(),
        sha256: sha256_hex(&ads),
        data: ads,
        deleted: true,
        chain_retained: true,
        first_cluster: 0,
    });

    // Record 26: deleted NTFS LZNT1-compressed file. The compressed unit
    // occupies one cluster (16 bytes of LZNT1 chunks plus padding) and the
    // remaining 15 clusters of the unit are sparse. Recovery must decompress
    // it back to the original 8192 zero bytes.
    let compressed_original = vec![0u8; 8192];
    b.write_clusters(400, &ntfs_lznt1_zero_unit());
    let mut rec = ntfs_record_base(26, false, false, 2);
    ntfs_push_attr(&mut rec, &ntfs_standard_info());
    ntfs_push_attr(
        &mut rec,
        &ntfs_file_name("compressed.bin", 5, compressed_original.len() as u64, 1),
    );
    ntfs_push_attr(
        &mut rec,
        &ntfs_compressed_data(&[(1, Some(400)), (15, None)], 8192),
    );
    b.write_record(26, ntfs_finish_record(rec));
    files.push(FixtureFile {
        path: "/compressed.bin".to_string(),
        sha256: sha256_hex(&compressed_original),
        data: compressed_original,
        deleted: true,
        chain_retained: true,
        first_cluster: 400,
    });

    NtfsFixture {
        bytes: b.bytes,
        files,
        metadata_only,
        deleted_name: "deleted.txt".to_string(),
        live_name: "live.txt".to_string(),
    }
}

// ---------------------------------------------------------------------------
// ext4 fixture
// ---------------------------------------------------------------------------

pub const EXT4_BLOCK_SIZE: u32 = 1024;
pub const EXT4_TOTAL_BLOCKS: u32 = 1024;
pub const EXT4_INODE_COUNT: u32 = 64;
pub const EXT4_INODE_SIZE: u32 = 256;
pub const EXT4_BLOCK_BITMAP: u32 = 3;
pub const EXT4_INODE_BITMAP: u32 = 4;
pub const EXT4_INODE_TABLE: u32 = 5;
pub const EXT4_INODE_TABLE_BLOCKS: u32 = (EXT4_INODE_COUNT * EXT4_INODE_SIZE) / EXT4_BLOCK_SIZE;
/// Superblock `s_first_data_block`: group 0 starts at block 1 for 1 KiB ext.
pub const EXT4_GROUP_FIRST_BLOCK: u32 = 1;
/// First block in this fixture's allocatable payload heap.
pub const EXT4_FIRST_DATA_BLOCK: u32 = 21;
pub const EXT4_TIMESTAMP: u32 = 1_704_164_646; // 2024-01-02T03:04:06Z

#[derive(Debug, Clone)]
pub struct Ext4Fixture {
    pub bytes: Vec<u8>,
    pub files: Vec<FixtureFile>,
    pub deleted_name: String,
    pub live_name: String,
}

impl Ext4Fixture {
    pub fn image(&self) -> &[u8] {
        &self.bytes
    }

    pub fn file(&self, path: &str) -> Option<&FixtureFile> {
        self.files.iter().find(|f| f.path == path)
    }
}

#[derive(Debug, Clone)]
struct Ext4Inode {
    mode: u16,
    size: u64,
    links: u16,
    sectors: u32,
    generation: u32,
    flags: u32,
    i_block: [u8; 60],
    dtime: u32,
}

impl Ext4Inode {
    fn empty() -> Self {
        Self {
            mode: 0,
            size: 0,
            links: 0,
            sectors: 0,
            generation: 0,
            flags: 0,
            i_block: [0u8; 60],
            dtime: 0,
        }
    }
}

struct Ext4Builder {
    bytes: Vec<u8>,
    next_block: u32,
    block_used: Vec<bool>,
    inode_used: Vec<bool>,
    inodes: Vec<Option<Ext4Inode>>,
}

impl Ext4Builder {
    fn new() -> Self {
        let total = EXT4_TOTAL_BLOCKS as usize * EXT4_BLOCK_SIZE as usize;
        let mut builder = Self {
            bytes: vec![0u8; total],
            next_block: EXT4_FIRST_DATA_BLOCK,
            block_used: vec![false; EXT4_TOTAL_BLOCKS as usize],
            inode_used: vec![false; EXT4_INODE_COUNT as usize],
            inodes: vec![None; EXT4_INODE_COUNT as usize],
        };
        for block in 0..EXT4_FIRST_DATA_BLOCK {
            builder.block_used[block as usize] = true;
        }
        assert_eq!(
            EXT4_INODE_TABLE + EXT4_INODE_TABLE_BLOCKS,
            EXT4_FIRST_DATA_BLOCK,
            "fixture metadata layout must leave the inode table inside the reserved area"
        );
        write_ext4_superblock(&mut builder.bytes);
        write_ext4_group_descriptor(&mut builder.bytes);
        builder
    }

    fn alloc_block(&mut self) -> u32 {
        let block = self.next_block;
        self.next_block += 1;
        if block >= EXT4_TOTAL_BLOCKS {
            panic!("ext4 fixture exhausted its block heap");
        }
        self.block_used[block as usize] = true;
        block
    }

    fn write_block(&mut self, block: u32, data: &[u8]) {
        let off = block as usize * EXT4_BLOCK_SIZE as usize;
        let n = data.len().min(EXT4_BLOCK_SIZE as usize);
        self.bytes[off..off + n].copy_from_slice(&data[..n]);
    }

    fn set_inode(&mut self, number: u32, inode: Ext4Inode, allocated: bool) {
        self.inodes[(number - 1) as usize] = Some(inode);
        if allocated {
            self.inode_used[(number - 1) as usize] = true;
        }
    }

    fn flush_metadata(&mut self) {
        for (number, inode) in self.inodes.iter().enumerate() {
            let Some(inode) = inode else { continue };
            let off = EXT4_INODE_TABLE as usize * EXT4_BLOCK_SIZE as usize
                + number * EXT4_INODE_SIZE as usize;
            write_ext4_inode(&mut self.bytes[off..off + EXT4_INODE_SIZE as usize], inode);
        }
        let bitmap_off = EXT4_BLOCK_BITMAP as usize * EXT4_BLOCK_SIZE as usize;
        for (block, used) in self.block_used.iter().enumerate() {
            if *used && block >= EXT4_GROUP_FIRST_BLOCK as usize {
                // Block bitmap bits are group-relative. On 1 KiB ext volumes,
                // group 0 starts at first_data_block (normally block 1), not 0.
                let group_block = block - EXT4_GROUP_FIRST_BLOCK as usize;
                self.bytes[bitmap_off + group_block / 8] |= 1 << (group_block % 8);
            }
        }
        let bitmap_off = EXT4_INODE_BITMAP as usize * EXT4_BLOCK_SIZE as usize;
        for (inode, used) in self.inode_used.iter().enumerate() {
            if *used {
                self.bytes[bitmap_off + inode / 8] |= 1 << (inode % 8);
            }
        }
    }
}

fn write_ext4_superblock(bytes: &mut [u8]) {
    let sb = &mut bytes[EXT4_BLOCK_SIZE as usize..2 * EXT4_BLOCK_SIZE as usize];
    sb[0..4].copy_from_slice(&EXT4_INODE_COUNT.to_le_bytes());
    sb[4..8].copy_from_slice(&EXT4_TOTAL_BLOCKS.to_le_bytes());
    sb[8..12].copy_from_slice(&0u32.to_le_bytes());
    sb[12..16].copy_from_slice(&(EXT4_TOTAL_BLOCKS - EXT4_FIRST_DATA_BLOCK).to_le_bytes());
    sb[16..20].copy_from_slice(&(EXT4_INODE_COUNT - 8).to_le_bytes());
    sb[20..24].copy_from_slice(&EXT4_GROUP_FIRST_BLOCK.to_le_bytes()); // first data block (1 KiB blocks)
    sb[24..28].copy_from_slice(&0u32.to_le_bytes()); // log block size
    sb[28..32].copy_from_slice(&0u32.to_le_bytes());
    sb[32..36].copy_from_slice(&8192u32.to_le_bytes());
    sb[36..40].copy_from_slice(&8192u32.to_le_bytes());
    sb[40..44].copy_from_slice(&EXT4_INODE_COUNT.to_le_bytes());
    sb[44..48].copy_from_slice(&EXT4_TIMESTAMP.to_le_bytes());
    sb[48..52].copy_from_slice(&EXT4_TIMESTAMP.to_le_bytes());
    sb[52..54].copy_from_slice(&1u16.to_le_bytes());
    sb[54..56].copy_from_slice(&0xFFFFu16.to_le_bytes());
    sb[56..58].copy_from_slice(&0xEF53u16.to_le_bytes());
    sb[58..60].copy_from_slice(&1u16.to_le_bytes());
    sb[60..62].copy_from_slice(&1u16.to_le_bytes());
    sb[76..80].copy_from_slice(&1u32.to_le_bytes()); // dynamic revision
    sb[84..88].copy_from_slice(&11u32.to_le_bytes()); // first non-reserved inode
    sb[88..90].copy_from_slice(&(EXT4_INODE_SIZE as u16).to_le_bytes());
    // INCOMPAT_FILETYPE | INCOMPAT_EXTENTS | INCOMPAT_64BIT
    sb[96..100].copy_from_slice(&0x00C2u32.to_le_bytes());
    // SPARSE_SUPER | LARGE_FILE | DIR_NLINK | EXTRA_ISIZE
    sb[100..104].copy_from_slice(&0x0063u32.to_le_bytes());
    sb[104..120].copy_from_slice(&0x5245_4C49_4654_4558u128.to_le_bytes());
    let label = b"RELIFTEXT4";
    sb[120..120 + label.len()].copy_from_slice(label);
    sb[254..256].copy_from_slice(&64u16.to_le_bytes()); // 64-byte group descriptors
    sb[336..340].copy_from_slice(&0u32.to_le_bytes()); // blocks_count_hi
}

fn write_ext4_group_descriptor(bytes: &mut [u8]) {
    let base = 2 * EXT4_BLOCK_SIZE as usize;
    let desc = &mut bytes[base..base + 64];
    desc[0..4].copy_from_slice(&EXT4_BLOCK_BITMAP.to_le_bytes());
    desc[4..8].copy_from_slice(&EXT4_INODE_BITMAP.to_le_bytes());
    desc[8..12].copy_from_slice(&EXT4_INODE_TABLE.to_le_bytes());
    desc[12..14].copy_from_slice(&32u16.to_le_bytes()); // free blocks
    desc[14..16].copy_from_slice(&16u16.to_le_bytes()); // free inodes
    desc[16..18].copy_from_slice(&1u16.to_le_bytes()); // used dirs
    desc[18..20].copy_from_slice(&0u16.to_le_bytes()); // flags
    desc[36..40].copy_from_slice(&0u32.to_le_bytes()); // inode bitmap hi
    desc[40..44].copy_from_slice(&0u32.to_le_bytes()); // inode table hi
}

fn write_ext4_inode(raw: &mut [u8], inode: &Ext4Inode) {
    raw.fill(0);
    raw[0..2].copy_from_slice(&inode.mode.to_le_bytes());
    raw[4..8].copy_from_slice(&(inode.size as u32).to_le_bytes());
    for at in [8usize, 12, 16] {
        raw[at..at + 4].copy_from_slice(&EXT4_TIMESTAMP.to_le_bytes());
    }
    raw[20..24].copy_from_slice(&inode.dtime.to_le_bytes());
    raw[26..28].copy_from_slice(&inode.links.to_le_bytes());
    raw[28..32].copy_from_slice(&inode.sectors.to_le_bytes());
    raw[32..36].copy_from_slice(&inode.flags.to_le_bytes());
    raw[40..100].copy_from_slice(&inode.i_block);
    raw[100..104].copy_from_slice(&inode.generation.to_le_bytes());
    raw[128..130].copy_from_slice(&32u16.to_le_bytes()); // extra_isize
    raw[144..148].copy_from_slice(&EXT4_TIMESTAMP.to_le_bytes()); // crtime
}

fn ext4_extent_tree(runs: &[(u32, u16, u64)]) -> [u8; 60] {
    let mut out = [0u8; 60];
    out[0..2].copy_from_slice(&0xF30Au16.to_le_bytes());
    out[2..4].copy_from_slice(&(runs.len() as u16).to_le_bytes());
    out[4..6].copy_from_slice(&4u16.to_le_bytes());
    for (index, (logical, len, physical)) in runs.iter().enumerate() {
        let at = 12 + index * 12;
        out[at..at + 4].copy_from_slice(&logical.to_le_bytes());
        out[at + 4..at + 6].copy_from_slice(&len.to_le_bytes());
        out[at + 6..at + 8].copy_from_slice(&((physical >> 32) as u16).to_le_bytes());
        out[at + 8..at + 12].copy_from_slice(&(*physical as u32).to_le_bytes());
    }
    out
}

fn ext4_direct_block(blocks: &[u32], single_indirect: u32) -> [u8; 60] {
    let mut out = [0u8; 60];
    for (index, block) in blocks.iter().take(12).enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&block.to_le_bytes());
    }
    out[48..52].copy_from_slice(&single_indirect.to_le_bytes());
    out
}

fn ext4_dirent(out: &mut [u8], at: usize, name: &str, inode: u32, file_type: u8, last: bool) {
    let rec_len = if last {
        EXT4_BLOCK_SIZE as usize - at
    } else {
        (8 + name.len() + 3) & !3
    };
    out[at..at + 4].copy_from_slice(&inode.to_le_bytes());
    out[at + 4..at + 6].copy_from_slice(&(rec_len as u16).to_le_bytes());
    out[at + 6] = name.len() as u8;
    out[at + 7] = file_type;
    out[at + 8..at + 8 + name.len()].copy_from_slice(name.as_bytes());
}

fn ext4_directory(entries: &[(&str, u32, u8)]) -> Vec<u8> {
    let mut out = vec![0u8; EXT4_BLOCK_SIZE as usize];
    let mut at = 0usize;
    for (index, (name, inode, file_type)) in entries.iter().enumerate() {
        ext4_dirent(
            &mut out,
            at,
            name,
            *inode,
            *file_type,
            index + 1 == entries.len(),
        );
        at += (8 + name.len() + 3) & !3;
    }
    out
}

/// Build a deterministic 1 MiB ext4 image. It contains:
///
/// - `/hello.txt` — live
/// - `/docs/report.txt` — live in a subdirectory
/// - `/deleted.txt` — deleted, extent tree retained
/// - `/holiday photo 2024.jpg` — deleted, fragmented extent tree
/// - `/docs/deleted_notes.txt` — deleted, stale directory entry
/// - `/sparse.bin` — deleted, a logical hole between two extents
/// - `/unwritten.bin` — deleted, an unwritten extent whose physical block
///   contains nonzero garbage that must not be emitted
/// - `/indirect.bin` — deleted, ext2-style direct + single-indirect mapping
/// - `inode_20` — deleted orphan with no directory entry
/// - `/zero.bin` — deleted empty file; without a journal copy its zero live
///   `i_size` is intentionally treated as ambiguous, not as verified content
/// - `/old dir/old.txt` — deleted file inside a deleted (stale) directory
pub fn ext4_image() -> Ext4Fixture {
    let mut b = Ext4Builder::new();
    let mut files = Vec::new();

    let root_block = b.alloc_block();
    let docs_block = b.alloc_block();
    let hello_block = b.alloc_block();
    let deleted_block = b.alloc_block();
    let photo_block_a = b.alloc_block();
    let report_block = b.alloc_block();
    let photo_block_b = b.alloc_block();
    let sparse_block_a = b.alloc_block();
    let sparse_block_b = b.alloc_block();
    let notes_block = b.alloc_block();
    let unwritten_block = b.alloc_block();
    let mut indirect_blocks = Vec::new();
    for _ in 0..12 {
        indirect_blocks.push(b.alloc_block());
    }
    let single_indirect = b.alloc_block();
    let indirect_tail = b.alloc_block();
    let orphan_block = b.alloc_block();
    let old_dir_block = b.alloc_block();
    let old_file_block = b.alloc_block();

    let hello = b"hello from the ext4 fixture\n".to_vec();
    let deleted = b"deleted ext4 content survives in the block\n".to_vec();
    let photo = pattern(2048, 113);
    let report = b"ext4 quarterly report: 42\n".to_vec();
    let notes = b"deleted notes inside docs on ext4\n".to_vec();
    let sparse_head = pattern(1024, 127);
    let sparse_tail = pattern(1024, 129);
    let orphan = pattern(300, 139);
    let old = b"file inside a stale deleted directory\n".to_vec();
    let indirect = pattern(13 * EXT4_BLOCK_SIZE as usize, 133);

    b.write_block(hello_block, &hello);
    b.write_block(deleted_block, &deleted);
    b.write_block(photo_block_a, &photo[..1024]);
    b.write_block(photo_block_b, &photo[1024..]);
    b.write_block(report_block, &report);
    b.write_block(sparse_block_a, &sparse_head);
    b.write_block(sparse_block_b, &sparse_tail);
    b.write_block(notes_block, &notes);
    // Unwritten extents must read back as zeroes. Put recognizable garbage in
    // the physical block so a parser that ignores the unwritten flag fails.
    b.write_block(unwritten_block, &pattern(1024, 131));
    for (index, block) in indirect_blocks.iter().enumerate() {
        b.write_block(*block, &indirect[index * 1024..(index + 1) * 1024]);
    }
    let mut indirect_table = vec![0u8; EXT4_BLOCK_SIZE as usize];
    indirect_table[0..4].copy_from_slice(&indirect_tail.to_le_bytes());
    b.write_block(single_indirect, &indirect_table);
    b.write_block(indirect_tail, &indirect[12 * 1024..]);
    b.write_block(orphan_block, &orphan);
    b.write_block(old_file_block, &old);

    let root_entries = [
        (".", 2u32, 2u8),
        ("..", 2, 2),
        ("hello.txt", 11, 1),
        ("docs", 12, 2),
        ("deleted.txt", 13, 1),
        ("holiday photo 2024.jpg", 14, 1),
        ("sparse.bin", 17, 1),
        ("unwritten.bin", 18, 1),
        ("indirect.bin", 19, 1),
        ("zero.bin", 21, 1),
        ("old dir", 22, 2),
    ];
    let docs_entries = [
        (".", 12u32, 2u8),
        ("..", 2, 2),
        ("report.txt", 15, 1),
        ("deleted_notes.txt", 16, 1),
    ];
    let old_entries = [(".", 22u32, 2u8), ("..", 2, 2), ("old.txt", 23, 1)];
    b.write_block(root_block, &ext4_directory(&root_entries));
    b.write_block(docs_block, &ext4_directory(&docs_entries));
    b.write_block(old_dir_block, &ext4_directory(&old_entries));

    let dir = |size: u64, block: u32| Ext4Inode {
        mode: 0o040755,
        size,
        links: 2,
        sectors: 2,
        generation: 1,
        flags: 0x0008_0000,
        i_block: ext4_extent_tree(&[(0, 1, block as u64)]),
        dtime: 0,
    };
    let file = |mode: u16, size: u64, sectors: u32, i_block: [u8; 60]| Ext4Inode {
        mode,
        size,
        links: 1,
        sectors,
        generation: 1,
        flags: 0x0008_0000,
        i_block,
        dtime: 0,
    };

    b.set_inode(1, Ext4Inode::empty(), true);
    b.set_inode(2, dir(EXT4_BLOCK_SIZE as u64, root_block), true);
    b.set_inode(
        11,
        file(
            0o100644,
            hello.len() as u64,
            2,
            ext4_extent_tree(&[(0, 1, hello_block as u64)]),
        ),
        true,
    );
    b.set_inode(12, dir(EXT4_BLOCK_SIZE as u64, docs_block), true);
    let mut deleted_inode = file(
        0o100644,
        deleted.len() as u64,
        2,
        ext4_extent_tree(&[(0, 1, deleted_block as u64)]),
    );
    deleted_inode.dtime = EXT4_TIMESTAMP;
    b.set_inode(13, deleted_inode, false);
    let mut photo_inode = file(
        0o100644,
        photo.len() as u64,
        4,
        ext4_extent_tree(&[(0, 1, photo_block_a as u64), (1, 1, photo_block_b as u64)]),
    );
    photo_inode.dtime = EXT4_TIMESTAMP;
    b.set_inode(14, photo_inode, false);
    b.set_inode(
        15,
        file(
            0o100644,
            report.len() as u64,
            2,
            ext4_extent_tree(&[(0, 1, report_block as u64)]),
        ),
        true,
    );
    let mut notes_inode = file(
        0o100644,
        notes.len() as u64,
        2,
        ext4_extent_tree(&[(0, 1, notes_block as u64)]),
    );
    notes_inode.dtime = EXT4_TIMESTAMP;
    b.set_inode(16, notes_inode, false);
    let mut sparse_inode = file(
        0o100644,
        3072,
        4,
        ext4_extent_tree(&[(0, 1, sparse_block_a as u64), (2, 1, sparse_block_b as u64)]),
    );
    sparse_inode.dtime = EXT4_TIMESTAMP;
    b.set_inode(17, sparse_inode, false);
    let mut unwritten_inode = file(
        0o100644,
        1024,
        2,
        ext4_extent_tree(&[(0, 32769, unwritten_block as u64)]),
    );
    unwritten_inode.dtime = EXT4_TIMESTAMP;
    b.set_inode(18, unwritten_inode, false);
    let mut indirect_inode = file(
        0o100644,
        indirect.len() as u64,
        28,
        ext4_direct_block(&indirect_blocks, single_indirect),
    );
    indirect_inode.flags = 0;
    indirect_inode.dtime = EXT4_TIMESTAMP;
    b.set_inode(19, indirect_inode, false);
    let mut orphan_inode = file(
        0o100644,
        orphan.len() as u64,
        2,
        ext4_extent_tree(&[(0, 1, orphan_block as u64)]),
    );
    orphan_inode.dtime = EXT4_TIMESTAMP;
    b.set_inode(20, orphan_inode, false);
    let mut zero_inode = file(0o100644, 0, 0, [0u8; 60]);
    zero_inode.dtime = EXT4_TIMESTAMP;
    b.set_inode(21, zero_inode, false);
    let mut old_dir_inode = dir(EXT4_BLOCK_SIZE as u64, old_dir_block);
    old_dir_inode.dtime = EXT4_TIMESTAMP;
    b.set_inode(22, old_dir_inode, false);
    let mut old_file_inode = file(
        0o100644,
        old.len() as u64,
        2,
        ext4_extent_tree(&[(0, 1, old_file_block as u64)]),
    );
    old_file_inode.dtime = EXT4_TIMESTAMP;
    b.set_inode(23, old_file_inode, false);

    b.flush_metadata();

    let mut expected_sparse = sparse_head.clone();
    expected_sparse.extend(std::iter::repeat_n(0u8, 1024));
    expected_sparse.extend_from_slice(&sparse_tail);

    let mut push = |path: &str, data: Vec<u8>, deleted: bool, first_block: u32| {
        files.push(FixtureFile {
            path: path.to_string(),
            sha256: sha256_hex(&data),
            data,
            deleted,
            chain_retained: true,
            first_cluster: first_block,
        });
    };
    push("/hello.txt", hello, false, hello_block);
    push("/docs/report.txt", report, false, report_block);
    push("/deleted.txt", deleted, true, deleted_block);
    push("/holiday photo 2024.jpg", photo, true, photo_block_a);
    push("/docs/deleted_notes.txt", notes, true, notes_block);
    push("/sparse.bin", expected_sparse, true, sparse_block_a);
    push("/unwritten.bin", vec![0u8; 1024], true, unwritten_block);
    push("/indirect.bin", indirect, true, indirect_blocks[0]);
    push("/inode_20", orphan, true, orphan_block);
    push("/zero.bin", Vec::new(), true, 0);
    push("/old dir/old.txt", old, true, old_file_block);

    Ext4Fixture {
        bytes: b.bytes,
        files,
        deleted_name: "deleted.txt".to_string(),
        live_name: "report.txt".to_string(),
    }
}

/// Build a deterministic 1 MiB ext4 image with a jbd2 journal, for testing
/// journal-based recovery of deleted inodes whose size and extent tree were
/// zeroed on deletion (the OS-created ext4 shape). It contains:
///
/// - `/journal.txt` — deleted; the live inode keeps the extents flag but has
///   zero size, sectors, links, and extent tree. Only the journaled copy of the
///   inode-table block retains the original size and data-block extent.
pub fn ext4_journal_image() -> Ext4Fixture {
    let mut b = Ext4Builder::new();
    // HAS_JOURNAL compat feature so the scanner looks for the journal.
    b.bytes[1024 + 92..1024 + 96].copy_from_slice(&0x0004u32.to_le_bytes());

    let root_block = b.alloc_block(); // 21
    let data_block = b.alloc_block(); // 22
    let journal_start = b.alloc_block(); // 23
    let journal_blocks = 11u32;
    for _ in 1..journal_blocks {
        b.alloc_block();
    }

    let content = b"content recoverable only through the jbd2 journal\n".to_vec();
    b.write_block(data_block, &content);

    let root_entries = [(".", 2u32, 2u8), ("..", 2, 2), ("journal.txt", 11, 1)];
    b.write_block(root_block, &ext4_directory(&root_entries));

    let dir = |size: u64, block: u32| Ext4Inode {
        mode: 0o040755,
        size,
        links: 2,
        sectors: 2,
        generation: 1,
        flags: 0x0008_0000,
        i_block: ext4_extent_tree(&[(0, 1, block as u64)]),
        dtime: 0,
    };
    b.set_inode(2, dir(EXT4_BLOCK_SIZE as u64, root_block), true);
    // Journal inode (8): 11 journal blocks starting at journal_start.
    b.set_inode(
        8,
        Ext4Inode {
            mode: 0o100600,
            size: journal_blocks as u64 * EXT4_BLOCK_SIZE as u64,
            links: 1,
            sectors: journal_blocks * 2,
            generation: 1,
            flags: 0x0008_0000,
            i_block: ext4_extent_tree(&[(0, journal_blocks as u16, journal_start as u64)]),
            dtime: 0,
        },
        true,
    );
    // Deleted file: the extents flag remains, but Linux-style deletion clears
    // the original size, sector count, link count, and extent tree.
    let victim = Ext4Inode {
        mode: 0o100644,
        size: 0,
        links: 0,
        sectors: 0,
        generation: 2,
        flags: 0x0008_0000,
        i_block: [0u8; 60],
        dtime: EXT4_TIMESTAMP,
    };
    b.set_inode(11, victim, false);
    b.flush_metadata();

    // ---- jbd2 journal content ----
    // inode 11 lives at index 10 -> inode-table block 5 + 10*256/1024 = 7,
    // offset 512 within that block.
    const INODE_TABLE_BLOCK: u32 = 7;
    const OFF_IN_BLOCK: usize = 512;

    let be = |v: u32| v.to_be_bytes();
    // Journal superblock (journal logical block 0).
    let jsb_block = journal_start;
    let mut jsb = vec![0u8; EXT4_BLOCK_SIZE as usize];
    jsb[0..4].copy_from_slice(&be(0xC03B_3998));
    jsb[4..8].copy_from_slice(&be(4)); // superblock v2
    jsb[8..12].copy_from_slice(&be(1)); // sequence
    jsb[0x0C..0x10].copy_from_slice(&be(EXT4_BLOCK_SIZE));
    jsb[0x10..0x14].copy_from_slice(&be(journal_blocks)); // maxlen
    jsb[0x14..0x18].copy_from_slice(&be(1)); // first
    jsb[0x18..0x1C].copy_from_slice(&be(100)); // sequence
    jsb[0x1C..0x20].copy_from_slice(&be(1)); // start
    jsb[0x24..0x28].copy_from_slice(&be(0)); // feature_compat
    jsb[0x28..0x2C].copy_from_slice(&be(0)); // feature_incompat (v1 tags)
    b.write_block(jsb_block, &jsb);

    // Descriptor block (journal logical 1): one tag for the inode-table
    // block, SAME_UUID | LAST_TAG, followed by one data block.
    let desc_block = journal_start + 1;
    let mut desc = vec![0u8; EXT4_BLOCK_SIZE as usize];
    desc[0..4].copy_from_slice(&be(0xC03B_3998));
    desc[4..8].copy_from_slice(&be(1)); // descriptor
    desc[8..12].copy_from_slice(&be(100)); // sequence
    desc[12..16].copy_from_slice(&be(INODE_TABLE_BLOCK)); // tag blocknr
    desc[16..18].copy_from_slice(&0u16.to_be_bytes()); // tag checksum
    desc[18..20].copy_from_slice(&10u16.to_be_bytes()); // SAME_UUID | LAST_TAG
    b.write_block(desc_block, &desc);

    // Data block (journal logical 2): pre-deletion copy of the inode-table
    // block, with inode 11's original size and extent tree intact.
    let data_block_j = journal_start + 2;
    let mut old_table = vec![0u8; EXT4_BLOCK_SIZE as usize];
    let live_off = INODE_TABLE_BLOCK as usize * EXT4_BLOCK_SIZE as usize;
    old_table.copy_from_slice(&b.bytes[live_off..live_off + EXT4_BLOCK_SIZE as usize]);
    let mut old_inode = [0u8; EXT4_INODE_SIZE as usize];
    write_ext4_inode(
        &mut old_inode,
        &Ext4Inode {
            mode: 0o100644,
            size: content.len() as u64,
            links: 1,
            sectors: 2,
            generation: 2,
            flags: 0x0008_0000,
            i_block: ext4_extent_tree(&[(0, 1, data_block as u64)]),
            dtime: 0,
        },
    );
    old_table[OFF_IN_BLOCK..OFF_IN_BLOCK + EXT4_INODE_SIZE as usize].copy_from_slice(&old_inode);
    b.write_block(data_block_j, &old_table);

    // Commit block (journal logical 3).
    let commit_block = journal_start + 3;
    let mut commit = vec![0u8; EXT4_BLOCK_SIZE as usize];
    commit[0..4].copy_from_slice(&be(0xC03B_3998));
    commit[4..8].copy_from_slice(&be(2)); // commit
    commit[8..12].copy_from_slice(&be(100));
    b.write_block(commit_block, &commit);

    let files = vec![FixtureFile {
        path: "/journal.txt".to_string(),
        sha256: sha256_hex(&content),
        data: content,
        deleted: true,
        chain_retained: true,
        first_cluster: data_block,
    }];
    Ext4Fixture {
        bytes: b.bytes,
        files,
        deleted_name: "journal.txt".to_string(),
        live_name: String::new(),
    }
}

/// Build a deterministic 1 MiB ext4 image with a jbd2 journal that holds an
/// older copy of a *directory* data block, for testing journal-based recovery
/// of deleted files whose directory entries were cleared on deletion (the
/// OS-created ext4 shape, where both the name and the extent tree are gone).
/// It contains:
///
/// - `/docs/secret.txt` — deleted; the live inode has zero size, zero links,
///   and a zeroed extent tree, and the live `docs` directory block no longer
///   lists the entry. Two journaled transactions restore it: transaction 100
///   holds the pre-deletion inode-table block (original size + extent), and
///   transaction 101 holds the pre-deletion `docs` directory block (the
///   `secret.txt` entry intact). The file's data block is marked free in the
///   block bitmap, as a real deletion leaves it.
pub fn ext4_journal_dir_image() -> Ext4Fixture {
    let mut b = Ext4Builder::new();
    // HAS_JOURNAL compat feature so the scanner looks for the journal.
    b.bytes[1024 + 92..1024 + 96].copy_from_slice(&0x0004u32.to_le_bytes());

    let root_block = b.alloc_block(); // 21
    let docs_block = b.alloc_block(); // 22
    let content_block = b.alloc_block(); // 23
    let journal_start = b.alloc_block(); // 24
    let journal_blocks = 10u32;
    for _ in 1..journal_blocks {
        b.alloc_block();
    }

    let content = b"secret content recovered via journaled directory block\n".to_vec();
    b.write_block(content_block, &content);

    // Live directory state after the deletion: the entry is gone.
    let root_entries = [(".", 2u32, 2u8), ("..", 2, 2), ("docs", 12, 2)];
    let docs_live_entries = [(".", 12u32, 2u8), ("..", 2, 2)];
    // Pre-deletion directory state, preserved only in the journal.
    let docs_old_entries = [(".", 12u32, 2u8), ("..", 2, 2), ("secret.txt", 13, 1)];
    b.write_block(root_block, &ext4_directory(&root_entries));
    b.write_block(docs_block, &ext4_directory(&docs_live_entries));

    let dir = |size: u64, block: u32| Ext4Inode {
        mode: 0o040755,
        size,
        links: 2,
        sectors: 2,
        generation: 1,
        flags: 0x0008_0000,
        i_block: ext4_extent_tree(&[(0, 1, block as u64)]),
        dtime: 0,
    };
    b.set_inode(2, dir(EXT4_BLOCK_SIZE as u64, root_block), true);
    // Journal inode (8): 10 journal blocks starting at journal_start.
    b.set_inode(
        8,
        Ext4Inode {
            mode: 0o100600,
            size: journal_blocks as u64 * EXT4_BLOCK_SIZE as u64,
            links: 1,
            sectors: journal_blocks * 2,
            generation: 1,
            flags: 0x0008_0000,
            i_block: ext4_extent_tree(&[(0, journal_blocks as u16, journal_start as u64)]),
            dtime: 0,
        },
        true,
    );
    b.set_inode(12, dir(EXT4_BLOCK_SIZE as u64, docs_block), true);
    // Deleted file: Linux-style deletion clears the original size, sector
    // count, link count, and extent tree.
    let victim = Ext4Inode {
        mode: 0o100644,
        size: 0,
        links: 0,
        sectors: 0,
        generation: 2,
        flags: 0x0008_0000,
        i_block: [0u8; 60],
        dtime: EXT4_TIMESTAMP,
    };
    b.set_inode(13, victim, false);
    // The data block was freed by the deletion; the bitmap must show it free
    // so recovery-chance scoring sees no reallocation.
    b.block_used[content_block as usize] = false;
    b.flush_metadata();

    // ---- jbd2 journal content ----
    // inode 13 lives at index 12 -> inode-table block 5 + 12*256/1024 = 8,
    // offset 0 within that block.
    const INODE_TABLE_BLOCK: u32 = 8;
    const OFF_IN_BLOCK: usize = 0;

    let be = |v: u32| v.to_be_bytes();
    // Journal superblock (journal logical block 0).
    let jsb_block = journal_start;
    let mut jsb = vec![0u8; EXT4_BLOCK_SIZE as usize];
    jsb[0..4].copy_from_slice(&be(0xC03B_3998));
    jsb[4..8].copy_from_slice(&be(4)); // superblock v2
    jsb[8..12].copy_from_slice(&be(101)); // sequence
    jsb[0x0C..0x10].copy_from_slice(&be(EXT4_BLOCK_SIZE));
    jsb[0x10..0x14].copy_from_slice(&be(journal_blocks)); // maxlen
    jsb[0x14..0x18].copy_from_slice(&be(1)); // first
    jsb[0x18..0x1C].copy_from_slice(&be(101)); // sequence
    jsb[0x1C..0x20].copy_from_slice(&be(1)); // start
    jsb[0x24..0x28].copy_from_slice(&be(0)); // feature_compat
    jsb[0x28..0x2C].copy_from_slice(&be(0)); // feature_incompat (v1 tags)
    b.write_block(jsb_block, &jsb);

    // Transaction 100: descriptor (journal logical 1) with one tag for the
    // inode-table block, SAME_UUID | LAST_TAG, followed by one data block.
    let desc_block = journal_start + 1;
    let mut desc = vec![0u8; EXT4_BLOCK_SIZE as usize];
    desc[0..4].copy_from_slice(&be(0xC03B_3998));
    desc[4..8].copy_from_slice(&be(1)); // descriptor
    desc[8..12].copy_from_slice(&be(100)); // sequence
    desc[12..16].copy_from_slice(&be(INODE_TABLE_BLOCK)); // tag blocknr
    desc[16..18].copy_from_slice(&0u16.to_be_bytes()); // tag checksum
    desc[18..20].copy_from_slice(&10u16.to_be_bytes()); // SAME_UUID | LAST_TAG
    b.write_block(desc_block, &desc);

    // Data block (journal logical 2): pre-deletion copy of the inode-table
    // block, with inode 13's original size and extent tree intact.
    let data_block_j = journal_start + 2;
    let mut old_table = vec![0u8; EXT4_BLOCK_SIZE as usize];
    let live_off = INODE_TABLE_BLOCK as usize * EXT4_BLOCK_SIZE as usize;
    old_table.copy_from_slice(&b.bytes[live_off..live_off + EXT4_BLOCK_SIZE as usize]);
    let mut old_inode = [0u8; EXT4_INODE_SIZE as usize];
    write_ext4_inode(
        &mut old_inode,
        &Ext4Inode {
            mode: 0o100644,
            size: content.len() as u64,
            links: 1,
            sectors: 2,
            generation: 2,
            flags: 0x0008_0000,
            i_block: ext4_extent_tree(&[(0, 1, content_block as u64)]),
            dtime: 0,
        },
    );
    old_table[OFF_IN_BLOCK..OFF_IN_BLOCK + EXT4_INODE_SIZE as usize].copy_from_slice(&old_inode);
    b.write_block(data_block_j, &old_table);

    // Commit block (journal logical 3).
    let commit_block = journal_start + 3;
    let mut commit = vec![0u8; EXT4_BLOCK_SIZE as usize];
    commit[0..4].copy_from_slice(&be(0xC03B_3998));
    commit[4..8].copy_from_slice(&be(2)); // commit
    commit[8..12].copy_from_slice(&be(100));
    b.write_block(commit_block, &commit);

    // Transaction 101: descriptor (journal logical 4) with one tag for the
    // docs directory block, SAME_UUID | LAST_TAG, followed by one data block.
    let desc_block2 = journal_start + 4;
    let mut desc2 = vec![0u8; EXT4_BLOCK_SIZE as usize];
    desc2[0..4].copy_from_slice(&be(0xC03B_3998));
    desc2[4..8].copy_from_slice(&be(1)); // descriptor
    desc2[8..12].copy_from_slice(&be(101)); // sequence
    desc2[12..16].copy_from_slice(&be(docs_block)); // tag blocknr
    desc2[16..18].copy_from_slice(&0u16.to_be_bytes()); // tag checksum
    desc2[18..20].copy_from_slice(&10u16.to_be_bytes()); // SAME_UUID | LAST_TAG
    b.write_block(desc_block2, &desc2);

    // Data block (journal logical 5): pre-deletion copy of the docs directory
    // block with the secret.txt entry intact.
    let dir_block_j = journal_start + 5;
    b.write_block(dir_block_j, &ext4_directory(&docs_old_entries));

    // Commit block (journal logical 6).
    let commit_block2 = journal_start + 6;
    let mut commit2 = vec![0u8; EXT4_BLOCK_SIZE as usize];
    commit2[0..4].copy_from_slice(&be(0xC03B_3998));
    commit2[4..8].copy_from_slice(&be(2)); // commit
    commit2[8..12].copy_from_slice(&be(101));
    b.write_block(commit_block2, &commit2);

    let files = vec![FixtureFile {
        path: "/docs/secret.txt".to_string(),
        sha256: sha256_hex(&content),
        data: content,
        deleted: true,
        chain_retained: true,
        first_cluster: content_block,
    }];
    Ext4Fixture {
        bytes: b.bytes,
        files,
        deleted_name: "secret.txt".to_string(),
        live_name: String::new(),
    }
}

/// Build a deterministic 1 MiB ext3 image with a jbd2 journal whose inode 8
/// is *indirect-block mapped* (the shape real mkfs.ext3 produces, because
/// ext3 does not enable the extents feature by default). It proves journal
/// recovery works on ext3: a deleted file's name comes from a journaled
/// directory block and its content from a journaled inode-table copy with
/// direct block pointers.
///
/// - `/docs/secret3.txt` — deleted; live inode zeroed (size, links, direct
///   pointers) with the deletion time set; live `docs` block no longer lists
///   the entry. Transaction 100 holds the pre-deletion inode-table block
///   (direct pointer to the content block); transaction 101 holds the
///   pre-deletion directory block (the entry intact).
pub fn ext3_journal_image() -> Ext4Fixture {
    let mut b = Ext4Builder::new();
    // ext3 shape: HAS_JOURNAL compat, FILETYPE-only incompat (no extents).
    b.bytes[1024 + 92..1024 + 96].copy_from_slice(&0x0004u32.to_le_bytes());
    b.bytes[1024 + 96..1024 + 100].copy_from_slice(&0x0002u32.to_le_bytes());

    let root_block = b.alloc_block(); // 21
    let docs_block = b.alloc_block(); // 22
    let content_block = b.alloc_block(); // 23
    let journal_start = b.alloc_block(); // 24
    let journal_blocks = 10u32;
    for _ in 1..journal_blocks {
        b.alloc_block();
    }

    let content = b"ext3 journal content with direct block pointers\n".to_vec();
    b.write_block(content_block, &content);

    let root_entries = [(".", 2u32, 2u8), ("..", 2, 2), ("docs", 12, 2)];
    let docs_live_entries = [(".", 12u32, 2u8), ("..", 2, 2)];
    let docs_old_entries = [(".", 12u32, 2u8), ("..", 2, 2), ("secret3.txt", 13, 1)];
    b.write_block(root_block, &ext4_directory(&root_entries));
    b.write_block(docs_block, &ext4_directory(&docs_live_entries));

    // Directories keep the extents flag off in this ext3 image: they use
    // direct block pointers like every other ext3 inode.
    let dir = |size: u64, block: u32| Ext4Inode {
        mode: 0o040755,
        size,
        links: 2,
        sectors: 2,
        generation: 1,
        flags: 0,
        i_block: ext4_direct_block(&[block], 0),
        dtime: 0,
    };
    b.set_inode(2, dir(EXT4_BLOCK_SIZE as u64, root_block), true);
    // Journal inode (8): 10 directly mapped journal blocks.
    let journal_direct: Vec<u32> = (0..journal_blocks).map(|i| journal_start + i).collect();
    b.set_inode(
        8,
        Ext4Inode {
            mode: 0o100600,
            size: journal_blocks as u64 * EXT4_BLOCK_SIZE as u64,
            links: 1,
            sectors: journal_blocks * 2,
            generation: 1,
            flags: 0,
            i_block: ext4_direct_block(&journal_direct, 0),
            dtime: 0,
        },
        true,
    );
    b.set_inode(12, dir(EXT4_BLOCK_SIZE as u64, docs_block), true);
    // Deleted file: direct pointers and size cleared, deletion time set.
    let victim = Ext4Inode {
        mode: 0o100644,
        size: 0,
        links: 0,
        sectors: 0,
        generation: 2,
        flags: 0,
        i_block: [0u8; 60],
        dtime: EXT4_TIMESTAMP,
    };
    b.set_inode(13, victim, false);
    b.block_used[content_block as usize] = false;
    b.flush_metadata();

    // ---- jbd2 journal content ----
    // inode 13 lives at index 12 -> inode-table block 5 + 12*256/1024 = 8,
    // offset 0 within that block.
    const INODE_TABLE_BLOCK: u32 = 8;
    const OFF_IN_BLOCK: usize = 0;

    let be = |v: u32| v.to_be_bytes();
    let jsb_block = journal_start;
    let mut jsb = vec![0u8; EXT4_BLOCK_SIZE as usize];
    jsb[0..4].copy_from_slice(&be(0xC03B_3998));
    jsb[4..8].copy_from_slice(&be(4)); // superblock v2
    jsb[8..12].copy_from_slice(&be(101)); // sequence
    jsb[0x0C..0x10].copy_from_slice(&be(EXT4_BLOCK_SIZE));
    jsb[0x10..0x14].copy_from_slice(&be(journal_blocks)); // maxlen
    jsb[0x14..0x18].copy_from_slice(&be(1)); // first
    jsb[0x18..0x1C].copy_from_slice(&be(101)); // sequence
    jsb[0x1C..0x20].copy_from_slice(&be(1)); // start
    jsb[0x24..0x28].copy_from_slice(&be(0)); // feature_compat
    jsb[0x28..0x2C].copy_from_slice(&be(0)); // feature_incompat (v1 tags)
    b.write_block(jsb_block, &jsb);

    let desc_block = journal_start + 1;
    let mut desc = vec![0u8; EXT4_BLOCK_SIZE as usize];
    desc[0..4].copy_from_slice(&be(0xC03B_3998));
    desc[4..8].copy_from_slice(&be(1)); // descriptor
    desc[8..12].copy_from_slice(&be(100)); // sequence
    desc[12..16].copy_from_slice(&be(INODE_TABLE_BLOCK)); // tag blocknr
    desc[16..18].copy_from_slice(&0u16.to_be_bytes()); // tag checksum
    desc[18..20].copy_from_slice(&10u16.to_be_bytes()); // SAME_UUID | LAST_TAG
    b.write_block(desc_block, &desc);

    let data_block_j = journal_start + 2;
    let mut old_table = vec![0u8; EXT4_BLOCK_SIZE as usize];
    let live_off = INODE_TABLE_BLOCK as usize * EXT4_BLOCK_SIZE as usize;
    old_table.copy_from_slice(&b.bytes[live_off..live_off + EXT4_BLOCK_SIZE as usize]);
    let mut old_inode = [0u8; EXT4_INODE_SIZE as usize];
    write_ext4_inode(
        &mut old_inode,
        &Ext4Inode {
            mode: 0o100644,
            size: content.len() as u64,
            links: 1,
            sectors: 2,
            generation: 2,
            flags: 0,
            i_block: ext4_direct_block(&[content_block], 0),
            dtime: 0,
        },
    );
    old_table[OFF_IN_BLOCK..OFF_IN_BLOCK + EXT4_INODE_SIZE as usize].copy_from_slice(&old_inode);
    b.write_block(data_block_j, &old_table);

    let commit_block = journal_start + 3;
    let mut commit = vec![0u8; EXT4_BLOCK_SIZE as usize];
    commit[0..4].copy_from_slice(&be(0xC03B_3998));
    commit[4..8].copy_from_slice(&be(2)); // commit
    commit[8..12].copy_from_slice(&be(100));
    b.write_block(commit_block, &commit);

    let desc_block2 = journal_start + 4;
    let mut desc2 = vec![0u8; EXT4_BLOCK_SIZE as usize];
    desc2[0..4].copy_from_slice(&be(0xC03B_3998));
    desc2[4..8].copy_from_slice(&be(1)); // descriptor
    desc2[8..12].copy_from_slice(&be(101)); // sequence
    desc2[12..16].copy_from_slice(&be(docs_block)); // tag blocknr
    desc2[16..18].copy_from_slice(&0u16.to_be_bytes()); // tag checksum
    desc2[18..20].copy_from_slice(&10u16.to_be_bytes()); // SAME_UUID | LAST_TAG
    b.write_block(desc_block2, &desc2);

    let dir_block_j = journal_start + 5;
    b.write_block(dir_block_j, &ext4_directory(&docs_old_entries));

    let commit_block2 = journal_start + 6;
    let mut commit2 = vec![0u8; EXT4_BLOCK_SIZE as usize];
    commit2[0..4].copy_from_slice(&be(0xC03B_3998));
    commit2[4..8].copy_from_slice(&be(2)); // commit
    commit2[8..12].copy_from_slice(&be(101));
    b.write_block(commit_block2, &commit2);

    let files = vec![FixtureFile {
        path: "/docs/secret3.txt".to_string(),
        sha256: sha256_hex(&content),
        data: content,
        deleted: true,
        chain_retained: true,
        first_cluster: content_block,
    }];
    Ext4Fixture {
        bytes: b.bytes,
        files,
        deleted_name: "secret3.txt".to_string(),
        live_name: String::new(),
    }
}

/// Build a deterministic ext4 image exercising inline data both inside the
/// 60-byte inode body and the inode-body `system.data` xattr tail. It
/// contains:
///
/// - `/live.txt` — live extent-mapped file (control)
/// - `/inline.txt` — deleted, 120 bytes: 60 in `i_block` + 60 in the xattr
/// - `/short-inline.txt` — deleted, 29 bytes stored wholly in `i_block`
pub fn ext4_inline_image() -> Ext4Fixture {
    let mut b = Ext4Builder::new();
    // Mark the filesystem INCOMPAT_INLINE_DATA (0x8000) like mkfs.ext4.
    let incompat_at = EXT4_BLOCK_SIZE as usize + 96;
    let existing = u32::from_le_bytes(b.bytes[incompat_at..incompat_at + 4].try_into().unwrap());
    b.bytes[incompat_at..incompat_at + 4].copy_from_slice(&(existing | 0x8000u32).to_le_bytes());

    let root_block = b.alloc_block();
    let live_block = b.alloc_block();
    let live = b"live extent file beside inline data\n".to_vec();
    let inline_payload = pattern(120, 211);
    let short_payload = b"short inline under 60 bytes\n".to_vec();

    b.write_block(
        root_block,
        &ext4_directory(&[
            (".", 2, 2),
            ("..", 2, 2),
            ("live.txt", 12, 1),
            ("inline.txt", 11, 1),
            ("short-inline.txt", 13, 1),
        ]),
    );
    b.write_block(live_block, &live);

    b.set_inode(
        2,
        Ext4Inode {
            mode: 0o040755,
            size: EXT4_BLOCK_SIZE as u64,
            links: 2,
            sectors: 2,
            generation: 1,
            flags: 0x0008_0000,
            i_block: ext4_extent_tree(&[(0, 1, root_block as u64)]),
            dtime: 0,
        },
        true,
    );
    b.set_inode(
        12,
        Ext4Inode {
            mode: 0o100644,
            size: live.len() as u64,
            links: 1,
            sectors: 2,
            generation: 1,
            flags: 0x0008_0000,
            i_block: ext4_extent_tree(&[(0, 1, live_block as u64)]),
            dtime: 0,
        },
        true,
    );
    let mut inline_iblock = [0u8; 60];
    inline_iblock.copy_from_slice(&inline_payload[..60]);
    b.set_inode(
        11,
        Ext4Inode {
            mode: 0o100644,
            size: inline_payload.len() as u64,
            links: 1,
            sectors: 0,
            generation: 1,
            flags: 0x1000_0000, // EXT4_INLINE_DATA_FL, no extents flag
            i_block: inline_iblock,
            dtime: EXT4_TIMESTAMP,
        },
        false,
    );
    let mut short_iblock = [0u8; 60];
    short_iblock[..short_payload.len()].copy_from_slice(&short_payload);
    b.set_inode(
        13,
        Ext4Inode {
            mode: 0o100644,
            size: short_payload.len() as u64,
            links: 1,
            sectors: 0,
            generation: 1,
            flags: 0x1000_0000,
            i_block: short_iblock,
            dtime: EXT4_TIMESTAMP,
        },
        false,
    );

    b.flush_metadata();

    // Inode 11: extra_isize=32 puts the inode-body xattr header at byte 160.
    // Header (4 bytes) at 160, system.data entry (20 bytes) at 164, and the
    // 60-byte tail value at the very end of the 256-byte inode (abs 196).
    let inode_off =
        EXT4_INODE_TABLE as usize * EXT4_BLOCK_SIZE as usize + (11 - 1) * EXT4_INODE_SIZE as usize;
    let header = inode_off + 128 + 32;
    let entry = header + 4;
    let tail = &inline_payload[60..];
    let value_abs = inode_off + EXT4_INODE_SIZE as usize - tail.len();
    let value_offs = (value_abs - entry) as u16;
    b.bytes[header..header + 4].copy_from_slice(&0xEA02_0000u32.to_le_bytes());
    b.bytes[entry] = 4; // e_name_len
    b.bytes[entry + 1] = 7; // EXT4_XATTR_INDEX_SYSTEM
    b.bytes[entry + 2..entry + 4].copy_from_slice(&value_offs.to_le_bytes());
    b.bytes[entry + 4..entry + 8].copy_from_slice(&0u32.to_le_bytes()); // e_value_inum
    b.bytes[entry + 8..entry + 12].copy_from_slice(&(tail.len() as u32).to_le_bytes());
    b.bytes[entry + 12..entry + 16].copy_from_slice(&0u32.to_le_bytes()); // e_hash
    b.bytes[entry + 16..entry + 20].copy_from_slice(b"data");
    b.bytes[value_abs..value_abs + tail.len()].copy_from_slice(tail);

    let files = vec![
        FixtureFile {
            path: "/live.txt".to_string(),
            sha256: sha256_hex(&live),
            data: live,
            deleted: false,
            chain_retained: true,
            first_cluster: live_block,
        },
        FixtureFile {
            path: "/inline.txt".to_string(),
            sha256: sha256_hex(&inline_payload),
            data: inline_payload,
            deleted: true,
            chain_retained: true,
            first_cluster: 0,
        },
        FixtureFile {
            path: "/short-inline.txt".to_string(),
            sha256: sha256_hex(&short_payload),
            data: short_payload,
            deleted: true,
            chain_retained: true,
            first_cluster: 0,
        },
    ];
    Ext4Fixture {
        bytes: b.bytes,
        files,
        deleted_name: "inline.txt".to_string(),
        live_name: "live.txt".to_string(),
    }
}

// ---------------------------------------------------------------------------
// ext2 / ext3 fixtures
// ---------------------------------------------------------------------------

pub const EXT_LEGACY_BLOCK_SIZE: u32 = 1024;
pub const EXT_LEGACY_TOTAL_BLOCKS: u32 = 256;
pub const EXT_LEGACY_INODE_COUNT: u32 = 64;
pub const EXT_LEGACY_INODE_SIZE: u32 = 128;
pub const EXT_LEGACY_GROUP_FIRST_BLOCK: u32 = 1;
pub const EXT_LEGACY_BLOCK_BITMAP: u32 = 3;
pub const EXT_LEGACY_INODE_BITMAP: u32 = 4;
pub const EXT_LEGACY_INODE_TABLE: u32 = 5;
pub const EXT_LEGACY_INODE_TABLE_BLOCKS: u32 =
    (EXT_LEGACY_INODE_COUNT * EXT_LEGACY_INODE_SIZE) / EXT_LEGACY_BLOCK_SIZE;
pub const EXT_LEGACY_FIRST_DATA_BLOCK: u32 = EXT_LEGACY_INODE_TABLE + EXT_LEGACY_INODE_TABLE_BLOCKS;

#[derive(Debug, Clone)]
pub struct ExtLegacyFixture {
    pub bytes: Vec<u8>,
    pub files: Vec<FixtureFile>,
    pub deleted_name: String,
    pub live_name: String,
}

impl ExtLegacyFixture {
    pub fn image(&self) -> &[u8] {
        &self.bytes
    }

    pub fn file(&self, path: &str) -> Option<&FixtureFile> {
        self.files.iter().find(|f| f.path == path)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LegacyExtKind {
    Ext2,
    Ext3,
}

impl LegacyExtKind {
    fn feature_compat(self) -> u32 {
        match self {
            Self::Ext2 => 0,
            Self::Ext3 => 0x0004, // EXT3_FEATURE_COMPAT_HAS_JOURNAL
        }
    }

    fn volume_name(self) -> &'static [u8] {
        match self {
            Self::Ext2 => b"RELIFTEXT2",
            Self::Ext3 => b"RELIFTEXT3",
        }
    }
}

#[derive(Debug, Clone)]
struct ExtLegacyInode {
    mode: u16,
    size: u64,
    links: u16,
    sectors: u32,
    generation: u32,
    flags: u32,
    i_block: [u8; 60],
    dtime: u32,
}

struct ExtLegacyBuilder {
    bytes: Vec<u8>,
    next_block: u32,
    block_used: Vec<bool>,
    inode_used: Vec<bool>,
    inodes: Vec<Option<ExtLegacyInode>>,
}

impl ExtLegacyBuilder {
    fn new(kind: LegacyExtKind) -> Self {
        let total = EXT_LEGACY_TOTAL_BLOCKS as usize * EXT_LEGACY_BLOCK_SIZE as usize;
        let mut bytes = vec![0u8; total];
        write_ext_legacy_superblock(&mut bytes, kind);
        write_ext_legacy_group_descriptor(&mut bytes);
        let mut builder = Self {
            bytes,
            next_block: EXT_LEGACY_FIRST_DATA_BLOCK,
            block_used: vec![false; EXT_LEGACY_TOTAL_BLOCKS as usize],
            inode_used: vec![false; EXT_LEGACY_INODE_COUNT as usize],
            inodes: vec![None; EXT_LEGACY_INODE_COUNT as usize],
        };
        for block in 0..EXT_LEGACY_FIRST_DATA_BLOCK {
            builder.block_used[block as usize] = true;
        }
        assert_eq!(
            EXT_LEGACY_INODE_TABLE + EXT_LEGACY_INODE_TABLE_BLOCKS,
            EXT_LEGACY_FIRST_DATA_BLOCK
        );
        builder
    }

    fn alloc_block(&mut self) -> u32 {
        let block = self.next_block;
        self.next_block += 1;
        if block >= EXT_LEGACY_TOTAL_BLOCKS {
            panic!("ext2/3 fixture exhausted its block heap");
        }
        self.block_used[block as usize] = true;
        block
    }

    fn free_block(&mut self, block: u32) {
        self.block_used[block as usize] = false;
    }

    fn write_block(&mut self, block: u32, data: &[u8]) {
        let off = block as usize * EXT_LEGACY_BLOCK_SIZE as usize;
        let n = data.len().min(EXT_LEGACY_BLOCK_SIZE as usize);
        self.bytes[off..off + n].copy_from_slice(&data[..n]);
    }

    fn set_inode(&mut self, number: u32, inode: ExtLegacyInode, allocated: bool) {
        self.inodes[(number - 1) as usize] = Some(inode);
        if allocated {
            self.inode_used[(number - 1) as usize] = true;
        }
    }

    fn flush_metadata(&mut self) {
        for (number, inode) in self.inodes.iter().enumerate() {
            let Some(inode) = inode else { continue };
            let off = EXT_LEGACY_INODE_TABLE as usize * EXT_LEGACY_BLOCK_SIZE as usize
                + number * EXT_LEGACY_INODE_SIZE as usize;
            write_ext_legacy_inode(
                &mut self.bytes[off..off + EXT_LEGACY_INODE_SIZE as usize],
                inode,
            );
        }
        let bitmap_off = EXT_LEGACY_BLOCK_BITMAP as usize * EXT_LEGACY_BLOCK_SIZE as usize;
        for (block, used) in self.block_used.iter().enumerate() {
            if *used && block >= EXT_LEGACY_GROUP_FIRST_BLOCK as usize {
                let group_block = block - EXT_LEGACY_GROUP_FIRST_BLOCK as usize;
                self.bytes[bitmap_off + group_block / 8] |= 1 << (group_block % 8);
            }
        }
        let bitmap_off = EXT_LEGACY_INODE_BITMAP as usize * EXT_LEGACY_BLOCK_SIZE as usize;
        for (inode, used) in self.inode_used.iter().enumerate() {
            if *used {
                self.bytes[bitmap_off + inode / 8] |= 1 << (inode % 8);
            }
        }
    }
}

fn write_ext_legacy_superblock(bytes: &mut [u8], kind: LegacyExtKind) {
    let base = EXT_LEGACY_BLOCK_SIZE as usize;
    let sb = &mut bytes[base..base + EXT_LEGACY_BLOCK_SIZE as usize];
    sb[0..4].copy_from_slice(&EXT_LEGACY_INODE_COUNT.to_le_bytes());
    sb[4..8].copy_from_slice(&EXT_LEGACY_TOTAL_BLOCKS.to_le_bytes());
    sb[8..12].copy_from_slice(&16u32.to_le_bytes()); // free blocks
    sb[12..16].copy_from_slice(&52u32.to_le_bytes()); // free inodes
    sb[20..24].copy_from_slice(&EXT_LEGACY_GROUP_FIRST_BLOCK.to_le_bytes());
    sb[24..28].copy_from_slice(&0u32.to_le_bytes()); // 1024-byte blocks
    sb[28..32].copy_from_slice(&0u32.to_le_bytes());
    sb[32..36].copy_from_slice(&8192u32.to_le_bytes()); // blocks per group
    sb[36..40].copy_from_slice(&8192u32.to_le_bytes());
    sb[40..44].copy_from_slice(&EXT_LEGACY_INODE_COUNT.to_le_bytes());
    sb[44..48].copy_from_slice(&EXT4_TIMESTAMP.to_le_bytes());
    sb[48..52].copy_from_slice(&EXT4_TIMESTAMP.to_le_bytes());
    sb[52..54].copy_from_slice(&1u16.to_le_bytes());
    sb[54..56].copy_from_slice(&0xFFFFu16.to_le_bytes());
    sb[56..58].copy_from_slice(&0xEF53u16.to_le_bytes());
    sb[58..60].copy_from_slice(&1u16.to_le_bytes());
    sb[60..62].copy_from_slice(&1u16.to_le_bytes());
    sb[76..80].copy_from_slice(&1u32.to_le_bytes()); // dynamic revision
    sb[84..88].copy_from_slice(&11u32.to_le_bytes()); // first non-reserved inode
    sb[88..90].copy_from_slice(&(EXT_LEGACY_INODE_SIZE as u16).to_le_bytes());
    sb[92..96].copy_from_slice(&kind.feature_compat().to_le_bytes());
    sb[96..100].copy_from_slice(&0x0002u32.to_le_bytes()); // INCOMPAT_FILETYPE
    sb[100..104].copy_from_slice(&0u32.to_le_bytes());
    sb[104..120].copy_from_slice(&[0x52; 16]);
    sb[120..120 + kind.volume_name().len()].copy_from_slice(kind.volume_name());
    sb[254..256].copy_from_slice(&0u16.to_le_bytes());
}

fn write_ext_legacy_group_descriptor(bytes: &mut [u8]) {
    let base = 2 * EXT_LEGACY_BLOCK_SIZE as usize;
    let desc = &mut bytes[base..base + 32];
    desc[0..4].copy_from_slice(&EXT_LEGACY_BLOCK_BITMAP.to_le_bytes());
    desc[4..8].copy_from_slice(&EXT_LEGACY_INODE_BITMAP.to_le_bytes());
    desc[8..12].copy_from_slice(&EXT_LEGACY_INODE_TABLE.to_le_bytes());
    desc[12..14].copy_from_slice(&16u16.to_le_bytes()); // free blocks
    desc[14..16].copy_from_slice(&52u16.to_le_bytes()); // free inodes
    desc[16..18].copy_from_slice(&2u16.to_le_bytes()); // used dirs
}

fn write_ext_legacy_inode(raw: &mut [u8], inode: &ExtLegacyInode) {
    raw.fill(0);
    raw[0..2].copy_from_slice(&inode.mode.to_le_bytes());
    raw[4..8].copy_from_slice(&(inode.size as u32).to_le_bytes());
    for at in [8usize, 12, 16] {
        raw[at..at + 4].copy_from_slice(&EXT4_TIMESTAMP.to_le_bytes());
    }
    raw[20..24].copy_from_slice(&inode.dtime.to_le_bytes());
    raw[26..28].copy_from_slice(&inode.links.to_le_bytes());
    raw[28..32].copy_from_slice(&inode.sectors.to_le_bytes());
    raw[32..36].copy_from_slice(&inode.flags.to_le_bytes());
    raw[40..100].copy_from_slice(&inode.i_block);
    raw[100..104].copy_from_slice(&inode.generation.to_le_bytes());
    raw[108..112].copy_from_slice(&((inode.size >> 32) as u32).to_le_bytes());
}

/// Build a deterministic ext2 image with 128-byte inodes and 32-byte group
/// descriptors. It contains:
///
/// - `/hello.txt` — live
/// - `/docs/report.txt` — live in a subdirectory
/// - `/deleted.txt` — deleted, direct block pointer
/// - `/holiday photo 2024.jpg` — deleted, two direct blocks
/// - `/docs/deleted_notes.txt` — deleted, stale directory entry
/// - `/indirect.bin` — deleted, 12 direct blocks + a single-indirect block
/// - `inode_18` — deleted orphan without any directory entry
pub fn ext2_image() -> ExtLegacyFixture {
    ext_legacy_image(LegacyExtKind::Ext2)
}

/// Build the ext3 counterpart of [`ext2_image`], adding the `HAS_JOURNAL`
/// compat feature while keeping classic direct/indirect mapping.
pub fn ext3_image() -> ExtLegacyFixture {
    ext_legacy_image(LegacyExtKind::Ext3)
}

fn ext_legacy_image(kind: LegacyExtKind) -> ExtLegacyFixture {
    let mut b = ExtLegacyBuilder::new(kind);
    let mut files = Vec::new();

    let root_block = b.alloc_block();
    let docs_block = b.alloc_block();
    let hello_block = b.alloc_block();
    let report_block = b.alloc_block();
    let deleted_block = b.alloc_block();
    let photo_block_a = b.alloc_block();
    let photo_block_b = b.alloc_block();
    let mut indirect_data_blocks = Vec::new();
    for _ in 0..12 {
        indirect_data_blocks.push(b.alloc_block());
    }
    let single_indirect = b.alloc_block();
    let indirect_tail = b.alloc_block();
    let notes_block = b.alloc_block();
    let orphan_block = b.alloc_block();

    let hello = b"hello from the ext2/3 fixture\n".to_vec();
    let deleted = b"deleted ext2/3 content survives in the block\n".to_vec();
    let photo = pattern(2048, 113);
    let report = b"ext2/3 quarterly report: 42\n".to_vec();
    let notes = b"deleted notes inside docs on ext2/3\n".to_vec();
    let indirect = pattern(13 * EXT_LEGACY_BLOCK_SIZE as usize, 133);
    let orphan = pattern(300, 139);

    b.write_block(hello_block, &hello);
    b.write_block(deleted_block, &deleted);
    b.write_block(photo_block_a, &photo[..1024]);
    b.write_block(photo_block_b, &photo[1024..]);
    b.write_block(report_block, &report);
    b.write_block(notes_block, &notes);
    for (index, block) in indirect_data_blocks.iter().enumerate() {
        b.write_block(*block, &indirect[index * 1024..(index + 1) * 1024]);
    }
    let mut indirect_table = vec![0u8; EXT_LEGACY_BLOCK_SIZE as usize];
    indirect_table[0..4].copy_from_slice(&indirect_tail.to_le_bytes());
    b.write_block(single_indirect, &indirect_table);
    b.write_block(indirect_tail, &indirect[12 * 1024..]);
    b.write_block(orphan_block, &orphan);

    let root_entries = [
        (".", 2u32, 2u8),
        ("..", 2, 2),
        ("hello.txt", 11, 1),
        ("docs", 12, 2),
        ("deleted.txt", 13, 1),
        ("holiday photo 2024.jpg", 14, 1),
        ("indirect.bin", 17, 1),
    ];
    let docs_entries = [
        (".", 12u32, 2u8),
        ("..", 2, 2),
        ("report.txt", 15, 1),
        ("deleted_notes.txt", 16, 1),
    ];
    b.write_block(root_block, &ext4_directory(&root_entries));
    b.write_block(docs_block, &ext4_directory(&docs_entries));

    let dir = |size: u64, block: u32| ExtLegacyInode {
        mode: 0o040755,
        size,
        links: 2,
        sectors: 2,
        generation: 1,
        flags: 0,
        i_block: ext4_direct_block(&[block], 0),
        dtime: 0,
    };
    let file = |mode: u16, size: u64, sectors: u32, i_block: [u8; 60]| ExtLegacyInode {
        mode,
        size,
        links: 1,
        sectors,
        generation: 1,
        flags: 0,
        i_block,
        dtime: 0,
    };

    b.set_inode(2, dir(EXT_LEGACY_BLOCK_SIZE as u64, root_block), true);
    b.set_inode(
        11,
        file(
            0o100644,
            hello.len() as u64,
            2,
            ext4_direct_block(&[hello_block], 0),
        ),
        true,
    );
    b.set_inode(12, dir(EXT_LEGACY_BLOCK_SIZE as u64, docs_block), true);
    let mut deleted_inode = file(
        0o100644,
        deleted.len() as u64,
        2,
        ext4_direct_block(&[deleted_block], 0),
    );
    deleted_inode.dtime = EXT4_TIMESTAMP;
    b.set_inode(13, deleted_inode, false);
    let mut photo_inode = file(
        0o100644,
        photo.len() as u64,
        4,
        ext4_direct_block(&[photo_block_a, photo_block_b], 0),
    );
    photo_inode.dtime = EXT4_TIMESTAMP;
    b.set_inode(14, photo_inode, false);
    b.set_inode(
        15,
        file(
            0o100644,
            report.len() as u64,
            2,
            ext4_direct_block(&[report_block], 0),
        ),
        true,
    );
    let mut notes_inode = file(
        0o100644,
        notes.len() as u64,
        2,
        ext4_direct_block(&[notes_block], 0),
    );
    notes_inode.dtime = EXT4_TIMESTAMP;
    b.set_inode(16, notes_inode, false);
    let mut indirect_inode = file(
        0o100644,
        indirect.len() as u64,
        (13 * 2) as u32,
        ext4_direct_block(&indirect_data_blocks, single_indirect),
    );
    indirect_inode.dtime = EXT4_TIMESTAMP;
    b.set_inode(17, indirect_inode, false);
    let mut orphan_inode = file(
        0o100644,
        orphan.len() as u64,
        2,
        ext4_direct_block(&[orphan_block], 0),
    );
    orphan_inode.dtime = EXT4_TIMESTAMP;
    b.set_inode(18, orphan_inode, false);

    // Model real deletion: inode bits are clear and data blocks are free.
    for block in [
        deleted_block,
        photo_block_a,
        photo_block_b,
        single_indirect,
        indirect_tail,
        notes_block,
        orphan_block,
    ] {
        b.free_block(block);
    }
    for block in &indirect_data_blocks {
        b.free_block(*block);
    }

    b.flush_metadata();

    let mut push = |path: &str, data: Vec<u8>, deleted: bool, first_block: u32| {
        files.push(FixtureFile {
            path: path.to_string(),
            sha256: sha256_hex(&data),
            data,
            deleted,
            chain_retained: true,
            first_cluster: first_block,
        });
    };
    push("/hello.txt", hello, false, hello_block);
    push("/docs/report.txt", report, false, report_block);
    push("/deleted.txt", deleted, true, deleted_block);
    push("/holiday photo 2024.jpg", photo, true, photo_block_a);
    push("/docs/deleted_notes.txt", notes, true, notes_block);
    push("/indirect.bin", indirect, true, indirect_data_blocks[0]);
    push("/inode_18", orphan, true, orphan_block);

    ExtLegacyFixture {
        bytes: b.bytes,
        files,
        deleted_name: "deleted.txt".to_string(),
        live_name: "report.txt".to_string(),
    }
}

// ---------------------------------------------------------------------------
// XFS probe fixture
// ---------------------------------------------------------------------------

/// XFS probe fixture: sector 0 carries the XFS magic "XFSB". Both the
/// top-level probe (offset 0) and xfs::scan (offset 0) check the same
/// location. Metadata recovery is experimental and not covered here.
#[derive(Debug, Clone)]
pub struct XfsFixture {
    pub bytes: Vec<u8>,
}

impl XfsFixture {
    pub fn image(&self) -> &[u8] {
        &self.bytes
    }
}

/// Build a minimal XFS probe image (1 MiB).
pub fn xfs_image() -> XfsFixture {
    let mut bytes = vec![0u8; 1024 * 1024];
    bytes[0..4].copy_from_slice(b"XFSB"); // magic at offset 0
    XfsFixture { bytes }
}

// ---------------------------------------------------------------------------
// Btrfs probe fixture
// ---------------------------------------------------------------------------

/// Btrfs probe fixture: magic "_BHRfS_M" at two offsets because the top-level
/// probe checks `buf[0x10040]` while `btrfs::scan` checks `buf[256..264]` of the
/// `0x10000` read (absolute `0x10100`).
#[derive(Debug, Clone)]
pub struct BtrfsFixture {
    pub bytes: Vec<u8>,
}

impl BtrfsFixture {
    pub fn image(&self) -> &[u8] {
        &self.bytes
    }
}

/// Build a minimal Btrfs probe image (0x11000 bytes = 69632).
pub fn btrfs_image() -> BtrfsFixture {
    let mut bytes = vec![0u8; 0x11000];
    // Top-level probe: buf[0x10040..0x10048] => absolute 0x10040.
    bytes[0x10040..0x10048].copy_from_slice(b"_BHRfS_M");
    // btrfs::scan: buf[256..264] of the 0x10000 read => absolute 0x10100.
    bytes[0x10100..0x10108].copy_from_slice(b"_BHRfS_M");
    BtrfsFixture { bytes }
}

// ---------------------------------------------------------------------------
// HFS+ probe fixture
// ---------------------------------------------------------------------------

/// HFS+ probe fixture: magic 0x482B ("H+") at two offsets because the
/// top-level probe checks `u16` at `buf[1026]` while `hfs::scan` checks
/// `buf[0..2]` of the 1024-byte read (absolute 1024).
#[derive(Debug, Clone)]
pub struct HfsPlusFixture {
    pub bytes: Vec<u8>,
}

impl HfsPlusFixture {
    pub fn image(&self) -> &[u8] {
        &self.bytes
    }
}

/// Build a minimal HFS+ probe image (2048 bytes).
pub fn hfsplus_image() -> HfsPlusFixture {
    let mut bytes = vec![0u8; 2048];
    let off = 1024usize;
    // HFS+ volume header is at block 2 (offset 1024 for 512-byte sectors).
    // The 'H+'/0x482B signature is at offset 0 within that header.
    bytes[off..off + 2].copy_from_slice(&0x482Bu16.to_be_bytes());
    // Five BTreeRef structs at offsets 112, 160, 208, 256, 304 within header.
    for btree_off in [112usize, 160, 208, 256, 304] {
        let abs = off + btree_off;
        bytes[abs + 14..abs + 16].copy_from_slice(&4096u16.to_be_bytes()); // node_size
        bytes[abs + 18..abs + 22].copy_from_slice(&1u32.to_be_bytes()); // total_nodes
        bytes[abs + 36] = 0; // btree_type
        bytes[abs + 37] = 0; // key_compare_type
    }
    HfsPlusFixture { bytes }
}

/// Full HFS+ image with a catalog leaf node containing live and deleted file
/// records, plus an orphaned (slack) deleted file record. Used for testing
/// catalog-slack recovery.
///
/// Layout (block_size = 4096):
///   offset 0..1024    : boot block (zeros)
///   offset 1024..1536 : HFS+ volume header
///   offset 4096..8192 : catalog leaf node (node 1)
///   offset 8192..12288: data block for "deleted_file.txt"
///   offset 12288..16384: data block for "slack_file.txt"
#[derive(Debug, Clone)]
pub struct HfsPlusFullFixture {
    pub bytes: Vec<u8>,
    pub files: Vec<FixtureFile>,
}

impl HfsPlusFullFixture {
    pub fn image(&self) -> &[u8] {
        &self.bytes
    }

    pub fn file(&self, path: &str) -> Option<&FixtureFile> {
        self.files.iter().find(|f| f.path == path)
    }
}

/// Build an HFS+ image with deleted files in both linked and slack catalog records.
pub fn hfsplus_full_image() -> HfsPlusFullFixture {
    const BLOCK_SIZE: u64 = 4096;
    const VOLUME_HEADER_OFF: u64 = 1024;
    const CATALOG_NODE_NUM: u64 = 1;
    const CATALOG_NODE_OFF: u64 = CATALOG_NODE_NUM * BLOCK_SIZE; // 4096
    const DATA_BLOCK_1_NUM: u64 = 2; // offset 8192
    const DATA_BLOCK_2_NUM: u64 = 3; // offset 12288

    let data1 = b"Hello from the deleted HFS+ file!\n";
    let data2 = b"Recovered from catalog slack space!\n";

    let sha1 = sha256_hex(data1);
    let sha2 = sha256_hex(data2);

    let files = vec![
        FixtureFile {
            path: "/MyFolder/deleted_file.txt".to_string(),
            data: data1.to_vec(),
            sha256: sha1.clone(),
            deleted: true,
            chain_retained: true,
            first_cluster: 0,
        },
        FixtureFile {
            path: "/MyFolder/slack_file.txt".to_string(),
            data: data2.to_vec(),
            sha256: sha2.clone(),
            deleted: true,
            chain_retained: true,
            first_cluster: 0,
        },
    ];

    let mut bytes = vec![0u8; 16384];

    // ---- Volume header at offset 1024 ----
    let vo = VOLUME_HEADER_OFF as usize;
    bytes[vo..vo + 2].copy_from_slice(&0x482Bu16.to_be_bytes()); // signature 'H+'
    bytes[vo + 40..vo + 44].copy_from_slice(&(BLOCK_SIZE as u32).to_be_bytes()); // block_size
    bytes[vo + 44..vo + 48].copy_from_slice(&((16384u64 / BLOCK_SIZE) as u32).to_be_bytes()); // total_blocks

    // catalog_file BTreeRef at offset 208 within header
    let cbo = vo + 208;
    bytes[cbo..cbo + 2].copy_from_slice(&0u16.to_be_bytes()); // tree_depth
    bytes[cbo + 2..cbo + 6].copy_from_slice(&(CATALOG_NODE_NUM as u32).to_be_bytes()); // root_node
    bytes[cbo + 14..cbo + 16].copy_from_slice(&(BLOCK_SIZE as u16).to_be_bytes()); // node_size
    bytes[cbo + 18..cbo + 22].copy_from_slice(&1u32.to_be_bytes()); // total_nodes
    bytes[cbo + 36] = 0; // btree_type
    bytes[cbo + 37] = 0; // key_compare_type

    // ---- Catalog leaf node at offset 4096 ----
    let no = CATALOG_NODE_OFF as usize;
    let node_size = BLOCK_SIZE as usize;
    // Node descriptor (14 bytes)
    bytes[no + 8] = 0xFF; // node_type = leaf
    bytes[no + 9] = 0; // height

    // Record data area starts at no + 14
    let data_start = no + 14;
    let mut data_pos = data_start;

    // Track each record's offset within node.data for the offset array.
    let mut record_offsets: Vec<usize> = Vec::new();

    // Write a catalog record at data_pos, returning its offset within node.data.
    #[allow(clippy::too_many_arguments)]
    fn write_catalog_record(
        buf: &mut [u8],
        pos: &mut usize,
        record_offsets: &mut Vec<usize>,
        node_data_start: usize,
        parent_cnid: u32,
        name: &str,
        record_type: u16,
        body: &[u8],
    ) {
        let record_start = *pos;
        // Write a placeholder for the total length (filled in at the end).
        buf[*pos..*pos + 2].copy_from_slice(&0u16.to_be_bytes());
        *pos += 2;
        // Record type comes before the key.
        buf[*pos..*pos + 2].copy_from_slice(&record_type.to_be_bytes());
        *pos += 2;
        // key length = 2 (key_len itself) + 4 (parent) + 2 (name_len) + name bytes
        let name_bytes: Vec<u16> = name.encode_utf16().collect();
        let key_len = 2 + 4 + 2 + name_bytes.len() * 2;
        buf[*pos..*pos + 2].copy_from_slice(&(key_len as u16).to_be_bytes());
        *pos += 2;
        buf[*pos..*pos + 4].copy_from_slice(&parent_cnid.to_be_bytes());
        *pos += 4;
        buf[*pos..*pos + 2].copy_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        *pos += 2;
        for u in &name_bytes {
            buf[*pos..*pos + 2].copy_from_slice(&(*u).to_be_bytes());
            *pos += 2;
        }
        // body
        buf[*pos..*pos + body.len()].copy_from_slice(body);
        *pos += body.len();
        let total_len = *pos - record_start - 2; // length after the total_len field
                                                 // Fill in total length at the start.
        buf[record_start..record_start + 2].copy_from_slice(&(total_len as u16).to_be_bytes());
        record_offsets.push(record_start - node_data_start);
    }

    // ---- Record 1: Folder thread ----
    // key=(parent=1, name="MyFolder"), type=0x0001, body=[cnid=5]
    let mut folder_thread_body = [0u8; 4];
    folder_thread_body[0..4].copy_from_slice(&5u32.to_be_bytes());
    write_catalog_record(
        &mut bytes,
        &mut data_pos,
        &mut record_offsets,
        data_start,
        1,
        "MyFolder",
        0x0001,
        &folder_thread_body,
    );

    // ---- Record 2: Folder record ----
    // key=(parent=1, name="MyFolder"), type=0x0003, body=FolderRecord{cnid=5,...}
    let mut folder_body = vec![0u8; 142];
    folder_body[6..10].copy_from_slice(&5u32.to_be_bytes()); // cnid
    folder_body[18..22].copy_from_slice(&1704164646u32.to_be_bytes()); // content_mod_date
    folder_body[50..52].copy_from_slice(&0o40755u16.to_be_bytes()); // permissions.mode
    write_catalog_record(
        &mut bytes,
        &mut data_pos,
        &mut record_offsets,
        data_start,
        1,
        "MyFolder",
        0x0003,
        &folder_body,
    );

    // ---- Record 3: File thread ----
    // key=(parent=5, name="deleted_file.txt"), type=0x0002, body=[cnid=6]
    let mut file_thread_body = [0u8; 4];
    file_thread_body[0..4].copy_from_slice(&6u32.to_be_bytes());
    write_catalog_record(
        &mut bytes,
        &mut data_pos,
        &mut record_offsets,
        data_start,
        5,
        "deleted_file.txt",
        0x0002,
        &file_thread_body,
    );

    // ---- Record 4: File record (deleted, linked via offset array) ----
    // key=(parent=5, name="deleted_file.txt"), type=0x0004, body=FileRecord{cnid=6, deleted, extents}
    let mut file_body = vec![0u8; 310];
    // flags bit 0 = deleted (u16 BE at offset 0)
    file_body[0..2].copy_from_slice(&1u16.to_be_bytes());
    file_body[10..14].copy_from_slice(&6u32.to_be_bytes()); // cnid
    file_body[18..22].copy_from_slice(&1704164646u32.to_be_bytes()); // content_mod_date
                                                                     // data_fork at offset 150 within body
    file_body[150..158].copy_from_slice(&(data1.len() as u64).to_be_bytes()); // logical_size
    file_body[162..166].copy_from_slice(&1u32.to_be_bytes()); // total_blocks
    file_body[166..170].copy_from_slice(&(DATA_BLOCK_1_NUM as u32).to_be_bytes()); // extent start_block
    file_body[170..174].copy_from_slice(&1u32.to_be_bytes()); // extent block_count
    write_catalog_record(
        &mut bytes,
        &mut data_pos,
        &mut record_offsets,
        data_start,
        5,
        "deleted_file.txt",
        0x0004,
        &file_body,
    );

    let num_records = record_offsets.len() as u16;
    bytes[no + 10..no + 12].copy_from_slice(&num_records.to_be_bytes());

    // ---- Offset array at end of node data ----
    // Entries grow backward from node.data.len() (no + node_size).
    // Each entry is a u16 offset within node.data pointing to a record's
    // length prefix.
    let offset_array_end = no + node_size;
    for (i, &rec_off) in record_offsets.iter().enumerate() {
        let entry_off = offset_array_end - 2 - i * 2;
        bytes[entry_off..entry_off + 2].copy_from_slice(&(rec_off as u16).to_be_bytes());
    }

    // ---- Slack record: orphaned file record NOT in the offset array ----
    // Written after the offset array, in free space. The slack scanner will
    // find it because it's not referenced by any offset array entry.
    // Layout: [record_type u16][key][body], no total_len prefix.
    let mut slack_file_body = vec![0u8; 310];
    // flags bit 0 = deleted (u16 BE at offset 0)
    slack_file_body[0..2].copy_from_slice(&1u16.to_be_bytes());
    slack_file_body[10..14].copy_from_slice(&7u32.to_be_bytes()); // cnid
    slack_file_body[18..22].copy_from_slice(&1704164646u32.to_be_bytes()); // content_mod_date
    slack_file_body[150..158].copy_from_slice(&(data2.len() as u64).to_be_bytes()); // logical_size
    slack_file_body[162..166].copy_from_slice(&1u32.to_be_bytes()); // total_blocks
    slack_file_body[166..170].copy_from_slice(&(DATA_BLOCK_2_NUM as u32).to_be_bytes()); // extent start_block
    slack_file_body[170..174].copy_from_slice(&1u32.to_be_bytes()); // extent block_count
                                                                    // Write slack record at data_pos (after all linked records)
                                                                    // record_type = file (0x0004)
    bytes[data_pos..data_pos + 2].copy_from_slice(&0x0004u16.to_be_bytes());
    data_pos += 2;
    // key
    let name_bytes: Vec<u16> = "slack_file.txt".encode_utf16().collect();
    let key_len = 2 + 4 + 2 + name_bytes.len() * 2;
    bytes[data_pos..data_pos + 2].copy_from_slice(&(key_len as u16).to_be_bytes());
    data_pos += 2;
    bytes[data_pos..data_pos + 4].copy_from_slice(&5u32.to_be_bytes()); // parent_cnid
    data_pos += 4;
    bytes[data_pos..data_pos + 2].copy_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    data_pos += 2;
    for u in &name_bytes {
        bytes[data_pos..data_pos + 2].copy_from_slice(&(*u).to_be_bytes());
        data_pos += 2;
    }
    // body
    bytes[data_pos..data_pos + slack_file_body.len()].copy_from_slice(&slack_file_body);

    // ---- Data blocks ----
    let data1_off = (DATA_BLOCK_1_NUM * BLOCK_SIZE) as usize;
    bytes[data1_off..data1_off + data1.len()].copy_from_slice(data1);
    let data2_off = (DATA_BLOCK_2_NUM * BLOCK_SIZE) as usize;
    bytes[data2_off..data2_off + data2.len()].copy_from_slice(data2);

    HfsPlusFullFixture { bytes, files }
}

// ---------------------------------------------------------------------------
// APFS probe fixture
// ---------------------------------------------------------------------------

/// APFS probe fixture: "NXSB" container magic at offset 0 (the container
/// superblock is at offset 0 of the container), plus "APSB" volume magic
/// at `block_size * 2`.
#[derive(Debug, Clone)]
pub struct ApfsFixture {
    pub bytes: Vec<u8>,
}

impl ApfsFixture {
    pub fn image(&self) -> &[u8] {
        &self.bytes
    }
}

/// Build a minimal APFS probe image (container + volume superblocks).
pub fn apfs_image() -> ApfsFixture {
    let block_size: u32 = 4096;
    let mut bytes = vec![0u8; block_size as usize * 3];

    // Container superblock at offset 0. The 'NXSB' magic is at offset 0
    // within the superblock.
    bytes[0..4].copy_from_slice(b"NXSB");
    bytes[24..28].copy_from_slice(&block_size.to_le_bytes()); // block_size
    bytes[32..40].copy_from_slice(&(block_size as u64 * 3).to_le_bytes()); // total_blocks > 0

    // Volume superblock at block_size * 2 = 8192.
    let vol_off = block_size as usize * 2;
    bytes[vol_off..vol_off + 4].copy_from_slice(b"APSB"); // volume magic

    ApfsFixture { bytes }
}

/// Full APFS image with a deleted file in an old file-system tree node.
///
/// Layout (block_size = 4096):
///   offset 0..4095       : Container superblock (NXSB)
///   offset 4096..8191    : Unused (zeros)
///   offset 8192..12287   : Volume superblock (APSB)
///   offset 12288..16383  : Old leaf node with deleted inode + dir rec
///   offset 16384..20479  : Data block with file content
///
/// The leaf node contains:
///   - One directory record: parent=2 (root), ino=3, name="deleted_file.txt"
///   - One inode record: private_id=3, parent=2, nlink=0 (deleted),
///     extents pointing to the data block
///   - One extent record: oid=3, logical=0, phys=block 4
#[derive(Debug, Clone)]
pub struct ApfsFullFixture {
    pub bytes: Vec<u8>,
    pub files: Vec<FixtureFile>,
}

impl ApfsFullFixture {
    pub fn image(&self) -> &[u8] {
        &self.bytes
    }

    pub fn file(&self, path: &str) -> Option<&FixtureFile> {
        self.files.iter().find(|f| f.path == path)
    }
}

/// Fletcher-64 checksum over an APFS object (bytes 8.. compared against
/// bytes 0..7). Matches `crates/relift-core/src/fs/apfs.rs::fletcher64`.
fn apfs_fletcher64(b: &[u8]) -> u64 {
    let (mut s1, mut s2) = (0u64, 0u64);
    for w in b.get(8..).unwrap_or(&[]).chunks_exact(4) {
        s1 = (s1 + u32::from_le_bytes([w[0], w[1], w[2], w[3]]) as u64) % 0xFFFF_FFFF;
        s2 = (s2 + s1) % 0xFFFF_FFFF;
    }
    let c1 = 0xFFFF_FFFF - ((s1 + s2) % 0xFFFF_FFFF);
    let c2 = 0xFFFF_FFFF - ((s1 + c1) % 0xFFFF_FFFF);
    c2 << 32 | c1
}

/// Build a full APFS image with one deleted file in an old tree node.
pub fn apfs_full_image() -> ApfsFullFixture {
    const BLOCK_SIZE: u64 = 4096;
    const CONTAINER_OFF: u64 = 0;
    const VOLUME_OFF: u64 = BLOCK_SIZE * 2;      // block 2
    const LEAF_NODE_OFF: u64 = BLOCK_SIZE * 3;   // block 3
    const DATA_OFF: u64 = BLOCK_SIZE * 4;        // block 4

    let data1 = b"Deleted APFS file content!\n";
    let sha1 = sha256_hex(data1);

    let files = vec![FixtureFile {
        path: "/deleted_file.txt".to_string(),
        data: data1.to_vec(),
        sha256: sha1.clone(),
        deleted: true,
        chain_retained: true,
        first_cluster: 0,
    }];

    let total_blocks: u64 = 5;
    let mut bytes = vec![0u8; (total_blocks * BLOCK_SIZE) as usize];

    // ===== Container superblock (NXSB) at offset 0 =====
    let co = CONTAINER_OFF as usize;
    // Write all fields except the magic first
    bytes[co + 16..co + 24].copy_from_slice(&1u64.to_le_bytes());    // xid
    bytes[co + 36..co + 40].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes()); // block_size
    bytes[co + 40..co + 48].copy_from_slice(&total_blocks.to_le_bytes()); // total_blocks
    let uuid = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    bytes[co + 72..co + 88].copy_from_slice(&uuid);
    // Compute Fletcher-64 checksum over bytes 8..end of block (doesn't cover bytes 0-7)
    let c = apfs_fletcher64(&bytes[co + 8..co + BLOCK_SIZE as usize]);
    bytes[co..co + 8].copy_from_slice(&c.to_le_bytes());  // Write checksum at bytes 0-7
    bytes[co..co + 4].copy_from_slice(b"NXSB");  // Write magic LAST (overwrites first 4 bytes of checksum, but checksum covers bytes 8..)

    // ===== Volume superblock (APSB) at block 2 (offset 8192) =====
    let vo = VOLUME_OFF as usize;
    bytes[vo..vo + 4].copy_from_slice(b"APSB");                       // magic
    bytes[vo + 16..vo + 24].copy_from_slice(&1u64.to_le_bytes());    // xid
    bytes[vo + 240..vo + 256].copy_from_slice(&uuid);                // uuid
    bytes[vo + 56..vo + 64].copy_from_slice(&0u64.to_le_bytes());    // incompat (not case-insensitive)
    bytes[vo + 264..vo + 272].copy_from_slice(&0u64.to_le_bytes());  // encrypted = 0
    let vol_name = b"TestVol\0";
    bytes[vo + 704..vo + 704 + vol_name.len()].copy_from_slice(vol_name);
    bytes[vo + 964..vo + 966].copy_from_slice(&(1u16).to_le_bytes()); // role
    bytes[vo + 128..vo + 136].copy_from_slice(&(VOLUME_OFF / BLOCK_SIZE).to_le_bytes()); // omap_tree
    bytes[vo + 136..vo + 144].copy_from_slice(&(LEAF_NODE_OFF / BLOCK_SIZE).to_le_bytes()); // root_tree
    bytes[vo + 184..vo + 188].copy_from_slice(&(1u32).to_le_bytes()); // files
    bytes[vo + 192..vo + 196].copy_from_slice(&(1u32).to_le_bytes()); // dirs

    // ===== Old leaf node at block 3 (offset 12288) =====
    let lo = LEAF_NODE_OFF as usize;
    let mut leaf = vec![0u8; BLOCK_SIZE as usize];

    // Node header
    leaf[24..26].copy_from_slice(&(3u16).to_le_bytes()); // node_type = 3 (leaf)
    leaf[28..32].copy_from_slice(&(0x0Eu32).to_le_bytes()); // subtype = 0x0E (fs tree)
    leaf[32..34].copy_from_slice(&(2u16).to_le_bytes()); // flags = 2 (leaf flag)
    leaf[36..40].copy_from_slice(&(3u32).to_le_bytes()); // nkeys = 3
    leaf[40..42].copy_from_slice(&(0u16).to_le_bytes()); // toc_off = 0 (relative to byte 56)
    leaf[42..44].copy_from_slice(&(24u16).to_le_bytes()); // toc_len = 24 (3 entries)

    // keys_start = 56 + 0 + 24 = 80 (right after TOC)
    const KEYS_START: usize = 80;

    // Key 0: inode, oid=3 -> (3u64 << 60 | 3) as u64 LE
    let key0: u64 = (3u64 << 60) | 3;
    leaf[KEYS_START..KEYS_START + 8].copy_from_slice(&key0.to_le_bytes());

    // Key 1: dir rec, parent=2, name="deleted_file.txt"
    let key1_high: u64 = (9u64 << 60) | 2;
    leaf[KEYS_START + 8..KEYS_START + 16].copy_from_slice(&key1_high.to_le_bytes());
    leaf[KEYS_START + 16..KEYS_START + 18].copy_from_slice(&(16u16).to_le_bytes()); // name_len
    leaf[KEYS_START + 18..KEYS_START + 34].copy_from_slice(b"deleted_file.txt");

    // Key 2: extent record, oid=3, logical=0 (16 bytes: key + logical)
    let key2: u64 = (8u64 << 60) | 3;
    leaf[KEYS_START + 34..KEYS_START + 42].copy_from_slice(&key2.to_le_bytes());
    leaf[KEYS_START + 42..KEYS_START + 50].copy_from_slice(&(0u64).to_le_bytes()); // logical = 0

    // TOC entries at offset 56
    // Entry 0: k_off=0, k_len=8, v_off=0, v_len=124 (inode)
    leaf[56..58].copy_from_slice(&(0u16).to_le_bytes());
    leaf[58..60].copy_from_slice(&(8u16).to_le_bytes());
    leaf[60..62].copy_from_slice(&(0u16).to_le_bytes());
    leaf[62..64].copy_from_slice(&(124u16).to_le_bytes());
    // Entry 1: k_off=8, k_len=26, v_off=0, v_len=8 (dir rec)
    leaf[64..66].copy_from_slice(&(8u16).to_le_bytes());
    leaf[66..68].copy_from_slice(&(26u16).to_le_bytes());
    leaf[68..70].copy_from_slice(&(0u16).to_le_bytes());
    leaf[70..72].copy_from_slice(&(8u16).to_le_bytes());
    // Entry 2: k_off=34, k_len=16, v_off=0, v_len=16 (extent: key+logical)
    leaf[72..74].copy_from_slice(&(34u16).to_le_bytes());
    leaf[74..76].copy_from_slice(&(16u16).to_le_bytes());
    leaf[76..78].copy_from_slice(&(0u16).to_le_bytes());
    leaf[78..80].copy_from_slice(&(16u16).to_le_bytes());

    // Values stored at end of buffer going backwards:
    // Value 0 (inode, 124 bytes): buf[3972..4096]
    // Value 1 (dir rec, 8 bytes): buf[3964..3972]
    // Value 2 (extent, 16 bytes): buf[3948..3964]
    let ino_val_start = BLOCK_SIZE as usize - 124;
    // parent = 2 (u64 LE)
    leaf[ino_val_start..ino_val_start + 8].copy_from_slice(&(2u64).to_le_bytes());
    // private_id = 3 (u64 LE)
    leaf[ino_val_start + 8..ino_val_start + 16].copy_from_slice(&(3u64).to_le_bytes());
    // created/modified/changed/accessed = ns_ft(some_time)
    // ns_ft(ns) = ns / 100 + 116_444_736_000_000_000
    let ts = 1_704_067_200_000_000_000u64 / 100 + 116_444_736_000_000_000u64; // 2024-01-01
    leaf[ino_val_start + 16..ino_val_start + 24].copy_from_slice(&ts.to_le_bytes());
    leaf[ino_val_start + 24..ino_val_start + 32].copy_from_slice(&ts.to_le_bytes());
    leaf[ino_val_start + 32..ino_val_start + 40].copy_from_slice(&ts.to_le_bytes());
    leaf[ino_val_start + 40..ino_val_start + 48].copy_from_slice(&ts.to_le_bytes());
    // nlink = 0 (deleted)
    leaf[ino_val_start + 56..ino_val_start + 60].copy_from_slice(&(0u32).to_le_bytes());
    // flags = 0
    leaf[ino_val_start + 68..ino_val_start + 72].copy_from_slice(&(0u32).to_le_bytes());
    // uid = 0, gid = 0
    leaf[ino_val_start + 72..ino_val_start + 76].copy_from_slice(&(0u32).to_le_bytes());
    leaf[ino_val_start + 76..ino_val_start + 80].copy_from_slice(&(0u32).to_le_bytes());
    // mode = 0o100644 (regular file)
    leaf[ino_val_start + 80..ino_val_start + 82].copy_from_slice(&(0o100644u16).to_le_bytes());
    // Extended fields at offset 92
    // t=4, sz=16, name="deleted_file.txt"
    leaf[ino_val_start + 92..ino_val_start + 94].copy_from_slice(&(4u16).to_le_bytes());
    leaf[ino_val_start + 94..ino_val_start + 96].copy_from_slice(&(16u16).to_le_bytes());
    leaf[ino_val_start + 96..ino_val_start + 112].copy_from_slice(b"deleted_file.txt");
    // t=8, sz=8, size=data_len
    leaf[ino_val_start + 112..ino_val_start + 114].copy_from_slice(&(8u16).to_le_bytes());
    leaf[ino_val_start + 114..ino_val_start + 116].copy_from_slice(&(8u16).to_le_bytes());
    leaf[ino_val_start + 116..ino_val_start + 124]
        .copy_from_slice(&(data1.len() as u64).to_le_bytes());

    // Value 1 (dir rec): ino=3 at buf[3964..3972]
    let dir_val_start = BLOCK_SIZE as usize - 124 - 8;
    leaf[dir_val_start..dir_val_start + 8].copy_from_slice(&(3u64).to_le_bytes());

    // Value 2 (extent): length=1 block, phys=4 (block 4) at buf[3948..3964]
    let extent_val_start = BLOCK_SIZE as usize - 124 - 8 - 16;
    leaf[extent_val_start..extent_val_start + 8]
        .copy_from_slice(&(1u64).to_le_bytes()); // length = 1 block
    leaf[extent_val_start + 8..extent_val_start + 16]
        .copy_from_slice(&(4u64).to_le_bytes()); // physical block = 4

    // Fletcher-64 checksum over bytes 8.. of the leaf node
    let leaf_c = apfs_fletcher64(&leaf[8..]);
    leaf[0..8].copy_from_slice(&leaf_c.to_le_bytes());

    // Copy leaf node into main buffer
    bytes[lo..lo + BLOCK_SIZE as usize].copy_from_slice(&leaf);

    // ===== Data block at block 4 (offset 16384) =====
    let do_ = DATA_OFF as usize;
    bytes[do_..do_ + data1.len()].copy_from_slice(data1);

    ApfsFullFixture { bytes, files }
}

// ---------------------------------------------------------------------------
// Windows Volume Shadow Copy (VSS) fixture
// ---------------------------------------------------------------------------

/// Size of one VSS metadata/store block (16 KiB).
pub const VSS_BLOCK_SIZE: u64 = 0x4000;

/// The 16-byte VSS identifier (`_VSP_DIFF_AREA_FILE_GUID`).
pub const VSS_IDENTIFIER: [u8; 16] = [
    0x6b, 0x87, 0x08, 0x38, 0x76, 0xc1, 0x48, 0x4e, 0xb7, 0xae, 0x04, 0x04, 0x6e, 0x6c, 0xc7, 0x52,
];

/// Deterministic VSS volume image plus the exact expected views of its two
/// shadow copies (oldest = 0, newest = 1).
///
/// Layout (1 MiB, 64 blocks of 16 KiB):
/// - blocks 0..48 carry a per-block/per-sector fill pattern; the VSS volume
///   header sits at `0x1e00` inside block 0;
/// - catalog (block 48) lists snapshot B before snapshot A and store B before
///   store A, so the fixture exercises pairing by store GUID and chronological
///   sorting;
/// - store A (oldest): saves block 5, forwards block 9 to store B's copy, and
///   overlays the first two 512-byte sectors of block 10;
/// - store B (newest): saves block 9 and marks block 16 unused in both its
///   current and inherited previous bitmaps.
#[derive(Debug, Clone)]
pub struct VssShadowCopyFixture {
    pub bytes: Vec<u8>,
    /// Reconstructed view of shadow copy 0: block 5 = saved copy, block 9 =
    /// forwarded copy from store B, block 10 = first 1024 bytes from the
    /// overlay and the remainder from the live volume, all other blocks live.
    pub snapshot_oldest: Vec<u8>,
    /// Reconstructed view of shadow copy 1: block 9 = saved copy, block 16 =
    /// zeroes (unused), every other block live.
    pub snapshot_newest: Vec<u8>,
}

impl VssShadowCopyFixture {
    pub fn image(&self) -> &[u8] {
        &self.bytes
    }
}

fn vss_put_u16(buf: &mut [u8], off: usize, value: u16) {
    buf[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

fn vss_put_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

fn vss_put_u64(buf: &mut [u8], off: usize, value: u64) {
    buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

fn vss_metadata_block(record_type: u32) -> Vec<u8> {
    let mut block = vec![0u8; VSS_BLOCK_SIZE as usize];
    block[..16].copy_from_slice(&VSS_IDENTIFIER);
    vss_put_u32(&mut block, 16, 1);
    vss_put_u32(&mut block, 20, record_type);
    block
}

fn vss_store_header(copy_id: &[u8; 16], machine: &str) -> Vec<u8> {
    let mut block = vss_metadata_block(4);
    let info = 128usize;
    block[info..info + 16].fill(0x77);
    block[info + 16..info + 32].copy_from_slice(copy_id);
    block[info + 32..info + 48].fill(0x88);
    vss_put_u32(&mut block, info + 48, 9);
    vss_put_u32(&mut block, info + 52, 1);
    vss_put_u32(&mut block, info + 56, 0x0002_0001);
    let mut at = info + 64;
    for name in [machine, "service-host"] {
        let utf16: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        vss_put_u16(&mut block, at, utf16.len() as u16);
        at += 2;
        block[at..at + utf16.len()].copy_from_slice(&utf16);
        at += utf16.len();
    }
    block
}

fn vss_snapshot_entry(store: &[u8; 16], volume_size: u64, filetime: u64, sequence: u64) -> Vec<u8> {
    let mut entry = vec![0u8; 128];
    vss_put_u64(&mut entry, 0, 2);
    vss_put_u64(&mut entry, 8, volume_size);
    entry[16..32].copy_from_slice(store);
    vss_put_u64(&mut entry, 32, sequence);
    vss_put_u64(&mut entry, 40, 0x440);
    vss_put_u64(&mut entry, 48, filetime);
    entry
}

fn vss_store_entry(
    store: &[u8; 16],
    block_list_block: u64,
    header_block: u64,
    bitmap_block: u64,
    previous_bitmap_block: u64,
) -> Vec<u8> {
    let mut entry = vec![0u8; 128];
    vss_put_u64(&mut entry, 0, 3);
    vss_put_u64(&mut entry, 8, block_list_block * VSS_BLOCK_SIZE);
    entry[16..32].copy_from_slice(store);
    vss_put_u64(&mut entry, 32, header_block * VSS_BLOCK_SIZE);
    vss_put_u64(&mut entry, 48, bitmap_block * VSS_BLOCK_SIZE);
    vss_put_u64(&mut entry, 56, 0x1234);
    vss_put_u64(&mut entry, 64, 0x4000);
    vss_put_u64(&mut entry, 72, previous_bitmap_block * VSS_BLOCK_SIZE);
    entry
}

fn vss_descriptor(
    original_block: u64,
    relative_block: u64,
    store_block: u64,
    flags: u32,
    bitmap: u32,
) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    vss_put_u64(&mut bytes, 0, original_block * VSS_BLOCK_SIZE);
    vss_put_u64(&mut bytes, 8, relative_block * VSS_BLOCK_SIZE);
    vss_put_u64(&mut bytes, 16, store_block * VSS_BLOCK_SIZE);
    vss_put_u32(&mut bytes, 24, flags);
    vss_put_u32(&mut bytes, 28, bitmap);
    bytes
}

fn vss_write_block(image: &mut [u8], block: u64, data: &[u8]) {
    let at = (block * VSS_BLOCK_SIZE) as usize;
    image[at..at + VSS_BLOCK_SIZE as usize].copy_from_slice(data);
}

/// Build the deterministic two-snapshot VSS fixture described on
/// [`VssShadowCopyFixture`].
pub fn vss_image() -> VssShadowCopyFixture {
    const VOLUME_BLOCKS: u64 = 64;
    const CATALOG: u64 = 48;
    let (a_list, a_header, a_bitmap, a_copy5, a_overlay10) = (49, 50, 51, 52, 53);
    let (b_list, b_header, b_bitmap, b_prev_bitmap, b_copy9) = (54, 55, 56, 57, 58);
    let guid_a: [u8; 16] = [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0,
        0x01,
    ];
    let guid_b: [u8; 16] = [
        0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f,
        0x12,
    ];
    let copy_a = [0xaa_u8; 16];
    let copy_b = [0xbb_u8; 16];
    let time_a: u64 = 133_485_408_000_000_000; // 2024-01-01T00:00:00Z
    let time_b: u64 = time_a + 36_000_000_000; // one hour later

    let mut image = vec![0u8; (VOLUME_BLOCKS * VSS_BLOCK_SIZE) as usize];
    for block in 0..48u64 {
        for sector in 0..32u64 {
            let byte = (block as u8)
                .wrapping_mul(13)
                .wrapping_add(sector as u8)
                .wrapping_add(0x40);
            let at = (block * VSS_BLOCK_SIZE + sector * 512) as usize;
            image[at..at + 512].fill(byte);
        }
    }

    let h = 0x1e00usize;
    image[h..h + 16].copy_from_slice(&VSS_IDENTIFIER);
    vss_put_u32(&mut image, h + 16, 2);
    vss_put_u32(&mut image, h + 20, 1);
    vss_put_u64(&mut image, h + 48, CATALOG * VSS_BLOCK_SIZE);
    vss_put_u64(&mut image, h + 56, 0);
    image[h + 64..h + 80].fill(0x01);
    image[h + 80..h + 96].fill(0x02);

    let mut catalog = vss_metadata_block(2);
    let entries = [
        vss_snapshot_entry(&guid_b, VOLUME_BLOCKS * VSS_BLOCK_SIZE, time_b, 2),
        vss_snapshot_entry(&guid_a, VOLUME_BLOCKS * VSS_BLOCK_SIZE, time_a, 1),
        vss_store_entry(&guid_b, b_list, b_header, b_bitmap, b_prev_bitmap),
        vss_store_entry(&guid_a, a_list, a_header, a_bitmap, 0),
    ];
    for (slot, entry) in entries.iter().enumerate() {
        let at = 128 + slot * 128;
        catalog[at..at + 128].copy_from_slice(entry);
    }
    vss_write_block(&mut image, CATALOG, &catalog);

    vss_write_block(&mut image, a_header, &vss_store_header(&copy_a, "host-a"));
    let mut a_list_block = vss_metadata_block(3);
    let a_descriptors = [
        vss_descriptor(5, 0, a_copy5, 0, 0),
        vss_descriptor(9, 9, 0, 1, 0),
        vss_descriptor(10, 0, a_overlay10, 2, 0b11),
    ];
    for (slot, descriptor) in a_descriptors.iter().enumerate() {
        let at = 128 + slot * 32;
        a_list_block[at..at + 32].copy_from_slice(descriptor);
    }
    vss_write_block(&mut image, a_list, &a_list_block);
    vss_write_block(&mut image, a_bitmap, &vss_metadata_block(6));
    vss_write_block(&mut image, a_copy5, &[0x11; VSS_BLOCK_SIZE as usize]);
    vss_write_block(&mut image, a_overlay10, &[0x33; VSS_BLOCK_SIZE as usize]);

    vss_write_block(&mut image, b_header, &vss_store_header(&copy_b, "host-b"));
    let mut b_list_block = vss_metadata_block(3);
    let b_descriptor = vss_descriptor(9, 0, b_copy9, 0, 0);
    b_list_block[128..160].copy_from_slice(&b_descriptor);
    vss_write_block(&mut image, b_list, &b_list_block);
    let mut current = vss_metadata_block(6);
    let mut previous = vss_metadata_block(6);
    current[128 + 2] = 1; // block 16
    previous[128 + 2] = 1;
    vss_write_block(&mut image, b_bitmap, &current);
    vss_write_block(&mut image, b_prev_bitmap, &previous);
    vss_write_block(&mut image, b_copy9, &[0x22; VSS_BLOCK_SIZE as usize]);

    let block_range = |index: u64| -> std::ops::Range<usize> {
        let at = (index * VSS_BLOCK_SIZE) as usize;
        at..at + VSS_BLOCK_SIZE as usize
    };
    let mut snapshot_oldest = image.clone();
    snapshot_oldest[block_range(5)].fill(0x11);
    snapshot_oldest[block_range(9)].fill(0x22);
    let overlay_start = 10 * VSS_BLOCK_SIZE as usize;
    snapshot_oldest[overlay_start..overlay_start + 1024].fill(0x33);

    let mut snapshot_newest = image.clone();
    snapshot_newest[block_range(9)].fill(0x22);
    snapshot_newest[block_range(16)].fill(0);

    VssShadowCopyFixture {
        bytes: image,
        snapshot_oldest,
        snapshot_newest,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vss_fixture_declares_two_snapshots_and_distinct_views() {
        let fixture = vss_image();
        assert_eq!(fixture.bytes.len(), 64 * VSS_BLOCK_SIZE as usize);
        assert_eq!(&fixture.bytes[0x1e00..0x1e10], &VSS_IDENTIFIER);
        let catalog = 48 * VSS_BLOCK_SIZE as usize;
        let entries: Vec<u64> = (0..4)
            .map(|slot| {
                let at = catalog + 128 + slot * 128;
                u64::from_le_bytes(fixture.bytes[at..at + 8].try_into().unwrap())
            })
            .collect();
        assert_eq!(entries, vec![2, 2, 3, 3]);
        let b = VSS_BLOCK_SIZE as usize;
        assert!(fixture.snapshot_oldest[5 * b..6 * b]
            .iter()
            .all(|&x| x == 0x11));
        assert!(fixture.snapshot_oldest[9 * b..10 * b]
            .iter()
            .all(|&x| x == 0x22));
        assert!(fixture.snapshot_oldest[10 * b..10 * b + 1024]
            .iter()
            .all(|&x| x == 0x33));
        assert_eq!(
            &fixture.snapshot_oldest[10 * b + 1024..11 * b],
            &fixture.bytes[10 * b + 1024..11 * b]
        );
        assert!(!fixture.snapshot_newest[5 * b..6 * b]
            .iter()
            .all(|&x| x == 0x11));
        assert!(fixture.snapshot_newest[9 * b..10 * b]
            .iter()
            .all(|&x| x == 0x22));
        assert!(fixture.snapshot_newest[16 * b..17 * b]
            .iter()
            .all(|&x| x == 0));
        assert_ne!(fixture.snapshot_oldest, fixture.snapshot_newest);
    }

    #[test]
    fn fixture_boot_sector_is_fat32() {
        let f = fat32_image();
        assert_eq!(&f.bytes[3..11], b"MSWIN4.1");
        assert_eq!(&f.bytes[82..90], b"FAT32   ");
        let total = u32::from_le_bytes(f.bytes[32..36].try_into().unwrap());
        assert_eq!(total, FAT32_TOTAL_SECTORS);
        assert!(f.files.iter().any(|x| x.deleted));
        assert!(!f.deleted_name.is_empty());
    }

    #[test]
    fn deleted_file_data_is_present_in_the_image() {
        let f = fat32_image();
        let deleted = f.file("/holiday photo 2024.jpg").unwrap();
        assert!(f
            .bytes
            .windows(deleted.data.len())
            .any(|w| w == deleted.data));
        assert_eq!(deleted.sha256, sha256_hex(&deleted.data));
    }

    #[test]
    fn fragmented_builder_creates_two_non_contiguous_runs() {
        let mut builder = Fat32Builder::new();
        let data = pattern(6 * FAT32_CLUSTER_SIZE as usize, 23);
        builder.add_fragmented_file("/fragmented.bin", data.clone(), true, 2, 3);
        let fixture = builder.finalize();
        let file = fixture.file("/fragmented.bin").unwrap();
        let first = file.first_cluster as usize;
        let fat_offset = FAT32_RESERVED_SECTORS as usize * FAT32_BYTES_PER_SECTOR as usize;
        let fat_entry = |cluster: usize| {
            let at = fat_offset + cluster * 4;
            u32::from_le_bytes(fixture.bytes[at..at + 4].try_into().unwrap())
        };
        assert_eq!(fat_entry(first), first as u32 + 1);
        assert_eq!(fat_entry(first + 1), first as u32 + 5);
        assert_ne!(fat_entry(first + 1), first as u32 + 2);

        let mut chain = Vec::new();
        let mut cluster = file.first_cluster;
        for _ in 0..6 {
            chain.push(cluster);
            cluster = fat_entry(cluster as usize);
        }
        let mut recovered = Vec::new();
        for cluster in chain {
            let at =
                FAT32_DATA_START as usize + (cluster as usize - 2) * FAT32_CLUSTER_SIZE as usize;
            recovered.extend_from_slice(&fixture.bytes[at..at + FAT32_CLUSTER_SIZE as usize]);
        }
        assert_eq!(recovered, data);
    }
}
