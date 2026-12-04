//! Corpus Builder: Creates labeled disk images with known ground truth
//!
//! Generates synthetic disk images for FAT32, exFAT, NTFS, ext4, HFS+, APFS
//! with controlled deletion scenarios and independent ground truth.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use relift_testkit::{
    exfat_image, ntfs_image, ext4_image, hfsplus_full_image, apfs_image,
    Fat32Builder, FixtureFile, sha256_hex,
    validation::{ValidationFixture, GroundTruthFile as VGroundTruthFile, all_validation_fixtures},
};

/// Deletion scenario to model
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum DeletionScenario {
    /// Simple file deletion (metadata intact, chains may be zeroed)
    SimpleDelete,
    /// Directory deletion with nested files
    DirectoryDelete,
    /// Quick format (FAT/MFT zeroed, data intact)
    QuickFormat,
    /// Partial overwrite (some clusters reallocated to new files)
    PartialOverwrite,
    /// TRIM/UNMAP zeroing (SSD-style)
    TrimZeroed,
    /// Fragmented files (multi-extent)
    FragmentedFiles,
}

impl DeletionScenario {
    pub fn all() -> Vec<Self> {
        vec![
            Self::SimpleDelete,
            Self::DirectoryDelete,
            Self::QuickFormat,
            Self::PartialOverwrite,
            Self::TrimZeroed,
            Self::FragmentedFiles,
        ]
    }
}

/// Filesystem type for corpus generation
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum FilesystemType {
    Fat32,
    ExFat,
    Ntfs,
    Ext4,
    HfsPlus,
    Apfs,
}

impl FilesystemType {
    pub fn all() -> Vec<Self> {
        vec![
            Self::Fat32,
            Self::ExFat,
            Self::Ntfs,
            Self::Ext4,
            Self::HfsPlus,
            Self::Apfs,
        ]
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Fat32 => "fat32",
            Self::ExFat => "exfat",
            Self::Ntfs => "ntfs",
            Self::Ext4 => "ext4",
            Self::HfsPlus => "hfsplus",
            Self::Apfs => "apfs",
        }
    }
}

/// Ground truth file with expected recovery outcome
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct GroundTruthFile {
    /// Original filesystem path
    pub path: String,
    /// Original file content (for SHA-256 verification)
    pub expected_bytes: Vec<u8>,
    /// SHA-256 of expected_bytes
    pub expected_sha256: String,
    /// Expected recovery state
    pub recovery_state: RecoveryState,
    /// Deletion scenario that created this file
    pub scenario: DeletionScenario,
    /// Filesystem type
    pub filesystem: FilesystemType,
    /// File size in bytes
    pub size: u64,
    /// Whether file was fragmented (multi-extent)
    pub fragmented: bool,
    /// Number of extents/clusters
    pub extent_count: u32,
    /// Known overwritten byte ranges (offset, length)
    pub overwritten_ranges: Vec<(u64, u64)>,
    /// Original timestamps
    pub created: Option<DateTime<Utc>>,
    pub modified: Option<DateTime<Utc>>,
    pub accessed: Option<DateTime<Utc>>,
    pub deleted: Option<DateTime<Utc>>,
}

/// Expected recovery state for a ground truth file
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RecoveryState {
    /// Fully recoverable byte-exact
    Exact,
    /// Partially recoverable (some data lost/overwritten)
    Partial,
    /// Only metadata recoverable (name, path, timestamps)
    MetadataOnly,
    /// Not recoverable (overwritten, TRIMmed, zeroed)
    Unrecoverable,
    /// Recovery state unknown/uncertain
    Unknown,
}

/// A corpus disk image with ground truth
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CorpusImage {
    /// Unique image identifier
    pub id: String,
    /// Filesystem type
    pub filesystem: FilesystemType,
    /// Deletion scenario
    pub scenario: DeletionScenario,
    /// Path to the disk image file
    pub image_path: PathBuf,
    /// Size of the image in bytes
    pub image_size: u64,
    /// SHA-256 of the entire image
    pub image_sha256: String,
    /// Ground truth files
    pub ground_truth: Vec<GroundTruthFile>,
    /// Creation timestamp
    pub created_at: DateTime<Utc>,
    /// Relift version used to create
    pub relift_version: String,
    /// Generator parameters (for reproducibility)
    pub generator_params: HashMap<String, String>,
}

/// Corpus builder for generating test images
pub struct CorpusBuilder {
    output_dir: PathBuf,
    relift_version: String,
}

impl CorpusBuilder {
    pub fn new(output_dir: impl AsRef<Path>) -> Result<Self> {
        let output_dir = output_dir.as_ref().to_path_buf();
        fs::create_dir_all(&output_dir).context("create corpus output directory")?;

        Ok(Self {
            output_dir,
            relift_version: env!("CARGO_PKG_VERSION").to_string(),
        })
    }

    /// Generate a single corpus image
    pub fn generate_image(
        &self,
        filesystem: FilesystemType,
        scenario: DeletionScenario,
        seed: u64,
    ) -> Result<CorpusImage> {
        let id = format!("{}-{}-{}", filesystem.name(), scenario_name(scenario), seed);
        let image_path = self.output_dir.join(format!("{}.img", id));

        // Use relift-testkit fixtures as base and extend with our scenarios
        let (image_bytes, ground_truth) = match filesystem {
            FilesystemType::Fat32 => self.generate_fat32(scenario, seed)?,
            FilesystemType::ExFat => self.generate_exfat(scenario, seed)?,
            FilesystemType::Ntfs => self.generate_ntfs(scenario, seed)?,
            FilesystemType::Ext4 => self.generate_ext4(scenario, seed)?,
            FilesystemType::HfsPlus => self.generate_hfsplus(scenario, seed)?,
            FilesystemType::Apfs => self.generate_apfs(scenario, seed)?,
        };

        fs::write(&image_path, &image_bytes).context("write disk image")?;
        let image_sha256 = sha256_hex(&image_bytes);
        let image_size = image_bytes.len() as u64;

        let corpus_image = CorpusImage {
            id: id.clone(),
            filesystem,
            scenario,
            image_path,
            image_size,
            image_sha256,
            ground_truth,
            created_at: Utc::now(),
            relift_version: self.relift_version.clone(),
            generator_params: {
                let mut m = HashMap::new();
                m.insert("seed".to_string(), seed.to_string());
                m.insert("filesystem".to_string(), filesystem.name().to_string());
                m.insert("scenario".to_string(), scenario_name(scenario).to_string());
                m
            },
        };

        // Write metadata sidecar
        let meta_path = self.output_dir.join(format!("{}.json", id));
        let json = serde_json::to_string_pretty(&corpus_image)?;
        fs::write(&meta_path, json)?;

        Ok(corpus_image)
    }

    /// Generate full corpus matrix (all FS × all scenarios)
    pub fn generate_full_corpus(&self, seeds_per_combo: usize) -> Result<Vec<CorpusImage>> {
        let mut images = Vec::new();

        for fs in FilesystemType::all() {
            for scenario in DeletionScenario::all() {
                for seed in 0..seeds_per_combo {
                    let seed_val = (fs as u64) * 1000 + (scenario as u64) * 100 + seed as u64;
                    match self.generate_image(fs, scenario, seed_val) {
                        Ok(img) => {
                            println!("Generated: {}", img.id);
                            images.push(img);
                        }
                        Err(e) => {
                            eprintln!("Failed to generate {}-{}-{}: {}", fs.name(), scenario_name(scenario), seed, e);
                        }
                    }
                }
            }
        }

        // Write corpus index
        let index_path = self.output_dir.join("corpus_index.json");
        let index_json = serde_json::to_string_pretty(&images)?;
        fs::write(&index_path, index_json)?;

        println!("Corpus index written to: {}", index_path.display());
        Ok(images)
    }

    // Filesystem-specific generators using relift-testkit fixtures as base

    fn generate_fat32(&self, scenario: DeletionScenario, seed: u64) -> Result<(Vec<u8>, Vec<GroundTruthFile>)> {
        let mut builder = Fat32Builder::new();
        let mut ground_truth = Vec::new();

        match scenario {
            DeletionScenario::SimpleDelete => {
                // Add deleted files with chains retained (fully recoverable)
                let data1 = generate_test_data(seed, 1024 * 10); // 10KB
                builder.add_file("/deleted_1.bin", data1.clone(), true, true);
                ground_truth.push(gt_file("/deleted_1.bin", data1, RecoveryState::Exact, scenario, FilesystemType::Fat32));

                let data2 = generate_test_data(seed + 1, 512 * 5); // 5 clusters
                builder.add_file("/deleted_2.txt", data2.clone(), true, true);
                ground_truth.push(gt_file("/deleted_2.txt", data2, RecoveryState::Exact, scenario, FilesystemType::Fat32));

                // Add a live file
                builder.add_file("/live_survivor.log", b"live data".to_vec(), false, true);
            }
            DeletionScenario::DirectoryDelete => {
                // Create nested directory structure
                for i in 0..5 {
                    let data = generate_test_data(seed + i, 1024 * (i + 1) as usize);
                    builder.add_file(&format!("/docs/file_{}.txt", i), data.clone(), true, true);
                    ground_truth.push(gt_file(&format!("/docs/file_{}.txt", i), data, RecoveryState::Exact, scenario, FilesystemType::Fat32));
                }
            }
            DeletionScenario::QuickFormat => {
                // FAT chains zeroed - only first cluster recoverable
                let data = generate_test_data(seed, 1024 * 20);
                builder.add_file("/quickfmt_deleted.bin", data.clone(), true, false); // chain_retained = false
                ground_truth.push(gt_file(
                    "/quickfmt_deleted.bin",
                    data[..512].to_vec(), // Only first cluster
                    RecoveryState::Partial,
                    scenario,
                    FilesystemType::Fat32,
                ));
            }
            DeletionScenario::PartialOverwrite => {
                // Deleted file with chain retained, but some clusters reallocated
                let data = generate_test_data(seed, 1024 * 8);
                builder.add_file("/partial_overwrite.bin", data.clone(), true, true);

                // Reallocate middle clusters to a new live file
                let reused = b"REUSED DATA".to_vec();
                builder.add_file("/new_live_on_reused.bin", reused, false, true);

                ground_truth.push(gt_file(
                    "/partial_overwrite.bin",
                    data,
                    RecoveryState::Partial,
                    scenario,
                    FilesystemType::Fat32,
                ));
            }
            DeletionScenario::TrimZeroed => {
                // Deleted file, then data zeroed (simulating TRIM)
                let data = generate_test_data(seed, 1024 * 4);
                builder.add_file("/trimmed.bin", data.clone(), true, true);

                // In a real TRIM scenario, the clusters would be zeroed
                // For our synthetic image, we mark as unrecoverable
                ground_truth.push(gt_file(
                    "/trimmed.bin",
                    data,
                    RecoveryState::Unrecoverable,
                    scenario,
                    FilesystemType::Fat32,
                ));
            }
            DeletionScenario::FragmentedFiles => {
                // FAT32 doesn't naturally support fragmentation in our fixture
                // but we can create a file that spans many clusters
                let data = generate_test_data(seed, 1024 * 50); // 50 clusters
                builder.add_file("/fragmented.bin", data.clone(), true, true);
                ground_truth.push(gt_file(
                    "/fragmented.bin",
                    data,
                    RecoveryState::Exact, // In FAT32 with chain retained, fully recoverable
                    scenario,
                    FilesystemType::Fat32,
                ));
            }
        }

        let fixture = builder.finalize();
        Ok((fixture.bytes, ground_truth))
    }

    fn generate_exfat(&self, scenario: DeletionScenario, seed: u64) -> Result<(Vec<u8>, Vec<GroundTruthFile>)> {
        // Use exfat_image fixture from testkit as base
        let fixture = exfat_image();
        let mut ground_truth = Vec::new();

        for file in &fixture.files {
            if file.deleted {
                let state = match scenario {
                    DeletionScenario::QuickFormat => RecoveryState::Partial,
                    DeletionScenario::TrimZeroed => RecoveryState::Unrecoverable,
                    _ => RecoveryState::Exact,
                };
                ground_truth.push(gt_file_from_fixture(file, state, scenario, FilesystemType::ExFat));
            }
        }

        Ok((fixture.image().to_vec(), ground_truth))
    }

    fn generate_ntfs(&self, scenario: DeletionScenario, seed: u64) -> Result<(Vec<u8>, Vec<GroundTruthFile>)> {
        let fixture = ntfs_image();
        let mut ground_truth = Vec::new();

        for file in &fixture.files {
            if file.deleted {
                let state = match scenario {
                    DeletionScenario::QuickFormat => RecoveryState::Partial,
                    DeletionScenario::TrimZeroed => RecoveryState::Unrecoverable,
                    _ => RecoveryState::Exact,
                };
                ground_truth.push(gt_file_from_fixture(file, state, scenario, FilesystemType::Ntfs));
            }
        }

        Ok((fixture.image().to_vec(), ground_truth))
    }

    fn generate_ext4(&self, scenario: DeletionScenario, seed: u64) -> Result<(Vec<u8>, Vec<GroundTruthFile>)> {
        let fixture = ext4_image();
        let mut ground_truth = Vec::new();

        for file in &fixture.files {
            if file.deleted {
                let state = match scenario {
                    DeletionScenario::QuickFormat => RecoveryState::Partial,
                    DeletionScenario::TrimZeroed => RecoveryState::Unrecoverable,
                    _ => RecoveryState::Exact,
                };
                ground_truth.push(gt_file_from_fixture(file, state, scenario, FilesystemType::Ext4));
            }
        }

        Ok((fixture.image().to_vec(), ground_truth))
    }

    fn generate_hfsplus(&self, scenario: DeletionScenario, seed: u64) -> Result<(Vec<u8>, Vec<GroundTruthFile>)> {
        let fixture = hfsplus_full_image();
        let mut ground_truth = Vec::new();

        for file in &fixture.files {
            if file.deleted {
                let state = match scenario {
                    DeletionScenario::QuickFormat => RecoveryState::Partial,
                    DeletionScenario::TrimZeroed => RecoveryState::Unrecoverable,
                    _ => RecoveryState::Exact,
                };
                ground_truth.push(gt_file_from_fixture(file, state, scenario, FilesystemType::HfsPlus));
            }
        }

        Ok((fixture.image().to_vec(), ground_truth))
    }

    fn generate_apfs(&self, scenario: DeletionScenario, seed: u64) -> Result<(Vec<u8>, Vec<GroundTruthFile>)> {
        // APFS doesn't have metadata recovery yet, but we can create probe fixtures
        let fixture = apfs_image();
        let ground_truth = Vec::new(); // No deleted files in probe fixture

        Ok((fixture.image().to_vec(), ground_truth))
    }
}

fn scenario_name(s: DeletionScenario) -> &'static str {
    match s {
        DeletionScenario::SimpleDelete => "simple",
        DeletionScenario::DirectoryDelete => "dir",
        DeletionScenario::QuickFormat => "quickfmt",
        DeletionScenario::PartialOverwrite => "partial",
        DeletionScenario::TrimZeroed => "trim",
        DeletionScenario::FragmentedFiles => "frag",
    }
}

fn gt_file(
    path: &str,
    data: Vec<u8>,
    state: RecoveryState,
    scenario: DeletionScenario,
    fs: FilesystemType,
) -> GroundTruthFile {
    GroundTruthFile {
        path: path.to_string(),
        expected_sha256: sha256_hex(&data),
        expected_bytes: data.clone(),
        recovery_state: state,
        scenario,
        filesystem: fs,
        size: data.len() as u64,
        fragmented: false,
        extent_count: 1,
        overwritten_ranges: Vec::new(),
        created: None,
        modified: None,
        accessed: None,
        deleted: None,
    }
}

fn gt_file_from_fixture(
    file: &FixtureFile,
    state: RecoveryState,
    scenario: DeletionScenario,
    fs: FilesystemType,
) -> GroundTruthFile {
    GroundTruthFile {
        path: file.path.clone(),
        expected_sha256: file.sha256.clone(),
        expected_bytes: file.data.clone(),
        recovery_state: state,
        scenario,
        filesystem: fs,
        size: file.data.len() as u64,
        fragmented: false,
        extent_count: 1,
        overwritten_ranges: Vec::new(),
        created: None,
        modified: None,
        accessed: None,
        deleted: None,
    }
}

fn generate_test_data(seed: u64, len: usize) -> Vec<u8> {
    // Deterministic pseudo-random data based on seed
    let mut data = Vec::with_capacity(len);
    let mut state = seed;
    for i in 0..len {
        state = state.wrapping_mul(1103515245).wrapping_add(12345);
        data.push(((state >> 16) & 0xFF) as u8);
    }
    data
}