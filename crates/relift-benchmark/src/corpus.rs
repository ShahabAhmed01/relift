//! Deterministic synthetic recovery fixtures with explicit ground truth.
//!
//! These images are byte-built regression fixtures, not media produced by an
//! operating-system filesystem driver. Unsupported scenarios are rejected
//! instead of being represented by an unchanged image with a different label.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use jiff::Timestamp;
use relift_testkit::{
    apfs_full_image, btrfs_image, exfat_image, ext4_image, hfsplus_full_image, ntfs_image,
    sha256_hex, Fat32Builder, FixtureFile,
    FAT32_CLUSTER_SIZE, FAT32_DATA_START,
};

/// Deletion or damage scenario modeled by a synthetic image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum DeletionScenario {
    SimpleDelete,
    DirectoryDelete,
    /// Reserved for a real formatter in the operating-system recovery lab.
    QuickFormat,
    PartialOverwrite,
    TrimZeroed,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum FilesystemType {
    Fat32,
    ExFat,
    Ntfs,
    Ext4,
    HfsPlus,
    Apfs,
    Btrfs,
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
            Self::Btrfs,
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
            Self::Btrfs => "btrfs",
        }
    }

    /// Whether the byte-built corpus models this exact combination.
    pub fn supports_scenario(self, scenario: DeletionScenario) -> bool {
        match self {
            Self::Fat32 => !matches!(scenario, DeletionScenario::QuickFormat),
            Self::ExFat | Self::Ntfs | Self::Ext4 | Self::HfsPlus | Self::Apfs | Self::Btrfs => {
                scenario == DeletionScenario::SimpleDelete
            }
        }
    }
}

/// Original file evidence used to score recovered output.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct GroundTruthFile {
    pub path: String,
    /// Original bytes are kept in memory during a full run. On disk they live
    /// in `content_path`, avoiding duplicated base64/JSON arrays in the index.
    #[serde(skip)]
    pub expected_bytes: Vec<u8>,
    pub expected_sha256: String,
    /// Corpus-relative path to the original bytes.
    pub content_path: PathBuf,
    pub recovery_state: RecoveryState,
    pub scenario: DeletionScenario,
    pub filesystem: FilesystemType,
    /// Logical size of the original, complete file.
    pub size: u64,
    /// True only when the generator deliberately created multiple runs.
    pub fragmented: bool,
    /// Number of deliberately generated runs; zero means not recorded.
    pub extent_count: u32,
    /// Original logical byte ranges `(offset, length)` damaged by the model.
    pub overwritten_ranges: Vec<(u64, u64)>,
    pub created: Option<Timestamp>,
    pub modified: Option<Timestamp>,
    pub accessed: Option<Timestamp>,
    pub deleted: Option<Timestamp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RecoveryState {
    Exact,
    Partial,
    MetadataOnly,
    Unrecoverable,
    Unknown,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CorpusImage {
    pub id: String,
    pub filesystem: FilesystemType,
    pub scenario: DeletionScenario,
    pub image_path: PathBuf,
    pub image_size: u64,
    pub image_sha256: String,
    pub ground_truth: Vec<GroundTruthFile>,
    /// Fixed for reproducible metadata; it is not a claim about test time.
    pub created_at: Timestamp,
    pub relift_version: String,
    pub generator_params: HashMap<String, String>,
}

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

    pub fn generate_image(
        &self,
        filesystem: FilesystemType,
        scenario: DeletionScenario,
        seed: u64,
    ) -> Result<CorpusImage> {
        if !filesystem.supports_scenario(scenario) {
            bail!(
                "{} / {} is not modeled by the synthetic corpus; use the operating-system recovery lab or add a real fixture",
                filesystem.name(),
                scenario_name(scenario)
            );
        }

        let id = format!("{}-{}-{}", filesystem.name(), scenario_name(scenario), seed);
        let image_path = self.output_dir.join(format!("{id}.img"));
        let (image_bytes, mut ground_truth) = match filesystem {
            FilesystemType::Fat32 => generate_fat32(scenario, seed)?,
            FilesystemType::ExFat => {
                let fixture = exfat_image();
                generate_reseeded_baseline(
                    filesystem,
                    scenario,
                    seed,
                    fixture.image().to_vec(),
                    &fixture.files,
                )?
            }
            FilesystemType::Ntfs => {
                let fixture = ntfs_image();
                let (image, mut ground_truth) = generate_reseeded_baseline(
                    filesystem,
                    scenario,
                    seed,
                    fixture.image().to_vec(),
                    &fixture.files,
                )?;
                for metadata in &fixture.metadata_only {
                    ground_truth.push(GroundTruthFile {
                        path: metadata.path.clone(),
                        expected_bytes: Vec::new(),
                        expected_sha256: String::new(),
                        content_path: PathBuf::new(),
                        recovery_state: RecoveryState::MetadataOnly,
                        scenario,
                        filesystem,
                        size: metadata.declared_size,
                        fragmented: false,
                        extent_count: 0,
                        overwritten_ranges: Vec::new(),
                        created: None,
                        modified: None,
                        accessed: None,
                        deleted: None,
                    });
                }
                (image, ground_truth)
            }
            FilesystemType::Ext4 => {
                let fixture = ext4_image();
                generate_reseeded_baseline(
                    filesystem,
                    scenario,
                    seed,
                    fixture.image().to_vec(),
                    &fixture.files,
                )?
            }
            FilesystemType::HfsPlus => {
                let fixture = hfsplus_full_image();
                generate_reseeded_baseline(
                    filesystem,
                    scenario,
                    seed,
                    fixture.image().to_vec(),
                    &fixture.files,
                )?
            }
            FilesystemType::Apfs => {
                let fixture = apfs_full_image();
                generate_reseeded_baseline(
                    filesystem,
                    scenario,
                    seed,
                    fixture.image().to_vec(),
                    &fixture.files,
                )?
            }
            FilesystemType::Btrfs => {
                let fixture = btrfs_image();
                (
                    fixture.image().to_vec(),
                    Vec::new(), // Btrfs is quarantined; no synthetic deleted-file ground truth
                )
            }
        };

        fs::write(&image_path, &image_bytes).context("write disk image")?;
        let image_sha256 = sha256_hex(&image_bytes);
        let image_size = image_bytes.len() as u64;

        for (index, file) in ground_truth.iter_mut().enumerate() {
            if file.recovery_state == RecoveryState::MetadataOnly {
                continue;
            }
            let relative = PathBuf::from("originals")
                .join(&id)
                .join(format!("{index}.bin"));
            let absolute = self.output_dir.join(&relative);
            if let Some(parent) = absolute.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&absolute, &file.expected_bytes)
                .with_context(|| format!("write ground truth {}", absolute.display()))?;
            file.content_path = relative;
        }

        let corpus_image = CorpusImage {
            id: id.clone(),
            filesystem,
            scenario,
            image_path,
            image_size,
            image_sha256,
            ground_truth,
            created_at: Timestamp::from_second(0).expect("Unix epoch is valid"),
            relift_version: self.relift_version.clone(),
            generator_params: HashMap::from([
                ("seed".into(), seed.to_string()),
                ("filesystem".into(), filesystem.name().into()),
                ("scenario".into(), scenario_name(scenario).into()),
                (
                    "evidence_level".into(),
                    "deterministic byte-built synthetic fixture; no OS filesystem driver".into(),
                ),
            ]),
        };

        let meta_path = self.output_dir.join(format!("{id}.json"));
        fs::write(meta_path, serde_json::to_string_pretty(&corpus_image)?)?;
        Ok(corpus_image)
    }

    pub fn generate_full_corpus(&self, seeds_per_combo: usize) -> Result<Vec<CorpusImage>> {
        let mut images = Vec::new();
        for filesystem in FilesystemType::all() {
            for scenario in DeletionScenario::all() {
                for seed in 0..seeds_per_combo {
                    let seed_value =
                        (filesystem as u64) * 1000 + (scenario as u64) * 100 + seed as u64;
                    if !filesystem.supports_scenario(scenario) {
                        continue;
                    }
                    let image = self
                        .generate_image(filesystem, scenario, seed_value)
                        .with_context(|| {
                            format!(
                                "generate supported case {} / {} / seed {}",
                                filesystem.name(),
                                scenario_name(scenario),
                                seed
                            )
                        })?;
                    images.push(image);
                }
            }
        }
        fs::write(
            self.output_dir.join("corpus_index.json"),
            serde_json::to_string_pretty(&images)?,
        )?;
        Ok(images)
    }
}

/// Physical damage applied to a fixture: logical offset, fill byte, and the
/// original logical ranges it destroys.
type Damage = Option<(usize, u8, Vec<(u64, u64)>)>;

fn generate_fat32(
    scenario: DeletionScenario,
    seed: u64,
) -> Result<(Vec<u8>, Vec<GroundTruthFile>)> {
    let mut builder = Fat32Builder::new();
    let mut ground_truth = Vec::new();
    let mut damage: Damage = None;

    match scenario {
        DeletionScenario::SimpleDelete => {
            for (index, (name, length)) in
                [("/deleted_1.bin", 10 * 1024), ("/deleted_2.txt", 5 * 512)]
                    .into_iter()
                    .enumerate()
            {
                let data = generate_test_data(seed + index as u64, length);
                builder.add_file(name, data.clone(), true, true);
                ground_truth.push(gt_file(
                    name,
                    data,
                    RecoveryState::Exact,
                    scenario,
                    FilesystemType::Fat32,
                ));
            }
            builder.add_file("/live_survivor.log", b"live data".to_vec(), false, true);
        }
        DeletionScenario::DirectoryDelete => {
            for index in 0..5usize {
                let path = format!("/docs/file_{index}.txt");
                let data = generate_test_data(seed + index as u64, 1024 * (index + 1));
                builder.add_file(&path, data.clone(), true, true);
                ground_truth.push(gt_file(
                    &path,
                    data,
                    RecoveryState::Exact,
                    scenario,
                    FilesystemType::Fat32,
                ));
            }
        }
        DeletionScenario::PartialOverwrite => {
            let data = generate_test_data(seed, 8 * FAT32_CLUSTER_SIZE as usize);
            builder.add_file("/partial_overwrite.bin", data.clone(), true, true);
            ground_truth.push(gt_file(
                "/partial_overwrite.bin",
                data,
                RecoveryState::Partial,
                scenario,
                FilesystemType::Fat32,
            ));
            damage = Some((
                FAT32_CLUSTER_SIZE as usize,
                0xA5,
                vec![(FAT32_CLUSTER_SIZE as u64, FAT32_CLUSTER_SIZE as u64)],
            ));
        }
        DeletionScenario::TrimZeroed => {
            let data = generate_test_data(seed, 4 * FAT32_CLUSTER_SIZE as usize);
            builder.add_file("/trimmed.bin", data.clone(), true, true);
            let overwritten = vec![(0, data.len() as u64)];
            ground_truth.push(gt_file(
                "/trimmed.bin",
                data,
                RecoveryState::Unrecoverable,
                scenario,
                FilesystemType::Fat32,
            ));
            damage = Some((0, 0, overwritten));
        }
        DeletionScenario::FragmentedFiles => {
            let data = generate_test_data(seed, 8 * FAT32_CLUSTER_SIZE as usize);
            builder.add_fragmented_file("/fragmented.bin", data.clone(), true, 3, 2);
            let mut file = gt_file(
                "/fragmented.bin",
                data,
                RecoveryState::Exact,
                scenario,
                FilesystemType::Fat32,
            );
            file.fragmented = true;
            file.extent_count = 2;
            ground_truth.push(file);
        }
        DeletionScenario::QuickFormat => {
            bail!("quick format is not modeled by the byte-built corpus")
        }
    }

    let fixture = builder.finalize();
    let mut image = fixture.bytes;
    if let Some((logical_offset, fill, _)) = &damage {
        let file = fixture
            .files
            .iter()
            .find(|file| file.deleted)
            .context("damage fixture has no deleted file")?;
        let first = FAT32_DATA_START as usize
            + (file.first_cluster as usize - 2) * FAT32_CLUSTER_SIZE as usize;
        let start = first + *logical_offset;
        let length = if scenario == DeletionScenario::TrimZeroed {
            file.data.len().div_ceil(FAT32_CLUSTER_SIZE as usize) * FAT32_CLUSTER_SIZE as usize
        } else {
            FAT32_CLUSTER_SIZE as usize
        };
        image[start..start + length].fill(*fill);
        debug_assert!(!image.windows(file.data.len()).any(|w| w == file.data));
    }

    if let Some((_, _, ranges)) = damage {
        if let Some(file) = ground_truth.first_mut() {
            file.overwritten_ranges = ranges;
        }
    }
    Ok((image, ground_truth))
}

fn generate_reseeded_baseline(
    filesystem: FilesystemType,
    scenario: DeletionScenario,
    seed: u64,
    mut image: Vec<u8>,
    files: &[FixtureFile],
) -> Result<(Vec<u8>, Vec<GroundTruthFile>)> {
    if scenario != DeletionScenario::SimpleDelete {
        bail!("only simple deletion is modeled for {}", filesystem.name());
    }
    let mut ground_truth = Vec::new();
    for (index, original) in files.iter().filter(|file| file.deleted).enumerate() {
        let replacement = generate_test_data(seed + index as u64, original.data.len());
        // Payloads stored in multiple extents or with logical holes are not
        // contiguous in the image, so a byte-for-byte reseed is impossible
        // without rewriting filesystem metadata. Keep the fixture's original
        // payload and ground truth intact instead of corrupting the image.
        let data = match replace_unique_bytes(&mut image, &original.data, &replacement) {
            Ok(true) => replacement,
            Ok(false) => original.data.clone(),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("reseed {} in {} fixture", original.path, filesystem.name())
                })
            }
        };
        ground_truth.push(gt_file(
            &original.path,
            data,
            RecoveryState::Exact,
            scenario,
            filesystem,
        ));
    }
    Ok((image, ground_truth))
}

/// Replace `original` with `replacement` when the payload is stored as one
/// contiguous, unique run. Returns `Ok(false)` when the payload is split
/// across extents, contains a logical hole, or is otherwise not uniquely
/// contiguous; callers must then keep the original ground truth.
fn replace_unique_bytes(image: &mut [u8], original: &[u8], replacement: &[u8]) -> Result<bool> {
    if original.is_empty() {
        if replacement.is_empty() {
            return Ok(true);
        }
        bail!("cannot replace an empty fixture payload with non-empty data");
    }
    if original.len() != replacement.len() {
        bail!("replacement length differs from fixture payload");
    }
    let Some(start) = image.windows(original.len()).position(|w| w == original) else {
        return Ok(false);
    };
    if image
        .windows(original.len())
        .skip(start + 1)
        .any(|w| w == original)
    {
        return Ok(false);
    }
    image[start..start + original.len()].copy_from_slice(replacement);
    Ok(true)
}

pub fn scenario_name(scenario: DeletionScenario) -> &'static str {
    match scenario {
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
    filesystem: FilesystemType,
) -> GroundTruthFile {
    GroundTruthFile {
        path: path.to_string(),
        expected_sha256: sha256_hex(&data),
        expected_bytes: data,
        content_path: PathBuf::new(),
        recovery_state: state,
        scenario,
        filesystem,
        size: 0,
        fragmented: false,
        extent_count: 0,
        overwritten_ranges: Vec::new(),
        created: None,
        modified: None,
        accessed: None,
        deleted: None,
    }
    .with_computed_size()
}

trait ComputedSize {
    fn with_computed_size(self) -> Self;
}

impl ComputedSize for GroundTruthFile {
    fn with_computed_size(mut self) -> Self {
        self.size = self.expected_bytes.len() as u64;
        self
    }
}

fn generate_test_data(seed: u64, len: usize) -> Vec<u8> {
    let mut data = Vec::with_capacity(len);
    let mut state = seed;
    for _ in 0..len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        data.push((state >> 32) as u8);
    }
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trim_fixture_really_zeroes_the_original_payload() {
        let dir = tempfile::tempdir().unwrap();
        let corpus = CorpusBuilder::new(dir.path())
            .unwrap()
            .generate_image(FilesystemType::Fat32, DeletionScenario::TrimZeroed, 4)
            .unwrap();
        let image = fs::read(&corpus.image_path).unwrap();
        let expected = &corpus.ground_truth[0].expected_bytes;
        assert!(!image.windows(expected.len()).any(|w| w == expected));
        assert_eq!(
            corpus.ground_truth[0].recovery_state,
            RecoveryState::Unrecoverable
        );
        assert_eq!(corpus.ground_truth[0].overwritten_ranges, vec![(0, 2048)]);
    }

    #[test]
    fn ntfs_metadata_only_record_is_in_ground_truth() {
        let dir = tempfile::tempdir().unwrap();
        let corpus = CorpusBuilder::new(dir.path())
            .unwrap()
            .generate_image(FilesystemType::Ntfs, DeletionScenario::SimpleDelete, 11)
            .unwrap();
        let file = corpus
            .ground_truth
            .iter()
            .find(|file| file.path == "/no-content.bin")
            .expect("metadata-only fixture ground truth");
        assert_eq!(file.recovery_state, RecoveryState::MetadataOnly);
        assert_eq!(file.size, 4096);
        assert!(file.expected_sha256.is_empty());
        assert!(file.expected_bytes.is_empty());
    }

    #[test]
    fn overwrite_ground_truth_retains_the_original_hash() {
        let dir = tempfile::tempdir().unwrap();
        let corpus = CorpusBuilder::new(dir.path())
            .unwrap()
            .generate_image(FilesystemType::Fat32, DeletionScenario::PartialOverwrite, 8)
            .unwrap();
        let file = &corpus.ground_truth[0];
        assert_eq!(file.expected_sha256, sha256_hex(&file.expected_bytes));
        assert_eq!(file.overwritten_ranges, vec![(512, 512)]);
        let image = fs::read(&corpus.image_path).unwrap();
        assert!(!image
            .windows(file.expected_bytes.len())
            .any(|w| w == file.expected_bytes));
    }

    #[test]
    fn unsupported_combinations_fail_instead_of_relabeling_a_fixture() {
        let dir = tempfile::tempdir().unwrap();
        let builder = CorpusBuilder::new(dir.path()).unwrap();
        for filesystem in FilesystemType::all() {
            assert!(builder
                .generate_image(filesystem, DeletionScenario::QuickFormat, 0)
                .is_err());
        }
        assert!(builder
            .generate_image(FilesystemType::Ntfs, DeletionScenario::TrimZeroed, 0)
            .is_err());
    }

    #[test]
    fn non_contiguous_payloads_keep_their_fixture_ground_truth() {
        let dir = tempfile::tempdir().unwrap();
        let builder = CorpusBuilder::new(dir.path()).unwrap();

        let ntfs_fixture = ntfs_image();
        let ntfs = builder
            .generate_image(FilesystemType::Ntfs, DeletionScenario::SimpleDelete, 7)
            .unwrap();
        let sparse = ntfs_fixture
            .files
            .iter()
            .find(|file| file.path == "/sparse.bin")
            .unwrap();
        let sparse_gt = ntfs
            .ground_truth
            .iter()
            .find(|file| file.path == "/sparse.bin")
            .unwrap();
        assert_eq!(sparse_gt.expected_sha256, sparse.sha256);
        assert_eq!(sparse_gt.expected_bytes, sparse.data);
        assert_eq!(sparse_gt.size, 1536);

        let photo = ntfs_fixture
            .files
            .iter()
            .find(|file| file.path == "/docs/photo.jpg")
            .unwrap();
        let photo_gt = ntfs
            .ground_truth
            .iter()
            .find(|file| file.path == "/docs/photo.jpg")
            .unwrap();
        assert_eq!(photo_gt.expected_bytes.len(), photo.data.len());
        assert_ne!(
            photo_gt.expected_sha256, photo.sha256,
            "a contiguous payload should be reseeded for seed variation"
        );

        let ext4_fixture = ext4_image();
        let ext4 = builder
            .generate_image(FilesystemType::Ext4, DeletionScenario::SimpleDelete, 9)
            .unwrap();
        for path in ["/holiday photo 2024.jpg", "/sparse.bin", "/unwritten.bin"] {
            let fixture = ext4_fixture
                .files
                .iter()
                .find(|file| file.path == path)
                .unwrap();
            let gt = ext4
                .ground_truth
                .iter()
                .find(|file| file.path == path)
                .unwrap();
            assert_eq!(gt.expected_sha256, fixture.sha256, "{path}");
            assert_eq!(gt.expected_bytes, fixture.data, "{path}");
        }
        assert_eq!(
            ext4.ground_truth.len(),
            ext4_fixture
                .files
                .iter()
                .filter(|file| file.deleted)
                .count()
        );
    }

    #[test]
    fn same_seed_produces_the_same_image_bytes() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let a = CorpusBuilder::new(first.path())
            .unwrap()
            .generate_image(FilesystemType::Fat32, DeletionScenario::FragmentedFiles, 42)
            .unwrap();
        let b = CorpusBuilder::new(second.path())
            .unwrap()
            .generate_image(FilesystemType::Fat32, DeletionScenario::FragmentedFiles, 42)
            .unwrap();
        assert_eq!(a.image_sha256, b.image_sha256);
        assert!(a.ground_truth[0].fragmented);
        assert_eq!(a.ground_truth[0].extent_count, 2);
    }
}
