//! Relift Benchmark Corpus Builder and Accuracy Harness
//!
//! This crate provides:
//! 1. `CorpusBuilder` - creates labeled disk images with known ground truth
//! 2. `BenchmarkRunner` - runs Relift (and optionally other tools) on corpus images
//! 3. `AccuracyReport` - computes precision/recall/F1 with SHA-256 verification

pub mod corpus;
pub mod runner;
pub mod report;
pub mod tools;

pub use corpus::{CorpusBuilder, CorpusImage, GroundTruthFile, DeletionScenario, FilesystemType, RecoveryState};
pub use runner::{BenchmarkRunner, ToolResult, ToolConfig, FileRecoveryResult, MatchType};
pub use report::{AccuracyReport, PrecisionRecallF1, PerFilesystemReport, PerToolReport, write_html_report};
pub use tools::{ReliftTool, PhotoRecTool, TSKTool, DdrescueTool};