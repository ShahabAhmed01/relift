//! Reproducible synthetic recovery fixtures and strict accuracy measurement.
//!
//! The corpus records exactly which byte transformations were modeled. Reports
//! use SHA-256 equality for exact recovery and do not assign arbitrary credit
//! to partial output or silently exclude false positives.

pub mod corpus;
pub mod fragments;
mod process;
pub mod report;
pub mod runner;
pub mod tools;

pub use corpus::{
    CorpusBuilder, CorpusImage, DeletionScenario, FilesystemType, GroundTruthFile, RecoveryState,
};
pub use report::{
    write_html_report, AccuracyReport, PerFilesystemReport, PerToolReport, PrecisionRecallF1,
};
pub use runner::{BenchmarkRunner, FileRecoveryResult, MatchType, ToolConfig, ToolResult};
pub use tools::{PhotoRecTool, ReliftTool, TSKTool};
