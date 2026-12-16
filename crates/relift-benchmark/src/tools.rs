//! External executable discovery helpers.
//!
//! Benchmark execution lives in `runner`; these wrappers only centralize
//! platform-specific version probes. External tools are never required by
//! Relift itself and are invoked only when explicitly supplied by the user.

use std::path::PathBuf;
use std::process::Command;

use crate::process::run_bounded;
use crate::ToolConfig;

/// Relift CLI configuration.
pub struct ReliftTool {
    pub config: ToolConfig,
}

impl ReliftTool {
    pub fn new(relift_path: PathBuf) -> Self {
        Self {
            config: ToolConfig::relift_cli(relift_path),
        }
    }
}

/// PhotoRec tool wrapper
pub struct PhotoRecTool {
    pub config: ToolConfig,
}

impl PhotoRecTool {
    pub fn new(photorec_path: PathBuf) -> Self {
        Self {
            config: ToolConfig::photorec(photorec_path),
        }
    }

    /// Check if PhotoRec is available within the configured process deadline.
    pub fn is_available(&self) -> bool {
        let mut command = Command::new(&self.config.command);
        command.arg("/help");
        run_bounded(&self.config, command)
            .map(|output| output.succeeded())
            .unwrap_or(false)
    }
}

/// The Sleuth Kit tsk_recover wrapper
pub struct TSKTool {
    pub config: ToolConfig,
}

impl TSKTool {
    pub fn new(tsk_path: PathBuf) -> Self {
        Self {
            config: ToolConfig::tsk_recover(tsk_path),
        }
    }

    /// Check if TSK is available within the configured process deadline.
    pub fn is_available(&self) -> bool {
        let mut command = Command::new(&self.config.command);
        command.arg("-V");
        run_bounded(&self.config, command)
            .map(|output| output.succeeded())
            .unwrap_or(false)
    }
}
