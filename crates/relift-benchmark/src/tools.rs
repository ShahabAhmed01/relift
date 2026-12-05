//! External executable discovery helpers.
//!
//! Benchmark execution lives in `runner`; these wrappers only centralize
//! platform-specific version probes. External tools are never required by
//! Relift itself and are invoked only when explicitly supplied by the user.

use std::path::PathBuf;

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

    /// Check if PhotoRec is available
    pub fn is_available(&self) -> bool {
        std::process::Command::new(&self.config.command)
            .arg("/help")
            .output()
            .map(|o| o.status.success())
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

    /// Check if TSK is available
    pub fn is_available(&self) -> bool {
        std::process::Command::new(&self.config.command)
            .arg("-V")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
}

/// ddrescue wrapper
pub struct DdrescueTool {
    pub config: ToolConfig,
}

impl DdrescueTool {
    pub fn new(ddrescue_path: PathBuf) -> Self {
        Self {
            config: ToolConfig {
                name: "ddrescue".to_string(),
                command: ddrescue_path.to_string_lossy().to_string(),
                args: vec![],
                env: std::collections::HashMap::new(),
                timeout_seconds: 7200,
            },
        }
    }

    pub fn is_available(&self) -> bool {
        std::process::Command::new(&self.config.command)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
}
