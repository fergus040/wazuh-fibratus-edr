//! Optional YAML configuration loader (`--config /etc/fibratus/fibratus.yml`).

use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FibratusConfig {
    pub output: Option<String>,
    pub rotate_mb: Option<u64>,
    pub ebpf_obj: Option<String>,
    pub high_signal: Option<bool>,
    #[serde(default)]
    pub excluded_comms: Vec<String>,
}

impl FibratusConfig {
    /// Loads configuration from a YAML file.
    pub fn from_file(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let content = fs::read_to_string(path)?;
        let cfg: Self = serde_yaml::from_str(&content)?;
        Ok(cfg)
    }
}
