//! Voluntary limits for a single peer.
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub handle: String,
    pub enabled: bool,
    pub cpu_percent: u8,
    pub ram_mib: u64,
    pub storage_mib: u64,
    pub upload_kib_per_sec: u64,
    pub download_kib_per_sec: u64,
}
impl Settings {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.handle.trim().is_empty() && self.handle.chars().count() <= 40,
            "Handle must contain 1–40 characters"
        );
        ensure!(self.cpu_percent <= 100, "CPU offer must be 0–100 percent");
        ensure!(
            self.ram_mib <= 1_048_576 && self.storage_mib <= 1_073_741_824,
            "Resource offer exceeds preview limits"
        );
        ensure!(
            self.upload_kib_per_sec <= 1_073_741_824 && self.download_kib_per_sec <= 1_073_741_824,
            "Bandwidth offer exceeds preview limits"
        );
        Ok(())
    }
}
