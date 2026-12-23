//! What a deep scan reports, on every system

use crate::security::authlog::Login;
use crate::security::findings::Finding;

/// Result of verifying the running programs against the package database
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntegrityReport {
    /// The dpkg database was found (otherwise nothing could be verified). On Windows signatures
    /// take its place, and they are always there
    pub package_db: bool,
    /// Executables whose checksum matched their package
    pub verified: usize,
    /// `(path, package)` of executables whose content differs from the package
    pub modified: Vec<(String, String)>,
    /// Executables in system directories that no package installed
    pub unowned: Vec<String>,
}

/// One autostart / persistence entry found on the system
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryItem {
    pub kind: &'static str,
    pub location: String,
    pub entry: String,
    /// Days since the file was last modified
    pub modified_days: Option<u64>,
}

/// Result of a deep scan
#[derive(Debug, Clone, Default)]
pub struct DeepScanReport {
    pub findings: Vec<Finding>,
    pub inventory: Vec<InventoryItem>,
    /// Locations that exist but could not be read with the current privileges
    pub unreadable: Vec<String>,
    /// Highest pid probed for hidden processes (0 if the probe was skipped)
    pub hidden_probe_max_pid: u32,
    /// Running programs checked against their installation packages
    pub integrity: IntegrityReport,
    /// Authentication logs read for SSH activity
    pub auth_logs: Vec<String>,
    /// Successful SSH logins found in the authentication logs, newest first
    pub ssh_logins: Vec<Login>,
    /// Addresses with failed SSH logins, and the number of failed attempts
    pub ssh_failed_sources: usize,
    pub ssh_failed_attempts: usize,
    pub duration_ms: u128,
}
