#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(any(test, target_os = "linux"))]
pub mod linux_parsers;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HostMetrics {
    pub interval_seconds: i32,
    pub cpu_usage_pct: f32,
    pub ram_usage_pct: f32,
    pub disk_usage_pct: f32,
    pub disk_read_bps: i64,
    pub disk_write_bps: i64,
    pub load_avg_1m: f32,
    pub services_healthy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq, Ord, PartialOrd)]
pub struct PackageKey {
    pub ecosystem: String,
    pub name: String,
    pub architecture: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
pub struct CollectedPackage {
    pub key: PackageKey,
    pub version: String,
    pub active: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "snake_case")]
pub enum CisRule {
    SshPermitRootLogin,
    CriticalFilePermissions,
    PasswordPolicy,
    LocalFirewall,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, Eq, PartialEq)]
pub struct CisAuditReport {
    pub failed: Vec<CisRule>,
}

/// Platform abstraction isolating OS-specific metric, SBOM, and CIS benchmark collection
/// from the core agent transport loop (MVP: Linux x86_64/aarch64; Windows Server in Phase 2/3).
pub trait PlatformCollector: Send + Sync {
    fn collect_metrics(&mut self, interval_seconds: i32) -> Result<HostMetrics, String>;
    fn collect_packages(&self) -> Result<Vec<CollectedPackage>, String>;
    fn audit_cis(&self) -> Result<CisAuditReport, String>;
}
