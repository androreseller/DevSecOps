//! Shared data models for the DevSecOps Patch Management & Rotasi Secrets simulator

use serde::{Deserialize, Serialize};
use chrono::{DateTime, Utc};
use uuid::Uuid;

// ============================================================
// BASE IMAGE MODELS
// ============================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaseImage {
    pub id: String,
    pub name: String,
    pub current_tag: String,
    pub latest_tag: String,
    pub registry: String,
    pub vulnerabilities: Vec<VulnerabilityEntry>,
    pub last_scanned: DateTime<Utc>,
    pub status: ImageStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ImageStatus {
    Outdated,
    Vulnerable,
    Patched,
    UpToDate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerabilityEntry {
    pub cve_id: String,
    pub severity: SeverityLevel,
    pub package: String,
    pub current_version: String,
    pub fixed_version: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum SeverityLevel {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl std::fmt::Display for SeverityLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SeverityLevel::Critical => write!(f, "CRITICAL"),
            SeverityLevel::High => write!(f, "HIGH"),
            SeverityLevel::Medium => write!(f, "MEDIUM"),
            SeverityLevel::Low => write!(f, "LOW"),
            SeverityLevel::Info => write!(f, "INFO"),
        }
    }
}

// ============================================================
// VAULT / KMS CREDENTIAL MODELS
// ============================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretEntry {
    pub id: String,
    pub name: String,
    pub secret_type: SecretType,
    pub provider: SecretProvider,
    pub current_version: String,
    pub previous_version: Option<String>,
    pub last_rotated: DateTime<Utc>,
    pub next_rotation: DateTime<Utc>,
    pub rotation_policy: RotationPolicy,
    pub status: SecretStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum SecretType {
    ApiKey,
    DatabasePassword,
    JwtSigningKey,
    TlsCertificate,
    AwsAccessKey,
    Generic,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum SecretProvider {
    HashiCorpVault,
    AwsKms,
    AwsSecretsManager,
    AzureKeyVault,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RotationPolicy {
    pub interval_days: u32,
    pub auto_rotate: bool,
    pub max_versions: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum SecretStatus {
    Active,
    Rotating,
    Expired,
    Revoked,
}

// ============================================================
// REMEDIATION / BUG BOUNTY MODELS
// ============================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFinding {
    pub id: String,
    pub source: FindingSource,
    pub title: String,
    pub description: String,
    pub severity: SeverityLevel,
    pub cwe_id: String,
    pub affected_component: String,
    pub remediation: String,
    pub status: FindingStatus,
    pub discovered_at: DateTime<Utc>,
    pub remediated_at: Option<DateTime<Utc>>,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum FindingSource {
    StaticAnalysis,
    DependencyScan,
    ContainerScan,
    BugBounty,
    ManualAudit,
    IaCScan,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum FindingStatus {
    Open,
    InProgress,
    Remediated,
    FalsePositive,
    AcceptedRisk,
}

// ============================================================
// REPORT MODELS
// ============================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchManagementReport {
    pub run_id: String,
    pub timestamp: DateTime<Utc>,
    pub base_image_results: BaseImageResults,
    pub secret_rotation_results: SecretRotationResults,
    pub remediation_results: RemediationResults,
    pub overall_summary: OverallSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaseImageResults {
    pub images_scanned: u32,
    pub images_updated: u32,
    pub vulnerabilities_found: u32,
    pub vulnerabilities_fixed: u32,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretRotationResults {
    pub secrets_rotated: u32,
    pub secrets_total: u32,
    pub expired_secrets: u32,
    pub rotation_success_rate: f64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationResults {
    pub findings_total: u32,
    pub findings_remediated: u32,
    pub critical_count: u32,
    pub high_count: u32,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverallSummary {
    pub total_checks: u32,
    pub passed: u32,
    pub failed: u32,
    pub overall_status: String,
    pub compliance_score: f64,
}
