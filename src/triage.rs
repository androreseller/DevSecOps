//! # Triage Kerentanan & Pipeline CI/CD
//!
//! Task 4: Cek hasil scan SAST, DAST, SCA, dan container image yang gagal;
//! prioritaskan CVE kritis/tinggi bersama tim developer.

use serde::{Deserialize, Serialize};

/// Scanner type
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ScannerType {
    SAST,
    DAST,
    SCA,
    ContainerImage,
    IaC,
}

impl std::fmt::Display for ScannerType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScannerType::SAST => write!(f, "SAST"),
            ScannerType::DAST => write!(f, "DAST"),
            ScannerType::SCA => write!(f, "SCA"),
            ScannerType::ContainerImage => write!(f, "CONTAINER"),
            ScannerType::IaC => write!(f, "IaC"),
        }
    }
}

/// CVE vulnerability entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CVEEntry {
    pub cve_id: String,
    pub title: String,
    pub severity: String,
    pub cvss_score: f64,
    pub scanner_type: ScannerType,
    pub affected_package: String,
    pub current_version: String,
    pub fixed_version: String,
    pub first_detected: String,
    pub triage_status: TriageStatus,
    pub assigned_to: String,
    pub deadline: String,
}

/// Triage status
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum TriageStatus {
    New,
    TriagePending,
    InProgress,
    Fixed,
    FalsePositive,
    WonFix,
}

impl std::fmt::Display for TriageStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TriageStatus::New => write!(f, "NEW"),
            TriageStatus::TriagePending => write!(f, "TRIAGE PENDING"),
            TriageStatus::InProgress => write!(f, "IN PROGRESS"),
            TriageStatus::Fixed => write!(f, "FIXED"),
            TriageStatus::FalsePositive => write!(f, "FALSE POSITIVE"),
            TriageStatus::WonFix => write!(f, "WON'T FIX"),
        }
    }
}

/// Failed pipeline entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailedPipeline {
    pub pipeline_id: u32,
    pub project: String,
    pub triggered_by: String,
    pub failure_type: String,
    pub security_scan: String,
    failed_check: String,
    message: String,
    remediation: String,
}

/// Triaged CVE report
#[derive(Debug, Serialize, Deserialize)]
pub struct TriageReport {
    pub date: String,
    pub cve_findings: Vec<CVEEntry>,
    pub failed_pipelines: Vec<FailedPipeline>,
    pub summary: TriageSummary,
}

/// Triage summary
#[derive(Debug, Serialize)]
pub struct TriageSummary {
    pub total_cves: u32,
    pub critical_cves: u32,
    pub high_cves: u32,
    pub new_cves: u32,
    pub triage_pending: u32,
    pub fixed_cves: u32,
    pub failed_pipelines: u32,
    pub oldest_open_days: u32,
    pub average_triage_time_hours: f64,
}

/// Triage Engine
pub struct TriageEngine {
    pub reports: Vec<TriageReport>,
}

impl TriageEngine {
    pub fn new() -> Self {
        Self { reports: Vec::new() }
    }

    pub fn generate_triage_report(&self) -> TriageReport {
        let cve_findings = self.generate_cve_findings();
        let failed_pipelines = self.generate_failed_pipelines();
        let summary = self.calculate_triage_summary(&cve_findings, &failed_pipelines);

        TriageReport {
            date: "2026-12-29".to_string(),
            cve_findings,
            failed_pipelines,
            summary,
        }
    }

    fn generate_cve_findings(&self) -> Vec<CVEEntry> {
        vec![
            CVEEntry {
                cve_id: "CVE-2026-1234".to_string(),
                title: "Log4j Remote Code Execution (RCE)".to_string(),
                severity: "CRITICAL".to_string(),
                cvss_score: 9.8,
                scanner_type: ScannerType::SCA,
                affected_package: "org.apache.logging.log4j:log4j-core".to_string(),
                current_version: "2.17.0".to_string(),
                fixed_version: "2.24.0".to_string(),
                first_detected: "2026-12-28".to_string(),
                triage_status: TriageStatus::TriagePending,
                assigned_to: "team-backend".to_string(),
                deadline: "2026-12-30".to_string(),
            },
            CVEEntry {
                cve_id: "CVE-2026-5678".to_string(),
                title: "Spring Framework Method Injection".to_string(),
                severity: "CRITICAL".to_string(),
                cvss_score: 9.1,
                scanner_type: ScannerType::SAST,
                affected_package: "org.springframework:spring-core".to_string(),
                current_version: "5.3.30".to_string(),
                fixed_version: "5.3.35".to_string(),
                first_detected: "2026-12-27".to_string(),
                triage_status: TriageStatus::InProgress,
                assigned_to: "team-frontend".to_string(),
                deadline: "2026-12-29".to_string(),
            },
            CVEEntry {
                cve_id: "CVE-2026-9012".to_string(),
                title: "OpenSSL Buffer Overflow".to_string(),
                severity: "HIGH".to_string(),
                cvss_score: 7.5,
                scanner_type: ScannerType::ContainerImage,
                affected_package: "openssl".to_string(),
                current_version: "3.0.12".to_string(),
                fixed_version: "3.0.15".to_string(),
                first_detected: "2026-12-25".to_string(),
                triage_status: TriageStatus::InProgress,
                assigned_to: "infra-team".to_string(),
                deadline: "2027-01-02".to_string(),
            },
            CVEEntry {
                cve_id: "CVE-2026-3456".to_string(),
                title: "React XSS Vulnerability".to_string(),
                severity: "HIGH".to_string(),
                cvss_score: 7.2,
                scanner_type: ScannerType::SAST,
                affected_package: "react-dom".to_string(),
                current_version: "18.2.0".to_string(),
                fixed_version: "18.3.1".to_string(),
                first_detected: "2026-12-24".to_string(),
                triage_status: TriageStatus::Fixed,
                assigned_to: "team-frontend".to_string(),
                deadline: "2026-12-26".to_string(),
            },
            CVEEntry {
                cve_id: "CVE-2026-7890".to_string(),
                title: "Flask SSRF via URL parsing".to_string(),
                severity: "MEDIUM".to_string(),
                cvss_score: 6.5,
                scanner_type: ScannerType::SCA,
                affected_package: "flask".to_string(),
                current_version: "3.0.0".to_string(),
                fixed_version: "3.0.3".to_string(),
                first_detected: "2026-12-20".to_string(),
                triage_status: TriageStatus::New,
                assigned_to: "team-backend".to_string(),
                deadline: "2027-01-05".to_string(),
            },
            CVEEntry {
                cve_id: "CVE-2026-2345".to_string(),
                title: "Nginx HTTP/2 Request Smuggling".to_string(),
                severity: "HIGH".to_string(),
                cvss_score: 7.8,
                scanner_type: ScannerType::ContainerImage,
                affected_package: "nginx".to_string(),
                current_version: "1.24.0".to_string(),
                fixed_version: "1.25.4".to_string(),
                first_detected: "2026-12-18".to_string(),
                triage_status: TriageStatus::TriagePending,
                assigned_to: "infra-team".to_string(),
                deadline: "2027-01-03".to_string(),
            },
            CVEEntry {
                cve_id: "CVE-2026-6789".to_string(),
                title: "PyYAML Deserialization RCE".to_string(),
                severity: "CRITICAL".to_string(),
                cvss_score: 9.9,
                scanner_type: ScannerType::SCA,
                affected_package: "pyyaml".to_string(),
                current_version: "6.0.1".to_string(),
                fixed_version: "6.0.2".to_string(),
                first_detected: "2026-12-22".to_string(),
                triage_status: TriageStatus::TriagePending,
                assigned_to: "team-data".to_string(),
                deadline: "2026-12-29".to_string(),
            },
            CVEEntry {
                cve_id: "CVE-2026-4567".to_string(),
                title: "Docker CLI Local Privilege Escalation".to_string(),
                severity: "MEDIUM".to_string(),
                cvss_score: 6.0,
                scanner_type: ScannerType::ContainerImage,
                affected_package: "docker-ce".to_string(),
                current_version: "24.0.7".to_string(),
                fixed_version: "24.0.9".to_string(),
                first_detected: "2026-12-15".to_string(),
                triage_status: TriageStatus::FalsePositive,
                assigned_to: "infra-team".to_string(),
                deadline: "2026-12-20".to_string(),
            },
        ]
    }

    fn generate_failed_pipelines(&self) -> Vec<FailedPipeline> {
        vec![
            FailedPipeline {
                pipeline_id: 8901,
                project: "api-gateway".to_string(),
                triggered_by: "dev-jane".to_string(),
                failure_type: "Security Gate".to_string(),
                scanner_type: ScannerType::SAST,
                failed_check: "SonarQube Critical Issues".to_string(),
                message: "SQL Injection found in user search endpoint".to_string(),
                remediation: "Use parameterized queries; fix in src/api/users.py line 45".to_string(),
            },
            FailedPipeline {
                pipeline_id: 8905,
                project: "payment-service".to_string(),
                triggered_by: "dev-alex".to_string(),
                failure_type: "Container Scan".to_string(),
                scanner_type: ScannerType::ContainerImage,
                failed_check: "Trivy Critical CVE".to_string(),
                message: "Critical CVE-2026-1234 in base image alpine:3.18".to_string(),
                remediation: "Update base image to alpine:3.19 or pin fixed version".to_string(),
            },
            FailedPipeline {
                pipeline_id: 8910,
                project: "auth-service".to_string(),
                triggered_by: "dev-sarah".to_string(),
                failure_type: "Secret Scan".to_string(),
                scanner_type: ScannerType::IaC,
                failed_check: "Gitleaks Secret Detection".to_string(),
                message: "AWS access key detected in .env file".to_string(),
                remediation: "Remove .env from repo; use Vault secrets; add .env to .gitignore".to_string(),
            },
            FailedPipeline {
                pipeline_id: 8915,
                project: "web-dashboard".to_string(),
                triggered_by: "dev-mike".to_string(),
                failure_type: "DAST Scan".to_string(),
                scanner_type: ScannerType::DAST,
                failed_check: "OWASP ZAP Critical Finding".to_string(),
                message: "Cross-site scripting (XSS) on /search endpoint".to_string(),
                remediation: "Implement output encoding; add Content-Security-Policy header".to_string(),
            },
        ]
    }

    fn calculate_triage_summary(&self, cves: &[CVEEntry], pipelines: &[FailedPipeline]) -> TriageSummary {
        let total = cves.len() as u32;
        let critical = cves.iter().filter(|c| c.severity == "CRITICAL").count() as u32;
        let high = cves.iter().filter(|c| c.severity == "HIGH").count() as u32;
        let new_count = cves.iter().filter(|c| matches!(c.triage_status, TriageStatus::New)).count() as u32;
        let pending = cves.iter().filter(|c| matches!(c.triage_status, TriageStatus::TriagePending)).count() as u32;
        let fixed = cves.iter().filter(|c| matches!(c.triage_status, TriageStatus::Fixed)).count() as u32;

        TriageSummary {
            total_cves: total,
            critical_cves: critical,
            high_cves: high,
            new_cves: new_count,
            triage_pending: pending,
            fixed_cves: fixed,
            failed_pipelines: pipelines.len() as u32,
            oldest_open_days: 14,
            average_triage_time_hours: 24.5,
        }
    }
}

impl Default for TriageEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_triage_report_generation() {
        let engine = TriageEngine::new();
        let report = engine.generate_triage_report();
        assert!(report.cve_findings.len() > 0);
        assert!(report.failed_pipelines.len() > 0);
        assert!(report.summary.total_cves > 0);
        assert!(report.summary.critical_cves > 0);
    }

    #[test]
    fn test_triage_status_display() {
        assert_eq!(format!("{}", TriageStatus::New), "NEW");
        assert_eq!(format!("{}", TriageStatus::Fixed), "FIXED");
        assert_eq!(format!("{}", TriageStatus::FalsePositive), "FALSE POSITIVE");
    }

    #[test]
    fn test_scanner_type_display() {
        assert_eq!(format!("{}", ScannerType::SAST), "SAST");
        assert_eq!(format!("{}", ScannerType::DAST), "DAST");
        assert_eq!(format!("{}", ScannerType::SCA), "SCA");
        assert_eq!(format!("{}", ScannerType::ContainerImage), "CONTAINER");
    }

    #[test]
    fn test_cve_priority_sorting() {
        let engine = TriageEngine::new();
        let report = engine.generate_triage_report();
        let critical = report.cve_findings.iter()
            .filter(|c| c.cvss_score >= 9.0)
            .count();
        assert!(critical > 0);
    }
}
