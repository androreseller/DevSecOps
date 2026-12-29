//! # Verifikasi Quality & Security Gate Rilis
//!
//! Task 11: Pastikan deployment sore atau jadwal rilis malam
//! sudah lolos seluruh pemeriksaan keamanan.

use serde::{Deserialize, Serialize};

/// Gate status
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GateStatus {
    Pass,
    Fail,
    Warning,
    Skipped,
}

impl std::fmt::Display for GateStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GateStatus::Pass => write!(f, "PASS"),
            GateStatus::Fail => write!(f, "FAIL"),
            GateStatus::Warning => write!(f, "WARNING"),
            GateStatus::Skipped => write!(f, "SKIPPED"),
        }
    }
}

/// Security gate check
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityGateCheck {
    pub check_id: String,
    pub name: String,
    pub category: String,
    pub status: GateStatus,
    pub details: String,
    pub findings_count: u32,
    pub blocked_by: Vec<String>,
}

/// Release candidate
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseCandidate {
    pub version: String,
    pub branch: String,
    pub commit_sha: String,
    pub author: String,
    pub created_at: String,
    pub scheduled_deploy: String,
    pub environment: String,
}

/// Release Security Report
#[derive(Debug, Serialize, Deserialize)]
pub struct ReleaseSecurityReport {
    pub date: String,
    pub release_candidate: ReleaseCandidate,
    pub gate_checks: Vec<SecurityGateCheck>,
    pub summary: ReleaseSummary,
}

/// Release summary
#[derive(Debug, Serialize)]
pub struct ReleaseSummary {
    pub total_checks: u32,
    pub passed: u32,
    pub failed: u32,
    pub warnings: u32,
    pub can_release: bool,
    pub blockers: Vec<String>,
    pub approval_status: String,
}

/// Release Gate Engine
pub struct ReleaseGateEngine {
    pub reports: Vec<ReleaseSecurityReport>,
}

impl ReleaseGateEngine {
    pub fn new() -> Self {
        Self { reports: Vec::new() }
    }

    pub fn generate_release_report(&self, release: &ReleaseCandidate) -> ReleaseSecurityReport {
        let gate_checks = self.run_all_gates(release);
        let passed = gate_checks.iter().filter(|g| matches!(g.status, GateStatus::Pass)).count() as u32;
        let failed = gate_checks.iter().filter(|g| matches!(g.status, GateStatus::Fail)).count() as u32;
        let warnings = gate_checks.iter().filter(|g| matches!(g.status, GateStatus::Warning)).count() as u32;
        let blockers: Vec<String> = gate_checks.iter()
            .filter(|g| matches!(g.status, GateStatus::Fail))
            .map(|g| format!("{}: {}", g.check_id, g.name))
            .collect();
        let can_release = failed == 0;

        ReleaseSecurityReport {
            date: "2026-12-29".to_string(),
            release_candidate: release.clone(),
            gate_checks,
            summary: ReleaseSummary {
                total_checks: gate_checks.len() as u32,
                passed,
                failed,
                warnings,
                can_release,
                blockers,
                approval_status: if can_release { "APPROVED" } else { "BLOCKED" }.to_string(),
            },
        }
    }

    fn run_all_gates(&self, release: &ReleaseCandidate) -> Vec<SecurityGateCheck> {
        vec![
            SecurityGateCheck {
                check_id: "GATE-01".to_string(),
                name: "SAST Scan (SonarQube)".to_string(),
                category: "Static Analysis".to_string(),
                status: GateStatus::Pass,
                details: "No critical or high severity issues found. 2 medium issues accepted with risk waiver.".to_string(),
                findings_count: 2,
                blocked_by: Vec::new(),
            },
            SecurityGateCheck {
                check_id: "GATE-02".to_string(),
                name: "DAST Scan (OWASP ZAP)".to_string(),
                category: "Dynamic Analysis".to_string(),
                status: GateStatus::Pass,
                details: "Automated DAST scan completed on staging environment. No XSS, SQLi, or CSRF findings.".to_string(),
                findings_count: 0,
                blocked_by: Vec::new(),
            },
            SecurityGateCheck {
                check_id: "GATE-03".to_string(),
                name: "SCA Scan (Dependabot/Trivy)".to_string(),
                category: "Dependency Scan".to_string(),
                status: GateStatus::Pass,
                details: "All dependencies up-to-date. No known CVEs in dependency tree.".to_string(),
                findings_count: 0,
                blocked_by: Vec::new(),
            },
            SecurityGateCheck {
                check_id: "GATE-04".to_string(),
                name: "Container Image Scan (Trivy)".to_string(),
                category: "Container Security".to_string(),
                status: GateStatus::Warning,
                details: "Base image alpine:3.18 has 3 medium CVEs. Consider upgrading to alpine:3.19.".to_string(),
                findings_count: 3,
                blocked_by: Vec::new(),
            },
            SecurityGateCheck {
                check_id: "GATE-05".to_string(),
                name: "Secret Detection (Gitleaks)".to_string(),
                category: "Secrets Management".to_string(),
                status: GateStatus::Pass,
                details: "No secrets, API keys, or passwords detected in codebase.".to_string(),
                findings_count: 0,
                blocked_by: Vec::new(),
            },
            SecurityGateCheck {
                check_id: "GATE-06".to_string(),
                name: "IaC Scan (TFSec/Checkov)".to_string(),
                category: "Infrastructure as Code".to_string(),
                status: GateStatus::Fail,
                details: "Security group allows SSH from 0.0.0.0/0 in terraform/network.tf".to_string(),
                findings_count: 1,
                blocked_by: vec!["Security group rule in network.tf".to_string()],
            },
            SecurityGateCheck {
                check_id: "GATE-07".to_string(),
                name: "Kubernetes Manifest Check (Kube-Bench)".to_string(),
                category: "Kubernetes Security".to_string(),
                status: GateStatus::Pass,
                details: "All manifests pass CIS Kubernetes Benchmark Level 1 checks.".to_string(),
                findings_count: 0,
                blocked_by: Vec::new(),
            },
            SecurityGateCheck {
                check_id: "GATE-08".to_string(),
                name: "License Compliance Check".to_string(),
                category: "License Compliance".to_string(),
                status: GateStatus::Pass,
                details: "All dependencies use approved licenses (MIT, Apache 2.0, BSD-2).".to_string(),
                findings_count: 0,
                blocked_by: Vec::new(),
            },
            SecurityGateCheck {
                check_id: "GATE-09".to_string(),
                name: "API Security Headers Check".to_string(),
                category: "API Security".to_string(),
                status: GateStatus::Warning,
                details: "X-Content-Type-Options header missing in /api/v2 endpoint.".to_string(),
                findings_count: 1,
                blocked_by: Vec::new(),
            },
            SecurityGateCheck {
                check_id: "GATE-10".to_string(),
                name: "Penetration Test (Manual)".to_string(),
                category: "Penetration Testing".to_string(),
                status: GateStatus::Skipped,
                details: "Scheduled for next week. Previous pentest (2026-12-15) had no critical findings.".to_string(),
                findings_count: 0,
                blocked_by: Vec::new(),
            },
        ]
    }
}

impl Default for ReleaseGateEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_release_report() {
        let engine = ReleaseGateEngine::new();
        let release = ReleaseCandidate {
            version: "v2.3.1".to_string(),
            branch: "main".to_string(),
            commit_sha: "abc123def456".to_string(),
            author: "dev-lead".to_string(),
            created_at: "2026-12-29".to_string(),
            scheduled_deploy: "2026-12-29 18:00 UTC".to_string(),
            environment: "production".to_string(),
        };
        let report = engine.generate_release_report(&release);
        assert!(report.gate_checks.len() > 0);
        assert!(report.summary.total_checks > 0);
    }

    #[test]
    fn test_gate_status_display() {
        assert_eq!(format!("{}", GateStatus::Pass), "PASS");
        assert_eq!(format!("{}", GateStatus::Fail), "FAIL");
        assert_eq!(format!("{}", GateStatus::Warning), "WARNING");
    }

    #[test]
    fn test_blocked_release() {
        let engine = ReleaseGateEngine::new();
        let release = ReleaseCandidate {
            version: "v2.3.1".to_string(),
            branch: "main".to_string(),
            commit_sha: "abc123def456".to_string(),
            author: "dev-lead".to_string(),
            created_at: "2026-12-29".to_string(),
            scheduled_deploy: "2026-12-29 18:00 UTC".to_string(),
            environment: "production".to_string(),
        };
        let report = engine.generate_release_report(&release);
        assert!(!report.summary.can_release);
        assert_eq!(report.summary.approval_status, "BLOCKED");
        assert!(!report.summary.blockers.is_empty());
    }
}
