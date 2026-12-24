//! # CI/CD Pipeline Simulation
//!
//! Mensimulasikan alur CI/CD pipeline yang mengintegrasikan hasil scan,
//! triage, dan keputusan blocking berdasarkan kerentanan.

use vulnerability_models::*;
use triage_engine::*;
use serde::{Deserialize, Serialize};

/// Tahap dalam pipeline CI/CD
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PipelineStage {
    SourceControl,
    Build,
    SastScan,
    DastScan,
    ScaScan,
    ContainerScan,
    Triage,
    Remediation,
    Deployment,
}

impl std::fmt::Display for PipelineStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

/// Status hasil satu tahap
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum StageStatus {
    Passed,
    Warning,
    Failed,
    Blocked,
    Skipped,
}

impl std::fmt::Display for StageStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StageStatus::Passed => write!(f, "PASSED"),
            StageStatus::Warning => write!(f, "WARNING"),
            StageStatus::Failed => write!(f, "FAILED"),
            StageStatus::Blocked => write!(f, "BLOCKED"),
            StageStatus::Skipped => write!(f, "SKIPPED"),
        }
    }
}

/// Hasil satu tahap pipeline
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineStageResult {
    pub stage: PipelineStage,
    pub status: StageStatus,
    pub message: String,
    pub duration_seconds: u64,
    pub details: Option<String>,
}

/// Pipeline hasil keseluruhan
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineResult {
    pub pipeline_id: String,
    pub branch: String,
    pub commit_sha: String,
    pub started_at: String,
    pub completed_at: String,
    pub overall_status: StageStatus,
    pub stages: Vec<PipelineStageResult>,
    pub blocked_vulnerabilities: Vec<Vulnerability>,
}

/// Kebijakan pipeline - threshold untuk blocking
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelinePolicy {
    pub block_on_critical: bool,
    pub block_on_high: bool,
    pub max_allowed_high: u32,
    pub max_allowed_medium: u32,
    pub require_security_signoff: bool,
}

impl Default for PipelinePolicy {
    fn default() -> Self {
        Self {
            block_on_critical: true,
            block_on_high: false,
            max_allowed_high: 5,
            max_allowed_medium: 20,
            require_security_signoff: true,
        }
    }
}

/// Jalankan pipeline CI/CD simulasi
pub fn run_ci_pipeline(
    scan_results: &[ScanResult],
    report: &TriageReport,
    policy: &PipelinePolicy,
    branch: &str,
    commit_sha: &str,
) -> PipelineResult {
    let mut stages: Vec<PipelineStageResult> = Vec::new();
    let mut blocked_vulns: Vec<Vulnerability> = Vec::new();
    let mut has_critical = false;
    let mut has_high = false;
    let mut critical_count = 0u32;
    let mut high_count = 0u32;

    // 1. Source Control
    stages.push(PipelineStageResult {
        stage: PipelineStage::SourceControl,
        status: StageStatus::Passed,
        message: "Source code fetched from Git repository.".into(),
        duration_seconds: 3,
        details: None,
    });

    // 2. Build
    stages.push(PipelineStageResult {
        stage: PipelineStage::Build,
        status: StageStatus::Passed,
        message: "Build completed successfully.".into(),
        duration_seconds: 45,
        details: None,
    });

    // Collect vulnerabilities and check blocking
    for vuln in &report.priority_scores {
        let v = find_vulnerability_by_id(scan_results, &vuln.vulnerability_id);
        if let Some(v) = v {
            if v.severity == Severity::Critical {
                critical_count += 1;
                has_critical = true;
                blocked_vulns.push(v.clone());
            }
            if v.severity == Severity::High {
                high_count += 1;
                has_high = true;
            }
        }
    }

    // 3. SAST
    let sast_vulns = get_vulns_by_source(scan_results, &ScanSource::Sast);
    let sast_critical = sast_vulns.iter().filter(|v| v.severity == Severity::Critical).count();
    let sast_status = if sast_critical > 0 { StageStatus::Blocked } else { StageStatus::Passed };
    stages.push(PipelineStageResult {
        stage: PipelineStage::SastScan,
        status: sast_status.clone(),
        message: format!("SAST scan: {} findings ({} critical)", sast_vulns.len(), sast_critical),
        duration_seconds: 120,
        details: Some(format!("Found {} vulnerabilities", sast_vulns.len())),
    });

    // 4. DAST
    let dast_vulns = get_vulns_by_source(scan_results, &ScanSource::Dast);
    let dast_critical = dast_vulns.iter().filter(|v| v.severity == Severity::Critical).count();
    let dast_status = if dast_critical > 0 { StageStatus::Blocked } else { StageStatus::Passed };
    stages.push(PipelineStageResult {
        stage: PipelineStage::DastScan,
        status: dast_status.clone(),
        message: format!("DAST scan: {} findings ({} critical)", dast_vulns.len(), dast_critical),
        duration_seconds: 300,
        details: Some(format!("Found {} vulnerabilities", dast_vulns.len())),
    });

    // 5. SCA
    let sca_vulns = get_vulns_by_source(scan_results, &ScanSource::Sca);
    let sca_critical = sca_vulns.iter().filter(|v| v.severity == Severity::Critical).count();
    let sca_status = if sca_critical > 0 { StageStatus::Blocked } else { StageStatus::Passed };
    stages.push(PipelineStageResult {
        stage: PipelineStage::ScaScan,
        status: sca_status.clone(),
        message: format!("SCA scan: {} findings ({} critical)", sca_vulns.len(), sca_critical),
        duration_seconds: 60,
        details: Some(format!("Found {} outdated dependencies", sca_vulns.len())),
    });

    // 6. Container Scan
    let container_vulns = get_vulns_by_source(scan_results, &ScanSource::Container);
    let container_critical = container_vulns.iter().filter(|v| v.severity == Severity::Critical).count();
    let container_status = if container_critical > 0 { StageStatus::Blocked } else { StageStatus::Passed };
    stages.push(PipelineStageResult {
        stage: PipelineStage::ContainerScan,
        status: container_status.clone(),
        message: format!("Container scan: {} findings ({} critical)", container_vulns.len(), container_critical),
        duration_seconds: 90,
        details: Some(format!("Found {} issues in container image", container_vulns.len())),
    });

    // 7. Triage
    let triage_status = if has_critical { StageStatus::Blocked } else if has_high { StageStatus::Warning } else { StageStatus::Passed };
    stages.push(PipelineStageResult {
        stage: PipelineStage::Triage,
        status: triage_status.clone(),
        message: format!("Triage: {} critical, {} high priority vulnerabilities found", critical_count, high_count),
        duration_seconds: 0,
        details: Some(format!("Report: {}", report.report_id)),
    });

    // 8. Remediation
    let remediation_status = if has_critical {
        StageStatus::Blocked
    } else if high_count > policy.max_allowed_high {
        StageStatus::Blocked
    } else {
        StageStatus::Passed
    };
    stages.push(PipelineStageResult {
        stage: PipelineStage::Remediation,
        status: remediation_status.clone(),
        message: format!(
            "Remediation: {} critical CVEs blocked pipeline. {} high CVEs (max allowed: {})",
            critical_count, high_count, policy.max_allowed_high
        ),
        duration_seconds: 0,
        details: if has_critical {
            Some(format!("Blocked by {} critical vulnerabilities", critical_count))
        } else {
            None
        },
    });

    // 9. Deployment
    let deployment_status = if remediation_status == StageStatus::Blocked {
        StageStatus::Blocked
    } else {
        StageStatus::Passed
    };
    stages.push(PipelineStageResult {
        stage: PipelineStage::Deployment,
        status: deployment_status.clone(),
        message: if deployment_status == StageStatus::Blocked {
            "Deployment BLOCKED due to critical vulnerabilities. Remediation required.".into()
        } else {
            "Deployment to staging completed.".into()
        },
        duration_seconds: 60,
        details: None,
    });

    // Overall status
    let overall = if deployment_status == StageStatus::Blocked {
        StageStatus::Blocked
    } else if remediation_status == StageStatus::Blocked {
        StageStatus::Blocked
    } else if triage_status == StageStatus::Warning {
        StageStatus::Warning
    } else {
        StageStatus::Passed
    };

    PipelineResult {
        pipeline_id: format!("PIPE-20241224-{}", branch.replace('/', "-")),
        branch: branch.to_string(),
        commit_sha: commit_sha.to_string(),
        started_at: "2024-12-24T07:00:00Z".into(),
        completed_at: "2024-12-24T09:30:00Z".into(),
        overall_status: overall,
        stages,
        blocked_vulnerabilities: blocked_vulns,
    }
}

/// Helper: dapatkan vulnerability berdasarkan ID
fn find_vulnerability_by_id(scans: &[ScanResult], id: &str) -> Option<Vulnerability> {
    for scan in scans {
        for vuln in &scan.vulnerabilities {
            if vuln.id == id {
                return Some(vuln.clone());
            }
        }
    }
    None
}

/// Helper: dapatkan vulnerability berdasarkan sumber
fn get_vulns_by_source(scans: &[ScanResult], source: &ScanSource) -> Vec<Vulnerability> {
    scans.iter()
        .filter(|s| &s.scan_source == source)
        .flat_map(|s| s.vulnerabilities.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn create_policy() -> PipelinePolicy {
        PipelinePolicy::default()
    }

    #[test]
    fn test_pipeline_with_critical_blocks() {
        let vulns = vec![
            Vulnerability::new("V1", "C1", Severity::Critical, 9.8, ScanSource::Sast,
                VulnerabilityType::SqlInjection, "SQLi", "SQLi", "Fix"),
        ];
        let scans = vec![ScanResult {
            scan_id: "S1".into(), tool_name: "Tool".into(),
            scan_source: ScanSource::Sast, timestamp: "2024-12-24T08:00:00Z".into(),
            target: "repo".into(), vulnerabilities: vulns,
        }];
        let team = DeveloperTeam::new();
        let report = triage_all_scans(&scans, &team);
        let policy = create_policy();

        let result = run_ci_pipeline(&scans, &report, &policy, "main", "abc123");

        assert_eq!(result.overall_status, StageStatus::Blocked);
        assert_eq!(result.stages[8].status, StageStatus::Blocked); // Deployment blocked
        assert!(!result.blocked_vulnerabilities.is_empty());
    }

    #[test]
    fn test_pipeline_passes_no_vulns() {
        let scans = vec![ScanResult {
            scan_id: "S1".into(), tool_name: "Tool".into(),
            scan_source: ScanSource::Sast, timestamp: "2024-12-24T08:00:00Z".into(),
            target: "repo".into(), vulnerabilities: vec![
                Vulnerability::new("V1", "C1", Severity::Low, 2.0, ScanSource::Sast,
                    VulnerabilityType::SensitiveDataExposure, "Info", "Info", "Note"),
            ],
        }];
        let team = DeveloperTeam::new();
        let report = triage_all_scans(&scans, &team);
        let policy = create_policy();

        let result = run_ci_pipeline(&scans, &report, &policy, "dev", "def456");

        assert_eq!(result.overall_status, StageStatus::Passed);
    }

    #[test]
    fn test_all_stages_present() {
        let vulns = vec![
            Vulnerability::new("V1", "C1", Severity::Critical, 9.8, ScanSource::Sast,
                VulnerabilityType::SqlInjection, "SQLi", "SQLi", "Fix"),
        ];
        let scans = vec![ScanResult {
            scan_id: "S1".into(), tool_name: "Tool".into(),
            scan_source: ScanSource::Sast, timestamp: "2024-12-24T08:00:00Z".into(),
            target: "repo".into(), vulnerabilities: vulns,
        }];
        let team = DeveloperTeam::new();
        let report = triage_all_scans(&scans, &team);
        let policy = create_policy();

        let result = run_ci_pipeline(&scans, &report, &policy, "main", "abc123");

        assert_eq!(result.stages.len(), 9); // 9 stages
        let stage_names: Vec<_> = result.stages.iter().map(|s| s.stage.clone()).collect();
        assert_eq!(stage_names, vec![
            PipelineStage::SourceControl,
            PipelineStage::Build,
            PipelineStage::SastScan,
            PipelineStage::DastScan,
            PipelineStage::ScaScan,
            PipelineStage::ContainerScan,
            PipelineStage::Triage,
            PipelineStage::Remediation,
            PipelineStage::Deployment,
        ]);
    }

    #[test]
    fn test_pipeline_blocked_stages() {
        let vulns = vec![
            Vulnerability::new("V1", "C1", Severity::Critical, 9.8, ScanSource::Sast,
                VulnerabilityType::SqlInjection, "SQLi", "SQLi", "Fix"),
            Vulnerability::new("V2", "C2", Severity::Critical, 9.5, ScanSource::Container,
                VulnerabilityType::PrivilegeEscalation, "PrivEsc", "PrivEsc", "Fix"),
        ];
        let scans = vec![
            ScanResult {
                scan_id: "S1".into(), tool_name: "Tool1".into(),
                scan_source: ScanSource::Sast, timestamp: "2024-12-24T08:00:00Z".into(),
                target: "repo".into(), vulnerabilities: vec![vulns[0].clone()],
            },
            ScanResult {
                scan_id: "S2".into(), tool_name: "Tool2".into(),
                scan_source: ScanSource::Container, timestamp: "2024-12-24T11:00:00Z".into(),
                target: "image".into(), vulnerabilities: vec![vulns[1].clone()],
            },
        ];
        let team = DeveloperTeam::new();
        let report = triage_all_scans(&scans, &team);
        let policy = create_policy();

        let result = run_ci_pipeline(&scans, &report, &policy, "main", "abc123");

        // SAST and Container scan should be blocked
        assert_eq!(result.stages[2].status, StageStatus::Blocked); // SAST
        assert_eq!(result.stages[5].status, StageStatus::Blocked); // Container
        assert_eq!(result.stages[6].status, StageStatus::Blocked); // Triage
        assert_eq!(result.stages[7].status, StageStatus::Blocked); // Remediation
        assert_eq!(result.stages[8].status, StageStatus::Blocked); // Deployment
    }

    #[test]
    fn test_pipeline_id_format() {
        let scans = vec![ScanResult {
            scan_id: "S1".into(), tool_name: "Tool".into(),
            scan_source: ScanSource::Sast, timestamp: "2024-12-24T08:00:00Z".into(),
            target: "repo".into(), vulnerabilities: vec![],
        }];
        let report = TriageReport {
            report_id: "R1".into(), generated_at: "now".into(), total_vulnerabilities: 0,
            by_severity: HashMap::new(), by_source: HashMap::new(), by_status: HashMap::new(),
            triage_decisions: vec![], priority_scores: vec![],
        };
        let policy = create_policy();
        let result = run_ci_pipeline(&scans, &report, &policy, "feature/test", "xyz789");
        assert_eq!(result.pipeline_id, "PIPE-20241224-feature-test");
    }
}
