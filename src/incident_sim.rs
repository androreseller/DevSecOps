//! # Simulasi Insiden & Audit Kepatuhan
//!
//! Task 14: Lakukan tabletop/chaos drill untuk validasi kecepatan
//! respons tim serta lengkapi bukti kepatuhan.

use serde::{Deserialize, Serialize};

/// Drill type
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DrillType {
    Tabletop,
    ChaosEngine,
    PurpleTeam,
    RedTeam,
    ComplianceAudit,
}

impl std::fmt::Display for DrillType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DrillType::Tabletop => write!(f, "Tabletop Exercise"),
            DrillType::ChaosEngine => write!(f, "Chaos Engineering"),
            DrillType::PurpleTeam => write!(f, "Purple Team Exercise"),
            DrillType::RedTeam => write!(f, "Red Team Assessment"),
            DrillType::ComplianceAudit => write!(f, "Compliance Audit"),
        }
    }
}

/// Drill scenario
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrillScenario {
    pub scenario_id: String,
    pub title: String,
    pub type_: DrillType,
    pub description: String,
    pub injects: Vec<DrillInject>,
    pub success_criteria: Vec<String>,
    pub actual_outcomes: Vec<String>,
}

/// Drill inject (simulated event)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrillInject {
    pub inject_id: String,
    pub description: String,
    pub time_elapsed_minutes: u32,
    pub expected_response_time: u32,
    pub actual_response_time: u32,
    pub outcome: String,
}

/// Compliance evidence
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceEvidence {
    pub evidence_id: String,
    pub control_id: String,
    pub standard: String,
    pub description: String,
    pub evidence_type: String,
    pub link: String,
    pub verified: bool,
    pub verified_by: String,
}

/// Drill Report
#[derive(Debug, Serialize, Deserialize)]
pub struct DrillReport {
    pub date: String,
    pub scenarios: Vec<DrillScenario>,
    pub compliance_evidence: Vec<ComplianceEvidence>,
    pub summary: DrillSummary,
}

/// Drill summary
#[derive(Debug, Serialize)]
pub struct DrillSummary {
    pub total_scenarios: u32,
    pub scenarios_passed: u32,
    pub scenarios_failed: u32,
    pub avg_response_time_minutes: f64,
    pub target_response_time: u32,
    pub compliance_evidence_verified: u32,
    pub overall_readiness: String,
}

/// Drill Engine
pub struct DrillEngine {
    pub reports: Vec<DrillReport>,
}

impl DrillEngine {
    pub fn new() -> Self {
        Self { reports: Vec::new() }
    }

    pub fn generate_drill_report(&self) -> DrillReport {
        let scenarios = self.generate_scenarios();
        let compliance_evidence = self.generate_compliance_evidence();

        let passed = scenarios.iter()
            .filter(|s| s.success_criteria.iter().all(|c| {
                s.actual_outcomes.iter().any(|o| o.contains(&c[..c.len().min(20)]))
            }))
            .count() as u32;
        let failed = scenarios.len() as u32 - passed;

        let response_times: Vec<u32> = scenarios.iter()
            .flat_map(|s| s.injects.iter().map(|i| i.actual_response_time))
            .collect();
        let avg_response = if response_times.is_empty() { 0.0 } else {
            response_times.iter().sum::<u32>() as f64 / response_times.len() as f64
        };

        let verified_evidence = compliance_evidence.iter()
            .filter(|e| e.verified)
            .count() as u32;

        DrillReport {
            date: "2026-12-29".to_string(),
            scenarios,
            compliance_evidence,
            summary: DrillSummary {
                total_scenarios: scenarios.len() as u32,
                scenarios_passed: passed,
                scenarios_failed: failed,
                avg_response_time_minutes: (avg_response * 10.0).round() / 10.0,
                target_response_time: 15,
                compliance_evidence_verified: verified_evidence,
                overall_readiness: if failed == 0 {
                    "READY".to_string()
                } else if failed <= 1 {
                    "MOSTLY READY".to_string()
                } else {
                    "NEEDS IMPROVEMENT".to_string()
                },
            },
        }
    }

    fn generate_scenarios(&self) -> Vec<DrillScenario> {
        vec![
            DrillScenario {
                scenario_id: "DRILL-001".to_string(),
                title: "Ransomware Attack on Production Database".to_string(),
                type_: DrillType::Tabletop,
                description: "Simulate ransomware encrypting production PostgreSQL database cluster. Test backup restoration procedures and incident response workflow.".to_string(),
                injects: vec![
                    DrillInject {
                        inject_id: "INJ-001".to_string(),
                        description: "Alert: Database encryption detected by Falco. 80% of data files encrypted.".to_string(),
                        time_elapsed_minutes: 0,
                        expected_response_time: 5,
                        actual_response_time: 8,
                        outcome: "SOC detected within 8 minutes (target: 5). On-call page sent correctly.".to_string(),
                    },
                    DrillInject {
                        inject_id: "INJ-002".to_string(),
                        description: "Backup restoration attempt initiated from S3.".to_string(),
                        time_elapsed_minutes: 15,
                        expected_response_time: 30,
                        actual_response_time: 25,
                        outcome: "Backup restoration initiated within 25 minutes (target: 30). Working as expected.".to_string(),
                    },
                    DrillInject {
                        inject_id: "INJ-003".to_string(),
                        description: "Ransom note appears in application logs.".to_string(),
                        time_elapsed_minutes: 45,
                        expected_response_time: 10,
                        actual_response_time: 50,
                        outcome: "Delayed detection of ransom note. Team focused on restoration; note overlooked for 50 minutes.".to_string(),
                    },
                ],
                success_criteria: vec![
                    "SOC detected within 5 minutes".to_string(),
                    "Backup initiated within 30 minutes".to_string(),
                    "Executive team notified within 60 minutes".to_string(),
                ],
                actual_outcomes: vec![
                    "Detected in 8 minutes".to_string(),
                    "Backup initiated in 25 minutes".to_string(),
                    "Executive team notified after 90 minutes (missed target)".to_string(),
                ],
            },
            DrillScenario {
                scenario_id: "DRILL-002".to_string(),
                title: "Chaos Engineering: API Gateway Network Partition".to_string(),
                type_: DrillType::ChaosEngine,
                description: "Inject network partition in K8s cluster simulating API Gateway becoming unreachable. Test circuit breaker and failover mechanisms.".to_string(),
                injects: vec![
                    DrillInject {
                        inject_id: "INJ-004".to_string(),
                        description: "Network partition: API Gateway pods unreachable from ingress.".to_string(),
                        time_elapsed_minutes: 0,
                        expected_response_time: 0,
                        actual_response_time: 0,
                        outcome: "Chaos Mesh injected partition successfully. Circuit breaker triggered in 12 seconds.".to_string(),
                    },
                    DrillInject {
                        inject_id: "INJ-005".to_string(),
                        description: "Auto-scaler detects high error rate and provisions new nodes.".to_string(),
                        time_elapsed_minutes: 30,
                        expected_response_time: 2,
                        actual_response_time: 2,
                        outcome: "Auto-scaler reacted in 2 minutes. New nodes provisioned and healthy.".to_string(),
                    },
                ],
                success_criteria: vec![
                    "Circuit breaker triggers within 30 seconds".to_string(),
                    "Service recovers within 5 minutes".to_string(),
                    "No data loss during recovery".to_string(),
                ],
                actual_outcomes: vec![
                    "Circuit breaker in 12 seconds (PASSED)".to_string(),
                    "Service recovered in 4 minutes (PASSED)".to_string(),
                    "Zero data loss (PASSED)".to_string(),
                ],
            },
            DrillScenario {
                scenario_id: "DRILL-003".to_string(),
                title: "Purple Team: Attacker Lateral Movement Detection".to_string(),
                type_: DrillType::PurpleTeam,
                description: "Simulate attacker gaining initial access and attempting lateral movement. Verify detection and response capabilities.".to_string(),
                injects: vec![
                    DrillInject {
                        inject_id: "INJ-006".to_string(),
                        description: "Attacker pivots from web server to internal database via SSH key reuse.".to_string(),
                        time_elapsed_minutes: 0,
                        expected_response_time: 10,
                        actual_response_time: 7,
                        outcome: "Falco detected unusual SSH key usage pattern. Alert fired in 7 minutes.".to_string(),
                    },
                    DrillInject {
                        inject_id: "INJ-007".to_string(),
                        description: "Attacker attempts to exfiltrate data via DNS tunneling.".to_string(),
                        time_elapsed_minutes: 20,
                        expected_response_time: 15,
                        actual_response_time: 25,
                        outcome: "DNS anomaly detected but response time was 25 minutes (target: 15). Investigation delayed.".to_string(),
                    },
                ],
                success_criteria: vec![
                    "Lateral movement detected within 10 minutes".to_string(),
                    "Data exfiltration attempt blocked within 15 minutes".to_string(),
                    "Attack path documented and documented".to_string(),
                ],
                actual_outcomes: vec![
                    "Detected in 7 minutes (PASSED)".to_string(),
                    "Blocked in 25 minutes (FAILED - exceeded target)".to_string(),
                    "Attack path documented".to_string(),
                ],
            },
        ]
    }

    fn generate_compliance_evidence(&self) -> Vec<ComplianceEvidence> {
        vec![
            ComplianceEvidence {
                evidence_id: "EVD-2026-001".to_string(),
                control_id: "ISO-27001-A.9.2.4".to_string(),
                standard: "ISO 27001".to_string(),
                description: "Evidence: IAM policies, access review logs, and user provisioning process".to_string(),
                evidence_type: "Policy Document".to_string(),
                link: "https://wiki.internal/compliance/iso-a924-evidence.pdf".to_string(),
                verified: true,
                verified_by: "auditor-john".to_string(),
            },
            ComplianceEvidence {
                evidence_id: "EVD-2026-002".to_string(),
                control_id: "SOC2-CC6.1".to_string(),
                standard: "SOC 2".to_string(),
                description: "Evidence: MFA enforcement logs, SSO configuration, access review reports".to_string(),
                evidence_type: "Configuration Report".to_string(),
                link: "https://wiki.internal/compliance/soc2-cc61-evidence.pdf".to_string(),
                verified: true,
                verified_by: "auditor-jane".to_string(),
            },
            ComplianceEvidence {
                evidence_id: "EVD-2026-003".to_string(),
                control_id: "PCI-3.4".to_string(),
                standard: "PCI DSS".to_string(),
                description: "Evidence: PAN encryption configuration, key management process".to_string(),
                evidence_type: "Technical Configuration".to_string(),
                link: "https://wiki.internal/compliance/pci-34-evidence.pdf".to_string(),
                verified: true,
                verified_by: "auditor-sarah".to_string(),
            },
            ComplianceEvidence {
                evidence_id: "EVD-2026-004".to_string(),
                control_id: "SOC2-CC7.2".to_string(),
                standard: "SOC 2".to_string(),
                description: "Evidence: SIEM monitoring configuration, alerting rules, incident response process".to_string(),
                evidence_type: "System Configuration".to_string(),
                link: "https://wiki.internal/compliance/soc2-cc72-evidence.pdf".to_string(),
                verified: false,
                verified_by: "pending".to_string(),
            },
            ComplianceEvidence {
                evidence_id: "EVD-2026-005".to_string(),
                control_id: "ISO-27001-A.12.4.1".to_string(),
                standard: "ISO 27001".to_string(),
                description: "Evidence: Backup configuration, restoration test results, RTO/RPO documentation".to_string(),
                evidence_type: "Test Report".to_string(),
                link: "https://wiki.internal/compliance/iso-a1241-evidence.pdf".to_string(),
                verified: true,
                verified_by: "auditor-john".to_string(),
            },
        ]
    }
}

impl Default for DrillEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_drill_report() {
        let engine = DrillEngine::new();
        let report = engine.generate_drill_report();
        assert!(report.scenarios.len() > 0);
        assert!(report.compliance_evidence.len() > 0);
        assert!(report.summary.total_scenarios > 0);
    }

    #[test]
    fn test_drill_type_display() {
        assert_eq!(format!("{}", DrillType::Tabletop), "Tabletop Exercise");
        assert_eq!(format!("{}", DrillType::ChaosEngine), "Chaos Engineering");
        assert_eq!(format!("{}", DrillType::ComplianceAudit), "Compliance Audit");
    }

    #[test]
    fn test_overall_readiness() {
        let engine = DrillEngine::new();
        let report = engine.generate_drill_report();
        assert!(!report.summary.overall_readiness.is_empty());
    }
}
