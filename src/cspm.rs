//! # Cloud Posture Management (CSPM) & Compliance
//!
//! Task 5: Evaluasi kepatuhan (ISO 27001/SOC 2), cek drift infrastruktur,
//! dan persiapan incident/chaos drill.

use serde::{Deserialize, Serialize};

/// Compliance standard
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ComplianceStandard {
    ISO27001,
    SOC2,
    PCI_DSS,
    HIPAA,
    GDPR,
    NIST80053,
}

impl std::fmt::Display for ComplianceStandard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ComplianceStandard::ISO27001 => write!(f, "ISO 27001"),
            ComplianceStandard::SOC2 => write!(f, "SOC 2 Type II"),
            ComplianceStandard::PCI_DSS => write!(f, "PCI DSS v4.0"),
            ComplianceStandard::HIPAA => write!(f, "HIPAA"),
            ComplianceStandard::GDPR => write!(f, "GDPR"),
            ComplianceStandard::NIST80053 => write!(f, "NIST 800-53"),
        }
    }
}

/// Control status
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ControlStatus {
    Compliant,
    NonCompliant,
    Partial,
    NotApplicable,
    Pending,
}

impl std::fmt::Display for ControlStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ControlStatus::Compliant => write!(f, "COMPLIANT"),
            ControlStatus::NonCompliant => write!(f, "NON-COMPLIANT"),
            ControlStatus::Partial => write!(f, "PARTIAL"),
            ControlStatus::NotApplicable => write!(f, "N/A"),
            ControlStatus::Pending => write!(f, "PENDING"),
        }
    }
}

/// Infrastructure drift finding
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftFinding {
    pub resource_id: String,
    pub resource_type: String,
    pub expected_config: String,
    pub actual_config: String,
    pub drift_severity: String,
}

/// Compliance control check
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceControl {
    pub control_id: String,
    pub standard: ComplianceStandard,
    pub requirement: String,
    pub description: String,
    pub status: ControlStatus,
    pub evidence: String,
    pub gaps: Vec<String>,
}

/// CSPM Report
#[derive(Debug, Serialize, Deserialize)]
pub struct CSPMReport {
    pub date: String,
    pub cloud_providers: Vec<String>,
    pub controls: Vec<ComplianceControl>,
    pub drift_findings: Vec<DriftFinding>,
    pub overall_score: f64,
    pub summary: CSPMSummary,
}

/// CSPM summary
#[derive(Debug, Serialize)]
pub struct CSPMSummary {
    pub total_controls: u32,
    pub compliant: u32,
    pub non_compliant: u32,
    pub partial: u32,
    pub drift_count: u32,
    pub compliance_percentage: f64,
    pub next_audit_date: String,
}

/// CSPM Engine
pub struct CSPMEngine {
    pub reports: Vec<CSPMReport>,
}

impl CSPMEngine {
    pub fn new() -> Self {
        Self { reports: Vec::new() }
    }

    pub fn generate_compliance_report(&self) -> CSPMReport {
        let controls = self.generate_compliance_controls();
        let drift_findings = self.generate_drift_findings();
        let compliant = controls.iter().filter(|c| matches!(c.status, ControlStatus::Compliant)).count() as u32;
        let non_compliant = controls.iter().filter(|c| matches!(c.status, ControlStatus::NonCompliant)).count() as u32;
        let partial = controls.iter().filter(|c| matches!(c.status, ControlStatus::Partial)).count() as u32;
        let total = controls.len() as u32;
        let score = if total > 0 { (compliant as f64 / total as f64) * 100.0 } else { 0.0 };

        CSPMReport {
            date: "2026-12-29".to_string(),
            cloud_providers: vec!["AWS".to_string(), "GCP".to_string()],
            controls,
            drift_findings,
            overall_score: (score * 10.0).round() / 10.0,
            summary: CSPMSummary {
                total_controls: total,
                compliant,
                non_compliant,
                partial,
                drift_count: drift_findings.len() as u32,
                compliance_percentage: (score * 10.0).round() / 10.0,
                next_audit_date: "2027-03-15".to_string(),
            },
        }
    }

    fn generate_compliance_controls(&self) -> Vec<ComplianceControl> {
        vec![
            // ISO 27001
            ComplianceControl {
                control_id: "A.9.1.1".to_string(),
                standard: ComplianceStandard::ISO27001,
                requirement: "Access control policy".to_string(),
                description: "Formal access control policy is defined and approved".to_string(),
                status: ControlStatus::Compliant,
                evidence: "Access control policy document dated 2026-01-15, approved by CISO".to_string(),
                gaps: Vec::new(),
            },
            ComplianceControl {
                control_id: "A.9.2.4".to_string(),
                standard: ComplianceStandard::ISO27001,
                requirement: "Network access control".to_string(),
                description: "Access rights and connectivity to networks are controlled".to_string(),
                status: ControlStatus::Partial,
                evidence: "Network policies applied to production only; staging has open access".to_string(),
                gaps: vec![
                    "Staging environment lacks network segmentation".to_string(),
                    "No default-deny policy in staging".to_string(),
                ],
            },
            ComplianceControl {
                control_id: "A.12.6.1".to_string(),
                standard: ComplianceStandard::ISO27001,
                requirement: "Information backup".to_string(),
                description: "Backup copies of information, systems and operations are maintained".to_string(),
                status: ControlStatus::Compliant,
                evidence: "Daily automated backups with 30-day retention; tested recovery quarterly".to_string(),
                gaps: Vec::new(),
            },
            ComplianceControl {
                control_id: "A.12.7.1".to_string(),
                standard: ComplianceStandard::ISO27001,
                requirement: "Error handling".to_string(),
                description: "Error conditions in application systems are detected and handled".to_string(),
                status: ControlStatus::Partial,
                evidence: "Application logs errors but some legacy endpoints return stack traces".to_string(),
                gaps: vec![
                    "Legacy API returns internal stack traces in development mode".to_string(),
                ],
            },
            // SOC 2
            ComplianceControl {
                control_id: "CC6.1".to_string(),
                standard: ComplianceStandard::SOC2,
                requirement: "Logical and physical access controls".to_string(),
                description: "The entity implements logical access security software, infrastructure, and architectures".to_string(),
                status: ControlStatus::Compliant,
                evidence: "IAM policies enforce MFA; SSO with IdP configured for all users".to_string(),
                gaps: Vec::new(),
            },
            ComplianceControl {
                control_id: "CC6.2".to_string(),
                standard: ComplianceStandard::SOC2,
                requirement: "User authentication and authorization".to_string(),
                description: "Prior to issuing system credentials and granting system access, the entity registers and authorizes new internal and external users".to_string(),
                status: ControlStatus::NonCompliant,
                evidence: "3 service accounts have hardcoded credentials; not managed via Vault".to_string(),
                gaps: vec![
                    "Service accounts using static credentials".to_string(),
                    "No automated credential rotation for service accounts".to_string(),
                    "Onboarding process lacks automated IAM provisioning".to_string(),
                ],
            },
            ComplianceControl {
                control_id: "CC7.2".to_string(),
                standard: ComplianceStandard::SOC2,
                requirement: "Monitoring for security incidents".to_string(),
                description: "The entity monitors system components and the operation of those components for anomalies".to_string(),
                status: ControlStatus::Compliant,
                evidence: "SIEM (Splunk) monitoring all production systems with 24/7 SOC coverage".to_string(),
                gaps: Vec::new(),
            },
            ComplianceControl {
                control_id: "CC7.3".to_string(),
                standard: ComplianceStandard::SOC2,
                requirement: "Security event evaluation".to_string(),
                description: "The entity evaluates security events to determine if they constitute security incidents".to_string(),
                status: ControlStatus::Partial,
                evidence: "SOC triages alerts but average MTTriage is 4 hours (target: 1 hour)".to_string(),
                gaps: vec![
                    "Alert fatigue from high false positive rate (35%)".to_string(),
                    "MTTriage exceeds 1-hour target".to_string(),
                ],
            },
            // PCI DSS
            ComplianceControl {
                control_id: "PCI-1.2.1".to_string(),
                standard: ComplianceStandard::PCI_DSS,
                requirement: "Network segmentation for cardholder data".to_string(),
                description: "Network connections between cardholder data environment and other networks are secured".to_string(),
                status: ControlStatus::Compliant,
                evidence: "PCI network isolated in separate VPC with strict security groups".to_string(),
                gaps: Vec::new(),
            },
            ComplianceControl {
                control_id: "PCI-3.4".to_string(),
                standard: ComplianceStandard::PCI_DSS,
                requirement: "Render PAN unreadable".to_string(),
                description: "Render Primary Account Number unreadable anywhere it is stored".to_string(),
                status: ControlStatus::Compliant,
                evidence: "PAN is masked (only last 4 digits visible); full PAN encrypted with AES-256".to_string(),
                gaps: Vec::new(),
            },
        ]
    }

    fn generate_drift_findings(&self) -> Vec<DriftFinding> {
        vec![
            DriftFinding {
                resource_id: "sg-0abc123def".to_string(),
                resource_type: "aws_security_group".to_string(),
                expected_config: "Inbound: port 443 from 10.0.0.0/8 only".to_string(),
                actual_config: "Inbound: port 443 from 0.0.0.0/0, port 22 from 0.0.0.0/0".to_string(),
                drift_severity: "Critical".to_string(),
            },
            DriftFinding {
                resource_id: "s3-data-bucket".to_string(),
                resource_type: "aws_s3_bucket".to_string(),
                expected_config: "Block public access: true".to_string(),
                actual_config: "Block public access: false (modified manually)".to_string(),
                drift_severity: "High".to_string(),
            },
            DriftFinding {
                resource_id: "rds-production".to_string(),
                resource_type: "aws_db_instance".to_string(),
                expected_config: "PubliclyAccessible: false".to_string(),
                actual_config: "PubliclyAccessible: true (changed 2026-12-20)".to_string(),
                drift_severity: "Critical".to_string(),
            },
            DriftFinding {
                resource_id: "k8s-cluster-prod".to_string(),
                resource_type: "eks_cluster".to_string(),
                expected_config: "Logging: all audit events enabled".to_string(),
                actual_config: "Logging: only API audit enabled, missing audit and authentication".to_string(),
                drift_severity: "Medium".to_string(),
            },
        ]
    }
}

impl Default for CSPMEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compliance_report() {
        let engine = CSPMEngine::new();
        let report = engine.generate_compliance_report();
        assert!(report.controls.len() > 0);
        assert!(report.overall_score > 0.0);
        assert!(report.drift_findings.len() > 0);
    }

    #[test]
    fn test_control_status_display() {
        assert_eq!(format!("{}", ControlStatus::Compliant), "COMPLIANT");
        assert_eq!(format!("{}", ControlStatus::NonCompliant), "NON-COMPLIANT");
        assert_eq!(format!("{}", ControlStatus::Partial), "PARTIAL");
    }

    #[test]
    fn test_compliance_percentage() {
        let engine = CSPMEngine::new();
        let report = engine.generate_compliance_report();
        assert!(report.summary.compliance_percentage > 0.0);
        assert!(report.summary.compliance_percentage <= 100.0);
    }
}
