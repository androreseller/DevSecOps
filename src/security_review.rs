//! # Security & Architecture Review
//!
//! Task 1: Review PR kritikal, threat modeling fitur baru,
//! serta audit IAM, network policy, dan secrets.

use serde::{Deserialize, Serialize};

/// Audit finding severity
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FindingSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl std::fmt::Display for FindingSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FindingSeverity::Critical => write!(f, "CRITICAL"),
            FindingSeverity::High => write!(f, "HIGH"),
            FindingSeverity::Medium => write!(f, "MEDIUM"),
            FindingSeverity::Low => write!(f, "LOW"),
            FindingSeverity::Info => write!(f, "INFO"),
        }
    }
}

/// Audit category
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AuditCategory {
    PRReview,
    IAM,
    NetworkPolicy,
    Secrets,
    Architecture,
    Compliance,
}

impl std::fmt::Display for AuditCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuditCategory::PRReview => write!(f, "PR REVIEW"),
            AuditCategory::IAM => write!(f, "IAM"),
            AuditCategory::NetworkPolicy => write!(f, "NETWORK POLICY"),
            AuditCategory::Secrets => write!(f, "SECRETS"),
            AuditCategory::Architecture => write!(f, "ARCHITECTURE"),
            AuditCategory::Compliance => write!(f, "COMPLIANCE"),
        }
    }
}

/// Audit finding
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFinding {
    pub id: String,
    pub category: AuditCategory,
    pub title: String,
    pub severity: FindingSeverity,
    pub description: String,
    pub affected_resource: String,
    pub evidence: String,
    pub recommendation: String,
    pub status: AuditStatus,
}

/// Finding status
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AuditStatus {
    Open,
    InProgress,
    Remediated,
    Accepted,
    FalsePositive,
}

impl std::fmt::Display for AuditStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AuditStatus::Open => write!(f, "OPEN"),
            AuditStatus::InProgress => write!(f, "IN PROGRESS"),
            AuditStatus::Remediated => write!(f, "REMEDIATED"),
            AuditStatus::Accepted => write!(f, "ACCEPTED"),
            AuditStatus::FalsePositive => write!(f, "FALSE POSITIVE"),
        }
    }
}

/// PR Review entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PRReview {
    pub pr_number: u32,
    pub pr_title: String,
    pub author: String,
    pub changed_files: Vec<String>,
    pub has_security_changes: bool,
    pub checks_passed: bool,
    pub review_status: String,
    pub risk_assessment: String,
}

/// Security Audit Report
#[derive(Debug, Serialize, Deserialize)]
pub struct SecurityAuditReport {
    pub date: String,
    pub scope: String,
    pub pr_reviews: Vec<PRReview>,
    pub iam_findings: Vec<AuditFinding>,
    pub network_findings: Vec<AuditFinding>,
    pub secrets_findings: Vec<AuditFinding>,
    pub architecture_findings: Vec<AuditFinding>,
    pub summary: AuditSummary,
}

/// Audit summary
#[derive(Debug, Serialize)]
pub struct AuditSummary {
    pub total_findings: u32,
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub open: u32,
    pub remediated: u32,
    pub overall_risk: String,
}

/// Security Audit Engine
pub struct SecurityAuditEngine {
    pub reports: Vec<SecurityAuditReport>,
}

impl SecurityAuditEngine {
    pub fn new() -> Self {
        Self { reports: Vec::new() }
    }

    pub fn generate_security_audit(&self) -> SecurityAuditReport {
        let pr_reviews = self.generate_pr_reviews();
        let iam_findings = self.generate_iam_findings();
        let network_findings = self.generate_network_findings();
        let secrets_findings = self.generate_secrets_findings();
        let architecture_findings = self.generate_architecture_findings();
        let summary = self.calculate_audit_summary(
            &iam_findings, &network_findings, &secrets_findings, &architecture_findings,
        );

        SecurityAuditReport {
            date: "2026-12-29".to_string(),
            scope: "All production infrastructure".to_string(),
            pr_reviews,
            iam_findings,
            network_findings,
            secrets_findings,
            architecture_findings,
            summary,
        }
    }

    fn generate_pr_reviews(&self) -> Vec<PRReview> {
        vec![
            PRReview {
                pr_number: 1247,
                pr_title: "Add multi-factor authentication to user login".to_string(),
                author: "dev-jane".to_string(),
                changed_files: vec!["src/auth/mfa.rs".to_string(), "src/api/login.rs".to_string()]
                    .into_iter()
                    .collect(),
                has_security_changes: true,
                checks_passed: true,
                review_status: "Approved".to_string(),
                risk_assessment: "Low risk - adds security feature with proper validation".to_string(),
            },
            PRReview {
                pr_number: 1253,
                pr_title: "Update IAM policy for deployment service".to_string(),
                author: "dev-alex".to_string(),
                changed_files: vec!["terraform/iam/deployment.tf".to_string()]
                    .into_iter()
                    .collect(),
                has_security_changes: true,
                checks_passed: false,
                review_status: "Changes Requested".to_string(),
                risk_assessment: "High risk - IAM policy changes need security review".to_string(),
            },
            PRReview {
                pr_number: 1255,
                pr_title: "Fix CSS styling on dashboard".to_string(),
                author: "dev-mike".to_string(),
                changed_files: vec!["src/styles/dashboard.css".to_string()]
                    .into_iter()
                    .collect(),
                has_security_changes: false,
                checks_passed: true,
                review_status: "Approved".to_string(),
                risk_assessment: "No security impact".to_string(),
            },
            PRReview {
                pr_number: 1260,
                pr_title: "Add network rules for new microservice".to_string(),
                author: "dev-sarah".to_string(),
                changed_files: vec!["k8s/network-policies.yaml".to_string(), "k8s/ingress.yaml".to_string()]
                    .into_iter()
                    .collect(),
                has_security_changes: true,
                checks_passed: false,
                review_status: "Under Review".to_string(),
                risk_assessment: "Medium risk - network changes need validation".to_string(),
            },
        ]
    }

    fn generate_iam_findings(&self) -> Vec<AuditFinding> {
        vec![
            AuditFinding {
                id: "IAM-001".to_string(),
                category: AuditCategory::IAM,
                title: "Overly permissive IAM role for CI/CD pipeline".to_string(),
                severity: FindingSeverity::Critical,
                description: "Service account used by CI/CD pipeline has AdministratorAccess policy attached".to_string(),
                affected_resource: "arn:aws:iam::123456789/service-account-ci-cd".to_string(),
                evidence: "iam:AttachRolePolicy allows full admin".to_string(),
                recommendation: "Apply least-privilege: restrict to s3:*, ec2:* only for deployment resources".to_string(),
                status: AuditStatus::Open,
            },
            AuditFinding {
                id: "IAM-002".to_string(),
                category: AuditCategory::IAM,
                title: "Root user MFA not enforced".to_string(),
                severity: FindingSeverity::High,
                description: "AWS root account does not have MFA enabled".to_string(),
                affected_resource: "arn:aws:iam::123456789:root".to_string(),
                evidence: "Root account has no virtual MFA device".to_string(),
                recommendation: "Enable hardware MFA on root account immediately".to_string(),
                status: AuditStatus::InProgress,
            },
            AuditFinding {
                id: "IAM-003".to_string(),
                category: AuditCategory::IAM,
                title: "Unused IAM access keys older than 90 days".to_string(),
                severity: FindingSeverity::Medium,
                description: "3 IAM users have unused access keys older than 90 days".to_string(),
                affected_resource: "multiple IAM users".to_string(),
                evidence: "Last accessed: >90 days ago".to_string(),
                recommendation: "Rotate or deactivate unused access keys; implement auto-rotation policy".to_string(),
                status: AuditStatus::Open,
            },
            AuditFinding {
                id: "IAM-004".to_string(),
                category: AuditCategory::IAM,
                title: "Cross-account role trust policy too broad".to_string(),
                severity: FindingSeverity::High,
                description: "Cross-account IAM role allows trust from any account in the organization".to_string(),
                affected_resource: "arn:aws:iam::123456789:role/CrossAccountAccess".to_string(),
                evidence: "Principal: * in role trust policy".to_string(),
                recommendation: "Restrict trust to specific account IDs".to_string(),
                status: AuditStatus::Open,
            },
        ]
    }

    fn generate_network_findings(&self) -> Vec<AuditFinding> {
        vec![
            AuditFinding {
                id: "NET-001".to_string(),
                category: AuditCategory::NetworkPolicy,
                title: "Security group allows SSH from 0.0.0.0/0".to_string(),
                severity: FindingSeverity::Critical,
                description: "EC2 security group allows inbound SSH (port 22) from any IP address".to_string(),
                affected_resource: "sg-0abc123def456".to_string(),
                evidence: "Ingress rule: 0.0.0.0/0 -> port 22".to_string(),
                recommendation: "Restrict SSH access to VPN CIDR or bastion host IP".to_string(),
                status: AuditStatus::Open,
            },
            AuditFinding {
                id: "NET-002".to_string(),
                category: AuditCategory::NetworkPolicy,
                title: "RDS instance publicly accessible".to_string(),
                severity: FindingSeverity::High,
                description: "Production RDS instance has publicly accessible flag enabled".to_string(),
                affected_resource: "db:production-main".to_string(),
                evidence: "PubliclyAccessible: true".to_string(),
                recommendation: "Set PubliclyAccessible = false; access via VPC private subnets".to_string(),
                status: AuditStatus::Open,
            },
            AuditFinding {
                id: "NET-003".to_string(),
                category: AuditCategory::NetworkPolicy,
                title: "Missing network policies in Kubernetes namespace".to_string(),
                severity: FindingSeverity::Medium,
                description: "Default-deny network policies not applied to production namespace".to_string(),
                affected_resource: "k8s namespace: production".to_string(),
                evidence: "No NetworkPolicy resources in production namespace".to_string(),
                recommendation: "Apply default-deny ingress/egress policies with explicit allow rules".to_string(),
                status: AuditStatus::InProgress,
            },
            AuditFinding {
                id: "NET-004".to_string(),
                category: AuditCategory::NetworkPolicy,
                title: "S3 bucket with public read access".to_string(),
                severity: FindingSeverity::High,
                description: "Data storage bucket allows public read without proper restrictions".to_string(),
                affected_resource: "s3:data-bucket-prod".to_string(),
                evidence: "S3 Policy: Allow principal: *, action: s3:GetObject".to_string(),
                recommendation: "Apply bucket policy blocking public access; use CloudFront OAI for controlled access".to_string(),
                status: AuditStatus::Open,
            },
        ]
    }

    fn generate_secrets_findings(&self) -> Vec<AuditFinding> {
        vec![
            AuditFinding {
                id: "SEC-001".to_string(),
                category: AuditCategory::Secrets,
                title: "Hardcoded database credentials in application config".to_string(),
                severity: FindingSeverity::Critical,
                description: "Database password found in plaintext in application configuration file".to_string(),
                affected_resource: "src/config/database.conf".to_string(),
                evidence: "password=supersecret123".to_string(),
                recommendation: "Move to HashiCorp Vault or AWS Secrets Manager; use environment variable references".to_string(),
                status: AuditStatus::Open,
            },
            AuditFinding {
                id: "SEC-002".to_string(),
                category: AuditCategory::Secrets,
                title: "TLS certificate expiring within 30 days".to_string(),
                severity: FindingSeverity::High,
                description: "Production TLS certificate for *.company.com expires on 2027-01-15".to_string(),
                affected_resource: "cert:tls-prod-001".to_string(),
                evidence: "NotAfter: 2027-01-15T00:00:00Z".to_string(),
                recommendation: "Renew certificate via ACM or Let's Encrypt immediately".to_string(),
                status: AuditStatus::InProgress,
            },
            AuditFinding {
                id: "SEC-003".to_string(),
                category: AuditCategory::Secrets,
                title: "API keys committed to version control history".to_string(),
                severity: FindingSeverity::Critical,
                description: "GitHub API key found in git history even after removal from current files".to_string(),
                affected_resource: "git history (multiple commits)".to_string(),
                evidence: "git log --all -p shows API key in 3 commits".to_string(),
                recommendation: "Revoke the exposed key immediately; use BFG Repo-Cleaner to purge history; implement pre-commit secret detection".to_string(),
                status: AuditStatus::Open,
            },
        ]
    }

    fn generate_architecture_findings(&self) -> Vec<AuditFinding> {
        vec![
            AuditFinding {
                id: "ARCH-001".to_string(),
                category: AuditCategory::Architecture,
                title: "No API rate limiting on public endpoints".to_string(),
                severity: FindingSeverity::High,
                description: "Public-facing API has no rate limiting, vulnerable to abuse and brute force".to_string(),
                affected_resource: "api.company.com".to_string(),
                evidence: "No rate limit middleware detected".to_string(),
                recommendation: "Implement rate limiting at API gateway level (e.g., 100 req/min per user)".to_string(),
                status: AuditStatus::Open,
            },
            AuditFinding {
                id: "ARCH-002".to_string(),
                category: AuditCategory::Architecture,
                title: "Database backups not encrypted".to_string(),
                severity: FindingSeverity::Medium,
                description: "Automated database backups are stored unencrypted in S3".to_string(),
                affected_resource: "s3:db-backup-bucket".to_string(),
                evidence: "S3 bucket encryption not enabled".to_string(),
                recommendation: "Enable server-side encryption with KMS key on backup bucket".to_string(),
                status: AuditStatus::Open,
            },
        ]
    }

    fn calculate_audit_summary(
        &self,
        iam: &[AuditFinding],
        network: &[AuditFinding],
        secrets: &[AuditFinding],
        arch: &[AuditFinding],
    ) -> AuditSummary {
        let all: Vec<&AuditFinding> = iam.iter()
            .chain(network.iter())
            .chain(secrets.iter())
            .chain(arch.iter())
            .collect();

        let total = all.len() as u32;
        let critical = all.iter().filter(|f| matches!(f.severity, FindingSeverity::Critical)).count() as u32;
        let high = all.iter().filter(|f| matches!(f.severity, FindingSeverity::High)).count() as u32;
        let medium = all.iter().filter(|f| matches!(f.severity, FindingSeverity::Medium)).count() as u32;
        let low = all.iter().filter(|f| matches!(f.severity, FindingSeverity::Low)).count() as u32;
        let open = all.iter().filter(|f| matches!(f.status, AuditStatus::Open)).count() as u32;
        let remediated = all.iter().filter(|f| matches!(f.status, AuditStatus::Remediated)).count() as u32;

        let overall_risk = if critical > 0 {
            "CRITICAL".to_string()
        } else if high > 2 {
            "HIGH".to_string()
        } else if high > 0 {
            "MEDIUM".to_string()
        } else {
            "LOW".to_string()
        };

        AuditSummary {
            total_findings: total,
            critical,
            high,
            medium,
            low,
            open,
            remediated,
            overall_risk,
        }
    }
}

impl Default for SecurityAuditEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_security_audit_report() {
        let engine = SecurityAuditEngine::new();
        let report = engine.generate_security_audit();
        assert!(report.summary.total_findings > 0);
        assert!(report.summary.open > 0);
        assert_eq!(report.pr_reviews.len(), 4);
    }

    #[test]
    fn test_finding_severity_display() {
        assert_eq!(format!("{}", FindingSeverity::Critical), "CRITICAL");
        assert_eq!(format!("{}", FindingSeverity::Info), "INFO");
    }

    #[test]
    fn test_audit_status_display() {
        assert_eq!(format!("{}", AuditStatus::Open), "OPEN");
        assert_eq!(format!("{}", AuditStatus::Remediated), "REMEDIATED");
    }

    #[test]
    fn test_summary_calculation() {
        let engine = SecurityAuditEngine::new();
        let report = engine.generate_security_audit();
        assert_eq!(report.summary.total_findings, 12);
        assert!(report.summary.critical >= 2);
        assert!(report.summary.overall_risk == "CRITICAL");
    }
}
