//! Terraform Security Hardening
//!
//! Static analysis of Terraform configurations to enforce security best practices.
//! Checks for common security misconfigurations in AWS, Azure, GCP, and generic providers.

use serde_json::Value;
use std::fmt;
use std::fs;

/// Severity level for findings
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TFSeverity {
    Critical,
    High,
    Medium,
    Low,
}

impl std::fmt::Display for TFSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TFSeverity::Critical => write!(f, "CRITICAL"),
            TFSeverity::High => write!(f, "HIGH"),
            TFSeverity::Medium => write!(f, "MEDIUM"),
            TFSeverity::Low => write!(f, "LOW"),
        }
    }
}

/// A security finding from Terraform analysis
#[derive(Debug, Clone)]
pub struct TFFinding {
    pub rule_id: String,
    pub severity: TFSeverity,
    pub category: String,
    pub resource_type: String,
    pub resource_name: String,
    pub description: String,
    pub remediation: String,
    pub affected_attribute: String,
}

/// Terraform plan JSON analysis result
#[derive(Debug)]
pub struct TerraformReport {
    pub file_path: String,
    pub total_findings: u32,
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub findings: Vec<TFFinding>,
    pub hardened: bool,
}

/// Terraform Security Analyzer
pub struct TFAnalyzer {
    pub rules: Vec<TFSecurityRule>,
}

/// A Terraform security rule
#[derive(Debug, Clone)]
pub struct TFSecurityRule {
    pub id: String,
    pub description: String,
    pub severity: TFSeverity,
    pub category: String,
    pub check: fn(&Value, &str, &str) -> Option<TFFinding>,
}

impl TFAnalyzer {
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Load built-in security rules
    pub fn load_builtin_rules(&mut self) {
        // AWS: S3 Bucket - Block Public Access
        self.rules.push(TFSecurityRule {
            id: "AWS-S3-01".to_string(),
            description: "S3 bucket should block public access".to_string(),
            severity: TFSeverity::High,
            category: "Storage".to_string(),
            check: |doc, _res_type, _res_name| {
                if let Some(config) = doc.get("block_public_acls")
                    .or_else(|| doc.get("block_public_policy")) {
                    if config.as_bool() == Some(false) {
                        return Some(TFFinding {
                            rule_id: "AWS-S3-01".to_string(),
                            severity: TFSeverity::High,
                            category: "Storage".to_string(),
                            resource_type: "aws_s3_bucket".to_string(),
                            resource_name: "unknown".to_string(),
                            description: "S3 bucket does not block public access".to_string(),
                            remediation: "Set block_public_acls = true and block_public_policy = true".to_string(),
                            affected_attribute: "block_public_acls".to_string(),
                        });
                    }
                }
                None
            },
        });

        // AWS: RDS - Encryption enabled
        self.rules.push(TFSecurityRule {
            id: "AWS-RDS-01".to_string(),
            description: "RDS instance should have encryption enabled".to_string(),
            severity: TFSeverity::High,
            category: "Database".to_string(),
            check: |doc, _res_type, _res_name| {
                if let Some(enc) = doc.get("storage_encrypted") {
                    if enc.as_bool() == Some(false) {
                        return Some(TFFinding {
                            rule_id: "AWS-RDS-01".to_string(),
                            severity: TFSeverity::High,
                            category: "Database".to_string(),
                            resource_type: "aws_db_instance".to_string(),
                            resource_name: "unknown".to_string(),
                            description: "RDS instance storage is not encrypted".to_string(),
                            remediation: "Set storage_encrypted = true".to_string(),
                            affected_attribute: "storage_encrypted".to_string(),
                        });
                    }
                }
                None
            },
        });

        // AWS: S3 Bucket - Versioning enabled
        self.rules.push(TFSecurityRule {
            id: "AWS-S3-02".to_string(),
            description: "S3 bucket should have versioning enabled".to_string(),
            severity: TFSeverity::Medium,
            category: "Storage".to_string(),
            check: |doc, _res_type, _res_name| {
                if let Some(ver) = doc.get("versioning") {
                    if ver.get("enabled").and_then(|e| e.as_bool()) == Some(false) {
                        return Some(TFFinding {
                            rule_id: "AWS-S3-02".to_string(),
                            severity: TFSeverity::Medium,
                            category: "Storage".to_string(),
                            resource_type: "aws_s3_bucket".to_string(),
                            resource_name: "unknown".to_string(),
                            description: "S3 bucket versioning is not enabled".to_string(),
                            remediation: "Set versioning.enabled = true".to_string(),
                            affected_attribute: "versioning.enabled".to_string(),
                        });
                    }
                }
                None
            },
        });

        // AWS: Security Group - Open to 0.0.0.0/0 on port 22
        self.rules.push(TFSecurityRule {
            id: "AWS-SG-01".to_string(),
            description: "Security group should not allow SSH from 0.0.0.0/0".to_string(),
            severity: TFSeverity::Critical,
            category: "Network".to_string(),
            check: |doc, _res_type, _res_name| {
                if let Some(ingress) = doc.get("ingress") {
                    if let Some(arr) = ingress.as_array() {
                        for rule in arr {
                            if let Some(cidr) = rule.get("cidr_blocks") {
                                if let Some(arr) = cidr.as_array() {
                                    for cidr_block in arr {
                                        if cidr_block.as_str() == Some("0.0.0.0/0") {
                                            if let Some(port) = rule.get("from_port") {
                                                if port.as_i64() == Some(22) {
                                                    return Some(TFFinding {
                                                        rule_id: "AWS-SG-01".to_string(),
                                                        severity: TFSeverity::Critical,
                                                        category: "Network".to_string(),
                                                        resource_type: "aws_security_group".to_string(),
                                                        resource_name: "unknown".to_string(),
                                                        description: "SSH (port 22) open to 0.0.0.0/0".to_string(),
                                                        remediation: "Restrict SSH access to specific IP ranges".to_string(),
                                                        affected_attribute: "ingress[0].cidr_blocks".to_string(),
                                                    });
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                None
            },
        });

        // AWS: EBS - Encryption enabled
        self.rules.push(TFSecurityRule {
            id: "AWS-EBS-01".to_string(),
            description: "EBS volume should have encryption enabled".to_string(),
            severity: TFSeverity::High,
            category: "Storage".to_string(),
            check: |doc, _res_type, _res_name| {
                if let Some(enc) = doc.get("encrypted") {
                    if enc.as_bool() == Some(false) {
                        return Some(TFFinding {
                            rule_id: "AWS-EBS-01".to_string(),
                            severity: TFSeverity::High,
                            category: "Storage".to_string(),
                            resource_type: "aws_ebs_volume".to_string(),
                            resource_name: "unknown".to_string(),
                            description: "EBS volume is not encrypted".to_string(),
                            remediation: "Set encrypted = true".to_string(),
                            affected_attribute: "encrypted".to_string(),
                        });
                    }
                }
                None
            },
        });

        // AWS: IAM - No root access keys
        self.rules.push(TFSecurityRule {
            id: "AWS-IAM-01".to_string(),
            description: "Should not create root user access keys".to_string(),
            severity: TFSeverity::Critical,
            category: "IAM".to_string(),
            check: |_doc, res_type, res_name| {
                if res_type == "aws_iam_access_key" && res_name == "root" {
                    Some(TFFinding {
                        rule_id: "AWS-IAM-01".to_string(),
                        severity: TFSeverity::Critical,
                        category: "IAM".to_string(),
                        resource_type: "aws_iam_access_key".to_string(),
                        resource_name: "root".to_string(),
                        description: "Root user access key created".to_string(),
                        remediation: "Remove root access keys; use IAM users with MFA".to_string(),
                        affected_attribute: "root".to_string(),
                    })
                } else {
                    None
                }
            },
        });

        // Generic: No hardcoded secrets in variables
        self.rules.push(TFSecurityRule {
            id: "GEN-SECRETS-01".to_string(),
            description: "No hardcoded secrets in variable values".to_string(),
            severity: TFSeverity::Critical,
            category: "Secrets".to_string(),
            check: |_doc, _res_type, _res_name| None, // Text-level check handled separately
        });

        // AWS: CloudTrail - Multi-region enabled
        self.rules.push(TFSecurityRule {
            id: "AWS-CT-01".to_string(),
            description: "CloudTrail should be multi-region enabled".to_string(),
            severity: TFSeverity::Medium,
            category: "Logging".to_string(),
            check: |doc, _res_type, _res_name| {
                if let Some(multi) = doc.get("is_multi_region_trail") {
                    if multi.as_bool() == Some(false) {
                        return Some(TFFinding {
                            rule_id: "AWS-CT-01".to_string(),
                            severity: TFSeverity::Medium,
                            category: "Logging".to_string(),
                            resource_type: "aws_cloudtrail".to_string(),
                            resource_name: "unknown".to_string(),
                            description: "CloudTrail is not multi-region".to_string(),
                            remediation: "Set is_multi_region_trail = true".to_string(),
                            affected_attribute: "is_multi_region_trail".to_string(),
                        });
                    }
                }
                None
            },
        });
    }

    /// Analyze a Terraform plan JSON
    pub fn analyze_plan(&self, plan_json: &Value) -> TerraformReport {
        let mut findings = Vec::new();
        let mut critical = 0u32;
        let mut high = 0u32;
        let mut medium = 0u32;
        let mut low = 0u32;

        if let Some(resources) = plan_json.get("resource_changes") {
            if let Some(arr) = resources.as_array() {
                for resource in arr {
                    let res_type = resource.get("type")
                        .and_then(|t| t.as_str())
                        .unwrap_or("")
                        .to_string();
                    let res_name = resource.get("name")
                        .and_then(|n| n.as_str())
                        .unwrap_or("unknown")
                        .to_string();

                    if let Some(config) = resource.get("change").and_then(|c| c.get("after")) {
                        for rule in &self.rules {
                            if let Some(finding) = (rule.check)(config, &res_type, &res_name) {
                                findings.push(finding);
                                match rule.severity {
                                    TFSeverity::Critical => critical += 1,
                                    TFSeverity::High => high += 1,
                                    TFSeverity::Medium => medium += 1,
                                    TFSeverity::Low => low += 1,
                                }
                            }
                        }
                    }
                }
            }
        }

        let total = critical + high + medium + low;

        TerraformReport {
            file_path: "<plan.json>".to_string(),
            total_findings: total,
            critical,
            high,
            medium,
            low,
            findings,
            hardened: total == 0,
        }
    }

    /// Analyze a Terraform file by scanning for security issues
    pub fn analyze_tf_file(&self, file_path: &str) -> TerraformReport {
        let content = match fs::read_to_string(file_path) {
            Ok(c) => c,
            Err(_) => {
                return TerraformReport {
                    file_path: file_path.to_string(),
                    total_findings: 0,
                    critical: 0, high: 0, medium: 0, low: 0,
                    findings: Vec::new(),
                    hardened: false,
                };
            }
        };

        let mut findings = Vec::new();

        // Check for hardcoded secrets
        let secret_patterns = ["password", "secret", "api_key", "access_key", "private_key"];
        for line in content.lines() {
            let lower = line.to_lowercase();
            for pattern in &secret_patterns {
                if lower.contains(pattern) && lower.contains("=") && !lower.contains("${") {
                    let finding = TFFinding {
                        rule_id: "GEN-SECRETS-01".to_string(),
                        severity: TFSeverity::Critical,
                        category: "Secrets".to_string(),
                        resource_type: "variable".to_string(),
                        resource_name: file_path.to_string(),
                        description: format!("Potential hardcoded secret detected: {}", line.trim()),
                        remediation: "Use variable references (${var.name}) or external secret managers".to_string(),
                        affected_attribute: line.trim().to_string(),
                    };
                    findings.push(finding);
                    break;
                }
            }
        }

        // Check for insecure configurations in text
        if content.contains("0.0.0.0/0") && content.contains("22") {
            findings.push(TFFinding {
                rule_id: "AWS-SG-01".to_string(),
                severity: TFSeverity::Critical,
                category: "Network".to_string(),
                resource_type: "security_group".to_string(),
                resource_name: file_path.to_string(),
                description: "Security group allows SSH from 0.0.0.0/0".to_string(),
                remediation: "Restrict SSH access to specific IP ranges".to_string(),
                affected_attribute: "0.0.0.0/0".to_string(),
            });
        }

        let total = findings.len() as u32;

        TerraformReport {
            file_path: file_path.to_string(),
            total_findings: total,
            critical: 0, high: 0, medium: 0, low: 0,
            findings,
            hardened: total == 0,
        }
    }
}

impl Default for TFAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_json(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn test_analyzer_initialization() {
        let analyzer = TFAnalyzer::new();
        assert_eq!(analyzer.rules.len(), 0);
    }

    #[test]
    fn test_load_builtin_rules() {
        let mut analyzer = TFAnalyzer::new();
        analyzer.load_builtin_rules();
        assert!(analyzer.rules.len() > 0, "Should have builtin rules");
    }

    #[test]
    fn test_s3_public_access() {
        let mut analyzer = TFAnalyzer::new();
        analyzer.load_builtin_rules();

        let bucket_config = parse_json(r#"{
            "block_public_acls": false,
            "block_public_policy": false,
            "versioning": {"enabled": true}
        }"#);

        let report = analyzer.analyze_plan(&parse_json(r#"{
            "resource_changes": [{
                "type": "aws_s3_bucket",
                "name": "data_bucket",
                "change": {"after": {"block_public_acls": false}}
            }]
        }"#));

        assert!(report.total_findings > 0, "Should detect public access");
    }

    #[test]
    fn test_rds_encryption_disabled() {
        let mut analyzer = TFAnalyzer::new();
        analyzer.load_builtin_rules();

        let report = analyzer.analyze_plan(&parse_json(r#"{
            "resource_changes": [{
                "type": "aws_db_instance",
                "name": "main_db",
                "change": {"after": {"storage_encrypted": false}}
            }]
        }"#));

        assert!(report.total_findings > 0, "Should detect unencrypted RDS");
    }

    #[test]
    fn test_secure_tf_plan() {
        let mut analyzer = TFAnalyzer::new();
        analyzer.load_builtin_rules();

        let report = analyzer.analyze_plan(&parse_json(r#"{
            "resource_changes": [{
                "type": "aws_s3_bucket",
                "name": "secure_bucket",
                "change": {"after": {"block_public_acls": true}}
            }]
        }"#));

        assert!(report.hardened, "Secure plan should pass all checks");
    }

    #[test]
    fn test_report_counts() {
        let mut analyzer = TFAnalyzer::new();
        analyzer.load_builtin_rules();

        let report = analyzer.analyze_plan(&parse_json(r#"{
            "resource_changes": [
                {
                    "type": "aws_security_group",
                    "name": "web_sg",
                    "change": {
                        "after": {
                            "ingress": [
                                {"cidr_blocks": ["0.0.0.0/0"], "from_port": 22, "to_port": 22}
                            ]
                        }
                    }
                }
            ]
        }"#));

        assert_eq!(report.critical, 1, "Should have 1 critical finding");
        assert_eq!(report.high, 0);
        assert_eq!(report.total_findings, 1);
    }
}
