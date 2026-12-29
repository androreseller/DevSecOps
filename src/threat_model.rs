//! # Threat Modeling & Architecture Review
//!
//! Task 3: Membuat dokumen risiko desain dan kontrol keamanan
//! untuk fitur baru sebelum tahap coding.
//!
//! Menggunakan metodologi STRIDE (Spoofing, Tampering, Repudiation,
//! Information Disclosure, Denial of Service, Elevation of Privilege)
//! untuk identifikasi ancaman.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// STRIDE threat categories
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ThreatCategory {
    Spoofing,
    Tampering,
    Repudiation,
    InformationDisclosure,
    DenialOfService,
    ElevationOfPrivilege,
    Unknown,
}

impl std::fmt::Display for ThreatCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ThreatCategory::Spoofing => write!(f, "SPOOFING"),
            ThreatCategory::Tampering => write!(f, "TAMPERING"),
            ThreatCategory::Repudiation => write!(f, "REPUDIATION"),
            ThreatCategory::InformationDisclosure => write!(f, "INFO DISCLOSURE"),
            ThreatCategory::DenialOfService => write!(f, "DENIAL OF SERVICE"),
            ThreatCategory::ElevationOfPrivilege => write!(f, "ELEVATION OF PRIVILEGE"),
            ThreatCategory::Unknown => write!(f, "UNKNOWN"),
        }
    }
}

/// Threat severity
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ThreatSeverity {
    Critical,
    High,
    Medium,
    Low,
}

impl std::fmt::Display for ThreatSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ThreatSeverity::Critical => write!(f, "CRITICAL"),
            ThreatSeverity::High => write!(f, "HIGH"),
            ThreatSeverity::Medium => write!(f, "MEDIUM"),
            ThreatSeverity::Low => write!(f, "LOW"),
        }
    }
}

/// Security control/mitigation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityControl {
    pub name: String,
    pub description: String,
    pub category: String,
    pub effectiveness: String,
}

/// Identified threat
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatEntry {
    pub id: String,
    pub category: ThreatCategory,
    pub description: String,
    pub severity: ThreatSeverity,
    pub affected_component: String,
    pub attack_vector: String,
    pub impact: String,
    pub controls: Vec<SecurityControl>,
}

/// Data flow trust boundary
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataFlow {
    pub source: String,
    pub destination: String,
    pub protocol: String,
    pub data_type: String,
    pub encrypted: bool,
    pub trusted: bool,
    pub has_mitigations: bool,
}

/// Architecture component
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Component {
    pub name: String,
    pub type_: String,
    pub trust_level: String,
    pub handles_secrets: bool,
    pub exposed_to_internet: bool,
    pub data_classification: String,
}

/// Threat Model Document
#[derive(Debug, Serialize, Deserialize)]
pub struct ThreatModel {
    pub project_name: String,
    pub version: String,
    pub date: String,
    pub reviewers: Vec<String>,
    pub components: Vec<Component>,
    pub data_flows: Vec<DataFlow>,
    pub threats: Vec<ThreatEntry>,
    pub summary: ThreatSummary,
}

/// Threat model summary
#[derive(Debug, Serialize)]
pub struct ThreatSummary {
    pub total_threats: u32,
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub total_controls: u32,
    pub risk_score: f64,
    pub risk_level: String,
}

/// Threat Model Engine
pub struct ThreatModelEngine {
    pub models: Vec<ThreatModel>,
}

impl ThreatModelEngine {
    pub fn new() -> Self {
        Self { models: Vec::new() }
    }

    /// Build a comprehensive threat model for a web application
    pub fn build_web_app_threat_model(&self) -> ThreatModel {
        let threats = self.generate_web_app_threats();
        let components = self.generate_web_app_components();
        let data_flows = self.generate_web_app_data_flows();
        let summary = self.calculate_threat_summary(&threats);

        ThreatModel {
            project_name: "Web Application Architecture".to_string(),
            version: "1.0".to_string(),
            date: "2026-12-29".to_string(),
            reviewers: vec!["Security Architect".to_string(), "DevOps Lead".to_string()],
            components,
            data_flows,
            threats,
            summary,
        }
    }

    /// Build a threat model for microservices architecture
    pub fn build_microservices_threat_model(&self) -> ThreatModel {
        let threats = self.generate_microservices_threats();
        let components = self.generate_microservices_components();
        let data_flows = self.generate_microservices_data_flows();
        let summary = self.calculate_threat_summary(&threats);

        ThreatModel {
            project_name: "Microservices Platform".to_string(),
            version: "1.0".to_string(),
            date: "2026-12-29".to_string(),
            reviewers: vec!["Security Architect".to_string(), "Platform Engineer".to_string()],
            components,
            data_flows,
            threats,
            summary,
        }
    }

    fn generate_web_app_components(&self) -> Vec<Component> {
        vec![
            Component {
                name: "API Gateway".to_string(),
                type_: "gateway".to_string(),
                trust_level: "Semi-Trusted".to_string(),
                handles_secrets: false,
                exposed_to_internet: true,
                data_classification: "Public".to_string(),
            },
            Component {
                name: "Auth Service".to_string(),
                type_: "service".to_string(),
                trust_level: "Trusted".to_string(),
                handles_secrets: true,
                exposed_to_internet: false,
                data_classification: "Confidential".to_string(),
            },
            Component {
                name: "Web App Frontend".to_string(),
                type_: "frontend".to_string(),
                trust_level: "Untrusted".to_string(),
                handles_secrets: false,
                exposed_to_internet: true,
                data_classification: "Public".to_string(),
            },
            Component {
                name: "Database (PostgreSQL)".to_string(),
                type_: "database".to_string(),
                trust_level: "Trusted".to_string(),
                handles_secrets: true,
                exposed_to_internet: false,
                data_classification: "Restricted".to_string(),
            },
            Component {
                name: "Message Queue (RabbitMQ)".to_string(),
                type_: "messaging".to_string(),
                trust_level: "Semi-Trusted".to_string(),
                handles_secrets: false,
                exposed_to_internet: false,
                data_classification: "Internal".to_string(),
            },
            Component {
                name: "Secrets Manager (Vault)".to_string(),
                type_: "secrets".to_string(),
                trust_level: "Trusted".to_string(),
                handles_secrets: true,
                exposed_to_internet: false,
                data_classification: "Restricted".to_string(),
            },
        ]
    }

    fn generate_web_app_data_flows(&self) -> Vec<DataFlow> {
        vec![
            DataFlow {
                source: "Web Browser".to_string(),
                destination: "API Gateway".to_string(),
                protocol: "HTTPS/TLS 1.3".to_string(),
                data_type: "User Input + JWT".to_string(),
                encrypted: true,
                trusted: false,
                has_mitigations: true,
            },
            DataFlow {
                source: "API Gateway".to_string(),
                destination: "Auth Service".to_string(),
                protocol: "mTLS".to_string(),
                data_type: "JWT Tokens".to_string(),
                encrypted: true,
                trusted: true,
                has_mitigations: true,
            },
            DataFlow {
                source: "API Gateway".to_string(),
                destination: "Database".to_string(),
                protocol: "TCP/TLS".to_string(),
                data_type: "SQL Queries + PII".to_string(),
                encrypted: true,
                trusted: true,
                has_mitigations: true,
            },
            DataFlow {
                source: "Auth Service".to_string(),
                destination: "Secrets Manager".to_string(),
                protocol: "gRPC/TLS".to_string(),
                data_type: "Credentials".to_string(),
                encrypted: true,
                trusted: true,
                has_mitigations: true,
            },
            DataFlow {
                source: "API Gateway".to_string(),
                destination: "Message Queue".to_string(),
                protocol: "AMQP/TLS".to_string(),
                data_type: "Event Data".to_string(),
                encrypted: true,
                trusted: true,
                has_mitigations: false,
            },
        ]
    }

    fn generate_web_app_threats(&self) -> Vec<ThreatEntry> {
        vec![
            // Spoofing
            ThreatEntry {
                id: "T-STRIDE-001".to_string(),
                category: ThreatCategory::Spoofing,
                description: "Attacker spoofs valid user credentials via JWT forgery".to_string(),
                severity: ThreatSeverity::Critical,
                affected_component: "Auth Service".to_string(),
                attack_vector: "Network - Token injection".to_string(),
                impact: "Unauthorized access to user accounts and data".to_string(),
                controls: vec![
                    SecurityControl {
                        name: "JWT Signing Verification".to_string(),
                        description: "Verify JWT signatures using RS256 with key rotation".to_string(),
                        category: "Authentication".to_string(),
                        effectiveness: "High".to_string(),
                    },
                    SecurityControl {
                        name: "Token Binding".to_string(),
                        description: "Bind JWT to client TLS certificate".to_string(),
                        category: "Authentication".to_string(),
                        effectiveness: "High".to_string(),
                    },
                ],
            },
            // Tampering
            ThreatEntry {
                id: "T-STRIDE-002".to_string(),
                category: ThreatCategory::Tampering,
                description: "Attacker modifies API request parameters to access unauthorized data (IDOR)".to_string(),
                severity: ThreatSeverity::High,
                affected_component: "API Gateway".to_string(),
                attack_vector: "Network - Parameter manipulation".to_string(),
                impact: "Data breach - access to other users' records".to_string(),
                controls: vec![
                    SecurityControl {
                        name: "Authorization Middleware".to_string(),
                        description: "Enforce object-level authorization on all API endpoints".to_string(),
                        category: "Authorization".to_string(),
                        effectiveness: "High".to_string(),
                    },
                    SecurityControl {
                        name: "Input Validation".to_string(),
                        description: "Validate and sanitize all input parameters with allowlists".to_string(),
                        category: "Input Validation".to_string(),
                        effectiveness: "Medium".to_string(),
                    },
                ],
            },
            // Information Disclosure
            ThreatEntry {
                id: "T-STRIDE-003".to_string(),
                category: ThreatCategory::InformationDisclosure,
                description: "Sensitive data leaks through verbose error responses".to_string(),
                severity: ThreatSeverity::High,
                affected_component: "API Gateway".to_string(),
                attack_vector: "Network - Error response analysis".to_string(),
                impact: "Exposure of internal paths, stack traces, database schema".to_string(),
                controls: vec![
                    SecurityControl {
                        name: "Error Handling Policy".to_string(),
                        description: "Return generic error messages; log detailed errors server-side only".to_string(),
                        category: "Error Handling".to_string(),
                        effectiveness: "Medium".to_string(),
                    },
                    SecurityControl {
                        name: "Sensitive Data Masking".to_string(),
                        description: "Mask PII in logs and API responses".to_string(),
                        category: "Data Protection".to_string(),
                        effectiveness: "High".to_string(),
                    },
                ],
            },
            // DoS
            ThreatEntry {
                id: "T-STRIDE-004".to_string(),
                category: ThreatCategory::DenialOfService,
                description: "API endpoint flooded with malicious requests causing service degradation".to_string(),
                severity: ThreatSeverity::High,
                affected_component: "API Gateway".to_string(),
                attack_vector: "Network - Request flooding".to_string(),
                impact: "Service unavailable for legitimate users".to_string(),
                controls: vec![
                    SecurityControl {
                        name: "Rate Limiting".to_string(),
                        description: "Implement per-user and per-IP rate limits with Redis backend".to_string(),
                        category: "Availability".to_string(),
                        effectiveness: "High".to_string(),
                    },
                    SecurityControl {
                        name: "Web Application Firewall".to_string(),
                        description: "Deploy WAF with DDoS protection rules".to_string(),
                        category: "Network Security".to_string(),
                        effectiveness: "Medium".to_string(),
                    },
                ],
            },
            // EoP
            ThreatEntry {
                id: "T-STRIDE-005".to_string(),
                category: ThreatCategory::ElevationOfPrivilege,
                description: "Privilege escalation through JWT role manipulation".to_string(),
                severity: ThreatSeverity::Critical,
                affected_component: "Auth Service".to_string(),
                attack_vector: "Network - Token tampering".to_string(),
                impact: "Attacker gains admin privileges, full system access".to_string(),
                controls: vec![
                    SecurityControl {
                        name: "Role-Based Access Control".to_string(),
                        description: "Server-side role verification independent of token claims".to_string(),
                        category: "Authorization".to_string(),
                        effectiveness: "High".to_string(),
                    },
                    SecurityControl {
                        name: "Least Privilege Default".to_string(),
                        description: "Default to lowest privilege; require explicit admin assignment".to_string(),
                        category: "Authorization".to_string(),
                        effectiveness: "High".to_string(),
                    },
                ],
            },
            // Repudiation
            ThreatEntry {
                id: "T-STRIDE-006".to_string(),
                category: ThreatCategory::Repudiation,
                description: "Users deny performing actions due to insufficient audit logging".to_string(),
                severity: ThreatSeverity::Medium,
                affected_component: "Database".to_string(),
                attack_vector: "N/A - Internal process weakness".to_string(),
                impact: "Inability to attribute actions for compliance and forensics".to_string(),
                controls: vec![
                    SecurityControl {
                        name: "Immutable Audit Log".to_string(),
                        description: "Append-only audit trail with tamper-evident hashing".to_string(),
                        category: "Audit".to_string(),
                        effectiveness: "High".to_string(),
                    },
                    SecurityControl {
                        name: "Request Correlation IDs".to_string(),
                        description: "Track request lifecycle end-to-end with unique IDs".to_string(),
                        category: "Audit".to_string(),
                        effectiveness: "Medium".to_string(),
                    },
                ],
            },
        ]
    }

    fn generate_microservices_components(&self) -> Vec<Component> {
        vec![
            Component {
                name: "Service Mesh (Istio)".to_string(),
                type_: "mesh".to_string(),
                trust_level: "Trusted".to_string(),
                handles_secrets: false,
                exposed_to_internet: false,
                data_classification: "Internal".to_string(),
            },
            Component {
                name: "User Service".to_string(),
                type_: "service".to_string(),
                trust_level: "Trusted".to_string(),
                handles_secrets: false,
                exposed_to_internet: false,
                data_classification: "Confidential".to_string(),
            },
            Component {
                name: "Payment Service".to_string(),
                type_: "service".to_string(),
                trust_level: "Trusted".to_string(),
                handles_secrets: true,
                exposed_to_internet: false,
                data_classification: "Restricted".to_string(),
            },
            Component {
                name: "Notification Service".to_string(),
                type_: "service".to_string(),
                trust_level: "Semi-Trusted".to_string(),
                handles_secrets: false,
                exposed_to_internet: true,
                data_classification: "Internal".to_string(),
            },
            Component {
                name: "Key-Value Store (Redis)".to_string(),
                type_: "cache".to_string(),
                trust_level: "Semi-Trusted".to_string(),
                handles_secrets: false,
                exposed_to_internet: false,
                data_classification: "Internal".to_string(),
            },
        ]
    }

    fn generate_microservices_data_flows(&self) -> Vec<DataFlow> {
        vec![
            DataFlow {
                source: "API Gateway".to_string(),
                destination: "User Service".to_string(),
                protocol: "gRPC/mTLS".to_string(),
                data_type: "User Data + Auth Context".to_string(),
                encrypted: true,
                trusted: true,
                has_mitigations: true,
            },
            DataFlow {
                source: "User Service".to_string(),
                destination: "Payment Service".to_string(),
                protocol: "gRPC/mTLS".to_string(),
                data_type: "Payment Data (PCI)".to_string(),
                encrypted: true,
                trusted: true,
                has_mitigations: true,
            },
            DataFlow {
                source: "Payment Service".to_string(),
                destination: "Notification Service".to_string(),
                protocol: "HTTP/TLS".to_string(),
                data_type: "Alert Messages".to_string(),
                encrypted: true,
                trusted: true,
                has_mitigations: false,
            },
            DataFlow {
                source: "User Service".to_string(),
                destination: "Redis Cache".to_string(),
                protocol: "TCP/TLS".to_string(),
                data_type: "Session Data".to_string(),
                encrypted: true,
                trusted: true,
                has_mitigations: true,
            },
        ]
    }

    fn generate_microservices_threats(&self) -> Vec<ThreatEntry> {
        vec![
            ThreatEntry {
                id: "T-MICRO-001".to_string(),
                category: ThreatCategory::Tampering,
                description: "Service-to-service communication hijacked via mTLS certificate theft".to_string(),
                severity: ThreatSeverity::Critical,
                affected_component: "Service Mesh (Istio)".to_string(),
                attack_vector: "Network - Certificate compromise".to_string(),
                impact: "Full lateral movement between services".to_string(),
                controls: vec![
                    SecurityControl {
                        name: "Short-Lived Certificates".to_string(),
                        description: "Use SPIRE/SPIFED for automatic cert rotation (TTL < 1h)".to_string(),
                        category: "Identity".to_string(),
                        effectiveness: "High".to_string(),
                    },
                    SecurityControl {
                        name: "Mutual Authentication".to_string(),
                        description: "Enforce mTLS for all inter-service communication".to_string(),
                        category: "Network Security".to_string(),
                        effectiveness: "High".to_string(),
                    },
                ],
            },
            ThreatEntry {
                id: "T-MICRO-002".to_string(),
                category: ThreatCategory::InformationDisclosure,
                description: "Sensitive PCI data leaked through service logs".to_string(),
                severity: ThreatSeverity::Critical,
                affected_component: "Payment Service".to_string(),
                attack_vector: "Log analysis - plaintext sensitive data".to_string(),
                impact: "PCI DSS violation, fines, potential card data exfiltration".to_string(),
                controls: vec![
                    SecurityControl {
                        name: "Log Sanitization Pipeline".to_string(),
                        description: "Automated PII/PCI redaction in all log streams".to_string(),
                        category: "Data Protection".to_string(),
                        effectiveness: "High".to_string(),
                    },
                    SecurityControl {
                        name: "Structured Logging".to_string(),
                        description: "Use structured logs with automatic field classification".to_string(),
                        category: "Data Protection".to_string(),
                        effectiveness: "Medium".to_string(),
                    },
                ],
            },
            ThreatEntry {
                id: "T-MICRO-003".to_string(),
                category: ThreatCategory::DenialOfService,
                description: "Cascade failure from one service taking down others".to_string(),
                severity: ThreatSeverity::High,
                affected_component: "Service Mesh (Istio)".to_string(),
                attack_vector: "Network - Dependency chain failure".to_string(),
                impact: "Partial or complete service outage".to_string(),
                controls: vec![
                    SecurityControl {
                        name: "Circuit Breakers".to_string(),
                        description: "Implement circuit breakers with fallback responses".to_string(),
                        category: "Availability".to_string(),
                        effectiveness: "High".to_string(),
                    },
                    SecurityControl {
                        name: "Bulkhead Pattern".to_string(),
                        description: "Isolate service dependencies with independent resource pools".to_string(),
                        category: "Availability".to_string(),
                        effectiveness: "High".to_string(),
                    },
                ],
            },
            ThreatEntry {
                id: "T-MICRO-004".to_string(),
                category: ThreatCategory::Spoofing,
                description: "Unauthorized service impersonates legitimate microservice".to_string(),
                severity: ThreatSeverity::High,
                affected_component: "Service Mesh (Istio)".to_string(),
                attack_vector: "Network - Rogue pod injection".to_string(),
                impact: "Data exfiltration, supply chain attack via trusted channel".to_string(),
                controls: vec![
                    SecurityControl {
                        name: "Pod Security Admission".to_string(),
                        description: "Enforce restricted security context on all pods".to_string(),
                        category: "Pod Security".to_string(),
                        effectiveness: "High".to_string(),
                    },
                    SecurityControl {
                        name: "Network Policies".to_string(),
                        description: "Default-deny network policies with explicit allow lists".to_string(),
                        category: "Network Security".to_string(),
                        effectiveness: "Medium".to_string(),
                    },
                ],
            },
        ]
    }

    fn calculate_threat_summary(&self, threats: &[ThreatEntry]) -> ThreatSummary {
        let total = threats.len() as u32;
        let critical = threats.iter().filter(|t| matches!(t.severity, ThreatSeverity::Critical)).count() as u32;
        let high = threats.iter().filter(|t| matches!(t.severity, ThreatSeverity::High)).count() as u32;
        let medium = threats.iter().filter(|t| matches!(t.severity, ThreatSeverity::Medium)).count() as u32;
        let low = threats.iter().filter(|t| matches!(t.severity, ThreatSeverity::Low)).count() as u32;
        let total_controls: u32 = threats.iter().map(|t| t.controls.len() as u32).sum();

        let risk_score = (critical as f64 * 10.0 + high as f64 * 7.0 + medium as f64 * 4.0 + low as f64 * 1.0) / (total as f64).max(1.0);

        let risk_level = if risk_score >= 8.0 {
            "CRITICAL".to_string()
        } else if risk_score >= 5.0 {
            "HIGH".to_string()
        } else if risk_score >= 2.5 {
            "MEDIUM".to_string()
        } else {
            "LOW".to_string()
        };

        ThreatSummary {
            total_threats: total,
            critical,
            high,
            medium,
            low,
            total_controls,
            risk_score: (risk_score * 10.0).round() / 10.0,
            risk_level,
        }
    }
}

impl Default for ThreatModelEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_threat_model_web_app() {
        let engine = ThreatModelEngine::new();
        let model = engine.build_web_app_threat_model();
        assert_eq!(model.project_name, "Web Application Architecture");
        assert!(model.threats.len() > 0);
        assert!(model.components.len() > 0);
        assert!(model.summary.total_threats > 0);
        assert!(model.summary.total_controls > 0);
    }

    #[test]
    fn test_threat_model_microservices() {
        let engine = ThreatModelEngine::new();
        let model = engine.build_microservices_threat_model();
        assert_eq!(model.project_name, "Microservices Platform");
        assert!(model.threats.len() > 0);
        assert!(model.data_flows.len() > 0);
    }

    #[test]
    fn test_threat_severity_display() {
        assert_eq!(format!("{}", ThreatSeverity::Critical), "CRITICAL");
        assert_eq!(format!("{}", ThreatSeverity::High), "HIGH");
        assert_eq!(format!("{}", ThreatSeverity::Medium), "MEDIUM");
        assert_eq!(format!("{}", ThreatSeverity::Low), "LOW");
    }

    #[test]
    fn test_threat_category_display() {
        assert_eq!(format!("{}", ThreatCategory::Spoofing), "SPOOFING");
        assert_eq!(format!("{}", ThreatCategory::Tampering), "TAMPERING");
        assert_eq!(format!("{}", ThreatCategory::InformationDisclosure), "INFO DISCLOSURE");
        assert_eq!(format!("{}", ThreatCategory::DenialOfService), "DENIAL OF SERVICE");
    }

    #[test]
    fn test_risk_score_calculation() {
        let engine = ThreatModelEngine::new();
        let model = engine.build_web_app_threat_model();
        assert!(model.summary.risk_score > 0.0);
        assert!(!model.summary.risk_level.is_empty());
        assert!(model.summary.risk_level != "UNKNOWN");
    }
}
