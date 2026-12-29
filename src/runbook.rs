//! # Mentoring & Dokumentasi Runbook
//!
//! Task 7: Pendampingan engineer dalam praktik secure coding
//! dan pembaruan dokumentasi SOP atau runbook insiden.

use serde::{Deserialize, Serialize};

/// Training topic
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum TrainingTopic {
    SecureCoding,
    OWASPTop10,
    SecretsManagement,
    KubernetesSecurity,
    IAMBestPractices,
    IncidentResponse,
    ThreatModeling,
    SecurityTesting,
}

impl std::fmt::Display for TrainingTopic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TrainingTopic::SecureCoding => write!(f, "Secure Coding"),
            TrainingTopic::OWASPTop10 => write!(f, "OWASP Top 10"),
            TrainingTopic::SecretsManagement => write!(f, "Secrets Management"),
            TrainingTopic::KubernetesSecurity => write!(f, "Kubernetes Security"),
            TrainingTopic::IAMBestPractices => write!(f, "IAM Best Practices"),
            TrainingTopic::IncidentResponse => write!(f, "Incident Response"),
            TrainingTopic::ThreatModeling => write!(f, "Threat Modeling"),
            TrainingTopic::SecurityTesting => write!(f, "Security Testing"),
        }
    }
}

/// Secure code review session
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeReviewSession {
    pub engineer: String,
    pub session_id: String,
    pub topic: String,
    date: String,
    duration_minutes: u32,
    issues_found: u32,
    issues_fixed: u32,
    key_learnings: Vec<String>,
}

/// Runbook entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunbookEntry {
    pub runbook_id: String,
    pub title: String,
    pub category: String,
    pub severity: String,
    pub triggers: Vec<String>,
    pub playbooks: Vec<PlaybookStep>,
    pub last_updated: String,
    pub owner: String,
}

/// Runbook step
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaybookStep {
    pub step_number: u32,
    pub action: String,
    pub command: String,
    pub expected_result: String,
    pub verification: String,
}

/// Engineering mentorship record
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MentorshipRecord {
    pub engineer: String,
    pub mentor: String,
    pub session_id: String,
    pub focus_area: String,
    pub activities: Vec<String>,
    pub outcome: String,
    pub next_step: String,
}

/// Documentation Report
#[derive(Debug, Serialize, Deserialize)]
pub struct DocumentationReport {
    pub date: String,
    pub code_review_sessions: Vec<CodeReviewSession>,
    pub runbooks: Vec<RunbookEntry>,
    pub mentorship_records: Vec<MentorshipRecord>,
    pub training_sessions: Vec<TrainingSession>,
    pub summary: DocumentationSummary,
}

/// Documentation summary
#[derive(Debug, Serialize)]
pub struct DocumentationSummary {
    pub code_reviews: u32,
    pub issues_fixed: u32,
    pub runbooks_count: u32,
    pub up_to_date: u32,
    pub out_of_date: u32,
    pub mentorship_sessions: u32,
    pub training_sessions: u32,
    pub engineers_mentored: Vec<String>,
}

/// Training session record
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrainingSession {
    pub session_id: String,
    pub topic: TrainingTopic,
    pub instructor: String,
    pub attendees: Vec<String>,
    pub duration_hours: f64,
    pub materials_url: String,
    pub completion_rate: f64,
}

/// Documentation Engine
pub struct DocumentationEngine {
    pub reports: Vec<DocumentationReport>,
}

impl DocumentationEngine {
    pub fn new() -> Self {
        Self { reports: Vec::new() }
    }

    pub fn generate_documentation_report(&self) -> DocumentationReport {
        let code_reviews = self.generate_code_review_sessions();
        let runbooks = self.generate_runbooks();
        let mentorship = self.generate_mentorship_records();
        let training = self.generate_training_sessions();
        let up_to_date = runbooks.iter()
            .filter(|r| r.last_updated >= "2026-12-01")
            .count() as u32;
        let out_of_date = runbooks.iter()
            .filter(|r| r.last_updated < "2026-12-01")
            .count() as u32;
        let total_fixed: u32 = code_reviews.iter().map(|r| r.issues_fixed).sum();
        let engineers_mentored: Vec<String> = mentorship.iter()
            .map(|m| m.engineer.clone())
            .collect::<std::collections::HashSet<_>>()
            .into_iter().collect();

        DocumentationReport {
            date: "2026-12-29".to_string(),
            code_review_sessions: code_reviews,
            runbooks,
            mentorship_records: mentorship,
            training_sessions: training,
            summary: DocumentationSummary {
                code_reviews: code_reviews.len() as u32,
                issues_fixed: total_fixed,
                runbooks_count: runbooks.len() as u32,
                up_to_date,
                out_of_date,
                mentorship_sessions: mentorship.len() as u32,
                training_sessions: training.len() as u32,
                engineers_mentored,
            },
        }
    }

    fn generate_code_review_sessions(&self) -> Vec<CodeReviewSession> {
        vec![
            CodeReviewSession {
                engineer: "dev-jane".to_string(),
                session_id: "CR-2026-001".to_string(),
                topic: "Input Validation & SQL Injection Prevention".to_string(),
                date: "2026-12-29".to_string(),
                duration_minutes: 45,
                issues_found: 3,
                issues_fixed: 2,
                key_learnings: vec![
                    "Always use parameterized queries instead of string concatenation".to_string(),
                    "Implement input validation at both client and server level".to_string(),
                    "Use ORM frameworks to reduce SQL injection risk".to_string(),
                ],
            },
            CodeReviewSession {
                engineer: "dev-alex".to_string(),
                session_id: "CR-2026-002".to_string(),
                topic: "Authentication & Session Management".to_string(),
                date: "2026-12-29".to_string(),
                duration_minutes: 30,
                issues_found: 2,
                issues_fixed: 2,
                key_learnings: vec![
                    "Use secure, HttpOnly, SameSite cookies for session tokens".to_string(),
                    "Implement proper session timeout and invalidation".to_string(),
                ],
            },
            CodeReviewSession {
                engineer: "dev-sarah".to_string(),
                session_id: "CR-2026-003".to_string(),
                topic: "API Rate Limiting & Throttling".to_string(),
                date: "2026-12-28".to_string(),
                duration_minutes: 25,
                issues_found: 1,
                issues_fixed: 1,
                key_learnings: vec![
                    "Implement rate limiting at API gateway level".to_string(),
                    "Use sliding window algorithm for accurate rate tracking".to_string(),
                ],
            },
        ]
    }

    fn generate_runbooks(&self) -> Vec<RunbookEntry> {
        vec![
            RunbookEntry {
                runbook_id: "RB-001".to_string(),
                title: "Response to RCE Detection".to_string(),
                category: "Incident Response".to_string(),
                severity: "Critical".to_string(),
                triggers: vec![
                    "Falco detects RCE pattern".to_string(),
                    "WAF blocks RCE attempt".to_string(),
                    "IDS/IPS alerts on shell execution".to_string(),
                ],
                playbooks: vec![
                    PlaybookStep {
                        step_number: 1,
                        action: "Isolate affected pod/container".to_string(),
                        command: "kubectl stop pod <pod-name> -n <namespace>".to_string(),
                        expected_result: "Pod terminates, traffic shifts to healthy replicas".to_string(),
                        verification: "kubectl get pods | grep <pod-name> returns no results".to_string(),
                    },
                    PlaybookStep {
                        step_number: 2,
                        action: "Capture forensics snapshot".to_string(),
                        command: "kubectl exec -it <pod> -- tar czf /tmp/forensics.tar.gz /var/log /tmp".to_string(),
                        expected_result: "Forensics archive created".to_string(),
                        verification: "ls -lh /tmp/forensics.tar.gz confirms file exists".to_string(),
                    },
                    PlaybookStep {
                        step_number: 3,
                        action: "Create incident ticket".to_string(),
                        command: "curl -X POST https://jira.internal/api/incident -d '{\"severity\": \"P1\"}'".to_string(),
                        expected_result: "Incident ticket created with P1 severity".to_string(),
                        verification: "Ticket number returned from Jira API".to_string(),
                    },
                ],
                last_updated: "2026-12-15".to_string(),
                owner: "security-team".to_string(),
            },
            RunbookEntry {
                runbook_id: "RB-002".to_string(),
                title: "Credential Compromise Response".to_string(),
                category: "Incident Response".to_string(),
                severity: "Critical".to_string(),
                triggers: vec![
                    "Secrets detected in public repository".to_string(),
                    "Unusual API key usage pattern".to_string(),
                    "Credential leak reported by external party".to_string(),
                ],
                playbooks: vec![
                    PlaybookStep {
                        step_number: 1,
                        action: "Revoke compromised credentials immediately".to_string(),
                        command: "aws iam delete-access-key --access-key-id <key-id> --user-name <user>".to_string(),
                        expected_result: "Access key is invalidated within 30 seconds".to_string(),
                        verification: "aws iam list-access-keys --user-name <user> confirms removal".to_string(),
                    },
                    PlaybookStep {
                        step_number: 2,
                        action: "Rotate all affected credentials".to_string(),
                        command: "vault write -field=secret aws/creds/production rotate=true".to_string(),
                        expected_result: "New credentials issued with short TTL".to_string(),
                        verification: "New credentials verified with test-api-call".to_string(),
                    },
                ],
                last_updated: "2026-12-20".to_string(),
                owner: "security-team".to_string(),
            },
            RunbookEntry {
                runbook_id: "RB-003".to_string(),
                title: "DDoS Mitigation".to_string(),
                category: "Availability".to_string(),
                severity: "High".to_string(),
                triggers: vec![
                    "Traffic exceeds 200% of normal baseline".to_string(),
                    "WAF detects volumetric attack".to_string(),
                    "CloudWatch reports latency spike".to_string(),
                ],
                playbooks: vec![
                    PlaybookStep {
                        step_number: 1,
                        action: "Enable CloudFront DDoS protection mode".to_string(),
                        command: "aws cloudfront update-distribution --id <dist-id> --distribution-config <config>".to_string(),
                        expected_result: "CloudFront enters DDoS protection mode".to_string(),
                        verification: "CloudFront console shows protection active".to_string(),
                    },
                    PlaybookStep {
                        step_number: 2,
                        action: "Activate AWS Shield Advanced".to_string(),
                        command: "aws shield create-protection --name prod-protection --resource-arn <arn>".to_string(),
                        expected_result: "Shield Advanced protection activated".to_string(),
                        verification: "AWS Shield console shows protection status: Active".to_string(),
                    },
                ],
                last_updated: "2026-11-15".to_string(),
                owner: "infra-team".to_string(),
            },
        ]
    }

    fn generate_mentorship_records(&self) -> Vec<MentorshipRecord> {
        vec![
            MentorshipRecord {
                engineer: "dev-jane".to_string(),
                mentor: "senior-security-engineer".to_string(),
                session_id: "MENT-2026-001".to_string(),
                focus_area: "Secure coding patterns for REST APIs".to_string(),
                activities: vec![
                    "Code review of authentication module".to_string(),
                    "Workshop on parameterized queries".to_string(),
                    "Pair programming on input validation middleware".to_string(),
                ],
                outcome: "All SQL injection vulnerabilities fixed; engineer confident with ORM usage".to_string(),
                next_step: "Review API response handling and data exposure prevention".to_string(),
            },
            MentorshipRecord {
                engineer: "dev-alex".to_string(),
                mentor: "senior-security-engineer".to_string(),
                session_id: "MENT-2026-002".to_string(),
                focus_area: "Kubernetes security context configuration".to_string(),
                activities: vec![
                    "Review of PodSecurityPolicies".to_string(),
                    "Workshop on CIS Kubernetes Benchmark".to_string(),
                    "Hands-on: applying securityContext to manifests".to_string(),
                ],
                outcome: "All deployment manifests updated with restricted security context".to_string(),
                next_step: "Network policies and RBAC configuration review".to_string(),
            },
        ]
    }

    fn generate_training_sessions(&self) -> Vec<TrainingSession> {
        vec![
            TrainingSession {
                session_id: "TRN-2026-Q4-01".to_string(),
                topic: TrainingTopic::OWASPTop10,
                instructor: "security-architect".to_string(),
                attendees: vec!["dev-jane".to_string(), "dev-alex".to_string(), "dev-mike".to_string(), "dev-sarah".to_string()],
                duration_hours: 2.5,
                materials_url: "https://wiki.internal/training/owasp-top10-2026".to_string(),
                completion_rate: 100.0,
            },
            TrainingSession {
                session_id: "TRN-2026-Q4-02".to_string(),
                topic: TrainingTopic::SecretsManagement,
                instructor: "devops-lead".to_string(),
                attendees: vec!["dev-jane".to_string(), "dev-alex".to_string()],
                duration_hours: 1.5,
                materials_url: "https://wiki.internal/training/secrets-vault".to_string(),
                completion_rate: 100.0,
            },
            TrainingSession {
                session_id: "TRN-2026-Q4-03".to_string(),
                topic: TrainingTopic::IncidentResponse,
                instructor: "incident-manager".to_string(),
                attendees: vec!["dev-jane".to_string(), "dev-alex".to_string(), "dev-mike".to_string(), "dev-sarah".to_string(), "devops-oncall".to_string()],
                duration_hours: 3.0,
                materials_url: "https://wiki.internal/training/incident-response".to_string(),
                completion_rate: 80.0,
            },
        ]
    }
}

impl Default for DocumentationEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_documentation_report() {
        let engine = DocumentationEngine::new();
        let report = engine.generate_documentation_report();
        assert!(report.code_review_sessions.len() > 0);
        assert!(report.runbooks.len() > 0);
        assert!(report.summary.code_reviews > 0);
        assert!(report.summary.issues_fixed > 0);
    }

    #[test]
    fn test_training_topic_display() {
        assert_eq!(format!("{}", TrainingTopic::OWASPTop10), "OWASP Top 10");
        assert_eq!(format!("{}", TrainingTopic::IncidentResponse), "Incident Response");
    }
}
