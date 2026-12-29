//! # Sprint Planning & Prioritas CVE Mingguan
//!
//! Task 12: Susun daftar backlog remediasi kerentanan
//! dan target security automation untuk minggu berjalan.

use serde::{Deserialize, Serialize};

/// Priority level
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Priority {
    P0Critical,
    P1High,
    P2Medium,
    P3Low,
}

impl std::fmt::Display for Priority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Priority::P0Critical => write!(f, "P0 CRITICAL"),
            Priority::P1High => write!(f, "P1 HIGH"),
            Priority::P2Medium => write!(f, "P2 MEDIUM"),
            Priority::P3Low => write!(f, "P3 LOW"),
        }
    }
}

/// Backlog item (CVE remediation or automation task)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BacklogItem {
    pub ticket_id: String,
    pub title: String,
    pub priority: Priority,
    pub category: String,
    pub description: String,
    pub effort_estimate: String,
    pub assignee: String,
    pub due_date: String,
    pub status: String,
    pub dependencies: Vec<String>,
    pub security_impact: String,
}

/// Sprint plan
#[derive(Debug, Serialize, Deserialize)]
pub struct SprintPlan {
    pub sprint_id: String,
    pub sprint_name: String,
    pub start_date: String,
    pub end_date: String,
    pub objectives: Vec<String>,
    pub backlog_items: Vec<BacklogItem>,
    pub security_metrics: SecurityMetrics,
    pub summary: SprintSummary,
}

/// Sprint security metrics
#[derive(Debug, Serialize)]
pub struct SecurityMetrics {
    pub total_cves: u32,
    pub critical_cves: u32,
    pub automation_backlog: u32,
    total_effort_points: u32,
    team_capacity: String,
    compliance_deadline: String,
}

/// Sprint summary
#[derive(Debug, Serialize)]
pub struct SprintSummary {
    pub total_items: u32,
    pub critical_items: u32,
    pub automation_items: u32,
    pub estimated_hours: u32,
    pub readiness: String,
}

/// Sprint Planning Engine
pub struct SprintPlanningEngine {
    pub plans: Vec<SprintPlan>,
}

impl SprintPlanningEngine {
    pub fn new() -> Self {
        Self { plans: Vec::new() }
    }

    pub fn generate_sprint_plan(&self) -> SprintPlan {
        let objectives = vec![
            "Remediate all Critical and High CVEs identified in this week's scan".to_string(),
            "Complete KYverno policy coverage for all production namespaces".to_string(),
            "Reduce false positive rate in Falco alerts from 35% to below 20%".to_string(),
            "Update all container base images in the registry".to_string(),
            "Conduct architecture review for the new payment microservice".to_string(),
        ];

        let backlog_items = self.generate_backlog_items();

        let total_effort: u32 = backlog_items.iter()
            .filter(|b| matches!(b.estimate, "4h" | "8h"))
            .map(|_| if b.estimate == "8h" { 8 } else { 4 })
            .sum();

        let automation_count = backlog_items.iter()
            .filter(|b| b.category == "Security Automation")
            .count() as u32;

        SprintPlan {
            sprint_id: "SPRINT-2026-W52".to_string(),
            sprint_name: "Week 52 - CVE Remediation & Automation".to_string(),
            start_date: "2026-12-28".to_string(),
            end_date: "2027-01-03".to_string(),
            objectives,
            backlog_items,
            security_metrics: SecurityMetrics {
                total_cves: 8,
                critical_cves: 3,
                automation_backlog: automation_count,
                total_effort_points: total_effort,
                team_capacity: "4 engineers x 40 hours".to_string(),
                compliance_deadline: "2027-03-15 (SOC 2 audit)".to_string(),
            },
            summary: SprintSummary {
                total_items: backlog_items.len() as u32,
                critical_items: backlog_items.iter()
                    .filter(|b| matches!(b.priority, Priority::P0Critical))
                    .count() as u32,
                automation_items: automation_count,
                estimated_hours: total_effort,
                readiness: if total_effort <= 160 {
                    "ON TRACK".to_string()
                } else {
                    "OVER CAPACITY".to_string()
                },
            },
        }
    }

    fn generate_backlog_items(&self) -> Vec<BacklogItem> {
        vec![
            BacklogItem {
                ticket_id: "SEC-451".to_string(),
                title: "Update Log4j to >= 2.24.0 (CVE-2026-1234)".to_string(),
                priority: Priority::P0Critical,
                category: "CVE Remediation".to_string(),
                description: "Update all services using Apache Log4j to version 2.24.0 or later to address critical RCE vulnerability.".to_string(),
                estimate: "8h".to_string(),
                assignee: "team-backend".to_string(),
                due_date: "2026-12-30".to_string(),
                status: "In Progress".to_string(),
                dependencies: vec!["SEC-452".to_string()],
                security_impact: "Critical - Remote Code Execution in widely-used logging library".to_string(),
            },
            BacklogItem {
                ticket_id: "SEC-452".to_string(),
                title: "Update Spring Framework to >= 5.3.35 (CVE-2026-5678)".to_string(),
                priority: Priority::P0Critical,
                category: "CVE Remediation".to_string(),
                description: "Update Spring Framework to address method injection vulnerability.".to_string(),
                estimate: "4h".to_string(),
                assignee: "team-frontend".to_string(),
                due_date: "2026-12-30".to_string(),
                status: "Blocked".to_string(),
                dependencies: vec!["SEC-451".to_string()],
                security_impact: "Critical - Method Injection leading to potential data breach".to_string(),
            },
            BacklogItem {
                ticket_id: "SEC-453".to_string(),
                title: "Update PyYAML to >= 6.0.2 (CVE-2026-7890)".to_string(),
                priority: Priority::P0Critical,
                category: "CVE Remediation".to_string(),
                description: "Update PyYAML to address deserialization RCE in data pipeline.".to_string(),
                estimate: "4h".to_string(),
                assignee: "team-data".to_string(),
                due_date: "2026-12-30".to_string(),
                status: "Not Started".to_string(),
                dependencies: Vec::new(),
                security_impact: "Critical - Deserialization RCE in ML data processing pipeline".to_string(),
            },
            BacklogItem {
                ticket_id: "SEC-454".to_string(),
                title: "Deploy Kyverno policies for all production namespaces".to_string(),
                priority: Priority::P1High,
                category: "Security Automation".to_string(),
                description: "Deploy comprehensive Kyverno ClusterPolicy set covering pod security, image scanning, and resource limits.".to_string(),
                estimate: "8h".to_string(),
                assignee: "infra-team".to_string(),
                due_date: "2027-01-02".to_string(),
                status: "Not Started".to_string(),
                dependencies: vec!["SEC-455".to_string()],
                security_impact: "High - Ensures consistent security posture across all deployments".to_string(),
            },
            BacklogItem {
                ticket_id: "SEC-455".to_string(),
                title: "Tune Falco rules to reduce false positives".to_string(),
                priority: Priority::P1High,
                category: "Security Automation".to_string(),
                description: "Review and tune Falco runtime security rules to reduce false positive rate from 35% to below 20%.".to_string(),
                estimate: "8h".to_string(),
                assignee: "security-team".to_string(),
                due_date: "2027-01-02".to_string(),
                status: "Not Started".to_string(),
                dependencies: Vec::new(),
                security_impact: "High - Alert fatigue leads to missed critical events".to_string(),
            },
            BacklogItem {
                ticket_id: "SEC-456".to_string(),
                title: "Update container base images in registry".to_string(),
                priority: Priority::P1High,
                category: "CVE Remediation".to_string(),
                description: "Update all 45 container images in registry to use updated base images (alpine:3.19, ubuntu:24.04, node:20-slim).".to_string(),
                estimate: "8h".to_string(),
                assignee: "infra-team".to_string(),
                due_date: "2027-01-03".to_string(),
                status: "Not Started".to_string(),
                dependencies: Vec::new(),
                security_impact: "High - Base images contain multiple known CVEs".to_string(),
            },
            BacklogItem {
                ticket_id: "SEC-457".to_string(),
                title: "Architecture review for payment microservice".to_string(),
                priority: Priority::P1High,
                category: "Architecture Review".to_string(),
                description: "Conduct threat modeling and security architecture review for new payment processing service.".to_string(),
                estimate: "4h".to_string(),
                assignee: "security-architect".to_string(),
                due_date: "2027-01-03".to_string(),
                status: "Not Started".to_string(),
                dependencies: Vec::new(),
                security_impact: "High - PCI DSS scope change requires compliance assessment".to_string(),
            },
            BacklogItem {
                ticket_id: "SEC-458".to_string(),
                title: "Implement automated certificate rotation".to_string(),
                priority: Priority::P2Medium,
                category: "Security Automation".to_string(),
                description: "Deploy cert-manager with automatic ACME certificate rotation for all ingress resources.".to_string(),
                estimate: "4h".to_string(),
                assignee: "infra-team".to_string(),
                due_date: "2027-01-03".to_string(),
                status: "Not Started".to_string(),
                dependencies: Vec::new(),
                security_impact: "Medium - Reduces risk of certificate expiry causing service disruption".to_string(),
            },
            BacklogItem {
                ticket_id: "SEC-459".to_string(),
                title: "Add secret detection to pre-commit hooks".to_string(),
                priority: Priority::P2Medium,
                category: "Security Automation".to_string(),
                description: "Integrate Gitleaks pre-commit hook to prevent secrets from being committed to version control.".to_string(),
                estimate: "4h".to_string(),
                assignee: "security-team".to_string(),
                due_date: "2027-01-03".to_string(),
                status: "Not Started".to_string(),
                dependencies: Vec::new(),
                security_impact: "Medium - Prevents credential leakage through code commits".to_string(),
            },
        ]
    }
}

impl Default for SprintPlanningEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sprint_plan() {
        let engine = SprintPlanningEngine::new();
        let plan = engine.generate_sprint_plan();
        assert!(plan.backlog_items.len() > 0);
        assert!(plan.summary.total_items > 0);
        assert!(plan.summary.critical_items > 0);
    }

    #[test]
    fn test_priority_display() {
        assert_eq!(format!("{}", Priority::P0Critical), "P0 CRITICAL");
        assert_eq!(format!("{}", Priority::P3Low), "P3 LOW");
    }
}
