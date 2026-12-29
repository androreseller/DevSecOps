//! # Security Tech Debt & Post-Mortem Mingguan
//!
//! Task 13: Selesaikan security tech debt, lengkapi dokumentasi
//! pembelajaran insiden, dan lakukan handover akhir pekan.

use serde::{Deserialize, Serialize};

/// Tech debt category
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum TechDebtCategory {
    TechnicalDebt,
    ProcessGap,
    Documentation,
    Automation,
    Training,
}

impl std::fmt::Display for TechDebtCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TechDebtCategory::TechnicalDebt => write!(f, "Technical Debt"),
            TechDebtCategory::ProcessGap => write!(f, "Process Gap"),
            TechDebtCategory::Documentation => write!(f, "Documentation"),
            TechDebtCategory::Automation => write!(f, "Automation"),
            TechDebtCategory::Training => write!(f, "Training"),
        }
    }
}

/// Tech debt item
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechDebtItem {
    pub item_id: String,
    pub title: String,
    pub category: TechDebtCategory,
    pub description: String,
    pub impact: String,
    pub estimated_effort: String,
    pub resolution: String,
    pub status: String,
}

/// Post-mortem entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostMortem {
    pub incident_id: String,
    pub title: String,
    pub date: String,
    pub duration_minutes: u32,
    pub severity: String,
    pub root_cause: String,
    pub timeline: Vec<TimelineEntry>,
    pub impact: String,
    pub corrective_actions: Vec<CorrectiveAction>,
    pub preventive_actions: Vec<PreventiveAction>,
    pub lessons_learned: Vec<String>,
    pub status: String,
}

/// Timeline entry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub timestamp: String,
    pub event: String,
    pub action: String,
}

/// Corrective action
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrectiveAction {
    pub action_id: String,
    pub description: String,
    pub assignee: String,
    pub due_date: String,
    pub status: String,
}

/// Preventive action
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreventiveAction {
    pub action_id: String,
    pub description: String,
    pub type_: String,
    pub estimated_effort: String,
    pub status: String,
}

/// Weekly Report
#[derive(Debug, Serialize, Deserialize)]
pub struct WeeklyReport {
    pub week_start: String,
    pub week_end: String,
    pub tech_debt_resolved: Vec<TechDebtItem>,
    pub tech_debt_remaining: Vec<TechDebtItem>,
    pub post_mortems: Vec<PostMortem>,
    pub handover_notes: Vec<String>,
    pub summary: WeeklySummary,
}

/// Weekly summary
#[derive(Debug, Serialize)]
pub struct WeeklySummary {
    pub tech_debt_resolved: u32,
    pub tech_debt_remaining: u32,
    pub total_tech_debt_hours: u32,
    pub post_mortems_completed: u32,
    pub open_incidents: u32,
    pub handover_items: u32,
    pub readiness: String,
}

/// Weekly Report Engine
pub struct WeeklyReportEngine {
    pub reports: Vec<WeeklyReport>,
}

impl WeeklyReportEngine {
    pub fn new() -> Self {
        Self { reports: Vec::new() }
    }

    pub fn generate_weekly_report(&self) -> WeeklyReport {
        let resolved = self.generate_resolved_debt();
        let remaining = self.generate_remaining_debt();
        let post_mortems = self.generate_post_mortems();
        let handover_notes = self.generate_handover_notes();
        let total_hours: u32 = remaining.iter()
            .filter_map(|d| {
                match d.estimated_effort.as_str() {
                    "4h" => Some(4),
                    "8h" => Some(8),
                    "16h" => Some(16),
                    _ => None,
                }
            })
            .sum();

        WeeklyReport {
            week_start: "2026-12-22".to_string(),
            week_end: "2026-12-26".to_string(),
            tech_debt_resolved: resolved,
            tech_debt_remaining: remaining,
            post_mortems,
            handover_notes,
            summary: WeeklySummary {
                tech_debt_resolved: resolved.len() as u32,
                tech_debt_remaining: remaining.len() as u32,
                total_tech_debt_hours: total_hours,
                post_mortems_completed: post_mortems.len() as u32,
                open_incidents: post_mortems.iter()
                    .filter(|p| matches!(p.status, "Open"))
                    .count() as u32,
                handover_items: handover_notes.len() as u32,
                readiness: if total_hours <= 40 {
                    "ON TRACK".to_string()
                } else {
                    "NEEDS PRIORITIZATION".to_string()
                },
            },
        }
    }

    fn generate_resolved_debt(&self) -> Vec<TechDebtItem> {
        vec![
            TechDebtItem {
                item_id: "TD-2026-045".to_string(),
                title: "Migrate hardcoded AWS credentials to Vault".to_string(),
                category: TechDebtCategory::TechnicalDebt,
                description: "Three services had hardcoded AWS credentials in environment variables instead of using Vault.",to_string(),
                impact: "Credential rotation was manual; risk of long-lived keys if team member leaves.",to_string(),
                estimated_effort: "8h".to_string(),
                resolution: "All three services migrated to Vault dynamic credentials with 1-hour TTL.".to_string(),
                status: "Resolved".to_string(),
            },
            TechDebtItem {
                item_id: "TD-2026-046".to_string(),
                title: "Update stale runbook for database failover".to_string(),
                category: TechDebtCategory::Documentation,
                description: "RDS failover runbook was based on old multi-AZ setup that was decommissioned.",to_string(),
                impact: "Inaccurate runbook could cause extended outage during actual failover event.",to_string(),
                estimated_effort: "4h".to_string(),
                resolution: "Runbook updated with current architecture; tested in staging environment.",to_string(),
                status: "Resolved".to_string(),
            },
            TechDebtItem {
                item_id: "TD-2026-047".to_string(),
                title: "Add automated container image tag validation".to_string(),
                category: TechDebtCategory::Automation,
                description: "CI/CD pipeline allowed images without semantic version tags.",to_string(),
                impact: "Unversioned images caused rollback difficulties during production incidents.",to_string(),
                estimated_effort: "4h".to_string(),
                resolution: "Added OPA policy to reject images without semantic version tags.",to_string(),
                status: "Resolved".to_string(),
            },
        ]
    }

    fn generate_remaining_debt(&self) -> Vec<TechDebtItem> {
        vec![
            TechDebtItem {
                item_id: "TD-2026-048".to_string(),
                title: "Implement centralized logging for legacy services".to_string(),
                category: TechDebtCategory::TechnicalDebt,
                description: "Four legacy services still write logs to local filesystem instead of centralized SIEM.",to_string(),
                impact: "Log fragmentation delays incident investigation; non-compliant with retention policy.",to_string(),
                estimated_effort: "16h".to_string(),
                resolution: "Not started; scheduled for next sprint.".to_string(),
                status: "Planned".to_string(),
            },
            TechDebtItem {
                item_id: "TD-2026-049".to_string(),
                title: "Standardize network policy templates".to_string(),
                category: TechDebtCategory::ProcessGap,
                description: "Each team creates custom network policies without standardized templates.",to_string(),
                impact: "Inconsistent security posture; some namespaces have overly permissive policies.",to_string(),
                estimated_effort: "8h".to_string(),
                resolution: "Draft templates created; awaiting review from security architecture team.",to_string(),
                status: "In Progress".to_string(),
            },
            TechDebtItem {
                item_id: "TD-2026-050".to_string(),
                title: "Automate compliance evidence collection".to_string(),
                category: TechDebtCategory::Automation,
                description: "SOC 2 compliance evidence is manually collected, taking 2-3 days per audit cycle.",to_string(),
                impact: "Manual process is error-prone and delays audit completion.",to_string(),
                estimated_effort: "16h".to_string(),
                resolution: "Not started; requires integration with compliance tooling.",to_string(),
                status: "Planned".to_string(),
            },
        ]
    }

    fn generate_post_mortems(&self) -> Vec<PostMortem> {
        vec![
            PostMortem {
                incident_id: "INC-2026-042".to_string(),
                title: "Production API Gateway Outage - TLS Certificate Expired".to_string(),
                date: "2026-12-24".to_string(),
                duration_minutes: 45,
                severity: "High".to_string(),
                root_cause: "TLS certificate for api.company.com expired at 00:00 UTC on 2026-12-24. Automated renewal failed due to DNS verification issue.".to_string(),
                timeline: vec![
                    TimelineEntry {
                        timestamp: "2026-12-24T00:00:00Z".to_string(),
                        event: "Certificate expires".to_string(),
                        action: "API Gateway returns 502; alerts fire".to_string(),
                    },
                    TimelineEntry {
                        timestamp: "2026-12-24T00:05:00Z".to_string(),
                        event: "On-call engineer notified".to_string(),
                        action: "Engineer begins investigation".to_string(),
                    },
                    TimelineEntry {
                        timestamp: "2026-12-24T00:12:00Z".to_string(),
                        event: "Root cause identified: expired TLS cert".to_string(),
                        action: "Manual certificate renewal initiated".to_string(),
                    },
                    TimelineEntry {
                        timestamp: "2026-12-24T00:45:00Z".to_string(),
                        event: "Service restored".to_string(),
                        action: "New certificate deployed; service healthy".to_string(),
                    },
                ],
                impact: "45-minute service outage; ~15,000 failed requests; customer SLA impact".to_string(),
                corrective_actions: vec![
                    CorrectiveAction {
                        action_id: "CA-001".to_string(),
                        description: "Implement certificate expiry alerting at 30-day, 14-day, 7-day, and 1-day thresholds.".to_string(),
                        assignee: "infra-team".to_string(),
                        due_date: "2026-12-31".to_string(),
                        status: "Open".to_string(),
                    },
                    CorrectiveAction {
                        action_id: "CA-002".to_string(),
                        description: "Add automated DNS verification check before certificate renewal.".to_string(),
                        assignee: "infra-team".to_string(),
                        due_date: "2026-12-31".to_string(),
                        status: "Open".to_string(),
                    },
                ],
                preventive_actions: vec![
                    PreventiveAction {
                        action_id: "PA-001".to_string(),
                        description: "Deploy multi-provider certificate management (ACM + Let's Encrypt) for redundancy.".to_string(),
                        type_: "Automation".to_string(),
                        estimated_effort: "8h".to_string(),
                        status: "Planned".to_string(),
                    },
                ],
                lessons_learned: vec![
                    "Certificate expiry alerts need to trigger at multiple thresholds".to_string(),
                    "DNS verification dependency is a single point of failure".to_string(),
                    "Manual intervention should not be required for certificate renewal".to_string(),
                ],
                status: "Open".to_string(),
            },
        ]
    }

    fn generate_handover_notes(&self) -> Vec<String> {
        vec![
            "INC-4521 (Falco RCE detection) - investigation ongoing. Forensics captured; security team analyzing.".to_string(),
            "INC-4522 (TLS cert expiry) - resolved. Corrective actions open for infra-team.".to_string(),
            "CVE-2026-1234 (Log4j) - remediation in progress for team-backend. ETA: Dec 30.".to_string(),
            "CVE-2026-5678 (Spring) - blocked by dependency on CVE-1234 fix. ETA: Dec 30.".to_string(),
            "CVE-2026-7890 (PyYAML) - assigned to team-data. Not yet started.".to_string(),
            "Release v2.3.1 - BLOCKED by GATE-06 (security group SSH from 0.0.0.0/0). Needs fix before deploy.".to_string(),
            "On-call schedule: Dec 30 - Alex; Dec 31 - Sarah; Jan 1 - Jane (holiday)".to_string(),
        ]
    }
}

impl Default for WeeklyReportEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_weekly_report() {
        let engine = WeeklyReportEngine::new();
        let report = engine.generate_weekly_report();
        assert!(report.tech_debt_resolved.len() > 0);
        assert!(report.tech_debt_remaining.len() > 0);
        assert!(report.post_mortems.len() > 0);
        assert!(report.handover_notes.len() > 0);
    }
}
