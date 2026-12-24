//! # Triage Engine
//!
//! Mesin triage untuk memprioritaskan CVE kritis/tinggi dan melakukan
//! penugasan ke tim developer dengan SLA yang ditentukan.

use std::collections::HashMap;
use vulnerability_models::*;
use serde::{Deserialize, Serialize};

/// Tim developer yang terlibat
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeveloperTeam {
    pub members: Vec<Developer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Developer {
    pub name: String,
    pub role: String,
    pub specialty: Vec<String>, // backend, frontend, infra, security
}

impl DeveloperTeam {
    pub fn new() -> Self {
        Self {
            members: vec![
                Developer {
                    name: "Budi Santoso".into(),
                    role: "Senior Backend Developer".into(),
                    specialty: vec!["backend".into(), "security".into()],
                },
                Developer {
                    name: "Sari Dewi".into(),
                    role: "Senior Frontend Developer".into(),
                    specialty: vec!["frontend".into(), "security".into()],
                },
                Developer {
                    name: "Andi Pratama".into(),
                    role: "DevOps Engineer".into(),
                    specialty: vec!["infra".into(), "security".into()],
                },
                Developer {
                    name: "Rina Wulandari".into(),
                    role: "Security Engineer".into(),
                    specialty: vec!["security".into(), "backend".into()],
                },
                Developer {
                    name: "Hendra Wijaya".into(),
                    role: "Junior Developer".into(),
                    specialty: vec!["frontend".into(), "backend".into()],
                },
            ],
        }
    }
}

/// SLA berdasarkan severity (dalam jam)
fn get_sla_hours(severity: &Severity) -> u64 {
    match severity {
        Severity::Critical => 4,
        Severity::High => 24,
        Severity::Medium => 72,
        Severity::Low => 168,
        Severity::Informational => 720,
    }
}

/// Hitung skor prioritas berdasarkan CVSS + faktor lingkungan
pub fn calculate_priority_score(vuln: &Vulnerability, exploitability_factor: f64, impact_factor: f64) -> PriorityScore {
    let base_score = vuln.cvss_score;
    let environmental_factor = match vuln.severity {
        Severity::Critical => 1.5,
        Severity::High => 1.3,
        Severity::Medium => 1.1,
        Severity::Low => 1.0,
        Severity::Informational => 0.9,
    };

    let total = base_score * exploitability_factor * impact_factor * environmental_factor;

    PriorityScore {
        vulnerability_id: vuln.id.clone(),
        cve_id: vuln.cve_id.clone(),
        base_score,
        exploitability: exploitability_factor,
        impact: impact_factor,
        environmental_factor,
        total_score: (total * 100.0).round() / 100.0,
        rank: 0,
    }
}

/// Tentukan developer yang sesuai untuk setiap vulnerability
pub fn assign_to_developer(vuln: &Vulnerability, team: &DeveloperTeam) -> String {
    let _vuln_type_name = format!("{:?}", vuln.vuln_type);

    // Default security engineer untuk semua
    let default_dev = &team.members[3]; // Rina - Security Engineer

    match vuln.scan_source {
        ScanSource::Sast => {
            // SAST biasanya ditangani oleh developer backend/frontend
            match vuln.vuln_type {
                VulnerabilityType::CrossSiteScripting => &team.members[1], // Sari - Frontend
                VulnerabilityType::SqlInjection => &team.members[0], // Budi - Backend
                VulnerabilityType::CommandInjection => &team.members[0], // Budi - Backend
                VulnerabilityType::HardcodedCredentials => &team.members[3], // Rina - Security
                VulnerabilityType::PathTraversal => &team.members[0], // Budi - Backend
                _ => default_dev,
            }
        }
        ScanSource::Dast => {
            match vuln.vuln_type {
                VulnerabilityType::CrossSiteScripting => &team.members[1], // Sari - Frontend
                VulnerabilityType::SensitiveDataExposure => &team.members[3], // Rina - Security
                _ => default_dev,
            }
        }
        ScanSource::Sca => &team.members[0], // SCA dependencies -> Backend
        ScanSource::Container => &team.members[2], // Container -> DevOps
    }
    .name
    .clone()
}

/// Lakukan triase untuk semua vulnerability dari hasil scan
pub fn triage_all_scans(
    scan_results: &[ScanResult],
    team: &DeveloperTeam,
) -> TriageReport {
    let mut all_vulns: Vec<&Vulnerability> = Vec::new();
    for result in scan_results {
        for vuln in &result.vulnerabilities {
            all_vulns.push(vuln);
        }
    }

    // Hitung skor prioritas
    let mut scores: Vec<PriorityScore> = all_vulns
        .iter()
        .map(|v| {
            let exploit = if v.cvss_score >= 9.0 { 1.2 } else if v.cvss_score >= 7.0 { 1.0 } else { 0.8 };
            let impact = if v.severity == Severity::Critical { 1.5 } else if v.severity == Severity::High { 1.3 } else { 1.0 };
            calculate_priority_score(v, exploit, impact)
        })
        .collect();

    // Sort by total_score descending
    scores.sort_by(|a, b| b.total_score.partial_cmp(&a.total_score).unwrap_or(std::cmp::Ordering::Equal));

    // Assign rank
    for (i, score) in scores.iter_mut().enumerate() {
        score.rank = (i + 1) as u32;
    }

    // Buat keputusan triage
    let mut triage_decisions: Vec<TriageDecision> = Vec::new();
    let now = "2024-12-24T12:00:00Z";

    for vuln in &all_vulns {
        let assigned = assign_to_developer(vuln, team);
        let sla_hours = get_sla_hours(&vuln.severity);

        // Tentukan status triage berdasarkan severity
        let (status, notes) = match &vuln.severity {
            Severity::Critical => (TriageStatus::Accepted,
                format!("CRITICAL: Immediate fix required. P0 issue. Escalated to lead engineer.")),
            Severity::High => (TriageStatus::Accepted,
                format!("HIGH: Urgent fix needed. Schedule for next sprint.")),
            Severity::Medium => (TriageStatus::InReview,
                format!("MEDIUM: Under review by {} for triage decision.", assigned)),
            Severity::Low => (TriageStatus::InReview,
                format!("LOW: Low priority. Will review in next triage meeting.")),
            Severity::Informational => (TriageStatus::Ignored,
                format!("INFO: Informational finding. No fix required. Documented for awareness.")),
        };

        let decision = TriageDecision::new(
            &vuln.id,
            &vuln.cve_id,
            vuln.severity.clone(),
            status,
            &assigned,
            &notes,
            &format!("{}T{}:00:00Z", now, sla_hours),
        );

        triage_decisions.push(decision);
    }

    // Hitung ringkasan
    let mut by_severity: HashMap<String, u32> = HashMap::new();
    let mut by_source: HashMap<String, u32> = HashMap::new();
    let mut by_status: HashMap<String, u32> = HashMap::new();

    for vuln in &all_vulns {
        *by_severity.entry(vuln.severity.to_string()).or_insert(0) += 1;
        *by_source.entry(vuln.scan_source.to_string()).or_insert(0) += 1;
    }
    for decision in &triage_decisions {
        *by_status.entry(decision.status.to_string()).or_insert(0) += 1;
    }

    TriageReport {
        report_id: "TR-20241224-001".into(),
        generated_at: "2024-12-24T12:00:00Z".into(),
        total_vulnerabilities: all_vulns.len() as u32,
        by_severity,
        by_source,
        by_status,
        triage_decisions,
        priority_scores: scores,
    }
}

/// Filter vulnerability berdasarkan severity
pub fn filter_by_severity<'a>(vulns: &'a [Vulnerability], min_severity: &Severity) -> Vec<&'a Vulnerability> {
    vulns
        .iter()
        .filter(|v| severity_ge(&v.severity, min_severity))
        .collect()
}

fn severity_ge(a: &Severity, b: &Severity) -> bool {
    // Returns true if a >= b (i.e., a is at least as severe as b)
    let severity_rank = |s: &Severity| -> u8 {
        match s {
            Severity::Critical => 4,
            Severity::High => 3,
            Severity::Medium => 2,
            Severity::Low => 1,
            Severity::Informational => 0,
        }
    };
    severity_rank(a) >= severity_rank(b)
}

/// Filter hanya vulnerability yang butuh tindakan (Accepted + InReview)
pub fn get_actionable_vulns(decisions: &[TriageDecision]) -> Vec<&TriageDecision> {
    decisions
        .iter()
        .filter(|d| {
            matches!(d.status, TriageStatus::Accepted | TriageStatus::InReview)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_team() -> DeveloperTeam {
        DeveloperTeam::new()
    }

    fn create_test_vulns() -> Vec<Vulnerability> {
        vec![
            Vulnerability::new("V1", "CVE-2024-1001", Severity::Critical, 9.8, ScanSource::Sast,
                VulnerabilityType::SqlInjection, "SQLi", "SQL injection found", "Fix SQLi"),
            Vulnerability::new("V2", "CVE-2024-2001", Severity::High, 7.5, ScanSource::Dast,
                VulnerabilityType::CrossSiteScripting, "XSS", "XSS found", "Fix XSS"),
            Vulnerability::new("V3", "CVE-2024-3001", Severity::Medium, 5.0, ScanSource::Sca,
                VulnerabilityType::OutdatedDependency, "Old dep", "Outdated dependency", "Update dep"),
            Vulnerability::new("V4", "CVE-2024-4001", Severity::Critical, 9.1, ScanSource::Container,
                VulnerabilityType::PrivilegeEscalation, "Priv Esc", "Privilege escalation", "Fix container"),
        ]
    }

    #[test]
    fn test_sla_hours() {
        assert_eq!(get_sla_hours(&Severity::Critical), 4);
        assert_eq!(get_sla_hours(&Severity::High), 24);
        assert_eq!(get_sla_hours(&Severity::Medium), 72);
        assert_eq!(get_sla_hours(&Severity::Low), 168);
    }

    #[test]
    fn test_priority_score_calculation() {
        let vuln = Vulnerability::new("V1", "CVE-2024-1001", Severity::Critical, 9.8, ScanSource::Sast,
            VulnerabilityType::SqlInjection, "SQLi", "SQLi", "Fix");
        let score = calculate_priority_score(&vuln, 1.2, 1.5);
        // 9.8 * 1.2 * 1.5 * 1.5 = 26.46
        assert!(score.total_score > 20.0);
        assert_eq!(score.base_score, 9.8);
    }

    #[test]
    fn test_assign_to_developer() {
        let team = create_test_team();
        let vuln = Vulnerability::new("V1", "C1", Severity::High, 7.0, ScanSource::Sast,
            VulnerabilityType::CrossSiteScripting, "XSS", "XSS", "Fix XSS");
        let assigned = assign_to_developer(&vuln, &team);
        assert_eq!(assigned, "Sari Dewi");
    }

    #[test]
    fn test_assign_container_to_devops() {
        let team = create_test_team();
        let vuln = Vulnerability::new("V1", "C1", Severity::Critical, 9.9, ScanSource::Container,
            VulnerabilityType::PrivilegeEscalation, "PrivEsc", "PrivEsc", "Fix");
        let assigned = assign_to_developer(&vuln, &team);
        assert_eq!(assigned, "Andi Pratama");
    }

    #[test]
    fn test_filter_by_severity_critical_only() {
        let vulns = create_test_vulns();
        let criticals = filter_by_severity(&vulns, &Severity::Critical);
        assert_eq!(criticals.len(), 2);
    }

    #[test]
    fn test_filter_by_severity_high_and_above() {
        let vulns = create_test_vulns();
        let high_and_above = filter_by_severity(&vulns, &Severity::High);
        assert_eq!(high_and_above.len(), 3); // 2 critical + 1 high
    }

    #[test]
    fn test_triage_report_structure() {
        let scans = vec![ScanResult {
            scan_id: "S1".into(), tool_name: "Tool1".into(),
            scan_source: ScanSource::Sast, timestamp: "2024-12-24T08:00:00Z".into(),
            target: "repo1".into(), vulnerabilities: create_test_vulns(),
        }];
        let team = create_test_team();
        let report = triage_all_scans(&scans, &team);

        assert_eq!(report.total_vulnerabilities, 4);
        assert!(!report.triage_decisions.is_empty());
        assert!(!report.priority_scores.is_empty());
        assert_eq!(report.priority_scores[0].rank, 1); // First is highest
    }

    #[test]
    fn test_get_actionable_vulns() {
        let decisions = vec![
            TriageDecision::new("V1", "C1", Severity::Critical, TriageStatus::Accepted, "Budi", "Fix", "now"),
            TriageDecision::new("V2", "C2", Severity::High, TriageStatus::InReview, "Sari", "Review", "now"),
            TriageDecision::new("V3", "C3", Severity::Low, TriageStatus::Ignored, "Rina", "Ignore", "now"),
            TriageDecision::new("V4", "C4", Severity::Critical, TriageStatus::Fixed, "Budi", "Fixed", "now"),
        ];
        let actionable = get_actionable_vulns(&decisions);
        assert_eq!(actionable.len(), 2); // Only Accepted + InReview
    }

    #[test]
    fn test_full_triaage_flow() {
        let scans = vec![ScanResult {
            scan_id: "S1".into(), tool_name: "Tool1".into(),
            scan_source: ScanSource::Sast, timestamp: "2024-12-24T08:00:00Z".into(),
            target: "repo1".into(), vulnerabilities: create_test_vulns(),
        }];
        let team = create_test_team();
        let report = triage_all_scans(&scans, &team);

        // Should have priority scores sorted descending
        for i in 0..report.priority_scores.len() - 1 {
            assert!(report.priority_scores[i].total_score >= report.priority_scores[i + 1].total_score);
        }

        // Should have decisions for all vulns
        assert_eq!(report.triage_decisions.len(), 4);
    }
}
