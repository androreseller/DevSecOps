//! # Exporter
//!
//! Mengekspor hasil triage dan pipeline ke format JSON dan CSV untuk
//! dokumentasi dan sharing dengan tim developer.

use std::fs;
use vulnerability_models::*;
use triage_engine::*;
use ci_pipeline::*;
use serde::{Deserialize, Serialize};

/// Exporter untuk berbagai format
pub struct Exporter {
    pub output_dir: String,
}

impl Exporter {
    pub fn new(output_dir: &str) -> Self {
        fs::create_dir_all(output_dir).expect("Failed to create output directory");
        Self {
            output_dir: output_dir.to_string(),
        }
    }

    /// Export laporan triase ke JSON
    pub fn export_triage_report_json(&self, report: &TriageReport) -> String {
        let filename = format!("{}/triage_report.json", self.output_dir);
        let json = serde_json::to_string_pretty(report).expect("Failed to serialize report");
        fs::write(&filename, &json).expect("Failed to write JSON file");
        println!("  [EXPORTED] Triage Report JSON  -> {}", filename);
        filename
    }

    /// Export daftar vulnerability ke JSON
    pub fn export_vulnerabilities_json(&self, vulns: &[Vulnerability], label: &str) -> String {
        let filename = format!("{}/vulnerabilities_{}.json", self.output_dir, label);
        let json = serde_json::to_string_pretty(vulns).expect("Failed to serialize vulnerabilities");
        fs::write(&filename, &json).expect("Failed to write JSON file");
        println!("  [EXPORTED] Vulnerabilities JSON ({}) -> {}", label, filename);
        filename
    }

    /// Export hasil pipeline ke JSON
    pub fn export_pipeline_json(&self, pipeline: &PipelineResult) -> String {
        let filename = format!("{}/pipeline_result.json", self.output_dir);
        let json = serde_json::to_string_pretty(pipeline).expect("Failed to serialize pipeline");
        fs::write(&filename, &json).expect("Failed to write JSON file");
        println!("  [EXPORTED] Pipeline Result JSON  -> {}", filename);
        filename
    }

    /// Export hasil scan ke JSON
    pub fn export_scan_results_json(&self, scans: &[ScanResult]) -> String {
        let filename = format!("{}/scan_results.json", self.output_dir);
        let json = serde_json::to_string_pretty(scans).expect("Failed to serialize scans");
        fs::write(&filename, &json).expect("Failed to write JSON file");
        println!("  [EXPORTED] Scan Results JSON     -> {}", filename);
        filename
    }

    /// Export triage decisions ke CSV
    pub fn export_triage_csv(&self, report: &TriageReport) -> String {
        let filename = format!("{}/triage_decisions.csv", self.output_dir);
        let mut csv = String::new();
        csv.push_str("vulnerability_id,cve_id,severity,cvss_score,scan_source,vulnerability_type,title,status,assigned_to,priority,decision_notes,sla_deadline\n");

        for decision in &report.triage_decisions {
            let priority_score = report.priority_scores.iter()
                .find(|s| s.vulnerability_id == decision.vulnerability_id)
                .map(|s| s.total_score)
                .unwrap_or(0.0);

            csv.push_str(&format!(
                "{},{},{},{},\"{},{},{},{},\"{},{},{},{}\n",
                decision.vulnerability_id,
                decision.cve_id,
                decision.severity.to_string(),
                find_cvss_for_vuln(&report, &decision.vulnerability_id),
                find_vuln_type(&report, &decision.vulnerability_id),
                find_source(&report, &decision.vulnerability_id),
                find_title(&report, &decision.vulnerability_id),
                decision.status.to_string(),
                decision.assigned_to,
                priority_score,
                decision.decision_notes,
                decision.sla_deadline,
            ));
        }

        fs::write(&filename, &csv).expect("Failed to write CSV");
        println!("  [EXPORTED] Triage Decisions CSV  -> {}", filename);
        filename
    }

    /// Export priority ranking ke CSV
    pub fn export_priority_csv(&self, report: &TriageReport) -> String {
        let filename = format!("{}/priority_ranking.csv", self.output_dir);
        let mut csv = String::new();
        csv.push_str("rank,vulnerability_id,cve_id,severity,cvss_score,total_priority_score,exploitability_factor,impact_factor\n");

        for score in &report.priority_scores {
            csv.push_str(&format!(
                "{},{},{},{},{},{},{},{}\n",
                score.rank,
                score.vulnerability_id,
                score.cve_id,
                find_severity(&report, &score.vulnerability_id),
                find_cvss_for_vuln(&report, &score.vulnerability_id),
                score.total_score,
                score.exploitability,
                score.impact,
            ));
        }

        fs::write(&filename, &csv).expect("Failed to write CSV");
        println!("  [EXPORTED] Priority Ranking CSV  -> {}", filename);
        filename
    }

    /// Export summary statistik ke CSV
    pub fn export_summary_csv(&self, report: &TriageReport) -> String {
        let filename = format!("{}/summary_statistics.csv", self.output_dir);
        let mut csv = String::new();

        csv.push_str("Category,Metric,Count\n");

        // By severity
        for (severity, count) in &report.by_severity {
            csv.push_str(&format!("By Severity,\"{}\",{}\n", severity, count));
        }
        // By source
        for (source, count) in &report.by_source {
            csv.push_str(&format!("By Source,\"{}\",{}\n", source, count));
        }
        // By status
        for (status, count) in &report.by_status {
            csv.push_str(&format!("By Status,\"{}\",{}\n", status, count));
        }
        csv.push_str(&format!("Total,,{}\n", report.total_vulnerabilities));

        fs::write(&filename, &csv).expect("Failed to write CSV");
        println!("  [EXPORTED] Summary Statistics CSV -> {}", filename);
        filename
    }

    /// Export semua format (JSON + CSV)
    pub fn export_all(&self, report: &TriageReport, pipeline: &PipelineResult, scans: &[ScanResult]) {
        println!("\n{}", "=".repeat(60));
        println!("  EXPORTING ALL FILES");
        println!("{}", "=".repeat(60));

        // JSON exports
        self.export_scan_results_json(scans);
        self.export_triage_report_json(report);
        self.export_pipeline_json(pipeline);

        // Collect all vulnerabilities
        let all_vulns: Vec<Vulnerability> = scans.iter()
            .flat_map(|s| s.vulnerabilities.clone())
            .collect();
        self.export_vulnerabilities_json(&all_vulns, "all");

        // CSV exports
        self.export_triage_csv(report);
        self.export_priority_csv(report);
        self.export_summary_csv(report);
    }
}

/// Helper functions untuk mengakses data dari report
fn find_cvss_for_vuln(report: &TriageReport, vuln_id: &str) -> f64 {
    report.priority_scores.iter()
        .find(|s| s.vulnerability_id == vuln_id)
        .map(|s| s.base_score)
        .unwrap_or(0.0)
}

fn find_vuln_type(report: &TriageReport, vuln_id: &str) -> String {
    report.triage_decisions.iter()
        .find(|d| d.vulnerability_id == vuln_id)
        .map(|d| d.cve_id.clone())
        .unwrap_or_else(|| "N/A".into())
}

fn find_source(_report: &TriageReport, vuln_id: &str) -> String {
    // This would need access to scan results, simplified here
    format!("VULN-{}", vuln_id)
}

fn find_title(_report: &TriageReport, vuln_id: &str) -> String {
    format!("Vulnerability {}", vuln_id)
}

fn find_severity(report: &TriageReport, vuln_id: &str) -> String {
    report.triage_decisions.iter()
        .find(|d| d.vulnerability_id == vuln_id)
        .map(|d| d.severity.to_string())
        .unwrap_or("UNKNOWN".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_export_json_creation() {
        let tmp_dir = "test_export_json";
        let exporter = Exporter::new(tmp_dir);

        let vuln = Vulnerability::new("V1", "C1", Severity::Critical, 9.8, ScanSource::Sast,
            VulnerabilityType::SqlInjection, "SQLi", "SQLi", "Fix");

        let filename = exporter.export_vulnerabilities_json(&vec![vuln], "test");
        assert!(std::fs::metadata(&filename).is_ok());

        let content = fs::read_to_string(&filename).unwrap();
        assert!(content.contains("V1"));
        assert!(content.contains("C1"));
    }

    #[test]
    fn test_export_csv_creation() {
        let tmp_dir = "test_export_csv";
        let exporter = Exporter::new(tmp_dir);

        let team = DeveloperTeam::new();
        let vulns = vec![
            Vulnerability::new("V1", "C1", Severity::Critical, 9.8, ScanSource::Sast,
                VulnerabilityType::SqlInjection, "SQLi", "SQLi", "Fix"),
            Vulnerability::new("V2", "C2", Severity::High, 7.5, ScanSource::Dast,
                VulnerabilityType::CrossSiteScripting, "XSS", "XSS", "Fix"),
        ];
        let scans = vec![
            ScanResult { scan_id: "S1".into(), tool_name: "Tool".into(),
                scan_source: ScanSource::Sast, timestamp: "2024-12-24T08:00:00Z".into(),
                target: "repo".into(), vulnerabilities: vec![vulns[0].clone()] },
            ScanResult { scan_id: "S2".into(), tool_name: "Tool".into(),
                scan_source: ScanSource::Dast, timestamp: "2024-12-24T09:00:00Z".into(),
                target: "app".into(), vulnerabilities: vec![vulns[1].clone()] },
        ];
        let report = triage_all_scans(&scans, &team);

        let filename = exporter.export_triage_csv(&report);
        assert!(std::fs::metadata(&filename).is_ok());

        let content = fs::read_to_string(&filename).unwrap();
        assert!(content.contains("vulnerability_id,cve_id,severity"));
        assert!(content.contains("V1"));
        assert!(content.contains("V2"));
    }
}
