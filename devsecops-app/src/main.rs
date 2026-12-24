//! # DevSecOps Vulnerability Triage & CI/CD Pipeline Simulator
//!
//! Simulasi lengkap alur kerja:
//! 1. Scan (SAST, DAST, SCA, Container Image)
//! 2. Triage & Prioritisasi CVE
//! 3. CI/CD Pipeline Decision
//! 4. Export hasil ke JSON & CSV

use vulnerability_models::*;
use scanner_sim::*;
use triage_engine::*;
use ci_pipeline::*;
use exporter::Exporter;

fn main() {
    println!("\n{}", "█".repeat(70));
    println!("  DEVSECOPS VULNERABILITY TRIAGE & CI/CD PIPELINE SIMULATOR");
    println!("  Rust-based Security Automation Tool");
    println!("{}", "█".repeat(70));
    println!();

    // ========================================
    // TAHAP 1: MENJALANKAN SEMUA SCAN
    // ========================================
    println!("{}", "═".repeat(70));
    println!("  TAHAP 1: MENJALANKAN SECURITY SCANS");
    println!("{}", "═".repeat(70));

    let scan_results = run_all_simulations();

    for scan in &scan_results {
        println!("\n  [SCAN] {}", scan.tool_name);
        println!("         ID    : {}", scan.scan_id);
        println!("         Target: {}", scan.target);
        println!("         Sumber: {} ({})", scan.scan_source, scan.timestamp);
        println!("         Temuan: {} kerentanan", scan.vulnerabilities.len());

        for vuln in &scan.vulnerabilities {
            println!("           [{:>8}] {} - {} (CVSS: {:.1})",
                vuln.severity.to_string(), vuln.id, vuln.vuln_type, vuln.cvss_score);
            if let Some(ref path) = vuln.file_path {
                println!("             File: {}:{}", path, vuln.line_number.clone().unwrap_or(0));
            }
            if let Some(ref pkg) = vuln.package_name {
                println!("             Package: {}@{}", pkg, vuln.package_version.clone().unwrap_or("".into()));
            }
            if let Some(ref img) = vuln.image_name {
                println!("             Image: {} ({})", img, vuln.image_tag.clone().unwrap_or("".into()));
            }
        }
    }

    // ========================================
    // TAHAP 2: TRIAGE & PRIORITISASI
    // ========================================
    println!("\n\n{}", "═".repeat(70));
    println!("  TAHAP 2: TRIAGE & PRIORITISASI CVE");
    println!("{}", "═".repeat(70));

    let team = DeveloperTeam::new();
    println!("\n  👥 Tim Developer yang terlibat triage:");
    for dev in &team.members {
        println!("     - {} ({}) - Spesialis: {}", dev.name, dev.role, dev.specialty.join(", "));
    }

    let report = triage_all_scans(&scan_results, &team);

    println!("\n  📊 RINGKASAN TRIAGE:");
    println!("     Total Vulnerabilitas : {}", report.total_vulnerabilities);

    println!("\n     By Severity:");
    let mut severity_counts: Vec<_> = report.by_severity.iter().collect();
    severity_counts.sort_by(|a, b| {
        let order = |s: &str| match s { "CRITICAL" => 0, "HIGH" => 1, "MEDIUM" => 2, "LOW" => 3, _ => 4 };
        order(a.0).cmp(&order(b.0))
    });
    for (severity, count) in severity_counts {
        println!("       {}: {} {}", "█".repeat(*count as usize / 2), severity, "█".repeat(*count as usize / 2));
    }

    println!("\n     By Source:");
    for (source, count) in &report.by_source {
        println!("       {}: {} {}", "█".repeat(*count as usize / 2), source, "█".repeat(*count as usize / 2));
    }

    println!("\n     By Status:");
    for (status, count) in &report.by_status {
        println!("       {}: {} {}", "█".repeat(*count as usize / 2), status, "█".repeat(*count as usize / 2));
    }

    println!("\n  🎯 PRIORITAS CVE (Top 10):");
    println!("     {:>4}  {:>12}  {:>8}  {:>5}  {:>10}  {:>10}  {}",
        "Rank", "CVE", "Severity", "CVSS", "Score", "Assigned", "Status");
    println!("     {}", "-".repeat(80));

    for score in report.priority_scores.iter().take(10) {
        let decision = report.triage_decisions.iter()
            .find(|d| d.vulnerability_id == score.vulnerability_id);
        let assigned = decision.map(|d| d.assigned_to.as_str()).unwrap_or("N/A");
        let status = decision.map(|d| d.status.to_string()).unwrap_or("N/A".into());

        println!("     {:>4}  {:>12}  {:>8}  {:>5.1}  {:>10.2}  {:>10}  {}",
            score.rank, score.cve_id,
            find_severity_by_id(&report, &score.vulnerability_id),
            score.base_score, score.total_score, assigned, status);
    }

    println!("\n  📋 KEPUTUSAN TRIAGE (Semua):");
    println!("     {:>12}  {:>10}  {:>8}  {:>20}  {:>12}  {}",
        "Vuln ID", "CVE", "Severity", "Assigned To", "Status", "Notes");
    println!("     {}", "-".repeat(90));

    for decision in &report.triage_decisions {
        println!("     {:>12}  {:>10}  {:>8}  {:>20}  {:>12}  {}",
            decision.vulnerability_id, decision.cve_id,
            decision.severity.to_string(),
            decision.assigned_to,
            decision.status.to_string(),
            decision.decision_notes.chars().take(40).collect::<String>());
    }

    // ========================================
    // TAHAP 3: CI/CD PIPELINE
    // ========================================
    println!("\n\n{}", "═".repeat(70));
    println!("  TAHAP 3: CI/CD PIPELINE DECISION");
    println!("{}", "═".repeat(70));

    let policy = PipelinePolicy::default();
    let pipeline = run_ci_pipeline(&scan_results, &report, &policy, "main", "a1b2c3d");

    println!("\n  Pipeline ID    : {}", pipeline.pipeline_id);
    println!("  Branch         : {}", pipeline.branch);
    println!("  Commit         : {}", pipeline.commit_sha);
    println!("  Overall Status : {}", pipeline.overall_status);

    println!("\n  Pipeline Stages:");
    for stage in &pipeline.stages {
        let icon = match stage.status {
            StageStatus::Passed => "✅",
            StageStatus::Warning => "⚠️",
            StageStatus::Failed => "❌",
            StageStatus::Blocked => "🚫",
            StageStatus::Skipped => "⏭️ ",
        };
        println!("     {} {:<20} {} ({}s)",
            icon, stage.stage.to_string(),
            stage.status.to_string(), stage.duration_seconds);
        if let Some(ref detail) = stage.details {
            println!("         → {}", detail);
        }
    }

    if !pipeline.blocked_vulnerabilities.is_empty() {
        println!("\n  🚫 CRITICAL VULNERABILITIES BLOCKING DEPLOYMENT:");
        for vuln in &pipeline.blocked_vulnerabilities {
            println!("     [{}] {} - {} (CVSS: {:.1})",
                vuln.severity.to_string(), vuln.cve_id, vuln.title, vuln.cvss_score);
            println!("       Remediation: {}", vuln.remediation);
        }
    }

    // ========================================
    // TAHAP 4: EXPORT FILE
    // ========================================
    println!("\n\n{}", "═".repeat(70));
    println!("  TAHAP 4: EXPORT FILE");
    println!("{}", "═".repeat(70));

    let output_dir = "./output";
    let exporter = Exporter::new(output_dir);

    exporter.export_all(&report, &pipeline, &scan_results);

    // ========================================
    // TAHAP 5: SIMULASI REMEDIASI & PIPELINE PASS
    // ========================================
    println!("\n\n{}", "═".repeat(70));
    println!("  TAHAP 5: SIMULASI REMEDIASI & RE-PIPELINE");
    println!("{}", "═".repeat(70));

    println!("\n  🛠️  Mensimulasikan perbaikan vulnerability...");

    // Simulasi: criticals sudah diperbaiki
    let mut fixed_scans = scan_results.clone();
    // Hapus critical dari scans (simulasi fix)
    fixed_scans.iter_mut().for_each(|scan| {
        scan.vulnerabilities.retain(|v| v.severity != Severity::Critical);
    });

    let fixed_report = triage_all_scans(&fixed_scans, &team);
    let original_critical = report.by_severity.get("CRITICAL").map(|c| *c as usize).unwrap_or(0);
    println!("  ✅ {} critical CVEs telah diperbaiki (simulasi)", original_critical);

    let fixed_pipeline = run_ci_pipeline(&fixed_scans, &fixed_report, &policy, "main-fix", "e5f6g7h");
    println!("\n  Pipeline setelah remediasi:");
    println!("     Pipeline ID   : {}", fixed_pipeline.pipeline_id);
    println!("     Overall Status: {}", fixed_pipeline.overall_status);

    for stage in &fixed_pipeline.stages {
        let icon = match stage.status {
            StageStatus::Passed => "✅",
            StageStatus::Warning => "⚠️",
            StageStatus::Failed => "❌",
            StageStatus::Blocked => "🚫",
            StageStatus::Skipped => "⏭️ ",
        };
        println!("     {} {:<20} {}", icon, stage.stage.to_string(), stage.status.to_string());
    }

    // Export ulang setelah remediasi
    println!("\n  📤 Export hasil remediasi:");
    exporter.export_all(&fixed_report, &fixed_pipeline, &fixed_scans);

    // ========================================
    // RINGKASAN AKHIR
    // ========================================
    println!("\n\n{}", "█".repeat(70));
    println!("  SIMULASI SELESAI!");
    println!("{}", "█".repeat(70));
    println!();
    println!("  📊 Ringkasan Eksekusi:");
    println!("     • 4 scanner dijalankan (SAST, DAST, SCA, Container)");
    println!("     • {} total kerentanan ditemukan", report.total_vulnerabilities);
    println!("     • Triage selesai: {} keputusan dibuat", report.triage_decisions.len());
    println!("     • Pipeline awal: {}", pipeline.overall_status);
    println!("     • Pipeline setelah remediasi: {}", fixed_pipeline.overall_status);
    println!();
    println!("  📁 File yang di-export ke: {}", output_dir);
    println!("     - scan_results.json       : Hasil semua scan");
    println!("     - triage_report.json      : Laporan triase lengkap");
    println!("     - pipeline_result.json    : Hasil pipeline awal");
    println!("     - vulnerability_all.json  : Semua vulnerability");
    println!("     - triage_decisions.csv    : CSV keputusan triase");
    println!("     - priority_ranking.csv    : CSV ranking prioritas");
    println!("     - summary_statistics.csv  : CSV statistik ringkasan");
    println!();
    println!("{}", "█".repeat(70));
}

fn find_severity_by_id(report: &TriageReport, vuln_id: &str) -> String {
    report.triage_decisions.iter()
        .find(|d| d.vulnerability_id == vuln_id)
        .map(|d| d.severity.to_string())
        .unwrap_or("UNKNOWN".into())
}
