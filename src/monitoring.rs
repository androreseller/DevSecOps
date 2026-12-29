//! # Monitoring Alert & Kesehatan Sistem
//!
//! Task 6: Tinjau dashboard SIEM/SOAR, alert runtime (Falco/K8s),
//! dan anomali log malam sebelumnya.

use serde::{Deserialize, Serialize};

/// Alert severity
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AlertSeverity {
    Emergency,
    Critical,
    Warning,
    Info,
}

impl std::fmt::Display for AlertSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AlertSeverity::Emergency => write!(f, "EMERGENCY"),
            AlertSeverity::Critical => write!(f, "CRITICAL"),
            AlertSeverity::Warning => write!(f, "WARNING"),
            AlertSeverity::Info => write!(f, "INFO"),
        }
    }
}

/// Alert source
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum AlertSource {
    Falco,
    Prometheus,
    CloudWatch,
    SIEM,
    K8s,
    SOAR,
}

impl std::fmt::Display for AlertSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AlertSource::Falco => write!(f, "Falco"),
            AlertSource::Prometheus => write!(f, "Prometheus"),
            AlertSource::CloudWatch => write!(f, "CloudWatch"),
            AlertSource::SIEM => write!(f, "SIEM (Splunk)"),
            AlertSource::K8s => write!(f, "Kubernetes"),
            AlertSource::SOAR => write!(f, "SOAR"),
        }
    }
}

/// Runtime security alert
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub alert_id: String,
    pub source: AlertSource,
    pub severity: AlertSeverity,
    pub title: String,
    pub description: String,
    pub timestamp: String,
    pub triggered_by: String,
    pub namespace: String,
    pub action_taken: String,
    pub resolved: bool,
}

/// System health metric
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemHealthMetric {
    pub metric_name: String,
    pub current_value: f64,
    pub threshold: f64,
    pub status: String,
    pub trend: String,
}

/// Night shift anomaly
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NightAnomaly {
    pub anomaly_id: String,
    pub type_: String,
    pub description: String,
    pub detected_at: String,
    pub duration_minutes: u32,
    pub impact: String,
    pub investigation_status: String,
}

/// Monitoring Report
#[derive(Debug, Serialize, Deserialize)]
pub struct MonitoringReport {
    pub date: String,
    pub shift: String,
    pub active_alerts: Vec<SecurityAlert>,
    pub resolved_alerts: Vec<SecurityAlert>,
    pub system_health: Vec<SystemHealthMetric>,
    pub night_anomalies: Vec<NightAnomaly>,
    pub summary: MonitoringSummary,
}

/// Monitoring summary
#[derive(Debug, Serialize)]
pub struct MonitoringSummary {
    pub total_alerts: u32,
    pub emergency: u32,
    pub critical: u32,
    pub unresolved: u32,
    pub system_health_score: f64,
    pub anomalies_count: u32,
    pub anomaly_resolution_rate: f64,
}

/// Monitoring Engine
pub struct MonitoringEngine {
    pub reports: Vec<MonitoringReport>,
}

impl MonitoringEngine {
    pub fn new() -> Self {
        Self { reports: Vec::new() }
    }

    pub fn generate_monitoring_report(&self) -> MonitoringReport {
        let active_alerts = self.generate_active_alerts();
        let resolved_alerts = self.generate_resolved_alerts();
        let system_health = self.generate_system_health();
        let night_anomalies = self.generate_night_anomalies();

        let total = active_alerts.len() + resolved_alerts.len() as u32;
        let emergency = active_alerts.iter()
            .filter(|a| matches!(a.severity, AlertSeverity::Emergency))
            .count() as u32;
        let critical = active_alerts.iter()
            .filter(|a| matches!(a.severity, AlertSeverity::Critical))
            .count() as u32;
        let unresolved = active_alerts.iter()
            .filter(|a| !a.resolved)
            .count() as u32;

        let health_scores: Vec<f64> = system_health.iter().map(|m| m.current_value).collect();
        let avg_health = if health_scores.is_empty() { 0.0 } else {
            health_scores.iter().sum::<f64>() / health_scores.len() as f64
        };

        let resolved_anomalies = night_anomalies.iter()
            .filter(|a| a.investigation_status == "Resolved" || a.investigation_status == "Root Cause Found")
            .count() as u32;
        let anomaly_rate = if night_anomalies.is_empty() { 0.0 } else {
            (resolved_anomalies as f64 / night_anomalies.len() as f64) * 100.0
        };

        MonitoringReport {
            date: "2026-12-29".to_string(),
            shift: "Morning Shift".to_string(),
            active_alerts,
            resolved_alerts,
            system_health,
            night_anomalies,
            summary: MonitoringSummary {
                total_alerts: total,
                emergency,
                critical,
                unresolved,
                system_health_score: (avg_health * 10.0).round() / 10.0,
                anomalies_count: night_anomalies.len() as u32,
                anomaly_resolution_rate: (anomaly_rate * 10.0).round() / 10.0,
            },
        }
    }

    fn generate_active_alerts(&self) -> Vec<SecurityAlert> {
        vec![
            SecurityAlert {
                alert_id: "ALERT-2026-1229-001".to_string(),
                source: AlertSource::Falco,
                severity: AlertSeverity::Emergency,
                title: "Unexpected shell spawned in container".to_string(),
                description: "Falco detected /bin/bash spawned by non-shell process in pod api-gateway-7d9f5b".to_string(),
                timestamp: "2026-12-29T02:14:33Z".to_string(),
                triggered_by: "pod: api-gateway-7d9f5b-x4k2m".to_string(),
                namespace: "production".to_string(),
                action_taken: "Container terminated; incident ticket INC-4521 created".to_string(),
                resolved: false,
            },
            SecurityAlert {
                alert_id: "ALERT-2026-1229-002".to_string(),
                source: AlertSource::Prometheus,
                severity: AlertSeverity::Critical,
                title: "High memory usage approaching OOM threshold".to_string(),
                description: "Payment service memory usage at 92% of limit, approaching OOMKill threshold".to_string(),
                timestamp: "2026-12-29T03:45:12Z".to_string(),
                triggered_by: "pod: payment-service-5c8d9f-j3n2p".to_string(),
                namespace: "production".to_string(),
                action_taken: "Auto-scaling triggered; additional replicas provisioning".to_string(),
                resolved: false,
            },
            SecurityAlert {
                alert_id: "ALERT-2026-1229-003".to_string(),
                source: AlertSource::SIEM,
                severity: AlertSeverity::Critical,
                title: "Multiple failed login attempts from single IP".to_string(),
                description: "Brute force detected: 250 failed logins in 5 minutes from 203.0.113.42".to_string(),
                timestamp: "2026-12-29T04:22:01Z".to_string(),
                triggered_by: "ip: 203.0.113.42".to_string(),
                namespace: "external".to_string(),
                action_taken: "IP blocked at WAF level; alert sent to SOC".to_string(),
                resolved: false,
            },
            SecurityAlert {
                alert_id: "ALERT-2026-1229-004".to_string(),
                source: AlertSource::CloudWatch,
                severity: AlertSeverity::Warning,
                title: "IAM role policy change detected".to_string(),
                description: "Administrative change to production IAM role policy without change management ticket".to_string(),
                timestamp: "2026-12-29T06:10:45Z".to_string(),
                triggered_by: "user: admin-jdoe".to_string(),
                namespace: "account:123456789".to_string(),
                action_taken: "Policy change reverted; admin user notified".to_string(),
                resolved: false,
            },
        ]
    }

    fn generate_resolved_alerts(&self) -> Vec<SecurityAlert> {
        vec![
            SecurityAlert {
                alert_id: "ALERT-2026-1228-001".to_string(),
                source: AlertSource::K8s,
                severity: AlertSeverity::Warning,
                title: "Pod CrashLoopBackOff detected".to_string(),
                description: "Worker-processor pod in CrashLoopBackOff due to configmap missing".to_string(),
                timestamp: "2026-12-28T22:30:00Z".to_string(),
                triggered_by: "pod: worker-processor-abc123".to_string(),
                namespace: "production".to_string(),
                action_taken: "ConfigMap recreated; pod restarted successfully".to_string(),
                resolved: true,
            },
            SecurityAlert {
                alert_id: "ALERT-2026-1228-002".to_string(),
                source: AlertSource::Falco,
                severity: AlertSeverity::Warning,
                title: "Sensitive file read attempt".to_string(),
                description: "Process attempted to read /etc/shadow inside container".to_string(),
                timestamp: "2026-12-28T23:15:00Z".to_string(),
                triggered_by: "pod: debug-tools-xyz789".to_string(),
                namespace: "kube-system".to_string(),
                action_taken: "Process killed; debug-tools pod removed from cluster".to_string(),
                resolved: true,
            },
            SecurityAlert {
                alert_id: "ALERT-2026-1229-005".to_string(),
                source: AlertSource::SOAR,
                severity: AlertSeverity::Info,
                title: "Scheduled vulnerability scan completed".to_string(),
                description: "Daily Trivy container scan completed on 45 images".to_string(),
                timestamp: "2026-12-29T07:00:00Z".to_string(),
                triggered_by: "scheduled: daily-scan".to_string(),
                namespace: "registry".to_string(),
                action_taken: "12 images flagged for update; tickets created".to_string(),
                resolved: true,
            },
        ]
    }

    fn generate_system_health(&self) -> Vec<SystemHealthMetric> {
        vec![
            SystemHealthMetric {
                metric_name: "API Latency (p99)".to_string(),
                current_value: 245.0,
                threshold: 500.0,
                status: "Healthy".to_string(),
                trend: "Stable".to_string(),
            },
            SystemHealthMetric {
                metric_name: "API Latency (p99)".to_string(),
                current_value: 245.0,
                threshold: 500.0,
                status: "Healthy".to_string(),
                trend: "Stable".to_string(),
            },
            SystemHealthMetric {
                metric_name: "CPU Utilization".to_string(),
                current_value: 62.0,
                threshold: 85.0,
                status: "Healthy".to_string(),
                trend: "Increasing".to_string(),
            },
            SystemHealthMetric {
                metric_name: "Memory Utilization".to_string(),
                current_value: 78.0,
                threshold: 85.0,
                status: "Warning".to_string(),
                trend: "Increasing".to_string(),
            },
            SystemHealthMetric {
                metric_name: "Disk I/O Wait".to_string(),
                current_value: 12.0,
                threshold: 30.0,
                status: "Healthy".to_string(),
                trend: "Stable".to_string(),
            },
            SystemHealthMetric {
                metric_name: "Database Connection Pool".to_string(),
                current_value: 88.0,
                threshold: 90.0,
                status: "Warning".to_string(),
                trend: "Increasing".to_string(),
            },
            SystemHealthMetric {
                metric_name: "Error Rate (HTTP 5xx)".to_string(),
                current_value: 0.8,
                threshold: 1.0,
                status: "Warning".to_string(),
                trend: "Stable".to_string(),
            },
            SystemHealthMetric {
                metric_name: "Network Throughput".to_string(),
                current_value: 45.0,
                threshold: 80.0,
                status: "Healthy".to_string(),
                trend: "Stable".to_string(),
            },
        ]
    }

    fn generate_night_anomalies(&self) -> Vec<NightAnomaly> {
        vec![
            NightAnomaly {
                anomaly_id: "ANOM-001".to_string(),
                type_: "Traffic Spike".to_string(),
                description: "Unusual 300% increase in API traffic from IP range 203.0.113.0/24".to_string(),
                detected_at: "2026-12-28T23:15:00Z".to_string(),
                duration_minutes: 45,
                impact: "API latency increased from 120ms to 450ms".to_string(),
                investigation_status: "Resolved - Identified as DDoS attack, WAF mitigation activated".to_string(),
            },
            NightAnomaly {
                anomaly_id: "ANOM-002".to_string(),
                type_: "Unusual Data Transfer".to_string(),
                description: "Large data transfer (2.3TB) from S3 bucket to unknown external IP".to_string(),
                detected_at: "2026-12-29T01:30:00Z".to_string(),
                duration_minutes: 15,
                impact: "Potential data exfiltration; transfer blocked by S3 bucket policy".to_string(),
                investigation_status: "Root Cause Found - Legitimate backup job with misconfigured destination".to_string(),
            },
            NightAnomaly {
                anomaly_id: "ANOM-003".to_string(),
                type_: "Authentication Anomaly".to_string(),
                description: "Service account token used from unexpected geographic location".to_string(),
                detected_at: "2026-12-29T02:45:00Z".to_string(),
                duration_minutes: 5,
                impact: "Token usage blocked; no data accessed".to_string(),
                investigation_status: "Under Investigation".to_string(),
            },
        ]
    }
}

impl Default for MonitoringEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_monitoring_report() {
        let engine = MonitoringEngine::new();
        let report = engine.generate_monitoring_report();
        assert!(report.active_alerts.len() > 0);
        assert!(report.night_anomalies.len() > 0);
        assert!(report.summary.total_alerts > 0);
    }

    #[test]
    fn test_alert_severity_display() {
        assert_eq!(format!("{}", AlertSeverity::Emergency), "EMERGENCY");
        assert_eq!(format!("{}", AlertSeverity::Info), "INFO");
    }

    #[test]
    fn test_alert_source_display() {
        assert_eq!(format!("{}", AlertSource::Falco), "Falco");
        assert_eq!(format!("{}", AlertSource::SIEM), "SIEM (Splunk)");
    }

    #[test]
    fn test_system_health_score() {
        let engine = MonitoringEngine::new();
        let report = engine.generate_monitoring_report();
        assert!(report.summary.system_health_score > 0.0);
    }
}
