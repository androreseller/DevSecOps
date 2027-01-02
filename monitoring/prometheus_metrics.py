"""
PT Smart Asia Energy - SIEM Blind Spot Simulation
Prometheus-style Metrics Collector
Exports metrics in Prometheus-compatible format for Grafana integration
"""
import time
import json
from datetime import datetime
from typing import Dict, List, Optional


class PrometheusMetrics:
    """
    Collects and exports SIEM metrics in Prometheus-compatible format.
    Enables Grafana dashboards for SIEM health monitoring.
    """
    def __init__(self):
        self.metrics: Dict[str, Dict] = {}
        self.timestamp = time.time()

    def _get_prometheus_lines(self, metrics: Dict, prefix: str = "") -> str:
        """Convert metrics dict to Prometheus text format"""
        lines = []
        for key, value in metrics.items():
            metric_name = f"{prefix}_{key}".replace(" ", "_").replace("-", "_").lower()

            if isinstance(value, dict):
                lines.append(f"# HELP {metric_name} Composite metric group")
                lines.append(f"# TYPE {metric_name} gauge")
                lines.extend(self._get_prometheus_lines(value, metric_name))
            elif isinstance(value, (int, float)):
                lines.append(f"# HELP {metric_name} {key} value")
                lines.append(f"# TYPE {metric_name} gauge")
                lines.append(f"{metric_name} {value}")
            elif isinstance(value, bool):
                lines.append(f"# HELP {metric_name} {key} boolean metric")
                lines.append(f"# TYPE {metric_name} gauge")
                lines.append(f"{metric_name} 1 if {value} else 0")
            elif isinstance(value, str):
                lines.append(f'# HELP {metric_name} {key} string metric')
                lines.append(f'# TYPE {metric_name} untyped')
                lines.append(f"{metric_name}\"{value}\"")

        return lines

    def get_prometheus_text(self, siem_metrics: Dict) -> str:
        """Export metrics in Prometheus exposition format"""
        header = [
            "# HELP siem_info SIEM system information",
            "# TYPE siem_info gauge",
            "# HELP siem_events_total Total events processed",
            "# TYPE siem_events_total counter",
            "# HELP siem_events_per_second Current event throughput",
            "# TYPE siem_events_per_second gauge",
            "# HELP siem_alerts_total Total alerts generated",
            "# TYPE siem_alerts_total counter",
            "# HELP siem_pipeline_health_pct Pipeline health percentage",
            "# TYPE siem_pipeline_health_pct gauge",
            "# HELP siem_ingestion_latency_ms Average ingestion latency",
            "# TYPE siem_ingestion_latency_ms gauge",
            "# HELP siem_blind_spot_active Whether a blind spot is detected",
            "# TYPE siem_blind_spot_active gauge",
            "# HELP siem_detection_rules_active Active detection rules count",
            "# TYPE siem_detection_rules_active gauge",
            "# HELP siem_cpu_usage_percent CPU utilization",
            "# TYPE siem_cpu_usage_percent gauge",
            "# HELP siem_memory_usage_percent Memory utilization",
            "# TYPE siem_memory_usage_percent gauge",
            "# HELP siem_disk_usage_percent Disk utilization",
            "# TYPE siem_disk_usage_percent gauge",
        ]

        body = []
        body.append(f"siem_info{{name=\"PT Smart Asia Energy Resilient SIEM\",version=\"2.0.0\"}} 1")
        body.append(f"siem_events_total{{}} {siem_metrics.get('total_events_processed', 0)}")
        body.append(f"siem_events_per_second{{}} {siem_metrics.get('events_per_second', 0)}")
        body.append(f"siem_alerts_total{{}} {siem_metrics.get('total_alerts_generated', 0)}")
        body.append(f"siem_pipeline_health_pct{{}} {siem_metrics.get('pipeline_health_pct', 0)}")
        body.append(f"siem_ingestion_latency_ms{{}} {siem_metrics.get('avg_ingestion_latency_ms', 0)}")
        body.append(f"siem_blind_spot_active{{}} {'1' if siem_metrics.get('blind_spot_active') else '0'}")
        body.append(f"siem_detection_rules_active{{}} {siem_metrics.get('detection_rules_active', 0)}")
        body.append(f"siem_cpu_usage_percent{{}} {siem_metrics.get('resources', {}).get('cpu_percent', 0)}")
        body.append(f"siem_memory_usage_percent{{}} {siem_metrics.get('resources', {}).get('memory_percent', 0)}")
        body.append(f"siem_disk_usage_percent{{}} {siem_metrics.get('resources', {}).get('disk_percent', 0)}")

        # Alert severity counters
        severity_counts = siem_metrics.get("alert_severity_counts", {})
        for sev, count in severity_counts.items():
            body.append(f"siem_alerts_by_severity{{severity=\"{sev}\"}} {count}")

        # Source health metrics
        sources = siem_metrics.get("log_sources", {})
        for src_id, src_info in sources.items():
            src_name = src_id.replace("_", "_")
            body.append(f"siem_source_health{{source=\"{src_name}\"}} {src_info.get('health_pct', 0)}")
            body.append(f"siem_source_events_per_min{{source=\"{src_name}\"}} {src_info.get('events_last_minute', 0)}")
            body.append(f"siem_source_status{{source=\"{src_name}\",status=\"{src_info.get('status', 'unknown')}\"}} {1 if src_info.get('status') == 'healthy' else 0}")

        body.append(f"# HELP siem_uptime_seconds SIEM uptime in seconds")
        body.append(f"# TYPE siem_uptime_seconds gauge")
        body.append(f"siem_uptime_seconds{{}} {siem_metrics.get('uptime_seconds', 0)}")

        return "\n".join(header + body) + "\n"

    def get_grafana_panels(self, siem_metrics: Dict) -> Dict:
        """Generate Grafana dashboard panel data"""
        return {
            "panels": [
                {
                    "title": "SIEM Events Throughput",
                    "type": "timeseries",
                    "targets": [
                        {"expr": f"siem_events_per_second", "legendFormat": "Events/sec"}
                    ],
                    "thresholds": [
                        {"value": 0, "color": "red"},
                        {"value": 100, "color": "yellow"},
                        {"value": 1000, "color": "green"}
                    ]
                },
                {
                    "title": "Pipeline Health",
                    "type": "gauge",
                    "targets": [
                        {"expr": "siem_pipeline_health_pct", "legendFormat": "Health %"}
                    ],
                    "thresholds": [
                        {"value": 0, "color": "red", "text": "Critical"},
                        {"value": 50, "color": "yellow", "text": "Warning"},
                        {"value": 90, "color": "green", "text": "Healthy"}
                    ]
                },
                {
                    "title": "Alert Severity Distribution",
                    "type": "piechart",
                    "targets": [
                        {"expr": "siem_alerts_by_severity", "legendFormat": "{{severity}}"}
                    ]
                },
                {
                    "title": "Blind Spot Detection",
                    "type": "stat",
                    "targets": [
                        {"expr": "siem_blind_spot_active", "legendFormat": "Active"}
                    ],
                    "thresholds": [
                        {"value": 0, "color": "green", "text": "No Blind Spot"},
                        {"value": 1, "color": "red", "text": "BLIND SPOT DETECTED!"}
                    ]
                },
                {
                    "title": "Resource Utilization",
                    "type": "gauge",
                    "targets": [
                        {"expr": "siem_cpu_usage_percent", "legendFormat": "CPU"},
                        {"expr": "siem_memory_usage_percent", "legendFormat": "Memory"},
                        {"expr": "siem_disk_usage_percent", "legendFormat": "Disk"}
                    ]
                },
                {
                    "title": "Log Source Health Matrix",
                    "type": "table",
                    "targets": [
                        {"expr": "siem_source_health", "legendFormat": "{{source}} Health"}
                    ]
                }
            ]
        }
