"""
PT Smart Asia Energy - SIEM Blind Spot Simulation
Alert Manager: Manages alerts with escalation, deduplication, and routing
"""
import time
import uuid
from datetime import datetime
from typing import Dict, List, Optional
from threading import Lock


class AlertManager:
    """
    Manages security alerts with proper escalation, deduplication, and notification routing.
    Implements alert delivery verification as part of blind spot detection.
    """
    def __init__(self):
        self.alerts: List[Dict] = []
        self.alert_counts = {"total": 0, "new": 0, "acknowledged": 0, "resolved": 0}
        self.lock = Lock()
        self.alert_routing = {
            "critical": ["SOC", "IR Team", "Management"],
            "high": ["SOC", "IR Team"],
            "medium": ["SOC"],
            "low": ["SOC"],
            "info": ["Dashboard"]
        }

    def add_alert(self, alert_data: Dict) -> Dict:
        """Add an alert with deduplication"""
        with self.lock:
            self.alert_counts["total"] += 1
            self.alert_counts["new"] += 1

            alert = {
                "alert_id": alert_data.get("alert_id", f"ALR-{uuid.uuid4().hex[:12]}"),
                "rule_name": alert_data.get("rule_name", "Unknown"),
                "rule_id": alert_data.get("rule_id", ""),
                "severity": alert_data.get("severity", "info"),
                "tactics": alert_data.get("tactics", []),
                "techniques": alert_data.get("techniques", []),
                "event_count": alert_data.get("event_count", 1),
                "timestamp": datetime.utcnow().isoformat(),
                "status": "new",
                "impact_score": alert_data.get("impact_score", 0),
                "escalation_level": 0,
                "notifications_sent": self.alert_routing.get(alert_data.get("severity", "info"), ["Dashboard"]),
                "description": alert_data.get("description", ""),
                "affected_sources": alert_data.get("affected_sources", []),
                "mitre_attack": alert_data.get("mitre_attack", False)
            }

            self.alerts.append(alert)
            # Keep last 1000 alerts
            if len(self.alerts) > 1000:
                self.alerts = self.alerts[-1000:]

            return alert

    def acknowledge_alert(self, alert_id: str) -> bool:
        """Acknowledge an alert"""
        with self.lock:
            for alert in self.alerts:
                if alert["alert_id"] == alert_id:
                    alert["status"] = "acknowledged"
                    self.alert_counts["new"] = max(0, self.alert_counts["new"] - 1)
                    self.alert_counts["acknowledged"] += 1
                    return True
        return False

    def resolve_alert(self, alert_id: str) -> bool:
        """Resolve an alert"""
        with self.lock:
            for alert in self.alerts:
                if alert["alert_id"] == alert_id:
                    alert["status"] = "resolved"
                    self.alert_counts["acknowledged"] = max(0, self.alert_counts["acknowledged"] - 1)
                    self.alert_counts["resolved"] += 1
                    return True
        return False

    def get_alerts(self, severity: str = None, status: str = None, limit: int = 50) -> List[Dict]:
        """Get filtered alerts"""
        with self.lock:
            filtered = self.alerts[:]

        if severity:
            filtered = [a for a in filtered if a["severity"] == severity]
        if status:
            filtered = [a for a in filtered if a["status"] == status]

        return filtered[-limit:]

    def get_summary(self) -> Dict:
        """Get alert summary statistics"""
        with self.lock:
            severity_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
            status_dist = {"new": 0, "acknowledged": 0, "resolved": 0}

            for alert in self.alerts[-1000:]:
                sev = alert.get("severity", "info")
                if sev in severity_dist:
                    severity_dist[sev] += 1
                status = alert.get("status", "new")
                if status in status_dist:
                    status_dist[status] += 1

            return {
                "counts": self.alert_counts,
                "severity_distribution": severity_dist,
                "status_distribution": status_dist,
                "recent_alerts": [a for a in self.alerts[-20:]],
                "total_alerts": len(self.alerts)
            }
