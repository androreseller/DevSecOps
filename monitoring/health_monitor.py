"""
PT Smart Asia Energy - SIEM Blind Spot Simulation
SIEM Health Monitor: Independent monitoring of the SIEM itself (Monitor the Monitor)
"""
import time
import random
from datetime import datetime
from typing import Dict, List


class SIEMHealthMonitor:
    """
    Independent health monitoring system that checks if the SIEM is functioning properly.
    This implements the core solution from the case study:
    'Monitor the Monitor - Ensure End-to-End Visibility'
    """
    def __init__(self, siem_engine):
        self.siem = siem_engine
        self.check_interval = 30  # seconds
        self.last_check = time.time()
        self.check_history = []
        self.alarms = []
        self.total_checks = 0
        self.passed_checks = 0
        self.failed_checks = 0

    def run_health_check(self) -> Dict:
        """Run a comprehensive health check of the SIEM"""
        result = {
            "timestamp": datetime.utcnow().isoformat(),
            "overall_status": "healthy",
            "checks": {},
            "warnings": [],
            "errors": [],
            "recommendations": []
        }

        self.total_checks += 1
        all_healthy = True

        # 1. Synthetic Heartbeat Check
        heartbeat_result = self._check_heartbeat()
        result["checks"]["synthetic_heartbeat"] = heartbeat_result
        if not heartbeat_result["healthy"]:
            all_healthy = False
            result["errors"].extend(heartbeat_result["errors"])

        # 2. Log Source Health
        source_result = self._check_sources()
        result["checks"]["log_sources"] = source_result
        if not source_result["healthy"]:
            all_healthy = False
            result["errors"].extend(source_result["errors"])

        # 3. Pipeline Performance
        pipeline_result = self._check_pipeline()
        result["checks"]["pipeline"] = pipeline_result
        if not pipeline_result["healthy"]:
            all_healthy = False
            result["warnings"].extend(pipeline_result["warnings"])

        # 4. Detection Engine
        detection_result = self._check_detection()
        result["checks"]["detection_engine"] = detection_result
        if not detection_result["healthy"]:
            all_healthy = False
            result["warnings"].extend(detection_result["warnings"])

        # 5. Alert Delivery
        alert_result = self._check_alerts()
        result["checks"]["alert_delivery"] = alert_result
        if not alert_result["healthy"]:
            all_healthy = False
            result["errors"].extend(alert_result["errors"])

        # 6. Resource Utilization
        resource_result = self._check_resources()
        result["checks"]["resources"] = resource_result
        if not resource_result["healthy"]:
            all_healthy = False
            result["warnings"].extend(resource_result["warnings"])

        # Determine overall status
        if all_healthy:
            self.passed_checks += 1
            result["overall_status"] = "healthy"
        else:
            self.failed_checks += 1
            result["overall_status"] = "degraded"

        result["monitoring_stats"] = {
            "total_checks": self.total_checks,
            "passed": self.passed_checks,
            "failed": self.failed_checks,
            "pass_rate": round(self.passed_checks / max(self.total_checks, 1) * 100, 1)
        }

        self.check_history.append(result)
        # Keep last 100 checks
        if len(self.check_history) > 100:
            self.check_history = self.check_history[-100:]

        return result

    def _check_heartbeat(self) -> Dict:
        """Check synthetic heartbeat events"""
        result = {"healthy": True, "errors": [], "details": ""}

        if not hasattr(self.siem, "synthetic_events_received"):
            return result

        for etype, events in self.siem.synthetic_events_received.items():
            if not events:
                result["healthy"] = False
                result["errors"].append(f"No synthetic {etype} events received")

        result["details"] = f"Checking {len(self.siem.synthetic_events_received)} synthetic event types"
        return result

    def _check_sources(self) -> Dict:
        """Check log source health"""
        result = {"healthy": True, "errors": [], "details": ""}
        sources_down = []

        if hasattr(self.siem, "log_source_health"):
            for src_id, health in self.siem.log_source_health.items():
                if health.get("status") == "down" or health.get("health", 100) < 50:
                    sources_down.append(src_id)
                    result["healthy"] = False

        if sources_down:
            result["errors"].append(f"Sources degraded/down: {', '.join(sources_down)}")
            result["details"] = f"{len(sources_down)} sources have issues"
        else:
            result["details"] = "All log sources healthy"

        return result

    def _check_pipeline(self) -> Dict:
        """Check pipeline performance"""
        result = {"healthy": True, "warnings": [], "details": ""}

        if hasattr(self.siem, "baseline_ingestion_times"):
            for src_id, latency in self.siem.baseline_ingestion_times.items():
                if latency > 5000:
                    result["healthy"] = False
                    result["warnings"].append(f"Critical ingestion latency for {src_id}: {latency:.0f}ms")
                elif latency > 1000:
                    result["warnings"].append(f"High ingestion latency for {src_id}: {latency:.0f}ms")

        result["details"] = "Pipeline latency within normal range"
        return result

    def _check_detection(self) -> Dict:
        """Check detection engine health"""
        result = {"healthy": True, "warnings": [], "details": ""}

        if hasattr(self.siem, "detection_engine"):
            disabled = [r["name"] for r in self.siem.detection_engine.rules if not r.get("enabled")]
            if disabled:
                result["healthy"] = False
                result["warnings"].append(f"Disabled detection rules: {', '.join(disabled)}")

        total_rules = len(getattr(self.siem.detection_engine.rules, "__iter__", lambda: [])())
        result["details"] = f"Detection engine checking rules"
        return result

    def _check_alerts(self) -> Dict:
        """Check alert delivery status"""
        result = {"healthy": True, "errors": [], "details": ""}

        if hasattr(self.siem, "alert_delivery_enabled") and not self.siem.alert_delivery_enabled:
            if self.siem.alerts_generated > 0:
                result["healthy"] = False
                result["errors"].append("Alert delivery channel is down but alerts are being generated")

        result["details"] = "Alert delivery status checked"
        return result

    def _check_resources(self) -> Dict:
        """Check resource utilization"""
        result = {"healthy": True, "warnings": [], "details": ""}

        resources = getattr(self.siem, "resources", {})
        cpu = resources.get("cpu_percent", 0)
        mem = resources.get("memory_percent", 0)
        disk = resources.get("disk_percent", 0)

        if cpu > 90:
            result["healthy"] = False
            result["warnings"].append(f"Critical CPU usage: {cpu:.1f}%")
        elif cpu > 80:
            result["warnings"].append(f"High CPU usage: {cpu:.1f}%")

        if mem > 90:
            result["healthy"] = False
            result["warnings"].append(f"Critical memory usage: {mem:.1f}%")
        elif mem > 80:
            result["warnings"].append(f"High memory usage: {mem:.1f}%")

        if disk > 90:
            result["healthy"] = False
            result["warnings"].append(f"Critical disk usage: {disk:.1f}%")
        elif disk > 80:
            result["warnings"].append(f"High disk usage: {disk:.1f}%")

        result["details"] = f"CPU: {cpu:.0f}%, Memory: {mem:.0f}%, Disk: {disk:.0f}%"
        return result

    def get_blind_spot_check(self) -> Dict:
        """Run the specific blind spot detection check"""
        return self.siem.check_blind_spot_detection()
