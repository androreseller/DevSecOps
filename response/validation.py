"""
PT Smart Asia Energy - SIEM Blind Spot Simulation
End-to-End Validation: Verifies the entire SIEM pipeline is functioning
"""
import time
import random
from datetime import datetime
from typing import Dict, List


class E2EValidator:
    """
    Performs end-to-end validation of the SIEM pipeline.
    Ensures that every component from log source to alert delivery is working.
    This is Step 9 of the incident response and a continuous monitoring practice.
    """
    def __init__(self, siem_engine):
        self.siem = siem_engine
        self.validation_history = []

    def run_validation(self) -> Dict:
        """Run comprehensive end-to-end validation"""
        result = {
            "timestamp": datetime.utcnow().isoformat(),
            "overall_status": "PASS",
            "checks": {},
            "failures": [],
            "details": []
        }

        # 1. Validate Log Source Health
        sources_valid = self._validate_sources()
        result["checks"]["log_sources"] = sources_valid
        if not sources_valid["pass"]:
            result["overall_status"] = "FAIL"
            result["failures"].extend(sources_valid["failures"])

        # 2. Validate Pipeline Connectivity
        pipeline_valid = self._validate_pipeline()
        result["checks"]["pipeline"] = pipeline_valid
        if not pipeline_valid["pass"]:
            result["overall_status"] = "FAIL"
            result["failures"].extend(pipeline_valid["failures"])

        # 3. Validate Parsing
        parsing_valid = self._validate_parsing()
        result["checks"]["parsing"] = parsing_valid
        if not parsing_valid["pass"]:
            result["overall_status"] = "FAIL"
            result["failures"].extend(parsing_valid["failures"])

        # 4. Validate Detection Rules
        detection_valid = self._validate_detection()
        result["checks"]["detection"] = detection_valid
        if not detection_valid["pass"]:
            result["overall_status"] = "FAIL"
            result["failures"].extend(detection_valid["failures"])

        # 5. Validate Alert Delivery
        alert_valid = self._validate_alerts()
        result["checks"]["alerts"] = alert_valid
        if not alert_valid["pass"]:
            result["overall_status"] = "FAIL"
            result["failures"].extend(alert_valid["failures"])

        # 6. Validate Synthetic Monitoring
        synthetic_valid = self._validate_synthetic()
        result["checks"]["synthetic"] = synthetic_valid
        if not synthetic_valid["pass"]:
            result["overall_status"] = "FAIL"
            result["failures"].extend(synthetic_valid["failures"])

        result["details"] = f"Validation: {result['overall_status']} - {len(result['failures'])} issues"
        self.validation_history.append(result)

        return result

    def _validate_sources(self) -> Dict:
        """Validate all log sources are healthy"""
        result = {"pass": True, "failures": []}

        for src_id, health in self.siem.log_source_health.items():
            if health.get("status") == "down" or health.get("health", 100) < 50:
                result["pass"] = False
                result["failures"].append(f"Source {src_id}: status={health.get('status')}, health={health.get('health')}%")

        return result

    def _validate_pipeline(self) -> Dict:
        """Validate pipeline is functioning"""
        result = {"pass": True, "failures": []}

        if hasattr(self.siem, "pipeline"):
            if self.siem.pipeline.status in ["error", "down"]:
                result["pass"] = False
                result["failures"].append(f"Pipeline status: {self.siem.pipeline.status}")

        for src_id, latency in self.siem.baseline_ingestion_times.items():
            if latency > 5000:
                result["pass"] = False
                result["failures"].append(f"Ingestion latency {src_id}: {latency:.0f}ms (critical)")

        return result

    def _validate_parsing(self) -> Dict:
        """Validate parsing is functioning"""
        result = {"pass": True, "failures": []}

        if hasattr(self.siem, "parser"):
            if self.siem.parser.error_mode != "none":
                result["pass"] = False
                result["failures"].append(f"Parser error mode: {self.siem.parser.error_mode}")

        return result

    def _validate_detection(self) -> Dict:
        """Validate detection rules are active"""
        result = {"pass": True, "failures": []}

        if hasattr(self.siem, "detection_engine"):
            disabled = [r["name"] for r in self.siem.detection_engine.rules if not r.get("enabled")]
            if disabled:
                result["pass"] = False
                result["failures"].append(f"Disabled rules: {', '.join(disabled)}")

        return result

    def _validate_alerts(self) -> Dict:
        """Validate alert delivery is working"""
        result = {"pass": True, "failures": []}

        if not self.siem.alert_delivery_enabled and self.siem.alerts_generated > 0:
            result["pass"] = False
            result["failures"].append("Alert delivery disabled")

        return result

    def _validate_synthetic(self) -> Dict:
        """Validate synthetic monitoring events are flowing"""
        result = {"pass": True, "failures": []}

        if hasattr(self.siem, "synthetic_events_received"):
            for etype, events in self.siem.synthetic_events_received.items():
                if not events:
                    result["pass"] = False
                    result["failures"].append(f"No synthetic {etype} events")

        return result
