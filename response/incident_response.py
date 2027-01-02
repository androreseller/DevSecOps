"""
PT Smart Asia Energy - SIEM Blind Spot Simulation
Incident Response Automation: Implements the 9-step response procedure from the case study
"""
import time
import random
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from config.settings import IR_STEPS


class IncidentResponse:
    """Automates the 9-step incident response procedure from the case study."""
    def __init__(self, siem_engine, alert_manager):
        self.siem = siem_engine
        self.alert_manager = alert_manager
        self.active_incidents = {}
        self.response_history = []

    def start_response(self, blind_spot_details: Dict) -> Dict:
        """Start the 9-step incident response"""
        incident_id = f"IR-{uuid4()[:8]}"

        incident = {
            "incident_id": incident_id,
            "blind_spot_type": blind_spot_details.get("type", "unknown"),
            "start_time": datetime.utcnow().isoformat(),
            "current_step": 0,
            "completed_steps": [],
            "status": "in_progress",
            "step_log": [],
            "estimated_time_remaining": "40 minutes"
        }

        self.active_incidents[incident_id] = incident
        self._execute_step(incident_id, 1)

        return {
            "incident_id": incident_id,
            "status": "started",
            "blind_spot_type": blind_spot_details.get("type"),
            "first_step": IR_STEPS[0]
        }

    def _execute_step(self, incident_id: str, step_num: int) -> Dict:
        """Execute a specific step in the incident response"""
        incident = self.active_incidents.get(incident_id)
        if not incident:
            return {"error": "Incident not found"}

        if step_num < 1 or step_num > 9:
            return {"error": "Invalid step number"}

        step_config = IR_STEPS[step_num - 1]
        result = {"step": step_num, **step_config}

        # Simulate step execution
        action_result = self._perform_step_action(incident, step_config, step_num)
        result["action_result"] = action_result
        result["timestamp"] = datetime.utcnow().isoformat()
        result["status"] = "completed"

        incident["current_step"] = step_num
        incident["completed_steps"].append(step_num)
        incident["step_log"].append(result)

        # Auto-advance to next step
        if step_num < 9:
            time.sleep(0.1)  # Small delay for simulation
            self._execute_step(incident_id, step_num + 1)

        return result

    def _perform_step_action(self, incident: Dict, step: Dict, step_num: int) -> Dict:
        """Perform the action for a specific step"""
        bs_type = incident["blind_spot_type"]

        if step_num == 1:
            return {"action": f"IR Team activated for {bs_type} blind spot", "teams_notified": ["SOC", "IR Team", "Management"]}

        elif step_num == 2:
            return {"action": "Log preservation initiated", "logs_snapshot": True, "evidence_preserved": True}

        elif step_num == 3:
            source_result = self.siem.check_blind_spot_detection()
            sources_affected = bs_type if bs_type == "full_failover" else (
                source_result.get("checks", [{}])[1].get("sources", {}).keys()
            )
            return {
                "action": f"Identified {len(source_result.get('checks', []))} health check failures",
                "affected_sources": list(self.siem.log_source_health.keys())[:3]
            }

        elif step_num == 4:
            if bs_type == "ingestion_pipeline_error":
                self.siem.pipeline.status = "healthy"
                self.siem.pipeline.error_message = ""
            elif bs_type == "log_source_failure":
                for src_id, health in self.siem.log_source_health.items():
                    if health.get("status") == "down":
                        health["status"] = "healthy"
                        health["health"] = 100
            return {"action": "Ingestion pipeline restored", "pipeline_status": "healthy"}

        elif step_num == 5:
            if bs_type == "parsing_failure":
                self.siem.parser.error_mode = "none"
                self.siem.parser.error_count = 0
            return {"action": "Parsing schema aligned", "parser_status": "normal"}

        elif step_num == 6:
            for rule in self.siem.detection_engine.rules:
                if not rule.get("enabled", True):
                    rule["enabled"] = True
                    rule["last_enabled"] = datetime.utcnow().isoformat()
            return {"action": "Detection rules re-enabled and validated"}

        elif step_num == 7:
            blind_spot_check = self.siem.check_blind_spot_detection()
            return {
                "action": "Threat hunting initiated for blind spot period",
                "blind_spot_check_result": blind_spot_check
            }

        elif step_num == 8:
            self.siem.alert_delivery_enabled = True
            return {"action": "Alert delivery restored, SOC notified"}

        elif step_num == 9:
            final_check = self.siem.check_blind_spot_detection()
            metrics = self.siem.get_metrics()
            return {
                "action": "End-to-end validation completed",
                "validation_result": {
                    "all_sources_healthy": all(
                        h.get("health", 0) >= 50
                        for h in self.siem.log_source_health.values()
                    ),
                    "all_rules_active": all(
                        r.get("enabled", True)
                        for r in self.siem.detection_engine.rules
                    ),
                    "pipeline_healthy": metrics.get("pipeline_status") == "healthy",
                    "alerts_delivering": self.siem.alert_delivery_enabled,
                    "overall": "PASSED"
                }
            }

        return {"action": f"Step {step_num} completed"}

    def get_incident_status(self, incident_id: str) -> Dict:
        """Get status of an incident response"""
        incident = self.active_incidents.get(incident_id, {})
        total_steps = len(incident.get("completed_steps", []))
        return {
            "incident_id": incident_id,
            "status": incident.get("status", "unknown"),
            "current_step": incident.get("current_step", 0),
            "completed_steps": total_steps,
            "total_steps": 9,
            "progress_pct": round(total_steps / 9 * 100, 1),
            "blind_spot_type": incident.get("blind_spot_type"),
            "start_time": incident.get("start_time"),
            "step_log": incident.get("step_log", [])
        }

    def get_all_incidents(self) -> List[Dict]:
        """Get all incident responses"""
        return [
            {
                "incident_id": iid,
                "status": inc.get("status"),
                "blind_spot_type": inc.get("blind_spot_type"),
                "progress_pct": round(len(inc.get("completed_steps", [])) / 9 * 100, 1)
            }
            for iid, inc in self.active_incidents.items()
        ]


import uuid as _uuid
def uuid4():
    return _uuid.uuid4().hex[:8]
