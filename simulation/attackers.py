"""
PT Smart Asia Energy - SIEM Blind Spot Simulation
Attack Scenario Simulator: Injects realistic attack patterns into the simulation
"""
import random
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from config.settings import ATTACK_SCENARIOS
from simulation.log_sources import (
    generate_auth_event, generate_web_event, generate_dns_event,
    generate_process_event, generate_file_event, generate_network_event,
    generate_cloud_event, generate_k8s_event, generate_endpoint_event
)


class AttackSimulator:
    """Simulates realistic attack scenarios against the SIEM infrastructure."""
    def __init__(self, siem_engine=None):
        self.siem = siem_engine
        self.active_attacks = {}
        self.attack_log = []

    def launch_attack(self, scenario_id: str = None) -> Dict:
        """Launch a specific attack scenario"""
        if scenario_id:
            scenario = next((s for s in ATTACK_SCENARIOS if s["id"] == scenario_id), None)
        else:
            scenario = random.choice(ATTACK_SCENARIOS)

        if not scenario:
            return {"error": "Unknown scenario"}

        attack_id = f"ATK-{uuid4()[:8]}"
        self.active_attacks[attack_id] = {
            "scenario": scenario,
            "start_time": datetime.utcnow(),
            "current_phase": 0,
            "events_generated": 0,
            "detection_triggered": False,
            "status": "running"
        }

        self.attack_log.append({
            "attack_id": attack_id,
            "scenario_name": scenario["name"],
            "start_time": datetime.utcnow().isoformat(),
            "severity": scenario["severity"]
        })

        # Start generating attack events
        return {
            "attack_id": attack_id,
            "scenario": scenario["name"],
            "description": scenario["description"],
            "severity": scenario["severity"],
            "kill_chain_phases": scenario["kill_chain"],
            "status": "active"
        }

    def generate_attack_events(self, phase: int = -1) -> List[Dict]:
        """Generate events for a specific kill chain phase of an active attack"""
        events = []
        for attack_id, attack_state in self.active_attacks.items():
            if attack_state["status"] != "running":
                continue

            if phase >= 0 and attack_state["current_phase"] != phase:
                continue

            scenario = attack_state["scenario"]
            target_systems = scenario["target_systems"]

            # Phase-based event generation
            phase_events = self._get_phase_events(attack_state["current_phase"], target_systems)

            for source_id, event_data in phase_events:
                # Map to correct log generation function
                if "kubernetes" in source_id:
                    raw = generate_k8s_event()
                elif "endpoint" in source_id:
                    raw = generate_endpoint_event()
                elif "cloud" in source_id:
                    raw = generate_cloud_event()
                elif "network" in source_id:
                    raw = generate_network_event(is_scan=attack_state["current_phase"] == 0)
                elif "applications" in source_id:
                    raw = generate_web_event()
                elif "k8s" in source_id:
                    raw = generate_k8s_event()
                else:
                    raw = random.choice([
                        generate_auth_event(), generate_process_event(),
                        generate_file_event(), generate_dns_event()
                    ])

                # Inject attack-specific modifications
                self._inject_attack_signature(raw, attack_state)

                events.append({"source": source_id, "event": raw})
                attack_state["events_generated"] += 1

            # Progress to next phase
            kill_chain_phases = scenario["kill_chain"]
            if attack_state["current_phase"] < len(kill_chain_phases) - 1:
                attack_state["current_phase"] += 1

        return events

    def _get_phase_events(self, phase: int, target_systems: List[str]) -> List[tuple]:
        """Get events for a specific kill chain phase"""
        phase_names = [
            "reconnaissance", "weaponization", "delivery", "exploitation",
            "installation", "command_and_control", "lateral_movement",
            "privilege_escalation", "collection", "exfiltration",
            "actions_on_objectives"
        ]

        mapping = {
            0: [("network_firewall", None), ("cloud_aws", None), ("network_firewall", None)],  # Recon
            1: [("applications", None), ("cloud_aws", None)],  # Weaponization
            2: [("applications", None), ("cloud_gcp", None), ("cloud_azure", None)],  # Delivery
            3: [("applications", None), ("kubernetes", None), ("cloud_aws", None)],  # Exploitation
            4: [("onprem_servers", None), ("endpoint_security", None), ("kubernetes", None)],  # Installation
            5: [("network_firewall", None), ("applications", None), ("cloud_aws", None)],  # C2
            6: [("onprem_servers", None), ("endpoint_security", None), ("kubernetes", None)],  # Lateral
            7: [("onprem_servers", None), ("cloud_aws", None)],  # Priv Esc
            8: [("onprem_servers", None), ("endpoint_security", None)],  # Collection
            9: [("cloud_aws", None), ("network_firewall", None), ("cloud_azure", None)],  # Exfil
            10: [("onprem_servers", None), ("endpoint_security", None), ("kubernetes", None)],  # Impact
        }

        return mapping.get(phase, [("network_firewall", None)])

    def _inject_attack_signature(self, event: Dict, attack_state: Dict) -> None:
        """Modify events to carry attack-specific signatures"""
        scenario = attack_state["scenario"]
        phase = scenario["kill_chain"][attack_state["current_phase"]]

        # Add attack context
        event["_attack_phase"] = phase
        event["_severity_override"] = "critical" if attack_state["current_phase"] >= 3 else "high"

        # Modify specific fields based on attack type
        if event.get("event_type") == "auth_failure":
            event["status"] = "failure"
            event["source_ip"] = random.choice([
                "203.0.113.42", "198.51.100.77", "192.0.2.15"
            ])
        elif event.get("event_type") == "web_request":
            event["status_code"] = 500
            if "request_body" not in event:
                event["request_body"] = "malicious payload injected"
        elif event.get("event_type") == "network":
            event["dest_ip"] = random.choice([
                "185.220.101.33", "91.219.237.99"
            ])

    def stop_attack(self, attack_id: str) -> Dict:
        """Stop an active attack"""
        if attack_id in self.active_attacks:
            self.active_attacks[attack_id]["status"] = "stopped"
            return {
                "attack_id": attack_id,
                "status": "stopped",
                "total_events_generated": self.active_attacks[attack_id]["events_generated"]
            }
        return {"error": "Attack not found"}

    def get_active_attacks(self) -> List[Dict]:
        """Get status of all active attacks"""
        result = []
        for aid, state in self.active_attacks.items():
            result.append({
                "attack_id": aid,
                "scenario": state["scenario"]["name"],
                "current_phase": state["current_phase"],
                "kill_chain": state["scenario"]["kill_chain"],
                "events_generated": state["events_generated"],
                "status": state["status"],
                "start_time": state["start_time"].isoformat()
            })
        return result

    def clear_attacks(self) -> Dict:
        """Clear all active attacks"""
        self.active_attacks.clear()
        return {"cleared": True, "count": len(self.attack_log)}


def uuid4():
    import uuid as _u
    return _u.uuid4().hex[:8]
