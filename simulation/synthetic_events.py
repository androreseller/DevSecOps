"""
PT Smart Asia Energy - SIEM Blind Spot Simulation
Synthetic Event Generator: Generates fake security events to verify SIEM health
(Constitutes the "Monitor the Monitor" solution from the case study)
"""
import random
import time
import uuid
from datetime import datetime
from typing import Dict, List, Optional
from config.settings import SYNTHETIC_EVENT_TEMPLATES


class SyntheticEventGenerator:
    """
    Generates synthetic security events at regular intervals.
    If these events stop arriving, it indicates a blind spot in the SIEM pipeline.
    This is the core of the "Monitor the Monitor" approach.
    """
    def __init__(self, siem_engine=None):
        self.siem = siem_engine
        self.enabled = True
        self.last_generated = {}
        self.generation_count = 0
        self.missing_count = 0

        for template in SYNTHETIC_EVENT_TEMPLATES:
            self.last_generated[template["type"]] = time.time()

    def generate_all(self) -> List[Dict]:
        """Generate synthetic events for all monitored types"""
        events = []
        for template in SYNTHETIC_EVENT_TEMPLATES:
            etype = template["type"]
            if self._should_generate(etype, template):
                event = self._create_event(etype, template)
                events.append(event)
                self.last_generated[etype] = time.time()
                self.generation_count += 1

                # Send to SIEM if available
                if self.siem:
                    self.siem.add_synthetic_event(etype, event)

        return events

    def _should_generate(self, etype: str, template: Dict) -> bool:
        """Check if enough time has passed to generate the next event"""
        last = self.last_generated.get(etype, 0)
        elapsed = time.time() - last
        return elapsed >= template["interval_seconds"]

    def _create_event(self, etype: str, template: Dict) -> Dict:
        """Create a synthetic event of the specified type"""
        timestamp = datetime.utcnow().isoformat()
        event_id = f"SYN-{uuid.uuid4().hex[:12]}"

        events_map = {
            "heartbeat": {
                "type": etype,
                "event_id": event_id,
                "timestamp": timestamp,
                "data": {
                    "check": "siem_pipeline_health",
                    "component": "monitoring_service",
                    "status": "ok",
                    "version": "2.0.0"
                }
            },
            "synthetic_auth": {
                "type": etype,
                "event_id": event_id,
                "timestamp": timestamp,
                "data": {
                    "user": "synthetic_test_user",
                    "source_ip": "10.255.0.1",
                    "protocol": "ssh",
                    "status": "success",
                    "method": "token",
                    "hostname": "synthetic-monitor.internal",
                    "message": "Synthetic authentication heartbeat"
                }
            },
            "synthetic_dns": {
                "type": etype,
                "event_id": event_id,
                "timestamp": timestamp,
                "data": {
                    "source_ip": "10.255.0.1",
                    "query": "health-check.synthetic.siem.internal",
                    "query_type": "A",
                    "response": "10.255.0.2",
                    "query_length": 35,
                    "query_count": 1
                }
            },
            "synthetic_network": {
                "type": etype,
                "event_id": event_id,
                "timestamp": timestamp,
                "data": {
                    "source_ip": "10.255.0.1",
                    "dest_ip": "10.255.0.2",
                    "port": 8443,
                    "protocol": "HTTPS",
                    "action": "connect",
                    "scan_ports": 0,
                    "unique_destinations": 1
                }
            },
            "synthetic_process": {
                "type": etype,
                "event_id": event_id,
                "timestamp": timestamp,
                "data": {
                    "hostname": "synthetic-monitor.internal",
                    "process_name": "siem-health-checker.exe",
                    "pid": 9999,
                    "command_line": "C:\\Program Files\\SIEM\\healthcheck.exe --monitor",
                    "parent_process": "services.exe"
                }
            }
        }

        return events_map.get(etype, events_map["heartbeat"])

    def get_status(self) -> Dict:
        """Get monitoring status for all synthetic event types"""
        status = {}
        now = time.time()

        for template in SYNTHETIC_EVENT_TEMPLATES:
            etype = template["type"]
            last_gen = self.last_generated.get(etype, 0)
            interval = template["interval_seconds"]
            gap = now - last_gen

            status[etype] = {
                "last_generated": datetime.fromtimestamp(last_gen).isoformat() if last_gen else "never",
                "interval_seconds": interval,
                "gap_seconds": round(gap, 1),
                "is_on_time": gap <= interval * 1.5,
                "missed_events": max(0, int(gap / interval) - 1)
            }

        return {
            "enabled": self.enabled,
            "total_generated": self.generation_count,
            "total_missed": self.missing_count,
            "event_types": status
        }
