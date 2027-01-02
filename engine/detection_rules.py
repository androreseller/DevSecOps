"""
PT Smart Asia Energy - SIEM Blind Spot Simulation
Detection Rules Engine: Implements Detection as Code
Evaluates events against configurable detection rules with MITRE ATT&CK mapping
"""
import re
import time
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from collections import defaultdict
from threading import Lock


class DetectionResult:
    """Result of a detection rule evaluation"""
    def __init__(self, rule: Dict, matched_events: List[str], confidence: float):
        self.rule_id = rule.get("id", "UNKNOWN")
        self.rule_name = rule.get("name", "Unknown Rule")
        self.severity = rule.get("severity", "info")
        self.tactics = rule.get("tactics", [])
        self.techniques = rule.get("techniques", [])
        self.matched_events = matched_events
        self.confidence = confidence
        self.timestamp = datetime.utcnow().isoformat()
        self.rule = rule

    def __getitem__(self, key):
        """Allow dict-style access for compatibility"""
        attrs = {"rule_id": self.rule_id, "rule_name": self.rule_name, "severity": self.severity,
                 "tactics": self.tactics, "techniques": self.techniques,
                 "matched_events": self.matched_events, "confidence": self.confidence,
                 "timestamp": self.timestamp, "rule": self.rule}
        return attrs[key]

    def get(self, key, default=None):
        """Dict-style get for compatibility"""
        try:
            return self[key]
        except KeyError:
            return default

    def to_dict(self) -> Dict:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "tactics": self.tactics,
            "techniques": self.techniques,
            "matched_events": self.matched_events,
            "confidence": round(self.confidence, 3),
            "timestamp": self.timestamp
        }


class DetectionRulesEngine:
    """
    Detection Rules Engine that evaluates security events against a set of rules.
    Implements "Detection as Code" approach with MITRE ATT&CK mapping.
    """
    def __init__(self, rules: List[Dict]):
        self.rules = rules
        self.lock = Lock()
        self.evaluation_count = 0
        self.hits_per_rule: Dict[str, int] = defaultdict(int)
        self.rule_cache: Dict[str, Any] = {}

        # Sliding window for threshold-based rules
        self.event_windows: Dict[str, List[Dict]] = defaultdict(list)

    def evaluate(self, event) -> List[DetectionResult]:
        """Evaluate a normalized event against all detection rules"""
        with self.lock:
            self.evaluation_count += 1

        results = []

        for rule in self.rules:
            if not rule.get("enabled", True):
                continue

            rule_id = rule["id"]
            condition = rule.get("conditions", {})

            # Determine event type and relevant data
            event_type = getattr(event, "event_type", "")
            event_data = getattr(event, "data", {})
            event_source = getattr(event, "source", "")
            event_severity = getattr(event, "severity", "info")

            # Rule evaluation based on rule type
            matched = False
            confidence = 0.0
            matched_details = []

            if condition.get("event_type") == "auth_failure":
                matched, confidence, details = self._check_brute_force(event_data, event_source, condition)
            elif condition.get("event_type") == "web_request":
                matched, confidence, details = self._check_web_attack(event_data, condition)
            elif condition.get("event_type") == "dns_query":
                matched, confidence, details = self._check_dns_exfiltration(event_data, condition)
            elif condition.get("event_type") == "process_creation":
                matched, confidence, details = self._check_process_attack(event_data, condition)
            elif condition.get("event_type") == "privilege_change":
                matched, confidence, details = self._check_privilege_escalation(event_data, condition)
            elif condition.get("event_type") == "network_connection":
                matched, confidence, details = self._check_network_attack(event_data, condition)
            elif condition.get("event_type") == "log_source_health":
                matched, confidence, details = self._check_health_anomaly(event_data, condition)
            elif condition.get("event_type") == "file_operation":
                matched, confidence, details = self._check_ransomware(event_data, condition)
            elif condition.get("event_type") == "cloud_api_call":
                matched, confidence, details = self._check_cloud_attack(event_data, condition)
            elif condition.get("event_type") == "k8s_rbac_change":
                matched, confidence, details = self._check_k8s_attack(event_data, condition)
            elif condition.get("event_type") == "authentication":
                matched, confidence, details = self._check_auth_anomaly(event_data, condition)

            if matched:
                result = DetectionResult(rule, matched_details, confidence)
                results.append(result)
                self.hits_per_rule[rule_id] += 1

        return results

    def _check_brute_force(self, data: Dict, source: str, condition: Dict) -> tuple:
        """RULE-001: Brute Force SSH Login"""
        if data.get("protocol") == "ssh" and data.get("status") == "failure":
            key = f"ssh_auth:{source}"
            self.event_windows[key].append({"time": time.time(), "source": source})

            window_start = time.time() - condition.get("window_seconds", 300)
            recent = [e for e in self.event_windows[key] if e["time"] > window_start]
            self.event_windows[key] = recent[-50:]  # Limit cache

            if len(recent) >= condition.get("threshold", 10):
                return True, 0.9, [f"{len(recent)} failed SSH attempts from {source}"]
        return False, 0, []

    def _check_web_attack(self, data: Dict, condition: Dict) -> tuple:
        """RULE-002: SQL Injection Attempt"""
        payload = data.get("request_body", data.get("uri", data.get("query_string", "")))
        patterns = condition.get("patterns", ["' OR 1=1", "UNION SELECT"])

        for pattern in patterns:
            if pattern.lower() in payload.lower():
                return True, 0.95, [f"SQL injection pattern '{pattern}' detected in request from {data.get('source_ip', 'unknown')}"]

        return False, 0, []

    def _check_dns_exfiltration(self, data: Dict, condition: Dict) -> tuple:
        """RULE-003: Data Exfiltration via DNS"""
        query = data.get("query", "")
        query_length = data.get("query_length", len(query))

        if query_length > condition.get("query_length", 100):
            return True, 0.85, [f"Oversized DNS query detected: {query[:50]}... (length: {query_length})"]

        count = data.get("query_count", 0)
        if count > condition.get("query_count", 50):
            return True, 0.8, [f"Anomalous DNS query volume: {count} queries"]

        return False, 0, []

    def _check_process_attack(self, data: Dict, condition: Dict) -> tuple:
        """RULE-004: Lateral Movement via PsExec"""
        process = data.get("process_name", data.get("process", ""))
        target = data.get("target_host", "")

        for proc_name in condition.get("process_names", ["psexec.exe", "winrm", "wsmprovhost.exe"]):
            if proc_name in process.lower():
                return True, 0.92, [f"Suspicious process '{process}' detected on {target} - possible lateral movement"]

        return False, 0, []

    def _check_privilege_escalation(self, data: Dict, condition: Dict) -> tuple:
        """RULE-005: Privilege Escalation Attempt"""
        actions = data.get("actions", [])
        process = data.get("process_name", data.get("process", ""))

        if any(action in condition.get("actions", []) for action in actions):
            return True, 0.90, [f"Privilege escalation action '{actions}' via {process}"]

        return False, 0, []

    def _check_network_attack(self, data: Dict, condition: Dict) -> tuple:
        """RULE-006: Malware C2 / RULE-011: Port Scan"""
        scan_ports = data.get("scan_ports", 0)
        unique_dests = data.get("unique_destinations", 0)

        if scan_ports > condition.get("scan_ports", 100):
            return True, 0.88, [f"Port scan detected: {scan_ports} ports scanned"]

        if unique_dests > condition.get("unique_destinations", 20):
            return True, 0.85, [f"Network scan detected: {unique_dests} unique destinations"]

        beacon_variance = data.get("beacon_interval_variance", None)
        if beacon_variance is not None and beacon_variance < condition.get("beacon_interval_variance", 0.2):
            return True, 0.82, ["Beaconing behavior detected - possible C2 communication"]

        return False, 0, []

    def _check_health_anomaly(self, data: Dict, condition: Dict) -> tuple:
        """RULE-007: SIEM Blind Spot Detection"""
        health_pct = data.get("health_pct", 100)
        threshold = condition.get("health_threshold", 50)

        if health_pct < threshold:
            return True, 0.95, [f"SIEM health monitoring detected degradation: {health_pct}%"]

        return False, 0, []

    def _check_ransomware(self, data: Dict, condition: Dict) -> tuple:
        """RULE-008: Ransomware Indicators"""
        patterns = data.get("patterns", [])
        file_ops = data.get("file_operations", [])
        count = data.get("operation_count", 0)

        for pattern in condition.get("patterns", []):
            if pattern in patterns:
                return True, 0.97, [f"Ransomware indicator detected: {pattern}"]

        if count > condition.get("threshold", 100):
            return True, 0.90, [f"Massive file operation detected: {count} operations in short window"]

        return False, 0, []

    def _check_cloud_attack(self, data: Dict, condition: Dict) -> tuple:
        """RULE-009: Unauthorized Cloud API Access"""
        region = data.get("region", "")
        privileged = data.get("privileged_action", False)
        anomalous_region = data.get("anomalous_region", False)

        if anomalous_region and privileged:
            return True, 0.93, [f"Anomalous privileged cloud API call from region: {region}"]

        return False, 0, []

    def _check_k8s_attack(self, data: Dict, condition: Dict) -> tuple:
        """RULE-010: Kubernetes Namespace Escalation"""
        actions = data.get("actions", [])
        for action in actions:
            if action in condition.get("actions", []):
                return True, 0.91, [f"Kubernetes privilege escalation: {action}"]

        return False, 0, []

    def _check_auth_anomaly(self, data: Dict, condition: Dict) -> tuple:
        """RULE-012: Anomalous Authentication Patterns"""
        indicators = data.get("indicators", [])

        for indicator in indicators:
            if indicator in condition.get("indicators", []):
                return True, 0.87, [f"Auth anomaly: {indicator} for user {data.get('user', 'unknown')}"]

        return False, 0, []

    def get_stats(self) -> Dict:
        """Get detection engine statistics"""
        total_rules = len(self.rules)
        active_rules = sum(1 for r in self.rules if r.get("enabled"))
        total_hits = sum(self.hits_per_rule.values())

        return {
            "total_rules": total_rules,
            "active_rules": active_rules,
            "total_evaluations": self.evaluation_count,
            "total_hits": total_hits,
            "hit_rate": round(total_hits / max(self.evaluation_count, 1), 4),
            "hits_per_rule": dict(self.hits_per_rule),
            "rules": [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "enabled": r.get("enabled", True),
                    "severity": r.get("severity", "info"),
                    "hits": self.hits_per_rule.get(r["id"], 0),
                    "mitre_techniques": r.get("techniques", [])
                }
                for r in self.rules
            ]
        }
