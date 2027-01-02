"""
PT Smart Asia Energy - SIEM Blind Spot Simulation
Log Parser & Normalizer: Converts raw logs to normalized security events
"""
import json
import uuid
from datetime import datetime
from typing import Dict, Optional, Any


class LogParser:
    """
    Parses and normalizes logs from different sources into a common schema.
    Simulates parsing failures and schema mismatches as root causes of blind spots.
    """
    def __init__(self):
        self.error_mode = "none"
        self.error_count = 0
        self.success_count = 0

    def parse(self, raw_log: Dict[str, Any], source_id: str) -> Optional[Dict[str, Any]]:
        """Parse a raw log entry into a normalized dict. Returns None if parsing fails."""
        if self.error_mode == "total_failure":
            self.error_count += 1
            return None

        if self.error_mode == "schema_mismatch":
            if hash(str(raw_log)) % 100 < 30:
                self.error_count += 1
                return None
            self.success_count += 1

        if self.error_mode == "partial_failure":
            if hash(str(raw_log)) % 100 < 10:
                self.error_count += 1
                return None
            self.success_count += 1

        log_type = self._classify_log(raw_log, source_id)
        normalized = self._do_parse(raw_log, log_type)
        return normalized

    def _classify_log(self, raw_log: Dict, source_id: str) -> str:
        source_type = ""
        for sid, cfg in [
            ("cloud_gcp", "cloud"), ("cloud_aws", "cloud"), ("cloud_azure", "cloud"),
            ("onprem_servers", "system"), ("kubernetes", "kubernetes"),
            ("network_firewall", "network"), ("endpoint_security", "endpoint"),
            ("applications", "application")
        ]:
            if sid == source_id:
                source_type = cfg
                break

        content = json.dumps(raw_log).lower()

        if "ssh" in content or "login" in content or "auth" in content or "password" in content:
            return "auth"
        elif "uri" in raw_log or "request_body" in raw_log or "payload" in raw_log or "attack" in content:
            return "web"
        elif "query" in raw_log and "query_length" in raw_log:
            return "dns_raw"
        elif "process" in raw_log or "psexec" in content or "winrm" in content:
            return "process"
        elif "file_path" in raw_log or "encrypt" in content or "ransom" in content:
            return "file"
        elif "source_ip" in raw_log and "scan" in content:
            return "network"
        elif "cloud" in source_type or "aws" in source_id or "gcp" in source_id:
            return "cloud"
        elif "k8s" in source_id or "namespace" in raw_log:
            return "kubernetes"
        elif "edr" in source_id or "endpoint" in source_id:
            return "endpoint"
        return "system"

    def _do_parse(self, raw: Dict, log_type: str) -> Optional[Dict]:
        parsers = {
            "auth": self._parse_auth_log, "web": self._parse_web_log,
            "dns_raw": self._parse_dns_log, "process": self._parse_process_log,
            "file": self._parse_file_log, "network": self._parse_network_log,
            "cloud": self._parse_cloud_log, "kubernetes": self._parse_k8s_log,
            "endpoint": self._parse_endpoint_log, "system": self._parse_system_log
        }
        return parsers.get(log_type, self._parse_system_log)(raw)

    def _parse_auth_log(self, raw: Dict) -> Dict:
        return {
            "event_type": "auth_failure", "protocol": raw.get("protocol", raw.get("service", "unknown")),
            "source_ip": raw.get("source_ip", raw.get("src_ip", "unknown")),
            "user": raw.get("user", raw.get("username", "unknown")),
            "status": raw.get("status", raw.get("result", "unknown")),
            "method": raw.get("method", "unknown"), "timestamp": raw.get("timestamp", ""),
            "hostname": raw.get("hostname", "unknown"),
            "severity": "high" if raw.get("status") == "failure" else "info",
            "message": f"Auth {raw.get('status', '?')} for {raw.get('user', '?')} via {raw.get('protocol', '?')}"
        }

    def _parse_web_log(self, raw: Dict) -> Dict:
        body = raw.get("request_body", raw.get("payload", raw.get("query_string", "")))
        return {
            "event_type": "web_request", "source_ip": raw.get("source_ip", "unknown"),
            "uri": raw.get("uri", raw.get("path", "/")), "request_body": body,
            "method": raw.get("method", "GET"), "status_code": raw.get("status_code", 200),
            "user_agent": raw.get("user_agent", ""), "timestamp": raw.get("timestamp", ""),
            "severity": "high" if raw.get("status_code", 200) >= 400 else "info",
            "message": f"Web: {raw.get('method', '?')} {raw.get('uri', '?')}"
        }

    def _parse_dns_log(self, raw: Dict) -> Dict:
        query = raw.get("query", "")
        return {
            "event_type": "dns_query", "source_ip": raw.get("source_ip", "unknown"),
            "query": query, "query_type": raw.get("query_type", "A"),
            "response": raw.get("response", ""), "query_length": len(query),
            "query_count": raw.get("query_count", 1), "timestamp": raw.get("timestamp", ""),
            "severity": "high" if len(query) > 50 else "info",
            "message": f"DNS: {query[:50]}"
        }

    def _parse_process_log(self, raw: Dict) -> Dict:
        pname = raw.get("process_name", raw.get("process", "unknown"))
        return {
            "event_type": "process_creation", "process_name": pname,
            "pid": raw.get("pid", 0), "command_line": raw.get("command_line", ""),
            "parent_process": raw.get("parent_process", "unknown"),
            "hostname": raw.get("hostname", "unknown"), "timestamp": raw.get("timestamp", ""),
            "severity": "critical" if any(p in pname.lower() for p in ["psexec", "winrm", "wsmprovhost"]) else "medium",
            "message": f"Process: {pname}"
        }

    def _parse_file_log(self, raw: Dict) -> Dict:
        action = raw.get("action", "unknown")
        patterns = raw.get("patterns", [])
        count = raw.get("operation_count", 1)
        return {
            "event_type": "file_operation", "file_path": raw.get("file_path", "unknown"),
            "action": action, "user": raw.get("user", "unknown"),
            "hostname": raw.get("hostname", "unknown"), "timestamp": raw.get("timestamp", ""),
            "severity": "critical" if any(p in action.lower() for p in ["encrypt", "rename"]) else "low",
            "patterns": patterns, "operation_count": count,
            "message": f"File {action}: {raw.get('file_path', '?')}"
        }

    def _parse_network_log(self, raw: Dict) -> Dict:
        is_scan = raw.get("scan_ports", 0) > 50 or raw.get("unique_destinations", 0) > 10
        return {
            "event_type": "network_connection", "source_ip": raw.get("source_ip", "unknown"),
            "dest_ip": raw.get("dest_ip", "unknown"), "port": raw.get("port", 0),
            "protocol": raw.get("protocol", "unknown"), "action": raw.get("action", "unknown"),
            "scan_ports": raw.get("scan_ports", 0), "unique_destinations": raw.get("unique_destinations", 0),
            "beacon_interval_variance": raw.get("beacon_interval_variance"),
            "timestamp": raw.get("timestamp", ""),
            "severity": "high" if is_scan else "info",
            "message": f"Network: {raw.get('source_ip', '?')} -> {raw.get('dest_ip', '?')}"
        }

    def _parse_cloud_log(self, raw: Dict) -> Dict:
        anomalous = raw.get("anomalous_region", False) or raw.get("privileged_action", False)
        return {
            "event_type": "cloud_api_call", "provider": raw.get("provider", "unknown"),
            "region": raw.get("region", "unknown"), "api_call": raw.get("api_call", raw.get("action", "unknown")),
            "user": raw.get("user", "unknown"), "resource": raw.get("resource", "unknown"),
            "source_ip": raw.get("source_ip", "unknown"),
            "privileged_action": raw.get("privileged_action", False),
            "anomalous_region": raw.get("anomalous_region", False),
            "timestamp": raw.get("timestamp", ""),
            "severity": "high" if anomalous else "info",
            "message": f"Cloud API: {raw.get('api_call', '?')}"
        }

    def _parse_k8s_log(self, raw: Dict) -> Dict:
        risky = any(a in raw.get("actions", []) for a in ["clusterrole_binding", "service_account_token", "pod_exec"])
        return {
            "event_type": "k8s_rbac_change", "pod": raw.get("pod", "unknown"),
            "namespace": raw.get("namespace", "unknown"), "container": raw.get("container", "unknown"),
            "actions": raw.get("actions", []), "node": raw.get("node", "unknown"),
            "timestamp": raw.get("timestamp", ""),
            "severity": "critical" if risky else "medium",
            "message": f"K8s: {raw.get('actions', [])} in {raw.get('namespace', '?')}"
        }

    def _parse_endpoint_log(self, raw: Dict) -> Dict:
        return {
            "event_type": "endpoint_event", "hostname": raw.get("hostname", "unknown"),
            "process_name": raw.get("process_name", "unknown"), "pid": raw.get("pid", 0),
            "command_line": raw.get("command_line", ""), "parent_process": raw.get("parent_process", "unknown"),
            "timestamp": raw.get("timestamp", ""), "severity": raw.get("severity", "info"),
            "message": f"Endpoint: {raw.get('process_name', '?')}"
        }

    def _parse_system_log(self, raw: Dict) -> Dict:
        return {
            "event_type": "system_event", "hostname": raw.get("hostname", "unknown"),
            "user": raw.get("user", "unknown"), "process": raw.get("process", "unknown"),
            "severity": raw.get("severity", "info"),
            "message": raw.get("message", "Unknown system event"),
            "timestamp": raw.get("timestamp", "")
        }

    def get_stats(self) -> Dict:
        return {
            "mode": self.error_mode,
            "success_count": self.success_count,
            "error_count": self.error_count,
            "error_rate": round(self.error_count / max(self.success_count + self.error_count, 1), 3)
        }
