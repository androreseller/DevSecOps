"""
PT Smart Asia Energy - SIEM Blind Spot Simulation Configuration
Case 24: SIEM Blind Spot & Failure of Critical Security Detection
"""
import os
from datetime import datetime, timedelta

# Server Configuration
HOST = "0.0.0.0"
PORT = 5000
DEBUG = False

# SIEM Engine Configuration
SIEM_NAME = "PT Smart Asia Energy - Resilient SIEM"
VERSION = "2.0.0"

# Log Source Configuration
LOG_SOURCES = {
    "cloud_gcp": {
        "name": "GCP Cloud Logs",
        "type": "cloud",
        "provider": "GCP",
        "endpoint": "gcp-siem-collector.internal",
        "status": "active",
        "log_rate": 1500,  # logs per second
        "health": 100
    },
    "cloud_aws": {
        "name": "AWS CloudTrail & VPC Flow",
        "type": "cloud",
        "provider": "AWS",
        "endpoint": "aws-siem-collector.internal",
        "status": "active",
        "log_rate": 2000,
        "health": 100
    },
    "cloud_azure": {
        "name": "Azure Sentinel Logs",
        "type": "cloud",
        "provider": "Azure",
        "endpoint": "azure-siem-collector.internal",
        "status": "active",
        "log_rate": 1200,
        "health": 100
    },
    "onprem_servers": {
        "name": "On-Premise Systems (Active Directory, DNS, DHCP)",
        "type": "on-prem",
        "endpoint": "onprem-collector.internal",
        "status": "active",
        "log_rate": 3000,
        "health": 100
    },
    "kubernetes": {
        "name": "Kubernetes Cluster (EKS/GKE/AKS)",
        "type": "kubernetes",
        "endpoint": "k8s-siem-collector.internal",
        "status": "active",
        "log_rate": 2500,
        "health": 100
    },
    "network_firewall": {
        "name": "Network Firewalls & IDS/IPS",
        "type": "network",
        "endpoint": "network-collector.internal",
        "status": "active",
        "log_rate": 5000,
        "health": 100
    },
    "endpoint_security": {
        "name": "Endpoint Security (EDR/XDR)",
        "type": "endpoint",
        "endpoint": "edr-collector.internal",
        "status": "active",
        "log_rate": 1800,
        "health": 100
    },
    "applications": {
        "name": "Application Logs (Web, API, DB)",
        "type": "application",
        "endpoint": "app-collector.internal",
        "status": "active",
        "log_rate": 2200,
        "health": 100
    }
}

# Detection Rules (Detection as Code)
DETECTION_RULES = [
    {
        "id": "RULE-001",
        "name": "Brute Force SSH Login",
        "description": "Detects multiple failed SSH login attempts from same source",
        "severity": "high",
        "tactics": ["Credential Access"],
        "techniques": ["T1110"],
        "enabled": True,
        "conditions": {
            "event_type": "auth_failure",
            "protocol": "ssh",
            "threshold": 10,
            "window_seconds": 300
        },
        "mitre_attack": True
    },
    {
        "id": "RULE-002",
        "name": "SQL Injection Attempt",
        "description": "Detects SQL injection patterns in web application logs",
        "severity": "critical",
        "tactics": ["Initial Access"],
        "techniques": ["T1190"],
        "enabled": True,
        "conditions": {
            "event_type": "web_request",
            "patterns": ["' OR 1=1", "UNION SELECT", "; DROP TABLE", "1;EXEC"],
            "threshold": 1,
            "window_seconds": 60
        },
        "mitre_attack": True
    },
    {
        "id": "RULE-003",
        "name": "Data Exfiltration via DNS",
        "description": "Detects large DNS queries that may indicate data exfiltration",
        "severity": "critical",
        "tactics": ["Exfiltration"],
        "techniques": ["T1048.003"],
        "enabled": True,
        "conditions": {
            "event_type": "dns_query",
            "query_length": 100,
            "query_count": 50,
            "window_seconds": 600
        },
        "mitre_attack": True
    },
    {
        "id": "RULE-004",
        "name": "Lateral Movement via PsExec",
        "description": "Detects PsExec/WinRM lateral movement patterns",
        "severity": "critical",
        "tactics": ["Lateral Movement"],
        "techniques": ["T1570"],
        "enabled": True,
        "conditions": {
            "event_type": "process_creation",
            "process_names": ["psexec.exe", "winrm", "wsmprovhost.exe"],
            "threshold": 1,
            "window_seconds": 300
        },
        "mitre_attack": True
    },
    {
        "id": "RULE-005",
        "name": "Privilege Escalation Attempt",
        "description": "Detects UAC bypass, token manipulation, and service exploitation",
        "severity": "critical",
        "tactics": ["Privilege Escalation"],
        "techniques": ["T1548"],
        "enabled": True,
        "conditions": {
            "event_type": "privilege_change",
            "processes": ["cmd.exe", "powershell.exe", "schtasks.exe"],
            "actions": ["token_manipulation", "uac_bypass", "service_exploit"],
            "threshold": 1,
            "window_seconds": 600
        },
        "mitre_attack": True
    },
    {
        "id": "RULE-006",
        "name": "Malware Communication (C2)",
        "description": "Detects beaconing behavior to known C2 domains/IPs",
        "severity": "critical",
        "tactics": ["Command and Control"],
        "techniques": ["T1071"],
        "enabled": True,
        "conditions": {
            "event_type": "network_connection",
            "beacon_interval_variance": 0.2,
            "known_c2_indicators": True,
            "threshold": 3,
            "window_seconds": 3600
        },
        "mitre_attack": True
    },
    {
        "id": "RULE-007",
        "name": "SIEM Blind Spot Detection",
        "description": "Detects when log sources stop feeding to SIEM (monitor the monitor)",
        "severity": "critical",
        "tactics": ["Defense Evasion"],
        "techniques": ["T1562"],
        "enabled": True,
        "conditions": {
            "event_type": "log_source_health",
            "health_threshold": 50,
            "check_interval": 60
        },
        "mitre_attack": True
    },
    {
        "id": "RULE-008",
        "name": "Ransomware Indicators",
        "description": "Detects mass file encryption and ransom note creation patterns",
        "severity": "critical",
        "tactics": ["Impact"],
        "techniques": ["T1486"],
        "enabled": True,
        "conditions": {
            "event_type": "file_operation",
            "patterns": ["mass_file_rename", "ransom_note", "shadow_copy_delete"],
            "threshold": 100,
            "window_seconds": 60
        },
        "mitre_attack": True
    },
    {
        "id": "RULE-009",
        "name": "Unauthorized Cloud API Access",
        "description": "Detects anomalous cloud API calls from unusual IPs/regions",
        "severity": "high",
        "tactics": ["Initial Access", "Collection"],
        "techniques": ["T1528", "T1530"],
        "enabled": True,
        "conditions": {
            "event_type": "cloud_api_call",
            "anomalous_region": True,
            "privileged_action": True,
            "threshold": 5,
            "window_seconds": 300
        },
        "mitre_attack": True
    },
    {
        "id": "RULE-010",
        "name": "Kubernetes Namespace Escalation",
        "description": "Detects RBAC bypass and namespace escape attempts",
        "severity": "critical",
        "tactics": ["Privilege Escalation", "Lateral Movement"],
        "techniques": ["T1659"],
        "enabled": True,
        "conditions": {
            "event_type": "k8s_rbac_change",
            "actions": ["clusterrole_binding", "service_account_token", "pod_exec"],
            "threshold": 1,
            "window_seconds": 300
        },
        "mitre_attack": True
    },
    {
        "id": "RULE-011",
        "name": "Network Reconnaissance (Port Scan)",
        "description": "Detects port scanning and network enumeration activity",
        "severity": "medium",
        "tactics": ["Discovery"],
        "techniques": ["T1046"],
        "enabled": True,
        "conditions": {
            "event_type": "network_connection",
            "scan_ports": 100,
            "window_seconds": 60,
            "unique_destinations": 20
        },
        "mitre_attack": True
    },
    {
        "id": "RULE-012",
        "name": "Anomalous Authentication Patterns",
        "description": "Detects impossible travel, off-hours access, and compromised accounts",
        "severity": "high",
        "tactics": ["Credential Access", "Initial Access"],
        "techniques": ["T1078"],
        "enabled": True,
        "conditions": {
            "event_type": "authentication",
            "indicators": ["impossible_travel", "off_hours", "geographic_anomaly"],
            "threshold": 1,
            "window_seconds": 3600
        },
        "mitre_attack": True
    }
]

# Synthetic Security Event Templates (for testing blind spot detection)
SYNTHETIC_EVENT_TEMPLATES = [
    {"type": "heartbeat", "name": "SIEM Heartbeat Check", "interval_seconds": 30, "description": "Monitors SIEM pipeline health"},
    {"type": "synthetic_auth", "name": "Synthetic Authentication Event", "interval_seconds": 60, "description": "Fake login event to verify auth log ingestion"},
    {"type": "synthetic_dns", "name": "Synthetic DNS Query", "interval_seconds": 120, "description": "Fake DNS query to verify DNS monitoring"},
    {"type": "synthetic_network", "name": "Synthetic Network Connection", "interval_seconds": 90, "description": "Fake network connection for connectivity verification"},
    {"type": "synthetic_process", "name": "Synthetic Process Event", "interval_seconds": 180, "description": "Fake process creation event for endpoint monitoring"},
]

# Incident Response Steps (9-step process from the case study)
IR_STEPS = [
    {"step": 1, "name": "Declare Incident", "action": "Activate IR Team", "duration": "immediate"},
    {"step": 2, "name": "Preserve Evidence", "action": "Protect Logs", "duration": "5_minutes"},
    {"step": 3, "name": "Identify Missing Sources", "action": "Check Health", "duration": "10_minutes"},
    {"step": 4, "name": "Fix Ingestion", "action": "Restore Pipeline", "duration": "15_minutes"},
    {"step": 5, "name": "Repair Parsing", "action": "Align Schema", "duration": "10_minutes"},
    {"step": 6, "name": "Validate Detection Rules", "action": "Enable & Test", "duration": "15_minutes"},
    {"step": 7, "name": "Investigate Blind Spot", "action": "Hunt for Threats", "duration": "30_minutes"},
    {"step": 8, "name": "Restore Alert Delivery", "action": "Notify SOC", "duration": "5_minutes"},
    {"step": 9, "name": "Perform End-to-End Validation", "action": "Verify Full Pipeline", "duration": "10_minutes"}
]

# Attack Scenarios (realistic attack simulations)
ATTACK_SCENARIOS = [
    {
        "id": "ATTACK-001",
        "name": "APT: Supply Chain Compromise",
        "description": "Sophisticated APT group compromises software update mechanism, distributes malware via legitimate update channel",
        "kill_chain": ["Reconnaissance", "Weaponization", "Delivery", "Exploitation", "Installation", "C2", "Actions on Objectives"],
        "duration_minutes": 240,
        "mitre_groups": ["APT28", "APT29"],
        "target_systems": ["cloud_aws", "onprem_servers", "kubernetes"],
        "detection_challenges": ["Legitimate update channel", "Signed malware", "Low and slow"],
        "severity": "critical"
    },
    {
        "id": "ATTACK-002",
        "name": "Ransomware: Multi-Stage Infection",
        "description": "Phishing email -> credential theft -> lateral movement -> encryption",
        "kill_chain": ["Delivery", "Exploitation", "Installation", "C2", "Lateral Movement", "Actions on Objectives"],
        "duration_minutes": 180,
        "mitre_groups": ["Lazarus Group"],
        "target_systems": ["onprem_servers", "endpoint_security", "network_firewall"],
        "detection_challenges": ["Credential abuse", "Living off the land", "Fast encryption"],
        "severity": "critical"
    },
    {
        "id": "ATTACK-003",
        "name": "Cloud: IAM Privilege Escalation",
        "description": "Attacker exploits misconfigured IAM roles to gain admin access, creates backdoor",
        "kill_chain": ["Reconnaissance", "Weaponization", "Exploitation", "Installation", "Actions on Objectives"],
        "duration_minutes": 60,
        "mitre_groups": ["Cloud APT"],
        "target_systems": ["cloud_aws", "cloud_azure", "cloud_gcp"],
        "detection_challenges": ["Legitimate admin actions", "API abuse", "Cloud-native"],
        "severity": "critical"
    },
    {
        "id": "ATTACK-004",
        "name": "Kubernetes: Namespace Escape",
        "description": "Attacker breaks out of Kubernetes container, gains host-level access",
        "kill_chain": ["Delivery", "Exploitation", "Installation", "Privilege Escalation", "Actions on Objectives"],
        "duration_minutes": 45,
        "mitre_groups": ["K8s Exploit Team"],
        "target_systems": ["kubernetes"],
        "detection_challenges": ["Container escape", "Novel CVE", "Short attack window"],
        "severity": "critical"
    },
    {
        "id": "ATTACK-005",
        "name": "Data Exfiltration: DNS Tunneling",
        "description": "Attacker uses DNS queries to exfiltrate sensitive data from internal network",
        "kill_chain": ["Collection", "Exfiltration"],
        "duration_minutes": 600,
        "mitre_groups": ["Data Theft Squad"],
        "target_systems": ["network_firewall", "cloud_aws"],
        "detection_challenges": ["DNS looks legitimate", "Slow exfiltration", "Encrypted"],
        "severity": "critical"
    }
]

# Resource exhaustion simulation parameters
RESOURCE_PARAMS = {
    "cpu_warning_threshold": 80,
    "cpu_critical_threshold": 95,
    "memory_warning_threshold": 85,
    "memory_critical_threshold": 95,
    "storage_warning_threshold": 80,
    "storage_critical_threshold": 95,
    "pipeline_latency_warning_ms": 1000,
    "pipeline_latency_critical_ms": 5000,
    "queue_depth_warning": 10000,
    "queue_depth_critical": 50000
}
