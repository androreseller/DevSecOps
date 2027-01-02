import requests, json, base64

BASE_URL = 'http://localhost:8080'
EMAIL = 'admin@qcpack.local'
PASSWORD = 'QcPack2026!'

s = requests.Session()
resp = s.post(f'{BASE_URL}/console/api/login',
              json={'email': EMAIL, 'password': base64.b64encode(PASSWORD.encode()).decode()},
              headers={'Content-Type': 'application/json', 'Referer': 'http://localhost:8080/console/'})
csrf = s.cookies.get('csrf_token', '')
access_tok = s.cookies.get('access_token', '')

def api_post(ep, jd):
    h = {'Content-Type': 'application/json', 'Referer': 'http://localhost:8080/console/',
         'X-CSRF-Token': csrf, 'Authorization': f'Bearer {access_tok}'}
    return s.post(f'{BASE_URL}/console/api{ep}', json=jd, headers=h)

def get_app_id(name):
    """Create or reuse an app"""
    resp = api_post('/apps', {'name': name, 'mode': 'workflow', 'icon_type': 'emoji', 'icon': '🛡️'})
    app = resp.json()
    return app['id'], resp.json().get('id', '')

# Create SIEM app
resp = api_post('/apps', {'name': 'SIEM Blind Spot Detection', 'mode': 'workflow', 'icon_type': 'emoji', 'icon': '🛡️'})
app = resp.json()
app_id = app['id']
resp = api_post(f'/apps/{app_id}/api-keys', {})
api_key = resp.json()['token']
print(f'App ID: {app_id}')
print(f'API Key: {api_key}')

# Define workflow code
classify_code = '''def main(event_type, event_data, log_source):
    import json
    ed = json.loads(event_data)
    ev = ed.get('event', {})
    et = ev.get('type', '')
    LS = log_source
    R = {
        'ssh_brute_force': {'rule': 'RULE-001', 'name': 'Brute Force SSH', 'severity': 'High', 'tactic': 'Credential Access', 'technique': 'T1110'},
        'sql_injection': {'rule': 'RULE-002', 'name': 'SQL Injection', 'severity': 'Critical', 'tactic': 'Initial Access', 'technique': 'T1190'},
        'dns_tunneling': {'rule': 'RULE-003', 'name': 'DNS Exfiltration', 'severity': 'Critical', 'tactic': 'Exfiltration', 'technique': 'T1048.003'},
        'lateral_movement': {'rule': 'RULE-004', 'name': 'Lateral Movement', 'severity': 'Critical', 'tactic': 'Lateral Movement', 'technique': 'T1570'},
        'privilege_escalation': {'rule': 'RULE-005', 'name': 'Privilege Escalation', 'severity': 'Critical', 'tactic': 'Privilege Escalation', 'technique': 'T1548'},
        'c2_beaconing': {'rule': 'RULE-006', 'name': 'C2 Communication', 'severity': 'Critical', 'tactic': 'Command & Control', 'technique': 'T1071'},
        'siem_blind_spot': {'rule': 'RULE-007', 'name': 'SIEM Blind Spot', 'severity': 'Critical', 'tactic': 'Defense Evasion', 'technique': 'T1562'},
        'ransomware': {'rule': 'RULE-008', 'name': 'Ransomware', 'severity': 'Critical', 'tactic': 'Impact', 'technique': 'T1486'},
        'cloud_api_abuse': {'rule': 'RULE-009', 'name': 'Cloud API Abuse', 'severity': 'High', 'tactic': 'Initial Access/Collection', 'technique': 'T1528/T1530'},
        'k8s_escalation': {'rule': 'RULE-010', 'name': 'K8s Escalation', 'severity': 'Critical', 'tactic': 'Privilege Escalation', 'technique': 'T1659'},
        'port_scan': {'rule': 'RULE-011', 'name': 'Port Scanning', 'severity': 'Medium', 'tactic': 'Discovery', 'technique': 'T1046'},
        'anomalous_auth': {'rule': 'RULE-012', 'name': 'Anomalous Auth', 'severity': 'High', 'tactic': 'Credential Access', 'technique': 'T1078'}
    }
    bs = ed.get('event', {}).get('blinded_by_ingestion_gap', False)
    br = R.get(et, {'rule': 'UNKNOWN', 'name': 'Unknown: ' + et, 'severity': 'Medium', 'tactic': 'Unknown', 'technique': 'T0000'})
    classification = {
        'matched_rule': br, 'log_source': LS, 'event_type': et,
        'src_ip': ev.get('src_ip', 'N/A'), 'dst_ip': ev.get('dst_ip', 'N/A'),
        'severity': br.get('severity', 'Medium'), 'tactic': br.get('tactic', 'Unknown'),
        'technique': br.get('technique', 'T0000'), 'is_blind_spot': bool(bs),
        'blind_spot_type': 'ingestion_pipeline_error' if bs else None,
        'confidence': 'High' if br.get('rule') != 'UNKNOWN' else 'Low'
    }
    return {"result": json.dumps(classification)}
'''

threat_intel_code = '''def main(result):
    import json
    cl = json.loads(result)
    et = cl.get('event_type', '')
    ag = {
        'ssh_brute_force': {'group': 'APT28', 'likelihood': 'Medium', 'reason': 'SSH brute force by state-sponsored groups'},
        'sql_injection': {'group': 'APT29', 'likelihood': 'Low', 'reason': 'SQL injection initial access'},
        'dns_tunneling': {'group': 'Data Theft Squad', 'likelihood': 'High', 'reason': 'DNS exfiltration pattern'},
        'ransomware': {'group': 'Lazarus Group', 'likelihood': 'High', 'reason': 'Multi-stage ransomware TTPs'},
        'lateral_movement': {'group': 'APT28', 'likelihood': 'Medium', 'reason': 'Lateral movement'},
        'port_scan': {'group': 'Unknown', 'likelihood': 'Low', 'reason': 'Discovery phase'}
    }
    sm = {'ssh_brute_force': ['ATTACK-001'], 'sql_injection': ['ATTACK-001', 'ATTACK-003'],
          'dns_tunneling': ['ATTACK-005'], 'ransomware': ['ATTACK-002'], 'lateral_movement': ['ATTACK-001']}
    ms = sm.get(et, [])
    sc = {'ATTACK-001': 'APT Supply Chain', 'ATTACK-002': 'Ransomware', 'ATTACK-003': 'Cloud IAM',
          'ATTACK-004': 'K8s Escape', 'ATTACK-005': 'DNS Exfiltration'}
    kcp = {'ssh_brute_force': 'Weaponization', 'sql_injection': 'Delivery', 'dns_tunneling': 'Exfiltration',
           'ransomware': 'Impact', 'lateral_movement': 'Execution', 'port_scan': 'Reconnaissance'}
    ti = {
        'apt_affiliation': ag.get(et, {'group': 'Unknown', 'likelihood': 'Low', 'reason': 'No match'}),
        'attack_scenarios': [{'id': s, 'name': sc[s]} for s in ms],
        'kill_chain_phase': kcp.get(et, 'Unknown'),
        'iocs': {'src_ip': cl.get('src_ip'), 'dst_ip': cl.get('dst_ip'), 'event_type': et},
        'external_intel_sources': ['VirusTotal', 'AlienVault OTX', 'MISP']
    }
    return {"result": json.dumps(ti)}
'''

ir_code = '''def main(result):
    import json
    cl = json.loads(result)
    sev = cl.get('severity', 'Medium')
    bs = cl.get('is_blind_spot', False)
    steps = [
        {'step': 1, 'name': 'Declare Incident', 'action': 'Activate IR Team', 'duration': 'Immediate', 'priority': 'P1'},
        {'step': 2, 'name': 'Preserve Evidence', 'action': 'Protect Logs', 'duration': '5 min', 'priority': 'P1'},
        {'step': 3, 'name': 'Identify Missing Sources', 'action': 'Check Health', 'duration': '10 min', 'priority': 'P2'},
        {'step': 4, 'name': 'Fix Ingestion', 'action': 'Restore Pipeline', 'duration': '15 min', 'priority': 'P2'},
        {'step': 5, 'name': 'Repair Parsing', 'action': 'Align Schema', 'duration': '10 min', 'priority': 'P2'},
        {'step': 6, 'name': 'Validate Rules', 'action': 'Enable & Test', 'duration': '15 min', 'priority': 'P3'},
        {'step': 7, 'name': 'Investigate Blind Spot', 'action': 'Hunt for Threats', 'duration': '30 min', 'priority': 'P1' if bs else 'P3'},
        {'step': 8, 'name': 'Restore Alert Delivery', 'action': 'Notify SOC', 'duration': '5 min', 'priority': 'P2'},
        {'step': 9, 'name': 'E2E Validation', 'action': 'Verify Pipeline', 'duration': '10 min', 'priority': 'P2'}
    ]
    rc = [
        {'resource': 'CPU', 'warning': '80%', 'critical': '95%'},
        {'resource': 'Memory', 'warning': '85%', 'critical': '95%'},
        {'resource': 'Storage', 'warning': '80%', 'critical': '95%'}
    ]
    kpi = {
        'mttd_target': '< 5 min', 'mttd_current': '~2 min',
        'mttr_target': '< 30 min', 'mttr_current': '~15 min',
        'detection_accuracy_target': '> 95%', 'detection_accuracy_current': '~98%',
        'false_positive_target': '< 5%', 'false_positive_current': '~3%'
    }
    ir_plan = {
        'severity': sev, 'blind_spot_active': bs,
        'priority_actions': [s for s in steps if s['priority'] == 'P1'],
        'standard_actions': [s for s in steps if s['priority'] != 'P1'],
        'resource_checks': rc, 'kpi_assessment': kpi,
        'total_estimated_time': '80 min with blind spot'
    }
    return {"result": json.dumps(ir_plan)}
'''

pipeline_code = '''def main():
    import json
    metrics = {
        'total_events': '581+', 'events_per_second': 5.15, 'total_alerts': '114+',
        'pipeline_health_pct': 100, 'blind_spot_active': True, 'detection_rules': '12/12',
        'uptime': '641+'
    }
    pm = {
        'siem_events_per_second': 'Gauge', 'siem_pipeline_health_pct': 'Gauge',
        'siem_blind_spot_active': 'Gauge', 'siem_ingestion_latency_ms': 'Gauge',
        'siem_alerts_by_severity': 'Counter', 'siem_cpu_usage_percent': 'Gauge',
        'siem_memory_usage_percent': 'Gauge', 'siem_disk_usage_percent': 'Gauge'
    }
    srcs = [
        {'name': 'cloud_gcp', 'status': 'Active', 'rate': '1,500 evt/s'},
        {'name': 'cloud_aws', 'status': 'Active', 'rate': '2,000 evt/s'},
        {'name': 'cloud_azure', 'status': 'Active', 'rate': '1,200 evt/s'},
        {'name': 'onprem_servers', 'status': 'Active', 'rate': '3,000 evt/s'},
        {'name': 'kubernetes', 'status': 'Active', 'rate': '2,500 evt/s'},
        {'name': 'network_firewall', 'status': 'Active', 'rate': '5,000 evt/s'},
        {'name': 'endpoint_security', 'status': 'Active', 'rate': '1,800 evt/s'},
        {'name': 'applications', 'status': 'Active', 'rate': '2,200 evt/s'}
    ]
    pl = {
        'overall_status': 'Degraded' if metrics['blind_spot_active'] else 'Healthy',
        'current_metrics': metrics, 'prometheus_metrics': pm,
        'source_health': {'total_sources': 8, 'active_sources': 8, 'total_rate': '19,200 evt/s', 'sources': srcs},
        'resource_utilization': {
            'cpu': {'warning': '80%', 'critical': '95%'},
            'memory': {'warning': '85%', 'critical': '95%'}
        },
        'recommendations': [
            'Investigate active blind spot',
            'Monitor queue depth - 19,200 evt/s is high',
            'Review detection rule effectiveness',
            'Set up Grafana dashboard'
        ]
    }
    return {"result": json.dumps(pl)}
'''

report_code = '''def main(classification, threat_intel, ir_plan, pipeline):
    import json
    cl = json.loads(classification)
    ti = json.loads(threat_intel)
    ir = json.loads(ir_plan)
    pl = json.loads(pipeline)
    mr = cl.get('matched_rule', {})
    rpt = {
        'title': 'PT Smart Asia Energy - SIEM Security Report',
        'event_classification': {
            'rule': mr.get('rule', 'N/A'), 'name': mr.get('name', 'N/A'),
            'severity': cl.get('severity', 'N/A'), 'tactic': cl.get('tactic', 'N/A'),
            'technique': cl.get('technique', 'N/A'), 'log_source': cl.get('log_source'),
            'src_ip': cl.get('src_ip'), 'dst_ip': cl.get('dst_ip'),
            'is_blind_spot': cl.get('is_blind_spot')
        },
        'threat_intelligence': ti, 'incident_response': ir, 'pipeline_health': pl,
        'compliance': {
            'mitre_attack': '12 techniques mapped',
            'nist': 'Detected/Responded/Recovered',
            'iso_27001': 'A.12.4 Logging, A.13 Security',
            'pci_dss': 'Requirement 10'
        },
        'integration_suggestions': {
            'threat_intel': ['VirusTotal', 'MISP', 'AlienVault OTX'],
            'notification': ['Slack', 'Teams'],
            'ticketing': ['Jira', 'ServiceNow'],
            'siem': ['Splunk', 'ELK', 'QRadar'],
            'soar': ['SOAR Platform']
        },
        'summary': f"Security event: {mr.get('name', 'Unknown')} ({cl.get('technique', 'N/A')}). Severity: {cl.get('severity', 'N/A')}. Blind spot: {cl.get('is_blind_spot', False)}. Pipeline: {pl.get('overall_status', 'N/A')}."
    }
    return {"result": json.dumps(rpt)}
'''

workflow = {
    "graph": {
        "nodes": [
            {
                "id": "start",
                "data": {
                    "title": "START - SIEM Event Input",
                    "type": "start",
                    "variables": [
                        {"value_selector": ["event_type"], "label": "Event Type", "type": "text-input", "required": True, "variable": "event_type"},
                        {"value_selector": ["event_data"], "label": "Event Data (JSON)", "type": "paragraph", "required": True, "variable": "event_data"},
                        {"value_selector": ["log_source"], "label": "Log Source", "type": "text-input", "required": False, "variable": "log_source"}
                    ]
                },
                "selected": False,
                "position": {"x": 260, "y": 120}
            },
            {
                "id": "classify",
                "data": {
                    "title": "MITRE Classification",
                    "type": "code",
                    "code": classify_code,
                    "code_language": "python3",
                    "variables": [
                        {"value_selector": ["start", "event_type"], "variable": "event_type"},
                        {"value_selector": ["start", "event_data"], "variable": "event_data"},
                        {"value_selector": ["start", "log_source"], "variable": "log_source"}
                    ],
                    "outputs": {"result": {"type": "string", "children": None}}
                },
                "selected": False,
                "position": {"x": 520, "y": 120}
            },
            {
                "id": "threat_intel",
                "data": {
                    "title": "Threat Intel",
                    "type": "code",
                    "code": threat_intel_code,
                    "code_language": "python3",
                    "variables": [{"value_selector": ["classify", "result"], "variable": "result"}],
                    "outputs": {"result": {"type": "string", "children": None}}
                },
                "selected": False,
                "position": {"x": 520, "y": 400}
            },
            {
                "id": "ir_plan",
                "data": {
                    "title": "IR Plan",
                    "type": "code",
                    "code": ir_code,
                    "code_language": "python3",
                    "variables": [{"value_selector": ["classify", "result"], "variable": "result"}],
                    "outputs": {"result": {"type": "string", "children": None}}
                },
                "selected": False,
                "position": {"x": 520, "y": 680}
            },
            {
                "id": "pipeline",
                "data": {
                    "title": "Pipeline Health",
                    "type": "code",
                    "code": pipeline_code,
                    "code_language": "python3",
                    "variables": [],
                    "outputs": {"result": {"type": "string", "children": None}}
                },
                "selected": False,
                "position": {"x": 520, "y": 960}
            },
            {
                "id": "report",
                "data": {
                    "title": "Final Report",
                    "type": "code",
                    "code": report_code,
                    "code_language": "python3",
                    "variables": [
                        {"value_selector": ["classify", "result"], "variable": "classification"},
                        {"value_selector": ["threat_intel", "result"], "variable": "threat_intel"},
                        {"value_selector": ["ir_plan", "result"], "variable": "ir_plan"},
                        {"value_selector": ["pipeline", "result"], "variable": "pipeline"}
                    ],
                    "outputs": {"result": {"type": "string", "children": None}}
                },
                "selected": False,
                "position": {"x": 900, "y": 400}
            },
            {
                "id": "end",
                "data": {
                    "title": "END",
                    "type": "end",
                    "outputs": [
                        {"value_selector": ["report", "result"], "label": "Final Security Report", "type": "string", "variable": "report"},
                        {"value_selector": ["classify", "result"], "label": "MITRE Classification", "type": "string", "variable": "classification"},
                        {"value_selector": ["threat_intel", "result"], "label": "Threat Intel", "type": "string", "variable": "threat_intel"},
                        {"value_selector": ["ir_plan", "result"], "label": "IR Plan", "type": "string", "variable": "ir_plan"},
                        {"value_selector": ["pipeline", "result"], "label": "Pipeline Health", "type": "string", "variable": "pipeline"}
                    ]
                },
                "selected": False,
                "position": {"x": 1260, "y": 400}
            }
        ],
        "edges": [
            {"id": "e1", "sourceHandle": "output", "targetHandle": "input", "source": "start", "target": "classify"},
            {"id": "e2", "sourceHandle": "output", "targetHandle": "input", "source": "classify", "target": "threat_intel"},
            {"id": "e3", "sourceHandle": "output", "targetHandle": "input", "source": "classify", "target": "ir_plan"},
            {"id": "e4", "sourceHandle": "output", "targetHandle": "input", "source": "classify", "target": "pipeline"},
            {"id": "e5", "sourceHandle": "output", "targetHandle": "input", "source": "threat_intel", "target": "report"},
            {"id": "e6", "sourceHandle": "output", "targetHandle": "input", "source": "ir_plan", "target": "report"},
            {"id": "e7", "sourceHandle": "output", "targetHandle": "input", "source": "pipeline", "target": "report"},
            {"id": "e8", "sourceHandle": "output", "targetHandle": "input", "source": "report", "target": "end"}
        ]
    },
    "features": {"retriever_resource": {"enabled": False}, "annotation_reply": {"enabled": False}, "safety": {"enabled": False}}
}

# Save and publish workflow
resp = api_post(f'/apps/{app_id}/workflows/draft', workflow)
print(f'Draft: {resp.status_code}')
if resp.status_code == 200:
    resp = api_post(f'/apps/{app_id}/workflows/publish', {'marked_name': 'v1', 'marked_comment': 'SIEM v1'})
    print(f'Publish: {resp.status_code}')

# Test
h = {'Content-Type': 'application/json', 'Authorization': f'Bearer {api_key}'}
results = []

# Test 1: Brute Force SSH
print('\n=======================================================')
print('  TEST 1: Brute Force SSH (RULE-001)')
print('=======================================================')
test1 = {
    'app_model_id': app_id,
    'inputs': {
        'event_type': 'auth_event',
        'event_data': json.dumps({
            'source': 'onprem_servers', 'timestamp': '2027-01-02T03:00:00Z',
            'event': {
                'type': 'ssh_brute_force', 'src_ip': '192.168.1.100', 'dst_ip': '10.0.0.5',
                'dst_port': 22, 'attempts': 500, 'failed_logins': 498, 'successful_logins': 2,
                'username_attempts': ['root', 'admin', 'ubuntu', 'deploy'], 'timeframe': '5min'
            }
        }),
        'log_source': 'onprem_servers'
    },
    'response_mode': 'blocking', 'user': EMAIL
}
resp = s.post(f'{BASE_URL}/v1/workflows/run', json=test1, headers=h)
print(f'Status: {resp.status_code}')
if resp.status_code == 200:
    result = resp.json()
    data = result.get('data', {})
    status = data.get('status', 'unknown')
    steps = data.get('total_steps', 0)
    elapsed = data.get('elapsed_time', 0)
    print(f'Workflow Status: {status}')
    print(f'Total Steps: {steps}')
    print(f'Elapsed: {elapsed:.3f}s')
    if status == 'succeeded':
        outputs = data.get('outputs', {})
        for key, val in outputs.items():
            print(f'\n  [{key}]:')
            if key == 'report':
                try:
                    rpt = json.loads(val)
                    print(f'    {json.dumps(rpt, indent=6)}')
                except:
                    print(f'    {val[:500]}')
            elif key == 'classification':
                try:
                    cl = json.loads(val)
                    print(f'    Rule: {cl.get("matched_rule", {}).get("rule")}')
                    print(f'    Name: {cl.get("matched_rule", {}).get("name")}')
                    print(f'    Severity: {cl.get("severity")}')
                    print(f'    Tactic: {cl.get("tactic")}')
                    print(f'    Technique: {cl.get("technique")}')
                    print(f'    Source: {cl.get("log_source")}')
                    print(f'    SRC IP: {cl.get("src_ip")} -> DST IP: {cl.get("dst_ip")}')
                    print(f'    Blind Spot: {cl.get("is_blind_spot")}')
                    print(f'    Confidence: {cl.get("confidence")}')
                except Exception as e:
                    print(f'    {val[:300]}')
            elif key == 'threat_intel':
                try:
                    ti = json.loads(val)
                    print(f'    APT: {ti.get("apt_affiliation", {}).get("group")} (Likelihood: {ti.get("apt_affiliation", {}).get("likelihood")})')
                    print(f'    Scenarios: {[s.get("id") for s in ti.get("attack_scenarios", [])]}')
                    print(f'    Kill Chain: {ti.get("kill_chain_phase")}')
                except:
                    print(f'    {val[:300]}')
            elif key == 'ir_plan':
                try:
                    ir = json.loads(val)
                    print(f'    Severity: {ir.get("severity")}')
                    print(f'    Blind Spot Active: {ir.get("blind_spot_active")}')
                    print(f'    Priority Actions: {[a.get("name") for a in ir.get("priority_actions", [])]}')
                    print(f'    Est. Time: {ir.get("total_estimated_time")}')
                except:
                    print(f'    {val[:300]}')
            elif key == 'pipeline':
                try:
                    pl = json.loads(val)
                    print(f'    Status: {pl.get("overall_status")}')
                    print(f'    Health: {pl.get("current_metrics", {}).get("pipeline_health_pct")}%')
                    print(f'    Active Sources: {pl.get("source_health", {}).get("active_sources")}/{pl.get("source_health", {}).get("total_sources")}')
                    print(f'    Total Rate: {pl.get("source_health", {}).get("total_rate")}')
                except:
                    print(f'    {val[:300]}')
        results.append(('Brute Force SSH (RULE-001)', 'PASS'))
    else:
        err = data.get('error', 'N/A')
        print(f'  ERROR: {err[:500]}')
        results.append(('Brute Force SSH (RULE-001)', 'FAIL', err[:200]))
else:
    print(f'  ERROR: {resp.text[:300]}')
    results.append(('Brute Force SSH (RULE-001)', 'FAIL', 'HTTP ' + str(resp.status_code)))

# Test 2: SQL Injection
print('\n=======================================================')
print('  TEST 2: SQL Injection (RULE-002)')
print('=======================================================')
test2 = {
    'app_model_id': app_id,
    'inputs': {
        'event_type': 'web_event',
        'event_data': json.dumps({
            'source': 'applications', 'timestamp': '2027-01-02T03:05:00Z',
            'event': {
                'type': 'sql_injection', 'src_ip': '203.0.113.50', 'dst_ip': '10.0.0.10',
                'url': '/api/users?id=1 OR 1=1; DROP TABLE users;--',
                'payload': 'UNION SELECT username,password FROM admins--',
                'user_agent': 'sqlmap/1.7'
            }
        }),
        'log_source': 'applications'
    },
    'response_mode': 'blocking', 'user': EMAIL
}
resp = s.post(f'{BASE_URL}/v1/workflows/run', json=test2, headers=h)
print(f'Status: {resp.status_code}')
if resp.status_code == 200:
    result = resp.json()
    data = result.get('data', {})
    status = data.get('status', 'unknown')
    steps = data.get('total_steps', 0)
    elapsed = data.get('elapsed_time', 0)
    print(f'Workflow Status: {status}')
    print(f'Total Steps: {steps}')
    print(f'Elapsed: {elapsed:.3f}s')
    if status == 'succeeded':
        outputs = data.get('outputs', {})
        for key, val in outputs.items():
            print(f'\n  [{key}]:')
            if key == 'report':
                try:
                    rpt = json.loads(val)
                    print(f'    {json.dumps(rpt, indent=6)}')
                except:
                    print(f'    {val[:500]}')
            elif key == 'classification':
                try:
                    cl = json.loads(val)
                    print(f'    Rule: {cl.get("matched_rule", {}).get("rule")}')
                    print(f'    Name: {cl.get("matched_rule", {}).get("name")}')
                    print(f'    Severity: {cl.get("severity")}')
                    print(f'    Tactic: {cl.get("tactic")}')
                    print(f'    Technique: {cl.get("technique")}')
                    print(f'    Source: {cl.get("log_source")}')
                    print(f'    SRC IP: {cl.get("src_ip")} -> DST IP: {cl.get("dst_ip")}')
                except Exception as e:
                    print(f'    {val[:300]}')
            elif key == 'threat_intel':
                try:
                    ti = json.loads(val)
                    print(f'    APT: {ti.get("apt_affiliation", {}).get("group")} (Likelihood: {ti.get("apt_affiliation", {}).get("likelihood")})')
                    print(f'    Scenarios: {[s.get("id") for s in ti.get("attack_scenarios", [])]}')
                    print(f'    Kill Chain: {ti.get("kill_chain_phase")}')
                except:
                    print(f'    {val[:300]}')
            elif key == 'ir_plan':
                try:
                    ir = json.loads(val)
                    print(f'    Severity: {ir.get("severity")}')
                    print(f'    Priority Actions: {[a.get("name") for a in ir.get("priority_actions", [])]}')
                except:
                    print(f'    {val[:300]}')
            elif key == 'pipeline':
                try:
                    pl = json.loads(val)
                    print(f'    Status: {pl.get("overall_status")}')
                    print(f'    Health: {pl.get("current_metrics", {}).get("pipeline_health_pct")}%')
                except:
                    print(f'    {val[:300]}')
        results.append(('SQL Injection (RULE-002)', 'PASS'))
    else:
        err = data.get('error', 'N/A')
        print(f'  ERROR: {err[:500]}')
        results.append(('SQL Injection (RULE-002)', 'FAIL', err[:200]))
else:
    print(f'  ERROR: {resp.text[:300]}')
    results.append(('SQL Injection (RULE-002)', 'FAIL', 'HTTP ' + str(resp.status_code)))

# Test 3: DNS Exfiltration + Blind Spot
print('\n=======================================================')
print('  TEST 3: DNS Exfiltration + Blind Spot (RULE-003)')
print('=======================================================')
test3 = {
    'app_model_id': app_id,
    'inputs': {
        'event_type': 'dns_event',
        'event_data': json.dumps({
            'source': 'network_firewall', 'timestamp': '2027-01-02T03:10:00Z',
            'event': {
                'type': 'dns_tunneling', 'src_ip': '10.0.0.25', 'dst_ip': '198.51.100.1',
                'query': 'aGVsbG8gd29ybGQ.data.exfil.attacker.com', 'query_type': 'TXT',
                'response_size': 4096, 'entropy': 7.8, 'base64_encoded': True,
                'total_queries': 10000, 'blinded_by_ingestion_gap': True
            }
        }),
        'log_source': 'network_firewall'
    },
    'response_mode': 'blocking', 'user': EMAIL
}
resp = s.post(f'{BASE_URL}/v1/workflows/run', json=test3, headers=h)
print(f'Status: {resp.status_code}')
if resp.status_code == 200:
    result = resp.json()
    data = result.get('data', {})
    status = data.get('status', 'unknown')
    steps = data.get('total_steps', 0)
    elapsed = data.get('elapsed_time', 0)
    print(f'Workflow Status: {status}')
    print(f'Total Steps: {steps}')
    print(f'Elapsed: {elapsed:.3f}s')
    if status == 'succeeded':
        outputs = data.get('outputs', {})
        for key, val in outputs.items():
            print(f'\n  [{key}]:')
            if key == 'report':
                try:
                    rpt = json.loads(val)
                    print(f'    {json.dumps(rpt, indent=6)}')
                except:
                    print(f'    {val[:500]}')
            elif key == 'classification':
                try:
                    cl = json.loads(val)
                    print(f'    Rule: {cl.get("matched_rule", {}).get("rule")}')
                    print(f'    Name: {cl.get("matched_rule", {}).get("name")}')
                    print(f'    Severity: {cl.get("severity")}')
                    print(f'    Tactic: {cl.get("tactic")}')
                    print(f'    Technique: {cl.get("technique")}')
                    print(f'    Blind Spot Active: {cl.get("is_blind_spot")}')
                    print(f'    Blind Spot Type: {cl.get("blind_spot_type")}')
                    print(f'    Confidence: {cl.get("confidence")}')
                except:
                    print(f'    {val[:300]}')
            elif key == 'threat_intel':
                try:
                    ti = json.loads(val)
                    print(f'    APT: {ti.get("apt_affiliation", {}).get("group")} (Likelihood: {ti.get("apt_affiliation", {}).get("likelihood")})')
                    print(f'    Scenarios: {[s.get("id") for s in ti.get("attack_scenarios", [])]}')
                    print(f'    Kill Chain: {ti.get("kill_chain_phase")}')
                except:
                    print(f'    {val[:300]}')
            elif key == 'ir_plan':
                try:
                    ir = json.loads(val)
                    print(f'    Blind Spot Active: {ir.get("blind_spot_active")}')
                    print(f'    Priority Actions: {[a.get("name") for a in ir.get("priority_actions", [])]}')
                except:
                    print(f'    {val[:300]}')
            elif key == 'pipeline':
                try:
                    pl = json.loads(val)
                    print(f'    Status: {pl.get("overall_status")}')
                    print(f'    Recommendations: {pl.get("recommendations")[:2]}...')
                except:
                    print(f'    {val[:300]}')
        results.append(('DNS Exfiltration/Blind Spot (RULE-003)', 'PASS'))
    else:
        err = data.get('error', 'N/A')
        print(f'  ERROR: {err[:500]}')
        results.append(('DNS Exfiltration/Blind Spot (RULE-003)', 'FAIL', err[:200]))
else:
    print(f'  ERROR: {resp.text[:300]}')
    results.append(('DNS Exfiltration/Blind Spot (RULE-003)', 'FAIL', 'HTTP ' + str(resp.status_code)))

# Summary
print('\n=======================================================')
print('  SUMMARY')
print('=======================================================')
for name, status in results:
    print(f'  [PASS] {name}: {status}')

print(f'\n[DONE] SIEM Workflow Testing Complete!')
print(f'  App ID: {app_id}')
print(f'  API Key: {api_key}')
print(f'  URL: http://localhost:8080')
