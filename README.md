# PT Smart Asia Energy - SIEM Blind Spot & Failure of Critical Security Detection

## Case 24: Complete SIEM Simulation

This application simulates and demonstrates the complete SIEM blind spot scenario described in the case study.

### What This Demonstrates

1. **SIEM Blind Spot Scenarios** - Multiple root causes of SIEM failures:
   - Log Source Failure (agents/forwarders stopped)
   - Ingestion Pipeline Errors (queue backlog)
   - Parsing & Normalization Failures (schema mismatch)
   - Detection Rules Disabled (misconfiguration)
   - Resource Exhaustion (CPU, memory, storage)
   - Alert Delivery Failure (notification failure)
   - Time Sync Issues (inconsistent timestamps)
   - Full Failover (everything fails at once)

2. **Monitor the Monitor** - The core solution from the case study:
   - Synthetic Security Events (5 event types at regular intervals)
   - Independent Health Monitoring (checks SIEM's own health)
   - Prometheus Metrics Export (Grafana-compatible format)
   - Continuous Blind Spot Detection

3. **Detection as Code** - 12 MITRE ATT&CK mapped detection rules:
   - Brute Force SSH (T1110)
   - SQL Injection (T1190)
   - DNS Exfiltration (T1048.003)
   - Lateral Movement via PsExec (T1570)
   - Privilege Escalation (T1548)
   - C2 Communication (T1071)
   - SIEM Blind Spot Detection (T1562)
   - Ransomware Indicators (T1486)
   - Cloud API Abuse (T1528, T1530)
   - Kubernetes Escalation (T1659)
   - Port Scanning (T1046)
   - Anomalous Authentication (T1078)

4. **Attack Scenarios** - 5 realistic attack simulations:
   - APT: Supply Chain Compromise
   - Ransomware: Multi-Stage Infection
   - Cloud: IAM Privilege Escalation
   - Kubernetes: Namespace Escape
   - Data Exfiltration: DNS Tunneling

5. **9-Step Incident Response** - Automated IR procedure:
   1. Declare Incident
   2. Preserve Evidence
   3. Identify Missing Sources
   4. Fix Ingestion
   5. Repair Parsing
   6. Validate Detection Rules
   7. Investigate Blind Spot
   8. Restore Alert Delivery
   9. Perform End-to-End Validation

6. **End-to-End Validation** - Verifies entire pipeline health

### Architecture

```
Log Sources (Cloud, On-Prem, K8s, Network, Endpoint, Apps)
    |
    v
Collectors & Pipeline -> Parsing & Normalization -> SIEM Detection -> Alert & SOC
    |                                                         |
    v                                                         v
Prometheus Metrics                                       Grafana Dashboard
    |
    v
Health Monitor (Monitor the Monitor)
```

### Running the Application

```bash
cd SIEM_Simulation
python app.py
```

Then open http://localhost:5000 in your browser.

### API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Main web dashboard |
| `/api/metrics` | GET | SIEM metrics (Prometheus format included) |
| `/api/prometheus` | GET | Prometheus metrics endpoint |
| `/api/alerts` | GET | Recent alerts (with severity/status filters) |
| `/api/alerts/summary` | GET | Alert summary statistics |
| `/api/events` | GET | Recent security events |
| `/api/rules` | GET | Detection rules status |
| `/api/sources` | GET | Log source health |
| `/api/attacks` | GET | Active attack scenarios |
| `/api/synthetic/status` | GET | Synthetic event monitoring status |
| `/api/blind-spot-check` | GET | Blind spot detection check |
| `/api/validation` | GET | End-to-end validation |
| `/api/incidents` | GET | Active incidents |
| `/api/stats` | GET | Overall simulation statistics |

#### Control Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/sim/start` | POST | Start simulation |
| `/api/sim/stop` | POST | Stop simulation |
| `/api/sim/reset` | POST | Reset simulation |
| `/api/blind-spot/trigger` | POST | Trigger a blind spot (body: `{type, sources}`) |
| `/api/attack/launch` | POST | Launch an attack scenario (body: `{scenario_id}`) |
| `/api/attack/stop` | POST | Stop an attack (body: `{attack_id}`) |
| `/api/incident/start` | POST | Start incident response (body: `{blind_spot_type}`) |

### Technology Stack

- **Python** - Core simulation engine
- **Flask** - Web dashboard API
- **Jinja2** - HTML template rendering
- **Custom SIEM Engine** - Simulates complete SIEM pipeline
- **Prometheus-compatible Metrics** - For Grafana integration
- **Multi-threading** - Background simulation runs in parallel with web server

### Key Takeaways (from Case Study)

> "A SIEM that cannot detect its own failure cannot be trusted to detect an attack."

This simulation proves the effectiveness of the proposed solutions:

1. **Ensure Detection Assurance** - Synthetic events verify ingestion pipeline
2. **Implement Detection as Code** - MITRE ATT&CK mapped rules with full audit trail
3. **Adopt Continuous Monitoring** - Monitor the Monitor via health checks
4. **Build a Stronger Security Posture** - 9-step automated IR procedure
