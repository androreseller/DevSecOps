"""
PT Smart Asia Energy - SIEM Blind Spot Simulation
Demonstration Script: Runs through all scenarios in the case study

Usage: python demo.py
"""
import requests
import time
import json
import sys

BASE_URL = "http://localhost:5000"

def print_header(title):
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)

def print_section(title):
    print(f"\n--- {title} ---")

def get(path, desc=""):
    r = requests.get(f"{BASE_URL}{path}", timeout=10)
    if desc:
        print(f"  [{desc}] {r.status_code} OK")
    return r.json() if r.status_code == 200 else None

def post(path, data, desc=""):
    r = requests.post(f"{BASE_URL}{path}", json=data, timeout=10)
    if desc:
        print(f"  [{desc}] {r.status_code} OK")
    return r.json() if r.status_code == 200 else None

def wait(seconds=5):
    print(f"\n  [Waiting {seconds}s for simulation to generate events...]")
    time.sleep(seconds)

def main():
    print_header("PT Smart Asia Energy - SIEM Blind Spot Simulation")
    print("Case 24: SIEM Blind Spot & Failure of Critical Security Detection")
    print("Automated Demonstration")
    print()

    # ===== PHASE 1: Baseline Monitoring =====
    print_header("PHASE 1: Baseline - Normal SIEM Operation")

    # Check metrics
    m = get("/api/metrics")
    print_section("Initial Metrics")
    print(f"  Events Processed: {m['total_events_processed']}")
    print(f"  Events/Second: {m['events_per_second']}")
    print(f"  Alerts Generated: {m['total_alerts_generated']}")
    print(f"  Pipeline Health: {m['pipeline_health_pct']}%")
    print(f"  Detection Rules Active: {m['detection_rules_active']}/{m['detection_rules_total']}")

    # Check sources
    sources = get("/api/sources")
    print_section("Log Source Status")
    healthy = 0
    for sid, s in sources.items():
        status = "OK" if s["status"] == "healthy" or s["status"] == "active" else "DOWN"
        print(f"  {sid}: {s['status']} (health: {s['health_pct']}%) {status}")
        if status == "OK":
            healthy += 1
    print(f"\n  Healthy Sources: {healthy}/{len(sources)}")

    # Check detection rules
    rules = get("/api/rules")
    print_section("Detection Rules")
    for r in rules:
        status = "ACTIVE" if r["enabled"] else "DISABLED"
        print(f"  {r['id']}: {r['name']} [{r['severity'].upper()}] {status}")

    wait(3)

    # Check alerts
    alerts = get("/api/alerts/summary")
    print_section("Alert Summary")
    print(f"  Total: {alerts['counts']['total']}")
    print(f"  By Severity: {json.dumps(alerts['severity_distribution'])}")

    # Check blind spot detection
    bs = get("/api/blind-spot-check")
    print_section("Blind Spot Detection (Monitor the Monitor)")
    print(f"  Blind Spot Detected: {bs['blind_spot_detected']}")
    for c in bs['checks']:
        st = "OK" if c['healthy'] else "FAIL"
        print(f"  {c['type']}: {st}")

    wait(3)

    # ===== PHASE 2: Trigger Blind Spots =====
    print_header("PHASE 2: Triggering SIEM Blind Spots")

    scenarios = [
        ("log_source_failure", ["cloud_gcp", "cloud_aws"], "Log Source Failure"),
        ("parsing_failure", ["onprem_servers"], "Parsing/Normalization Failure"),
        ("resource_exhaustion", [], "Resource Exhaustion"),
        ("detection_rules_disabled", [], "Detection Rules Disabled"),
    ]

    for bs_type, sources_to_fail, description in scenarios:
        print_section(f"Triggering: {description}")
        result = post("/api/blind-spot/trigger", {"type": bs_type, "sources": sources_to_fail})
        if result:
            print(f"  Type: {result['type']}")
            print(f"  Affected Sources: {result['affected_sources']}")

        # Check if blind spot was detected
        wait(3)
        bs = get("/api/blind-spot-check")
        print(f"  Blind Spot Detected: {bs['blind_spot_detected']}")
        if bs['blind_spot_detected']:
            print(f"  Detection Method: {bs['detection_method']}")
            print(f"  Confidence: {(bs['confidence'] * 100):.0f}%")

        # Check source health
        sources = get("/api/sources")
        for sid, s in sources.items():
            if s['health_pct'] < 100:
                print(f"  Source degraded: {sid} (health: {s['health_pct']}%)")

    # ===== PHASE 3: Launch Attack Scenarios =====
    print_header("PHASE 3: Attack Scenario Simulations")

    attacks = ["ATTACK-001", "ATTACK-002", "ATTACK-003", "ATTACK-004", "ATTACK-005"]
    attack_names = {
        "ATTACK-001": "APT: Supply Chain Compromise",
        "ATTACK-002": "Ransomware: Multi-Stage Infection",
        "ATTACK-003": "Cloud: IAM Privilege Escalation",
        "ATTACK-004": "Kubernetes: Namespace Escape",
        "ATTACK-005": "Data Exfiltration: DNS Tunneling"
    }

    for attack_id in attacks:
        print_section(f"Attack: {attack_names[attack_id]}")
        result = post("/api/attack/launch", {"scenario_id": attack_id})
        if result:
            print(f"  Status: {result.get('status', 'active')}")
            print(f"  Kill Chain: {', '.join(result.get('kill_chain_phases', []))}")

        wait(5)

        # Check attacks
        attack_list = get("/api/attacks")
        active = [a for a in attack_list if a['status'] in ['running', 'active']]
        print(f"  Active Attacks: {len(active)}")
        for a in active[-1:]:
            print(f"    {a['attack_id']}: {a['scenario']} | Phase: {a['current_phase']} | Events: {a['events_generated']}")

        # Check alerts generated by attack
        alerts = get("/api/alerts/summary")
        print(f"  Total Alerts: {alerts['counts']['total']}")
        print(f"  Critical: {alerts['severity_distribution'].get('critical', 0)}")
        print(f"  High: {alerts['severity_distribution'].get('high', 0)}")

    # Stop all attacks
    print_section("Stopping All Attacks")
    post("/api/attack/stop-all", {})

    wait(3)

    # ===== PHASE 4: Full Failover & Incident Response =====
    print_header("PHASE 4: Full SIEM Failover & Incident Response")

    print_section("Triggering Full Failover")
    result = post("/api/blind-spot/trigger", {"type": "full_failover", "sources": []})
    print(f"  Blind Spot: {result['type']}")

    wait(5)

    print_section("Running Blind Spot Detection Check")
    bs = get("/api/blind-spot-check")
    print(f"  Blind Spot Detected: {bs['blind_spot_detected']}")
    print(f"  Detection Method: {bs['detection_method']}")
    for c in bs['checks']:
        st = "OK" if c['healthy'] else "FAIL"
        print(f"    {c['type']}: {st}")

    print_section("End-to-End Validation")
    v = get("/api/validation")
    print(f"  Overall Status: {v['overall_status']}")
    for name, check in v['checks'].items():
        print(f"    {name}: {'PASS' if check['pass'] else 'FAIL'}")
        if check.get('failures'):
            for f in check['failures']:
                print(f"      - {f}")

    # ===== PHASE 5: Incident Response =====
    print_header("PHASE 5: 9-Step Incident Response")

    print_section("Starting Incident Response")
    ir_result = post("/api/incident/start", {"blind_spot_type": "full_failover"})
    print(f"  Incident ID: {ir_result.get('incident_id')}")
    print(f"  Status: {ir_result.get('status')}")

    wait(5)

    print_section("Incident Response Progress")
    incidents = get("/api/incidents")
    for inc in incidents:
        print(f"  {inc['incident_id']}: {inc['status']} ({inc['progress_pct']}%)")
        print(f"    Type: {inc['blind_spot_type']}")

    # ===== PHASE 6: Final Metrics =====
    print_header("PHASE 6: Final Simulation Summary")

    m = get("/api/metrics")
    print_section("Final Metrics")
    print(f"  Total Events Processed: {m['total_events_processed']}")
    print(f"  Events/Second: {m['events_per_second']}")
    print(f"  Total Alerts Generated: {m['total_alerts_generated']}")
    print(f"  Pipeline Health: {m['pipeline_health_pct']}%")
    print(f"  Blind Spot Active: {m['blind_spot_active']}")
    print(f"  Detection Rules Active: {m['detection_rules_active']}/{m['detection_rules_total']}")
    print(f"  Uptime: {m['uptime_seconds']:.0f} seconds")

    alerts = get("/api/alerts/summary")
    print_section("Alert Distribution")
    for sev, count in alerts['severity_distribution'].items():
        if count > 0:
            print(f"  {sev.upper()}: {count}")

    print_section("Log Source Health")
    for sid, s in m['log_sources'].items():
        print(f"  {sid}: {s['status']} (health: {s['health_pct']}%)")

    # ===== PHASE 7: Prometheus Export =====
    print_header("PHASE 7: Prometheus Metrics Export")
    r = requests.get(f"{BASE_URL}/api/prometheus", timeout=10)
    lines = r.text.strip().split('\n')
    print(f"  Total metric lines: {len(lines)}")
    print("\n  Sample metrics:")
    for line in lines[:8]:
        print(f"    {line}")
    print("  ...")
    for line in lines[-3:]:
        print(f"    {line}")

    # ===== CONCLUSION =====
    print_header("CONCLUSION")
    print("""
  This simulation demonstrated the complete SIEM blind spot lifecycle:

  1. BASELINE - SIEM operating normally with all 8 log sources healthy
  2. BLIND SPOTS - Multiple failure scenarios triggered and detected
  3. ATTACKS - 5 realistic attack scenarios launched against the SIEM
  4. FAILURES - Full SIEM failover with comprehensive detection
  5. INCIDENT RESPONSE - 9-step automated IR procedure
  6. VALIDATION - End-to-end pipeline verification
  7. PROMETHEUS - Export-compatible metrics for Grafana

  Key Finding: The "Monitor the Monitor" approach successfully detected
  blind spots through synthetic security events and independent health
  monitoring - proving that a SIEM CAN detect its own failures.

  "A SIEM that cannot detect its own failure cannot be trusted to
   detect an attack."

  Together, we build a more secure and resilient PT Smart Asia Energy.
""")

if __name__ == "__main__":
    try:
        main()
    except requests.exceptions.ConnectionError:
        print("ERROR: Cannot connect to SIEM simulation at " + BASE_URL)
        print("Please start the simulation first: python app.py")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nDemonstration interrupted.")
        sys.exit(0)
    except Exception as e:
        print(f"\nERROR: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
