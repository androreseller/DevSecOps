"""
PT Smart Asia Energy - SIEM Blind Spot & Failure of Critical Security Detection
Case 24: Complete Simulation Application

This application demonstrates:
1. SIEM blind spot scenarios and root causes
2. The 9-step incident response procedure
3. "Monitor the Monitor" solution with synthetic security events
4. Prometheus + Grafana-style health monitoring
5. Detection as Code approach
6. End-to-end validation

Architecture:
Log Sources -> Collectors & Pipeline -> Parsing & Normalization -> SIEM Detection -> Alert & SOC
              <- Prometheus + Grafana (SIEM Health Monitoring) <-
"""
import time
import random
import json
import threading
import atexit
from datetime import datetime, timedelta
from flask import Flask, render_template, jsonify, request, Response
from config.settings import (
    LOG_SOURCES, DETECTION_RULES, SYNTHETIC_EVENT_TEMPLATES,
    ATTACK_SCENARIOS, IR_STEPS
)
from engine.siem_engine import SIEMEngine
from engine.detection_rules import DetectionRulesEngine
from engine.parser import LogParser
from engine.pipeline import IngestionPipeline
from simulation.log_sources import generate_log_event
from simulation.attackers import AttackSimulator
from simulation.synthetic_events import SyntheticEventGenerator
from monitoring.prometheus_metrics import PrometheusMetrics
from monitoring.health_monitor import SIEMHealthMonitor
from monitoring.alert_manager import AlertManager
from response.incident_response import IncidentResponse
from response.validation import E2EValidator

app = Flask(__name__)

# Initialize all components
print("[*] Initializing SIEM Simulation...")
siem = SIEMEngine()
siem.start()

attack_sim = AttackSimulator(siem)
synthetic_gen = SyntheticEventGenerator(siem)
prometheus = PrometheusMetrics()
health_monitor = SIEMHealthMonitor(siem)
alert_manager = AlertManager()
ir_automation = IncidentResponse(siem, alert_manager)
e2e_validator = E2EValidator(siem)

# Global state
simulation_running = True
simulation_thread = None
last_simulation_time = 0
stats_refresh_rate = 2  # seconds


def simulation_loop():
    """Main simulation loop that generates events, monitors, and detects"""
    global last_simulation_time

    while simulation_running:
        tick_start = time.time()

        # 1. Generate log events from various sources
        for source_id, source_config in LOG_SOURCES.items():
            if source_config.get("status") != "down":
                # Generate 2-5 events per source per tick
                num_events = random.randint(2, 5)
                for _ in range(num_events):
                    raw_log = generate_log_event(source_id)
                    event = siem.ingest_event(source_id, raw_log)

                    if event:
                        # Add to alert manager
                        for dm in event.detection_matches:
                            if hasattr(dm, 'rule'):
                                alert_manager.add_alert({
                                    "alert_id": f"{dm.rule_id}-{event.event_id}",
                                    "rule_name": dm.rule_name,
                                    "rule_id": dm.rule_id,
                                    "severity": dm.severity,
                                    "tactics": dm.tactics,
                                    "techniques": dm.techniques,
                                    "event_count": 1,
                                    "impact_score": dm.confidence,
                                    "description": dm.rule_name,
                                    "affected_sources": [source_id],
                                    "mitre_attack": True
                                })

        # 2. Generate synthetic monitoring events
        synthetic_events = synthetic_gen.generate_all()

        # 3. Inject attack events occasionally
        if random.random() < 0.02:  # 2% chance per tick
            attack_events = attack_sim.generate_attack_events()
            for ae in attack_events:
                event = siem.ingest_event(ae["source"], ae["event"])
                if event:
                    for dm in event.detection_matches:
                        if hasattr(dm, 'rule'):
                            alert_manager.add_alert({
                                "alert_id": f"{dm.rule_id}-{event.event_id}",
                                "rule_name": dm.rule_name,
                                "rule_id": dm.rule_id,
                                "severity": dm.severity,
                                "tactics": dm.tactics,
                                "techniques": dm.techniques,
                                "event_count": 1,
                                "impact_score": dm.confidence,
                                "description": dm.rule_name,
                                "affected_sources": [ae["source"]],
                                "mitre_attack": True
                            })

        # 4. Run health checks
        if random.random() < 0.1:  # 10% chance
            health_monitor.run_health_check()

        # 5. Randomly trigger blind spots (for demonstration)
        if random.random() < 0.003:  # Very rare - happens naturally
            blind_spot_types = [
                "log_source_failure", "ingestion_pipeline_error",
                "parsing_failure", "detection_rules_disabled",
                "alert_delivery_failure", "time_sync_issue",
                "resource_exhaustion", "full_failover"
            ]
            bs_type = random.choice(blind_spot_types)
            siem.trigger_blind_spot(bs_type)

        # 6. Run blind spot detection
        blind_spot_check = siem.check_blind_spot_detection()
        if blind_spot_check["blind_spot_detected"]:
            # Auto-generate alert for blind spot detection
            alert_manager.add_alert({
                "alert_id": f"BLIND-{uuid4_hex()}",
                "rule_name": "SIEM Blind Spot Detected",
                "rule_id": "BLIND-001",
                "severity": "critical",
                "tactics": ["Defense Evasion"],
                "techniques": ["T1562"],
                "event_count": 1,
                "impact_score": 1.0,
                "description": f"Blind spot detected via {blind_spot_check.get('detection_method', 'unknown')}",
                "affected_sources": [],
                "mitre_attack": True
            })

        # 7. Gradually recover from resource exhaustion
        if siem.resources["cpu_percent"] > 90:
            siem.resources["cpu_percent"] = max(40, siem.resources["cpu_percent"] - 5)
            siem.resources["memory_percent"] = max(30, siem.resources["memory_percent"] - 5)

        last_simulation_time = time.time()
        # Run at ~5 second intervals
        elapsed = time.time() - tick_start
        sleep_time = max(0, 5 - elapsed)
        if sleep_time > 0:
            time.sleep(sleep_time)


def uuid4_hex():
    return _uuid.uuid4().hex[:8]


def start_simulation():
    """Start the simulation loop in a background thread"""
    global simulation_thread, simulation_running
    simulation_running = True
    simulation_thread = threading.Thread(target=simulation_loop, daemon=True)
    simulation_thread.start()
    print("[+] SIEM Simulation running in background thread")


def stop_simulation():
    global simulation_running
    simulation_running = False


# ============== Flask Routes ==============

@app.route("/")
def index():
    """Main dashboard"""
    return render_template("index.html",
        siem_name="PT Smart Asia Energy - Resilient SIEM",
        version="2.0.0",
        start_time=datetime.utcnow().isoformat()
    )


@app.route("/api/metrics")
def api_metrics():
    """Get SIEM metrics"""
    metrics = siem.get_metrics()
    metrics["prometheus_text"] = prometheus.get_prometheus_text(metrics)
    return jsonify(metrics)


@app.route("/api/alerts")
def api_alerts():
    """Get alerts"""
    severity = request.args.get("severity")
    status = request.args.get("status")
    limit = int(request.args.get("limit", 50))
    return jsonify(alert_manager.get_alerts(severity=severity, status=status, limit=limit))


@app.route("/api/alerts/summary")
def api_alert_summary():
    """Get alert summary"""
    return jsonify(alert_manager.get_summary())


@app.route("/api/events")
def api_events():
    """Get recent events"""
    count = int(request.args.get("count", 20))
    return jsonify(siem.get_recent_events(count))


@app.route("/api/rules")
def api_rules():
    """Get detection rules"""
    return jsonify(siem.get_detection_rule_status())


@app.route("/api/health")
def api_health():
    """Get health check result"""
    return jsonify(health_monitor.run_health_check())


@app.route("/api/blind-spot-check")
def api_blind_spot_check():
    """Run blind spot detection check"""
    return jsonify(siem.check_blind_spot_detection())


@app.route("/api/sources")
def api_sources():
    """Get log source status"""
    sources = {}
    for src_id, health in siem.log_source_health.items():
        sources[src_id] = {
            "name": health.get("name", src_id),
            "type": health.get("type", "unknown"),
            "status": health.get("status", "unknown"),
            "health_pct": health.get("health", 0),
            "events_last_minute": health.get("events_last_minute", 0),
            "log_rate": health.get("log_rate", 0)
        }
    return jsonify(sources)


@app.route("/api/attacks")
def api_attacks():
    """Get active attacks"""
    return jsonify(attack_sim.get_active_attacks())


@app.route("/api/synthetic/status")
def api_synthetic_status():
    """Get synthetic monitoring status"""
    return jsonify(synthetic_gen.get_status())


@app.route("/api/incidents")
def api_incidents():
    """Get incidents"""
    return jsonify(ir_automation.get_all_incidents())


@app.route("/api/incidents/<incident_id>/status")
def api_incident_status(incident_id):
    """Get incident status"""
    return jsonify(ir_automation.get_incident_status(incident_id))


@app.route("/api/validation")
def api_validation():
    """Run end-to-end validation"""
    return jsonify(e2e_validator.run_validation())


@app.route("/api/stats")
def api_stats():
    """Get overall statistics"""
    return jsonify({
        "events_processed": siem.events_processed,
        "alerts_generated": siem.alerts_generated,
        "uptime_seconds": round((datetime.utcnow() - siem.start_time).total_seconds(), 1),
        "detection_stats": siem.detection_engine.get_stats(),
        "parser_stats": siem.parser.get_stats(),
        "pipeline_stats": siem.pipeline.get_metrics(),
        "resources": siem.resources,
        "blind_spot_active": siem.blind_spot_detected,
        "active_attacks": len([a for a in attack_sim.get_active_attacks() if a["status"] == "running"])
    })


# ============== Simulation Control Routes ==============

@app.route("/api/sim/start", methods=["POST"])
def sim_start():
    """Start simulation"""
    start_simulation()
    return jsonify({"status": "started"})


@app.route("/api/sim/stop", methods=["POST"])
def sim_stop():
    """Stop simulation"""
    stop_simulation()
    return jsonify({"status": "stopped"})


@app.route("/api/sim/reset", methods=["POST"])
def sim_reset():
    """Reset simulation"""
    stop_simulation()
    # Reset SIEM
    global siem, alert_manager, health_monitor, ir_automation, e2e_validator, synthetic_gen, attack_sim, prometheus
    siem = SIEMEngine()
    siem.start()
    attack_sim = AttackSimulator(siem)
    synthetic_gen = SyntheticEventGenerator(siem)
    prometheus = PrometheusMetrics()
    health_monitor = SIEMHealthMonitor(siem)
    alert_manager = AlertManager()
    ir_automation = IncidentResponse(siem, alert_manager)
    e2e_validator = E2EValidator(siem)
    start_simulation()
    return jsonify({"status": "reset"})


@app.route("/api/blind-spot/trigger", methods=["POST"])
def blind_spot_trigger():
    """Trigger a specific blind spot scenario"""
    data = request.json or {}
    bs_type = data.get("type", "full_failover")
    source_ids = data.get("sources", [])
    result = siem.trigger_blind_spot(bs_type, source_ids)

    # Auto-start incident response
    ir_automation.start_response(result)

    return jsonify(result)


@app.route("/api/attack/launch", methods=["POST"])
def attack_launch():
    """Launch an attack scenario"""
    data = request.json or {}
    scenario_id = data.get("scenario_id")
    result = attack_sim.launch_attack(scenario_id)
    return jsonify(result)


@app.route("/api/attack/stop", methods=["POST"])
def attack_stop():
    """Stop an attack"""
    data = request.json or {}
    result = attack_sim.stop_attack(data.get("attack_id"))
    return jsonify(result)


@app.route("/api/attack/stop-all", methods=["POST"])
def attack_stop_all():
    """Stop all attacks"""
    result = attack_sim.clear_attacks()
    return jsonify(result)


@app.route("/api/sim/generate-attack", methods=["POST"])
def sim_generate_attack():
    """Generate attack events for the current tick"""
    events = attack_sim.generate_attack_events()
    for ae in events:
        siem.ingest_event(ae["source"], ae["event"])
    return jsonify({"events_generated": len(events)})


@app.route("/api/incident/start", methods=["POST"])
def incident_start():
    """Start incident response"""
    data = request.json or {}
    bs_type = data.get("blind_spot_type", data.get("type", "log_source_failure"))
    result = siem.trigger_blind_spot(bs_type, data.get("sources", []))
    ir_result = ir_automation.start_response(result)
    return jsonify({**ir_result, "blind_spot": result})


@app.route("/api/prometheus")
def prometheus_endpoint():
    """Prometheus metrics endpoint"""
    metrics = siem.get_metrics()
    text = prometheus.get_prometheus_text(metrics)
    return Response(text, mimetype="text/plain")


# Cleanup on exit
atexit.register(stop_simulation)

if __name__ == "__main__":
    print("=" * 70)
    print("PT Smart Asia Energy - SIEM Blind Spot Simulation")
    print("Case 24: SIEM Blind Spot & Failure of Critical Security Detection")
    print("=" * 70)
    print(f"[*] Starting simulation on http://localhost:5000")
    print("[+] Components:")
    print("    - SIEM Engine (8 log sources, 12 detection rules)")
    print("    - Attack Simulator (5 attack scenarios)")
    print("    - Synthetic Event Generator (5 event types)")
    print("    - Prometheus Metrics Export")
    print("    - Health Monitor (Monitor the Monitor)")
    print("    - Incident Response (9-step automation)")
    print("    - End-to-End Validation")
    print("=" * 70)

    start_simulation()
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
