from flask import Flask, jsonify
from flask_cors import CORS
from detector import detector
import threading

app = Flask(__name__)
CORS(app)

@app.route("/")
def home():
    return jsonify({
        "status": "running",
        "endpoints": ["/api/stats", "/api/alerts", "/api/mitre"]
    })

@app.route("/api/alerts")
def get_alerts():
    return jsonify({"alerts": detector.alerts[-50:]})

@app.route("/api/stats")
def get_stats():
    from collections import Counter
    types = Counter(a["type"] for a in detector.alerts)
    sevs  = Counter(a["severity"] for a in detector.alerts)
    return jsonify({
        "total_alerts": len(detector.alerts),
        "total_packets": len(detector.features),
        "by_type": dict(types),
        "by_severity": dict(sevs)
    })

@app.route("/api/mitre")
def get_mitre():
    seen = {}
    for a in detector.alerts:
        seen[a["mitre_id"]] = {
            "id": a["mitre_id"], "name": a["mitre_name"], "count": 0}
    for a in detector.alerts:
        seen[a["mitre_id"]]["count"] += 1
    return jsonify({"techniques": list(seen.values())})

@app.route("/api/test")
def test_alert():
    import time
    detector.alerts.append({
        "id": f"ALT-TEST-{int(time.time())}",
        "type": "port_scan",
        "src": "192.168.1.100",
        "timestamp": "2026-06-07T03:00:00",
        "severity": "HIGH",
        "mitre_id": "T1046",
        "mitre_name": "Network Service Discovery",
        "description": "Port Scan detected from 192.168.1.100"
    })
    return jsonify({"status": "test alert added"})
if __name__ == "__main__":
    t = threading.Thread(
        target=detector.start_sniffing, args=("eth0",), daemon=True)
    t.start()
    app.run(debug=True, port=5000)
