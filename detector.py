from scapy.all import sniff, IP, TCP, UDP, DNS
from sklearn.ensemble import IsolationForest
import pandas as pd, json, time, os
from collections import defaultdict
from datetime import datetime

class ThreatDetector:
    def __init__(self):
        self.syn_counts  = defaultdict(int)
        self.port_counts = defaultdict(set)
        self.alerts      = []
        self.features    = []
        self.mitre_map   = {
            "port_scan":  ("T1046",     "Network Service Discovery"),
            "syn_flood":  ("T1498",     "Network DoS"),
            "dns_tunnel": ("T1071.004", "DNS Application Protocol"),
            "suspicious": ("T1059",     "Command & Scripting"),
        }
        self.load_alerts()

    def load_alerts(self):
        if os.path.exists("alerts_log.json"):
            with open("alerts_log.json") as f:
                self.alerts = json.load(f)
            print(f"[*] Loaded {len(self.alerts)} saved alerts")

    def save_alerts(self):
        with open("alerts_log.json", "w") as f:
            json.dump(self.alerts, f, indent=2)

    def analyze_packet(self, pkt):
        if not pkt.haslayer(IP): return
        src = pkt[IP].src
        ts  = datetime.now().isoformat()
        feat = {
            "timestamp": ts, "src": src,
            "dst": pkt[IP].dst, "proto": pkt[IP].proto,
            "size": len(pkt), "alert": None
        }

        if pkt.haslayer(TCP):
            dport = pkt[TCP].dport
            self.port_counts[src].add(dport)
            if len(self.port_counts[src]) > 1:
                feat["alert"] = self.make_alert("port_scan", src, ts)

            if pkt[TCP].flags == 0x02:
                self.syn_counts[src] += 1
                if self.syn_counts[src] > 2:
                    feat["alert"] = self.make_alert("syn_flood", src, ts)

        if pkt.haslayer(DNS) and pkt[DNS].qr == 0:
            qname = str(pkt[DNS].qd.qname)
            if len(qname) > 60:
                feat["alert"] = self.make_alert("dns_tunnel", src, ts)

        self.features.append(feat)
        if feat["alert"]:
            self.alerts.append(feat["alert"])
            self.save_alerts()

        if len(self.features) % 100 == 0:
            self.run_ml()

    def make_alert(self, atype, src, ts):
        tid, tname = self.mitre_map[atype]
        return {
            "id": f"ALT-{int(time.time()*1000)}-{src.replace('.', '')}",
            "type": atype, "src": src,
            "timestamp": ts, "severity": self.severity(atype),
            "mitre_id": tid, "mitre_name": tname,
            "description": f"{atype.replace('_',' ').title()} detected from {src}"
        }

    def severity(self, atype):
        return {"syn_flood": "CRITICAL", "port_scan": "HIGH",
                "dns_tunnel": "MEDIUM",  "suspicious": "LOW"}.get(atype, "INFO")

    def run_ml(self):
        if len(self.features) < 50: return
        df  = pd.DataFrame(self.features[-200:])
        X   = df[["proto", "size"]].fillna(0)
        iso = IsolationForest(contamination=0.05, random_state=42)
        preds = iso.fit_predict(X)
        for i, pred in enumerate(preds):
            if pred == -1 and not self.features[-200+i]["alert"]:
                self.alerts.append(self.make_alert(
                    "suspicious",
                    self.features[-200+i]["src"],
                    self.features[-200+i]["timestamp"]))
        self.save_alerts()

    def start_sniffing(self, iface="eth0"):
        print(f"[*] Sniffing on {iface}...")
        sniff(iface=iface, prn=self.analyze_packet,
              store=False, count=0)

detector = ThreatDetector()
