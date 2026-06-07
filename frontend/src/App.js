import { useState, useEffect } from "react";
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, PieChart, Pie, Cell } from "recharts";

const COLORS = { CRITICAL: "#e74c3c", HIGH: "#e67e22", MEDIUM: "#f1c40f", LOW: "#2ecc71" };

export default function App() {
  const [alerts, setAlerts] = useState([]);
  const [stats, setStats] = useState({});
  const [mitre, setMitre] = useState([]);

  useEffect(() => {
    const fetch_data = () => {
      fetch("http://127.0.0.1:5000/api/alerts")
        .then(r => r.json()).then(d => setAlerts(d.alerts || []));
      fetch("http://127.0.0.1:5000/api/stats")
        .then(r => r.json()).then(d => setStats(d));
      fetch("http://127.0.0.1:5000/api/mitre")
        .then(r => r.json()).then(d => setMitre(d.techniques || []));
    };
    fetch_data();
    const interval = setInterval(fetch_data, 3000);
    return () => clearInterval(interval);
  }, []);

  const severityData = Object.entries(stats.by_severity || {}).map(
    ([name, value]) => ({ name, value })
  );
  const typeData = Object.entries(stats.by_type || {}).map(
    ([name, value]) => ({ name, value })
  );

  return (
    <div style={{ background: "#0a0e1a", minHeight: "100vh", color: "#e0e6f0", fontFamily: "monospace", padding: "2rem" }}>
      
      <h1 style={{ color: "#00ff88", marginBottom: "0.25rem" }}>
        ⚡ Threat Intelligence Dashboard
      </h1>
      <p style={{ color: "#556", marginBottom: "2rem" }}>Live network monitoring · MITRE ATT&CK mapped</p>

      {/* Stat cards */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: "1rem", marginBottom: "2rem" }}>
        {[
          { label: "Total Alerts", value: stats.total_alerts || 0, color: "#e74c3c" },
          { label: "Packets Captured", value: stats.total_packets || 0, color: "#00ff88" },
          { label: "MITRE Techniques", value: mitre.length, color: "#3498db" },
        ].map(card => (
          <div key={card.label} style={{ background: "#111827", border: `1px solid ${card.color}33`, borderRadius: "8px", padding: "1.25rem" }}>
            <p style={{ color: "#556", fontSize: "12px", marginBottom: "6px" }}>{card.label}</p>
            <p style={{ color: card.color, fontSize: "28px", fontWeight: "bold" }}>{card.value}</p>
          </div>
        ))}
      </div>

      {/* Charts row */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "1rem", marginBottom: "2rem" }}>
        <div style={{ background: "#111827", borderRadius: "8px", padding: "1.25rem" }}>
          <p style={{ color: "#aaa", fontSize: "13px", marginBottom: "1rem" }}>Alerts by type</p>
          <ResponsiveContainer width="100%" height={180}>
            <BarChart data={typeData}>
              <XAxis dataKey="name" stroke="#556" fontSize={11} />
              <YAxis stroke="#556" fontSize={11} />
              <Tooltip contentStyle={{ background: "#1a2035", border: "none", color: "#fff" }} />
              <Bar dataKey="value" fill="#00ff88" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div style={{ background: "#111827", borderRadius: "8px", padding: "1.25rem" }}>
          <p style={{ color: "#aaa", fontSize: "13px", marginBottom: "1rem" }}>Alerts by severity</p>
          <ResponsiveContainer width="100%" height={180}>
            <PieChart>
              <Pie data={severityData} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={70} label={({ name, value }) => `${name}: ${value}`}>
                {severityData.map((entry) => (
                  <Cell key={entry.name} fill={COLORS[entry.name] || "#8884d8"} />
                ))}
              </Pie>
              <Tooltip contentStyle={{ background: "#1a2035", border: "none", color: "#fff" }} />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* MITRE techniques */}
      {mitre.length > 0 && (
        <div style={{ background: "#111827", borderRadius: "8px", padding: "1.25rem", marginBottom: "2rem" }}>
          <p style={{ color: "#aaa", fontSize: "13px", marginBottom: "1rem" }}>MITRE ATT&CK techniques detected</p>
          <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
            {mitre.map(t => (
              <span key={t.id} style={{ background: "#1e3a5f", color: "#3498db", padding: "4px 12px", borderRadius: "20px", fontSize: "12px" }}>
                {t.id} — {t.name} ({t.count})
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Alerts table */}
      <div style={{ background: "#111827", borderRadius: "8px", padding: "1.25rem" }}>
        <p style={{ color: "#aaa", fontSize: "13px", marginBottom: "1rem" }}>Live alerts feed</p>
        {alerts.length === 0 ? (
          <p style={{ color: "#556" }}>No alerts yet — run nmap to trigger detection</p>
        ) : (
          alerts.slice().reverse().map(a => (
            <div key={a.id + a.timestamp} style={{ borderLeft: `3px solid ${COLORS[a.severity] || "#888"}`, padding: "8px 12px", marginBottom: "8px", background: "#0d1526", borderRadius: "0 6px 6px 0" }}>
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "3px" }}>
                <span style={{ color: COLORS[a.severity], fontSize: "12px", fontWeight: "bold" }}>[{a.severity}]</span>
                <span style={{ color: "#445", fontSize: "11px" }}>{a.timestamp.replace("T", " ").slice(0, 19)}</span>
              </div>
              <p style={{ color: "#ccc", fontSize: "13px", margin: "0 0 3px" }}>{a.description}</p>
              <span style={{ color: "#3498db", fontSize: "11px" }}>MITRE {a.mitre_id} · {a.mitre_name}</span>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
