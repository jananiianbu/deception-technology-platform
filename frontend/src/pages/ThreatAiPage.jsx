import React, { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { BrainCircuit, RefreshCw, Sparkles } from "lucide-react";
import { apiRequest } from "../api/client";
import { SeverityBadge } from "../components/SeverityBadge";

export function ThreatAiPage() {
  const [data, setData] = useState({ analyses: [], model_metrics: null });
  const [form, setForm] = useState({
    source_module: "M01 Cloud Honeypot",
    source_ip: "185.220.101.45",
    event_summary: "SSH brute force followed by honeytoken credential check",
    failed_logins: 35,
    unique_ports_scanned: 14,
    payload_suspicious_score: 0.88,
    honeytoken_triggered: 1,
    honeyfile_accessed: 0,
    lateral_hops: 2,
    requests_per_min: 95,
    sql_injection_markers: 0,
  });
  const [prediction, setPrediction] = useState(null);
  const [msg, setMsg] = useState("");

  const load = async () => {
    setData(await apiRequest("/api/ml/analyses"));
  };

  useEffect(() => {
    load();
  }, []);

  const analyze = async (e) => {
    e.preventDefault();
    const res = await apiRequest("/api/ml/analyze", {
      method: "POST",
      body: JSON.stringify({
        ...form,
        failed_logins: Number(form.failed_logins),
        unique_ports_scanned: Number(form.unique_ports_scanned),
        payload_suspicious_score: Number(form.payload_suspicious_score),
        honeytoken_triggered: Number(form.honeytoken_triggered),
        honeyfile_accessed: Number(form.honeyfile_accessed),
        lateral_hops: Number(form.lateral_hops),
        requests_per_min: Number(form.requests_per_min),
        sql_injection_markers: Number(form.sql_injection_markers),
      }),
    });
    setPrediction(res.prediction);
    setMsg(`ML Classifier: ${res.prediction.predicted_category} | Risk ${res.prediction.risk_score}/100`);
    load();
  };

  const retrain = async () => {
    const res = await apiRequest("/api/ml/retrain", { method: "POST" });
    setMsg(`Model retrained on ${res.model_metrics.training_samples} samples (Accuracy: ${(res.model_metrics.accuracy * 100).toFixed(1)}%).`);
    load();
  };

  const featData = data.model_metrics?.feature_importances
    ? Object.entries(data.model_metrics.feature_importances).map(([k, v]) => ({ feature: k, importance: Number((v * 100).toFixed(1)) }))
    : [];

  return (
    <div className="grid" style={{ gap: 18 }}>
      {msg && <div className="card" style={{ borderColor: "var(--accent-teal)", color: "#5eead4" }}>{msg}</div>}

      <div className="grid grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title"><BrainCircuit size={16} color="#14b8a6" /> AI/ML Threat Classifier & Risk Scorer</h3>
            <button className="btn btn-sm" onClick={retrain}><RefreshCw size={13} /> Retrain Scikit-learn Model</button>
          </div>
          <form onSubmit={analyze}>
            <div className="form-row">
              <input className="input" placeholder="Source IP" value={form.source_ip} onChange={(e) => setForm({ ...form, source_ip: e.target.value })} />
              <input className="input" style={{ gridColumn: "span 2" }} placeholder="Event Summary" value={form.event_summary} onChange={(e) => setForm({ ...form, event_summary: e.target.value })} />
            </div>
            <div className="form-row">
              <div><label className="muted">Failed Logins</label><input className="input" type="number" value={form.failed_logins} onChange={(e) => setForm({ ...form, failed_logins: e.target.value })} /></div>
              <div><label className="muted">Ports Scanned</label><input className="input" type="number" value={form.unique_ports_scanned} onChange={(e) => setForm({ ...form, unique_ports_scanned: e.target.value })} /></div>
              <div><label className="muted">Honeytoken (0/1)</label><input className="input" type="number" min="0" max="1" value={form.honeytoken_triggered} onChange={(e) => setForm({ ...form, honeytoken_triggered: e.target.value })} /></div>
              <div><label className="muted">Lateral Hops</label><input className="input" type="number" value={form.lateral_hops} onChange={(e) => setForm({ ...form, lateral_hops: e.target.value })} /></div>
              <div><label className="muted">SQLi Markers</label><input className="input" type="number" value={form.sql_injection_markers} onChange={(e) => setForm({ ...form, sql_injection_markers: e.target.value })} /></div>
              <div><label className="muted">Payload Score (0-1)</label><input className="input" type="number" step="0.05" min="0" max="1" value={form.payload_suspicious_score} onChange={(e) => setForm({ ...form, payload_suspicious_score: e.target.value })} /></div>
            </div>
            <button className="btn btn-primary" type="submit"><Sparkles size={14} /> Run ML Threat Analysis</button>
          </form>

          {prediction && (
            <div style={{ marginTop: 12, padding: 12, borderRadius: 8, background: "var(--bg-root)", border: "1px solid var(--border-accent)" }}>
              <div>Category: <strong>{prediction.predicted_category}</strong> ({(prediction.confidence * 100).toFixed(1)}% conf)</div>
              <div className="muted" style={{ marginTop: 4 }}>
                Risk Score: <strong className="mono">{prediction.risk_score}/100</strong> • Anomaly: <span className="mono">{prediction.anomaly_score}</span> • MITRE: <span className="mono">{prediction.mitre_technique}</span>
              </div>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Scikit-learn Model Telemetry & Feature Importance</h3>
          </div>
          {data.model_metrics && (
            <div className="muted" style={{ marginBottom: 10 }}>
              Engine: <strong>{data.model_metrics.model_type}</strong> • Samples: <span className="mono">{data.model_metrics.training_samples}</span> • Accuracy: <span className="mono">{(data.model_metrics.accuracy * 100).toFixed(1)}%</span> • F1: <span className="mono">{data.model_metrics.f1_weighted}</span>
            </div>
          )}
          <div style={{ width: "100%", height: 220 }}>
            <ResponsiveContainer>
              <BarChart data={featData} layout="vertical" margin={{ left: 30 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" />
                <XAxis type="number" stroke="#64748b" fontSize={11} />
                <YAxis type="category" dataKey="feature" stroke="#94a3b8" fontSize={11} width={145} />
                <Tooltip contentStyle={{ background: "#0f172a", border: "1px solid #334155", borderRadius: 8 }} />
                <Bar dataKey="importance" fill="#06b6d4" radius={[0, 6, 6, 0]} name="Importance (%)" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header"><h3 className="card-title">Attacker Behavior Analysis & MITRE ATT&CK Mapping</h3></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Severity</th><th>Predicted Attack Pattern</th><th>Source IP</th><th>Risk</th><th>Confidence</th><th>MITRE Technique</th><th>Kill Chain</th></tr></thead>
            <tbody>
              {data.analyses.map((a) => (
                <tr key={a.id}>
                  <td><SeverityBadge severity={a.severity} /></td>
                  <td style={{ color: "#f8fafc", fontWeight: 600 }}>{a.predicted_category}</td>
                  <td className="mono">{a.source_ip}</td>
                  <td className="mono">{a.risk_score}</td>
                  <td className="mono">{(a.confidence * 100).toFixed(1)}%</td>
                  <td className="mono">{a.mitre_technique}</td>
                  <td>{a.kill_chain_stage}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
