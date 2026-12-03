import React, { useEffect, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Activity, AlertOctagon, Cpu, KeyRound, RefreshCw, ShieldAlert } from "lucide-react";
import { apiRequest } from "../api/client";
import { StatCard } from "../components/StatCard";
import { SeverityBadge } from "../components/SeverityBadge";
import { StatusBadge } from "../components/StatusBadge";

const SEV_COLORS = {
  Critical: "#ef4444",
  High: "#f97316",
  Medium: "#eab308",
  Low: "#22c55e",
};

export function DashboardPage({ liveTick }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    try {
      const res = await apiRequest("/api/overview");
      setData(res);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, [liveTick]);

  if (loading || !data) {
    return <div className="card">Loading Centralized Security Dashboard...</div>;
  }

  const { kpis, timeline, severity_distribution, attacks_by_module, active_decoys, recent_events, live_listeners } = data;

  return (
    <div className="grid" style={{ gap: 18 }}>
      <div className="grid grid-4">
        <StatCard
          label="Total Security Alerts"
          value={kpis.total_alerts}
          sub={`${kpis.open_incidents} active open/investigating`}
          icon={ShieldAlert}
          accent="#ef4444"
        />
        <StatCard
          label="Critical Threats"
          value={kpis.critical_alerts}
          sub={`Avg Risk Score: ${kpis.avg_risk_score}/100`}
          icon={AlertOctagon}
          accent="#f97316"
        />
        <StatCard
          label="Active Honeypots"
          value={kpis.active_honeypots}
          sub={`SSH:${live_listeners.ssh_listener.port} & HTTP:${live_listeners.http_listener.port} live`}
          icon={Activity}
          accent="#14b8a6"
        />
        <StatCard
          label="Compromised Tokens"
          value={kpis.triggered_tokens}
          sub={`${kpis.total_events} total telemetry events`}
          icon={KeyRound}
          accent="#06b6d4"
        />
      </div>

      <div className="grid grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Real-Time Threat Timeline (Alerts vs Honeypot & Network Hits)</h3>
            <button className="btn btn-sm" onClick={load}>
              <RefreshCw size={13} /> Refresh
            </button>
          </div>
          <div style={{ width: "100%", height: 260 }}>
            <ResponsiveContainer>
              <AreaChart data={timeline}>
                <defs>
                  <linearGradient id="gAlert" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gHp" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#14b8a6" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#14b8a6" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" />
                <XAxis dataKey="time" stroke="#64748b" fontSize={12} />
                <YAxis stroke="#64748b" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={{ background: "#0f172a", border: "1px solid #334155", borderRadius: 8 }} />
                <Area type="monotone" dataKey="alerts" stroke="#ef4444" fill="url(#gAlert)" name="Alerts" />
                <Area type="monotone" dataKey="honeypot_hits" stroke="#14b8a6" fill="url(#gHp)" name="Honeypot Hits" />
                <Area type="monotone" dataKey="network_events" stroke="#06b6d4" fillOpacity={0.1} fill="#06b6d4" name="Network IDS" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Threat Severity Distribution</h3>
          </div>
          <div style={{ width: "100%", height: 260, display: "flex", alignItems: "center" }}>
            <ResponsiveContainer width="60%" height="100%">
              <PieChart>
                <Pie
                  data={severity_distribution}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={58}
                  outerRadius={92}
                  paddingAngle={4}
                >
                  {severity_distribution.map((entry) => (
                    <Cell key={entry.name} fill={SEV_COLORS[entry.name] || "#64748b"} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ background: "#0f172a", border: "1px solid #334155", borderRadius: 8 }} />
              </PieChart>
            </ResponsiveContainer>
            <div style={{ width: "40%", display: "flex", flexDirection: "column", gap: 10 }}>
              {severity_distribution.map((s) => (
                <div key={s.name} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 13 }}>
                  <span style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span style={{ width: 10, height: 10, borderRadius: 3, background: SEV_COLORS[s.name] }} />
                    {s.name}
                  </span>
                  <strong className="mono">{s.value}</strong>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Attack Statistics by Deception Module</h3>
          </div>
          <div style={{ width: "100%", height: 240 }}>
            <ResponsiveContainer>
              <BarChart data={attacks_by_module} layout="vertical" margin={{ left: 20 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" />
                <XAxis type="number" stroke="#64748b" fontSize={12} allowDecimals={false} />
                <YAxis type="category" dataKey="module" stroke="#94a3b8" fontSize={11} width={135} />
                <Tooltip contentStyle={{ background: "#0f172a", border: "1px solid #334155", borderRadius: 8 }} />
                <Bar dataKey="count" fill="#14b8a6" radius={[0, 6, 6, 0]} name="Detections" />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">
              <Cpu size={16} color="#14b8a6" /> Active Decoy Resource Monitoring
            </h3>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {active_decoys.map((d) => (
              <div
                key={d.category}
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  padding: "10px 12px",
                  background: "var(--bg-root)",
                  borderRadius: 8,
                  border: "1px solid var(--border-subtle)",
                }}
              >
                <span style={{ fontSize: 13, fontWeight: 500 }}>{d.category}</span>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <span className="mono" style={{ fontSize: 13 }}>
                    {d.active} / {d.total}
                  </span>
                  <StatusBadge status="active" />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Security Event History (Live Feed)</h3>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Module</th>
                <th>Event Title</th>
                <th>Source IP</th>
                <th>Risk Score</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {recent_events.map((ev) => (
                <tr key={ev.id}>
                  <td><SeverityBadge severity={ev.severity} /></td>
                  <td>{ev.module}</td>
                  <td style={{ color: "#f8fafc", fontWeight: 500 }}>{ev.title}</td>
                  <td className="mono">{ev.source_ip}</td>
                  <td className="mono">{ev.risk_score}</td>
                  <td><StatusBadge status={ev.status} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
