import React, { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Download, FileSpreadsheet, FileText, Plus } from "lucide-react";
import { apiRequest } from "../api/client";

export function ReportsPage() {
  const [period, setPeriod] = useState("daily");
  const [data, setData] = useState({ reports: [], live_analytics: null });

  const load = async (p = period) => {
    setData(await apiRequest(`/api/reports?period=${p}`));
  };

  useEffect(() => {
    load(period);
  }, [period]);

  const generateReport = async () => {
    await apiRequest("/api/reports/generate", {
      method: "POST",
      body: JSON.stringify({ period }),
    });
    load(period);
  };

  const vectorData = data.live_analytics?.by_vector
    ? Object.entries(data.live_analytics.by_vector).map(([name, count]) => ({ name, count }))
    : [];

  return (
    <div className="grid" style={{ gap: 18 }}>
      <div className="card">
        <div className="card-header">
          <h3 className="card-title"><FileText size={16} color="#14b8a6" /> Security Reports & Attack Pattern Analytics</h3>
          <div style={{ display: "flex", gap: 10 }}>
            <select className="select" style={{ width: 140 }} value={period} onChange={(e) => setPeriod(e.target.value)}>
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
              <option value="monthly">Monthly</option>
            </select>
            <button className="btn btn-primary" onClick={generateReport}><Plus size={14} /> Generate {period.toUpperCase()} Report</button>
          </div>
        </div>

        {data.live_analytics && (
          <div className="grid grid-4" style={{ marginBottom: 16 }}>
            <div className="card" style={{ background: "var(--bg-root)" }}>
              <div className="stat-label">Window Alerts</div>
              <div className="stat-value">{data.live_analytics.total_alerts}</div>
            </div>
            <div className="card" style={{ background: "var(--bg-root)" }}>
              <div className="stat-label">Critical Alerts</div>
              <div className="stat-value" style={{ color: "#ef4444" }}>{data.live_analytics.critical_alerts}</div>
            </div>
            <div className="card" style={{ background: "var(--bg-root)" }}>
              <div className="stat-label">Avg Risk Score</div>
              <div className="stat-value" style={{ color: "#14b8a6" }}>{data.live_analytics.avg_risk_score}</div>
            </div>
            <div className="card" style={{ background: "var(--bg-root)" }}>
              <div className="stat-label">Top Attack Vector</div>
              <div style={{ fontSize: 15, fontWeight: 700, marginTop: 10 }}>{data.live_analytics.top_vector}</div>
            </div>
          </div>
        )}

        <div style={{ width: "100%", height: 220 }}>
          <ResponsiveContainer>
            <BarChart data={vectorData}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" />
              <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
              <YAxis stroke="#64748b" fontSize={12} allowDecimals={false} />
              <Tooltip contentStyle={{ background: "#0f172a", border: "1px solid #334155", borderRadius: 8 }} />
              <Bar dataKey="count" fill="#14b8a6" radius={[6, 6, 0, 0]} name="Incidents" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="card">
        <div className="card-header"><h3 className="card-title">Generated Security Incident Reports (PDF & CSV Export)</h3></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Title</th><th>Period</th><th>Total Events</th><th>Critical</th><th>Avg Risk</th><th>Top Vector</th><th>Exports</th></tr></thead>
            <tbody>
              {data.reports.map((r) => (
                <tr key={r.id}>
                  <td style={{ color: "#f8fafc", fontWeight: 600 }}>{r.title}</td>
                  <td><span className="badge badge-info">{r.period.toUpperCase()}</span></td>
                  <td className="mono">{r.total_events}</td>
                  <td className="mono">{r.critical_alerts}</td>
                  <td className="mono">{r.avg_risk_score}</td>
                  <td>{r.top_vector}</td>
                  <td style={{ display: "flex", gap: 8 }}>
                    <a className="btn btn-sm btn-primary" href={`/api/reports/${r.id}/export/pdf`}>
                      <Download size={12} /> PDF
                    </a>
                    <a className="btn btn-sm" href={`/api/reports/${r.id}/export/csv`}>
                      <FileSpreadsheet size={12} /> CSV
                    </a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
