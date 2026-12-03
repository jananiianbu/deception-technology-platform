import React, { useEffect, useState } from "react";
import { BellRing } from "lucide-react";
import { apiRequest } from "../api/client";
import { SeverityBadge } from "../components/SeverityBadge";
import { StatusBadge } from "../components/StatusBadge";

export function AlertsPage({ liveTick }) {
  const [alerts, setAlerts] = useState([]);
  const [sevFilter, setSevFilter] = useState("All");
  const [statusFilter, setStatusFilter] = useState("All");

  const load = async () => {
    const params = new URLSearchParams();
    if (sevFilter !== "All") params.set("severity", sevFilter);
    if (statusFilter !== "All") params.set("status", statusFilter);
    const res = await apiRequest(`/api/alerts?${params.toString()}`);
    setAlerts(res.alerts);
  };

  useEffect(() => {
    load();
  }, [sevFilter, statusFilter, liveTick]);

  const updateStatus = async (alertId, newStatus) => {
    await apiRequest(`/api/alerts/${alertId}`, {
      method: "PATCH",
      body: JSON.stringify({ status: newStatus }),
    });
    load();
  };

  return (
    <div className="grid" style={{ gap: 18 }}>
      <div className="card">
        <div className="card-header">
          <h3 className="card-title"><BellRing size={16} color="#ef4444" /> Real-Time Security Alerts & Incident Workflow</h3>
          <div style={{ display: "flex", gap: 10 }}>
            <select className="select" style={{ width: 140 }} value={sevFilter} onChange={(e) => setSevFilter(e.target.value)}>
              <option value="All">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
            <select className="select" style={{ width: 160 }} value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
              <option value="All">All Statuses</option>
              <option value="Open">Open</option>
              <option value="Investigating">Investigating</option>
              <option value="Contained">Contained</option>
              <option value="Resolved">Resolved</option>
              <option value="False Positive">False Positive</option>
            </select>
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Severity</th><th>Title & Description</th><th>Module</th><th>Source IP</th><th>Risk</th><th>Status</th><th>Update Incident</th></tr>
            </thead>
            <tbody>
              {alerts.map((a) => (
                <tr key={a.id}>
                  <td><SeverityBadge severity={a.severity} /></td>
                  <td>
                    <div style={{ color: "#f8fafc", fontWeight: 600 }}>{a.title}</div>
                    <div className="muted">{a.description}</div>
                  </td>
                  <td><span className="badge badge-info">{a.module_code}</span> {a.module_name}</td>
                  <td className="mono">{a.source_ip}</td>
                  <td className="mono">{a.risk_score}</td>
                  <td><StatusBadge status={a.status} /></td>
                  <td>
                    <select className="select" style={{ width: 140 }} value={a.status} onChange={(e) => updateStatus(a.id, e.target.value)}>
                      <option value="Open">Open</option>
                      <option value="Investigating">Investigating</option>
                      <option value="Contained">Contained</option>
                      <option value="Resolved">Resolved</option>
                      <option value="False Positive">False Positive</option>
                    </select>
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
