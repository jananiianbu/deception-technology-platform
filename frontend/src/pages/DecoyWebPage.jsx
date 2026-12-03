import React, { useEffect, useState } from "react";
import { ExternalLink, Globe, Lock, Terminal } from "lucide-react";
import { apiRequest } from "../api/client";

export function DecoyWebPage() {
  const [data, setData] = useState({ events: [], decoy_portals: [], decoy_endpoints: [] });
  const [loginForm, setLoginForm] = useState({ portal_type: "admin_portal", username: "superadmin", password: "Password123!" });
  const [endpoint, setEndpoint] = useState("/api/decoy/v1/internal/users/export");
  const [feedback, setFeedback] = useState("");

  const load = async () => {
    setData(await apiRequest("/api/decoy-web/events"));
  };

  useEffect(() => {
    load();
  }, []);

  const submitFakeLogin = async (e) => {
    e.preventDefault();
    const res = await apiRequest("/api/decoy-web/login", {
      method: "POST",
      body: JSON.stringify(loginForm),
    });
    setFeedback(res.message);
    load();
  };

  const probeEndpoint = async () => {
    try {
      await apiRequest("/api/decoy-web/probe", {
        method: "POST",
        body: JSON.stringify({ endpoint, method: "GET", payload: "probe=1" }),
      });
    } catch (err) {
      setFeedback(`Decoy API trap responded: ${err.message} (Alert logged)`);
    }
    load();
  };

  return (
    <div className="grid" style={{ gap: 18 }}>
      {feedback && <div className="card" style={{ borderColor: "#f97316", color: "#fdba74" }}>{feedback}</div>}

      <div className="grid grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title"><Lock size={16} color="#14b8a6" /> Simulated Admin & Employee Portals</h3>
          </div>
          <form onSubmit={submitFakeLogin}>
            <div className="form-row">
              <select className="select" value={loginForm.portal_type} onChange={(e) => setLoginForm({ ...loginForm, portal_type: e.target.value })}>
                <option value="admin_portal">Simulated Admin Portal</option>
                <option value="employee_portal">Simulated Employee SSO</option>
              </select>
              <input className="input" placeholder="Username" value={loginForm.username} onChange={(e) => setLoginForm({ ...loginForm, username: e.target.value })} />
              <input className="input" type="password" placeholder="Password" value={loginForm.password} onChange={(e) => setLoginForm({ ...loginForm, password: e.target.value })} />
            </div>
            <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
              <button className="btn btn-danger" type="submit">Test Decoy Portal Login</button>
              <a className="btn" href="/decoy-portal/admin" target="_blank" rel="noreferrer"><ExternalLink size={13} /> Open Admin Portal</a>
              <a className="btn" href="/decoy-portal/employee" target="_blank" rel="noreferrer"><ExternalLink size={13} /> Open Employee Portal</a>
            </div>
          </form>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title"><Terminal size={16} color="#06b6d4" /> Decoy API Endpoint Trap Tester</h3>
          </div>
          <div className="form-row">
            <select className="select" value={endpoint} onChange={(e) => setEndpoint(e.target.value)}>
              {data.decoy_endpoints.map((ep) => (
                <option key={ep} value={ep}>{ep}</option>
              ))}
            </select>
          </div>
          <button className="btn btn-primary" onClick={probeEndpoint}><Globe size={14} /> Probe Decoy API Endpoint</button>
        </div>
      </div>

      <div className="card">
        <div className="card-header"><h3 className="card-title">Suspicious Login & Web Request Monitoring</h3></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Portal / Type</th><th>Endpoint</th><th>Method</th><th>Source IP</th><th>Username</th><th>Attack Type</th><th>HTTP</th></tr></thead>
            <tbody>
              {data.events.map((ev) => (
                <tr key={ev.id}>
                  <td><span className="badge badge-info">{ev.portal_type}</span></td>
                  <td className="mono">{ev.endpoint}</td>
                  <td className="mono">{ev.method}</td>
                  <td className="mono">{ev.source_ip}</td>
                  <td className="mono">{ev.username_attempted}</td>
                  <td><span className="badge badge-high">{ev.attack_type}</span></td>
                  <td className="mono">{ev.status_code}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
