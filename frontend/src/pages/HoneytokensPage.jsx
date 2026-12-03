import React, { useEffect, useState } from "react";
import { KeyRound, Plus, Zap } from "lucide-react";
import { apiRequest } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";

export function HoneytokensPage() {
  const [data, setData] = useState({ tokens: [], triggers: [] });
  const [form, setForm] = useState({
    name: "",
    token_type: "AWS_ACCESS_KEY",
    decoy_username: "svc_backup_admin",
    placed_location: "/etc/app/.env.backup",
  });
  const [msg, setMsg] = useState("");

  const load = async () => {
    setData(await apiRequest("/api/honeytokens"));
  };

  useEffect(() => {
    load();
  }, []);

  const createToken = async (e) => {
    e.preventDefault();
    await apiRequest("/api/honeytokens", { method: "POST", body: JSON.stringify(form) });
    setForm({ ...form, name: "" });
    setMsg("Synthetic honeytoken generated and armed.");
    load();
  };

  const triggerToken = async (tok) => {
    await apiRequest("/api/honeytokens/trigger", {
      method: "POST",
      body: JSON.stringify({
        token_value: tok.token_value,
        source_ip: "194.26.135.88",
        user_agent: "aws-cli/2.16.0",
        context: `Unauthorized usage detected for ${tok.token_type}`,
      }),
    });
    setMsg(`Honeytoken "${tok.name}" triggered! Critical alert dispatched.`);
    load();
  };

  return (
    <div className="grid" style={{ gap: 18 }}>
      {msg && <div className="card" style={{ borderColor: "var(--accent-teal)", color: "#5eead4" }}>{msg}</div>}

      <div className="card">
        <div className="card-header">
          <h3 className="card-title"><KeyRound size={16} color="#14b8a6" /> Generate Synthetic Decoy Credentials & API Tokens</h3>
        </div>
        <form onSubmit={createToken}>
          <div className="form-row">
            <input className="input" placeholder="Token Name (e.g. Prod Stripe Canary)" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required />
            <select className="select" value={form.token_type} onChange={(e) => setForm({ ...form, token_type: e.target.value })}>
              <option value="AWS_ACCESS_KEY">AWS_ACCESS_KEY</option>
              <option value="API_KEY">API_KEY</option>
              <option value="JWT">JWT</option>
              <option value="DB_CREDENTIAL">DB_CREDENTIAL</option>
              <option value="CANARY_URL">CANARY_URL</option>
            </select>
            <input className="input" placeholder="Decoy Username" value={form.decoy_username} onChange={(e) => setForm({ ...form, decoy_username: e.target.value })} required />
            <input className="input" placeholder="Placement Location" value={form.placed_location} onChange={(e) => setForm({ ...form, placed_location: e.target.value })} required />
          </div>
          <button className="btn btn-primary" type="submit"><Plus size={14} /> Mint & Arm Honeytoken</button>
        </form>
      </div>

      <div className="card">
        <div className="card-header"><h3 className="card-title">Active Honeytokens & Synthetic Access Keys</h3></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Type</th><th>Token Value</th><th>Placement</th><th>Triggers</th><th>Status</th><th>Action</th></tr></thead>
            <tbody>
              {data.tokens.map((t) => (
                <tr key={t.id}>
                  <td style={{ color: "#f8fafc", fontWeight: 600 }}>{t.name}</td>
                  <td><span className="badge badge-info">{t.token_type}</span></td>
                  <td className="mono" style={{ color: "#5eead4" }}>{t.token_value}</td>
                  <td className="mono">{t.placed_location}</td>
                  <td className="mono">{t.trigger_count}</td>
                  <td><StatusBadge status={t.status} /></td>
                  <td>
                    <button className="btn btn-sm btn-danger" onClick={() => triggerToken(t)}>
                      <Zap size={12} /> Simulate Usage
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <div className="card-header"><h3 className="card-title">Unauthorized Token Usage Detections</h3></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Token ID</th><th>Source IP</th><th>User-Agent</th><th>Context</th><th>Timestamp</th></tr></thead>
            <tbody>
              {data.triggers.map((tr) => (
                <tr key={tr.id}>
                  <td className="mono">#{tr.honeytoken_id}</td>
                  <td className="mono">{tr.source_ip}</td>
                  <td>{tr.user_agent}</td>
                  <td>{tr.context}</td>
                  <td className="mono">{new Date(tr.triggered_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
