import React, { useEffect, useState } from "react";
import { Download, Eye, FileWarning, Plus } from "lucide-react";
import { apiRequest } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";

export function HoneyfilesPage() {
  const [data, setData] = useState({ honeyfiles: [], access_logs: [], vault_dir: "" });
  const [form, setForm] = useState({ filename: "", classification: "Top Secret", decoy_category: "Cloud Keys" });
  const [msg, setMsg] = useState("");

  const load = async () => {
    setData(await apiRequest("/api/honeyfiles"));
  };

  useEffect(() => {
    load();
  }, []);

  const createFile = async (e) => {
    e.preventDefault();
    await apiRequest("/api/honeyfiles", { method: "POST", body: JSON.stringify(form) });
    setForm({ filename: "", classification: "Top Secret", decoy_category: "Cloud Keys" });
    setMsg("Artificial confidential honeyfile written to monitored vault directory.");
    load();
  };

  const simulateAccess = async (hf) => {
    await apiRequest(`/api/honeyfiles/${hf.id}/simulate-access`, {
      method: "POST",
      body: JSON.stringify({
        event_type: "READ",
        source_ip: "91.132.147.22",
        actor: "compromised-svc-account",
        details: `Unauthorized read detected on ${hf.filename}`,
      }),
    });
    setMsg(`Access trap triggered for ${hf.filename}!`);
    load();
  };

  return (
    <div className="grid" style={{ gap: 18 }}>
      {msg && <div className="card" style={{ borderColor: "var(--accent-teal)", color: "#5eead4" }}>{msg}</div>}

      <div className="card">
        <div className="card-header">
          <h3 className="card-title"><FileWarning size={16} color="#14b8a6" /> Deploy Artificial Confidential Honeyfile</h3>
          <span className="muted mono">Vault: {data.vault_dir}</span>
        </div>
        <form onSubmit={createFile}>
          <div className="form-row">
            <input className="input" placeholder="Filename (e.g. Board_Acquisition_Plan.txt)" value={form.filename} onChange={(e) => setForm({ ...form, filename: e.target.value })} required />
            <select className="select" value={form.classification} onChange={(e) => setForm({ ...form, classification: e.target.value })}>
              <option value="Top Secret">Top Secret</option>
              <option value="Confidential">Confidential</option>
              <option value="Restricted">Restricted</option>
            </select>
            <select className="select" value={form.decoy_category} onChange={(e) => setForm({ ...form, decoy_category: e.target.value })}>
              <option value="Cloud Keys">Cloud Keys</option>
              <option value="Financials">Financials</option>
              <option value="HR Payroll">HR Payroll</option>
              <option value="Credentials">Credentials</option>
            </select>
          </div>
          <button className="btn btn-primary" type="submit"><Plus size={14} /> Create & Monitor Honeyfile</button>
        </form>
      </div>

      <div className="card">
        <div className="card-header"><h3 className="card-title">Monitored Honeyfiles</h3></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Filename</th><th>Classification</th><th>SHA-256 (Prefix)</th><th>Accesses</th><th>Integrity</th><th>Actions</th></tr></thead>
            <tbody>
              {data.honeyfiles.map((hf) => (
                <tr key={hf.id}>
                  <td style={{ color: "#f8fafc", fontWeight: 600 }}>{hf.filename}</td>
                  <td><span className="badge badge-high">{hf.classification}</span></td>
                  <td className="mono">{hf.sha256_hash.slice(0, 16)}...</td>
                  <td className="mono">{hf.access_count}</td>
                  <td><StatusBadge status={hf.integrity_status} /></td>
                  <td style={{ display: "flex", gap: 6 }}>
                    <a className="btn btn-sm" href={`/api/honeyfiles/${hf.id}/download`} onClick={() => setTimeout(load, 600)}>
                      <Download size={12} /> Download Trap
                    </a>
                    <button className="btn btn-sm btn-danger" onClick={() => simulateAccess(hf)}>
                      <Eye size={12} /> Simulate Read
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <div className="card-header"><h3 className="card-title">File Activity Tracking Log</h3></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>File ID</th><th>Event</th><th>Source IP</th><th>Actor</th><th>Details</th></tr></thead>
            <tbody>
              {data.access_logs.map((l) => (
                <tr key={l.id}>
                  <td className="mono">#{l.honeyfile_id}</td>
                  <td><span className="badge badge-critical">{l.event_type}</span></td>
                  <td className="mono">{l.source_ip}</td>
                  <td className="mono">{l.actor}</td>
                  <td>{l.details}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
