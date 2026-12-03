import React, { useEffect, useState } from "react";
import { Network, Play, Plus } from "lucide-react";
import { apiRequest } from "../api/client";
import { SeverityBadge } from "../components/SeverityBadge";

export function HoneynetPage() {
  const [data, setData] = useState({ nodes: [], edges: [], lateral_movements: [] });
  const [nodeForm, setNodeForm] = useState({ node_name: "", role: "Internal Server", subnet: "10.20.5.0/24", ip_address: "10.20.5.20", pos_x: 490, pos_y: 260 });
  const [latForm, setLatForm] = useState({ attacker_ip: "185.220.101.45", from_node: "Edge-GW-Decoy", to_node: "Decoy-Core-DB", protocol: "SSH", technique: "T1021.004 Remote Services: SSH" });

  const load = async () => {
    const res = await apiRequest("/api/honeynet");
    setData(res);
  };

  useEffect(() => {
    load();
  }, []);

  const nodeById = Object.fromEntries(data.nodes.map((n) => [n.id, n]));

  const addNode = async (e) => {
    e.preventDefault();
    await apiRequest("/api/honeynet/nodes", {
      method: "POST",
      body: JSON.stringify({ ...nodeForm, pos_x: Number(nodeForm.pos_x), pos_y: Number(nodeForm.pos_y) }),
    });
    setNodeForm({ node_name: "", role: "Internal Server", subnet: "10.20.5.0/24", ip_address: "10.20.5.20", pos_x: 490, pos_y: 260 });
    load();
  };

  const simulateLateral = async (e) => {
    e.preventDefault();
    await apiRequest("/api/honeynet/simulate-lateral", {
      method: "POST",
      body: JSON.stringify(latForm),
    });
    load();
  };

  return (
    <div className="grid" style={{ gap: 18 }}>
      <div className="card">
        <div className="card-header">
          <h3 className="card-title"><Network size={16} color="#14b8a6" /> Simulated Organizational Honeynet Topology</h3>
          <span className="muted">{data.nodes.length} interconnected decoy nodes • {data.edges.length} network links</span>
        </div>
        <div style={{ background: "#050911", borderRadius: 10, border: "1px solid var(--border-subtle)", overflowX: "auto" }}>
          <svg viewBox="0 0 820 330" style={{ width: "100%", minWidth: 680, height: 320 }}>
            {data.edges.map((edge) => {
              const s = nodeById[edge.source_node_id];
              const t = nodeById[edge.target_node_id];
              if (!s || !t) return null;
              const hot = edge.suspicious_hops > 3;
              return (
                <g key={edge.id}>
                  <line
                    x1={s.pos_x}
                    y1={s.pos_y}
                    x2={t.pos_x}
                    y2={t.pos_y}
                    stroke={hot ? "#ef4444" : "#334155"}
                    strokeWidth={hot ? 2.5 : 1.5}
                    strokeDasharray={hot ? "5,4" : undefined}
                  />
                  <text
                    x={(s.pos_x + t.pos_x) / 2}
                    y={(s.pos_y + t.pos_y) / 2 - 6}
                    fill="#94a3b8"
                    fontSize="10"
                    textAnchor="middle"
                  >
                    {edge.protocol}:{edge.port} ({edge.suspicious_hops} hops)
                  </text>
                </g>
              );
            })}
            {data.nodes.map((node) => (
              <g key={node.id} transform={`translate(${node.pos_x}, ${node.pos_y})`}>
                <rect x="-72" y="-26" width="144" height="52" rx="9" fill="#0f172a" stroke="#14b8a6" strokeWidth="1.5" />
                <text y="-5" fill="#f8fafc" fontSize="11" fontWeight="600" textAnchor="middle">{node.node_name}</text>
                <text y="12" fill="#67e8f9" fontSize="10" textAnchor="middle">{node.ip_address} • {node.role}</text>
              </g>
            ))}
          </svg>
        </div>
      </div>

      <div className="grid grid-2">
        <div className="card">
          <div className="card-header"><h3 className="card-title">Add Interconnected Honeynet Node</h3></div>
          <form onSubmit={addNode}>
            <div className="form-row">
              <input className="input" placeholder="Node Name" value={nodeForm.node_name} onChange={(e) => setNodeForm({ ...nodeForm, node_name: e.target.value })} required />
              <input className="input" placeholder="Role" value={nodeForm.role} onChange={(e) => setNodeForm({ ...nodeForm, role: e.target.value })} required />
              <input className="input" placeholder="IP Address" value={nodeForm.ip_address} onChange={(e) => setNodeForm({ ...nodeForm, ip_address: e.target.value })} required />
              <input className="input" placeholder="Subnet" value={nodeForm.subnet} onChange={(e) => setNodeForm({ ...nodeForm, subnet: e.target.value })} required />
            </div>
            <button className="btn btn-primary" type="submit"><Plus size={14} /> Add Decoy Node</button>
          </form>
        </div>

        <div className="card">
          <div className="card-header"><h3 className="card-title">Simulate Suspicious Lateral Movement</h3></div>
          <form onSubmit={simulateLateral}>
            <div className="form-row">
              <input className="input" placeholder="Attacker IP" value={latForm.attacker_ip} onChange={(e) => setLatForm({ ...latForm, attacker_ip: e.target.value })} />
              <select className="select" value={latForm.from_node} onChange={(e) => setLatForm({ ...latForm, from_node: e.target.value })}>
                {data.nodes.map((n) => <option key={n.id} value={n.node_name}>{n.node_name}</option>)}
              </select>
              <select className="select" value={latForm.to_node} onChange={(e) => setLatForm({ ...latForm, to_node: e.target.value })}>
                {data.nodes.map((n) => <option key={n.id} value={n.node_name}>{n.node_name}</option>)}
              </select>
              <input className="input" placeholder="Technique" value={latForm.technique} onChange={(e) => setLatForm({ ...latForm, technique: e.target.value })} />
            </div>
            <button className="btn btn-danger" type="submit"><Play size={14} /> Trigger Lateral Movement Detection</button>
          </form>
        </div>
      </div>

      <div className="card">
        <div className="card-header"><h3 className="card-title">Suspicious Network Movement Log</h3></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Severity</th><th>Attacker IP</th><th>From Node</th><th>To Node</th><th>Protocol</th><th>Technique</th></tr></thead>
            <tbody>
              {data.lateral_movements.map((m) => (
                <tr key={m.id}>
                  <td><SeverityBadge severity={m.severity} /></td>
                  <td className="mono">{m.attacker_ip}</td>
                  <td>{m.from_node}</td>
                  <td>{m.to_node}</td>
                  <td>{m.protocol}</td>
                  <td>{m.technique}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
