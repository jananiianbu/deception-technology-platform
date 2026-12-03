import React, { useEffect, useState } from "react";
import { Radar, Scan, Upload } from "lucide-react";
import { apiRequest } from "../api/client";
import { SeverityBadge } from "../components/SeverityBadge";

const SAMPLE_SURICATA = `{"timestamp":"2026-12-02T11:20:00.000000+0000","event_type":"alert","src_ip":"45.83.64.99","src_port":59210,"dest_ip":"10.20.1.25","dest_port":22,"proto":"TCP","alert":{"severity":1,"signature":"ET SCAN Potential SSH Scan OUTBOUND"},"flow":{"bytes_toserver":1840}}`;

export function NetworkIdsPage() {
  const [data, setData] = useState({ events: [], stats: {} });
  const [tool, setTool] = useState("Suricata");
  const [rawLog, setRawLog] = useState(SAMPLE_SURICATA);
  const [scanIp, setScanIp] = useState("45.83.64.11");
  const [msg, setMsg] = useState("");

  const load = async () => {
    setData(await apiRequest("/api/network-ids"));
  };

  useEffect(() => {
    load();
  }, []);

  const ingestIds = async () => {
    const res = await apiRequest("/api/network-ids/ingest", {
      method: "POST",
      body: JSON.stringify({ tool, raw_log: rawLog }),
    });
    setMsg(`Parsed & ingested ${res.ingested_count} ${tool} records.`);
    load();
  };

  const runPortScanSim = async () => {
    const res = await apiRequest("/api/network-ids/simulate-portscan", {
      method: "POST",
      body: JSON.stringify({
        src_ip: scanIp,
        dest_ip: "10.20.1.25",
        ports: [21, 22, 23, 25, 80, 443, 445, 3306, 3389, 5432, 6379, 8080],
      }),
    });
    setMsg(`Port scan detected from ${scanIp} — ML classified as ${res.ml_assessment.predicted_category} (${res.ml_assessment.risk_score}/100).`);
    load();
  };

  return (
    <div className="grid" style={{ gap: 18 }}>
      {msg && <div className="card" style={{ borderColor: "var(--accent-teal)", color: "#5eead4" }}>{msg}</div>}

      <div className="grid grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title"><Upload size={16} color="#14b8a6" /> Suricata / Zeek IDS Log Ingestion</h3>
            <select className="select" style={{ width: 150 }} value={tool} onChange={(e) => setTool(e.target.value)}>
              <option value="Suricata">Suricata (eve.json)</option>
              <option value="Zeek">Zeek (conn.log)</option>
            </select>
          </div>
          <textarea className="textarea mono" rows={4} value={rawLog} onChange={(e) => setRawLog(e.target.value)} />
          <div style={{ marginTop: 10 }}>
            <button className="btn btn-primary" onClick={ingestIds}><Upload size={14} /> Ingest IDS Telemetry</button>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title"><Scan size={16} color="#f97316" /> Port Scanning Detector</h3>
          </div>
          <p className="muted">Simulate a multi-port horizontal TCP SYN sweep against the honeynet DMZ and observe ML classification + Suricata correlation.</p>
          <div className="form-row">
            <input className="input" value={scanIp} onChange={(e) => setScanIp(e.target.value)} placeholder="Scanner Source IP" />
          </div>
          <button className="btn btn-danger" onClick={runPortScanSim}><Radar size={14} /> Simulate Multi-Port Scan</button>
        </div>
      </div>

      <div className="card">
        <div className="card-header"><h3 className="card-title">Network Traffic & IDS Intrusion Events</h3></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Severity</th><th>Tool</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Port Scan</th><th>Signature</th></tr></thead>
            <tbody>
              {data.events.map((ev) => (
                <tr key={ev.id}>
                  <td><SeverityBadge severity={ev.severity} /></td>
                  <td><span className="badge badge-info">{ev.source_tool}</span></td>
                  <td className="mono">{ev.src_ip}:{ev.src_port}</td>
                  <td className="mono">{ev.dest_ip}:{ev.dest_port}</td>
                  <td>{ev.protocol}</td>
                  <td>{ev.is_port_scan ? <span className="badge badge-critical">YES</span> : "No"}</td>
                  <td>{ev.signature}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
