import React, { useEffect, useState } from "react";
import { Database, Play } from "lucide-react";
import { apiRequest } from "../api/client";

export function DecoyDbPage() {
  const [data, setData] = useState({ customers: [], employees: [], query_logs: [] });
  const [queryText, setQueryText] = useState("SELECT * FROM decoy_customers WHERE id = 1 OR 1=1 UNION SELECT employee_code, salary_band FROM decoy_employees--");
  const [sourceIp, setSourceIp] = useState("103.75.201.14");
  const [result, setResult] = useState(null);

  const load = async () => {
    setData(await apiRequest("/api/decoy-db"));
  };

  useEffect(() => {
    load();
  }, []);

  const runQuery = async (e) => {
    e.preventDefault();
    const res = await apiRequest("/api/decoy-db/query", {
      method: "POST",
      body: JSON.stringify({ source_ip: sourceIp, db_user: "app_readonly", query_text: queryText }),
    });
    setResult(res);
    load();
  };

  return (
    <div className="grid" style={{ gap: 18 }}>
      <div className="card">
        <div className="card-header">
          <h3 className="card-title"><Database size={16} color="#14b8a6" /> Decoy Database Query Trap & SQLi Detector</h3>
        </div>
        <form onSubmit={runQuery}>
          <div className="form-row">
            <input className="input" value={sourceIp} onChange={(e) => setSourceIp(e.target.value)} placeholder="Source IP" />
            <input className="input" style={{ gridColumn: "span 2" }} value={queryText} onChange={(e) => setQueryText(e.target.value)} placeholder="SQL Query..." />
          </div>
          <button className="btn btn-danger" type="submit"><Play size={14} /> Execute Against Decoy Database</button>
        </form>

        {result && (
          <div style={{ marginTop: 14, padding: 12, background: "var(--bg-root)", borderRadius: 8, border: "1px solid var(--border-subtle)" }}>
            <div style={{ fontSize: 13 }}>
              Detection: <strong style={{ color: result.log.is_suspicious ? "#fca5a5" : "#86efac" }}>{result.log.attack_type}</strong> • ML Risk Score: <span className="mono">{result.ml_assessment.risk_score}/100</span> • Severity: <strong>{result.ml_assessment.severity}</strong>
            </div>
            <pre className="mono" style={{ fontSize: 11, color: "#94a3b8", overflowX: "auto", marginTop: 8 }}>
              {JSON.stringify(result.synthetic_rows, null, 2)}
            </pre>
          </div>
        )}
      </div>

      <div className="grid grid-2">
        <div className="card">
          <div className="card-header"><h3 className="card-title">Synthetic Decoy Customers</h3></div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Account #</th><th>Tier</th><th>Balance (USD)</th></tr></thead>
              <tbody>
                {data.customers.map((c) => (
                  <tr key={c.id}>
                    <td style={{ color: "#f8fafc" }}>{c.full_name}</td>
                    <td className="mono">{c.account_number}</td>
                    <td>{c.credit_tier}</td>
                    <td className="mono">${c.balance_usd.toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="card-header"><h3 className="card-title">Synthetic Decoy Employees</h3></div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Code</th><th>Name</th><th>Department</th><th>Salary Band</th></tr></thead>
              <tbody>
                {data.employees.map((e) => (
                  <tr key={e.id}>
                    <td className="mono">{e.employee_code}</td>
                    <td style={{ color: "#f8fafc" }}>{e.full_name}</td>
                    <td>{e.department}</td>
                    <td className="mono">{e.salary_band}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header"><h3 className="card-title">Suspicious Database Query Monitoring Log</h3></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Classification</th><th>Source IP</th><th>DB User</th><th>Query</th><th>Risk</th></tr></thead>
            <tbody>
              {data.query_logs.map((l) => (
                <tr key={l.id}>
                  <td><span className={`badge ${l.is_suspicious ? "badge-critical" : "badge-low"}`}>{l.attack_type}</span></td>
                  <td className="mono">{l.source_ip}</td>
                  <td className="mono">{l.db_user}</td>
                  <td className="mono" style={{ maxWidth: 420, overflow: "hidden", textOverflow: "ellipsis" }}>{l.query_text}</td>
                  <td className="mono">{l.risk_score}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
