import React, { useEffect, useState } from "react";
import { Cloud, Play, Plus } from "lucide-react";
import { apiRequest } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";

export function CloudInfraPage() {
  const [data, setData] = useState({ resources: [], events: [], aws_status: null });
  const [form, setForm] = useState({ resource_name: "", resource_type: "S3", region: "us-east-1" });
  const [msg, setMsg] = useState("");

  const load = async () => {
    setData(await apiRequest("/api/cloud-infra"));
  };

  useEffect(() => {
    load();
  }, []);

  const createResource = async (e) => {
    e.preventDefault();
    await apiRequest("/api/cloud-infra/resources", { method: "POST", body: JSON.stringify(form) });
    setForm({ resource_name: "", resource_type: "S3", region: "us-east-1" });
    setMsg("Cloud decoy resource provisioned.");
    load();
  };

  const simulateAccess = async (res) => {
    await apiRequest("/api/cloud-infra/simulate-access", {
      method: "POST",
      body: JSON.stringify({
        resource_id: res.id,
        principal: "arn:aws:iam::123456789012:user/compromised-ci",
        source_ip: "185.156.73.54",
        action: `${res.resource_type}:UnauthorizedAccess on ${res.resource_name}`,
      }),
    });
    setMsg(`Intercepted unauthorized AWS ${res.resource_type} access on ${res.resource_name}!`);
    load();
  };

  return (
    <div className="grid" style={{ gap: 18 }}>
      {msg && <div className="card" style={{ borderColor: "var(--accent-teal)", color: "#5eead4" }}>{msg}</div>}

      <div className="grid grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title"><Cloud size={16} color="#14b8a6" /> Provision AWS Cloud Decoy Resource</h3>
          </div>
          <form onSubmit={createResource}>
            <div className="form-row">
              <input className="input" placeholder="Resource Name" value={form.resource_name} onChange={(e) => setForm({ ...form, resource_name: e.target.value })} required />
              <select className="select" value={form.resource_type} onChange={(e) => setForm({ ...form, resource_type: e.target.value })}>
                <option value="EC2">EC2 Decoy Server</option>
                <option value="S3">S3 Decoy Bucket</option>
                <option value="Lambda">Lambda Trigger</option>
                <option value="SQS">SQS Alert Queue</option>
                <option value="CloudWatch">CloudWatch Stream</option>
              </select>
              <input className="input" value={form.region} onChange={(e) => setForm({ ...form, region: e.target.value })} />
            </div>
            <button className="btn btn-primary" type="submit"><Plus size={14} /> Provision Decoy Resource</button>
          </form>
        </div>

        <div className="card">
          <div className="card-header"><h3 className="card-title">AWS Boto3 Integration Status</h3></div>
          {data.aws_status && (
            <div style={{ display: "flex", flexDirection: "column", gap: 8, fontSize: 13 }}>
              <div>Region: <span className="mono">{data.aws_status.region}</span></div>
              <div>Mode: <span className="badge badge-info">{data.aws_status.live_aws_configured ? "Live AWS Credentials" : "Local AWS Cloud Simulator"}</span></div>
              <div>S3 Decoy Bucket: <span className="mono">{data.aws_status.s3_bucket}</span></div>
              <div>CloudWatch Group: <span className="mono">{data.aws_status.cloudwatch_log_group}</span></div>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-header"><h3 className="card-title">Cloud-Based Decoy Servers, Storage & Telemetry</h3></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Service</th><th>AWS ID / ARN</th><th>Region</th><th>Hits</th><th>Status</th><th>Test</th></tr></thead>
            <tbody>
              {data.resources.map((r) => (
                <tr key={r.id}>
                  <td style={{ color: "#f8fafc", fontWeight: 600 }}>{r.resource_name}</td>
                  <td><span className="badge badge-info">{r.resource_type}</span></td>
                  <td className="mono" style={{ fontSize: 11 }}>{r.aws_resource_id}</td>
                  <td className="mono">{r.region}</td>
                  <td className="mono">{r.access_count}</td>
                  <td><StatusBadge status={r.status} /></td>
                  <td>
                    <button className="btn btn-sm btn-danger" onClick={() => simulateAccess(r)}>
                      <Play size={12} /> Simulate Access
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <div className="card-header"><h3 className="card-title">Cloud Resource Access Monitoring Log</h3></div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Resource ID</th><th>Principal</th><th>Source IP</th><th>Action</th><th>Status</th></tr></thead>
            <tbody>
              {data.events.map((e) => (
                <tr key={e.id}>
                  <td className="mono">#{e.resource_id}</td>
                  <td className="mono" style={{ fontSize: 11 }}>{e.principal}</td>
                  <td className="mono">{e.source_ip}</td>
                  <td className="mono">{e.action}</td>
                  <td><span className="badge badge-critical">{e.status}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
