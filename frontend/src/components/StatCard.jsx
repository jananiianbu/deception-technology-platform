import React from "react";

export function StatCard({ label, value, sub, icon: Icon, accent = "#14b8a6" }) {
  return (
    <div className="card">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <span className="stat-label">{label}</span>
        {Icon && (
          <div
            style={{
              width: 32,
              height: 32,
              borderRadius: 8,
              background: `${accent}22`,
              color: accent,
              display: "grid",
              placeItems: "center",
            }}
          >
            <Icon size={16} />
          </div>
        )}
      </div>
      <div className="stat-value" style={{ color: "#f8fafc" }}>
        {value}
      </div>
      {sub && <div className="muted">{sub}</div>}
    </div>
  );
}
