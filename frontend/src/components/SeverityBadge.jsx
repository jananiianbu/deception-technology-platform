import React from "react";

export function SeverityBadge({ severity }) {
  const s = (severity || "Medium").toLowerCase();
  const cls =
    s === "critical"
      ? "badge-critical"
      : s === "high"
      ? "badge-high"
      : s === "medium"
      ? "badge-medium"
      : "badge-low";
  return <span className={`badge ${cls}`}>{severity || "Medium"}</span>;
}
