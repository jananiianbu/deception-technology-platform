import React from "react";

export function StatusBadge({ status }) {
  const s = (status || "").toLowerCase();
  let cls = "badge-info";
  if (["active", "online", "intact", "armed", "resolved", "running", "streaming"].includes(s)) {
    cls = "badge-ok";
  } else if (["triggered", "compromised", "modified", "open"].includes(s)) {
    cls = "badge-critical";
  } else if (["investigating", "accessed", "paused"].includes(s)) {
    cls = "badge-medium";
  } else if (["contained", "false positive"].includes(s)) {
    cls = "badge-info";
  }
  return <span className={`badge ${cls}`}>{status}</span>;
}
