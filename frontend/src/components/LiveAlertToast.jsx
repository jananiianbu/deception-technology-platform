import React from "react";
import { AlertTriangle, X } from "lucide-react";
import { SeverityBadge } from "./SeverityBadge";

export function LiveAlertToast({ toasts, onDismiss }) {
  if (!toasts.length) return null;
  return (
    <div className="toast-stack">
      {toasts.map((t) => (
        <div key={t.toastId} className="toast-card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 600, fontSize: 13 }}>
              <AlertTriangle size={15} color="#f87171" />
              <span>{t.module_code} Live Alert</span>
            </div>
            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
              <SeverityBadge severity={t.severity} />
              <button
                onClick={() => onDismiss(t.toastId)}
                style={{ background: "none", border: "none", color: "#94a3b8", cursor: "pointer", padding: 0 }}
                aria-label="Dismiss alert"
              >
                <X size={14} />
              </button>
            </div>
          </div>
          <div style={{ fontSize: 13, fontWeight: 600, marginTop: 6, color: "#f8fafc" }}>{t.title}</div>
          <div className="muted" style={{ marginTop: 3 }}>
            Source IP: <span className="mono">{t.source_ip}</span> • Risk {t.risk_score}/100
          </div>
        </div>
      ))}
    </div>
  );
}
