import React, { useEffect, useState } from "react";
import {
  Activity,
  BellRing,
  BrainCircuit,
  Cloud,
  Database,
  FileText,
  FileWarning,
  Globe,
  KeyRound,
  LayoutDashboard,
  Network,
  Radar,
  Server,
  Shield,
} from "lucide-react";
import { getWebSocketUrl } from "./api/client";
import { LiveAlertToast } from "./components/LiveAlertToast";
import { DashboardPage } from "./pages/DashboardPage";
import { HoneypotsPage } from "./pages/HoneypotsPage";
import { HoneynetPage } from "./pages/HoneynetPage";
import { HoneytokensPage } from "./pages/HoneytokensPage";
import { HoneyfilesPage } from "./pages/HoneyfilesPage";
import { DecoyDbPage } from "./pages/DecoyDbPage";
import { DecoyWebPage } from "./pages/DecoyWebPage";
import { CloudInfraPage } from "./pages/CloudInfraPage";
import { NetworkIdsPage } from "./pages/NetworkIdsPage";
import { ThreatAiPage } from "./pages/ThreatAiPage";
import { AlertsPage } from "./pages/AlertsPage";
import { ReportsPage } from "./pages/ReportsPage";

const NAV_ITEMS = [
  { id: "dashboard", code: "M11", label: "Security Dashboard", icon: LayoutDashboard, group: "Operations" },
  { id: "alerts", code: "M10", label: "Real-Time Alerts", icon: BellRing, group: "Operations" },
  { id: "reports", code: "M12", label: "Reports & Analytics", icon: FileText, group: "Operations" },
  { id: "honeypots", code: "M01", label: "Cloud Honeypots", icon: Server, group: "Deception Grid" },
  { id: "honeynet", code: "M02", label: "Honeynet Topology", icon: Network, group: "Deception Grid" },
  { id: "honeytokens", code: "M03", label: "Honeytokens", icon: KeyRound, group: "Deception Grid" },
  { id: "honeyfiles", code: "M04", label: "Honeyfile Monitor", icon: FileWarning, group: "Deception Grid" },
  { id: "decoy-db", code: "M05", label: "Decoy Database", icon: Database, group: "Decoy Services" },
  { id: "decoy-web", code: "M06", label: "Decoy Web App", icon: Globe, group: "Decoy Services" },
  { id: "cloud-infra", code: "M07", label: "Cloud Decoy Infra", icon: Cloud, group: "Cloud & Intelligence" },
  { id: "network-ids", code: "M08", label: "Network IDS", icon: Radar, group: "Cloud & Intelligence" },
  { id: "threat-ai", code: "M09", label: "AI/ML Threat Engine", icon: BrainCircuit, group: "Cloud & Intelligence" },
];

export default function App() {
  const [activeTab, setActiveTab] = useState("dashboard");
  const [wsConnected, setWsConnected] = useState(false);
  const [toasts, setToasts] = useState([]);
  const [liveTick, setLiveTick] = useState(0);

  useEffect(() => {
    let ws;
    let timer;

    const connect = () => {
      try {
        ws = new WebSocket(getWebSocketUrl("/ws/alerts"));
        ws.onopen = () => setWsConnected(true);
        ws.onclose = () => {
          setWsConnected(false);
          timer = setTimeout(connect, 3500);
        };
        ws.onmessage = (evt) => {
          try {
            const msg = JSON.parse(evt.data);
            if (msg.type === "NEW_SECURITY_ALERT" && msg.alert) {
              setLiveTick((n) => n + 1);
              const toastId = `${msg.alert.id}-${Date.now()}`;
              setToasts((prev) => [{ ...msg.alert, toastId }, ...prev].slice(0, 4));
              setTimeout(() => {
                setToasts((prev) => prev.filter((t) => t.toastId !== toastId));
              }, 6500);
            } else if (msg.type === "ALERT_UPDATED") {
              setLiveTick((n) => n + 1);
            }
          } catch {
            // ignore malformed frames
          }
        };
      } catch {
        setWsConnected(false);
      }
    };

    connect();
    return () => {
      clearTimeout(timer);
      if (ws) ws.close();
    };
  }, []);

  const currentNav = NAV_ITEMS.find((n) => n.id === activeTab) || NAV_ITEMS[0];
  const groups = ["Operations", "Deception Grid", "Decoy Services", "Cloud & Intelligence"];

  const renderPage = () => {
    switch (activeTab) {
      case "dashboard": return <DashboardPage liveTick={liveTick} />;
      case "honeypots": return <HoneypotsPage />;
      case "honeynet": return <HoneynetPage />;
      case "honeytokens": return <HoneytokensPage />;
      case "honeyfiles": return <HoneyfilesPage />;
      case "decoy-db": return <DecoyDbPage />;
      case "decoy-web": return <DecoyWebPage />;
      case "cloud-infra": return <CloudInfraPage />;
      case "network-ids": return <NetworkIdsPage />;
      case "threat-ai": return <ThreatAiPage />;
      case "alerts": return <AlertsPage liveTick={liveTick} />;
      case "reports": return <ReportsPage />;
      default: return <DashboardPage liveTick={liveTick} />;
    }
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon"><Shield size={20} /></div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 14, color: "#f8fafc" }}>DECEPTION TECH</div>
            <div style={{ fontSize: 11, color: "#5eead4" }}>Cloud Cyber Defense SOC</div>
          </div>
        </div>

        {groups.map((grp) => (
          <div key={grp}>
            <div className="nav-section-label">{grp}</div>
            {NAV_ITEMS.filter((i) => i.group === grp).map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.id}
                  className={`nav-btn ${activeTab === item.id ? "active" : ""}`}
                  onClick={() => setActiveTab(item.id)}
                >
                  <Icon size={15} />
                  <span style={{ flex: 1 }}>{item.label}</span>
                  <span className="nav-code">{item.code}</span>
                </button>
              );
            })}
          </div>
        ))}
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div>
            <div style={{ fontSize: 11, color: "#5eead4", fontWeight: 600 }}>
              MODULE {currentNav.code} • ACTIVE DEFENSE
            </div>
            <h1 style={{ margin: "2px 0 0", fontSize: 18, fontWeight: 700 }}>{currentNav.label}</h1>
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: 8,
                padding: "6px 12px",
                borderRadius: 999,
                background: "var(--bg-elevated)",
                border: "1px solid var(--border-subtle)",
                fontSize: 12,
              }}
            >
              <span className="pulse-dot" style={{ background: wsConnected ? "#22c55e" : "#eab308" }} />
              <span>{wsConnected ? "WebSocket Live Stream" : "Connecting Stream..."}</span>
            </div>
            <button className="btn btn-sm" onClick={() => setActiveTab("alerts")}>
              <Activity size={13} color="#14b8a6" /> Alert Queue
            </button>
          </div>
        </header>

        <main className="content-wrap">{renderPage()}</main>
      </div>

      <LiveAlertToast
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.toastId !== id))}
      />
    </div>
  );
}
