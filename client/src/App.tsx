import { useState } from "react";
import { Toaster } from "react-hot-toast";
import { Link, Mail, Fish } from "lucide-react";
import UrlAnalyzer from "./components/UrlAnalyzer";
import EmailAnalyzer from "./components/EmailAnalyzer";
import ScanHistory from "./components/ScanHistory";
import { useMobile } from "./hooks/useMobile";
import type { ActiveTab, ScanHistoryItem } from "./types/index";

export default function App() {
  const [tab, setTab] = useState<ActiveTab>("url");
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);
  const isMobile = useMobile();

  const addToHistory = (item: ScanHistoryItem) => {
    setHistory(prev => [item, ...prev].slice(0, 20));
  };

  return (
    <div style={{ minHeight: "100vh", background: "#0A0A0A", display: "flex", flexDirection: "column" }}>
     <Toaster position="top-right" toastOptions={{
  style: { background: "#FFFFFF", color: "#1D1D1F", border: "1px solid #D2D2D7", fontFamily: "Inter, sans-serif", fontSize: "0.875rem", boxShadow: "0 4px 12px rgba(0,0,0,0.1)" },
  success: { iconTheme: { primary: "#34C759", secondary: "#FFFFFF" } },
  error: { iconTheme: { primary: "#FF3B30", secondary: "#FFFFFF" } },
}} />

      {/* Header */}
     <header style={{
  display: "flex", justifyContent: "space-between", alignItems: "center",
  padding: isMobile ? "0.85rem 1rem" : "0.85rem 1.5rem",
  background: "rgba(255,255,255,0.85)", backdropFilter: "blur(10px)",
  borderBottom: "1px solid #D2D2D7", position: "sticky" as const, top: 0, zIndex: 100,
}}>
  <div style={{ display: "flex", alignItems: "center", gap: "0.65rem" }}>
    <div style={{ width: 30, height: 30, borderRadius: "8px", background: "#E8F0FB", display: "flex", alignItems: "center", justifyContent: "center" }}>
      <Fish size={16} color="#0066CC" />
    </div>
    <span className="display" style={{ fontSize: "1.1rem", fontWeight: 700, color: "#1D1D1F" }}>PhishGuard</span>
    {!isMobile && (
      <span style={{ fontSize: "0.72rem", color: "#6E6E73", padding: "0.15rem 0.5rem", border: "1px solid #D2D2D7", borderRadius: "20px", background: "#F5F5F7" }}>
        Phishing Detection Engine
      </span>
    )}
  </div>
  {!isMobile && <span style={{ fontSize: "0.72rem", color: "#AEAEB2" }}>by CodeWithSamzy</span>}
</header>

      <div style={{
        display: "flex", flex: 1,
        flexDirection: isMobile ? "column" : "row",
      }}>
        {/* Sidebar */}
      <aside style={{
  width: isMobile ? "100%" : "220px",
  flexShrink: 0,
  background: "#F5F5F7",
  borderRight: isMobile ? "none" : "1px solid #D2D2D7",
  borderBottom: isMobile ? "1px solid #D2D2D7" : "none",
  padding: isMobile ? "0.75rem" : "1.25rem 0.75rem",
  display: "flex",
  flexDirection: isMobile ? "row" : "column" as const,
  gap: "0.5rem",
}}>
  {[
    { id: "url" as ActiveTab, label: "URL Analyzer", icon: <Link size={15} />, desc: "Detect phishing URLs" },
    { id: "email" as ActiveTab, label: "Email Analyzer", icon: <Mail size={15} />, desc: "Inspect email headers" },
  ].map(t => (
    <button
      key={t.id}
      onClick={() => setTab(t.id)}
      style={{
        display: "flex", alignItems: "center", gap: "0.65rem",
        padding: isMobile ? "0.6rem 0.85rem" : "0.75rem",
        borderRadius: "8px",
        border: "none",
        background: tab === t.id ? "#FFFFFF" : "transparent",
        cursor: "pointer", textAlign: "left" as const,
        flex: isMobile ? 1 : undefined,
        justifyContent: isMobile ? "center" : "flex-start",
        boxShadow: tab === t.id ? "0 1px 3px rgba(0,0,0,0.08)" : "none",
        transition: "all 0.15s",
      }}
    >
      <span style={{ color: tab === t.id ? "#0066CC" : "#AEAEB2" }}>{t.icon}</span>
      {!isMobile && (
        <div style={{ display: "flex", flexDirection: "column", gap: "0.1rem" }}>
          <div style={{ color: tab === t.id ? "#1D1D1F" : "#6E6E73", fontWeight: tab === t.id ? 600 : 400, fontSize: "0.875rem" }}>{t.label}</div>
          <div style={{ fontSize: "0.7rem", color: "#AEAEB2" }}>{t.desc}</div>
        </div>
      )}
      {isMobile && (
        <span style={{ color: tab === t.id ? "#1D1D1F" : "#6E6E73", fontWeight: tab === t.id ? 600 : 400, fontSize: "0.82rem" }}>{t.label}</span>
      )}
    </button>
  ))}
  {!isMobile && (
    <div style={{ marginTop: "auto", padding: "0.85rem", background: "#EBF0F5", border: "1px solid #D2D2D7", borderRadius: "10px" }}>
      <div style={{ fontSize: "0.72rem", fontWeight: 600, color: "#0066CC", marginBottom: "0.35rem" }}>⚠️ Educational Use</div>
      <div style={{ fontSize: "0.7rem", color: "#6E6E73", lineHeight: 1.5 }}>This tool is for security awareness and research purposes only.</div>
    </div>
  )}
</aside>

        {/* Main */}
       <main style={{ flex: 1, padding: isMobile ? "1.25rem 1rem" : "2rem", overflowY: "auto" as const, display: "flex", flexDirection: "column", gap: "1.5rem", background: "#F5F5F7" }}>          <ScanHistory
            history={history}
            onClear={() => setHistory([])}
            onSelect={(item) => setTab(item.type)}
          />
          {tab === "url" && <UrlAnalyzer onScan={addToHistory} />}
          {tab === "email" && <EmailAnalyzer onScan={addToHistory} />}
        </main>
      </div>
    </div>
  );
}