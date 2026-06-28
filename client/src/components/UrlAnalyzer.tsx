import { useState } from "react";
import { Link, Search, Shield, CheckCircle, AlertTriangle, XCircle } from "lucide-react";
import toast from "react-hot-toast";
import { analyzeAPI } from "../lib/api";
import type { UrlAnalysisResult, ScanHistoryItem } from "../types/index";
import RiskBadge from "./RiskBadge";

const SEV_COLORS = {
  info: "#AEAEB2", low: "#0066CC", medium: "#B87500", high: "#C45000", critical: "#FF3B30",
};
const SEV_BG = {
  info: "#F5F5F7", low: "#E8F0FB", medium: "#FFFBEB", high: "#FFF5E6", critical: "#FFF0EF",
};
const SEV_ICONS = {
  info: <CheckCircle size={13} color="#AEAEB2" />,
  low: <CheckCircle size={13} color="#0066CC" />,
  medium: <AlertTriangle size={13} color="#B87500" />,
  high: <AlertTriangle size={13} color="#C45000" />,
  critical: <XCircle size={13} color="#FF3B30" />,
};

interface Props { onScan: (item: ScanHistoryItem) => void; }

export default function UrlAnalyzer({ onScan }: Props) {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<UrlAnalysisResult | null>(null);

  const handleScan = async () => {
    if (!url) { toast.error("Enter a URL to analyze"); return; }
    setLoading(true); setResult(null);
    try {
      const res = await analyzeAPI.url(url);
      setResult(res.data);
      onScan({ id: crypto.randomUUID(), type: "url", input: url, riskLevel: res.data.riskLevel, riskScore: res.data.riskScore, scanTime: new Date() });
      toast.success("Analysis complete");
    } catch (err: any) {
      toast.error(err.response?.data?.error || "Analysis failed");
    } finally { setLoading(false); }
  };

  const riskColor = result ? ({ safe: "#34C759", low: "#0066CC", medium: "#B87500", high: "#C45000", critical: "#FF3B30" }[result.riskLevel]) : "#D2D2D7";

  return (
    <div style={s.wrap}>
      <div style={s.intro}>
        <div style={s.iconWrap}><Link size={18} color="#0066CC" /></div>
        <div>
          <div className="display" style={s.title}>URL Phishing Analyzer</div>
          <div style={s.sub}>Detect phishing URLs using heuristics, pattern matching & VirusTotal</div>
        </div>
      </div>

      <div style={s.inputRow}>
        <input
          placeholder="https://suspicious-site.com/login"
          value={url}
          onChange={e => setUrl(e.target.value)}
          onKeyDown={e => e.key === "Enter" && handleScan()}
          style={s.input}
        />
        <button onClick={handleScan} disabled={loading} style={s.btn}>
          {loading
            ? <span className="spinner" style={{ display: "inline-block", width: 14, height: 14, border: "2px solid #fff", borderTopColor: "transparent", borderRadius: "50%" }} />
            : <><Search size={14} /> Analyze</>}
        </button>
      </div>

      {result && (
        <div className="fade-in" style={s.results}>
          {/* Score card */}
          <div style={{ ...s.scoreCard, borderTop: `3px solid ${riskColor}` }}>
            <div style={s.scoreLeft}>
              <div style={{ fontFamily: "Space Grotesk, sans-serif", fontSize: "3rem", fontWeight: 700, color: riskColor, lineHeight: 1 }}>{result.riskScore}</div>
              <div style={{ fontSize: "0.65rem", color: "#6E6E73", marginTop: "0.25rem", letterSpacing: "0.08em", textTransform: "uppercase" as const }}>Risk Score</div>
            </div>
            <div style={{ flex: 1 }}>
              <div style={s.scoreBar}>
                <div style={{ height: "100%", width: `${result.riskScore}%`, background: riskColor, borderRadius: "4px", transition: "width 0.8s ease" }} />
              </div>
              <div style={{ marginTop: "0.75rem" }}><RiskBadge level={result.riskLevel} large /></div>
              <div className="mono" style={{ fontSize: "0.72rem", color: "#6E6E73", marginTop: "0.5rem", wordBreak: "break-all" as const }}>
                {result.url.length > 60 ? result.url.slice(0, 60) + "..." : result.url}
              </div>
            </div>
            <div style={s.metaCol}>
              {[
                { label: "HTTPS", value: result.domainInfo.isHttps ? "✓ Secure" : "✗ Insecure", color: result.domainInfo.isHttps ? "#34C759" : "#FF3B30" },
                { label: "Domain", value: result.domainInfo.domain },
                { label: "TLD", value: result.domainInfo.tld || "N/A" },
                { label: "IP URL", value: result.domainInfo.hasIp ? "✗ Yes" : "✓ No", color: result.domainInfo.hasIp ? "#FF3B30" : "#34C759" },
              ].map(({ label, value, color }) => (
                <div key={label} style={s.metaItem}>
                  <span style={s.metaLabel}>{label}</span>
                  <span style={{ fontSize: "0.8rem", color: color || "#1D1D1F", fontWeight: 500 }}>{value}</span>
                </div>
              ))}
            </div>
          </div>

          {/* VirusTotal */}
          {result.virusTotal && (
            <div style={s.vtCard}>
              <div style={s.cardHeader}>
                <Shield size={14} color="#0066CC" />
                <span style={s.cardTitle}>VirusTotal</span>
                <span style={s.cardSub}>{result.virusTotal.total} engines</span>
              </div>
              <div style={s.vtGrid}>
                {[
                  { label: "Malicious", value: result.virusTotal.malicious, color: "#FF3B30", bg: "#FFF0EF" },
                  { label: "Suspicious", value: result.virusTotal.suspicious, color: "#C45000", bg: "#FFF5E6" },
                  { label: "Harmless", value: result.virusTotal.harmless, color: "#34C759", bg: "#EDFAF1" },
                  { label: "Undetected", value: result.virusTotal.undetected, color: "#6E6E73", bg: "#F5F5F7" },
                ].map(({ label, value, color, bg }) => (
                  <div key={label} style={{ ...s.vtItem, background: bg }}>
                    <div style={{ fontFamily: "Space Grotesk, sans-serif", fontSize: "1.5rem", fontWeight: 700, color }}>{value}</div>
                    <div style={{ fontSize: "0.68rem", color: "#6E6E73", marginTop: "0.15rem" }}>{label}</div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Flags */}
          <div style={s.section}>
            <div style={s.sectionHeader}>Detection Flags <span style={s.sectionCount}>{result.flags.length}</span></div>
            {result.flags.map((flag, i) => (
              <div key={i} style={{ ...s.flagItem, background: SEV_BG[flag.severity], borderLeft: `3px solid ${SEV_COLORS[flag.severity]}` }}>
                <div style={s.flagTop}>
                  {SEV_ICONS[flag.severity]}
                  <span style={{ fontWeight: 600, fontSize: "0.85rem", color: SEV_COLORS[flag.severity] }}>{flag.type}</span>
                  <span style={{ marginLeft: "auto", fontSize: "0.65rem", color: SEV_COLORS[flag.severity], fontWeight: 600, textTransform: "uppercase" as const }}>{flag.severity}</span>
                </div>
                <div style={{ fontSize: "0.8rem", color: "#6E6E73", marginTop: "0.2rem" }}>{flag.description}</div>
              </div>
            ))}
          </div>

          {/* Domain breakdown */}
          <div style={s.domainCard}>
            <div style={s.cardHeader}><span style={s.cardTitle}>URL Breakdown</span></div>
            <div style={s.domainGrid}>
              {[
                { label: "Full URL", value: result.url },
                { label: "Domain", value: result.domainInfo.domain },
                { label: "Subdomain", value: result.domainInfo.subdomain || "None" },
                { label: "Path", value: result.domainInfo.path || "/" },
                { label: "Query Params", value: String(result.domainInfo.queryParams) },
                { label: "TLD", value: result.domainInfo.tld || "N/A" },
              ].map(({ label, value }) => (
                <div key={label} style={s.domainItem}>
                  <div style={s.metaLabel}>{label}</div>
                  <div className="mono" style={{ fontSize: "0.78rem", color: "#1D1D1F", wordBreak: "break-all" as const }}>{value}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

const s: Record<string, React.CSSProperties> = {
  wrap: { display: "flex", flexDirection: "column", gap: "1.5rem" },
  intro: { display: "flex", gap: "0.85rem", alignItems: "flex-start" },
  iconWrap: { width: 38, height: 38, borderRadius: "10px", background: "#E8F0FB", display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0 },
  title: { fontSize: "1rem", fontWeight: 700, color: "#1D1D1F" },
  sub: { fontSize: "0.82rem", color: "#6E6E73", marginTop: "0.15rem" },
  inputRow: { display: "flex", gap: "0.65rem" },
  input: { flex: 1, background: "#FFFFFF", border: "1px solid #D2D2D7", borderRadius: "8px", padding: "0.75rem 1rem", color: "#1D1D1F", fontSize: "0.9rem", outline: "none", fontFamily: "Inter, sans-serif", boxShadow: "0 1px 3px rgba(0,0,0,0.06)" },
  btn: { display: "flex", alignItems: "center", gap: "0.4rem", background: "#0066CC", color: "#FFF", border: "none", borderRadius: "8px", padding: "0.75rem 1.25rem", fontFamily: "Inter, sans-serif", fontWeight: 600, fontSize: "0.875rem", cursor: "pointer", whiteSpace: "nowrap" as const, boxShadow: "0 1px 3px rgba(0,102,204,0.3)" },
  results: { display: "flex", flexDirection: "column" as const, gap: "1rem" },
  scoreCard: { display: "flex", gap: "1.5rem", background: "#FFFFFF", border: "1px solid #D2D2D7", borderRadius: "12px", padding: "1.5rem", flexWrap: "wrap" as const, boxShadow: "0 1px 3px rgba(0,0,0,0.06)" },
  scoreLeft: { textAlign: "center" as const, minWidth: "70px" },
  scoreBar: { height: "6px", background: "#E8E8ED", borderRadius: "3px", overflow: "hidden" },
  metaCol: { display: "flex", flexDirection: "column" as const, gap: "0.6rem", minWidth: "150px" },
  metaItem: { display: "flex", flexDirection: "column" as const, gap: "0.1rem" },
  metaLabel: { fontSize: "0.62rem", color: "#AEAEB2", letterSpacing: "0.1em", textTransform: "uppercase" as const, fontFamily: "Inter, sans-serif", fontWeight: 600 },
  vtCard: { background: "#FFFFFF", border: "1px solid #D2D2D7", borderRadius: "12px", padding: "1.25rem", boxShadow: "0 1px 3px rgba(0,0,0,0.06)" },
  cardHeader: { display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "1rem" },
  cardTitle: { fontSize: "0.9rem", fontWeight: 600, color: "#1D1D1F" },
  cardSub: { fontSize: "0.72rem", color: "#6E6E73", marginLeft: "0.25rem" },
  vtGrid: { display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: "0.65rem" },
  vtItem: { textAlign: "center" as const, borderRadius: "8px", padding: "0.85rem 0.5rem" },
  section: { display: "flex", flexDirection: "column" as const, gap: "0.5rem" },
  sectionHeader: { fontSize: "0.9rem", fontWeight: 600, color: "#1D1D1F", display: "flex", alignItems: "center", gap: "0.5rem" },
  sectionCount: { fontSize: "0.72rem", color: "#6E6E73", background: "#E8E8ED", padding: "0.1rem 0.45rem", borderRadius: "10px", fontWeight: 400 },
  flagItem: { borderRadius: "0 8px 8px 0", padding: "0.85rem 1rem", display: "flex", flexDirection: "column" as const, gap: "0.2rem" },
  flagTop: { display: "flex", alignItems: "center", gap: "0.5rem" },
  domainCard: { background: "#FFFFFF", border: "1px solid #D2D2D7", borderRadius: "12px", padding: "1.25rem", boxShadow: "0 1px 3px rgba(0,0,0,0.06)" },
  domainGrid: { display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: "0.85rem", marginTop: "0.75rem" },
  domainItem: { display: "flex", flexDirection: "column" as const, gap: "0.25rem" },
};