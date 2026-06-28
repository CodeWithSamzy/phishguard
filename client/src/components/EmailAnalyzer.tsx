import { useState } from "react";
import { Mail, Search, CheckCircle, AlertTriangle, XCircle } from "lucide-react";
import toast from "react-hot-toast";
import { analyzeAPI } from "../lib/api";
import type { EmailAnalysisResult, ScanHistoryItem } from "../types/index";
import RiskBadge from "./RiskBadge";

const SEV_COLORS = { info: "#AEAEB2", low: "#0066CC", medium: "#B87500", high: "#C45000", critical: "#FF3B30" };
const SEV_BG = { info: "#F5F5F7", low: "#E8F0FB", medium: "#FFFBEB", high: "#FFF5E6", critical: "#FFF0EF" };
const SEV_ICONS = {
  info: <CheckCircle size={13} color="#AEAEB2" />,
  low: <CheckCircle size={13} color="#0066CC" />,
  medium: <AlertTriangle size={13} color="#B87500" />,
  high: <AlertTriangle size={13} color="#C45000" />,
  critical: <XCircle size={13} color="#FF3B30" />,
};

const SAMPLE = `From: PayPal Security <security@paypa1.com>
Reply-To: support@malicious-domain.tk
Return-Path: bounce@different-domain.com
Subject: Your account has been suspended
Authentication-Results: spf=fail; dkim=fail; dmarc=fail
Received: from mail.sketchy.tk
Received: from relay.unknown.net
Received: from smtp.malicious.com
X-Mailer: MassMailer Pro`;

interface Props { onScan: (item: ScanHistoryItem) => void; }

export default function EmailAnalyzer({ onScan }: Props) {
  const [headers, setHeaders] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<EmailAnalysisResult | null>(null);

  const handleAnalyze = async () => {
    if (!headers) { toast.error("Paste email headers to analyze"); return; }
    setLoading(true); setResult(null);
    try {
      const res = await analyzeAPI.email(headers);
      setResult(res.data);
      onScan({ id: crypto.randomUUID(), type: "email", input: headers.split("\n")[0].slice(0, 60), riskLevel: res.data.riskLevel, riskScore: res.data.riskScore, scanTime: new Date() });
      toast.success("Analysis complete");
    } catch (err: any) {
      toast.error(err.response?.data?.error || "Analysis failed");
    } finally { setLoading(false); }
  };

  const riskColor = result ? ({ safe: "#34C759", low: "#0066CC", medium: "#B87500", high: "#C45000", critical: "#FF3B30" }[result.riskLevel]) : "#D2D2D7";

  const authStatus = (val?: string) => {
    if (!val) return { label: "Missing", color: "#FF3B30", bg: "#FFF0EF" };
    if (val === "pass") return { label: "Pass", color: "#34C759", bg: "#EDFAF1" };
    return { label: val.toUpperCase(), color: "#FF3B30", bg: "#FFF0EF" };
  };

  return (
    <div style={s.wrap}>
      <div style={s.intro}>
        <div style={s.iconWrap}><Mail size={18} color="#0066CC" /></div>
        <div>
          <div className="display" style={s.title}>Email Header Analyzer</div>
          <div style={s.sub}>Detect spoofing via SPF, DKIM, DMARC and header inconsistencies</div>
        </div>
      </div>

      <div style={s.textareaWrap}>
        <div style={s.textareaHeader}>
          <span style={s.label}>Email Headers</span>
          <button onClick={() => setHeaders(SAMPLE)} style={s.sampleBtn}>Load Sample</button>
        </div>
        <textarea
          placeholder={`From: sender@example.com\nAuthentication-Results: spf=pass; dkim=pass\n...`}
          value={headers}
          onChange={e => setHeaders(e.target.value)}
          style={s.textarea}
          rows={8}
        />
      </div>

      <button onClick={handleAnalyze} disabled={loading} style={s.btn}>
        {loading
          ? <span className="spinner" style={{ display: "inline-block", width: 14, height: 14, border: "2px solid #fff", borderTopColor: "transparent", borderRadius: "50%" }} />
          : <><Search size={14} /> Analyze Headers</>}
      </button>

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
                <div style={{ height: "100%", width: `${result.riskScore}%`, background: riskColor, borderRadius: "3px", transition: "width 0.8s ease" }} />
              </div>
              <div style={{ marginTop: "0.75rem" }}><RiskBadge level={result.riskLevel} large /></div>
            </div>
          </div>

          {/* Auth checks */}
          <div style={s.authGrid}>
            {[
              { label: "SPF", value: result.headers.spf, desc: "Sender Policy Framework" },
              { label: "DKIM", value: result.headers.dkim, desc: "DomainKeys Identified Mail" },
              { label: "DMARC", value: result.headers.dmarc, desc: "Domain-based Message Auth" },
            ].map(({ label, value, desc }) => {
              const st = authStatus(value);
              return (
                <div key={label} style={{ ...s.authCard, background: st.bg }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span style={{ fontWeight: 700, fontSize: "1rem", color: "#1D1D1F", fontFamily: "Space Grotesk, sans-serif" }}>{label}</span>
                    <span style={{ fontSize: "0.8rem", fontWeight: 600, color: st.color }}>{st.label}</span>
                  </div>
                  <div style={{ fontSize: "0.72rem", color: "#6E6E73", marginTop: "0.3rem" }}>{desc}</div>
                </div>
              );
            })}
          </div>

          {/* Parsed headers */}
          {(result.headers.from || result.headers.replyTo || result.headers.returnPath) && (
            <div style={s.parsedCard}>
              <div style={s.cardTitle}>Parsed Headers</div>
              {[
                { label: "From", value: result.headers.from },
                { label: "Reply-To", value: result.headers.replyTo },
                { label: "Return-Path", value: result.headers.returnPath },
                { label: "X-Mailer", value: result.headers.xMailer },
                { label: "Mail Hops", value: result.headers.receivedCount ? `${result.headers.receivedCount} servers` : undefined },
              ].filter(i => i.value).map(({ label, value }) => (
                <div key={label} style={s.parsedRow}>
                  <span style={s.label}>{label}</span>
                  <span className="mono" style={{ fontSize: "0.78rem", color: "#1D1D1F", wordBreak: "break-all" as const }}>{value}</span>
                </div>
              ))}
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
  textareaWrap: { display: "flex", flexDirection: "column" as const, gap: "0.5rem" },
  textareaHeader: { display: "flex", justifyContent: "space-between", alignItems: "center" },
  label: { fontSize: "0.78rem", color: "#6E6E73", fontWeight: 500 },
  sampleBtn: { fontSize: "0.72rem", padding: "0.25rem 0.65rem", background: "#E8F0FB", border: "1px solid #D2D2D7", borderRadius: "6px", color: "#0066CC", cursor: "pointer", fontFamily: "Inter, sans-serif", fontWeight: 500 },
  textarea: { background: "#FFFFFF", border: "1px solid #D2D2D7", borderRadius: "8px", padding: "0.85rem 1rem", color: "#1D1D1F", fontSize: "0.82rem", outline: "none", width: "100%", resize: "vertical" as const, fontFamily: "JetBrains Mono, monospace", lineHeight: 1.7, boxShadow: "0 1px 3px rgba(0,0,0,0.06)" },
  btn: { display: "flex", alignItems: "center", gap: "0.4rem", background: "#0066CC", color: "#FFF", border: "none", borderRadius: "8px", padding: "0.75rem 1.5rem", fontFamily: "Inter, sans-serif", fontWeight: 600, fontSize: "0.875rem", cursor: "pointer", alignSelf: "flex-start" as const, boxShadow: "0 1px 3px rgba(0,102,204,0.3)" },
  results: { display: "flex", flexDirection: "column" as const, gap: "1rem" },
  scoreCard: { display: "flex", gap: "1.5rem", background: "#FFFFFF", border: "1px solid #D2D2D7", borderRadius: "12px", padding: "1.5rem", flexWrap: "wrap" as const, alignItems: "center", boxShadow: "0 1px 3px rgba(0,0,0,0.06)" },
  scoreLeft: { textAlign: "center" as const },
  scoreBar: { height: "6px", background: "#E8E8ED", borderRadius: "3px", overflow: "hidden" },
  authGrid: { display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: "0.75rem" },
  authCard: { border: "1px solid #D2D2D7", borderRadius: "10px", padding: "1rem", boxShadow: "0 1px 2px rgba(0,0,0,0.04)" },
  parsedCard: { background: "#FFFFFF", border: "1px solid #D2D2D7", borderRadius: "12px", padding: "1.25rem", display: "flex", flexDirection: "column" as const, gap: "0.75rem", boxShadow: "0 1px 3px rgba(0,0,0,0.06)" },
  cardTitle: { fontSize: "0.9rem", fontWeight: 600, color: "#1D1D1F", marginBottom: "0.25rem" },
  parsedRow: { display: "flex", gap: "1rem", alignItems: "flex-start", paddingBottom: "0.6rem", borderBottom: "1px solid #F5F5F7" },
  section: { display: "flex", flexDirection: "column" as const, gap: "0.5rem" },
  sectionHeader: { fontSize: "0.9rem", fontWeight: 600, color: "#1D1D1F", display: "flex", alignItems: "center", gap: "0.5rem" },
  sectionCount: { fontSize: "0.72rem", color: "#6E6E73", background: "#E8E8ED", padding: "0.1rem 0.45rem", borderRadius: "10px", fontWeight: 400 },
  flagItem: { borderRadius: "0 8px 8px 0", padding: "0.85rem 1rem", display: "flex", flexDirection: "column" as const },
  flagTop: { display: "flex", alignItems: "center", gap: "0.5rem" },
};