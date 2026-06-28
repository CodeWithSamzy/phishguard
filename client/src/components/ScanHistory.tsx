import { Clock, Link, Mail, Trash2 } from "lucide-react";
import type { ScanHistoryItem } from "../types/index";
import RiskBadge from "./RiskBadge";

interface Props {
  history: ScanHistoryItem[];
  onClear: () => void;
  onSelect: (item: ScanHistoryItem) => void;
}

export default function ScanHistory({ history, onClear, onSelect }: Props) {
  if (history.length === 0) return null;

  return (
    <div style={s.wrap}>
      <div style={s.header}>
        <div style={s.headerLeft}>
          <Clock size={13} color="#6E6E73" />
          <span style={s.title}>Recent Scans</span>
          <span style={s.count}>{history.length}</span>
        </div>
        <button onClick={onClear} style={s.clearBtn}>
          <Trash2 size={11} /> Clear
        </button>
      </div>
      <div style={s.list}>
        {history.map(item => (
          <div key={item.id} onClick={() => onSelect(item)} style={s.item}>
            <div style={{ color: "#AEAEB2", flexShrink: 0 }}>
              {item.type === "url" ? <Link size={13} /> : <Mail size={13} />}
            </div>
            <div style={s.itemInfo}>
              <div className="mono" style={s.itemInput}>{item.input}</div>
              <div style={s.itemTime}>{new Date(item.scanTime).toLocaleTimeString()}</div>
            </div>
            <RiskBadge level={item.riskLevel as any} />
          </div>
        ))}
      </div>
    </div>
  );
}

const s: Record<string, React.CSSProperties> = {
  wrap: { background: "#F5F5F7", border: "1px solid #D2D2D7", borderRadius: "12px", overflow: "hidden" },
  header: { display: "flex", justifyContent: "space-between", alignItems: "center", padding: "0.75rem 1rem", borderBottom: "1px solid #E5E5EA", background: "#FFFFFF" },
  headerLeft: { display: "flex", alignItems: "center", gap: "0.5rem" },
  title: { fontSize: "0.82rem", color: "#1D1D1F", fontWeight: 600, fontFamily: "Inter, sans-serif" },
  count: { fontSize: "0.68rem", color: "#6E6E73", background: "#E8E8ED", padding: "0.1rem 0.45rem", borderRadius: "10px" },
  clearBtn: { display: "flex", alignItems: "center", gap: "0.3rem", fontSize: "0.72rem", color: "#6E6E73", background: "transparent", border: "none", cursor: "pointer", fontFamily: "Inter, sans-serif" },
  list: { maxHeight: "180px", overflowY: "auto" as const },
  item: { display: "flex", alignItems: "center", gap: "0.75rem", padding: "0.65rem 1rem", borderBottom: "1px solid #F5F5F7", cursor: "pointer", background: "#FFFFFF", transition: "background 0.15s" },
  itemInfo: { flex: 1, minWidth: 0 },
  itemInput: { fontSize: "0.75rem", color: "#1D1D1F", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" as const },
  itemTime: { fontSize: "0.65rem", color: "#AEAEB2", marginTop: "0.1rem" },
};