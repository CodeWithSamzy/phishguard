type RiskLevel = "safe" | "low" | "medium" | "high" | "critical";

const CONFIG: Record<RiskLevel, { color: string; bg: string; border: string; label: string }> = {
  safe:     { color: "#34C759", bg: "#EDFAF1", border: "#34C759", label: "Safe" },
  low:      { color: "#0066CC", bg: "#E8F0FB", border: "#0066CC", label: "Low Risk" },
  medium:   { color: "#B87500", bg: "#FFFBEB", border: "#FFCC00", label: "Medium Risk" },
  high:     { color: "#C45000", bg: "#FFF5E6", border: "#FF9500", label: "High Risk" },
  critical: { color: "#FF3B30", bg: "#FFF0EF", border: "#FF3B30", label: "Critical" },
};

export default function RiskBadge({ level, large }: { level: RiskLevel; large?: boolean }) {
  const c = CONFIG[level];
  return (
    <span style={{
      display: "inline-flex",
      alignItems: "center",
      fontSize: large ? "0.8rem" : "0.68rem",
      fontWeight: 600,
      padding: large ? "0.35rem 0.85rem" : "0.2rem 0.6rem",
      borderRadius: "20px",
      border: `1px solid ${c.border}`,
      background: c.bg,
      color: c.color,
      fontFamily: "Inter, sans-serif",
      letterSpacing: "0.01em",
    }}>
      {c.label}
    </span>
  );
}