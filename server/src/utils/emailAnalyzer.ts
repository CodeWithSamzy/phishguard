export interface EmailAnalysisResult {
  riskScore: number;
  riskLevel: "safe" | "low" | "medium" | "high" | "critical";
  flags: EmailFlag[];
  headers: ParsedHeaders;
  scanTime: Date;
}

export interface EmailFlag {
  type: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  description: string;
}

export interface ParsedHeaders {
  from?: string;
  replyTo?: string;
  returnPath?: string;
  spf?: string;
  dkim?: string;
  dmarc?: string;
  xMailer?: string;
  receivedCount: number;
}

function parseHeaders(raw: string): ParsedHeaders {
  const lines = raw.split("\n").map(l => l.trim());
  const get = (key: string) => {
    const line = lines.find(l => l.toLowerCase().startsWith(key.toLowerCase() + ":"));
    return line ? line.substring(key.length + 1).trim() : undefined;
  };

  const receivedCount = lines.filter(l => l.toLowerCase().startsWith("received:")).length;
  const authResults = get("Authentication-Results") || "";

  const spfMatch = authResults.match(/spf=(\w+)/i);
  const dkimMatch = authResults.match(/dkim=(\w+)/i);
  const dmarcMatch = authResults.match(/dmarc=(\w+)/i);

  return {
    from: get("From"),
    replyTo: get("Reply-To"),
    returnPath: get("Return-Path"),
    spf: spfMatch?.[1],
    dkim: dkimMatch?.[1],
    dmarc: dmarcMatch?.[1],
    xMailer: get("X-Mailer"),
    receivedCount,
  };
}

export function analyzeEmail(rawHeaders: string): EmailAnalysisResult {
  const flags: EmailFlag[] = [];
  let riskScore = 0;
  const headers = parseHeaders(rawHeaders);

  // SPF check
  if (!headers.spf) {
    flags.push({ type: "SPF Missing", severity: "medium", description: "No SPF record found — sender domain cannot be verified" });
    riskScore += 15;
  } else if (headers.spf !== "pass") {
    flags.push({ type: `SPF ${headers.spf.toUpperCase()}`, severity: "high", description: `SPF check ${headers.spf} — email may not be from the claimed sender` });
    riskScore += 30;
  }

  // DKIM check
  if (!headers.dkim) {
    flags.push({ type: "DKIM Missing", severity: "medium", description: "No DKIM signature found — email integrity cannot be verified" });
    riskScore += 15;
  } else if (headers.dkim !== "pass") {
    flags.push({ type: `DKIM ${headers.dkim.toUpperCase()}`, severity: "high", description: `DKIM check ${headers.dkim} — email may have been tampered with` });
    riskScore += 30;
  }

  // DMARC check
  if (!headers.dmarc) {
    flags.push({ type: "DMARC Missing", severity: "medium", description: "No DMARC policy found — domain has no email authentication policy" });
    riskScore += 10;
  } else if (headers.dmarc !== "pass") {
    flags.push({ type: `DMARC ${headers.dmarc.toUpperCase()}`, severity: "high", description: `DMARC check ${headers.dmarc}` });
    riskScore += 25;
  }

  // Reply-To mismatch
  if (headers.from && headers.replyTo) {
    const fromDomain = headers.from.match(/@([\w.-]+)/)?.[1];
    const replyDomain = headers.replyTo.match(/@([\w.-]+)/)?.[1];
    if (fromDomain && replyDomain && fromDomain !== replyDomain) {
      flags.push({ type: "Reply-To Mismatch", severity: "high", description: `From domain (${fromDomain}) differs from Reply-To domain (${replyDomain}) — classic phishing tactic` });
      riskScore += 35;
    }
  }

  // Return-Path mismatch
  if (headers.from && headers.returnPath) {
    const fromDomain = headers.from.match(/@([\w.-]+)/)?.[1];
    const returnDomain = headers.returnPath.match(/@([\w.-]+)/)?.[1];
    if (fromDomain && returnDomain && fromDomain !== returnDomain) {
      flags.push({ type: "Return-Path Mismatch", severity: "high", description: `From domain differs from Return-Path — indicates spoofing` });
      riskScore += 30;
    }
  }

  // Suspicious mailer
  if (headers.xMailer) {
    const suspiciousMailers = ["massmailer", "bulk", "php", "sendblast"];
    if (suspiciousMailers.some(m => headers.xMailer!.toLowerCase().includes(m))) {
      flags.push({ type: "Suspicious Mailer", severity: "medium", description: `Suspicious X-Mailer: ${headers.xMailer}` });
      riskScore += 20;
    }
  }

  // Excessive hops
  if (headers.receivedCount > 8) {
    flags.push({ type: "Excessive Hops", severity: "low", description: `Email passed through ${headers.receivedCount} mail servers — unusually high` });
    riskScore += 10;
  }

  if (flags.length === 0) {
    flags.push({ type: "All Checks Passed", severity: "info", description: "Email authentication checks passed successfully" });
  }

  riskScore = Math.min(riskScore, 100);
  let riskLevel: EmailAnalysisResult["riskLevel"] = "safe";
  if (riskScore >= 80) riskLevel = "critical";
  else if (riskScore >= 60) riskLevel = "high";
  else if (riskScore >= 40) riskLevel = "medium";
  else if (riskScore >= 20) riskLevel = "low";

  return { riskScore, riskLevel, flags, headers, scanTime: new Date() };
}