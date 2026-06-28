export interface UrlAnalysisResult {
  url: string;
  riskScore: number;
  riskLevel: "safe" | "low" | "medium" | "high" | "critical";
  flags: Flag[];
  domainInfo: DomainInfo;
  virusTotal?: VirusTotalResult;
  scanTime: Date;
}

export interface Flag {
  type: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  description: string;
}

export interface DomainInfo {
  domain: string;
  tld: string;
  subdomain: string;
  hasIp: boolean;
  isHttps: boolean;
  port?: number;
  path: string;
  queryParams: number;
}

export interface VirusTotalResult {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  total: number;
}

const SUSPICIOUS_TLDS = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".loan", ".work", ".date", ".win"];
const PHISHING_KEYWORDS = ["login", "signin", "verify", "account", "update", "secure", "banking", "paypal", "amazon", "apple", "microsoft", "google", "facebook", "netflix", "confirm", "suspended", "unusual", "alert", "password", "credential"];
const LEGITIMATE_DOMAINS = ["google.com", "facebook.com", "amazon.com", "apple.com", "microsoft.com", "paypal.com", "netflix.com", "twitter.com", "instagram.com", "linkedin.com"];

function extractDomainInfo(url: string): DomainInfo {
  try {
    const parsed = new URL(url.startsWith("http") ? url : `https://${url}`);
    const hostParts = parsed.hostname.split(".");
    const tld = `.${hostParts.slice(-1)[0]}`;
    const domain = hostParts.slice(-2).join(".");
    const subdomain = hostParts.length > 2 ? hostParts.slice(0, -2).join(".") : "";
    const hasIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname);
    const port = parsed.port ? parseInt(parsed.port) : undefined;
    const queryParams = parsed.searchParams.size;

    return {
      domain,
      tld,
      subdomain,
      hasIp,
      isHttps: parsed.protocol === "https:",
      port,
      path: parsed.pathname,
      queryParams,
    };
  } catch {
    return { domain: url, tld: "", subdomain: "", hasIp: false, isHttps: false, path: "", queryParams: 0 };
  }
}

function checkTyposquatting(domain: string): string | null {
  const homoglyphs: Record<string, string> = { "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "rn": "m", "vv": "w" };

  for (const legit of LEGITIMATE_DOMAINS) {
    const legitName = legit.split(".")[0];
    let normalized = domain.split(".")[0];
    for (const [fake, real] of Object.entries(homoglyphs)) {
      normalized = normalized.replaceAll(fake, real);
    }
    if (normalized === legitName && domain !== legit && !domain.endsWith(`.${legit}`)) {
      return legit;
    }
    const distance = levenshtein(domain.split(".")[0], legitName);
    if (distance === 1 && domain !== legit) return legit;
  }
  return null;
}

function levenshtein(a: string, b: string): number {
  const dp = Array.from({ length: a.length + 1 }, (_, i) =>
    Array.from({ length: b.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0))
  );
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[a.length][b.length];
}

export function analyzeUrl(url: string): Omit<UrlAnalysisResult, "virusTotal"> {
  const flags: Flag[] = [];
  let riskScore = 0;
  const domainInfo = extractDomainInfo(url);

  // IP address used instead of domain
  if (domainInfo.hasIp) {
    flags.push({ type: "IP Address URL", severity: "high", description: "URL uses an IP address instead of a domain name — common in phishing attacks" });
    riskScore += 30;
  }

  // No HTTPS
  if (!domainInfo.isHttps) {
    flags.push({ type: "No HTTPS", severity: "medium", description: "Connection is not encrypted — credentials could be intercepted" });
    riskScore += 15;
  }

  // Suspicious TLD
  if (SUSPICIOUS_TLDS.some(tld => domainInfo.tld === tld)) {
    flags.push({ type: "Suspicious TLD", severity: "medium", description: `The TLD "${domainInfo.tld}" is commonly used in phishing campaigns` });
    riskScore += 20;
  }

  // Phishing keywords in URL
  const urlLower = url.toLowerCase();
  const foundKeywords = PHISHING_KEYWORDS.filter(kw => urlLower.includes(kw));
  if (foundKeywords.length > 0) {
    flags.push({ type: "Phishing Keywords", severity: "medium", description: `Suspicious keywords detected: ${foundKeywords.slice(0, 3).join(", ")}` });
    riskScore += Math.min(foundKeywords.length * 8, 25);
  }

  // Typosquatting
  const typosquat = checkTyposquatting(domainInfo.domain);
  if (typosquat) {
    flags.push({ type: "Typosquatting", severity: "critical", description: `Domain appears to impersonate "${typosquat}" — classic phishing technique` });
    riskScore += 40;
  }

  // Excessive subdomains
  const subdomainCount = domainInfo.subdomain ? domainInfo.subdomain.split(".").length : 0;
  if (subdomainCount >= 3) {
    flags.push({ type: "Excessive Subdomains", severity: "medium", description: `${subdomainCount} subdomain levels detected — used to disguise malicious domains` });
    riskScore += 15;
  }

  // Legitimate brand in subdomain
  const legitInSub = LEGITIMATE_DOMAINS.some(d => domainInfo.subdomain.includes(d.split(".")[0]));
  if (legitInSub && !LEGITIMATE_DOMAINS.includes(domainInfo.domain)) {
    flags.push({ type: "Brand in Subdomain", severity: "high", description: "A legitimate brand name appears in the subdomain to deceive users" });
    riskScore += 35;
  }

  // Excessive query params
  if (domainInfo.queryParams > 5) {
    flags.push({ type: "Excessive Parameters", severity: "low", description: `${domainInfo.queryParams} URL parameters — may be used for tracking or obfuscation` });
    riskScore += 10;
  }

  // Long URL
  if (url.length > 100) {
    flags.push({ type: "Long URL", severity: "low", description: `URL is ${url.length} characters — long URLs are often used to hide malicious destinations` });
    riskScore += 8;
  }

  // Non-standard port
  if (domainInfo.port && ![80, 443].includes(domainInfo.port)) {
    flags.push({ type: "Non-Standard Port", severity: "medium", description: `Non-standard port ${domainInfo.port} detected` });
    riskScore += 15;
  }

  // URL shortener
  const shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "short.io"];
  if (shorteners.some(s => domainInfo.domain === s)) {
    flags.push({ type: "URL Shortener", severity: "medium", description: "URL shorteners hide the real destination — common in phishing" });
    riskScore += 20;
  }

  if (flags.length === 0) {
    flags.push({ type: "No Issues Detected", severity: "info", description: "No obvious phishing indicators found in static analysis" });
  }

  riskScore = Math.min(riskScore, 100);

  let riskLevel: UrlAnalysisResult["riskLevel"] = "safe";
  if (riskScore >= 80) riskLevel = "critical";
  else if (riskScore >= 60) riskLevel = "high";
  else if (riskScore >= 40) riskLevel = "medium";
  else if (riskScore >= 20) riskLevel = "low";

  return { url, riskScore, riskLevel, flags, domainInfo, scanTime: new Date() };
}