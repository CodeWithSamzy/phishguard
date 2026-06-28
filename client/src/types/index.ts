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

export interface UrlAnalysisResult {
  url: string;
  riskScore: number;
  riskLevel: "safe" | "low" | "medium" | "high" | "critical";
  flags: Flag[];
  domainInfo: DomainInfo;
  virusTotal?: VirusTotalResult;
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

export interface EmailAnalysisResult {
  riskScore: number;
  riskLevel: "safe" | "low" | "medium" | "high" | "critical";
  flags: EmailFlag[];
  headers: ParsedHeaders;
  scanTime: Date;
}

export interface ScanHistoryItem {
  id: string;
  type: "url" | "email";
  input: string;
  riskLevel: string;
  riskScore: number;
  scanTime: Date;
}

export type ActiveTab = "url" | "email";