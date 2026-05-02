// =============================================================
// InboxIntel — Shared Type Definitions (v2)
// =============================================================

export type Severity = 'Low' | 'Medium' | 'High' | 'Critical';
export type AuthResult = 'Pass' | 'Fail' | 'Softfail' | 'Missing' | 'Unknown';
export type DomainStatus = 'Legitimate' | 'Suspicious' | 'Unknown';
export type LinkRiskLevel = 'Safe' | 'Suspicious' | 'Malicious';
export type FinalResult = 'Safe' | 'Suspicious' | 'High Risk';

export interface SuspiciousReason {
  reason: string;
  severity: Severity;
  explanation: string;
}

export interface LinkAnalysisItem {
  url: string;
  displayText: string;
  actualUrl: string;
  domain: string;
  isHttps: boolean;
  isShortened: boolean;
  isIpBased: boolean;
  isMismatched: boolean;
  isObfuscated: boolean;
  senderDomainMatch: boolean;
  riskLevel: LinkRiskLevel;
  reasons: string[];
}

export interface DomainAnalysis {
  senderDomain: string;
  domainStatus: DomainStatus;
  spfResult: AuthResult;
  dkimResult: AuthResult;
  dmarcResult: AuthResult;
  mxRecordStatus: 'Valid' | 'Invalid' | 'Unknown';
  domainRiskScore: number;
  domainReason: string;
}

export interface PdfStyle {
  headingColor: 'green' | 'red';
  headingHex: string;
}

export interface LinkAnalysisSummary {
  totalLinksFound: number;
  safeLinks: LinkAnalysisItem[];
  suspiciousLinks: LinkAnalysisItem[];
  maliciousLinks: LinkAnalysisItem[];
}

export interface SecurityStatus {
  inputSanitization: boolean;
  xssProtection: boolean;
  ssrfProtection: boolean;
  fileUploadProtection: boolean;
  secureHeadersEnabled: boolean;
}

export interface AnalysisResult {
  // Core result
  finalResult: FinalResult;
  threatScore: number;
  summary: string;
  /** Whether to show the suspicious reasons section in UI/PDF */
  showSuspiciousSection: boolean;
  /** Shown when email is Safe */
  safeSummary: string;

  // Detailed sections
  suspiciousReasons: SuspiciousReason[];
  domainAnalysis: DomainAnalysis;
  /** Full structured link analysis */
  linkAnalysisSummary: LinkAnalysisSummary;
  /** Flat list for backward compat / PDF */
  linkAnalysis: LinkAnalysisItem[];
  pdfStyle: PdfStyle;
  securityStatus: SecurityStatus;

  // Legacy fields (kept for backward compat)
  verdict: string;
  spamCategory: string;
  sender: string;
  receiver: string;
  timestamp: string;
  subject: string;
  originIp: string;
  senderDomain: string;
  headers: Record<string, any>;
  suspiciousKeywords: string[];
  suspiciousLinks: Array<{ url: string; reason: string }>;
  attachments: Array<{ filename: string; extension: string; isRisky: boolean }>;
  headerFindings: string[];
  recommendations: string[];
}
