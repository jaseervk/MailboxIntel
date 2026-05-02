// =============================================================
// InboxIntel — Suspicious Reason Builder
// =============================================================
// Gathers all detected signals and converts them into a
// structured list of SuspiciousReason objects with severity
// ratings and human-readable explanations.
// =============================================================

import { DomainAnalysis, LinkAnalysisItem, Severity, SuspiciousReason } from './types';

// ---------------------------------------------------------------------------
// Keyword banks
// ---------------------------------------------------------------------------

const PHISHING_KEYWORDS: Array<{ kw: string; severity: Severity }> = [
  { kw: 'verify your account',        severity: 'High' },
  { kw: 'account suspended',          severity: 'High' },
  { kw: 'login immediately',          severity: 'High' },
  { kw: 'password expired',           severity: 'Medium' },
  { kw: 'click here to reset',        severity: 'High' },
  { kw: 'unusual login activity',     severity: 'High' },
  { kw: 'update your billing',        severity: 'Medium' },
  { kw: 'payment failed',             severity: 'Medium' },
  { kw: 'action required',            severity: 'Medium' },
  { kw: 'immediate attention required',severity: 'High' },
  { kw: 'wallet compromise',          severity: 'Critical' },
  { kw: 'enter your password',        severity: 'Critical' },
  { kw: 'confirm your identity',      severity: 'High' },
  { kw: 'your account will be closed',severity: 'High' },
  { kw: 'we have limited your account',severity: 'High' },
  { kw: 'suspended your account',     severity: 'High' },
  { kw: 'access has been restricted', severity: 'Medium' },
];

const FINANCIAL_SCAM_KEYWORDS: Array<{ kw: string; severity: Severity }> = [
  { kw: 'lottery',            severity: 'High' },
  { kw: 'prize',              severity: 'Medium' },
  { kw: 'claim your reward',  severity: 'High' },
  { kw: 'wire transfer',      severity: 'Critical' },
  { kw: 'bitcoin',            severity: 'Medium' },
  { kw: 'western union',      severity: 'High' },
  { kw: 'inheritance',        severity: 'High' },
  { kw: 'million dollars',    severity: 'High' },
  { kw: 'invest now',         severity: 'Medium' },
  { kw: 'guaranteed returns', severity: 'Medium' },
  { kw: 'gift card',          severity: 'High' },
  { kw: 'nigerian prince',    severity: 'Critical' },
  { kw: 'send money',         severity: 'High' },
  { kw: 'transfer funds',     severity: 'High' },
  { kw: 'profit',             severity: 'Low' },
  { kw: 'double your money',  severity: 'Critical' },
];

const URGENCY_KEYWORDS: Array<{ kw: string; severity: Severity }> = [
  { kw: 'urgent',             severity: 'Medium' },
  { kw: 'immediately',        severity: 'Medium' },
  { kw: 'act now',            severity: 'Medium' },
  { kw: 'limited time',       severity: 'Low' },
  { kw: 'expires today',      severity: 'Medium' },
  { kw: 'last warning',       severity: 'High' },
  { kw: 'final notice',       severity: 'High' },
  { kw: 'within 24 hours',    severity: 'Medium' },
  { kw: 'do not ignore',      severity: 'Medium' },
];

export const RISKY_EXTENSIONS: string[] = [
  '.exe', '.bat', '.cmd', '.js', '.vbs', '.scr', '.ps1',
  '.jar', '.apk', '.docm', '.xlsm', '.zip', '.rar', '.iso',
  '.lnk', '.hta', '.msi', '.wsf', '.pif', '.com',
];

// ---------------------------------------------------------------------------
// Content scanner
// ---------------------------------------------------------------------------

/**
 * Scans plain-text and HTML email body for suspicious keywords and urgency
 * language.  Returns a list of SuspiciousReason items and a flat keyword list.
 */
export function scanContent(
  subject: string,
  bodyText: string,
): { reasons: SuspiciousReason[]; keywords: string[] } {
  const reasons: SuspiciousReason[] = [];
  const keywords: string[] = [];
  const lower = `${subject} ${bodyText}`.toLowerCase();

  const checkBank = (
    bank: Array<{ kw: string; severity: Severity }>,
    category: string,
  ) => {
    for (const { kw, severity } of bank) {
      if (lower.includes(kw)) {
        keywords.push(kw);
        reasons.push({
          reason: `${category} phrase detected: "${kw}"`,
          severity,
          explanation: `The email contains the phrase "${kw}" which is commonly used in ${category.toLowerCase()} emails to pressure recipients into acting quickly.`,
        });
      }
    }
  };

  checkBank(PHISHING_KEYWORDS,  'Phishing');
  checkBank(FINANCIAL_SCAM_KEYWORDS, 'Financial Scam');
  checkBank(URGENCY_KEYWORDS, 'Urgency');

  return { reasons, keywords };
}

// ---------------------------------------------------------------------------
// Domain-based reasons
// ---------------------------------------------------------------------------

export function domainReasons(domain: DomainAnalysis): SuspiciousReason[] {
  const reasons: SuspiciousReason[] = [];

  if (domain.spfResult === 'Fail' || domain.spfResult === 'Softfail') {
    reasons.push({
      reason: 'SPF authentication failed',
      severity: 'High',
      explanation:
        'The sending server is not listed in the sender domain\'s SPF record. This is a strong indicator of email spoofing.',
    });
  }

  if (domain.dkimResult === 'Fail') {
    reasons.push({
      reason: 'DKIM signature invalid',
      severity: 'High',
      explanation:
        'The email\'s DKIM digital signature could not be verified. The email may have been tampered with in transit.',
    });
  }

  if (domain.dmarcResult === 'Fail') {
    reasons.push({
      reason: 'DMARC policy violation',
      severity: 'Critical',
      explanation:
        'The email violates the sender domain\'s DMARC policy. The domain owner has configured strict rules that this email breaks.',
    });
  }

  if (domain.domainReason.includes('Reply-To')) {
    reasons.push({
      reason: 'Reply-To domain mismatch',
      severity: 'High',
      explanation:
        'The Reply-To address uses a different domain than the From address. Responses would be sent to a different, potentially attacker-controlled address.',
    });
  }

  if (domain.domainReason.includes('Return-Path')) {
    reasons.push({
      reason: 'Return-Path domain mismatch',
      severity: 'Medium',
      explanation:
        'The Return-Path header domain does not match the sender domain. Bounce messages would go to a different address than expected.',
    });
  }

  if (domain.domainReason.includes('impersonate') || domain.domainReason.includes('lookalike')) {
    reasons.push({
      reason: 'Lookalike / spoofed domain detected',
      severity: 'Critical',
      explanation:
        'The sender domain closely resembles a well-known brand name but is not the official domain. This is a classic brand impersonation attack.',
    });
  }

  if (domain.domainReason.includes('high-risk TLD')) {
    reasons.push({
      reason: 'Suspicious top-level domain (TLD)',
      severity: 'Medium',
      explanation:
        'The sender domain uses a TLD that is frequently associated with spam and phishing campaigns.',
    });
  }

  if (domain.domainReason.includes('punycode')) {
    reasons.push({
      reason: 'Punycode / IDN domain (homograph attack)',
      severity: 'Critical',
      explanation:
        'The sender domain contains internationalized characters encoded as punycode, a technique used to create domains that visually mimic trusted brands.',
    });
  }

  return reasons;
}

// ---------------------------------------------------------------------------
// Link-based reasons
// ---------------------------------------------------------------------------

export function linkReasons(links: LinkAnalysisItem[]): SuspiciousReason[] {
  const reasons: SuspiciousReason[] = [];

  const malicious  = links.filter(l => l.riskLevel === 'Malicious');
  const suspicious = links.filter(l => l.riskLevel === 'Suspicious');
  const shortened  = links.filter(l => l.isShortened);
  const mismatched = links.filter(l => l.isMismatched);

  if (malicious.length > 0) {
    reasons.push({
      reason: `${malicious.length} malicious link(s) detected`,
      severity: 'Critical',
      explanation:
        `The email contains ${malicious.length} URL(s) flagged as malicious (e.g., IP-based, punycode, or anchor-text mismatch). Do not click any links.`,
    });
  }

  if (suspicious.length > 0) {
    reasons.push({
      reason: `${suspicious.length} suspicious link(s) detected`,
      severity: 'High',
      explanation:
        `${suspicious.length} URL(s) in the email show suspicious characteristics such as mismatched domains, risky TLDs, or phishing path patterns.`,
    });
  }

  if (shortened.length > 0) {
    reasons.push({
      reason: `${shortened.length} shortened URL(s) detected`,
      severity: 'Medium',
      explanation:
        'Shortened URLs hide the real destination. Phishing emails commonly use URL shorteners to conceal malicious landing pages.',
    });
  }

  if (mismatched.length > 0) {
    reasons.push({
      reason: `${mismatched.length} anchor text mismatch(es) detected`,
      severity: 'High',
      explanation:
        'The visible link text in the email shows one URL while the actual hyperlink points to a different, potentially malicious address.',
    });
  }

  return reasons;
}

// ---------------------------------------------------------------------------
// Attachment reasons
// ---------------------------------------------------------------------------

export function attachmentReasons(
  attachments: Array<{ filename: string; extension: string; isRisky: boolean }>,
): SuspiciousReason[] {
  const risky = attachments.filter(a => a.isRisky);
  if (risky.length === 0) return [];

  return [
    {
      reason: `${risky.length} risky attachment(s) detected`,
      severity: 'Critical',
      explanation:
        `The email contains ${risky.length} attachment(s) with dangerous file extensions (${risky.map(a => a.extension).join(', ')}). These file types are commonly used to deliver malware.`,
    },
  ];
}

// ---------------------------------------------------------------------------
// Header reasons
// ---------------------------------------------------------------------------

export function headerReasons(headerFindings: string[]): SuspiciousReason[] {
  return headerFindings.map(finding => ({
    reason: finding,
    severity: 'Medium' as Severity,
    explanation: `Email header anomaly detected: "${finding}". This may indicate the email is forged or misconfigured.`,
  }));
}
