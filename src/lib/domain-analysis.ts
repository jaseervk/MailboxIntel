// =============================================================
// InboxIntel — Domain Legitimacy Analysis Module
// =============================================================
// Analyses the sender domain for spoofing, authentication
// failures, lookalike patterns, and overall legitimacy.
// All checks are purely static / header-based — no outbound
// network calls are made unless explicitly wired in future.
// =============================================================

import {
  AuthResult,
  DomainAnalysis,
  DomainStatus,
} from './types';

// ---------------------------------------------------------------------------
// Lookalike / homograph domain detection helpers
// ---------------------------------------------------------------------------

/** Common brand names that are frequently impersonated */
const KNOWN_BRANDS = [
  'paypal', 'apple', 'google', 'microsoft', 'amazon', 'netflix', 'facebook',
  'instagram', 'twitter', 'linkedin', 'dropbox', 'icloud', 'chase', 'wellsfargo',
  'bankofamerica', 'dhl', 'fedex', 'ups', 'ebay', 'alibaba', 'yahoo', 'outlook',
  'office365', 'docusign', 'zoom', 'whatsapp',
];

/**
 * Detects simple character-substitution lookalike patterns.
 * E.g. paypa1.com → paypal, micros0ft.com → microsoft
 */
function detectLookalikeBrand(domain: string): string | null {
  const cleaned = domain
    .toLowerCase()
    .replace(/\.(com|net|org|io|co|uk|us|info|biz|online|site|xyz|top|club|shop)$/i, '')
    .replace(/[0-9]/g, c => ({ '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '8': 'b' }[c] ?? c));

  return KNOWN_BRANDS.find(brand => cleaned.includes(brand) && !domain.toLowerCase().startsWith(`${brand}.`)) ?? null;
}

/** Checks whether the TLD is unusual / high-risk */
const SUSPICIOUS_TLDS = [
  '.xyz', '.top', '.club', '.online', '.site', '.click', '.link',
  '.tk', '.cf', '.gq', '.ml', '.ga', '.pw', '.icu', '.vip',
];

function hasSuspiciousTld(domain: string): boolean {
  return SUSPICIOUS_TLDS.some(tld => domain.toLowerCase().endsWith(tld));
}

/** Detects excessive subdomain depth (e.g. login.secure.pay.evil.com) */
function hasExcessiveSubdomains(domain: string): boolean {
  const parts = domain.split('.');
  return parts.length > 4;
}

/** Detects punycode / IDN domains used for homograph attacks */
function isPunycode(domain: string): boolean {
  return /xn--/i.test(domain);
}

// ---------------------------------------------------------------------------
// SPF / DKIM / DMARC extraction helpers
// ---------------------------------------------------------------------------

/**
 * Parses an `Authentication-Results` header string and extracts
 * the result value for a given mechanism (spf, dkim, dmarc).
 */
function extractAuthMechanism(authStr: string, mechanism: 'spf' | 'dkim' | 'dmarc'): AuthResult {
  const lower = authStr.toLowerCase();

  // Match patterns like "spf=pass", "dkim=fail", "dmarc=none"
  const match = lower.match(new RegExp(`${mechanism}=([\\w-]+)`));
  if (!match) return 'Missing';

  const value = match[1];
  if (value === 'pass') return 'Pass';
  if (value === 'fail') return 'Fail';
  if (value === 'softfail') return 'Softfail';
  if (['none', 'neutral', 'unknown', 'temperror', 'permerror'].includes(value)) return 'Unknown';
  return 'Unknown';
}

/** Flatten various mailparser header shapes to a single string */
function headerToString(value: any): string {
  if (!value) return '';
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value.map(headerToString).join(' ');
  return JSON.stringify(value);
}

// ---------------------------------------------------------------------------
// Main domain analysis function
// ---------------------------------------------------------------------------

/**
 * Performs a comprehensive, header-based domain legitimacy check.
 *
 * @param senderAddress  Full sender email address (user@domain.com)
 * @param headers        Parsed email headers object
 * @param replyToAddress Reply-To address if present
 * @param returnPath     Return-Path address if present
 */
export function analyseDomain(
  senderAddress: string,
  headers: Record<string, any>,
  replyToAddress: string,
  returnPath: string,
): DomainAnalysis {
  const senderDomain = senderAddress.split('@')[1]?.toLowerCase() ?? '';
  let domainRiskScore = 0;
  const reasons: string[] = [];

  // ── Authentication results ───────────────────────────────────
  const authRaw = headerToString(headers['authentication-results']);

  const spfResult: AuthResult  = authRaw ? extractAuthMechanism(authRaw, 'spf')  : 'Missing';
  const dkimResult: AuthResult = authRaw ? extractAuthMechanism(authRaw, 'dkim') : 'Missing';
  const dmarcResult: AuthResult = authRaw ? extractAuthMechanism(authRaw, 'dmarc') : 'Missing';

  if (spfResult === 'Fail' || spfResult === 'Softfail') {
    domainRiskScore += 25;
    reasons.push('SPF authentication failed');
  } else if (spfResult === 'Missing' || spfResult === 'Unknown') {
    domainRiskScore += 10;
    reasons.push('SPF record not found or unverifiable');
  }

  if (dkimResult === 'Fail') {
    domainRiskScore += 25;
    reasons.push('DKIM signature verification failed');
  } else if (dkimResult === 'Missing' || dkimResult === 'Unknown') {
    domainRiskScore += 10;
    reasons.push('DKIM record missing or unverifiable');
  }

  if (dmarcResult === 'Fail') {
    domainRiskScore += 30;
    reasons.push('DMARC policy check failed');
  } else if (dmarcResult === 'Missing' || dmarcResult === 'Unknown') {
    domainRiskScore += 10;
    reasons.push('DMARC policy not found or unverifiable');
  }

  // ── Reply-To / Return-Path mismatch ─────────────────────────
  const replyToDomain  = replyToAddress.split('@')[1]?.toLowerCase() ?? '';
  const returnPathDomain = returnPath
    .replace(/^<|>$/g, '')
    .split('@')[1]
    ?.toLowerCase() ?? '';

  if (replyToDomain && replyToDomain !== senderDomain) {
    domainRiskScore += 20;
    reasons.push(`Reply-To domain (${replyToDomain}) differs from sender domain (${senderDomain})`);
  }

  if (returnPathDomain && returnPathDomain !== senderDomain) {
    domainRiskScore += 15;
    reasons.push(`Return-Path domain (${returnPathDomain}) differs from sender domain (${senderDomain})`);
  }

  // ── Lookalike brand check ────────────────────────────────────
  const lookalike = detectLookalikeBrand(senderDomain);
  if (lookalike) {
    domainRiskScore += 40;
    reasons.push(`Domain "${senderDomain}" appears to impersonate "${lookalike}" (lookalike domain)`);
  }

  // ── Suspicious TLD ───────────────────────────────────────────
  if (hasSuspiciousTld(senderDomain)) {
    domainRiskScore += 15;
    reasons.push(`Sender uses a high-risk TLD: ${senderDomain}`);
  }

  // ── Excessive subdomains ─────────────────────────────────────
  if (hasExcessiveSubdomains(senderDomain)) {
    domainRiskScore += 10;
    reasons.push(`Sender domain has excessive subdomain depth: ${senderDomain}`);
  }

  // ── Punycode / IDN ───────────────────────────────────────────
  if (isPunycode(senderDomain)) {
    domainRiskScore += 20;
    reasons.push(`Sender domain uses punycode (potential homograph attack): ${senderDomain}`);
  }

  // MX record status — without DNS lookups we mark as Unknown
  const mxRecordStatus: 'Valid' | 'Invalid' | 'Unknown' = 'Unknown';

  // ── Cap and derive status ────────────────────────────────────
  domainRiskScore = Math.min(domainRiskScore, 100);

  let domainStatus: DomainStatus;
  if (domainRiskScore <= 20) domainStatus = 'Legitimate';
  else if (domainRiskScore <= 55) domainStatus = 'Suspicious';
  else domainStatus = 'Suspicious'; // Could be 'Malicious' in a future tier

  const domainReason =
    reasons.length > 0
      ? reasons.join('. ')
      : 'Domain passed all available authentication checks.';

  return {
    senderDomain,
    domainStatus,
    spfResult,
    dkimResult,
    dmarcResult,
    mxRecordStatus,
    domainRiskScore,
    domainReason,
  };
}
