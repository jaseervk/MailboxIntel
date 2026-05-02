// =============================================================
// InboxIntel — Enhanced Link Analysis Module (v2)
// =============================================================
// Extracts and evaluates all URLs found in an email body.
// Performs fully static analysis — never fetches or executes URLs.
// Protects against SSRF by refusing to check private-range IPs.
// =============================================================

import { LinkAnalysisItem, LinkAnalysisSummary, LinkRiskLevel } from './types';
import { isPrivateOrReserved } from './security';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const SHORTENER_HOSTNAMES = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'ow.ly', 'is.gd', 'buff.ly',
  'cutt.ly', 'rb.gy', 'short.io', 'shorte.st', 'adf.ly',
  'linktr.ee', 'tiny.cc', 'bl.ink', 'mcaf.ee', 'goo.gl',
  'su.pr', 'qr.ae', 'x.co', 'po.st', 'rebrand.ly', 'shorturl.at',
  'youtu.be', 'trib.al', 'soo.gd', 'clicky.me', 'vzturl.com',
]);

const SUSPICIOUS_PATH_PATTERNS = [
  /\/login/i, /\/signin/i, /\/verify/i, /\/account[\/-]confirm/i,
  /\/secure\//i, /\/update.*password/i, /\/reset.*password/i,
  /\/auth\//i, /\/banking/i, /\/unlock/i, /\/suspended/i,
  /\/validate/i, /\/confirm.*email/i, /\/click\?/i,
];

const SUSPICIOUS_TLDS = new Set([
  '.xyz', '.top', '.club', '.online', '.site', '.click', '.link',
  '.tk', '.cf', '.gq', '.ml', '.ga', '.pw', '.icu', '.vip', '.ru',
  '.work', '.space', '.website', '.info', '.biz',
]);

const FREE_EMAIL_DOMAINS = new Set([
  'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'live.com',
  'icloud.com', 'protonmail.com', 'aol.com', 'mail.com', 'zoho.com',
]);

// ---------------------------------------------------------------------------
// URL extraction — plain text + HTML anchor tags
// ---------------------------------------------------------------------------

function extractUrls(body: string): Array<{ url: string; displayText: string }> {
  const results: Array<{ url: string; displayText: string }> = [];
  const seen = new Set<string>();

  const add = (url: string, text: string) => {
    const clean = url.replace(/[)>\]"']+$/, '').trim(); // strip trailing punctuation
    if (!seen.has(clean) && clean.startsWith('http')) {
      seen.add(clean);
      results.push({ url: clean, displayText: text.trim() || clean });
    }
  };

  // 1. <a href="...">text</a>
  const anchorRe = /<a[^>]+href=["']([^"'>\s]+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m: RegExpExecArray | null;
  while ((m = anchorRe.exec(body)) !== null) {
    const innerText = m[2].replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
    add(m[1], innerText);
  }

  // 2. Bare https?:// in plain text / HTML
  const bareRe = /https?:\/\/[^\s<>"')]+/g;
  const bare = body.match(bareRe) ?? [];
  for (const u of bare) add(u, u);

  return results;
}

// ---------------------------------------------------------------------------
// Per-URL analysis helpers
// ---------------------------------------------------------------------------

function isIpHost(hostname: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
}

function isPunycode(hostname: string): boolean {
  return /xn--/i.test(hostname);
}

function isObfuscated(url: string): boolean {
  const pctMatches = url.match(/%[0-9A-Fa-f]{2}/g) ?? [];
  return pctMatches.length > 3;
}

function hasExcessiveSubdomains(hostname: string): boolean {
  return hostname.split('.').length > 4;
}

function hasSuspiciousPath(url: string): boolean {
  return SUSPICIOUS_PATH_PATTERNS.some(re => re.test(url));
}

function hasSuspiciousTld(hostname: string): boolean {
  return [...SUSPICIOUS_TLDS].some(tld => hostname.endsWith(tld));
}

/**
 * Returns true when the anchor's visible text looks like a URL that points
 * to a different host than the actual href.
 */
function detectAnchorMismatch(displayText: string, actualHostname: string): boolean {
  const lc = displayText.toLowerCase();
  if (!lc.startsWith('http') && !lc.includes('.')) return false; // plain text, ignore
  try {
    const displayHost = new URL(lc.startsWith('http') ? lc : `https://${lc}`).hostname;
    return displayHost !== actualHostname && displayHost !== `www.${actualHostname}`;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Main export
// ---------------------------------------------------------------------------

/**
 * Analyses all URLs extracted from an email body.
 * Never performs outbound network requests.
 */
export function analyseLinks(emailBody: string, senderDomain: string): LinkAnalysisSummary {
  const extracted = extractUrls(emailBody);
  const items: LinkAnalysisItem[] = [];

  for (const { url, displayText } of extracted) {
    let hostname = '';
    let domain = '';

    try {
      const parsed = new URL(url);
      hostname = parsed.hostname.toLowerCase();
      domain = hostname;
    } catch {
      items.push({
        url, displayText, actualUrl: url, domain: '',
        isHttps: false, isShortened: false, isIpBased: false,
        isMismatched: false, isObfuscated: true, senderDomainMatch: false,
        riskLevel: 'Suspicious',
        reasons: ['Malformed or unparseable URL'],
      });
      continue;
    }

    // SSRF guard — skip private ranges silently (no backend fetch anyway, but mark them)
    const isPrivate = isPrivateOrReserved(hostname);

    const reasons: string[] = [];
    let riskLevel: LinkRiskLevel = 'Safe';

    const escalate = (level: LinkRiskLevel) => {
      if (level === 'Malicious') riskLevel = 'Malicious';
      else if (level === 'Suspicious' && riskLevel === 'Safe') riskLevel = 'Suspicious';
    };

    // 1. HTTPS check
    const isHttps = url.startsWith('https://');
    if (!isHttps) {
      reasons.push('Link uses HTTP instead of HTTPS — traffic is unencrypted');
      escalate('Suspicious');
    }

    // 2. Shortened URL
    const isShortened = SHORTENER_HOSTNAMES.has(hostname);
    if (isShortened) {
      reasons.push('URL shortener detected — real destination is hidden');
      escalate('Suspicious');
    }

    // 3. IP-based URL
    const isIpBased = isIpHost(hostname);
    if (isIpBased) {
      reasons.push('URL uses a raw IP address instead of a domain name');
      escalate('Malicious');
    }

    // 4. Private / reserved IP (SSRF indicator in email)
    if (isPrivate && isIpBased) {
      reasons.push('URL targets a private / reserved IP address — likely malicious');
      escalate('Malicious');
    }

    // 5. Punycode / IDN homograph
    const isPuny = isPunycode(hostname);
    if (isPuny) {
      reasons.push('Punycode domain detected — possible homograph phishing attack');
      escalate('Malicious');
    }

    // 6. Excessive subdomains
    if (hasExcessiveSubdomains(hostname)) {
      reasons.push(`Excessive subdomain depth (${hostname.split('.').length} levels) — common evasion technique`);
      escalate('Suspicious');
    }

    // 7. Suspicious TLD
    if (hasSuspiciousTld(hostname)) {
      reasons.push(`High-risk TLD detected: ${hostname.split('.').pop()}`);
      escalate('Suspicious');
    }

    // 8. Obfuscated URL
    const isObs = isObfuscated(url);
    if (isObs) {
      reasons.push('URL contains excessive percent-encoding — possible obfuscation');
      escalate('Suspicious');
    }

    // 9. Phishing path patterns
    if (hasSuspiciousPath(url)) {
      reasons.push('URL path contains phishing-related keywords (login, verify, reset, confirm)');
      escalate('Suspicious');
    }

    // 10. Sender domain mismatch
    const isFreeEmail = FREE_EMAIL_DOMAINS.has(senderDomain);
    const senderDomainMatch =
      !senderDomain ||
      isFreeEmail ||
      hostname.endsWith(senderDomain) ||
      senderDomain.endsWith(hostname.replace(/^www\./, ''));

    if (!senderDomainMatch) {
      reasons.push(`Link domain (${hostname}) does not match sender domain (${senderDomain})`);
      escalate('Suspicious');
    }

    // 11. Anchor text mismatch
    const isMismatched = detectAnchorMismatch(displayText, hostname);
    if (isMismatched) {
      reasons.push(`Visible text ("${displayText.slice(0, 50)}") links to a different domain (${hostname})`);
      escalate('Malicious');
    }

    if (reasons.length === 0) {
      reasons.push('No issues detected');
    }

    items.push({
      url, displayText, actualUrl: url, domain,
      isHttps, isShortened, isIpBased, isMismatched, isObfuscated: isObs,
      senderDomainMatch, riskLevel, reasons,
    });
  }

  return {
    totalLinksFound: items.length,
    safeLinks:       items.filter(l => l.riskLevel === 'Safe'),
    suspiciousLinks: items.filter(l => l.riskLevel === 'Suspicious'),
    maliciousLinks:  items.filter(l => l.riskLevel === 'Malicious'),
  };
}
