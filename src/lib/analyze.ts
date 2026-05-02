// =============================================================
// InboxIntel — Core Email Analysis Orchestrator (v2)
// =============================================================

import { ParsedMail } from 'mailparser';
import {
  AnalysisResult, FinalResult, LinkAnalysisItem,
  PdfStyle, SecurityStatus, SuspiciousReason,
} from './types';
import { analyseDomain } from './domain-analysis';
import { analyseLinks } from './link-analysis';
import {
  scanContent, domainReasons, linkReasons,
  attachmentReasons, headerReasons, RISKY_EXTENSIONS,
} from './suspicious-reasons';
import { sanitizeText } from './security';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function headerToString(v: any): string {
  if (!v) return '';
  if (typeof v === 'string') return v;
  if (Array.isArray(v)) return v.map(headerToString).join(' ');
  return JSON.stringify(v);
}

function extractOriginIp(received: any): string {
  const arr = Array.isArray(received)
    ? received.map(headerToString)
    : [headerToString(received)];
  const re = /\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/;
  for (let i = arr.length - 1; i >= 0; i--) {
    const m = arr[i].match(re);
    if (m) return m[0];
  }
  return 'Unknown';
}

function pdfStyleFor(r: FinalResult): PdfStyle {
  if (r === 'Safe')      return { headingColor: 'green', headingHex: '#16A34A' };
  if (r === 'High Risk') return { headingColor: 'red',   headingHex: '#B91C1C' };
  return { headingColor: 'red', headingHex: '#DC2626' };
}

// ---------------------------------------------------------------------------
// Threat score computation
// ---------------------------------------------------------------------------

function computeThreatScore(params: {
  suspiciousReasons: SuspiciousReason[];
  domainRiskScore: number;
  maliciousLinks: number;
  suspiciousLinks: number;
  riskyAttachments: number;
  headerFindingsCount: number;
}): number {
  const sevPts: Record<string, number> = { Low: 3, Medium: 7, High: 12, Critical: 20 };

  const contentScore = Math.min(
    params.suspiciousReasons
      .filter(r => !r.reason.toLowerCase().includes('link') && !r.reason.toLowerCase().includes('domain'))
      .reduce((acc, r) => acc + (sevPts[r.severity] ?? 0), 0),
    40,
  );
  const domainScore     = Math.round(params.domainRiskScore * 0.35);
  const linkScore       = Math.min(params.maliciousLinks * 20 + params.suspiciousLinks * 8, 30);
  const attachScore     = Math.min(params.riskyAttachments * 25, 30);
  const headerScore     = Math.min(params.headerFindingsCount * 5, 15);

  return Math.min(contentScore + domainScore + linkScore + attachScore + headerScore, 100);
}

// ---------------------------------------------------------------------------
// Final verdict
// ---------------------------------------------------------------------------

function deriveVerdict(score: number, subject: string, bodyText: string): {
  finalResult: FinalResult; verdict: string; spamCategory: string;
  summary: string; safeSummary: string; showSuspiciousSection: boolean;
} {
  const content = (subject + ' ' + bodyText).toLowerCase();
  
  // Categorize based on score and keywords
  let category = 'Normal / Safe';
  if (score > 60) {
    category = content.match(/invoice|payment|bank|wire|urgent|password/i) 
      ? 'Business Email Compromise / Scam' 
      : 'Phishing / Malicious';
  } else if (score > 30) {
    category = 'Spam / Junk';
  } else {
    // Safe categories
    if (content.match(/unsubscribe|newsletter|sale|discount|offer|deal|promotional/i)) {
      category = 'Marketing / Promotional';
    } else if (content.match(/receipt|order|invoice|shipped|tracking|confirmation|payment/i)) {
      category = 'Transactional / Notification';
    } else {
      category = 'Personal / Corporate';
    }
  }

  if (score <= 30) {
    return {
      finalResult: 'Safe', verdict: 'Safe', spamCategory: category,
      summary: 'No significant threats were detected. The email appears legitimate based on all available signals.',
      safeSummary: 'No major phishing, scam, or suspicious indicators were detected in this email.',
      showSuspiciousSection: false,
    };
  }
  if (score <= 60) {
    return {
      finalResult: 'Suspicious', verdict: 'Suspicious', spamCategory: category,
      summary: 'Multiple risk signals were detected. Exercise caution — do not click links or open attachments without verifying the sender.',
      safeSummary: '',
      showSuspiciousSection: true,
    };
  }
  return {
    finalResult: 'High Risk', verdict: 'High Risk', spamCategory: category,
    summary: 'High-confidence threat signals detected. This email is very likely phishing or a scam. Delete it immediately.',
    safeSummary: '',
    showSuspiciousSection: true,
  };
}

// ---------------------------------------------------------------------------
// Main orchestrator
// ---------------------------------------------------------------------------

export async function analyzeEmail(mail: ParsedMail): Promise<AnalysisResult> {
  // ── 1. Parse headers ──────────────────────────────────────────
  const headersObj: Record<string, any> = {};
  mail.headers.forEach((value, key) => { headersObj[key] = value; });

  // ── 2. Extract metadata — sanitize user-controlled strings ───
  const subject        = sanitizeText(mail.subject ?? '');
  const bodyText       = mail.text ?? '';
  const bodyHtml       = typeof mail.html === 'string' ? mail.html : '';
  const fullBody       = bodyHtml || bodyText;

  const senderText     = sanitizeText(mail.from?.text ?? '');
  const senderAddress  = mail.from?.value[0]?.address ?? '';
  const senderDomain   = senderAddress.split('@')[1]?.toLowerCase() ?? '';

  const receiverText   = Array.isArray(mail.to)
    ? mail.to.map((t: any) => sanitizeText(t.text ?? '')).join(', ')
    : sanitizeText((mail.to as any)?.text ?? '');

  const timestamp      = mail.date ? mail.date.toISOString() : new Date().toISOString();
  const originIp       = extractOriginIp(headersObj['received']);
  const replyToAddress = mail.replyTo?.value[0]?.address ?? '';
  const returnPath     = headerToString(headersObj['return-path']);

  // ── 3. Domain analysis ────────────────────────────────────────
  const domainAnalysis = analyseDomain(senderAddress, headersObj, replyToAddress, returnPath);

  // ── 4. Link analysis (structured) ────────────────────────────
  const linkAnalysisSummary = analyseLinks(fullBody || bodyText, senderDomain);
  const linkAnalysis: LinkAnalysisItem[] = [
    ...linkAnalysisSummary.safeLinks,
    ...linkAnalysisSummary.suspiciousLinks,
    ...linkAnalysisSummary.maliciousLinks,
  ];

  // ── 5. Attachments ────────────────────────────────────────────
  const attachments: Array<{ filename: string; extension: string; isRisky: boolean }> = [];
  for (const att of mail.attachments ?? []) {
    const filename  = sanitizeText(att.filename ?? 'unknown');
    const extMatch  = filename.match(/(\.[^.]+)$/);
    const extension = extMatch ? extMatch[1].toLowerCase() : '';
    attachments.push({ filename, extension, isRisky: RISKY_EXTENSIONS.includes(extension) });
  }

  // ── 6. Header findings ────────────────────────────────────────
  const headerFindings: string[] = [];
  const authRaw = headerToString(headersObj['authentication-results']);
  if (!authRaw) {
    headerFindings.push('No authentication results found (SPF/DKIM/DMARC missing)');
  } else {
    if (/spf=(fail|softfail)/i.test(authRaw)) headerFindings.push('SPF check failed');
    if (/dkim=fail/i.test(authRaw))            headerFindings.push('DKIM check failed');
    if (/dmarc=fail/i.test(authRaw))           headerFindings.push('DMARC check failed');
  }
  const replyToDomain = replyToAddress.split('@')[1]?.toLowerCase() ?? '';
  if (replyToDomain && replyToDomain !== senderDomain)
    headerFindings.push('Reply-To address differs from Sender address');

  // ── 7. Content scan ───────────────────────────────────────────
  const { reasons: contentReasons, keywords: suspiciousKeywords } =
    scanContent(subject, bodyText || bodyHtml);

  // ── 8. Collect all reasons ────────────────────────────────────
  const seen = new Set<string>();
  const suspiciousReasons: SuspiciousReason[] = [
    ...contentReasons,
    ...domainReasons(domainAnalysis),
    ...linkReasons(linkAnalysis),
    ...attachmentReasons(attachments),
    ...headerReasons(headerFindings),
  ].filter(r => { if (seen.has(r.reason)) return false; seen.add(r.reason); return true; });

  // ── 9. Score & verdict ────────────────────────────────────────
  const threatScore = computeThreatScore({
    suspiciousReasons,
    domainRiskScore:     domainAnalysis.domainRiskScore,
    maliciousLinks:      linkAnalysisSummary.maliciousLinks.length,
    suspiciousLinks:     linkAnalysisSummary.suspiciousLinks.length,
    riskyAttachments:    attachments.filter(a => a.isRisky).length,
    headerFindingsCount: headerFindings.length,
  });

  const { finalResult, verdict, spamCategory, summary, safeSummary, showSuspiciousSection }
    = deriveVerdict(threatScore, subject, fullBody);

  // ── 10. Recommendations ───────────────────────────────────────
  const recommendations: string[] = [];
  if (finalResult === 'Safe') {
    recommendations.push("Email appears safe. Always confirm the sender's identity before sharing sensitive information.");
  } else if (finalResult === 'Suspicious') {
    recommendations.push('Do not click any links or download attachments until you verify the sender through a trusted channel.');
    recommendations.push('Report this email to your IT security team if received at a corporate address.');
  } else {
    recommendations.push('Delete this email immediately without interacting with any links, attachments, or reply addresses.');
    recommendations.push('If you already clicked a link, run a malware scan and change any potentially exposed passwords.');
    recommendations.push('Report the email to your email provider and IT security team.');
  }

  // ── 11. Security status ───────────────────────────────────────
  const securityStatus: SecurityStatus = {
    inputSanitization:   true,
    xssProtection:       true,
    ssrfProtection:      true,
    fileUploadProtection: true,
    secureHeadersEnabled: true,
  };

  // ── 12. Legacy suspicious links ───────────────────────────────
  const suspiciousLinks = [
    ...linkAnalysisSummary.suspiciousLinks,
    ...linkAnalysisSummary.maliciousLinks,
  ].map(l => ({ url: l.url, reason: l.reasons.join('. ') }));

  return {
    finalResult, threatScore, summary, showSuspiciousSection, safeSummary,
    suspiciousReasons, domainAnalysis,
    linkAnalysisSummary, linkAnalysis,
    pdfStyle: pdfStyleFor(finalResult),
    securityStatus,
    // Legacy
    verdict, spamCategory,
    sender: senderText, receiver: receiverText, timestamp, subject,
    originIp, senderDomain, headers: headersObj,
    suspiciousKeywords, suspiciousLinks, attachments, headerFindings, recommendations,
  };
}
