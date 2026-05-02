// =============================================================
// InboxIntel — PDF Report Generation API Route
// =============================================================
// POST /api/generate-report
// Accepts the full AnalysisResult JSON and returns a styled PDF.
// Heading colour is green for Safe, red for Suspicious/High Risk.
// =============================================================

import { NextRequest, NextResponse } from 'next/server';
import { PDFDocument, rgb, StandardFonts, RGB } from 'pdf-lib';
import { AnalysisResult } from '@/lib/types';
import fs from 'fs/promises';
import path from 'path';

// ---------------------------------------------------------------------------
// Colour helpers
// ---------------------------------------------------------------------------

const GREEN  = rgb(0.086, 0.639, 0.290);  // #16A34A
const RED    = rgb(0.863, 0.149, 0.149);  // #DC2626
const DARK_RED  = rgb(0.725, 0.110, 0.110); // #B91C1C
// const BLACK  = rgb(0, 0, 0); // unused
const DARK_GREY = rgb(0.2, 0.2, 0.2);
const GREY   = rgb(0.45, 0.45, 0.45);
const LIGHT_GREY = rgb(0.65, 0.65, 0.65);

function headingColorFor(result: AnalysisResult): RGB {
  if (result.finalResult === 'Safe') return GREEN;
  if (result.finalResult === 'High Risk') return DARK_RED;
  return RED;
}

// ---------------------------------------------------------------------------
// Layout helpers
// ---------------------------------------------------------------------------

const PAGE_W = 612;
const PAGE_H = 792;
const MARGIN = 50;
const LINE_H = 16;
const SECTION_GAP = 22;
const MAX_LINE = PAGE_W - MARGIN * 2;

/** Wraps long text into lines that fit within maxWidth */
function wrapText(text: string, font: any, size: number, maxWidth: number): string[] {
  const words = text.split(' ');
  const lines: string[] = [];
  let current = '';

  for (const word of words) {
    const test = current ? `${current} ${word}` : word;
    const w = font.widthOfTextAtSize(test, size);
    if (w > maxWidth && current) {
      lines.push(current);
      current = word;
    } else {
      current = test;
    }
  }
  if (current) lines.push(current);
  return lines;
}

interface DrawCtx {
  page: ReturnType<PDFDocument['addPage']>;
  doc: PDFDocument;
  pages: ReturnType<PDFDocument['addPage']>[];
  y: number;
  font: any;
  boldFont: any;
}

/** Adds a new page and resets y */
function newPage(ctx: DrawCtx): void {
  ctx.page = ctx.doc.addPage([PAGE_W, PAGE_H]);
  ctx.pages.push(ctx.page);
  ctx.y = PAGE_H - MARGIN;
}

/** Ensures there is at least `needed` vertical space; adds a new page if not */
function ensureSpace(ctx: DrawCtx, needed: number): void {
  if (ctx.y - needed < MARGIN) newPage(ctx);
}

function drawText(
  ctx: DrawCtx,
  text: string,
  opts: { size?: number; bold?: boolean; color?: RGB; indent?: number } = {},
): void {
  const { size = 11, bold = false, color = DARK_GREY, indent = 0 } = opts;
  const f = bold ? ctx.boldFont : ctx.font;
  const lines = wrapText(text, f, size, MAX_LINE - indent);

  for (const line of lines) {
    ensureSpace(ctx, LINE_H);
    ctx.page.drawText(line, {
      x: MARGIN + indent,
      y: ctx.y,
      size,
      font: f,
      color,
    });
    ctx.y -= LINE_H;
  }
}

function drawSectionHeader(ctx: DrawCtx, title: string, color: RGB = DARK_GREY): void {
  ensureSpace(ctx, SECTION_GAP + LINE_H + 6);
  ctx.y -= SECTION_GAP * 0.5;

  ctx.page.drawText(title.toUpperCase(), {
    x: MARGIN,
    y: ctx.y,
    size: 10,
    font: ctx.boldFont,
    color,
  });
  ctx.y -= 6;

  // Underline
  ctx.page.drawLine({
    start: { x: MARGIN, y: ctx.y },
    end: { x: PAGE_W - MARGIN, y: ctx.y },
    thickness: 0.5,
    color: LIGHT_GREY,
  });
  ctx.y -= LINE_H;
}

function drawField(ctx: DrawCtx, label: string, value: string): void {
  ensureSpace(ctx, LINE_H + 2);
  const labelW = ctx.boldFont.widthOfTextAtSize(`${label}: `, 10);

  ctx.page.drawText(`${label}: `, {
    x: MARGIN,
    y: ctx.y,
    size: 10,
    font: ctx.boldFont,
    color: DARK_GREY,
  });

  // Value may be long — wrap it
  const valLines = wrapText(value || 'N/A', ctx.font, 10, MAX_LINE - labelW);
  for (let i = 0; i < valLines.length; i++) {
    if (i > 0) ensureSpace(ctx, LINE_H);
    ctx.page.drawText(valLines[i], {
      x: i === 0 ? MARGIN + labelW : MARGIN + 10,
      y: ctx.y,
      size: 10,
      font: ctx.font,
      color: GREY,
    });
    if (i < valLines.length - 1) ctx.y -= LINE_H;
  }
  ctx.y -= LINE_H + 2;
}

function drawBullet(ctx: DrawCtx, text: string, color: RGB = DARK_GREY): void {
  ensureSpace(ctx, LINE_H);
  ctx.page.drawText('•', { x: MARGIN, y: ctx.y, size: 11, font: ctx.boldFont, color });
  drawText(ctx, text, { size: 10, indent: 14, color });
}

// ---------------------------------------------------------------------------
// Route handler
// ---------------------------------------------------------------------------

export async function POST(req: NextRequest) {
  try {
    const data: AnalysisResult = await req.json();

    const doc = await PDFDocument.create();
    const font     = await doc.embedFont(StandardFonts.Helvetica);
    const boldFont = await doc.embedFont(StandardFonts.HelveticaBold);

    const firstPage = doc.addPage([PAGE_W, PAGE_H]);
    const ctx: DrawCtx = {
      page: firstPage,
      doc,
      pages: [firstPage],
      y: PAGE_H - MARGIN,
      font,
      boldFont,
    };

    const headingColor = headingColorFor(data);

    // ── Title block ──────────────────────────────────────────────
    try {
      const logoPath = path.join(process.cwd(), 'public', 'logo.png');
      const logoBytes = await fs.readFile(logoPath);
      const logoImage = await doc.embedPng(logoBytes);
      const logoDims = logoImage.scale(0.2); // Adjust scale based on typical logo size
      ctx.page.drawImage(logoImage, {
        x: MARGIN,
        y: ctx.y - logoDims.height + 12,
        width: logoDims.width,
        height: logoDims.height,
      });
      ctx.y -= logoDims.height + 5;
    } catch (e) {
      console.warn('Failed to embed logo, falling back to text:', e);
      ctx.page.drawText('MailboxIntel', {
        x: MARGIN,
        y: ctx.y,
        size: 24,
        font: boldFont,
        color: headingColor,
      });
      ctx.y -= 28;
    }

    ctx.page.drawText('Email Security Analysis Report', {
      x: MARGIN,
      y: ctx.y,
      size: 13,
      font,
      color: GREY,
    });
    ctx.y -= 14;

    ctx.page.drawText(`Generated: ${new Date().toLocaleString()}`, {
      x: MARGIN,
      y: ctx.y,
      size: 9,
      font,
      color: LIGHT_GREY,
    });
    ctx.y -= 30;

    // ── Verdict banner ───────────────────────────────────────────
    ctx.page.drawRectangle({
      x: MARGIN,
      y: ctx.y - 36,
      width: MAX_LINE,
      height: 44,
      color: data.finalResult === 'Safe' ? rgb(0.9, 1, 0.93) : rgb(1, 0.92, 0.92),
      borderColor: headingColor,
      borderWidth: 1,
      opacity: 1,
    });

    ctx.page.drawText(`Final Verdict: ${data.finalResult ?? data.verdict}`, {
      x: MARGIN + 12,
      y: ctx.y - 14,
      size: 14,
      font: boldFont,
      color: headingColor,
    });
    ctx.page.drawText(`Threat Score: ${data.threatScore} / 100`, {
      x: MARGIN + 12,
      y: ctx.y - 28,
      size: 11,
      font,
      color: headingColor,
    });
    
    if (data.finalResult !== 'Safe') {
      const catText = `Category: ${data.spamCategory}`;
      const catW = font.widthOfTextAtSize(catText, 11);
      ctx.page.drawText(catText, {
        x: PAGE_W - MARGIN - 12 - catW,
        y: ctx.y - 14,
        size: 11,
        font,
        color: headingColor,
      });
    }
    ctx.y -= 56;

    // Summary
    drawText(ctx, data.summary ?? '', { size: 10, color: DARK_GREY });
    ctx.y -= 10;

    // ── Email metadata ───────────────────────────────────────────
    drawSectionHeader(ctx, '1. Email Details');
    drawField(ctx, 'Subject',    data.subject);
    if (data.finalResult !== 'Safe') {
      drawField(ctx, 'Category', data.spamCategory);
    }
    drawField(ctx, 'Sender',     data.sender);
    drawField(ctx, 'Receiver',   data.receiver);
    drawField(ctx, 'Date',       data.timestamp ? new Date(data.timestamp).toLocaleString() : 'N/A');
    drawField(ctx, 'Origin IP',  data.originIp);
    drawField(ctx, 'Sender Domain', data.senderDomain);

    // ── Domain analysis ──────────────────────────────────────────
    drawSectionHeader(ctx, '2. Domain Analysis');
    const da = data.domainAnalysis;
    if (da) {
      drawField(ctx, 'Domain Status',  da.domainStatus);
      drawField(ctx, 'Domain Risk',    `${da.domainRiskScore} / 100`);
      drawField(ctx, 'SPF',            da.spfResult);
      drawField(ctx, 'DKIM',           da.dkimResult);
      drawField(ctx, 'DMARC',          da.dmarcResult);
      drawField(ctx, 'MX Records',     da.mxRecordStatus);
      drawText(ctx, da.domainReason, { size: 10, color: GREY });
    } else {
      drawText(ctx, 'No domain analysis available.', { size: 10, color: GREY });
    }

    // ── Suspicious reasons ───────────────────────────────────────
    drawSectionHeader(ctx, '3. Suspicious Indicators', headingColor);
    const reasons = data.suspiciousReasons ?? [];
    if (reasons.length === 0) {
      drawText(ctx, 'No suspicious indicators detected.', { size: 10, color: GREY });
    } else {
      for (const r of reasons) {
        const sevColor = { Critical: DARK_RED, High: RED, Medium: rgb(0.85, 0.5, 0), Low: GREY }[r.severity] ?? GREY;
        ensureSpace(ctx, LINE_H * 3);
        drawText(ctx, `[${r.severity}] ${r.reason}`, { size: 10, bold: true, color: sevColor });
        drawText(ctx, r.explanation, { size: 9, indent: 10, color: GREY });
        ctx.y -= 4;
      }
    }

    // ── Link analysis ────────────────────────────────────────────
    drawSectionHeader(ctx, '4. Link Analysis');
    const links = data.linkAnalysis ?? [];
    if (links.length === 0) {
      drawText(ctx, 'No links found in the email.', { size: 10, color: GREY });
    } else {
      for (const link of links) {
        const lc = link.riskLevel === 'Safe' ? GREEN : link.riskLevel === 'Malicious' ? DARK_RED : RED;
        ensureSpace(ctx, LINE_H * 2 + 4);
        drawText(ctx, `[${link.riskLevel}] ${link.domain || link.url}`, { size: 10, bold: true, color: lc });
        drawText(ctx, (link.reasons ?? [])[0] ?? '', { size: 9, indent: 10, color: GREY });
        ctx.y -= 4;
      }
    }

    // ── Attachment analysis ──────────────────────────────────────
    drawSectionHeader(ctx, '5. Attachment Analysis');
    if (data.attachments?.length === 0) {
      drawText(ctx, 'No attachments found.', { size: 10, color: GREY });
    } else {
      for (const att of (data.attachments ?? [])) {
        const color = att.isRisky ? DARK_RED : GREEN;
        drawBullet(ctx, `${att.filename} (${att.extension || 'unknown'}) — ${att.isRisky ? 'HIGH RISK' : 'Safe'}`, color);
      }
    }

    // ── Header analysis ──────────────────────────────────────────
    drawSectionHeader(ctx, '6. Header Analysis');
    if (data.headerFindings?.length === 0) {
      drawText(ctx, 'No header anomalies detected.', { size: 10, color: GREY });
    } else {
      for (const hf of (data.headerFindings ?? [])) {
        drawBullet(ctx, hf, RED);
      }
    }

    // ── Recommendations ──────────────────────────────────────────
    drawSectionHeader(ctx, '7. Recommendations');
    for (const rec of (data.recommendations ?? [])) {
      drawBullet(ctx, rec);
    }

    // ── Footer on every page ─────────────────────────────────────
    for (const p of ctx.pages) {
      p.drawText('MailboxIntel — Confidential Security Report', {
        x: MARGIN,
        y: 30,
        size: 8,
        font,
        color: LIGHT_GREY,
      });
      p.drawText(`Threat Score: ${data.threatScore}/100  |  Result: ${data.finalResult ?? data.verdict}`, {
        x: PAGE_W - MARGIN - 180,
        y: 30,
        size: 8,
        font,
        color: LIGHT_GREY,
      });
    }

    const pdfBytes = await doc.save();

    return new NextResponse(pdfBytes as any, {
      status: 200,
      headers: {
        'Content-Type': 'application/pdf',
        'Content-Disposition': `attachment; filename="MailboxIntel-Report-${Date.now()}.pdf"`,
      },
    });
  } catch (err) {
    console.error('[generate-report]', err);
    return NextResponse.json({ error: 'Failed to generate PDF report' }, { status: 500 });
  }
}
