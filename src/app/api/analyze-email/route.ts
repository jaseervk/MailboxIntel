// =============================================================
// InboxIntel — /api/analyze-email (hardened, v2)
// =============================================================

import { NextRequest, NextResponse } from 'next/server';
import { simpleParser } from 'mailparser';
import { analyzeEmail } from '@/lib/analyze';
import {
  validateUploadedFile, exceedsMaxSize, safeErrorMessage,
  MAX_EMAIL_SIZE_BYTES,
} from '@/lib/security';

// ---------------------------------------------------------------------------
// Simple in-memory rate limiter (per IP, resets every minute)
// ---------------------------------------------------------------------------

const rateLimitMap = new Map<string, { count: number; resetAt: number }>();
const RATE_LIMIT   = 10;   // max requests
const RATE_WINDOW  = 60_000; // 1 minute in ms

function checkRateLimit(ip: string): boolean {
  const now  = Date.now();
  const entry = rateLimitMap.get(ip);
  if (!entry || now > entry.resetAt) {
    rateLimitMap.set(ip, { count: 1, resetAt: now + RATE_WINDOW });
    return true;
  }
  if (entry.count >= RATE_LIMIT) return false;
  entry.count++;
  return true;
}

// ---------------------------------------------------------------------------
// Route handler
// ---------------------------------------------------------------------------

export async function POST(req: NextRequest) {
  // ── Rate limiting ──────────────────────────────────────────────
  const ip = req.headers.get('x-forwarded-for')?.split(',')[0].trim() ?? '127.0.0.1';
  if (!checkRateLimit(ip)) {
    return NextResponse.json(
      { error: 'Too many requests. Please wait a minute before trying again.' },
      { status: 429, headers: { 'Retry-After': '60' } },
    );
  }

  try {
    const formData = await req.formData();
    let emailContent: string | Buffer = '';

    const fileInput  = formData.get('file') as File | null;
    const rawInput   = formData.get('rawEmail') as string | null;

    // ── File upload path ──────────────────────────────────────────
    if (fileInput && fileInput.size > 0) {
      // Validate before reading content
      const validation = validateUploadedFile(fileInput.name, fileInput.type, fileInput.size);
      if (!validation.valid) {
        return NextResponse.json({ error: validation.error }, { status: 400 });
      }
      const arrayBuffer = await fileInput.arrayBuffer();
      emailContent = Buffer.from(arrayBuffer);
    }
    // ── Raw text path ─────────────────────────────────────────────
    else if (rawInput) {
      if (exceedsMaxSize(rawInput)) {
        return NextResponse.json(
          { error: `Email content exceeds the ${MAX_EMAIL_SIZE_BYTES / 1024} KB limit.` },
          { status: 413 },
        );
      }
      emailContent = rawInput;
    } else {
      return NextResponse.json({ error: 'No email content provided.' }, { status: 400 });
    }

    // ── Parse and analyse ──────────────────────────────────────────
    const parsedMail = await simpleParser(emailContent as any);
    const result     = await analyzeEmail(parsedMail);

    return NextResponse.json(result, {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        // Basic security headers for API responses
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'no-store',
      },
    });
  } catch (err) {
    // Safe error — never expose stack traces
    console.error('[analyze-email] Error:', err instanceof Error ? err.message : err);
    return NextResponse.json(
      { error: safeErrorMessage(err) },
      { status: 500 },
    );
  }
}
