// =============================================================
// InboxIntel — Security Utilities
// =============================================================
// Server-side only. Provides input validation, SSRF protection,
// file upload validation, and sanitization helpers.
// =============================================================

import sanitizeHtml from 'sanitize-html';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** Maximum allowed raw email body size (1 MB) */
export const MAX_EMAIL_SIZE_BYTES = 1024 * 1024;

/** Maximum uploaded .eml file size (2 MB) */
export const MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024;

/** Allowed file extensions for upload */
export const ALLOWED_EXTENSIONS = new Set(['.eml']);

/** Allowed MIME types for upload */
export const ALLOWED_MIME_TYPES = new Set([
  'message/rfc822',
  'application/octet-stream', // many OS/email clients send .eml as this
  'text/plain',
]);

// ---------------------------------------------------------------------------
// SSRF protection — private / reserved IP ranges
// ---------------------------------------------------------------------------

const PRIVATE_IP_RANGES = [
  /^127\./,                         // Loopback
  /^0\./,                           // This network
  /^10\./,                          // Private class A
  /^172\.(1[6-9]|2\d|3[01])\./,    // Private class B
  /^192\.168\./,                    // Private class C
  /^169\.254\./,                    // Link-local (AWS metadata)
  /^::1$/,                          // IPv6 loopback
  /^fc00:/i,                        // IPv6 ULA
  /^fe80:/i,                        // IPv6 link-local
];

const BLOCKED_HOSTNAMES = new Set([
  'localhost', 'metadata.google.internal',
  'metadata', 'broadcasthost',
]);

/**
 * Returns true if the hostname / IP is a private or reserved address.
 * Used to prevent SSRF in URL reputation checks.
 */
export function isPrivateOrReserved(host: string): boolean {
  if (BLOCKED_HOSTNAMES.has(host.toLowerCase())) return true;
  return PRIVATE_IP_RANGES.some(re => re.test(host));
}

// ---------------------------------------------------------------------------
// File upload validation
// ---------------------------------------------------------------------------

export interface FileValidationResult {
  valid: boolean;
  error?: string;
}

/**
 * Validates an uploaded file by extension, MIME type, and size.
 * Does NOT execute or read file content.
 */
export function validateUploadedFile(
  filename: string,
  mimeType: string,
  sizeBytes: number,
): FileValidationResult {
  // Extension check
  const ext = filename.slice(filename.lastIndexOf('.')).toLowerCase();
  if (!ALLOWED_EXTENSIONS.has(ext)) {
    return { valid: false, error: `File type "${ext}" is not allowed. Only .eml files are accepted.` };
  }

  // Size check
  if (sizeBytes > MAX_FILE_SIZE_BYTES) {
    return { valid: false, error: `File size exceeds the ${MAX_FILE_SIZE_BYTES / 1024 / 1024} MB limit.` };
  }

  // MIME type check — lenient because clients vary
  const normalised = mimeType.split(';')[0].trim().toLowerCase();
  if (!ALLOWED_MIME_TYPES.has(normalised)) {
    // Warn but don't hard-block — browser MIME detection is unreliable for .eml
    console.warn(`[security] Unexpected MIME type for .eml upload: ${normalised}`);
  }

  return { valid: true };
}

// ---------------------------------------------------------------------------
// Input sanitization
// ---------------------------------------------------------------------------

/** Strips all HTML tags and dangerous attributes from a string. */
export function sanitizeText(input: string): string {
  return sanitizeHtml(input, { allowedTags: [], allowedAttributes: {} });
}

/**
 * Sanitizes HTML email body for safe display.
 * Strips scripts, event handlers, object/embed/iframe tags.
 */
export function sanitizeEmailHtml(html: string): string {
  return sanitizeHtml(html, {
    allowedTags: [
      'p', 'br', 'b', 'i', 'em', 'strong', 'u', 'a', 'ul', 'ol', 'li',
      'span', 'div', 'blockquote', 'table', 'thead', 'tbody', 'tr', 'th', 'td',
      'h1', 'h2', 'h3', 'h4', 'img', 'hr',
    ],
    allowedAttributes: {
      'a': ['href', 'title'],
      'img': ['src', 'alt', 'width', 'height'],
      '*': ['style'],
    },
    allowedStyles: {
      '*': {
        // Allow only harmless CSS properties
        'color': [/.*/],
        'font-size': [/.*/],
        'font-weight': [/.*/],
        'text-align': [/.*/],
        'margin': [/.*/],
        'padding': [/.*/],
      },
    },
    // Strip all javascript: hrefs
    allowedSchemes: ['http', 'https', 'mailto'],
    disallowedTagsMode: 'discard',
  });
}

// ---------------------------------------------------------------------------
// Path traversal prevention
// ---------------------------------------------------------------------------

/**
 * Strips path traversal sequences from a filename.
 * Returns only the basename.
 */
export function safeBbasename(filename: string): string {
  return filename.replace(/[/\\]/g, '').replace(/\.{2,}/g, '').trim() || 'unknown';
}

// ---------------------------------------------------------------------------
// Request body size guard
// ---------------------------------------------------------------------------

/**
 * Returns true if a raw string payload exceeds the allowed limit.
 */
export function exceedsMaxSize(payload: string): boolean {
  return Buffer.byteLength(payload, 'utf8') > MAX_EMAIL_SIZE_BYTES;
}

// ---------------------------------------------------------------------------
// Error sanitization — never leak stack traces to clients
// ---------------------------------------------------------------------------

export function safeErrorMessage(err: unknown): string {
  if (err instanceof Error) {
    // Return only the message, not the stack
    return err.message.replace(/[\n\r][\s\S]*$/, '').slice(0, 200);
  }
  return 'An unexpected error occurred.';
}
