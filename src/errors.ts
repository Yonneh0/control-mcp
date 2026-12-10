import { DEFAULT_HINTS } from './hints.js';
import { sanitizeText, sanitizeUnknown } from './sanitize.js';

/** Runtime source of truth for the error codes. `as const satisfies` keeps the
 *  literal tuple inspectable at runtime while the type below derives from it, so
 *  the hint/error tests enumerate the codes instead of hand-listing them (a
 *  hand-listed mirror drifts silently; this one cannot). */
export const ERR_CODES = [
  'AUTH_FAILED',
  'HOST_UNREACHABLE',
  'CAPABILITY_UNAVAILABLE',
  'TRANSPORT_SEVERED_RISK',
  'TIMEOUT',
  'SESSION_GONE',
  'BAD_ARGS',
  'REMOTE_ERROR',
  'INTERNAL',
] as const satisfies readonly string[];

export type ErrCode = (typeof ERR_CODES)[number];

export function toolError(
  code: ErrCode,
  message: string,
  detail?: Record<string, unknown>,
  hint?: string,
) {
  const structured: { code: ErrCode; message: string; detail?: Record<string, unknown>; hint?: string } = { code, message };
  if (detail) structured.detail = detail;
  // Every refusal carries an actionable next step so a calling AI can recover on
  // its own. A call site may pass a specific hint; otherwise the per-code table
  // is the safety net. It rides on the text line so even single-block clients see
  // it, and on structuredContent for programmatic callers.
  const guidance = hint ?? DEFAULT_HINTS[code];
  if (guidance) structured.hint = guidance;
  // Remote-controlled bytes can end up in a message/detail/hint (a stderr
  // excerpt, a path echoed back). No non-printable may reach the model raw:
  // the text block and every string in structuredContent go through the
  // sanitizer, and the text block carries the bounded "what was escaped"
  // summary so the alteration is never silent.
  const cleanStructured = sanitizeUnknown(structured) as typeof structured;
  const raw = guidance ? `[${code}] ${message}\n→ ${guidance}` : `[${code}] ${message}`;
  const clean = sanitizeText(raw);
  return {
    isError: true as const,
    content: [{ type: 'text' as const, text: clean.summary ? `${clean.text}\n${clean.summary}` : clean.text }],
    structuredContent: cleanStructured,
  };
}

export function toolText(text: string, extra?: Record<string, unknown>) {
  // Same contract as toolError: every tool result is built here, so this is
  // the choke point for success paths. The text block and structuredContent
  // are both sanitized (the model sees both — sanitizing only one is a
  // bypass), and the text block carries the bounded summary when anything
  // was escaped.
  const clean = sanitizeText(text);
  return {
    content: [{ type: 'text' as const, text: clean.summary ? `${clean.text}\n${clean.summary}` : clean.text }],
    ...(extra ? { structuredContent: sanitizeUnknown(extra) as Record<string, unknown> } : {}),
  };
}

export class ControlError extends Error {
  readonly code: ErrCode;
  readonly detail?: Record<string, unknown>;
  readonly hint?: string;
  constructor(code: ErrCode, message: string, detail?: Record<string, unknown>, hint?: string) {
    super(message);
    this.name = 'ControlError';
    this.code = code;
    this.detail = detail;
    this.hint = hint;
  }
}
