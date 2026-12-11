// Non-printable and invisible-dangerous characters must never reach a model
// raw. The bytes come from remote machines we do not control: control codes can
// move the cursor or rewrite what came before, bidi overrides can reorder
// text, and line/paragraph separators can split one string into what renders
// as two. An assistant that cannot see a character cannot reason about it —
// and an attacker who controls it controls the assistant's view.
//
// Policy (operator-mandated; implemented with Unicode property escapes so the
// classification is by CATEGORY, not by "code unit < 128"):
//
//   - KEEP \t (U+0009) and \n (U+000A) exactly as-is: they are our framing.
//   - NORMALISE CRLF pairs to LF, disclosed once as "N×CRLF→LF": Windows hosts
//     emit CRLF through every channel (ps-sshd hands us PowerShell's stdout,
//     native sshd the same), and escaping every one of them would bury real
//     signal under \x0d noise. Pairing preserves the line structure
//     losslessly. A LONE \r — including the first CR of "\r\r\n" and CR-only
//     (old-Mac) endings — is ESCAPED as \x0d: that is the actual overwrite
//     vector ("ABC\rXYZ" renders as "XYZ" on anything honouring CR).
//   - ESCAPE everything else matching \p{Cc} (remaining C0/C1/DEL), \p{Cf}
//     (format characters: zero-width space/joiner/non-joiner, word joiner,
//     bidi embedding/override/isolate controls, soft hyphen, tag characters,
//     ...), \p{Cs} (lone surrogates), \p{Zl}/\p{Zp} (U+2028/U+2029),
//     \p{Cn} (UNASSIGNED codepoints — no agreed rendering exists for them;
//     measured in Node 24: /\p{Cn}/u.test('\u0378') is true, false for the
//     assigned U+0377. Zero false-positive risk: anything the Unicode
//     Consortium later assigns simply stops matching), and U+FFFD.
//   - KEEP \p{Zs} (NBSP U+00A0, IDEOGRAPHIC SPACE U+3000, ...) and \p{Mn}
//     (variation selectors, combining marks): they RENDER — they do not move
//     the cursor, reorder, or hide. Copy-fidelity caveat for Zs: NBSP copies
//     as U+00A0, which some downstream systems mangle; keeping it is still
//     the faithful choice versus rewriting visible text.
//   - U+FFFD is reported as undecodable bytes, never passed off as content:
//     it is almost always the residue of invalid input, and pretending it is
//     text would launder exactly the corruption this module exists to surface.
//   - Escapes are visible ASCII: \xNN below U+0100, \uNNNN in the BMP,
//     \u{XXXXXX} above (astral format characters such as the tag block).
//   - Legitimate text passes through untouched: café, 日本語, 🌍 contain no
//     forbidden category and are never escaped or rewritten.
//   - Any altered string gets ONE bounded summary so the consumer knows the
//     text was modified and how: "[2 non-printables escaped: 2×ESC; 3×CRLF→LF]".
//     At most 5 distinct escape classes are listed; the rest collapse to
//     "+k more". The CRLF normalisation count is a separate disclosed clause.
//
// WRITE-BACK TRADEOFF (deliberate, discussed with the operator): the sanitized
// view is ONE-WAY. An agent that copies escaped text back through file_write or
// file_patch writes literal backslash sequences, not the original bytes — a
// corrupted-but-VISIBLE write beats an invisible reordering. file_patch fails
// to MATCH (and therefore refuses) when an oldString carries escapes that are
// not literally in the file, so the failure mode is refusal, not silent
// corruption. For byte-exact manipulation use file_download/file_upload (these
// stream; they never decode) or match against raw bytes with exec.
//
// Known gaps (admitted, not hidden):
//   - sanitizeUnknown does NOT attach a per-string summary to nested strings:
//     a forbidden character inside structuredContent is escaped as visible
//     ASCII, while only the text block carries the "[… escaped]" note. The
//     result-level `sanitized` marker DOES cover structured alterations (the
//     counts are the union of the text and structured surfaces), so altered
//     structuredContent is never undisclosed — but the disclosure is not
//     repeated inside each nested string.
//   - RULING (deliberate, recorded): private-use areas (\p{Co}) are NOT
//     escaped. They render visibly (no cursor movement, no reordering) and
//     fonts have legitimate PUA glyphs (emoji PUA, corporate fonts), so
//     escaping them would corrupt real text. Unassigned codepoints (\p{Cn})
//     ARE escaped — the earlier "cannot be enumerated without a range table"
//     rationale was MEASURED FALSE: /\p{Cn}/u is a real property match
//     (U+0378 true, U+0377 false in Node 24).

/** Every codepoint class this module escapes. \t and \n are \p{Cc} members
 *  too, so the keep-check runs before this test per character. \p{Cn} (the
 *  unassigned set) is included on purpose — see the policy header. */
const FORBIDDEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Cn}\p{Zl}\p{Zp}\uFFFD]/u;

const KEEP_TAB = '\t';
const KEEP_LF = '\n';

/** Human labels for the summary. Anything missing falls back to U+XXXX. */
const NAMES: Record<number, string> = {
  0x00: 'NUL',
  0x07: 'BEL',
  0x08: 'BS',
  0x0b: 'VT',
  0x0c: 'FF',
  0x0d: 'CR',
  0x1b: 'ESC',
  0x7f: 'DEL',
  0xad: 'SOFT-HYPHEN',
  0x200b: 'ZWSP',
  0x200c: 'ZWNJ',
  0x200d: 'ZWJ',
  0x200e: 'LRM',
  0x200f: 'RLM',
  0x2028: 'LINE-SEP',
  0x2029: 'PARA-SEP',
  0x202a: 'BIDI-LRE',
  0x202b: 'BIDI-RLE',
  0x202c: 'BIDI-PDF',
  0x202d: 'BIDI-LRO',
  0x202e: 'BIDI-RLO',
  0x2060: 'WORD-JOINER',
  0x2066: 'BIDI-LRI',
  0x2067: 'BIDI-RLI',
  0x2068: 'BIDI-FSI',
  0x2069: 'BIDI-PDI',
  0xfeff: 'BOM',
  0xfffd: 'UNDECODABLE-BYTES',
};

/** At most this many distinct classes are named in the summary. */
const SUMMARY_CLASSES = 5;

function labelFor(cp: number): string {
  return NAMES[cp] ?? `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
}

function escapeCodePoint(cp: number): string {
  if (cp < 0x100) return '\\x' + cp.toString(16).padStart(2, '0');
  if (cp <= 0xffff) return '\\u' + cp.toString(16).padStart(4, '0');
  return '\\u{' + cp.toString(16) + '}';
}

export interface SanitizeOutcome {
  /** The text with every forbidden codepoint replaced by its visible escape
   *  and every CRLF pair normalised to LF. Identical to the input when
   *  nothing was forbidden and no CRLF was present. */
  text: string;
  /** Bounded one-line description of what was altered, or null when nothing
   *  was. The consumer appends it so the alteration is never silent. */
  summary: string | null;
  /** Total number of escaped codepoints (0 when untouched). */
  escapedCount: number;
  /** Number of CRLF pairs normalised to LF (0 when none present). */
  crlfNormalized: number;
}

export function sanitizeText(input: string): SanitizeOutcome {
  // Pre-pass: CRLF pairs normalise to LF, counted for disclosure. Lone CRs
  // survive into the escape loop below — they are the overwrite vector.
  let text = input;
  let crlfNormalized = 0;
  if (input.includes('\r\n')) {
    let idx = 0;
    while ((idx = input.indexOf('\r\n', idx)) !== -1) {
      crlfNormalized++;
      idx += 2;
    }
    text = input.split('\r\n').join('\n');
  }

  // Fast path: the overwhelmingly common case is clean AND CR-free.
  if (crlfNormalized === 0 && !FORBIDDEN.test(text)) {
    return { text: input, summary: null, escapedCount: 0, crlfNormalized: 0 };
  }

  const out: string[] = [];
  const counts = new Map<number, number>();
  let total = 0;
  for (const ch of text) {
    if (ch === KEEP_TAB || ch === KEEP_LF) {
      out.push(ch);
      continue;
    }
    const cp = ch.codePointAt(0)!;
    if (FORBIDDEN.test(ch)) {
      out.push(escapeCodePoint(cp));
      counts.set(cp, (counts.get(cp) ?? 0) + 1);
      total++;
    } else {
      out.push(ch);
    }
  }

  const parts: string[] = [];
  if (total > 0) {
    const sorted = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0] - b[0]);
    const shown = sorted.slice(0, SUMMARY_CLASSES).map(([cp, n]) => `${n}×${labelFor(cp)}`);
    if (sorted.length > SUMMARY_CLASSES) shown.push(`+${sorted.length - SUMMARY_CLASSES} more`);
    parts.push(`${total} non-printable${total === 1 ? '' : 's'} escaped: ${shown.join(', ')}`);
  }
  if (crlfNormalized > 0) parts.push(`${crlfNormalized}×CRLF→LF`);
  const summary = parts.length > 0 ? `[${parts.join('; ')}]` : null;

  return { text: out.join(''), summary, escapedCount: total, crlfNormalized };
}

/** Depth cap for recursive structures: our own payloads are shallow; this only
 *  exists so a pathological value cannot blow the stack. */
const MAX_DEPTH = 64;

/** Running tally of what a recursive pass changed. */
interface SanitizeTally {
  escaped: number;
  crlfNormalized: number;
}

/** The recursive walker. `tally` is optional: sanitizeUnknown (the historical
 *  entry point) ignores it, sanitizeUnknownReported accumulates through it. */
function sanitizeUnknownInner(value: unknown, depth: number, tally?: SanitizeTally): unknown {
  if (typeof value === 'string') {
    const r = sanitizeText(value);
    if (tally) {
      tally.escaped += r.escapedCount;
      tally.crlfNormalized += r.crlfNormalized;
    }
    return r.text;
  }
  if (depth >= MAX_DEPTH) return value;
  if (Array.isArray(value)) return value.map((v) => sanitizeUnknownInner(v, depth + 1, tally));
  if (value !== null && typeof value === 'object') {
    const proto = Object.getPrototypeOf(value) as object | null;
    if (proto === Object.prototype || proto === null) {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        const ck = sanitizeText(k);
        if (tally) {
          tally.escaped += ck.escapedCount;
          tally.crlfNormalized += ck.crlfNormalized;
        }
        out[ck.text] = sanitizeUnknownInner(v, depth + 1, tally);
      }
      return out;
    }
  }
  return value;
}

/** Recursively sanitize every string in a structured value (keys included —
 *  keys can originate from remote data too). Non-string leaves pass through
 *  untouched; arrays and plain objects are rebuilt, other objects (class
 *  instances, Maps, ...) are returned as-is rather than mangled.
 *
 *  Note: sanitizing a key could in principle collide two keys; structured
 *  results are display/payload data, not an index, and collisions only occur
 *  when a key contained forbidden characters to begin with. */
export function sanitizeUnknown(value: unknown, depth = 0): unknown {
  return sanitizeUnknownInner(value, depth);
}

export interface SanitizeReport {
  /** The sanitized value — same rebuild rules as sanitizeUnknown. */
  value: unknown;
  /** Forbidden codepoints escaped across the WHOLE tree (string values and
   *  object keys). 0 when nothing was altered. */
  escaped: number;
  /** CRLF pairs normalised to LF across the whole tree. 0 when none. */
  crlfNormalized: number;
}

/** sanitizeUnknown, but reporting what it changed, so a caller can disclose
 *  the alteration on the surface a programmatic consumer reads. The funnel
 *  (errors.ts) derives its `sanitized` marker from text OR structured with
 *  this — remote bytes reaching structuredContent used to be escaped with no
 *  marker at all when the text block happened to be clean. */
export function sanitizeUnknownReported(value: unknown): SanitizeReport {
  const tally: SanitizeTally = { escaped: 0, crlfNormalized: 0 };
  const out = sanitizeUnknownInner(value, 0, tally);
  return { value: out, escaped: tally.escaped, crlfNormalized: tally.crlfNormalized };
}
