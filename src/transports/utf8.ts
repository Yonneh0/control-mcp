// UTF-8 boundary, validity, and line-ending helpers shared by the file tools
// and the output-cap paths. Pure functions — no I/O, no globals, no deps.
//
// Why these exist (measured defects they close):
//   - slicing a buffer at an arbitrary byte count can land mid-codepoint; the
//     remainder decodes as a phantom U+FFFD that looks like file content.
//   - Buffer.toString('utf8') silently replaces undecodable bytes with U+FFFD,
//     so a read-modify-write cycle permanently corrupts legacy-codepage files.
//   - line endings were stripped for display without ever being disclosed, so
//     a rewrite could flip a whole file's style unnoticed.

/** Cut a buffer so the result ends on a UTF-8 codepoint boundary: a partial
 *  multibyte sequence is dropped whole rather than left to decode as U+FFFD.
 *  The result is always <= maxBytes. When the cut lands inside a character the
 *  entire character is discarded, so the caller loses at most one character's
 *  worth of bytes and never gains an invalid tail. */
export function cutAtCodepointBoundary(buf: Buffer, maxBytes: number): Buffer {
  if (buf.length <= maxBytes) return buf;
  let end = maxBytes;
  // If the first dropped byte is a continuation byte (10xxxxxx), the character
  // it belongs to straddles the cut: walk back to its lead byte and drop the
  // whole character. If the first dropped byte is a lead byte or ASCII, the
  // kept region already ends cleanly (a lead byte there cannot be the start of
  // a straddling sequence whose tail we kept).
  while (end > 0 && (buf[end] & 0xc0) === 0x80) end--;
  return buf.subarray(0, end);
}

/** True when every byte decodes as valid UTF-8 (strict, no substitution). */
export function isValidUtf8(buf: Buffer): boolean {
  try {
    new TextDecoder('utf-8', { fatal: true }).decode(buf);
    return true;
  } catch {
    return false;
  }
}

/** Decode strictly: throws a TypeError on invalid UTF-8 instead of silently
 *  substituting U+FFFD. A leading BOM is stripped (TextDecoder default) —
 *  callers that must round-trip bytes check hasUtf8Bom() first and re-prepend
 *  it on write-back. */
export function decodeUtf8Strict(buf: Buffer): string {
  return new TextDecoder('utf-8', { fatal: true }).decode(buf);
}

/** UTF-8 byte-order mark present at the start of the buffer. */
export function hasUtf8Bom(buf: Buffer): boolean {
  return buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf;
}

export type LineEnding = 'lf' | 'crlf' | 'mixed' | 'none';

function classify(lf: number, crlf: number): LineEnding {
  if (crlf > 0 && lf === 0) return 'crlf';
  if (lf > 0 && crlf === 0) return 'lf';
  if (lf > 0 && crlf > 0) return 'mixed';
  // No line terminators at all (including a lone-CR "old Mac" file): 'none'.
  return 'none';
}

/** Classify the line endings present in text. Every LF is either CRLF (an
 *  immediately preceding CR) or a lone LF; both present is 'mixed'. */
export function detectLineEnding(text: string): LineEnding {
  let lf = 0;
  let crlf = 0;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '\n') {
      if (i > 0 && text[i - 1] === '\r') crlf++;
      else lf++;
    }
  }
  return classify(lf, crlf);
}

/** Byte-level sibling for buffers that may not be valid UTF-8 — line endings
 *  are ASCII, so scanning bytes is safe on any input. */
export function detectLineEndingBytes(buf: Uint8Array): LineEnding {
  let lf = 0;
  let crlf = 0;
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0x0a) {
      if (i > 0 && buf[i - 1] === 0x0d) crlf++;
      else lf++;
    }
  }
  return classify(lf, crlf);
}