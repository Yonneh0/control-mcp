import { describe, it, expect } from 'vitest';
import {
  cutAtCodepointBoundary,
  decodeUtf8Strict,
  detectLineEnding,
  detectLineEndingBytes,
  hasUtf8Bom,
  isValidUtf8,
} from '../src/transports/utf8.js';

// Unit pins for the truncation/validity primitives. The end-to-end behaviour
// (file_read refusing invalid UTF-8, cutting maxBytes on a codepoint boundary)
// is pinned in test/file-encoding.test.ts; this file pins the math.

const euro = Buffer.from('€', 'utf8'); // E2 82 AC — 3 bytes
const ab = Buffer.from('ab', 'utf8');

describe('cutAtCodepointBoundary', () => {
  it('returns the buffer untouched when it already fits', () => {
    const buf = Buffer.concat([ab, euro]);
    expect(cutAtCodepointBoundary(buf, 100)).toBe(buf); // same reference: no copy
    expect(cutAtCodepointBoundary(buf, buf.length)).toBe(buf);
  });

  it('never leaves a partial multibyte sequence at the end', () => {
    // 59 euros = 177 bytes; cut at 179 lands inside the 60th euro.
    const buf = Buffer.concat(Array(62).fill(euro));
    const cut = cutAtCodepointBoundary(buf, 179);
    expect(cut.length).toBe(177);
    expect(cut.toString('utf8')).not.toContain('\uFFFD');
    expect(() => new TextDecoder('utf-8', { fatal: true }).decode(cut)).not.toThrow();
  });

  it('drops the whole character when a 2/3/4-byte sequence straddles the cut', () => {
    const two = Buffer.from('é', 'utf8'); // C3 A9
    const three = euro;
    const four = Buffer.from('𞤀', 'utf8'); // F0 9E A4 80 (Adlam)
    for (const seq of [two, three, four]) {
      const buf = Buffer.concat([Buffer.from('x'), seq]);
      for (let cut = 1; cut < buf.length; cut++) {
        const out = cutAtCodepointBoundary(buf, cut);
        expect(out.length).toBeLessThanOrEqual(cut);
        expect(() => new TextDecoder('utf-8', { fatal: true }).decode(out)).not.toThrow();
      }
    }
  });

  it('keeps everything when the cut lands exactly on a boundary', () => {
    const buf = Buffer.concat([Buffer.from('x'), euro, Buffer.from('y')]);
    const out = cutAtCodepointBoundary(buf, 4); // 'x' + full euro
    expect(out.toString('utf8')).toBe('x€');
    const out2 = cutAtCodepointBoundary(buf, 7); // everything
    expect(out2.toString('utf8')).toBe('x€y');
  });

  it('handles the degenerate cuts', () => {
    expect(cutAtCodepointBoundary(euro, 0).length).toBe(0);
    expect(cutAtCodepointBoundary(Buffer.alloc(0), 5).length).toBe(0);
    // A buffer that is nothing but continuation bytes (corrupt input) must not
    // loop forever or throw: cutting anywhere inside it drains to empty.
    expect(cutAtCodepointBoundary(Buffer.from([0x80, 0x80, 0x80]), 2).length).toBe(0);
    // When the whole (invalid) buffer fits, it is returned as-is — the cut
    // guarantee is about not SPLITTING a sequence, not about validating input;
    // validity is the caller's gate (decodeUtf8Strict / isValidUtf8).
    const corrupt = Buffer.from([0x80, 0x80, 0x80]);
    expect(cutAtCodepointBoundary(corrupt, 3)).toBe(corrupt);
  });
});

describe('strict decode + validity', () => {
  it('isValidUtf8 accepts valid and rejects cp1252-style bytes', () => {
    expect(isValidUtf8(Buffer.from('café €', 'utf8'))).toBe(true);
    // 'caf\xe9?' — the exact shape of the measured data-loss fixture.
    expect(isValidUtf8(Buffer.from([0x63, 0x61, 0x66, 0xe9, 0x3f, 0x0a]))).toBe(false);
    expect(isValidUtf8(Buffer.from([0xe2, 0x82]))).toBe(false); // truncated euro
  });

  it('decodeUtf8Strict throws instead of substituting U+FFFD', () => {
    expect(() => decodeUtf8Strict(Buffer.from([0x63, 0x61, 0x66, 0xe9]))).toThrow(TypeError);
    expect(decodeUtf8Strict(Buffer.from('ok', 'utf8'))).toBe('ok');
  });

  it('decodeUtf8Strict strips a leading BOM (callers must re-add it on write-back)', () => {
    const buf = Buffer.from([0xef, 0xbb, 0xbf, 0x68, 0x69]);
    expect(decodeUtf8Strict(buf)).toBe('hi');
    expect(hasUtf8Bom(buf)).toBe(true);
    expect(hasUtf8Bom(Buffer.from('hi'))).toBe(false);
  });
});

describe('line-ending detection', () => {
  it('classifies lf / crlf / mixed / none', () => {
    expect(detectLineEnding('a\nb\n')).toBe('lf');
    expect(detectLineEnding('a\r\nb\r\n')).toBe('crlf');
    expect(detectLineEnding('a\r\nb\n')).toBe('mixed');
    expect(detectLineEnding('no newlines')).toBe('none');
    expect(detectLineEnding('')).toBe('none');
    // A leading \n is a lone LF even at index 0.
    expect(detectLineEnding('\nx')).toBe('lf');
  });

  it('byte-level sibling agrees and works on non-UTF8 input', () => {
    expect(detectLineEndingBytes(Buffer.from('a\r\nb\r\n'))).toBe('crlf');
    // Invalid UTF-8 elsewhere must not derail the ASCII scan.
    expect(detectLineEndingBytes(Buffer.from([0xe9, 0x0d, 0x0a, 0x61, 0x0a]))).toBe('mixed');
  });
});