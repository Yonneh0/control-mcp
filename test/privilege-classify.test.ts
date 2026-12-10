import { describe, expect, it } from 'vitest';
import { windowsIntegrityLabel, isPrivileged } from '../src/tools/registry.js';

// Windows mandatory-integrity classification (registry.ts measurePrivilege).
// The S-1-16-<n> integrity SIDs are ORDERED - System 16384 > High 12288 >
// Medium 8192 > Low 4096 - so the classifier must COMPARE, not equality-test
// against High alone. A ps-sshd session authenticates as SYSTEM at System
// integrity (S-1-16-16384); the old `includes('S-1-16-12288')` check bucketed
// it as "standard-integrity (NOT elevated)" - inverted, in the dangerous
// direction (lead's field measurement on MSI: a working admin op reported
// below High). A second defect in the same path: consumers tested
// `privilege.includes('elevated')`, which matches the substring inside
// "NOT elevated", so a standard-integrity failure was given the hint "the
// token is elevated - check the arguments".

const SYSTEM_STDOUT =
  'GROUP INFORMATION\r\n' +
  '-----------------\r\n' +
  'Group Name    Mandatory Label\\System Mandatory Level\r\n' +
  'Type          Well-known group\r\n' +
  'SID           S-1-16-16384\r\n';

describe('windowsIntegrityLabel', () => {
  it('classifies System integrity (S-1-16-16384) as elevated, not standard', () => {
    const label = windowsIntegrityLabel(SYSTEM_STDOUT);
    expect(label).not.toBeNull();
    expect(isPrivileged(label!)).toBe(true);
    expect(label).toContain('elevated');
    expect(label).toContain('system');
  });

  it('classifies High integrity (S-1-16-12288) as elevated', () => {
    const label = windowsIntegrityLabel('Mandatory Label\\High Mandatory Level SID S-1-16-12288');
    expect(label).not.toBeNull();
    expect(isPrivileged(label!)).toBe(true);
    expect(label).toContain('high');
  });

  it('picks the highest label when several appear (max wins)', () => {
    const label = windowsIntegrityLabel('S-1-16-8192 on one line and S-1-16-16384 on another');
    expect(label).not.toBeNull();
    expect(isPrivileged(label!)).toBe(true);
    expect(label).toContain('system');
  });

  it('reports Medium integrity as NOT elevated and names the level', () => {
    const label = windowsIntegrityLabel('Mandatory Label\\Medium Mandatory Level SID S-1-16-8192');
    expect(label).not.toBeNull();
    expect(isPrivileged(label!)).toBe(false);
    expect(label).toContain('medium');
    expect(label).toContain('NOT elevated');
  });

  it('reports Low integrity as NOT elevated', () => {
    const label = windowsIntegrityLabel('S-1-16-4096');
    expect(label).not.toBeNull();
    expect(isPrivileged(label!)).toBe(false);
    expect(label).toContain('low');
  });

  it('returns null when no integrity label is present (caller keeps "not measured")', () => {
    expect(windowsIntegrityLabel('whoami output without any S-1-16 group')).toBeNull();
  });

  it('uses transport-neutral hint language (the path serves non-sshd servers too)', () => {
    const label = windowsIntegrityLabel('S-1-16-8192')!;
    expect(label).not.toContain('sshd');
  });
});

describe('isPrivileged (consumer-side check)', () => {
  it('rejects the old inverted case: a NOT-elevated label must not read as privileged', () => {
    // Pre-fix consumers used includes('elevated'), which matched the
    // substring inside "NOT elevated" and printed "the token is elevated"
    // as the failure hint for a standard-integrity token.
    expect(
      isPrivileged('standard-integrity (NOT elevated; admin effect needs an elevated session token on the target)'),
    ).toBe(false);
  });

  it('accepts elevated labels and root', () => {
    expect(isPrivileged('elevated-high-integrity')).toBe(true);
    expect(isPrivileged('elevated-system-integrity')).toBe(true);
    expect(isPrivileged('root')).toBe(true);
  });

  it('rejects unmeasured and non-root results', () => {
    expect(isPrivileged('not measured (introspection unavailable)')).toBe(false);
    expect(isPrivileged('non-root (uid 1000; sudo may still work if passwordless)')).toBe(false);
  });
});