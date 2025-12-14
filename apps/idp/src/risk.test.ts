import { describe, expect, test } from 'vitest';
import { computeFingerprint, decideRisk, isTrustedDevice, upsertDevice } from './risk.js';

describe('risk', () => {
  test('computeFingerprint is stable', () => {
    const fp1 = computeFingerprint({ uaHash: 'u', ipHash: 'i', acceptLanguage: 'en', secChUaPlatform: 'Windows' });
    const fp2 = computeFingerprint({ uaHash: 'u', ipHash: 'i', acceptLanguage: 'en', secChUaPlatform: 'Windows' });
    expect(fp1).toEqual(fp2);
  });

  test('isTrustedDevice false for new device', () => {
    const out = isTrustedDevice({ registry: {}, fingerprint: 'abc', nowIso: '2025-01-01T00:00:00.000Z', trustedDeviceDays: 14 });
    expect(out.trusted).toBe(false);
    expect(out.reason).toBe('new_device');
  });

  test('isTrustedDevice true within window', () => {
    const reg = upsertDevice({ registry: {}, fingerprint: 'abc', nowIso: '2025-01-01T00:00:00.000Z' });
    const out = isTrustedDevice({ registry: reg, fingerprint: 'abc', nowIso: '2025-01-10T00:00:00.000Z', trustedDeviceDays: 14 });
    expect(out.trusted).toBe(true);
    expect(out.reason).toBe('known_recent');
  });

  test('isTrustedDevice false when stale', () => {
    const reg = upsertDevice({ registry: {}, fingerprint: 'abc', nowIso: '2025-01-01T00:00:00.000Z' });
    const out = isTrustedDevice({ registry: reg, fingerprint: 'abc', nowIso: '2025-02-01T00:00:00.000Z', trustedDeviceDays: 14 });
    expect(out.trusted).toBe(false);
    expect(out.reason).toBe('known_stale');
  });

  test('upsertDevice increments seenCount', () => {
    const reg1 = upsertDevice({ registry: {}, fingerprint: 'abc', nowIso: '2025-01-01T00:00:00.000Z' });
    const reg2 = upsertDevice({ registry: reg1, fingerprint: 'abc', nowIso: '2025-01-02T00:00:00.000Z' });
    expect(reg2.abc.seenCount).toBe(2);
    expect(reg2.abc.firstSeenAt).toBe('2025-01-01T00:00:00.000Z');
    expect(reg2.abc.lastSeenAt).toBe('2025-01-02T00:00:00.000Z');
  });

  test('decideRisk blocks when requireTrustedDevice=true and device is new', () => {
    const out = decideRisk({
      registry: {},
      fingerprint: 'abc',
      nowIso: '2025-01-01T00:00:00.000Z',
      trustedDeviceDays: 14,
      requireTrustedDevice: true,
    });
    expect(out.ok).toBe(false);
    if (!out.ok) {
      expect(out.error).toBe('untrusted_device');
      expect(out.reason).toBe('new_device');
    }
  });

  test('decideRisk blocks when requireTrustedDevice=true and device is stale', () => {
    const reg = upsertDevice({ registry: {}, fingerprint: 'abc', nowIso: '2025-01-01T00:00:00.000Z' });
    const out = decideRisk({
      registry: reg,
      fingerprint: 'abc',
      nowIso: '2025-02-01T00:00:00.000Z',
      trustedDeviceDays: 14,
      requireTrustedDevice: true,
    });
    expect(out.ok).toBe(false);
    if (!out.ok) {
      expect(out.error).toBe('untrusted_device');
      expect(out.reason).toBe('known_stale');
    }
  });
});
