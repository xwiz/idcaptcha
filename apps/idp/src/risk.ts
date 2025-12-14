import crypto from 'node:crypto';

export type DeviceSignals = {
  uaHash: string;
  ipHash: string;
  acceptLanguage?: string;
  secChUa?: string;
  secChUaPlatform?: string;
  secChUaMobile?: string;
  asn?: number;
};

export type DeviceRecord = {
  firstSeenAt: string;
  lastSeenAt: string;
  seenCount: number;
  lastIpHash?: string;
  lastAsn?: number;
  lastGeoToken?: string;
  lastGeoEpoch?: number;
  silentReauthEnabled?: boolean;
};

export type DeviceRegistry = Record<string, DeviceRecord>;

export type SilentReauthPolicy = {
  requireGeo?: boolean;
  maxGeoKm?: number;
  requireAsnStable?: boolean;
  requireIpStable?: boolean;
};

export type NetworkSignals = {
  ipHash?: string;
  asn?: number;
  geoToken?: string;
  geoEpoch?: number;
};

export type SignalAssessment = {
  ipStable?: boolean;
  asnStable?: boolean;
  geoPresent?: boolean;
  geoDistanceKm?: number;
  geoDistanceBucket?: 'near' | 'medium' | 'far' | 'unknown';
};

export type RiskDecision =
  | { ok: true; trusted: true; reason: 'known_recent' }
  | { ok: true; trusted: false; reason: 'known_stale' | 'new_device' }
  | { ok: false; error: 'untrusted_device'; reason: 'known_stale' | 'new_device' };

function clamp(n: number, min: number, max: number): number {
  if (n < min) return min;
  if (n > max) return max;
  return n;
}

function popcnt32(v: number): number {
  v = v - ((v >>> 1) & 0x55555555);
  v = (v & 0x33333333) + ((v >>> 2) & 0x33333333);
  return (((v + (v >>> 4)) & 0x0f0f0f0f) * 0x01010101) >>> 24;
}

export function hammingDistanceHex(aHex: string, bHex: string): number | null {
  const a = String(aHex ?? '').trim().toLowerCase();
  const b = String(bHex ?? '').trim().toLowerCase();
  if (!a || !b) return null;
  if (a.length !== b.length) return null;
  if (a.length % 8 !== 0) return null;

  let dist = 0;
  for (let i = 0; i < a.length; i += 8) {
    const aw = Number.parseInt(a.slice(i, i + 8), 16);
    const bw = Number.parseInt(b.slice(i, i + 8), 16);
    if (!Number.isFinite(aw) || !Number.isFinite(bw)) return null;
    dist += popcnt32((aw ^ bw) >>> 0);
  }
  return dist;
}

type ParsedGeoTokenV1 = { v: 'v1'; g5?: string; g10?: string };

function parseGeoToken(token: string): ParsedGeoTokenV1 | null {
  const t = String(token ?? '').trim();
  if (!t) return null;
  if (!t.startsWith('v1.')) return null;

  const parts = t.split('.');
  const out: ParsedGeoTokenV1 = { v: 'v1' };
  for (const p of parts) {
    if (p === 'v1') continue;
    const idx = p.indexOf('=');
    if (idx <= 0) continue;
    const k = p.slice(0, idx);
    const v = p.slice(idx + 1);
    if (!v) continue;
    if (k === 'g5') out.g5 = v;
    if (k === 'g10') out.g10 = v;
  }
  if (!out.g5 && !out.g10) return null;
  return out;
}

export function approxGeoDistanceKmFromTokens(aToken: string, bToken: string): number | null {
  const a = parseGeoToken(aToken);
  const b = parseGeoToken(bToken);
  if (!a || !b) return null;

  if (a.g5 && b.g5 && a.g5 === b.g5) return 0;
  if (a.g10 && b.g10 && a.g10 === b.g10) return 10;

  return 200;
}

export function bucketGeoDistanceKm(km: number | null | undefined): SignalAssessment['geoDistanceBucket'] {
  if (typeof km !== 'number' || !Number.isFinite(km) || km < 0) return 'unknown';
  if (km <= 5) return 'near';
  if (km <= 10) return 'medium';
  return 'far';
}

export function upsertSignals(args: {
  record: DeviceRecord;
  nowIso: string;
  network?: NetworkSignals;
  silentReauthEnabled?: boolean;
}): DeviceRecord {
  const net = args.network ?? {};
  return {
    firstSeenAt: args.record.firstSeenAt,
    lastSeenAt: args.record.lastSeenAt,
    seenCount: args.record.seenCount,
    lastIpHash: typeof net.ipHash === 'string' && net.ipHash ? net.ipHash : args.record.lastIpHash,
    lastAsn: typeof net.asn === 'number' && Number.isFinite(net.asn) ? net.asn : args.record.lastAsn,
    lastGeoToken: typeof net.geoToken === 'string' && net.geoToken ? net.geoToken : args.record.lastGeoToken,
    lastGeoEpoch: typeof net.geoEpoch === 'number' && Number.isFinite(net.geoEpoch) ? net.geoEpoch : args.record.lastGeoEpoch,
    silentReauthEnabled: typeof args.silentReauthEnabled === 'boolean' ? args.silentReauthEnabled : args.record.silentReauthEnabled,
  };
}

export function assessSignals(args: {
  stored?: NetworkSignals;
  current?: NetworkSignals;
  policy?: SilentReauthPolicy;
}): SignalAssessment {
  const stored = args.stored ?? {};
  const current = args.current ?? {};
  const policy = args.policy ?? {};

  const ipStable = stored.ipHash && current.ipHash ? stored.ipHash === current.ipHash : undefined;
  const asnStable = typeof stored.asn === 'number' && typeof current.asn === 'number' ? stored.asn === current.asn : undefined;

  const geoPresent = Boolean(current.geoToken);
  let geoDistanceKm: number | null = null;
  if (stored.geoToken && current.geoToken && stored.geoEpoch !== undefined && current.geoEpoch !== undefined) {
    if (stored.geoEpoch === current.geoEpoch) {
      geoDistanceKm = approxGeoDistanceKmFromTokens(stored.geoToken, current.geoToken);
    }
  } else if (stored.geoToken && current.geoToken) {
    geoDistanceKm = approxGeoDistanceKmFromTokens(stored.geoToken, current.geoToken);
  }

  if (stored.geoToken && current.geoToken && geoDistanceKm === null) {
    geoDistanceKm = 200;
  }

  const geoDistanceBucket = bucketGeoDistanceKm(geoDistanceKm);

  if (policy.requireGeo && !current.geoToken) {
    return { ipStable, asnStable, geoPresent: false, geoDistanceKm: undefined, geoDistanceBucket: 'unknown' };
  }

  return {
    ipStable,
    asnStable,
    geoPresent,
    geoDistanceKm: geoDistanceKm ?? undefined,
    geoDistanceBucket,
  };
}

export function canSilentReauth(args: {
  stored: NetworkSignals;
  current: NetworkSignals;
  policy: SilentReauthPolicy;
}): { ok: true; assessment: SignalAssessment } | { ok: false; reason: string; assessment: SignalAssessment } {
  const policy = args.policy ?? {};
  const assessment = assessSignals({ stored: args.stored, current: args.current, policy });

  if (policy.requireGeo && !args.current.geoToken) {
    return { ok: false, reason: 'geo_required', assessment };
  }
  if (policy.requireAsnStable && typeof assessment.asnStable === 'boolean' && !assessment.asnStable) {
    return { ok: false, reason: 'asn_changed', assessment };
  }
  if (policy.requireIpStable && typeof assessment.ipStable === 'boolean' && !assessment.ipStable) {
    return { ok: false, reason: 'ip_changed', assessment };
  }
  if (typeof policy.maxGeoKm === 'number' && Number.isFinite(policy.maxGeoKm) && typeof assessment.geoDistanceKm === 'number') {
    if (assessment.geoDistanceKm > policy.maxGeoKm) {
      return { ok: false, reason: 'geo_far', assessment };
    }
  }

  return { ok: true, assessment };
}

export type TrustResult =
  | { trusted: true; reason: 'known_recent'; lastSeenAt: string }
  | { trusted: false; reason: 'known_stale' | 'new_device'; lastSeenAt?: string };

export function computeFingerprint(signals: DeviceSignals): string {
  const payload = [
    signals.uaHash,
    signals.acceptLanguage ?? '',
    signals.secChUa ?? '',
    signals.secChUaPlatform ?? '',
    signals.secChUaMobile ?? '',
  ].join('|');

  return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
}

export function decideRisk(args: {
  registry: DeviceRegistry;
  fingerprint: string;
  nowIso: string;
  trustedDeviceDays: number;
  requireTrustedDevice: boolean;
}): RiskDecision {
  const t = isTrustedDevice({
    registry: args.registry,
    fingerprint: args.fingerprint,
    nowIso: args.nowIso,
    trustedDeviceDays: args.trustedDeviceDays,
  });

  if (t.trusted) {
    return { ok: true, trusted: true, reason: 'known_recent' };
  }

  if (args.requireTrustedDevice) {
    return { ok: false, error: 'untrusted_device', reason: t.reason };
  }

  return { ok: true, trusted: false, reason: t.reason };
}

export function isTrustedDevice(args: {
  registry: DeviceRegistry;
  fingerprint: string;
  nowIso: string;
  trustedDeviceDays: number;
}): TrustResult {
  const rec = args.registry[args.fingerprint];
  if (!rec) {
    return { trusted: false, reason: 'new_device' };
  }

  const now = new Date(args.nowIso).getTime();
  const last = new Date(rec.lastSeenAt).getTime();
  const maxAgeMs = args.trustedDeviceDays * 24 * 60 * 60 * 1000;

  if (Number.isFinite(now) && Number.isFinite(last) && now - last <= maxAgeMs) {
    return { trusted: true, reason: 'known_recent', lastSeenAt: rec.lastSeenAt };
  }

  return { trusted: false, reason: 'known_stale', lastSeenAt: rec.lastSeenAt };
}

export function upsertDevice(args: {
  registry: DeviceRegistry;
  fingerprint: string;
  nowIso: string;
}): DeviceRegistry {
  const existing = args.registry[args.fingerprint];
  if (!existing) {
    return {
      ...args.registry,
      [args.fingerprint]: {
        firstSeenAt: args.nowIso,
        lastSeenAt: args.nowIso,
        seenCount: 1,
        lastIpHash: undefined,
        lastAsn: undefined,
        lastGeoToken: undefined,
        lastGeoEpoch: undefined,
        silentReauthEnabled: undefined,
      },
    };
  }

  return {
    ...args.registry,
    [args.fingerprint]: {
      firstSeenAt: existing.firstSeenAt,
      lastSeenAt: args.nowIso,
      seenCount: existing.seenCount + 1,
      lastIpHash: existing.lastIpHash,
      lastAsn: existing.lastAsn,
      lastGeoToken: existing.lastGeoToken,
      lastGeoEpoch: existing.lastGeoEpoch,
      silentReauthEnabled: existing.silentReauthEnabled,
    },
  };
}
