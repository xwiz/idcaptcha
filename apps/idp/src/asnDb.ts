import { createReadStream } from 'node:fs';
import { open } from 'node:fs/promises';
import readline from 'node:readline';
import zlib from 'node:zlib';

type AsnRange = {
  firstIp: number;
  lastIp: number;
  asn: number;
  country?: string;
  description?: string;
};

type AsnRangeV6 = {
  firstIp: bigint;
  lastIp: bigint;
  asn: number;
  country?: string;
  description?: string;
};

function ipv4ToLong(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let out = 0;
  for (const p of parts) {
    const n = Number.parseInt(p, 10);
    if (!Number.isFinite(n) || n < 0 || n > 255) return null;
    out = (out << 8) | n;
  }
  return out >>> 0;
}

function ipv6ToBigInt(ip: string): bigint | null {
  const raw = String(ip ?? '').trim();
  if (!raw) return null;
  if (!raw.includes(':')) return null;

  const zoneIdx = raw.indexOf('%');
  const noZone = zoneIdx >= 0 ? raw.slice(0, zoneIdx) : raw;

  const parts = noZone.split('::');
  if (parts.length > 2) return null;

  const left = parts[0] ? parts[0].split(':').filter(Boolean) : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(':').filter(Boolean) : [];

  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;

  const full = [...left, ...new Array(missing).fill('0'), ...right];
  if (full.length !== 8) return null;

  let out = 0n;
  for (const h of full) {
    const hn = Number.parseInt(h, 16);
    if (!Number.isFinite(hn) || hn < 0 || hn > 0xffff) return null;
    const v = BigInt(hn);
    out = (out << 16n) | v;
  }
  return out;
}

export class AsnLookup {
  private ranges4: AsnRange[] = [];
  private ranges6: AsnRangeV6[] = [];
  private cache = new Map<string, { asn?: number; expiresAtMs: number }>();
  private cacheLimit = 10_000;

  async loadDatabase(filePath: string, opts?: { append?: boolean }): Promise<void> {
    const isGzip = filePath.toLowerCase().endsWith('.gz');
    const file = isGzip ? null : await open(filePath, 'r');
    const input = isGzip ? createReadStream(filePath).pipe(zlib.createGunzip()) : file!.createReadStream();
    const rl = readline.createInterface({ input, crlfDelay: Infinity });

    const append = opts?.append === true;
    const ranges4: AsnRange[] = append ? [...this.ranges4] : [];
    const ranges6: AsnRangeV6[] = append ? [...this.ranges6] : [];
    for await (const line of rl) {
      const trimmed = String(line ?? '').trim();
      if (!trimmed) continue;
      const [firstIpStr, lastIpStr, asnStr, country, description] = trimmed.split('\t');
      const firstRaw = String(firstIpStr ?? '').trim();
      const lastRaw = String(lastIpStr ?? '').trim();
      const asn = Number.parseInt(String(asnStr ?? '').trim(), 10);
      if (!Number.isFinite(asn) || asn <= 0) continue;

      if (firstRaw.includes(':') || lastRaw.includes(':')) {
        const firstIp6 = ipv6ToBigInt(firstRaw);
        const lastIp6 = ipv6ToBigInt(lastRaw);
        if (firstIp6 === null || lastIp6 === null) continue;
        ranges6.push({
          firstIp: firstIp6,
          lastIp: lastIp6,
          asn,
          country: country ? String(country) : undefined,
          description: description ? String(description) : undefined,
        });
      } else {
        const firstIp4 = ipv4ToLong(firstRaw);
        const lastIp4 = ipv4ToLong(lastRaw);
        if (firstIp4 === null || lastIp4 === null) continue;
        ranges4.push({
          firstIp: firstIp4,
          lastIp: lastIp4,
          asn,
          country: country ? String(country) : undefined,
          description: description ? String(description) : undefined,
        });
      }
    }

    if (file) await file.close();

    ranges4.sort((a, b) => a.firstIp - b.firstIp);
    ranges6.sort((a, b) => (a.firstIp < b.firstIp ? -1 : a.firstIp > b.firstIp ? 1 : 0));
    this.ranges4 = ranges4;
    this.ranges6 = ranges6;
  }

  lookupAsn(ip: string): number | undefined {
    const k = String(ip ?? '');
    const now = Date.now();

    const cached = this.cache.get(k);
    if (cached && cached.expiresAtMs > now) {
      return cached.asn;
    }

    const asn = this.lookupAsnNoCache(k);

    this.cache.set(k, { asn, expiresAtMs: now + 5 * 60 * 1000 });
    if (this.cache.size > this.cacheLimit) {
      const firstKey = this.cache.keys().next().value as string | undefined;
      if (firstKey) this.cache.delete(firstKey);
    }

    return asn;
  }

  private lookupAsnNoCache(ip: string): number | undefined {
    if (ip.includes(':')) {
      const longIp = ipv6ToBigInt(ip);
      if (longIp === null) return undefined;
      const idx = this.binarySearch6(longIp);
      if (idx < 0) return undefined;
      const r = this.ranges6[idx];
      if (longIp <= r.lastIp && r.asn > 0) return r.asn;
      return undefined;
    }

    const longIp = ipv4ToLong(ip);
    if (longIp === null) return undefined;
    const idx = this.binarySearch4(longIp);
    if (idx < 0) return undefined;
    const r = this.ranges4[idx];
    if (longIp <= r.lastIp && r.asn > 0) return r.asn;
    return undefined;
  }

  private binarySearch4(longIp: number): number {
    let left = 0;
    let right = this.ranges4.length - 1;
    while (left <= right) {
      const mid = Math.floor((left + right) / 2);
      const r = this.ranges4[mid];
      if (longIp >= r.firstIp && longIp <= r.lastIp) return mid;
      if (longIp < r.firstIp) right = mid - 1;
      else left = mid + 1;
    }
    return -1;
  }

  private binarySearch6(longIp: bigint): number {
    let left = 0;
    let right = this.ranges6.length - 1;
    while (left <= right) {
      const mid = Math.floor((left + right) / 2);
      const r = this.ranges6[mid];
      if (longIp >= r.firstIp && longIp <= r.lastIp) return mid;
      if (longIp < r.firstIp) right = mid - 1;
      else left = mid + 1;
    }
    return -1;
  }
}

export async function maybeLoadAsnDb(filePath: string): Promise<AsnLookup | null> {
  try {
    const lookup = new AsnLookup();
    await lookup.loadDatabase(filePath);
    return lookup;
  } catch {
    return null;
  }
}
