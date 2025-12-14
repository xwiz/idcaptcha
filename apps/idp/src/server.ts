import Fastify from 'fastify';
import type { FastifyReply, FastifyRequest } from 'fastify';
import cors from '@fastify/cors';
import fastifyStatic from '@fastify/static';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { appendFile, readFile, writeFile } from 'node:fs/promises';
import crypto from 'node:crypto';
import { nanoid } from 'nanoid';
import WebAuthn from '@tanglemesh/webauthn-server';
import { exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT } from 'jose';
import { assessSignals, canSilentReauth, computeFingerprint, decideRisk, isTrustedDevice } from './risk.js';
import type { DeviceRegistry, DeviceSignals, NetworkSignals, SilentReauthPolicy } from './risk.js';
import { maybeLoadAsnDb } from './asnDb.js';
import { createChallengeStore } from './challengeStore.js';
import { createRefreshStore, newRefreshToken, sha256HexString as sha256HexStringRt } from './refreshStore.js';
import { createDeviceStore } from './deviceStore.js';
import { createRateLimiter } from './rateLimiter.js';

type SiteConfig = {
  allowedOrigins: string[];
  name?: string;
  logoUrl?: string;
  theme?: {
    accent?: string;
    accentText?: string;
  };
  policy?: {
    trustedDeviceDays?: number;
    silentReauth?: SilentReauthPolicy;
  };
};

type StoreUser = {
  address: string;
  authCount: number;
  sitesUsed: string[];
  firstSeenAt: string;
  lastSeenAt: string;
};

type UserProfile = {
  officialName?: string;
  alternateNames?: string[];
  displayName?: string;
  email?: string;
  birthdate?: string;
  gender?: string;
  bio?: string;
  pictureUrl?: string;
  avatarSeed?: string;
  updatedAt: string;
};

type SiteConsent = {
  scopes: string[];
  updatedAt: string;
};

type UsernameRecord = {
  address: string;
  username: string;
  createdAt: string;
};

type StoreCredential = {
  credentialID: string;
  credentialPublicKey: string;
  counter: number;
  userAddress: string;
  transports?: string[];
  webauthnKey?: any;
};

type Store = {
  users: Record<string, StoreUser>;
  credentials: Record<string, StoreCredential>;
  profiles: Record<string, UserProfile>;
  consents: Record<string, Record<string, SiteConsent>>;
  devices: Record<string, DeviceRegistry>;
  usernames?: Record<string, UsernameRecord>;
  usernamesByAddress?: Record<string, string>;
};

type InteractionEvent = {
  id: string;
  ts: string;
  type:
    | 'popup_open'
    | 'register_options'
    | 'register_verify'
    | 'auth_options'
    | 'auth_verify'
    | 'device_trust'
    | 'proof_issue'
    | 'token_verify'
    | 'oidc_issue'
    | 'oidc_userinfo'
    | 'username_check'
    | 'username_reserve'
    | 'username_claim'
    | 'session_refresh';
  siteKey?: string;
  siteOrigin?: string;
  ok: boolean;
  address?: string;
  error?: string;
  trustedDevice?: boolean;
  riskReason?: string;
  ip?: string;
  ipHash?: string;
  userAgent?: string;
  uaHash?: string;
  acceptLanguage?: string;
  secChUa?: string;
  secChUaPlatform?: string;
  secChUaMobile?: string;
  referer?: string;
  credentialID?: string;
  userVerified?: boolean;
  orgId?: string;
  appId?: string;
  policyId?: string;
  deviceType?: string;
  backedUp?: boolean;
};

function base64urlToBuffer(v: string): Buffer {
  const pad = '='.repeat((4 - (v.length % 4)) % 4);
  const b64 = (v + pad).replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(b64, 'base64');
}

function getSignCountFromAuthenticatorData(authenticatorDataB64url: string | undefined): number | null {
  if (!authenticatorDataB64url || typeof authenticatorDataB64url !== 'string') return null;
  try {
    const buf = base64urlToBuffer(authenticatorDataB64url);
    if (buf.length < 37) return null;
    return buf.readUInt32BE(33);
  } catch {
    return null;
  }
}

function bufferToBase64url(v: Uint8Array): string {
  return Buffer.from(v)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function normalizeB64urlOrBytes(input: unknown): { b64url: string; bytes: Uint8Array } {
  if (typeof input === 'string') {
    return { b64url: input, bytes: base64urlToBuffer(input) };
  }
  if (input instanceof Uint8Array) {
    return { b64url: bufferToBase64url(input), bytes: input };
  }
  if (Buffer.isBuffer(input)) {
    return { b64url: bufferToBase64url(input), bytes: new Uint8Array(input) };
  }
  throw new Error('invalid credential encoding');
}

function sha256Hex(data: Uint8Array): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function sha256HexString(v: string): string {
  return crypto.createHash('sha256').update(v, 'utf8').digest('hex');
}

function getClientIp(req: FastifyRequest): string {
  const xf = req.headers['x-forwarded-for'];
  if (typeof xf === 'string' && xf.trim().length > 0) {
    return xf.split(',')[0]?.trim() ?? req.ip;
  }
  return req.ip;
}

function getRequestMeta(req: FastifyRequest) {
  const ip = getClientIp(req);
  const userAgent = (req.headers['user-agent'] as string | undefined) ?? '';
  const acceptLanguage = (req.headers['accept-language'] as string | undefined) ?? '';
  const secChUa = (req.headers['sec-ch-ua'] as string | undefined) ?? '';
  const secChUaPlatform = (req.headers['sec-ch-ua-platform'] as string | undefined) ?? '';
  const secChUaMobile = (req.headers['sec-ch-ua-mobile'] as string | undefined) ?? '';
  const referer = (req.headers['referer'] as string | undefined) ?? '';

  const salt = process.env.IDCAPTCHA_LOG_SALT ?? '';
  const ipHash = sha256HexString(ip + salt);
  const uaHash = sha256HexString(userAgent + salt);

  const includeRaw = process.env.IDCAPTCHA_LOG_RAW === '1';

  return {
    ip: includeRaw ? ip : undefined,
    ipHash,
    userAgent: includeRaw ? userAgent : undefined,
    uaHash,
    acceptLanguage,
    secChUa,
    secChUaPlatform,
    secChUaMobile,
    referer,
  };
}

function getAsnFromReq(req: FastifyRequest): number | undefined {
  const raw =
    (req.headers['x-asn'] as string | undefined) ??
    (req.headers['cf-asn'] as string | undefined) ??
    (req.headers['x-vercel-ip-asn'] as string | undefined) ??
    '';
  const v = Number.parseInt(String(raw).trim(), 10);
  if (!Number.isFinite(v) || v <= 0) return undefined;
  return v;
}

let asnDb: Awaited<ReturnType<typeof maybeLoadAsnDb>> = null;
let badAsns: Set<number> | null = null;

function getAsn(req: FastifyRequest): number | undefined {
  const headerAsn = getAsnFromReq(req);
  if (typeof headerAsn === 'number') return headerAsn;
  const ip = getClientIp(req);
  return asnDb?.lookupAsn(ip);
}

function isBadAsn(asn: number | undefined): boolean | undefined {
  if (typeof asn !== 'number' || !Number.isFinite(asn) || asn <= 0) return undefined;
  if (!badAsns) return undefined;
  return badAsns.has(asn);
}

function getDeviceSignalsFromReq(req: FastifyRequest): DeviceSignals {
  const meta = getRequestMeta(req);
  return {
    uaHash: String(meta.uaHash ?? ''),
    ipHash: String(meta.ipHash ?? ''),
    acceptLanguage: meta.acceptLanguage,
    secChUa: meta.secChUa,
    secChUaPlatform: meta.secChUaPlatform,
    secChUaMobile: meta.secChUaMobile,
    asn: getAsn(req),
  };
}

function getNetworkSignalsFromReqAndBody(req: FastifyRequest, body: any): NetworkSignals {
  const meta = getRequestMeta(req);
  const geoToken = typeof body?.geoToken === 'string' ? body.geoToken.trim() : '';
  const geoEpochRaw = body?.geoEpoch;
  const geoEpoch = typeof geoEpochRaw === 'number' && Number.isFinite(geoEpochRaw) ? geoEpochRaw : undefined;
  return {
    ipHash: String(meta.ipHash ?? ''),
    asn: getAsn(req),
    geoToken: geoToken || undefined,
    geoEpoch,
  };
}

function parseCookieHeader(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  const parts = cookieHeader.split(';');
  for (const p of parts) {
    const idx = p.indexOf('=');
    if (idx <= 0) continue;
    const k = p.slice(0, idx).trim();
    const v = p.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

function shouldUseSecureCookies(): boolean {
  if ((process.env.IDCAPTCHA_COOKIE_SECURE ?? '') === '1') return true;
  return IDP_ORIGIN.startsWith('https://');
}

function getCookieDomain(): string | null {
  const v = String(process.env.IDCAPTCHA_COOKIE_DOMAIN ?? '').trim();
  if (!v) return null;
  return v;
}

function requireSameOriginCookieRequest(req: FastifyRequest): { ok: true } | { ok: false; error: string } {
  const isProd = String(process.env.NODE_ENV ?? '').toLowerCase() === 'production';
  if (!isProd) return { ok: true };

  const origin = String(req.headers['origin'] ?? '').trim();
  const referer = String(req.headers['referer'] ?? '').trim();

  // For browser requests that can carry cookies, require same-origin.
  if (origin) {
    if (origin !== IDP_ORIGIN) return { ok: false, error: 'origin mismatch' };
    return { ok: true };
  }

  if (referer) {
    try {
      const refOrigin = new URL(referer).origin;
      if (refOrigin !== IDP_ORIGIN) return { ok: false, error: 'referer mismatch' };
    } catch {
      return { ok: false, error: 'invalid referer' };
    }
  }

  return { ok: true };
}

function decodeClientDataJSON(clientDataJSONb64url: string): { challenge: string; origin: string; type: string } {
  const raw = base64urlToBuffer(clientDataJSONb64url).toString('utf8');
  return JSON.parse(raw) as { challenge: string; origin: string; type: string };
}

function getChallengeFromWebAuthnResponse(response: any): string | null {
  const clientDataJSON = response?.response?.clientDataJSON;
  if (!clientDataJSON || typeof clientDataJSON !== 'string') {
    return null;
  }

  const decoded = decodeClientDataJSON(clientDataJSON);
  if (!decoded.challenge || typeof decoded.challenge !== 'string') {
    return null;
  }

  return decoded.challenge;
}

function getAuthFlagsFromAuthenticatorData(authenticatorDataB64url: string | undefined): { userPresent: boolean; userVerified: boolean } {
  if (!authenticatorDataB64url || typeof authenticatorDataB64url !== 'string') {
    return { userPresent: false, userVerified: false };
  }

  try {
    const buf = base64urlToBuffer(authenticatorDataB64url);
    const flags = buf.length > 32 ? buf[32] : 0;
    return {
      userPresent: (flags & 0x01) !== 0,
      userVerified: (flags & 0x04) !== 0,
    };
  } catch {
    return { userPresent: false, userVerified: false };
  }
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const dataDir = path.resolve(__dirname, '..', 'data');
const publicDir = path.resolve(__dirname, '..', 'public');

const storePath = path.join(dataDir, 'store.json');
const sitesPath = path.join(dataDir, 'sites.json');
const eventsPath = path.join(dataDir, 'events.ndjson');
const signingKeyPath = path.join(dataDir, 'signing.jwk');
const asnDbPath = path.join(dataDir, 'asn.tsv');
const asnDbV4Path = path.join(dataDir, 'ip2asn-v4.tsv');
const asnDbV4GzPath = path.join(dataDir, 'ip2asn-v4.tsv.gz');
const asnDbV6Path = path.join(dataDir, 'ip2asn-v6.tsv');
const asnDbV6GzPath = path.join(dataDir, 'ip2asn-v6.tsv.gz');
const badAsnPath = path.join(dataDir, 'bad-asn-list.txt');

const IDP_ORIGIN = process.env.IDCAPTCHA_ORIGIN ?? 'http://localhost:3000';
const RP_ID = process.env.IDCAPTCHA_RPID ?? new URL(IDP_ORIGIN).hostname;

let STATIC_WEBAUTHN: any;
function getWebAuthn(): any {
  if (STATIC_WEBAUTHN) return STATIC_WEBAUTHN;
  STATIC_WEBAUTHN = new WebAuthn({
    origin: IDP_ORIGIN,
    relyingParty: {
      id: RP_ID,
      name: 'IdCaptcha',
    },
    attestation: 'none',
    assertionTransports: ['internal'],
  });
  return STATIC_WEBAUTHN;
}

const DEBUG_WEBAUTHN =
  process.env.IDCAPTCHA_DEBUG_WEBAUTHN === '1' ||
  process.env.IDCAPTCHA_DEBUG_WEBAUTHN === 'true' ||
  process.env.IDCAPTCHA_DEBUG_WEBAUTHN === 'yes';

function shouldDebugWebAuthn(req: FastifyRequest): boolean {
  if (DEBUG_WEBAUTHN) return true;
  const body = (req.body ?? {}) as any;
  return body && (body.debug === true || body.debug === '1' || body.debug === 'true');
}

function webauthnDebug(app: any, req: FastifyRequest, name: string, data: Record<string, unknown>) {
  if (!shouldDebugWebAuthn(req)) return;
  const ua = String(req.headers['user-agent'] ?? '');
  const summary = {
    evt: 'webauthn_debug',
    name,
    ua,
    ...data,
  };
  try {
    app.log.info(summary);
  } catch {
    console.log(summary);
  }
}

// WebAuthn challenges must be shared across instances in production.
// We use a ChallengeStore (Redis when configured, memory fallback in dev).

const usernameReservations = new Map<string, { reservationId: string; expiresAtMs: number }>();

const rateLimits = new Map<string, { count: number; resetAtMs: number }>();

function checkRateLimit(key: string, limit: number, windowMs: number): boolean {
  const now = Date.now();
  const existing = rateLimits.get(key);
  if (!existing || existing.resetAtMs <= now) {
    rateLimits.set(key, { count: 1, resetAtMs: now + windowMs });
    return true;
  }
  if (existing.count >= limit) {
    return false;
  }
  existing.count += 1;
  return true;
}

function cleanupExpiredUsernameReservation(usernameNorm: string) {
  const v = usernameReservations.get(usernameNorm);
  if (v && v.expiresAtMs <= Date.now()) {
    usernameReservations.delete(usernameNorm);
  }
}

function normalizeUsername(raw: string): { ok: true; norm: string } | { ok: false; error: string } {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return { ok: false, error: 'missing username' };
  const norm = trimmed.toLowerCase();
  if (norm.length < 3 || norm.length > 24) return { ok: false, error: 'username must be 3-24 chars' };
  if (!/^[a-z0-9._-]+$/.test(norm)) return { ok: false, error: 'username contains invalid characters' };
  if (norm.startsWith('.') || norm.endsWith('.') || norm.startsWith('-') || norm.endsWith('-') || norm.startsWith('_') || norm.endsWith('_')) {
    return { ok: false, error: 'username has invalid prefix/suffix' };
  }
  if (norm.includes('..') || norm.includes('__') || norm.includes('--')) {
    return { ok: false, error: 'username has invalid sequence' };
  }

  const reserved = new Set(['admin', 'support', 'help', 'root', 'idcaptcha', 'idcaptcha.app', 'security']);
  if (reserved.has(norm)) return { ok: false, error: 'username reserved' };
  return { ok: true, norm };
}

async function loadJson<T>(filePath: string): Promise<T> {
  const raw = await readFile(filePath, 'utf8');
  return JSON.parse(raw) as T;
}

async function saveJson(filePath: string, value: unknown): Promise<void> {
  await writeFile(filePath, JSON.stringify(value, null, 2) + '\n', 'utf8');
}

async function appendEvent(event: InteractionEvent): Promise<void> {
  await appendFile(eventsPath, JSON.stringify(event) + '\n', 'utf8');
}

async function loadOrCreateSigningKey() {
  try {
    const raw = await readFile(signingKeyPath, 'utf8');
    const jwk = JSON.parse(raw) as any;
    const kid = jwk.kid ?? nanoid(10);

    const publicJwk = { ...jwk };
    delete (publicJwk as any).d;

    const privateKey = await importJWK({ ...jwk, kid }, 'EdDSA');
    const publicKey = await importJWK({ ...publicJwk, kid }, 'EdDSA');
    (publicJwk as any).kid = kid;
    return { privateKey, publicKey, publicJwk, kid };
  } catch {
    const { privateKey, publicKey } = await generateKeyPair('EdDSA');
    const privateJwk = await exportJWK(privateKey);
    const publicJwk = await exportJWK(publicKey);
    const kid = nanoid(10);
    (privateJwk as any).kid = kid;
    (publicJwk as any).kid = kid;
    await writeFile(signingKeyPath, JSON.stringify(privateJwk, null, 2) + '\n', 'utf8');
    return { privateKey, publicKey, publicJwk, kid };
  }
}

function getNowIso(): string {
  return new Date().toISOString();
}

function validateSite(sites: Record<string, SiteConfig>, siteKey: string, origin: string | undefined) {
  const site = sites[siteKey];
  if (!site) {
    return { ok: false as const, error: 'unknown siteKey' };
  }

  const allowed = site.allowedOrigins || [];

  if (origin) {
    const normalized = origin;
    if (!allowed.includes(normalized)) {
      return { ok: false as const, error: 'origin not allowed' };
    }
  }

  return { ok: true as const };
}

async function main() {
  asnDb = (await maybeLoadAsnDb(asnDbPath)) ?? (await maybeLoadAsnDb(asnDbV4Path)) ?? (await maybeLoadAsnDb(asnDbV4GzPath));

  if (asnDb) {
    try {
      await asnDb.loadDatabase(asnDbV6Path, { append: true });
    } catch {
      // ignore
    }

    try {
      await asnDb.loadDatabase(asnDbV6GzPath, { append: true });
    } catch {
      // ignore
    }
  }

  try {
    const raw = await readFile(badAsnPath, 'utf8');
    badAsns = new Set(
      raw
        .split('\n')
        .map((x) => Number.parseInt(x.trim(), 10))
        .filter((x) => Number.isFinite(x) && x > 0),
    );
  } catch {
    badAsns = null;
  }

  const trustProxy =
    process.env.IDCAPTCHA_TRUST_PROXY === '1' ||
    process.env.IDCAPTCHA_TRUST_PROXY === 'true' ||
    process.env.IDCAPTCHA_TRUST_PROXY === 'yes';

  const app = Fastify({ logger: true, trustProxy });

  const sites = await loadJson<Record<string, SiteConfig>>(sitesPath).catch(() => ({} as Record<string, SiteConfig>));
  if (!Object.keys(sites).length) {
    const bootstrapSiteKey = String(process.env.IDCAPTCHA_BOOTSTRAP_SITEKEY ?? '').trim();
    const bootstrapAllowedOrigins = String(process.env.IDCAPTCHA_BOOTSTRAP_ALLOWED_ORIGINS ?? '').trim();
    if (bootstrapSiteKey && bootstrapAllowedOrigins) {
      const allowedOrigins = bootstrapAllowedOrigins
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      if (allowedOrigins.length) {
        sites[bootstrapSiteKey] = {
          allowedOrigins,
          name: bootstrapSiteKey,
          policy: { trustedDeviceDays: 14 },
        };
        await saveJson(sitesPath, sites);
      }
    }
  }
  const store: Store = await loadJson<Store>(storePath).catch(() => ({
    users: {},
    credentials: {},
    profiles: {},
    consents: {},
    devices: {},
  }));

  store.profiles ||= {};
  store.consents ||= {};
  store.devices ||= {};
  store.usernames ||= {};
  store.usernamesByAddress ||= {};

  const challengeStore = await createChallengeStore({
    redisUrl: process.env.IDCAPTCHA_REDIS_URL,
    ttlSec: Number(process.env.IDCAPTCHA_CHALLENGE_TTL_SEC ?? 300),
    logger: app.log,
  });

  const refreshStore = await createRefreshStore({
    redisUrl: process.env.IDCAPTCHA_REDIS_URL,
    logger: app.log,
  });

  const deviceStore = await createDeviceStore({
    redisUrl: process.env.IDCAPTCHA_REDIS_URL,
    logger: app.log,
    ttlDays: Number(process.env.IDCAPTCHA_DEVICE_TTL_DAYS ?? 90),
    fallback: {
      get: (address: string) => store.devices[address],
      set: async (address: string, registry: DeviceRegistry) => {
        store.devices[address] = registry;
        await saveJson(storePath, store);
      },
    },
  });

  const { privateKey, publicKey, publicJwk, kid } = await loadOrCreateSigningKey();

  const rateLimiter = await createRateLimiter({
    redisUrl: process.env.IDCAPTCHA_REDIS_URL,
    logger: app.log,
  });

  const corsOriginsEnv = String(process.env.IDCAPTCHA_CORS_ORIGINS ?? '').trim();
  const isProd = String(process.env.NODE_ENV ?? '').toLowerCase() === 'production';
  const corsAllowlist = new Set<string>();
  if (corsOriginsEnv) {
    for (const o of corsOriginsEnv.split(',')) {
      const v = o.trim();
      if (v) corsAllowlist.add(v);
    }
  }

  for (const site of Object.values(sites)) {
    const allowed = Array.isArray(site.allowedOrigins) ? site.allowedOrigins : [];
    for (const o of allowed) {
      if (typeof o === 'string' && o.trim()) corsAllowlist.add(o.trim());
    }
  }
  corsAllowlist.add(IDP_ORIGIN);

  await app.register(cors, {
    origin: (origin, cb) => {
      if (!origin) return cb(null, true);
      if (!corsOriginsEnv && !corsAllowlist.size) return cb(null, !isProd);
      if (!corsOriginsEnv && isProd) return cb(null, corsAllowlist.has(origin));
      return cb(null, corsAllowlist.has(origin));
    },
    credentials: false,
  });

  await app.register(fastifyStatic, {
    root: publicDir,
    prefix: '/',
  });

  app.get('/health', async () => ({ ok: true }));

  function setNoStore(reply: FastifyReply) {
    reply.header('Cache-Control', 'no-store');
    reply.header('Pragma', 'no-cache');
  }

  async function enforceRateLimit(args: {
    req: FastifyRequest;
    reply: FastifyReply;
    key: string;
    limit: number;
    windowSec: number;
  }): Promise<boolean> {
    const res = await rateLimiter.hit(args.key, args.limit, args.windowSec);
    if (res.allowed) return true;
    args.reply.header('Retry-After', String(res.retryAfterSec));
    await args.reply
      .status(429)
      .send({ error: 'rate_limited', retryAfterSec: res.retryAfterSec, limit: res.limit, windowSec: args.windowSec });
    return false;
  }

  app.get('/api/site/config', async (req: FastifyRequest, reply: FastifyReply) => {
    const query = (req.query ?? {}) as { siteKey?: string };
    const siteKey = query.siteKey;
    if (!siteKey) {
      return reply.status(400).send({ error: 'missing siteKey' });
    }

    const site = sites[siteKey];
    if (!site) {
      return reply.status(404).send({ error: 'unknown siteKey' });
    }

    const policy = {
      trustedDeviceDays: site.policy?.trustedDeviceDays ?? 14,
      silentReauth: site.policy?.silentReauth ?? { requireGeo: false, maxGeoKm: 50, requireAsnStable: false, requireIpStable: false },
    };

    return reply.send({
      siteKey,
      name: site.name ?? siteKey,
      logoUrl: site.logoUrl ?? null,
      theme: site.theme ?? null,
      policy,
    });
  });

  app.get('/.well-known/openid-configuration', async () => ({
    issuer: IDP_ORIGIN,
    jwks_uri: `${IDP_ORIGIN}/.well-known/jwks.json`,
    userinfo_endpoint: `${IDP_ORIGIN}/api/oidc/userinfo`,
    id_token_signing_alg_values_supported: ['EdDSA'],
    token_endpoint_auth_methods_supported: [],
    scopes_supported: ['openid', 'profile', 'email'],
    response_types_supported: ['id_token'],
    subject_types_supported: ['public'],
  }));

  app.get('/.well-known/jwks.json', async () => ({ keys: [publicJwk] }));

  app.get('/api/avatar/:address.svg', async (req: FastifyRequest, reply: FastifyReply) => {
    const address = (req.params as any).address as string;
    const query = (req.query ?? {}) as { seed?: string };
    const seed = String(query.seed ?? address);
    const hash = crypto.createHash('sha256').update(seed, 'utf8').digest('hex');
    const c1 = '#' + hash.slice(0, 6);
    const c2 = '#' + hash.slice(6, 12);
    const c3 = '#' + hash.slice(12, 18);
    const initials = (address || 'ID').replace(/^0x/, '').slice(0, 2).toUpperCase();

    const svg = `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="${c1}"/>
      <stop offset="0.5" stop-color="${c2}"/>
      <stop offset="1" stop-color="${c3}"/>
    </linearGradient>
  </defs>
  <rect x="0" y="0" width="256" height="256" rx="56" fill="url(#g)"/>
  <text x="50%" y="54%" text-anchor="middle" dominant-baseline="middle" font-size="88" font-family="ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial" fill="rgba(255,255,255,0.92)" font-weight="800">${initials}</text>
</svg>`;

    return reply.type('image/svg+xml').send(svg);
  });

  app.get('/popup', async (req: FastifyRequest, reply: FastifyReply) => {
    const query = (req.query ?? {}) as { siteKey?: string; origin?: string };
    const siteKey = query.siteKey;
    const origin = query.origin;

    if (!siteKey || !origin) {
      return reply.status(400).type('text/plain').send('missing siteKey or origin');
    }

    const validation = validateSite(sites, siteKey, origin);
    if (!validation.ok) {
      return reply.status(403).type('text/plain').send(validation.error);
    }

    void appendEvent({
      id: nanoid(12),
      ts: getNowIso(),
      type: 'popup_open',
      siteKey,
      siteOrigin: origin,
      ok: true,
      ...getRequestMeta(req),
    });

    return reply.sendFile('popup.html');
  });

  app.post('/api/webauthn/register/options', async (req: FastifyRequest, reply: FastifyReply) => {
    setNoStore(reply);
    const body = (req.body ?? {}) as { siteKey?: string; origin?: string; debug?: boolean };
    const siteKey = body.siteKey;
    const origin = body.origin;

    const meta = getRequestMeta(req);
    const rlKey = `webauthn:regopt:${String(siteKey ?? '')}:${String(meta.ipHash ?? '')}`;
    if (!(await enforceRateLimit({ req, reply, key: rlKey, limit: 60, windowSec: 60 }))) return;

    if (!siteKey) {
      return reply.status(400).send({ error: 'missing siteKey' });
    }
    if (!origin) {
      return reply.status(400).send({ error: 'missing origin' });
    }

    const validation = validateSite(sites, siteKey, origin);
    if (!validation.ok) {
      void appendEvent({
        id: nanoid(12),
        ts: getNowIso(),
        type: 'register_options',
        siteKey,
        siteOrigin: origin,
        ok: false,
        error: validation.error,
        ...getRequestMeta(req),
      });
      return reply.status(403).send({ error: validation.error });
    }

    const webAuthn = getWebAuthn();
    const options = await webAuthn.generateAttestation({
      id: nanoid(20),
      name: 'idcaptcha',
    });

    webauthnDebug(app, req, 'register_options', {
      siteKey,
      origin,
      rpID: RP_ID,
      challengePrefix: String(options.challenge ?? '').slice(0, 12),
      excludeCredentialsCount: Array.isArray((options as any).excludeCredentials) ? (options as any).excludeCredentials.length : 0,
    });

    await challengeStore.set(options.challenge, {
      type: 'registration',
      siteKey,
      origin,
      createdAtMs: Date.now(),
    });

    void appendEvent({
      id: nanoid(12),
      ts: getNowIso(),
      type: 'register_options',
      siteKey,
      siteOrigin: origin,
      ok: true,
      ...getRequestMeta(req),
    });

    return reply.send({ options });
  });

  app.post('/api/webauthn/register/verify', async (req: FastifyRequest, reply: FastifyReply) => {
    setNoStore(reply);
    const body = (req.body ?? {}) as { siteKey?: string; response?: any; origin?: string; debug?: boolean };
    const siteKey = body.siteKey;
    const response = body.response;
    const origin = body.origin;

    const meta = getRequestMeta(req);
    const rlKey = `webauthn:regverify:${String(siteKey ?? '')}:${String(meta.ipHash ?? '')}`;
    if (!(await enforceRateLimit({ req, reply, key: rlKey, limit: 30, windowSec: 60 }))) return;

    if (!siteKey) {
      return reply.status(400).send({ error: 'missing siteKey' });
    }
    if (!response) {
      return reply.status(400).send({ error: 'missing response' });
    }
    if (!origin) {
      return reply.status(400).send({ error: 'missing origin' });
    }

    const validation = validateSite(sites, siteKey, origin);
    if (!validation.ok) {
      void appendEvent({
        id: nanoid(12),
        ts: getNowIso(),
        type: 'register_verify',
        siteKey,
        siteOrigin: origin,
        ok: false,
        error: validation.error,
        ...getRequestMeta(req),
      });
      return reply.status(403).send({ error: validation.error });
    }

    const challenge = getChallengeFromWebAuthnResponse(response);
    if (!challenge) {
      return reply.status(400).send({ error: 'missing clientDataJSON.challenge' });
    }

    webauthnDebug(app, req, 'register_verify_in', {
      siteKey,
      origin,
      responseId: typeof response?.id === 'string' ? response.id : null,
      challengePrefix: String(challenge).slice(0, 12),
      type: response?.response?.clientDataJSON ? decodeClientDataJSON(response.response.clientDataJSON).type : null,
    });

    const expected = await challengeStore.get(challenge);
    if (!expected || expected.type !== 'registration') {
      void appendEvent({
        id: nanoid(12),
        ts: getNowIso(),
        type: 'register_verify',
        siteKey,
        siteOrigin: origin,
        ok: false,
        error: 'challenge not found',
        ...getRequestMeta(req),
      });
      return reply.status(400).send({ error: 'challenge not found' });
    }
    if (expected.siteKey !== siteKey || expected.origin !== origin) {
      void appendEvent({
        id: nanoid(12),
        ts: getNowIso(),
        type: 'register_verify',
        siteKey,
        siteOrigin: origin,
        ok: false,
        error: 'challenge mismatch',
        ...getRequestMeta(req),
      });
      return reply.status(400).send({ error: 'challenge mismatch' });
    }

    const webAuthn = getWebAuthn();
    let parsed: any;
    try {
      parsed = await webAuthn.parseAttestation(response);
    } catch (e0) {
      void appendEvent({
        id: nanoid(12),
        ts: getNowIso(),
        type: 'register_verify',
        siteKey,
        siteOrigin: origin,
        ok: false,
        error: 'verification failed',
        ...getRequestMeta(req),
      });
      return reply.status(400).send({ error: 'verification failed' });
    }

    if (parsed && parsed.challenge && parsed.challenge !== challenge) {
      void appendEvent({
        id: nanoid(12),
        ts: getNowIso(),
        type: 'register_verify',
        siteKey,
        siteOrigin: origin,
        ok: false,
        error: 'verification failed',
        ...getRequestMeta(req),
      });
      return reply.status(400).send({ error: 'verification failed' });
    }

    const key = parsed && parsed.key ? parsed.key : null;
    const credentialIDb64 = String((key && (key.credID || key.credentialID || key.id)) || response?.id || '');
    if (!credentialIDb64) {
      return reply.status(400).send({ error: 'missing credential id' });
    }

    webauthnDebug(app, req, 'register_verify_out', {
      siteKey,
      origin,
      verified: true,
      credentialIDPrefix: credentialIDb64.slice(0, 12),
    });

    const existing = store.credentials[credentialIDb64];
    if (existing) {
      void appendEvent({
        id: nanoid(12),
        ts: getNowIso(),
        type: 'register_verify',
        siteKey,
        siteOrigin: origin,
        ok: true,
        address: existing.userAddress,
        credentialID: credentialIDb64,
        ...getRequestMeta(req),
      });
      return reply.send({ ok: true, address: existing.userAddress });
    }

    const address = '0x' + sha256Hex(base64urlToBuffer(credentialIDb64));

    store.credentials[credentialIDb64] = {
      credentialID: credentialIDb64,
      credentialPublicKey: '',
      counter: 0,
      userAddress: address,
      transports: undefined,
      webauthnKey: key ?? undefined,
    };

    const now = getNowIso();
    if (!store.users[address]) {
      store.users[address] = {
        address,
        authCount: 0,
        sitesUsed: [],
        firstSeenAt: now,
        lastSeenAt: now,
      };
    }

    await challengeStore.delete(challenge);

    await saveJson(storePath, store);

    void appendEvent({
      id: nanoid(12),
      ts: getNowIso(),
      type: 'register_verify',
      siteKey,
      siteOrigin: origin,
      ok: true,
      address,
      credentialID: credentialIDb64,
      ...getRequestMeta(req),
    });

    return reply.send({ ok: true, address });
  });

  app.post('/api/webauthn/auth/options', async (req: FastifyRequest, reply: FastifyReply) => {
    setNoStore(reply);
    const body = (req.body ?? {}) as {
      siteKey?: string;
      origin?: string;
      preferInternal?: boolean;
      credentialIdHint?: string;
      debug?: boolean;
    };
    const siteKey = body.siteKey;
    const origin = body.origin;
    const preferInternal = Boolean(body.preferInternal);
    const credentialIdHint = typeof body.credentialIdHint === 'string' ? body.credentialIdHint : '';

    const meta = getRequestMeta(req);
    const rlKey = `webauthn:authopt:${String(siteKey ?? '')}:${String(meta.ipHash ?? '')}`;
    if (!(await enforceRateLimit({ req, reply, key: rlKey, limit: 120, windowSec: 60 }))) return;

    if (!siteKey) {
      return reply.status(400).send({ error: 'missing siteKey' });
    }

    if (!origin) {
      return reply.status(400).send({ error: 'missing origin' });
    }

    const validation = validateSite(sites, siteKey, origin);
    if (!validation.ok) {
      void appendEvent({
        id: nanoid(12),
        ts: getNowIso(),
        type: 'auth_options',
        siteKey,
        siteOrigin: origin,
        ok: false,
        error: validation.error,
        ...getRequestMeta(req),
      });
      return reply.status(403).send({ error: validation.error });
    }

    const selected = credentialIdHint ? store.credentials[credentialIdHint] : Object.values(store.credentials)[0];
    if (!selected || !selected.webauthnKey) {
      return reply.status(400).send({ error: 'no credentials' });
    }

    const webAuthn = getWebAuthn();
    const options = await webAuthn.generateAssertion(selected.webauthnKey);
    if (!(options as any)?.allowCredentials?.[0]?.id && (selected.webauthnKey as any)?.credID) {
      (options as any).allowCredentials[0].id = (selected.webauthnKey as any).credID;
    }

    webauthnDebug(app, req, 'auth_options', {
      siteKey,
      origin,
      preferInternal,
      credentialIdHintPresent: !!credentialIdHint,
      allowCredentialsCount: Array.isArray((options as any).allowCredentials) ? (options as any).allowCredentials.length : 0,
      allowCredential0Prefix: Array.isArray((options as any).allowCredentials) && (options as any).allowCredentials[0] ? String(((options as any).allowCredentials[0] as any).id ?? '').slice(0, 12) : null,
    });

    await challengeStore.set(options.challenge, {
      type: 'authentication',
      siteKey,
      origin,
      createdAtMs: Date.now(),
    });

    void appendEvent({
      id: nanoid(12),
      ts: getNowIso(),
      type: 'auth_options',
      siteKey,
      siteOrigin: origin,
      ok: true,
      ...getRequestMeta(req),
    });

    return reply.send({ options });
  });

  app.post('/api/webauthn/auth/verify', async (req: FastifyRequest, reply: FastifyReply) => {
    setNoStore(reply);
    const body = (req.body ?? {}) as { siteKey?: string; response?: any; origin?: string; requireTrustedDevice?: boolean; geoToken?: string; geoEpoch?: number; debug?: boolean };
    const siteKey = body.siteKey;
    const response = body.response;
    const origin = body.origin;
    const requireTrustedDevice = Boolean(body.requireTrustedDevice);

    const meta = getRequestMeta(req);
    const rlKey = `webauthn:authverify:${String(siteKey ?? '')}:${String(meta.ipHash ?? '')}`;
    if (!(await enforceRateLimit({ req, reply, key: rlKey, limit: 60, windowSec: 60 }))) return;

    if (!siteKey) {
      return reply.status(400).send({ error: 'missing siteKey' });
    }
    if (!response) {
      return reply.status(400).send({ error: 'missing response' });
    }

    if (!origin) {
      return reply.status(400).send({ error: 'missing origin' });
    }

    const validation = validateSite(sites, siteKey, origin);
    if (!validation.ok) {
      return reply.status(403).send({ error: validation.error });
    }

    const challenge = getChallengeFromWebAuthnResponse(response);
    if (!challenge) {
      return reply.status(400).send({ error: 'missing clientDataJSON.challenge' });
    }

    webauthnDebug(app, req, 'auth_verify_in', {
      siteKey,
      origin,
      responseId: typeof response?.id === 'string' ? response.id : null,
      challengePrefix: String(challenge).slice(0, 12),
      requireTrustedDevice,
    });

    const expected = await challengeStore.get(challenge);
    if (!expected || expected.type !== 'authentication') {
      void appendEvent({
        id: nanoid(12),
        ts: getNowIso(),
        type: 'auth_verify',
        siteKey,
        siteOrigin: origin,
        ok: false,
        error: 'challenge not found',
        ...getRequestMeta(req),
      });
      return reply.status(400).send({ error: 'challenge not found' });
    }
    if (expected.siteKey !== siteKey || expected.origin !== origin) {
      void appendEvent({
        id: nanoid(12),
        ts: getNowIso(),
        type: 'auth_verify',
        siteKey,
        siteOrigin: origin,
        ok: false,
        error: 'challenge mismatch',
        ...getRequestMeta(req),
      });
      return reply.status(400).send({ error: 'challenge mismatch' });
    }

    const credID = response?.id;
    if (!credID || typeof credID !== 'string') {
      return reply.status(400).send({ error: 'missing credential id' });
    }

    const storedCred = store.credentials[credID];
    if (!storedCred) {
      webauthnDebug(app, req, 'auth_verify_unknown_credential', {
        siteKey,
        origin,
        responseId: credID,
      });
      void appendEvent({
        id: nanoid(12),
        ts: getNowIso(),
        type: 'auth_verify',
        siteKey,
        siteOrigin: origin,
        ok: false,
        error: 'unknown credential',
        credentialID: credID,
        ...getRequestMeta(req),
      });
      return reply.status(400).send({ error: 'unknown credential' });
    }

    const authenticator = {
      credentialID: storedCred.credentialID,
      credentialPublicKey: storedCred.credentialPublicKey,
      counter: storedCred.counter,
      transports: storedCred.transports as any,
    };

    const webAuthn = getWebAuthn();
    let parsed: any;
    try {
      parsed = await webAuthn.parseAssertion(response, storedCred.webauthnKey);
    } catch {
      parsed = null;
    }

    const flags = getAuthFlagsFromAuthenticatorData(response?.response?.authenticatorData);
    const signCount = getSignCountFromAuthenticatorData(response?.response?.authenticatorData);
    const verifiedOk = Boolean(parsed && parsed.valid);

    webauthnDebug(app, req, 'auth_verify_out', {
      siteKey,
      origin,
      verified: verifiedOk,
      userVerified: flags.userVerified,
      userPresent: flags.userPresent,
      credentialIDPrefix: String(credID).slice(0, 12),
    });

    if (!verifiedOk) {
      void appendEvent({
        id: nanoid(12),
        ts: getNowIso(),
        type: 'auth_verify',
        siteKey,
        siteOrigin: origin,
        ok: false,
        error: 'verification failed',
        address: storedCred.userAddress,
        credentialID: credID,
        ...getRequestMeta(req),
      });
      return reply.status(400).send({ error: 'verification failed' });
    }

    if (typeof signCount === 'number' && Number.isFinite(signCount) && signCount > 0) {
      const prev = Number(storedCred.counter ?? 0);
      if (prev > 0 && signCount <= prev) {
        void appendEvent({
          id: nanoid(12),
          ts: getNowIso(),
          type: 'auth_verify',
          siteKey,
          siteOrigin: origin,
          ok: false,
          error: 'sign_count_replay',
          address: storedCred.userAddress,
          credentialID: credID,
          ...getRequestMeta(req),
        });
        return reply.status(400).send({ error: 'verification failed' });
      }
      storedCred.counter = signCount;
    }

    const address = storedCred.userAddress;
    const now = getNowIso();
    const user = store.users[address] ?? {
      address,
      authCount: 0,
      sitesUsed: [],
      firstSeenAt: now,
      lastSeenAt: now,
    };

    user.authCount += 1;
    user.lastSeenAt = now;
    if (!user.sitesUsed.includes(siteKey)) {
      user.sitesUsed.push(siteKey);
    }

    store.users[address] = user;

    const sitePolicyDays = sites[siteKey]?.policy?.trustedDeviceDays ?? 14;
    const deviceSignals = getDeviceSignalsFromReq(req);
    const deviceFingerprint = computeFingerprint(deviceSignals);
    const deviceRegistry = await deviceStore.get(address);
    const trust = isTrustedDevice({
      registry: deviceRegistry,
      fingerprint: deviceFingerprint,
      nowIso: now,
      trustedDeviceDays: sitePolicyDays,
    });

    const srPolicy = (sites[siteKey]?.policy?.silentReauth ?? {}) as SilentReauthPolicy;
    const network = getNetworkSignalsFromReqAndBody(req, body);
    const knownRec = deviceRegistry[deviceFingerprint];
    const storedNet: NetworkSignals = {
      ipHash: knownRec?.lastIpHash,
      asn: knownRec?.lastAsn,
      geoToken: knownRec?.lastGeoToken,
      geoEpoch: knownRec?.lastGeoEpoch,
    };
    const srAssessment = assessSignals({ stored: storedNet, current: network, policy: srPolicy });

    const sessionToken = await new SignJWT({
      siteKey,
      origin,
      userVerified: flags.userVerified,
      purpose: 'session',
      deviceFp: deviceFingerprint,
      trustedDevice: trust.trusted,
      trustReason: trust.reason,
      requireTrustedDevice,
      net: {
        asn: network.asn ?? null,
        asnBad: typeof isBadAsn(network.asn) === 'boolean' ? isBadAsn(network.asn) : null,
        geoDistanceBucket: srAssessment.geoDistanceBucket ?? 'unknown',
        asnStable: typeof srAssessment.asnStable === 'boolean' ? srAssessment.asnStable : null,
        ipStable: typeof srAssessment.ipStable === 'boolean' ? srAssessment.ipStable : null,
      },
    })
      .setProtectedHeader({ alg: 'EdDSA', kid, typ: 'idcaptcha-session+jwt' })
      .setIssuedAt()
      .setIssuer(IDP_ORIGIN)
      .setAudience(siteKey)
      .setSubject(address)
      .setExpirationTime('5m')
      .sign(privateKey);

    await challengeStore.delete(challenge);

    await saveJson(storePath, store);

    void appendEvent({
      id: nanoid(12),
      ts: getNowIso(),
      type: 'auth_verify',
      siteKey,
      siteOrigin: origin,
      ok: true,
      address,
      credentialID: credID,
      userVerified: flags.userVerified,
      ...getRequestMeta(req),
    });

    return reply.send({ ok: true, token: sessionToken, address, trusted: trust.trusted, trustReason: trust.reason });
  });

  app.post('/api/device/trust', async (req: FastifyRequest, reply: FastifyReply) => {
    setNoStore(reply);
    const sameOrigin = requireSameOriginCookieRequest(req);
    if (!sameOrigin.ok) {
      return reply.status(403).send({ error: sameOrigin.error });
    }

    const meta = getRequestMeta(req);
    const rlKey = `device:trust:${String(meta.ipHash ?? '')}`;
    if (!(await enforceRateLimit({ req, reply, key: rlKey, limit: 20, windowSec: 60 }))) return;

    const body = (req.body ?? {}) as { siteKey?: string; sessionToken?: string; geoToken?: string; geoEpoch?: number; silentReauthEnabled?: boolean };
    const siteKey = body.siteKey;
    const sessionToken = body.sessionToken;

    if (!siteKey) {
      return reply.status(400).send({ error: 'missing siteKey' });
    }
    if (!sessionToken) {
      return reply.status(400).send({ error: 'missing sessionToken' });
    }

    const verified = await jwtVerify(sessionToken, publicKey, {
      issuer: IDP_ORIGIN,
      audience: siteKey,
    });

    if (String((verified.payload as any).purpose ?? '') !== 'session') {
      return reply.status(400).send({ error: 'invalid sessionToken purpose' });
    }

    const address = String(verified.payload.sub ?? '');
    const tokenFp = String((verified.payload as any).deviceFp ?? '');
    if (!address || !tokenFp) {
      return reply.status(400).send({ error: 'invalid sessionToken' });
    }

    const now = getNowIso();
    const reqFp = computeFingerprint(getDeviceSignalsFromReq(req));
    if (reqFp !== tokenFp) {
      return reply.status(403).send({ error: 'device mismatch' });
    }

    const srPolicy = (sites[siteKey]?.policy?.silentReauth ?? {}) as SilentReauthPolicy;
    const network = getNetworkSignalsFromReqAndBody(req, body);
    let silentReauthEnabled = Boolean(body.silentReauthEnabled);
    if (srPolicy.requireGeo && !network.geoToken) {
      silentReauthEnabled = false;
    }

    await deviceStore.upsert(address, tokenFp, now, { network, silentReauthEnabled });

    const sitePolicyDays = sites[siteKey]?.policy?.trustedDeviceDays ?? 14;
    const maxDays = Number(process.env.IDCAPTCHA_REFRESH_DAYS ?? sitePolicyDays);
    const refreshDays = Number.isFinite(maxDays) && maxDays > 0 ? Math.min(maxDays, 14) : 14;
    const refreshToken = newRefreshToken();
    const refreshTokenHash = sha256HexStringRt(refreshToken);
    const expiresAtMs = Date.now() + refreshDays * 24 * 60 * 60 * 1000;
    await refreshStore.set(refreshTokenHash, {
      address,
      deviceFp: tokenFp,
      issuedAtMs: Date.now(),
      expiresAtMs,
      status: 'active',
    });

    const secure = shouldUseSecureCookies();
    const domain = getCookieDomain();
    const cookie = [
      `idcaptcha_rt=${refreshToken}`,
      domain ? `Domain=${domain}` : '',
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      secure ? 'Secure' : '',
      `Max-Age=${refreshDays * 24 * 60 * 60}`,
    ]
      .filter(Boolean)
      .join('; ');
    reply.header('Set-Cookie', cookie);

    void appendEvent({
      id: nanoid(12),
      ts: now,
      type: 'device_trust',
      siteKey,
      ok: true,
      address,
      ...getRequestMeta(req),
    });

    return reply.send({ ok: true, trusted: true });
  });

  app.post('/api/session/refresh', async (req: FastifyRequest, reply: FastifyReply) => {
    setNoStore(reply);
    const sameOrigin = requireSameOriginCookieRequest(req);
    if (!sameOrigin.ok) {
      return reply.status(403).send({ error: sameOrigin.error, requiresWebAuthn: true });
    }

    const meta = getRequestMeta(req);
    const rlKey = `session:refresh:${String(meta.ipHash ?? '')}`;
    if (!(await enforceRateLimit({ req, reply, key: rlKey, limit: 120, windowSec: 60 }))) return;

    const body = (req.body ?? {}) as { siteKey?: string; origin?: string; requireTrustedDevice?: boolean; geoToken?: string; geoEpoch?: number };
    const siteKey = body.siteKey;
    const origin = body.origin;
    const requireTrustedDevice = Boolean(body.requireTrustedDevice);

    if (!siteKey) return reply.status(400).send({ error: 'missing siteKey' });
    if (!origin) return reply.status(400).send({ error: 'missing origin' });

    const validation = validateSite(sites, siteKey, origin);
    if (!validation.ok) {
      void appendEvent({ id: nanoid(12), ts: getNowIso(), type: 'session_refresh', siteKey, siteOrigin: origin, ok: false, error: validation.error, ...getRequestMeta(req) });
      return reply.status(403).send({ error: validation.error });
    }

    const cookies = parseCookieHeader(req.headers['cookie'] as string | undefined);
    const rt = cookies['idcaptcha_rt'];
    if (!rt) {
      return reply.status(401).send({ error: 'requires_webauthn', requiresWebAuthn: true });
    }

    const record = await refreshStore.get(sha256HexStringRt(rt));
    if (!record || record.expiresAtMs <= Date.now()) {
      return reply.status(401).send({ error: 'requires_webauthn', requiresWebAuthn: true });
    }

    if (record.status === 'used') {
      return reply.status(401).send({ error: 'requires_webauthn', reason: 'refresh token reused', requiresWebAuthn: true });
    }

    const now = getNowIso();
    const reqFp = computeFingerprint(getDeviceSignalsFromReq(req));
    if (reqFp !== record.deviceFp) {
      return reply.status(403).send({ error: 'device mismatch', requiresWebAuthn: true });
    }

    const address = record.address;
    const sitePolicyDays = sites[siteKey]?.policy?.trustedDeviceDays ?? 14;
    const registry = await deviceStore.get(address);
    const trust = isTrustedDevice({
      registry,
      fingerprint: record.deviceFp,
      nowIso: now,
      trustedDeviceDays: sitePolicyDays,
    });

    if (!trust.trusted) {
      return reply.status(401).send({ error: 'requires_webauthn', requiresWebAuthn: true });
    }

    const srPolicy = (sites[siteKey]?.policy?.silentReauth ?? {}) as SilentReauthPolicy;
    const fpRec = registry[record.deviceFp];
    if (!fpRec || fpRec.silentReauthEnabled !== true) {
      return reply.status(401).send({ error: 'requires_webauthn', reason: 'silent reauth not enabled', requiresWebAuthn: true });
    }
    const storedNet: NetworkSignals = {
      ipHash: fpRec.lastIpHash,
      asn: fpRec.lastAsn,
      geoToken: fpRec.lastGeoToken,
      geoEpoch: fpRec.lastGeoEpoch,
    };
    const currentNet = getNetworkSignalsFromReqAndBody(req, body);
    const sr = canSilentReauth({ stored: storedNet, current: currentNet, policy: srPolicy });
    if (!sr.ok) {
      return reply.status(401).send({ error: 'requires_webauthn', reason: sr.reason, assessment: sr.assessment, requiresWebAuthn: true });
    }

    const decision = decideRisk({
      registry,
      fingerprint: record.deviceFp,
      nowIso: now,
      trustedDeviceDays: sitePolicyDays,
      requireTrustedDevice: true,
    });
    if (!decision.ok) {
      return reply.status(401).send({ error: 'requires_webauthn', reason: decision.reason, requiresWebAuthn: true });
    }

    await deviceStore.touchIfExists(address, record.deviceFp, now, { network: currentNet });

    const refreshDays = Math.min(14, Number(process.env.IDCAPTCHA_REFRESH_DAYS ?? sitePolicyDays) || 14);
    const newToken = newRefreshToken();
    const newHash = sha256HexStringRt(newToken);
    const expiresAtMs = Date.now() + refreshDays * 24 * 60 * 60 * 1000;
    await refreshStore.set(sha256HexStringRt(rt), {
      address: record.address,
      deviceFp: record.deviceFp,
      issuedAtMs: record.issuedAtMs,
      expiresAtMs: record.expiresAtMs,
      status: 'used',
    });
    await refreshStore.set(newHash, {
      address,
      deviceFp: record.deviceFp,
      issuedAtMs: Date.now(),
      expiresAtMs,
      status: 'active',
    });

    const secure = shouldUseSecureCookies();
    const domain = getCookieDomain();
    const cookie = [
      `idcaptcha_rt=${newToken}`,
      domain ? `Domain=${domain}` : '',
      'Path=/',
      'HttpOnly',
      'SameSite=Lax',
      secure ? 'Secure' : '',
      `Max-Age=${refreshDays * 24 * 60 * 60}`,
    ]
      .filter(Boolean)
      .join('; ');
    reply.header('Set-Cookie', cookie);

    const sessionToken = await new SignJWT({
      siteKey,
      origin,
      userVerified: false,
      purpose: 'session',
      deviceFp: record.deviceFp,
      trustedDevice: true,
      trustReason: trust.reason,
      requireTrustedDevice,
      net: {
        asn: currentNet.asn ?? null,
        asnBad: typeof isBadAsn(currentNet.asn) === 'boolean' ? isBadAsn(currentNet.asn) : null,
        geoDistanceBucket: sr.assessment.geoDistanceBucket ?? 'unknown',
        asnStable: typeof sr.assessment.asnStable === 'boolean' ? sr.assessment.asnStable : null,
        ipStable: typeof sr.assessment.ipStable === 'boolean' ? sr.assessment.ipStable : null,
      },
    })
      .setProtectedHeader({ alg: 'EdDSA', kid, typ: 'idcaptcha-session+jwt' })
      .setIssuedAt()
      .setIssuer(IDP_ORIGIN)
      .setAudience(siteKey)
      .setSubject(address)
      .setExpirationTime('5m')
      .sign(privateKey);

    void appendEvent({ id: nanoid(12), ts: now, type: 'session_refresh', siteKey, siteOrigin: origin, ok: true, address, ...getRequestMeta(req) });
    return reply.send({ ok: true, token: sessionToken, address, trusted: true, trustReason: trust.reason, assessment: sr.assessment });
  });

  app.post('/api/proof/issue', async (req: FastifyRequest, reply: FastifyReply) => {
    setNoStore(reply);
    const body = (req.body ?? {}) as { siteKey?: string; origin?: string; sessionToken?: string; requireTrustedDevice?: boolean; geoToken?: string; geoEpoch?: number };
    const siteKey = body.siteKey;
    const origin = body.origin;
    const sessionToken = body.sessionToken;
    const requireTrustedDevice = Boolean(body.requireTrustedDevice);

    const meta = getRequestMeta(req);
    const rlKey = `proof:issue:${String(siteKey ?? '')}:${String(meta.ipHash ?? '')}`;
    if (!(await enforceRateLimit({ req, reply, key: rlKey, limit: 120, windowSec: 60 }))) return;

    if (!siteKey) {
      return reply.status(400).send({ error: 'missing siteKey' });
    }
    if (!origin) {
      return reply.status(400).send({ error: 'missing origin' });
    }
    if (!sessionToken) {
      return reply.status(400).send({ error: 'missing sessionToken' });
    }

    const validation = validateSite(sites, siteKey, origin);
    if (!validation.ok) {
      return reply.status(403).send({ error: validation.error });
    }

    const verified = await jwtVerify(sessionToken, publicKey, {
      issuer: IDP_ORIGIN,
      audience: siteKey,
    });

    if (String((verified.payload as any).purpose ?? '') !== 'session') {
      return reply.status(400).send({ error: 'invalid sessionToken purpose' });
    }
    if (String((verified.payload as any).origin ?? '') !== origin) {
      return reply.status(400).send({ error: 'origin mismatch' });
    }

    const address = String(verified.payload.sub ?? '');
    const tokenFp = String((verified.payload as any).deviceFp ?? '');
    const userVerified = Boolean((verified.payload as any).userVerified);

    if (!address || !tokenFp) {
      return reply.status(400).send({ error: 'invalid sessionToken' });
    }

    const now = getNowIso();
    const reqFp = computeFingerprint(getDeviceSignalsFromReq(req));
    if (reqFp !== tokenFp) {
      return reply.status(403).send({ error: 'device mismatch' });
    }

    const sitePolicyDays = sites[siteKey]?.policy?.trustedDeviceDays ?? 14;
    const deviceRegistry = await deviceStore.get(address);
    const decision = decideRisk({
      registry: deviceRegistry,
      fingerprint: tokenFp,
      nowIso: now,
      trustedDeviceDays: sitePolicyDays,
      requireTrustedDevice,
    });

    if (!decision.ok) {
      void appendEvent({
        id: nanoid(12),
        ts: now,
        type: 'proof_issue',
        siteKey,
        siteOrigin: origin,
        ok: false,
        error: decision.error,
        address,
        ...getRequestMeta(req),
      });
      return reply.status(403).send({ error: decision.error, reason: decision.reason, trusted: false });
    }

    const currentNet = getNetworkSignalsFromReqAndBody(req, body);
    const fpRec = deviceRegistry[tokenFp];
    const storedNet: NetworkSignals = {
      ipHash: fpRec?.lastIpHash,
      asn: fpRec?.lastAsn,
      geoToken: fpRec?.lastGeoToken,
      geoEpoch: fpRec?.lastGeoEpoch,
    };
    const signalAssessment = assessSignals({ stored: storedNet, current: currentNet });

    await deviceStore.touchIfExists(address, tokenFp, now, { network: currentNet });

    const assurance = {
      ipStable: typeof signalAssessment.ipStable === 'boolean' ? signalAssessment.ipStable : null,
      asnStable: typeof signalAssessment.asnStable === 'boolean' ? signalAssessment.asnStable : null,
      asn: currentNet.asn ?? null,
      asnBad: typeof isBadAsn(currentNet.asn) === 'boolean' ? isBadAsn(currentNet.asn) : null,
      geoDistanceBucket: signalAssessment.geoDistanceBucket ?? 'unknown',
    };

    const token = await new SignJWT({
      siteKey,
      origin,
      userVerified,
      purpose: 'proof',
      trustedDevice: decision.trusted,
      riskReason: decision.reason,
      assurance,
    })
      .setProtectedHeader({ alg: 'EdDSA', kid, typ: 'idcaptcha-proof+jwt' })
      .setIssuedAt()
      .setIssuer(IDP_ORIGIN)
      .setAudience(siteKey)
      .setSubject(address)
      .setExpirationTime('2m')
      .sign(privateKey);

    void appendEvent({
      id: nanoid(12),
      ts: now,
      type: 'proof_issue',
      siteKey,
      siteOrigin: origin,
      ok: true,
      address,
      trustedDevice: decision.trusted,
      ...getRequestMeta(req),
    });

    return reply.send({ ok: true, token, address, trusted: decision.trusted, riskReason: decision.reason, assurance });
  });

  app.post('/api/fallback/camera', async (_req: FastifyRequest, reply: FastifyReply) => {
    return reply.status(501).send({ error: 'not_implemented' });
  });

  app.post('/api/fallback/app/verify', async (_req: FastifyRequest, reply: FastifyReply) => {
    return reply.status(501).send({ error: 'not_implemented' });
  });

  app.post('/api/token/verify', async (req: FastifyRequest, reply: FastifyReply) => {
    const body = (req.body ?? {}) as { token?: string; siteKey?: string };
    const token = body.token;
    const siteKey = body.siteKey;

    if (!token) {
      return reply.status(400).send({ error: 'missing token' });
    }
    if (!siteKey) {
      return reply.status(400).send({ error: 'missing siteKey' });
    }

    const verified = await jwtVerify(token, publicKey, {
      issuer: IDP_ORIGIN,
      audience: siteKey,
    });

    void appendEvent({
      id: nanoid(12),
      ts: getNowIso(),
      type: 'token_verify',
      siteKey,
      ok: true,
      address: String(verified.payload.sub ?? ''),
      ...getRequestMeta(req),
    });

    return reply.send({ ok: true, payload: verified.payload, protectedHeader: verified.protectedHeader });
  });

  app.post('/api/oidc/issue', async (req: FastifyRequest, reply: FastifyReply) => {
    setNoStore(reply);
    const body = (req.body ?? {}) as {
      siteKey?: string;
      origin?: string;
      sessionToken?: string;
      scopes?: string[];
      requireTrustedDevice?: boolean;
      geoToken?: string;
      geoEpoch?: number;
      profile?: {
        officialName?: string;
        displayName?: string;
        alternateNames?: string[];
        email?: string;
        birthdate?: string;
        gender?: string;
        bio?: string;
        pictureUrl?: string;
        avatarSeed?: string;
      };
    };

    const siteKey = body.siteKey;
    const origin = body.origin;
    const sessionToken = body.sessionToken;
    const scopes = Array.isArray(body.scopes) ? body.scopes.filter((s) => typeof s === 'string') : [];
    const requireTrustedDevice = Boolean(body.requireTrustedDevice);

    const meta = getRequestMeta(req);
    const rlKey = `oidc:issue:${String(siteKey ?? '')}:${String(meta.ipHash ?? '')}`;
    if (!(await enforceRateLimit({ req, reply, key: rlKey, limit: 120, windowSec: 60 }))) return;

    if (!siteKey) {
      return reply.status(400).send({ error: 'missing siteKey' });
    }
    if (!origin) {
      return reply.status(400).send({ error: 'missing origin' });
    }
    if (!sessionToken) {
      return reply.status(400).send({ error: 'missing sessionToken' });
    }

    const validation = validateSite(sites, siteKey, origin);
    if (!validation.ok) {
      void appendEvent({
        id: nanoid(12),
        ts: getNowIso(),
        type: 'oidc_issue',
        siteKey,
        siteOrigin: origin,
        ok: false,
        error: validation.error,
        ...getRequestMeta(req),
      });
      return reply.status(403).send({ error: validation.error });
    }

    const verified = await jwtVerify(sessionToken, publicKey, {
      issuer: IDP_ORIGIN,
      audience: siteKey,
    });

    if (String((verified.payload as any).purpose ?? '') !== 'session') {
      return reply.status(400).send({ error: 'invalid sessionToken purpose' });
    }
    if (String((verified.payload as any).origin ?? '') !== origin) {
      return reply.status(400).send({ error: 'origin mismatch' });
    }

    const tokenFp = String((verified.payload as any).deviceFp ?? '');
    if (!tokenFp) {
      return reply.status(400).send({ error: 'invalid sessionToken' });
    }

    const reqFp = computeFingerprint(getDeviceSignalsFromReq(req));
    if (reqFp !== tokenFp) {
      return reply.status(403).send({ error: 'device mismatch' });
    }

    const address = String(verified.payload.sub ?? '');
    if (!address) {
      return reply.status(400).send({ error: 'invalid sessionToken' });
    }

    const now = getNowIso();

    const sitePolicyDays = sites[siteKey]?.policy?.trustedDeviceDays ?? 14;
    const deviceRegistry = await deviceStore.get(address);
    const decision = decideRisk({
      registry: deviceRegistry,
      fingerprint: tokenFp,
      nowIso: now,
      trustedDeviceDays: sitePolicyDays,
      requireTrustedDevice,
    });

    if (!decision.ok) {
      void appendEvent({
        id: nanoid(12),
        ts: now,
        type: 'oidc_issue',
        siteKey,
        siteOrigin: origin,
        ok: false,
        error: decision.error,
        address,
        ...getRequestMeta(req),
      });
      return reply.status(403).send({ error: decision.error, reason: decision.reason, trusted: false });
    }

    const currentNet = getNetworkSignalsFromReqAndBody(req, body);
    const fpRec = deviceRegistry[tokenFp];
    const storedNet: NetworkSignals = {
      ipHash: fpRec?.lastIpHash,
      asn: fpRec?.lastAsn,
      geoToken: fpRec?.lastGeoToken,
      geoEpoch: fpRec?.lastGeoEpoch,
    };
    const signalAssessment = assessSignals({ stored: storedNet, current: currentNet });

    await deviceStore.touchIfExists(address, tokenFp, now, { network: currentNet });
    if (!store.consents[address]) {
      store.consents[address] = {};
    }
    store.consents[address][siteKey] = { scopes, updatedAt: now };

    const profileUpdate = body.profile ?? {};
    if (typeof profileUpdate === 'object' && profileUpdate) {
      const allowProfile = scopes.includes('profile');
      const allowEmail = scopes.includes('email');
      const existingProfile = store.profiles[address] ?? { updatedAt: now };
      const officialName = allowProfile && typeof profileUpdate.officialName === 'string' ? profileUpdate.officialName.trim() : undefined;
      const displayName = allowProfile && typeof profileUpdate.displayName === 'string' ? profileUpdate.displayName.trim() : undefined;
      const email = allowEmail && typeof profileUpdate.email === 'string' ? profileUpdate.email.trim() : undefined;
      const birthdate = allowProfile && typeof profileUpdate.birthdate === 'string' ? profileUpdate.birthdate.trim() : undefined;
      const gender = allowProfile && typeof profileUpdate.gender === 'string' ? profileUpdate.gender.trim() : undefined;
      const bio = allowProfile && typeof profileUpdate.bio === 'string' ? profileUpdate.bio.trim() : undefined;
      const pictureUrl = allowProfile && typeof profileUpdate.pictureUrl === 'string' ? profileUpdate.pictureUrl.trim() : undefined;
      const avatarSeed = allowProfile && typeof profileUpdate.avatarSeed === 'string' ? profileUpdate.avatarSeed.trim() : undefined;

      const rawAlt = Array.isArray(profileUpdate.alternateNames) ? profileUpdate.alternateNames : [];
      const alternateNames = allowProfile
        ? rawAlt
            .filter((x) => typeof x === 'string')
            .map((x) => x.trim())
            .filter(Boolean)
            .slice(0, 3)
        : [];

      store.profiles[address] = {
        officialName: officialName || existingProfile.officialName,
        displayName: displayName || existingProfile.displayName,
        alternateNames: alternateNames.length ? alternateNames : existingProfile.alternateNames,
        email: email || existingProfile.email,
        birthdate: birthdate || existingProfile.birthdate,
        gender: gender || existingProfile.gender,
        bio: bio || existingProfile.bio,
        pictureUrl: pictureUrl || existingProfile.pictureUrl,
        avatarSeed: avatarSeed || existingProfile.avatarSeed,
        updatedAt: now,
      };
    }

    await saveJson(storePath, store);

    const profile = store.profiles[address] ?? { updatedAt: now };
    const claims: Record<string, unknown> = {
      scope: scopes.join(' '),
      amr: ['webauthn'],
      acr: 'urn:idcaptcha:webauthn',
      idcaptcha_assurance: {
        ipStable: typeof signalAssessment.ipStable === 'boolean' ? signalAssessment.ipStable : null,
        asnStable: typeof signalAssessment.asnStable === 'boolean' ? signalAssessment.asnStable : null,
        asn: currentNet.asn ?? null,
        asnBad: typeof isBadAsn(currentNet.asn) === 'boolean' ? isBadAsn(currentNet.asn) : null,
        geoDistanceBucket: signalAssessment.geoDistanceBucket ?? 'unknown',
      },
    };

    if (scopes.includes('profile')) {
      const usernameNorm = store.usernamesByAddress ? store.usernamesByAddress[address] : undefined;
      if (usernameNorm) {
        claims.preferred_username = `${usernameNorm}@idcaptcha.app`;
      }
      if (profile.officialName) {
        claims.name = profile.officialName;
      }
      if (profile.displayName) {
        claims.preferred_username = claims.preferred_username ?? profile.displayName;
      }
      if (Array.isArray(profile.alternateNames) && profile.alternateNames.length) {
        claims.alt_names = profile.alternateNames;
      }
      if (profile.birthdate) {
        claims.birthdate = profile.birthdate;
      }
      if (profile.gender) {
        claims.gender = profile.gender;
      }
      if (profile.bio) {
        claims.bio = profile.bio;
      }
      if (profile.pictureUrl) {
        claims.picture = profile.pictureUrl;
      } else {
        const seed = profile.avatarSeed ?? address;
        claims.picture = `${IDP_ORIGIN}/api/avatar/${address}.svg?seed=${encodeURIComponent(seed)}`;
      }
      claims.updated_at = Math.floor(new Date(profile.updatedAt).getTime() / 1000);
    }

    if (scopes.includes('email') && profile.email) {
      claims.email = profile.email;
      claims.email_verified = false;
    }

    const idToken = await new SignJWT(claims)
      .setProtectedHeader({ alg: 'EdDSA', kid, typ: 'JWT' })
      .setIssuedAt()
      .setIssuer(IDP_ORIGIN)
      .setAudience(siteKey)
      .setSubject(address)
      .setExpirationTime('10m')
      .sign(privateKey);

    const accessToken = await new SignJWT({ scope: scopes.join(' ') })
      .setProtectedHeader({ alg: 'EdDSA', kid, typ: 'at+jwt' })
      .setIssuedAt()
      .setIssuer(IDP_ORIGIN)
      .setAudience(siteKey)
      .setSubject(address)
      .setExpirationTime('10m')
      .sign(privateKey);

    void appendEvent({
      id: nanoid(12),
      ts: now,
      type: 'oidc_issue',
      siteKey,
      siteOrigin: origin,
      ok: true,
      address,
      ...getRequestMeta(req),
    });

    return reply.send({ ok: true, address, idToken, accessToken });
  });

  app.get('/api/oidc/userinfo', async (req: FastifyRequest, reply: FastifyReply) => {
    const authorization = (req.headers['authorization'] as string | undefined) ?? '';
    const match = authorization.match(/^Bearer\s+(.+)$/i);
    const token = match?.[1];

    if (!token) {
      return reply.status(401).send({ error: 'missing bearer token' });
    }

    const verified = await jwtVerify(token, publicKey, {
      issuer: IDP_ORIGIN,
    });

    const aud = verified.payload.aud;
    const siteKey = Array.isArray(aud) ? String(aud[0] ?? '') : String(aud ?? '');
    const address = String(verified.payload.sub ?? '');
    const scopeStr = String((verified.payload as any).scope ?? '');
    const scopes = scopeStr.split(' ').filter(Boolean);

    const profile = store.profiles[address] ?? { updatedAt: getNowIso() };
    const result: Record<string, unknown> = { sub: address };

    if (scopes.includes('profile')) {
      const usernameNorm = store.usernamesByAddress ? store.usernamesByAddress[address] : undefined;
      if (usernameNorm) {
        result.preferred_username = `${usernameNorm}@idcaptcha.app`;
      }
      if (profile.officialName) {
        result.name = profile.officialName;
      } else if (profile.displayName) {
        result.name = profile.displayName;
      }
      if (profile.displayName) {
        result.preferred_username = result.preferred_username ?? profile.displayName;
      }
      if (Array.isArray(profile.alternateNames) && profile.alternateNames.length) {
        result.alt_names = profile.alternateNames;
      }
      if (profile.birthdate) {
        result.birthdate = profile.birthdate;
      }
      if (profile.gender) {
        result.gender = profile.gender;
      }
      if (profile.bio) {
        result.bio = profile.bio;
      }
      if (profile.pictureUrl) {
        result.picture = profile.pictureUrl;
      } else {
        const seed = profile.avatarSeed ?? address;
        result.picture = `${IDP_ORIGIN}/api/avatar/${address}.svg?seed=${encodeURIComponent(seed)}`;
      }
      result.updated_at = Math.floor(new Date(profile.updatedAt).getTime() / 1000);
    }
    if (scopes.includes('email') && profile.email) {
      result.email = profile.email;
      result.email_verified = false;
    }

    void appendEvent({
      id: nanoid(12),
      ts: getNowIso(),
      type: 'oidc_userinfo',
      siteKey,
      ok: true,
      address,
      ...getRequestMeta(req),
    });

    return reply.send(result);
  });

  app.post('/api/username/check', async (req: FastifyRequest, reply: FastifyReply) => {
    const body = (req.body ?? {}) as { username?: string };
    const usernameRaw = typeof body.username === 'string' ? body.username : '';
    const normalized = normalizeUsername(usernameRaw);
    if (!normalized.ok) {
      void appendEvent({ id: nanoid(12), ts: getNowIso(), type: 'username_check', ok: false, error: normalized.error, ...getRequestMeta(req) });
      return reply.status(400).send({ error: normalized.error });
    }

    const meta = getRequestMeta(req);
    if (!(await enforceRateLimit({ req, reply, key: `uname_check:${String(meta.ipHash ?? '')}`, limit: 60, windowSec: 60 }))) return;

    cleanupExpiredUsernameReservation(normalized.norm);

    const taken = Boolean(store.usernames && store.usernames[normalized.norm]);
    const resv = usernameReservations.get(normalized.norm);
    const reserved = Boolean(resv && resv.expiresAtMs > Date.now());
    const available = !taken && !reserved;

    void appendEvent({
      id: nanoid(12),
      ts: getNowIso(),
      type: 'username_check',
      ok: true,
      ...getRequestMeta(req),
    });

    return reply.send({ ok: true, username: normalized.norm, available, reserved, taken });
  });

  app.post('/api/username/reserve', async (req: FastifyRequest, reply: FastifyReply) => {
    const body = (req.body ?? {}) as { username?: string };
    const usernameRaw = typeof body.username === 'string' ? body.username : '';
    const normalized = normalizeUsername(usernameRaw);
    if (!normalized.ok) {
      void appendEvent({ id: nanoid(12), ts: getNowIso(), type: 'username_reserve', ok: false, error: normalized.error, ...getRequestMeta(req) });
      return reply.status(400).send({ error: normalized.error });
    }

    const meta = getRequestMeta(req);
    if (!(await enforceRateLimit({ req, reply, key: `uname_reserve:${String(meta.ipHash ?? '')}`, limit: 20, windowSec: 60 }))) return;

    cleanupExpiredUsernameReservation(normalized.norm);

    const nowMs = Date.now();
    const existingResv = usernameReservations.get(normalized.norm);
    if (existingResv && existingResv.expiresAtMs > nowMs) {
      return reply.status(409).send({ error: 'username reserved' });
    }
    if (store.usernames && store.usernames[normalized.norm]) {
      return reply.status(409).send({ error: 'username taken' });
    }

    const reservationId = nanoid(16);
    usernameReservations.set(normalized.norm, { reservationId, expiresAtMs: nowMs + 5 * 60 * 1000 });

    void appendEvent({ id: nanoid(12), ts: getNowIso(), type: 'username_reserve', ok: true, ...getRequestMeta(req) });
    return reply.send({ ok: true, username: normalized.norm, reservationId, expiresInSec: 300 });
  });

  app.post('/api/username/claim', async (req: FastifyRequest, reply: FastifyReply) => {
    const body = (req.body ?? {}) as { siteKey?: string; origin?: string; sessionToken?: string; username?: string; reservationId?: string };
    const siteKey = body.siteKey;
    const origin = body.origin;
    const sessionToken = body.sessionToken;
    const reservationId = typeof body.reservationId === 'string' ? body.reservationId : '';
    const usernameRaw = typeof body.username === 'string' ? body.username : '';

    if (!siteKey) return reply.status(400).send({ error: 'missing siteKey' });
    if (!origin) return reply.status(400).send({ error: 'missing origin' });
    if (!sessionToken) return reply.status(400).send({ error: 'missing sessionToken' });

    const validation = validateSite(sites, siteKey, origin);
    if (!validation.ok) {
      void appendEvent({ id: nanoid(12), ts: getNowIso(), type: 'username_claim', siteKey, siteOrigin: origin, ok: false, error: validation.error, ...getRequestMeta(req) });
      return reply.status(403).send({ error: validation.error });
    }

    const normalized = normalizeUsername(usernameRaw);
    if (!normalized.ok) {
      void appendEvent({ id: nanoid(12), ts: getNowIso(), type: 'username_claim', siteKey, siteOrigin: origin, ok: false, error: normalized.error, ...getRequestMeta(req) });
      return reply.status(400).send({ error: normalized.error });
    }

    const meta = getRequestMeta(req);
    if (!(await enforceRateLimit({ req, reply, key: `uname_claim:${String(meta.ipHash ?? '')}`, limit: 10, windowSec: 60 }))) return;

    cleanupExpiredUsernameReservation(normalized.norm);
    if (!reservationId) {
      return reply.status(400).send({ error: 'missing reservationId' });
    }

    const resv = usernameReservations.get(normalized.norm);
    if (!resv || resv.expiresAtMs <= Date.now() || resv.reservationId !== reservationId) {
      return reply.status(400).send({ error: 'invalid reservation' });
    }

    if (store.usernames && store.usernames[normalized.norm]) {
      return reply.status(409).send({ error: 'username taken' });
    }

    const verified = await jwtVerify(sessionToken, publicKey, {
      issuer: IDP_ORIGIN,
      audience: siteKey,
    });

    if (String((verified.payload as any).purpose ?? '') !== 'session') {
      return reply.status(400).send({ error: 'invalid sessionToken purpose' });
    }
    if (String((verified.payload as any).origin ?? '') !== origin) {
      return reply.status(400).send({ error: 'origin mismatch' });
    }

    const tokenFp = String((verified.payload as any).deviceFp ?? '');
    if (!tokenFp) {
      return reply.status(400).send({ error: 'invalid sessionToken' });
    }
    const reqFp = computeFingerprint(getDeviceSignalsFromReq(req));
    if (reqFp !== tokenFp) {
      return reply.status(403).send({ error: 'device mismatch' });
    }

    const address = String(verified.payload.sub ?? '');
    if (!address) {
      return reply.status(400).send({ error: 'invalid sessionToken' });
    }

    const existingByAddress = store.usernamesByAddress && store.usernamesByAddress[address];
    if (existingByAddress && existingByAddress === normalized.norm) {
      usernameReservations.delete(normalized.norm);
      return reply.send({ ok: true, address, username: `${normalized.norm}@idcaptcha.app` });
    }
    if (existingByAddress && existingByAddress !== normalized.norm) {
      return reply.status(409).send({ error: 'address already has a username' });
    }

    const now = getNowIso();
    store.usernames ||= {};
    store.usernamesByAddress ||= {};
    store.usernames[normalized.norm] = { address, username: normalized.norm, createdAt: now };
    store.usernamesByAddress[address] = normalized.norm;
    usernameReservations.delete(normalized.norm);
    await saveJson(storePath, store);

    void appendEvent({ id: nanoid(12), ts: now, type: 'username_claim', siteKey, siteOrigin: origin, ok: true, address, ...getRequestMeta(req) });
    return reply.send({ ok: true, address, username: `${normalized.norm}@idcaptcha.app` });
  });

  app.get('/api/address/:address', async (req: FastifyRequest, reply: FastifyReply) => {
    const address = (req.params as any).address as string;
    const user = store.users[address];

    if (!user) {
      return reply.status(404).send({ error: 'not found' });
    }

    const usernameNorm = store.usernamesByAddress ? store.usernamesByAddress[address] : undefined;
    const username = usernameNorm ? `${usernameNorm}@idcaptcha.app` : null;

    return reply.send({
      address: user.address,
      authCount: user.authCount,
      sitesUsed: user.sitesUsed,
      firstSeenAt: user.firstSeenAt,
      lastSeenAt: user.lastSeenAt,
      username,
    });
  });

  const port = Number(process.env.PORT ?? 3000);
  const host = process.env.HOST ?? '0.0.0.0';

  await app.listen({ port, host });
}

void main();
