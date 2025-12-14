import crypto from 'node:crypto';
import { createClient } from 'redis';

export type RefreshRecord = {
  address: string;
  deviceFp: string;
  issuedAtMs: number;
  expiresAtMs: number;
  status?: 'active' | 'used';
};

export type RefreshStore = {
  get(tokenHash: string): Promise<RefreshRecord | null>;
  set(tokenHash: string, record: RefreshRecord): Promise<void>;
  delete(tokenHash: string): Promise<void>;
};

export function sha256HexString(v: string): string {
  return crypto.createHash('sha256').update(v, 'utf8').digest('hex');
}

export function newRefreshToken(): string {
  return crypto.randomBytes(32).toString('base64url');
}

class MemoryRefreshStore implements RefreshStore {
  private map = new Map<string, RefreshRecord>();

  async get(tokenHash: string): Promise<RefreshRecord | null> {
    return this.map.get(tokenHash) ?? null;
  }

  async set(tokenHash: string, record: RefreshRecord): Promise<void> {
    this.map.set(tokenHash, record);
  }

  async delete(tokenHash: string): Promise<void> {
    this.map.delete(tokenHash);
  }
}

class RedisRefreshStore implements RefreshStore {
  constructor(
    private client: any,
    private keyPrefix: string,
  ) {}

  private key(tokenHash: string): string {
    return `${this.keyPrefix}${tokenHash}`;
  }

  async get(tokenHash: string): Promise<RefreshRecord | null> {
    const raw = await this.client.get(this.key(tokenHash));
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as RefreshRecord;
      if (!parsed || typeof parsed !== 'object') return null;
      if (!parsed.status) {
        (parsed as any).status = 'active';
      }
      return parsed;
    } catch {
      return null;
    }
  }

  async set(tokenHash: string, record: RefreshRecord): Promise<void> {
    const ttlSec = Math.max(1, Math.floor((record.expiresAtMs - Date.now()) / 1000));
    await this.client.set(this.key(tokenHash), JSON.stringify(record), {
      EX: ttlSec,
    });
  }

  async delete(tokenHash: string): Promise<void> {
    await this.client.del(this.key(tokenHash));
  }
}

export async function createRefreshStore(opts: { redisUrl?: string; logger?: any }): Promise<RefreshStore> {
  const redisUrl = opts.redisUrl;
  if (!redisUrl) return new MemoryRefreshStore();

  const logger = opts.logger;
  const client = createClient({ url: redisUrl });

  try {
    client.on('error', (err: any) => {
      try {
        logger?.error({ err }, 'redis error');
      } catch {}
    });
  } catch {}

  try {
    await client.connect();
    try {
      logger?.info({ redisUrl }, 'refresh store: redis enabled');
    } catch {}
    return new RedisRefreshStore(client, 'idcaptcha:refresh:');
  } catch (err) {
    try {
      logger?.error({ err, redisUrl }, 'refresh store: redis connect failed, falling back to memory');
    } catch {}
    try {
      await client.disconnect();
    } catch {}
    return new MemoryRefreshStore();
  }
}
