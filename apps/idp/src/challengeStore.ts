import { createClient } from 'redis';

export type ChallengeRecord = {
  type: 'registration' | 'authentication';
  siteKey: string;
  origin: string;
  createdAtMs: number;
};

export type ChallengeStore = {
  get(challenge: string): Promise<ChallengeRecord | null>;
  set(challenge: string, record: ChallengeRecord): Promise<void>;
  delete(challenge: string): Promise<void>;
};

class MemoryChallengeStore implements ChallengeStore {
  private map = new Map<string, ChallengeRecord>();

  async get(challenge: string): Promise<ChallengeRecord | null> {
    return this.map.get(challenge) ?? null;
  }

  async set(challenge: string, record: ChallengeRecord): Promise<void> {
    this.map.set(challenge, record);
  }

  async delete(challenge: string): Promise<void> {
    this.map.delete(challenge);
  }
}

class RedisChallengeStore implements ChallengeStore {
  constructor(
    private client: any,
    private keyPrefix: string,
    private ttlSec: number,
  ) {}

  private key(challenge: string): string {
    return `${this.keyPrefix}${challenge}`;
  }

  async get(challenge: string): Promise<ChallengeRecord | null> {
    const raw = await this.client.get(this.key(challenge));
    if (!raw) return null;
    try {
      return JSON.parse(raw) as ChallengeRecord;
    } catch {
      return null;
    }
  }

  async set(challenge: string, record: ChallengeRecord): Promise<void> {
    await this.client.set(this.key(challenge), JSON.stringify(record), {
      EX: this.ttlSec,
    });
  }

  async delete(challenge: string): Promise<void> {
    await this.client.del(this.key(challenge));
  }
}

export async function createChallengeStore(opts: {
  redisUrl?: string;
  ttlSec?: number;
  logger?: any;
}): Promise<ChallengeStore> {
  const redisUrl = opts.redisUrl;
  const ttlSec = typeof opts.ttlSec === 'number' && Number.isFinite(opts.ttlSec) ? opts.ttlSec : 300;

  if (!redisUrl) {
    return new MemoryChallengeStore();
  }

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
      logger?.info({ redisUrl }, 'challenge store: redis enabled');
    } catch {}
    return new RedisChallengeStore(client, 'idcaptcha:challenge:', ttlSec);
  } catch (err) {
    try {
      logger?.error({ err, redisUrl }, 'challenge store: redis connect failed, falling back to memory');
    } catch {}
    try {
      await client.disconnect();
    } catch {}
    return new MemoryChallengeStore();
  }
}
