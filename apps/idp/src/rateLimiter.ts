import { createClient } from 'redis';

export type RateLimitResult = {
  allowed: boolean;
  count: number;
  limit: number;
  retryAfterSec: number;
};

export type RateLimiter = {
  hit(key: string, limit: number, windowSec: number): Promise<RateLimitResult>;
};

class MemoryRateLimiter implements RateLimiter {
  private map = new Map<string, { count: number; resetAtMs: number }>();

  async hit(key: string, limit: number, windowSec: number): Promise<RateLimitResult> {
    const now = Date.now();
    const windowMs = Math.max(1, windowSec) * 1000;
    const existing = this.map.get(key);

    if (!existing || existing.resetAtMs <= now) {
      this.map.set(key, { count: 1, resetAtMs: now + windowMs });
      return { allowed: true, count: 1, limit, retryAfterSec: Math.ceil(windowMs / 1000) };
    }

    if (existing.count >= limit) {
      const retryAfterMs = Math.max(0, existing.resetAtMs - now);
      return { allowed: false, count: existing.count, limit, retryAfterSec: Math.ceil(retryAfterMs / 1000) };
    }

    existing.count += 1;
    const retryAfterMs = Math.max(0, existing.resetAtMs - now);
    return { allowed: true, count: existing.count, limit, retryAfterSec: Math.ceil(retryAfterMs / 1000) };
  }
}

class RedisRateLimiter implements RateLimiter {
  constructor(
    private client: any,
    private keyPrefix: string,
  ) {}

  private key(key: string): string {
    return `${this.keyPrefix}${key}`;
  }

  async hit(key: string, limit: number, windowSec: number): Promise<RateLimitResult> {
    const k = this.key(key);
    const win = Math.max(1, Math.floor(windowSec));

    const script = `
      local c = redis.call('INCR', KEYS[1])
      if c == 1 then
        redis.call('EXPIRE', KEYS[1], ARGV[1])
      end
      local ttl = redis.call('TTL', KEYS[1])
      return {c, ttl}
    `;

    const res = await this.client.eval(script, {
      keys: [k],
      arguments: [String(win)],
    });

    const count = Array.isArray(res) ? Number(res[0]) : Number(res);
    const ttl = Array.isArray(res) ? Number(res[1]) : win;
    const allowed = Number.isFinite(count) ? count <= limit : true;

    return {
      allowed,
      count: Number.isFinite(count) ? count : 0,
      limit,
      retryAfterSec: Number.isFinite(ttl) && ttl > 0 ? ttl : win,
    };
  }
}

export async function createRateLimiter(opts: { redisUrl?: string; logger?: any }): Promise<RateLimiter> {
  const redisUrl = opts.redisUrl;
  if (!redisUrl) return new MemoryRateLimiter();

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
      logger?.info({ redisUrl }, 'rate limiter: redis enabled');
    } catch {}
    return new RedisRateLimiter(client, 'idcaptcha:rl:');
  } catch (err) {
    try {
      logger?.error({ err, redisUrl }, 'rate limiter: redis connect failed, falling back to memory');
    } catch {}
    try {
      await client.disconnect();
    } catch {}
    return new MemoryRateLimiter();
  }
}
