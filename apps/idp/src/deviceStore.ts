import { createClient } from 'redis';
import type { DeviceRegistry, NetworkSignals } from './risk.js';
import { upsertDevice, upsertSignals } from './risk.js';

export type DeviceStore = {
  get(address: string): Promise<DeviceRegistry>;
  upsert(
    address: string,
    fingerprint: string,
    nowIso: string,
    opts?: { network?: NetworkSignals; silentReauthEnabled?: boolean },
  ): Promise<DeviceRegistry>;
  touchIfExists(
    address: string,
    fingerprint: string,
    nowIso: string,
    opts?: { network?: NetworkSignals; silentReauthEnabled?: boolean },
  ): Promise<DeviceRegistry>;
};

class FallbackDeviceStore implements DeviceStore {
  constructor(
    private fallback: {
      get(address: string): DeviceRegistry | undefined;
      set(address: string, registry: DeviceRegistry): Promise<void>;
    },
  ) {}

  async get(address: string): Promise<DeviceRegistry> {
    return this.fallback.get(address) ?? {};
  }

  async upsert(address: string, fingerprint: string, nowIso: string, opts?: { network?: NetworkSignals; silentReauthEnabled?: boolean }): Promise<DeviceRegistry> {
    const registry = (this.fallback.get(address) ?? {}) as DeviceRegistry;
    const next = upsertDevice({ registry, fingerprint, nowIso });
    if (opts && (opts.network || typeof opts.silentReauthEnabled === 'boolean')) {
      const rec = next[fingerprint];
      if (rec) {
        next[fingerprint] = upsertSignals({ record: rec, nowIso, network: opts.network, silentReauthEnabled: opts.silentReauthEnabled });
      }
    }
    const updated = next;
    await this.fallback.set(address, updated);
    return updated;
  }

  async touchIfExists(address: string, fingerprint: string, nowIso: string, opts?: { network?: NetworkSignals; silentReauthEnabled?: boolean }): Promise<DeviceRegistry> {
    const registry = this.fallback.get(address) ?? {};
    if (!(fingerprint in registry)) return registry;
    const next = upsertDevice({ registry, fingerprint, nowIso });
    if (opts && (opts.network || typeof opts.silentReauthEnabled === 'boolean')) {
      const rec = next[fingerprint];
      if (rec) {
        next[fingerprint] = upsertSignals({ record: rec, nowIso, network: opts.network, silentReauthEnabled: opts.silentReauthEnabled });
      }
    }
    const updated = next;
    await this.fallback.set(address, updated);
    return updated;
  }
}

class RedisDeviceStore implements DeviceStore {
  constructor(
    private client: any,
    private keyPrefix: string,
    private ttlSec: number,
  ) {}

  private key(address: string): string {
    return `${this.keyPrefix}${address}`;
  }

  async get(address: string): Promise<DeviceRegistry> {
    const raw = await this.client.get(this.key(address));
    if (!raw) return {};
    try {
      const parsed = JSON.parse(raw) as DeviceRegistry;
      if (!parsed || typeof parsed !== 'object') return {};
      return parsed;
    } catch {
      return {};
    }
  }

  async upsert(address: string, fingerprint: string, nowIso: string, opts?: { network?: NetworkSignals; silentReauthEnabled?: boolean }): Promise<DeviceRegistry> {
    const registry = await this.get(address);
    const next = upsertDevice({ registry, fingerprint, nowIso });
    if (opts && (opts.network || typeof opts.silentReauthEnabled === 'boolean')) {
      const rec = next[fingerprint];
      if (rec) {
        next[fingerprint] = upsertSignals({ record: rec, nowIso, network: opts.network, silentReauthEnabled: opts.silentReauthEnabled });
      }
    }
    const updated = next;
    await this.client.set(this.key(address), JSON.stringify(updated), { EX: this.ttlSec });
    return updated;
  }

  async touchIfExists(address: string, fingerprint: string, nowIso: string, opts?: { network?: NetworkSignals; silentReauthEnabled?: boolean }): Promise<DeviceRegistry> {
    const registry = await this.get(address);
    if (!(fingerprint in registry)) return registry;
    const next = upsertDevice({ registry, fingerprint, nowIso });
    if (opts && (opts.network || typeof opts.silentReauthEnabled === 'boolean')) {
      const rec = next[fingerprint];
      if (rec) {
        next[fingerprint] = upsertSignals({ record: rec, nowIso, network: opts.network, silentReauthEnabled: opts.silentReauthEnabled });
      }
    }
    const updated = next;
    await this.client.set(this.key(address), JSON.stringify(updated), { EX: this.ttlSec });
    return updated;
  }
}

export async function createDeviceStore(opts: {
  redisUrl?: string;
  logger?: any;
  ttlDays?: number;
  fallback: {
    get(address: string): DeviceRegistry | undefined;
    set(address: string, registry: DeviceRegistry): Promise<void>;
  };
}): Promise<DeviceStore> {
  const ttlDays = typeof opts.ttlDays === 'number' && Number.isFinite(opts.ttlDays) && opts.ttlDays > 0 ? opts.ttlDays : 90;
  const ttlSec = Math.floor(ttlDays * 24 * 60 * 60);

  const redisUrl = opts.redisUrl;
  if (!redisUrl) {
    return new FallbackDeviceStore(opts.fallback);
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
      logger?.info({ redisUrl }, 'device store: redis enabled');
    } catch {}
    return new RedisDeviceStore(client, 'idcaptcha:devices:', ttlSec);
  } catch (err) {
    try {
      logger?.error({ err, redisUrl }, 'device store: redis connect failed, falling back');
    } catch {}
    try {
      await client.disconnect();
    } catch {}
    return new FallbackDeviceStore(opts.fallback);
  }
}
