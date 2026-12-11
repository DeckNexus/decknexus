import { loadConfig, type DeckNexusConfig } from './config';
import { TtlCache, upstreamJson } from './http';
import { sanitizeWatchUserId } from './ident';

export { sanitizeWatchUserId } from './ident';

export interface WatchTalkDevice {
  device_id: string;
  label: string;
  platform: string;
  device_model: string;
  created_at: string;
  last_seen_at?: string | null;
}

export interface WatchTalkTenant {
  user_id: string;
  display_name: string;
  suspended: boolean;
  created_at: string;
  device_count: number;
  devices: WatchTalkDevice[];
  active_sessions: number;
  eluvix_url: string;
  eluvix_key_set: boolean;
  eluvix_tier: string;
  eluvix_memory_on: boolean;
}

export interface WatchTalkPairingCreated {
  code: string;
  user_id: string;
  display_name: string;
  expires_at: string;
  ttl_seconds: number;
}


const tenantsCache = new TtlCache<WatchTalkTenant[]>(5_000);

export function invalidateWatchTalkCache(): void {
  tenantsCache.invalidate();
}

/** Whitelist tenant fields for API responses (no upstream passthrough). */
export function publicWatchTalkTenant(t: WatchTalkTenant): WatchTalkTenant {
  return {
    user_id: t.user_id,
    display_name: t.display_name,
    suspended: Boolean(t.suspended),
    created_at: t.created_at,
    device_count: t.device_count,
    devices: (t.devices || []).map((d) => ({
      device_id: d.device_id,
      label: d.label,
      platform: d.platform,
      device_model: d.device_model,
      created_at: d.created_at,
      last_seen_at: d.last_seen_at ?? null,
    })),
    active_sessions: t.active_sessions,
    eluvix_url: t.eluvix_url,
    eluvix_key_set: Boolean(t.eluvix_key_set),
    eluvix_tier: t.eluvix_tier,
    eluvix_memory_on: Boolean(t.eluvix_memory_on),
  };
}

export class WatchTalkAdminClient {
  private readonly baseUrl: string;
  private readonly adminToken: string;
  private readonly timeoutMs: number;

  constructor(cfg: DeckNexusConfig = loadConfig()) {
    this.baseUrl = cfg.watchtalkApiUrl;
    this.adminToken = cfg.watchtalkAdminToken;
    this.timeoutMs = cfg.upstreamTimeoutMs;
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    if (!this.adminToken) {
      throw new Error('WatchTalk admin token is not configured (DECKNEXUS_WATCHTALK_ADMIN_TOKEN)');
    }
    return upstreamJson<T>({
      service: 'WatchTalk',
      baseUrl: this.baseUrl,
      path,
      init,
      authHeader: `Bearer ${this.adminToken}`,
      timeoutMs: this.timeoutMs,
    });
  }

  async health(): Promise<{ status: string; version?: string; commit?: string } | null> {
    try {
      return await upstreamJson<{ status: string; version?: string; commit?: string }>({
        service: 'WatchTalk',
        baseUrl: this.baseUrl,
        path: '/healthz',
        timeoutMs: Math.min(this.timeoutMs, 3000),
        retries: 0,
      });
    } catch {
      return null;
    }
  }

  async listUsers(): Promise<WatchTalkTenant[]> {
    return tenantsCache.get(async () => {
      const data = await this.request<{ users?: WatchTalkTenant[] }>('/api/admin/users');
      return data.users || [];
    });
  }

  async upsertUser(
    username: string,
    patch: {
      display_name?: string;
      suspended?: boolean;
      eluvix_url?: string;
      eluvix_api_key?: string;
      clear_eluvix_api_key?: boolean;
      eluvix_tier?: string;
      eluvix_memory_on?: boolean;
    }
  ): Promise<WatchTalkTenant> {
    const uid = sanitizeWatchUserId(username);
    return this.request<WatchTalkTenant>(`/api/admin/users/${encodeURIComponent(uid)}`, {
      method: 'PUT',
      body: JSON.stringify(patch),
    });
  }

  async revokeDevice(username: string, deviceId: string): Promise<void> {
    const uid = sanitizeWatchUserId(username);
    await this.request(`/api/admin/users/${encodeURIComponent(uid)}/devices/${encodeURIComponent(deviceId)}`, {
      method: 'DELETE',
    });
  }

  async createPairing(payload: {
    user_id: string;
    display_name?: string;
    device_label?: string;
    tailnet_url?: string;
    tunnel_url?: string;
    access_client_id?: string;
    access_client_secret?: string;
    eluvix_url?: string;
    eluvix_api_key?: string;
    eluvix_tier?: string;
    eluvix_memory_on?: boolean;
    ttl_seconds?: number;
  }): Promise<WatchTalkPairingCreated> {
    const uid = sanitizeWatchUserId(payload.user_id);
    return this.request<WatchTalkPairingCreated>('/api/admin/pairings', {
      method: 'POST',
      body: JSON.stringify({ ...payload, user_id: uid }),
    });
  }
}
