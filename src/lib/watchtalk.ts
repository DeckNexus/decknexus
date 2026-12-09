import { loadConfig, type DeckNexusConfig } from './config';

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

export function sanitizeWatchUserId(raw: string): string {
  const norm = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 63);
  if (!norm || norm === 'owner') {
    throw new Error('Invalid WatchTalk user_id');
  }
  return norm;
}

export class WatchTalkAdminClient {
  private readonly baseUrl: string;
  private readonly adminToken: string;

  constructor(cfg: DeckNexusConfig = loadConfig()) {
    this.baseUrl = cfg.watchtalkApiUrl;
    this.adminToken = cfg.watchtalkAdminToken;
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    if (!this.adminToken) {
      throw new Error('WatchTalk admin token is not configured (DECKNEXUS_WATCHTALK_ADMIN_TOKEN)');
    }
    const res = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers: {
        Authorization: `Bearer ${this.adminToken}`,
        'Content-Type': 'application/json',
        ...(init.headers || {}),
      },
      cache: 'no-store',
    });
    if (res.status === 204) {
      return undefined as T;
    }
    const text = await res.text();
    let parsed: unknown = {};
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = { raw: text };
      }
    }
    if (!res.ok) {
      const msg =
        typeof parsed === 'object' && parsed && 'error' in parsed
          ? String((parsed as { error: unknown }).error)
          : text || `WatchTalk HTTP ${res.status}`;
      throw new Error(`WatchTalk API error (${res.status}): ${msg}`);
    }
    return parsed as T;
  }

  async health(): Promise<{ status: string; version?: string; commit?: string } | null> {
    try {
      const res = await fetch(`${this.baseUrl}/healthz`, { cache: 'no-store' });
      if (!res.ok) return null;
      return (await res.json()) as { status: string; version?: string; commit?: string };
    } catch {
      return null;
    }
  }

  async listUsers(): Promise<WatchTalkTenant[]> {
    const data = await this.request<{ users?: WatchTalkTenant[] }>('/api/admin/users');
    return data.users || [];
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
