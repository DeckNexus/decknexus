import { loadConfig, type DeckNexusConfig } from './config';

export interface HeadscaleUser {
  id: string;
  name: string;
  createdAt?: string;
}

export interface HeadscaleNode {
  id: string;
  name: string;
  givenName: string;
  user: string;
  ipAddresses: string[];
  online: boolean;
  lastSeen?: string;
  expiry?: string;
  createdAt?: string;
  forcedTags: string[];
  validTags: string[];
}

export interface HeadscalePreAuthKey {
  id: string;
  user: string;
  key: string;
  reusable: boolean;
  ephemeral: boolean;
  used: boolean;
  expiration?: string;
  createdAt?: string;
  aclTags: string[];
}

export interface HeadscaleRoute {
  id: string;
  nodeId: string;
  nodeName: string;
  prefix: string;
  advertised: boolean;
  enabled: boolean;
  isPrimary: boolean;
}

const VALID_NODE_KEY_RE = /^(?:mkey:[a-f0-9]{64}|nodekey:[a-f0-9]{64}|[a-f0-9]{64}|[A-Za-z0-9_-]{16,128})$/i;

export function extractNodeRegistrationKey(rawInput: string): string {
  const trimmed = rawInput.trim();
  if (!trimmed) throw new Error('Registration key or command is required');

  const keyFlagMatch = trimmed.match(/--key(?:=|\s+)([^\s'"]+)/i);
  const candidate = keyFlagMatch ? keyFlagMatch[1].trim() : trimmed.split(/\s+/).pop() || '';
  if (!VALID_NODE_KEY_RE.test(candidate)) {
    throw new Error('Invalid node registration key format');
  }
  return candidate;
}

export function sanitizeHeadscaleUsername(raw: string): string {
  const norm = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, '-')
    .replace(/^-+|-+$/g, '');
  if (!norm || norm.length > 63) {
    throw new Error('Invalid Headscale username');
  }
  return norm;
}

export class HeadscaleClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;

  constructor(cfg: DeckNexusConfig = loadConfig()) {
    this.baseUrl = cfg.headscaleApiUrl.replace(/\/+$/, '');
    this.apiKey = cfg.headscaleApiKey;
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    if (!this.apiKey) {
      throw new Error('Headscale API key is not configured (DECKNEXUS_HEADSCALE_API_KEY)');
    }
    const res = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
        'Content-Type': 'application/json',
        ...(init.headers || {}),
      },
      cache: 'no-store',
    });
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
        typeof parsed === 'object' && parsed && 'message' in parsed
          ? String((parsed as { message: unknown }).message)
          : text || `Headscale HTTP ${res.status}`;
      throw new Error(`Headscale API error (${res.status}): ${msg}`);
    }
    return parsed as T;
  }

  async listUsers(): Promise<HeadscaleUser[]> {
    const data = await this.request<{ users?: Array<{ id?: string | number; name?: string; createdAt?: string }> }>(
      '/api/v1/user'
    );
    return (data.users || []).map((u) => ({
      id: String(u.id ?? ''),
      name: String(u.name ?? ''),
      createdAt: u.createdAt,
    }));
  }

  async ensureUser(rawName: string): Promise<HeadscaleUser> {
    const name = sanitizeHeadscaleUsername(rawName);
    const existing = (await this.listUsers()).find((u) => u.name.toLowerCase() === name);
    if (existing) return existing;
    const created = await this.request<{ user?: { id?: string | number; name?: string; createdAt?: string } }>(
      '/api/v1/user',
      {
        method: 'POST',
        body: JSON.stringify({ name }),
      }
    );
    return {
      id: String(created.user?.id ?? ''),
      name: String(created.user?.name ?? name),
      createdAt: created.user?.createdAt,
    };
  }

  async listNodes(user?: string): Promise<HeadscaleNode[]> {
    const query = user ? `?user=${encodeURIComponent(sanitizeHeadscaleUsername(user))}` : '';
    let data: { nodes?: Array<Record<string, unknown>> };
    try {
      data = await this.request<{ nodes?: Array<Record<string, unknown>> }>(`/api/v1/node${query}`);
    } catch (err) {
      if (user && err instanceof Error && err.message.toLowerCase().includes('user not found')) {
        return [];
      }
      throw err;
    }
    return (data.nodes || []).map((n) => {
      const userObj = n.user as { name?: string } | string | undefined;
      const userName = typeof userObj === 'string' ? userObj : String(userObj?.name ?? '');
      return {
        id: String(n.id ?? ''),
        name: String(n.name ?? ''),
        givenName: String(n.givenName ?? n.given_name ?? n.name ?? ''),
        user: userName,
        ipAddresses: Array.isArray(n.ipAddresses) ? n.ipAddresses.map(String) : [],
        online: Boolean(n.online),
        lastSeen: typeof n.lastSeen === 'string' ? n.lastSeen : undefined,
        expiry: typeof n.expiry === 'string' ? n.expiry : undefined,
        createdAt: typeof n.createdAt === 'string' ? n.createdAt : undefined,
        forcedTags: Array.isArray(n.forcedTags) ? n.forcedTags.map(String) : [],
        validTags: Array.isArray(n.validTags) ? n.validTags.map(String) : [],
      };
    });
  }

  async registerNode(rawUser: string, rawKeyOrCommand: string): Promise<HeadscaleNode> {
    const user = await this.ensureUser(rawUser);
    const key = extractNodeRegistrationKey(rawKeyOrCommand);
    const data = await this.request<{ node?: Record<string, unknown> }>(
      `/api/v1/node/register?user=${encodeURIComponent(user.name)}&key=${encodeURIComponent(key)}`,
      { method: 'POST' }
    );
    const n = data.node || {};
    return {
      id: String(n.id ?? ''),
      name: String(n.name ?? ''),
      givenName: String(n.givenName ?? n.name ?? ''),
      user: user.name,
      ipAddresses: Array.isArray(n.ipAddresses) ? n.ipAddresses.map(String) : [],
      online: Boolean(n.online),
      forcedTags: [],
      validTags: [],
    };
  }

  async deleteNode(nodeId: string): Promise<void> {
    if (!/^\d+$/.test(nodeId)) throw new Error('Invalid node ID');
    await this.request(`/api/v1/node/${nodeId}`, { method: 'DELETE' });
  }

  async renameNode(nodeId: string, newName: string): Promise<void> {
    if (!/^\d+$/.test(nodeId)) throw new Error('Invalid node ID');
    const clean = newName
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9-]/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 63);
    if (!clean) throw new Error('Invalid device name');
    await this.request(`/api/v1/node/${nodeId}/rename/${encodeURIComponent(clean)}`, { method: 'POST' });
  }

  async expireNode(nodeId: string): Promise<void> {
    if (!/^\d+$/.test(nodeId)) throw new Error('Invalid node ID');
    await this.request(`/api/v1/node/${nodeId}/expire`, { method: 'POST' });
  }

  async setNodeTags(nodeId: string, tags: string[]): Promise<void> {
    if (!/^\d+$/.test(nodeId)) throw new Error('Invalid node ID');
    const cleanTags = Array.from(
      new Set(
        tags
          .map((t) => t.trim().toLowerCase())
          .filter((t) => /^tag:[a-z0-9-]+$/.test(t))
      )
    );
    await this.request(`/api/v1/node/${nodeId}/tags`, {
      method: 'POST',
      body: JSON.stringify({ tags: cleanTags }),
    });
  }

  async createPreAuthKey(opts: {
    user: string;
    reusable?: boolean;
    ephemeral?: boolean;
    ttlMinutes?: number;
    aclTags?: string[];
  }): Promise<HeadscalePreAuthKey> {
    const user = await this.ensureUser(opts.user);
    const ttlMinutes = Math.min(Math.max(opts.ttlMinutes ?? 60, 5), 60 * 24 * 30);
    const expiration = new Date(Date.now() + ttlMinutes * 60_000).toISOString();
    const data = await this.request<{ preAuthKey?: Record<string, unknown> }>('/api/v1/preauthkey', {
      method: 'POST',
      body: JSON.stringify({
        user: user.id || user.name,
        reusable: Boolean(opts.reusable),
        ephemeral: Boolean(opts.ephemeral),
        expiration,
        aclTags: opts.aclTags || [],
      }),
    });
    const k = data.preAuthKey || {};
    return {
      id: String(k.id ?? ''),
      user: user.name,
      key: String(k.key ?? ''),
      reusable: Boolean(k.reusable),
      ephemeral: Boolean(k.ephemeral),
      used: Boolean(k.used),
      expiration: typeof k.expiration === 'string' ? k.expiration : expiration,
      createdAt: typeof k.createdAt === 'string' ? k.createdAt : undefined,
      aclTags: Array.isArray(k.aclTags) ? k.aclTags.map(String) : [],
    };
  }

  async listPreAuthKeys(rawUser: string): Promise<HeadscalePreAuthKey[]> {
    const user = await this.ensureUser(rawUser);
    const data = await this.request<{ preAuthKeys?: Array<Record<string, unknown>> }>(
      `/api/v1/preauthkey?user=${encodeURIComponent(user.id || user.name)}`
    );
    return (data.preAuthKeys || []).map((k) => ({
      id: String(k.id ?? ''),
      user: user.name,
      key: String(k.key ?? ''),
      reusable: Boolean(k.reusable),
      ephemeral: Boolean(k.ephemeral),
      used: Boolean(k.used),
      expiration: typeof k.expiration === 'string' ? k.expiration : undefined,
      createdAt: typeof k.createdAt === 'string' ? k.createdAt : undefined,
      aclTags: Array.isArray(k.aclTags) ? k.aclTags.map(String) : [],
    }));
  }

  async listRoutes(): Promise<HeadscaleRoute[]> {
    const data = await this.request<{ nodes?: Array<Record<string, unknown>> }>('/api/v1/node');
    const out: HeadscaleRoute[] = [];
    for (const n of data.nodes || []) {
      const nodeId = String(n.id ?? '');
      const nodeName = String(n.givenName ?? n.given_name ?? n.name ?? '');
      const available = Array.isArray(n.availableRoutes) ? n.availableRoutes.map(String) : [];
      const approved = new Set(Array.isArray(n.approvedRoutes) ? n.approvedRoutes.map(String) : []);
      const subnet = new Set(Array.isArray(n.subnetRoutes) ? n.subnetRoutes.map(String) : []);
      const allPrefixes = Array.from(new Set([...available, ...approved, ...subnet]));
      for (const prefix of allPrefixes) {
        if (!prefix || prefix === '0.0.0.0/0' || prefix === '::/0') continue;
        const enabled = approved.has(prefix) || subnet.has(prefix);
        out.push({
          id: `${nodeId}:${prefix}`,
          nodeId,
          nodeName,
          prefix,
          advertised: available.includes(prefix),
          enabled,
          isPrimary: enabled,
        });
      }
    }
    return out;
  }

  async setPolicy(policyHuJson: string): Promise<void> {
    await this.request('/api/v1/policy', {
      method: 'PUT',
      body: JSON.stringify({ policy: policyHuJson }),
    });
  }

  async getPolicy(): Promise<string> {
    const data = await this.request<{ policy?: string }>('/api/v1/policy');
    return String(data.policy ?? '');
  }
}
