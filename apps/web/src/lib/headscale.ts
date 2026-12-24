import { type DeckNexusConfig, loadConfig } from './config';
import { TtlCache, upstreamJson } from './http';
import { sanitizeHeadscaleUsername } from './ident';

export { sanitizeHeadscaleUsername } from './ident';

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
  /** Slice B drawer enrichment from Headscale hostInfo/routes (optional). */
  hostname?: string;
  os?: string;
  osVersion?: string;
  clientVersion?: string;
  endpoints?: string[];
  availableRoutes?: string[];
  approvedRoutes?: string[];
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

/** Extract drawer fields (OS/version/endpoint/routes) from a raw node. */
function nodeHostFields(n: Record<string, unknown>): Partial<HeadscaleNode> {
  const host = (n.hostInfo ?? n.host_info ?? {}) as Record<string, unknown>;
  const str = (v: unknown) => (typeof v === 'string' && v ? v : undefined);
  const arr = (v: unknown) => (Array.isArray(v) ? v.map(String) : undefined);
  return {
    hostname: str(host.Hostname ?? host.hostname),
    os: str(host.OS ?? host.os),
    osVersion: str(host.OSVersion ?? host.osVersion),
    clientVersion: str(host.IPNVersion ?? host.ipnVersion ?? n.clientVersion),
    endpoints: arr(n.endpoints),
    availableRoutes: arr(n.availableRoutes),
    approvedRoutes: arr(n.approvedRoutes),
  };
}

const nodesCache = new TtlCache<HeadscaleNode[]>(5_000);
const usersCache = new TtlCache<HeadscaleUser[]>(5_000);

export function invalidateHeadscaleCaches(): void {
  nodesCache.invalidate();
  usersCache.invalidate();
}

export class HeadscaleClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly timeoutMs: number;

  constructor(cfg: DeckNexusConfig = loadConfig()) {
    this.baseUrl = cfg.headscaleApiUrl.replace(/\/+$/, '');
    this.apiKey = cfg.headscaleApiKey;
    this.timeoutMs = cfg.upstreamTimeoutMs;
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    if (!this.apiKey) {
      throw new Error('Headscale API key is not configured (DECKNEXUS_HEADSCALE_API_KEY)');
    }
    return upstreamJson<T>({
      service: 'Headscale',
      baseUrl: this.baseUrl,
      path,
      init,
      authHeader: `Bearer ${this.apiKey}`,
      timeoutMs: this.timeoutMs,
    });
  }

  async listUsers(): Promise<HeadscaleUser[]> {
    return usersCache.get(() => this.listUsersUncached());
  }

  private async listUsersUncached(): Promise<HeadscaleUser[]> {
    const data = await this.request<{ users?: Array<{ id?: string | number; name?: string; createdAt?: string }> }>(
      '/api/v1/user',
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
      },
    );
    return {
      id: String(created.user?.id ?? ''),
      name: String(created.user?.name ?? name),
      createdAt: created.user?.createdAt,
    };
  }

  async listNodes(user?: string): Promise<HeadscaleNode[]> {
    if (!user) return nodesCache.get(() => this.listNodesUncached());
    return this.listNodesUncached(user);
  }

  private async listNodesUncached(user?: string): Promise<HeadscaleNode[]> {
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
        ...nodeHostFields(n),
      };
    });
  }

  async registerNode(rawUser: string, rawKeyOrCommand: string): Promise<HeadscaleNode> {
    const user = await this.ensureUser(rawUser);
    const key = extractNodeRegistrationKey(rawKeyOrCommand);
    // NOTE (Plan II P3, deferred): Headscale's register endpoint takes
    // user+key as query parameters only (grpc-gateway binding; no JSON
    // body variant in the v0.2x API surface this client targets), so the
    // registration key necessarily transits the query string to the
    // loopback/operator-configured Headscale API. It is never logged by
    // DeckNexus (upstreamJson logs path only on retry — see http.ts
    // redaction of query strings).
    const data = await this.request<{ node?: Record<string, unknown> }>(
      `/api/v1/node/register?user=${encodeURIComponent(user.name)}&key=${encodeURIComponent(key)}`,
      { method: 'POST' },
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
    invalidateHeadscaleCaches();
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
    invalidateHeadscaleCaches();
  }

  async expireNode(nodeId: string): Promise<void> {
    if (!/^\d+$/.test(nodeId)) throw new Error('Invalid node ID');
    await this.request(`/api/v1/node/${nodeId}/expire`, { method: 'POST' });
    invalidateHeadscaleCaches();
  }

  async setNodeTags(nodeId: string, tags: string[]): Promise<void> {
    if (!/^\d+$/.test(nodeId)) throw new Error('Invalid node ID');
    const cleanTags = Array.from(
      new Set(tags.map((t) => t.trim().toLowerCase()).filter((t) => /^tag:[a-z0-9-]+$/.test(t))),
    );
    await this.request(`/api/v1/node/${nodeId}/tags`, {
      method: 'POST',
      body: JSON.stringify({ tags: cleanTags }),
    });
    invalidateHeadscaleCaches();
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
    // Read path must not mutate: previously this ensureUser()d, so a GET
    // created Headscale users as a side effect (Plan II P3). Unknown
    // user simply has no keys.
    const name = sanitizeHeadscaleUsername(rawUser);
    const user = (await this.listUsers()).find((u) => u.name.toLowerCase() === name);
    if (!user) return [];
    const data = await this.request<{ preAuthKeys?: Array<Record<string, unknown>> }>(
      `/api/v1/preauthkey?user=${encodeURIComponent(user.id || user.name)}`,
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

  async expirePreAuthKey(keyId: string): Promise<void> {
    if (!/^\d+$/.test(keyId)) throw new Error('Invalid pre-auth key ID');
    await this.request(`/api/v1/preauthkey/expire`, {
      method: 'POST',
      body: JSON.stringify({ id: keyId }),
    });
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
