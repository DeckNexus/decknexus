import { type DeckNexusConfig, loadConfig } from './config';
import { TtlCache, upstreamJson } from './http';

export interface EluvixKeyRecord {
  id: string;
  label: string;
  key: string;
  userId: string;
  role: string;
  scopes: string[];
  maxDailySpendUsd?: number;
  createdAt?: string;
}

export interface EluvixGatewayStatus {
  reachable: boolean;
  url: string;
  modelCount: number;
  chosenUpstream?: string;
  chosenModel?: string;
  localZeroCost?: boolean;
  error?: string;
}

export function eluvixUserIdFor(username: string): string {
  return `ldap:${username.trim().toLowerCase()}`;
}

export function hasEluvixBrainAccess(
  user: { groups: string[] },
  cfg: DeckNexusConfig = loadConfig(),
): boolean {
  const required = cfg.eluvixBrainGroup?.trim().toLowerCase();
  if (!required) return true;
  return user.groups.some((g) => g.trim().toLowerCase() === required);
}

export interface BrainPortalTokenResult {
  token: string;
  tenantId: string;
  rolePreset: string;
  brainUrl: string;
}

export async function mintBrainPortalToken(
  cfg: DeckNexusConfig,
  user: { username: string; displayName?: string; email?: string; isAdmin?: boolean },
): Promise<BrainPortalTokenResult> {
  if (!cfg.eluvixBrainUrl || !cfg.eluvixBrainGatewaySecret) {
    throw new Error('Eluvix Brain portal-token bridge is not configured.');
  }
  const res = await fetch(`${cfg.eluvixBrainUrl}/api/v1/admin/portal-token`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-eluvix-gateway-secret': cfg.eluvixBrainGatewaySecret,
    },
    body: JSON.stringify({
      username: user.username,
      displayName: user.displayName,
      email: user.email,
      isAdmin: Boolean(user.isAdmin),
    }),
    signal: AbortSignal.timeout(cfg.upstreamTimeoutMs),
  });
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok || typeof data.token !== 'string' || !data.token) {
    const errObj = data.error as Record<string, unknown> | undefined;
    throw new Error(String(errObj?.message || `Eluvix Brain returned HTTP ${res.status}`));
  }
  return {
    token: data.token,
    tenantId: String(data.tenantId || user.username.toLowerCase()),
    rolePreset: String(data.rolePreset || 'power-member'),
    brainUrl: String(data.brainUrl || cfg.eluvixBrainPublicUrl || 'https://brain.eluvix.com'),
  };
}

const gatewayProbeCache = new TtlCache<EluvixGatewayStatus>(30_000);

export class EluvixAdminClient {
  private readonly baseUrl: string;
  private readonly adminKey: string;
  private readonly defaultDailySpendUsd: number;
  private readonly timeoutMs: number;

  constructor(cfg: DeckNexusConfig = loadConfig()) {
    this.baseUrl = cfg.eluvixApiUrl;
    this.adminKey = cfg.eluvixAdminKey;
    this.defaultDailySpendUsd = cfg.defaultDailySpendUsd;
    this.timeoutMs = cfg.upstreamTimeoutMs;
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    if (!this.adminKey) {
      throw new Error('Eluvix admin key is not configured (DECKNEXUS_ELUVIX_ADMIN_KEY)');
    }
    return upstreamJson<T>({
      service: 'Eluvix',
      baseUrl: this.baseUrl,
      path,
      init,
      authHeader: `Bearer ${this.adminKey}`,
      timeoutMs: this.timeoutMs,
    });
  }

  async listKeysForUser(username: string): Promise<EluvixKeyRecord[]> {
    return this.listKeysForUserUncached(username);
  }

  private async listKeysForUserUncached(username: string): Promise<EluvixKeyRecord[]> {
    const targetUserId = eluvixUserIdFor(username);
    const data = await this.request<{ data?: Array<Record<string, unknown>> }>('/api/v1/keys');
    return (data.data || [])
      .filter((k) => String(k.userId || '').toLowerCase() === targetUserId)
      .map((k) => ({
        id: String(k.id ?? ''),
        label: String(k.label ?? ''),
        key: String(k.key ?? ''),
        userId: String(k.userId ?? ''),
        role: String(k.role ?? 'operator'),
        scopes: Array.isArray(k.scopes) ? k.scopes.map(String) : [],
        maxDailySpendUsd: typeof k.maxDailySpendUsd === 'number' ? k.maxDailySpendUsd : undefined,
        createdAt: typeof k.createdAt === 'string' ? k.createdAt : undefined,
      }));
  }

  async mintUserKey(username: string, label = 'WatchTalk Voice Key'): Promise<EluvixKeyRecord> {
    const userId = eluvixUserIdFor(username);
    const created = await this.request<Record<string, unknown>>('/api/v1/keys', {
      method: 'POST',
      body: JSON.stringify({
        label: `${label} (${username})`,
        origin: 'client',
        userId,
        role: 'operator',
        scopes: ['chat', 'audio'],
        maxDailySpendUsd: this.defaultDailySpendUsd,
      }),
    });
    return {
      id: String(created.id ?? ''),
      label: String(created.label ?? label),
      key: String(created.key ?? ''),
      userId: String(created.userId ?? userId),
      role: String(created.role ?? 'operator'),
      scopes: Array.isArray(created.scopes) ? created.scopes.map(String) : ['chat', 'audio'],
      maxDailySpendUsd:
        typeof created.maxDailySpendUsd === 'number' ? created.maxDailySpendUsd : this.defaultDailySpendUsd,
      createdAt: typeof created.createdAt === 'string' ? created.createdAt : undefined,
    };
  }

  async revokeKey(keyId: string): Promise<void> {
    await this.request(`/api/v1/keys?id=${encodeURIComponent(keyId)}`, { method: 'DELETE' });
  }

  async rotateUserKey(username: string): Promise<EluvixKeyRecord> {
    const existing = await this.listKeysForUser(username);
    const minted = await this.mintUserKey(username);
    const failures: string[] = [];
    for (const old of existing) {
      if (old.id && old.id !== minted.id) {
        try {
          await this.revokeKey(old.id);
        } catch {
          failures.push(old.id);
        }
      }
    }
    if (failures.length > 0) {
      throw new Error(
        `Eluvix key rotated but revoking ${failures.length} old key(s) failed; old keys may still be valid`,
      );
    }
    return minted;
  }

  async probeGateway(tier = 'auto'): Promise<EluvixGatewayStatus> {
    return gatewayProbeCache.get(() => this.probeGatewayUncached(tier));
  }

  private async probeGatewayUncached(tier = 'auto'): Promise<EluvixGatewayStatus> {
    try {
      const modelsData = await this.request<{ data?: unknown[] }>('/api/v1/models');
      const explain = await this.request<Record<string, unknown>>('/api/v1/route-explain', {
        method: 'POST',
        body: JSON.stringify({
          model: tier,
          messages: [{ role: 'user', content: 'Hello' }],
        }),
      });
      const est = explain.estimatedCostPer1kTokens;
      return {
        reachable: true,
        url: this.baseUrl,
        modelCount: Array.isArray(modelsData.data) ? modelsData.data.length : 0,
        chosenUpstream: String(explain.chosenUpstreamId || explain.upstreamId || ''),
        chosenModel: String(explain.chosenModel || explain.model || ''),
        localZeroCost: typeof est === 'number' ? est <= 0 : Boolean(explain.local),
      };
    } catch (err) {
      return {
        reachable: false,
        url: this.baseUrl,
        modelCount: 0,
        error: err instanceof Error ? err.message : 'Eluvix gateway unreachable',
      };
    }
  }
}
