import { jsonOk } from '@/lib/api';
import { type DeckNexusConfig, loadConfig } from '@/lib/config';
import { EluvixAdminClient } from '@/lib/eluvix';
import { HeadscaleClient } from '@/lib/headscale';
import { LdapDirectoryClient } from '@/lib/ldap';
import { type DependencyName, setDependencyUp } from '@/lib/metrics';
import { readPolicyDirty } from '@/lib/policy';
import { getSessionUser } from '@/lib/session';
import { WatchTalkAdminClient } from '@/lib/watchtalk';

export const dynamic = 'force-dynamic';

type DepStatus = 'ok' | 'degraded' | 'disabled';
interface DepResult {
  status: DepStatus;
  latencyMs?: number;
  detail?: string;
}

let cache: { expiresAt: number; body: Record<string, unknown>; status: number } | null = null;

async function probe(fn: () => Promise<void>): Promise<DepResult> {
  const started = Date.now();
  try {
    await Promise.race([fn(), new Promise((_, reject) => setTimeout(() => reject(new Error('probe timeout')), 3000))]);
    return { status: 'ok', latencyMs: Date.now() - started };
  } catch (err) {
    return {
      status: 'degraded',
      latencyMs: Date.now() - started,
      detail: err instanceof Error ? err.message.slice(0, 200) : 'probe failed',
    };
  }
}

async function buildReadiness(cfg: DeckNexusConfig): Promise<{ body: Record<string, unknown>; status: number }> {
  const deps: Record<string, DepResult> = {};
  deps.headscale = cfg.headscaleApiKey
    ? await probe(async () => {
        await new HeadscaleClient(cfg).listUsers();
      })
    : { status: 'disabled' };
  deps.ldap =
    cfg.authMode === 'ldap'
      ? await probe(async () => {
          await new LdapDirectoryClient(cfg).listGroups();
        })
      : { status: 'disabled' };
  deps.watchtalk = cfg.watchtalkAdminToken
    ? await probe(async () => {
        const health = await new WatchTalkAdminClient(cfg).health();
        if (!health) throw new Error('WatchTalk health check failed');
      })
    : { status: 'disabled' };
  deps.eluvix = cfg.eluvixAdminKey
    ? await probe(async () => {
        const gw = await new EluvixAdminClient(cfg).probeGateway(cfg.defaultTier);
        if (!gw.reachable) throw new Error(gw.error || 'Eluvix gateway unreachable');
      })
    : { status: 'disabled' };

  // Publish per-dependency readiness for /api/metrics scrapes
  // (decknexus_dependency_up; absent = disabled). Probes here are the
  // authoritative source; upstream calls also update the gauge between
  // probes (lib/metrics recordUpstreamAttempt).
  for (const [name, dep] of Object.entries(deps)) {
    setDependencyUp(name as DependencyName, dep.status);
  }

  const dirty = await readPolicyDirty(cfg);
  const requiredOk = deps.headscale.status !== 'degraded' && deps.ldap.status !== 'degraded' && !dirty;
  const body: Record<string, unknown> = {
    status: requiredOk ? 'ready' : 'degraded',
    service: 'decknexus',
    version: cfg.buildVersion,
    ...(cfg.buildCommit ? { commit: cfg.buildCommit } : {}),
    authMode: cfg.authMode,
    policySync: cfg.headscaleApiKey ? (dirty ? 'dirty' : 'ok') : 'disabled',
    dependencies: deps,
    timestamp: new Date().toISOString(),
  };
  return { body, status: requiredOk ? 200 : 503 };
}

export async function GET() {
  let cfg: DeckNexusConfig;
  try {
    cfg = loadConfig();
  } catch (err) {
    return jsonOk(
      { status: 'degraded', service: 'decknexus', error: 'configuration invalid', timestamp: new Date().toISOString() },
      503,
    );
  }
  const now = Date.now();
  if (!cache || cache.expiresAt <= now) {
    const built = await buildReadiness(cfg);
    cache = { expiresAt: now + 10_000, ...built };
  }
  // Public summary hides dependency detail; admins get the full picture.
  const user = await getSessionUser(cfg).catch(() => null);
  if (user?.isAdmin) return jsonOk(cache.body, cache.status);
  const deps = cache.body.dependencies as Record<string, DepResult>;
  return jsonOk(
    {
      status: cache.body.status,
      service: 'decknexus',
      version: cache.body.version,
      policySync: cache.body.policySync,
      dependencies: Object.fromEntries(Object.entries(deps).map(([k, v]) => [k, { status: v.status }])),
      timestamp: cache.body.timestamp,
    },
    cache.status,
  );
}
