import crypto from 'node:crypto';
import { jsonError, jsonOk } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { readPolicyDirty } from '@/lib/policy';
import { extractClientIp, mutationLimiter } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

export const dynamic = 'force-dynamic';

/**
 * Status extras (Plan II §4.9, new Slice B route): webhook delivery
 * health + test, policy-sync dirty state, version/update-available.
 * Last-test state is per-process (honest: no delivery log exists yet).
 */
let lastTest: { at: string; delivered: boolean; status?: number; error?: string } | null = null;
let updateCache: { at: number; latest: string | null } | null = null;

async function latestRelease(): Promise<string | null> {
  if (updateCache && Date.now() - updateCache.at < 3_600_000) return updateCache.latest;
  let latest: string | null = null;
  try {
    const res = await fetch('https://api.github.com/repos/DeckNexus/decknexus/releases/latest', {
      headers: { Accept: 'application/vnd.github+json' },
      signal: AbortSignal.timeout(5000),
    });
    if (res.ok) {
      const data = (await res.json()) as { tag_name?: string };
      latest = data.tag_name?.replace(/^v/, '') || null;
    }
  } catch {
    latest = null;
  }
  updateCache = { at: Date.now(), latest };
  return latest;
}

function isNewer(latest: string, current: string): boolean {
  const parse = (v: string) => v.split('.').map((n) => Number.parseInt(n, 10) || 0);
  const [a, b] = [parse(latest), parse(current)];
  for (let i = 0; i < 3; i++) {
    if ((a[i] || 0) !== (b[i] || 0)) return (a[i] || 0) > (b[i] || 0);
  }
  return false;
}

export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  if (!user.isAdmin) return jsonError('Only administrators can view status details.', 403);
  const [dirty, latest] = await Promise.all([readPolicyDirty(cfg), latestRelease()]);
  return jsonOk({
    webhook: {
      configured: Boolean(cfg.webhookUrl),
      signed: Boolean(cfg.webhookSecret),
      lastTest,
    },
    policySync: cfg.headscaleApiKey ? (dirty ? 'dirty' : 'ok') : 'disabled',
    policyDirty: dirty,
    version: cfg.buildVersion,
    commit: cfg.buildCommit || null,
    latestRelease: latest,
    updateAvailable: latest ? isNewer(latest, cfg.buildVersion) : null,
  });
}

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!user.isAdmin) return jsonError('Only administrators can test the webhook.', 403);
  if (!cfg.webhookUrl) return jsonError('No webhook URL configured (DECKNEXUS_WEBHOOK_URL).', 400);
  const mut = mutationLimiter.reserve(`mut:${user.username.toLowerCase()}`);
  if (!mut.allowed) {
    return jsonError(
      'Too many requests. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(mut.retryAfterSeconds) },
    );
  }
  const body = JSON.stringify({
    type: 'decknexus.test',
    ts: new Date().toISOString(),
    portal: cfg.portalName,
    actor: user.username,
  });
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (cfg.webhookSecret) {
    const sig = crypto.createHmac('sha256', cfg.webhookSecret).update(body).digest('hex');
    headers['x-decknexus-signature'] = `sha256=${sig}`;
  }
  try {
    const res = await fetch(cfg.webhookUrl, {
      method: 'POST',
      headers,
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(5000),
    });
    await res.text().catch(() => undefined);
    lastTest = { at: new Date().toISOString(), delivered: res.ok, status: res.status };
  } catch (err) {
    lastTest = {
      at: new Date().toISOString(),
      delivered: false,
      error: err instanceof Error ? err.message : 'delivery failed',
    };
  }
  auditFromRequest(
    req,
    extractClientIp(req, cfg.trustedProxies),
    {
      actor: user.username,
      action: 'webhook.test',
      outcome: lastTest.delivered ? 'success' : 'failure',
      detail: { status: lastTest.status },
    },
    cfg,
  );
  return jsonOk({ ok: lastTest.delivered, lastTest });
}
