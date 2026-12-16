import { loadConfig } from '@/lib/config';
import { renderPrometheusMetrics } from '@/lib/metrics';
import { readPolicyDirty } from '@/lib/policy';
import { extractClientIp } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

export const dynamic = 'force-dynamic';

/**
 * Prometheus metrics. Admin session or loopback peer only — metrics reveal
 * operational detail and must not be public.
 */
export async function GET(req: Request) {
  const cfg = loadConfig();
  const peer = req.headers.get('x-decknexus-peer-ip')?.trim();
  const ip = extractClientIp(req, cfg.trustedProxies);
  // Only an explicit loopback peer counts; a missing peer header (direct
  // request) must not be treated as loopback.
  const isLoopback =
    peer === '127.0.0.1' || peer === '::1' || (cfg.trustedProxies.length > 0 && (ip === '127.0.0.1' || ip === '::1'));
  if (!isLoopback) {
    const user = await getSessionUser(cfg).catch(() => null);
    if (!user?.isAdmin) {
      return new Response('Forbidden', { status: 403, headers: { 'Cache-Control': 'no-store' } });
    }
  }
  const dirty = await readPolicyDirty(cfg);
  const body = renderPrometheusMetrics([
    { name: 'decknexus_policy_dirty', value: dirty ? 1 : 0 },
    {
      name: 'decknexus_build_info',
      value: 1,
      labels: { version: cfg.buildVersion, commit: cfg.buildCommit || 'unknown' },
    },
  ]);
  return new Response(body, {
    headers: { 'Content-Type': 'text/plain; version=0.0.4', 'Cache-Control': 'no-store' },
  });
}
