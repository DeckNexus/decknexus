import crypto from 'node:crypto';
import { loadConfig } from '@/lib/config';
import { renderPrometheusMetrics } from '@/lib/metrics';
import { readPolicyDirty } from '@/lib/policy';
import { verifiedPeerIp } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

export const dynamic = 'force-dynamic';

function bearerMatches(req: Request, expected: string): boolean {
  if (!expected) return false;
  const presented = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '').trim();
  if (!presented) return false;
  const a = Buffer.from(presented);
  const b = Buffer.from(expected);
  if (a.length !== b.length) {
    crypto.timingSafeEqual(a, a);
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

/**
 * Prometheus metrics. Admin session, metrics bearer token
 * (DECKNEXUS_METRICS_TOKEN), or an *authenticated* loopback peer only —
 * metrics reveal operational detail and must not be public. The raw
 * x-decknexus-peer-ip header is client-spoofable and never grants access
 * by itself (Plan II P1-1): loopback counts only when the proxy
 * assertion is authenticated via the shared secret / `header` opt-in
 * (verifiedPeerIp).
 */
export async function GET(req: Request) {
  const cfg = loadConfig();
  const peer = verifiedPeerIp(req, cfg);
  const isLoopback = peer === '127.0.0.1' || peer === '::1';
  if (!isLoopback && !bearerMatches(req, cfg.metricsToken)) {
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
