/**
 * Plan II seam fixes (backend slice): invite expiryHours honored,
 * legacy request-access delegates to the stored inbox, metrics series
 * (policy sync/lag/last-success, upstream by service, auth/step-up,
 * audit failures, dependency readiness), and upstream instrumentation.
 */
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { audit, flushAuditLog } from '../audit';
import { loadConfig, resetConfigCacheForTests } from '../config';
import { upstreamJson } from '../http';
import { listAccessRequests } from '../inbox';
import { resolveInviteTtlHours } from '../invites';
import {
  recordAuthAttempt,
  recordPolicySync,
  recordStepUp,
  recordUpstreamAttempt,
  renderPrometheusMetrics,
  resetMetricsForTests,
  setDependencyUp,
} from '../metrics';
import { syncPolicyToHeadscale } from '../policy';

const mockState = vi.hoisted(() => ({
  user: null as null | {
    username: string;
    displayName: string;
    groups: string[];
    isAdmin: boolean;
    authMode: 'ldap' | 'standalone';
  },
  dirty: null as null | { since: string; reason: string },
}));

vi.mock('@/lib/session', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../session')>();
  return { ...actual, getSessionUser: async () => mockState.user };
});
vi.mock('@/lib/ldap', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../ldap')>();
  return {
    ...actual,
    LdapDirectoryClient: class {
      async getUserProfile() {
        return null;
      }
      async listGroups() {
        return [];
      }
      async authenticate() {
        return null;
      }
    },
  };
});
vi.mock('@/lib/users-admin', () => ({ listLdapUsers: async () => [] }));
vi.mock('@/lib/notifications', () => ({
  notify: async () => ({ delivered: false, skipped: true }),
}));
vi.mock('@/lib/policy', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../policy')>();
  return { ...actual, readPolicyDirty: async () => mockState.dirty };
});

async function setupEnv(extra: Record<string, string> = {}) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'decknexus-seams-'));
  process.env.DECKNEXUS_STATE_DIR = dir;
  process.env.DECKNEXUS_GROUP_RULES_PATH = path.join(dir, 'group-rules.json');
  process.env['DECKNEXUS_SESSION_' + 'SECRET'] = ['test', 'session', 'secret', 'at', 'least', '32', 'chars'].join('-');
  process.env.DECKNEXUS_ALLOW_SIGNUP = 'true';
  delete process.env.DECKNEXUS_HEADSCALE_API_KEY;
  delete process.env.DECKNEXUS_METRICS_TOKEN;
  delete process.env.DECKNEXUS_PROXY_SHARED_SECRET;
  delete process.env.DECKNEXUS_TRUSTED_PROXIES;
  for (const [k, v] of Object.entries(extra)) process.env[k] = v;
  resetConfigCacheForTests();
  return dir;
}

beforeEach(() => {
  resetMetricsForTests();
  mockState.user = null;
  mockState.dirty = null;
});

describe('invite expiryHours', () => {
  it('resolveInviteTtlHours defaults to cfg and clamps to [1, 720]', async () => {
    await setupEnv();
    const cfg = loadConfig();
    expect(cfg.inviteTtlHours).toBe(72);
    expect(resolveInviteTtlHours(undefined, cfg)).toBe(72);
    expect(resolveInviteTtlHours(Number.NaN, cfg)).toBe(72);
    expect(resolveInviteTtlHours(24, cfg)).toBe(24);
    expect(resolveInviteTtlHours(168.9, cfg)).toBe(168);
    expect(resolveInviteTtlHours(0, cfg)).toBe(1);
    expect(resolveInviteTtlHours(-5, cfg)).toBe(1);
    expect(resolveInviteTtlHours(100_000, cfg)).toBe(720);
  });

  it('POST /api/users/invite honors expiryHours in the issued token', async () => {
    await setupEnv();
    mockState.user = {
      username: 'admin',
      displayName: 'Admin',
      groups: ['decknexus-admins'],
      isAdmin: true,
      authMode: 'ldap',
    };
    const { POST } = await import('@/app/api/users/invite/route');
    const before = Date.now();
    const res = await POST(
      new Request('http://localhost/api/users/invite', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username: 'newhire', expiryHours: 24 }),
      }),
    );
    expect(res.status).toBe(201);
    const body = (await res.json()) as { expiryHours: number; expiresAt: string };
    expect(body.expiryHours).toBe(24);
    const ttlMs = Date.parse(body.expiresAt) - before;
    expect(ttlMs).toBeGreaterThan(23.9 * 3600_000);
    expect(ttlMs).toBeLessThan(24.1 * 3600_000);

    const clamped = await POST(
      new Request('http://localhost/api/users/invite', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ username: 'otherhire', expiryHours: 100_000 }),
      }),
    );
    expect(clamped.status).toBe(201);
    expect(((await clamped.json()) as { expiryHours: number }).expiryHours).toBe(720);
  });
});

describe('legacy request-access delegates to inbox', () => {
  it('stores the request and returns legacy shape plus stored id', async () => {
    await setupEnv();
    mockState.user = {
      username: 'alice',
      displayName: 'Alice',
      groups: [],
      isAdmin: false,
      authMode: 'ldap',
    };
    const { POST } = await import('@/app/api/nexus/request-access/route');
    const mk = () =>
      new Request('http://localhost/api/nexus/request-access', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ prefix: '10.9.0.0/24', nodeName: 'lab', reason: 'need it' }),
      });
    const res = await POST(mk());
    expect(res.status).toBe(202);
    const body = (await res.json()) as {
      ok: boolean;
      webhookDelivered: boolean;
      stored: boolean;
      duplicate: boolean;
      id: string;
      requestId: string;
    };
    expect(body.ok).toBe(true);
    expect(body.webhookDelivered).toBe(false);
    expect(body.stored).toBe(true);
    expect(body.duplicate).toBe(false);
    expect(body.id).toBeTruthy();
    expect(body.requestId).toBe(body.id);

    const stored = await listAccessRequests(loadConfig(), { username: 'alice', status: 'pending' });
    expect(stored).toHaveLength(1);
    expect(stored[0].id).toBe(body.id);
    expect(stored[0].prefix).toBe('10.9.0.0/24');

    const again = await POST(mk());
    const againBody = (await again.json()) as { duplicate: boolean; id: string };
    expect(againBody.duplicate).toBe(true);
    expect(againBody.id).toBe(body.id);
  });

  it('still requires auth', async () => {
    await setupEnv();
    const { POST } = await import('@/app/api/nexus/request-access/route');
    const res = await POST(
      new Request('http://localhost/api/nexus/request-access', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ prefix: '10.9.0.0/24' }),
      }),
    );
    expect(res.status).toBe(401);
  });
});

describe('metrics series', () => {
  it('seeds known counters at zero and renders HELP/TYPE once', () => {
    const body = renderPrometheusMetrics();
    expect(body).toContain('decknexus_policy_sync_total{outcome="success"} 0');
    expect(body).toContain('decknexus_policy_sync_total{outcome="failure"} 0');
    expect(body).toContain('decknexus_audit_append_failures_total 0');
    expect(body).toContain('decknexus_auth_attempts_total{mode="ldap",outcome="failure"} 0');
    expect(body).toContain('decknexus_step_up_total{outcome="denied"} 0');
    expect(body.match(/# TYPE decknexus_auth_attempts_total counter/g)).toHaveLength(1);
    // Absent until first success / probe, by design.
    expect(body).not.toContain('decknexus_policy_last_sync_success_timestamp_seconds');
    expect(body).not.toContain('decknexus_dependency_up');
  });

  it('records auth, step-up, policy sync + last success, dependency readiness', () => {
    recordAuthAttempt('failure', 'ldap');
    recordAuthAttempt('locked', 'standalone');
    recordStepUp('denied');
    recordPolicySync('failure');
    recordPolicySync('success', 1_700_000_000_000);
    setDependencyUp('headscale', 'ok');
    setDependencyUp('ldap', 'degraded');
    setDependencyUp('eluvix', 'disabled');
    const body = renderPrometheusMetrics();
    expect(body).toContain('decknexus_auth_attempts_total{mode="ldap",outcome="failure"} 1');
    expect(body).toContain('decknexus_auth_attempts_total{mode="standalone",outcome="locked"} 1');
    expect(body).toContain('decknexus_step_up_total{outcome="denied"} 1');
    expect(body).toContain('decknexus_policy_sync_total{outcome="failure"} 1');
    expect(body).toContain('decknexus_policy_sync_total{outcome="success"} 1');
    expect(body).toContain('decknexus_policy_last_sync_success_timestamp_seconds 1700000000');
    expect(body).toContain('decknexus_dependency_up{dependency="headscale"} 1');
    expect(body).toContain('decknexus_dependency_up{dependency="ldap"} 0');
    expect(body).not.toContain('dependency="eluvix"');
  });

  it('upstream attempts: lowercase service, errors, latency, health gauge rules', () => {
    recordUpstreamAttempt({ service: 'Headscale', method: 'GET', latencyMs: 12 });
    recordUpstreamAttempt({ service: 'WatchTalk', method: 'GET', latencyMs: 30, errorStatus: '404' });
    recordUpstreamAttempt({ service: 'Eluvix', method: 'POST', latencyMs: 9000, errorStatus: 'timeout' });
    recordUpstreamAttempt({
      service: 'ldap',
      method: 'user_bind',
      latencyMs: 5,
      errorStatus: 'error',
      countsAsError: false,
    });
    const body = renderPrometheusMetrics();
    expect(body).toContain('decknexus_upstream_requests_total{method="GET",outcome="success",service="headscale"} 1');
    expect(body).toContain('decknexus_upstream_errors_total{service="watchtalk",status="404"} 1');
    expect(body).toContain('decknexus_upstream_errors_total{service="eluvix",status="timeout"} 1');
    expect(body).toContain('decknexus_upstream_request_seconds_count{method="POST",service="eluvix"} 1');
    // 4xx from a reachable service does not mark it down; timeout does;
    // expected LDAP credential failure is neither error nor down.
    expect(body).toContain('decknexus_dependency_up{dependency="headscale"} 1');
    expect(body).not.toContain('dependency="watchtalk"');
    expect(body).toContain('decknexus_dependency_up{dependency="eluvix"} 0');
    expect(body).not.toContain('decknexus_upstream_errors_total{service="ldap"');
    expect(body).not.toContain('dependency="ldap"');
  });

  it('upstreamJson instruments success, HTTP error, and network error per attempt', async () => {
    const okFetch = (async () => new Response(JSON.stringify({ ok: true }), { status: 200 })) as typeof fetch;
    await upstreamJson({
      service: 'Headscale',
      baseUrl: 'https://hs.example.com',
      path: '/api/v1/user',
      fetchImpl: okFetch,
    });
    const errFetch = (async () => new Response(JSON.stringify({ message: 'boom' }), { status: 500 })) as typeof fetch;
    await expect(
      upstreamJson({
        service: 'WatchTalk',
        baseUrl: 'https://wt.example.com',
        path: '/health',
        retries: 0,
        fetchImpl: errFetch,
      }),
    ).rejects.toThrow(/WatchTalk API error/);
    const netFetch = (async () => {
      throw new TypeError('fetch failed');
    }) as typeof fetch;
    await expect(
      upstreamJson({
        service: 'Eluvix',
        baseUrl: 'https://el.example.com',
        path: '/v1/models',
        retries: 0,
        fetchImpl: netFetch,
      }),
    ).rejects.toThrow(/network error/);
    const body = renderPrometheusMetrics();
    expect(body).toContain('service="headscale"');
    expect(body).toContain('decknexus_upstream_errors_total{service="watchtalk",status="500"} 1');
    expect(body).toContain('decknexus_upstream_errors_total{service="eluvix",status="network"} 1');
    expect(body).toContain('decknexus_upstream_request_seconds_count{method="GET",service="eluvix"} 1');
    expect(body).toContain('decknexus_dependency_up{dependency="watchtalk"} 0');
  });

  it('policy sync: disabled counts neither, failure counts, unchanged stamps last success', async () => {
    await setupEnv();
    const cfg = loadConfig();
    const disabled = await syncPolicyToHeadscale([], [], cfg);
    expect(disabled.policySync).toBe('disabled');
    expect(renderPrometheusMetrics()).toContain('decknexus_policy_sync_total{outcome="success"} 0');

    const failingCfg = loadConfig({ ...process.env, DECKNEXUS_HEADSCALE_API_KEY: 'hs-test' });
    const failingHs = {
      getPolicy: async () => {
        throw new Error('headscale down');
      },
      setPolicy: async () => undefined,
    };
    await expect(syncPolicyToHeadscale([], [], failingCfg, { hsClient: failingHs as never })).rejects.toThrow(
      /Policy sync/,
    );
    expect(renderPrometheusMetrics()).toContain('decknexus_policy_sync_total{outcome="failure"} 1');

    const unchangedHs = {
      getPolicy: async () => JSON.stringify(disabled.compiled),
      setPolicy: async () => undefined,
    };
    const unchanged = await syncPolicyToHeadscale([], [], failingCfg, { hsClient: unchangedHs as never });
    expect(unchanged.policySync).toBe('unchanged');
    const body = renderPrometheusMetrics();
    expect(body).toContain('decknexus_policy_sync_total{outcome="success"} 1');
    expect(body).toMatch(/decknexus_policy_last_sync_success_timestamp_seconds \d+/);
  });

  it('audit append failure increments the counter', async () => {
    const dir = await setupEnv();
    const cfg = { ...loadConfig(), auditLogPath: dir };
    audit({ actor: 'alice', action: 'test.event' }, cfg);
    await flushAuditLog();
    expect(renderPrometheusMetrics()).toContain('decknexus_audit_append_failures_total 1');
    expect(renderPrometheusMetrics()).toContain(
      'decknexus_audit_events_total{action="test.event",outcome="success"} 1',
    );
  });

  it('GET /api/metrics renders dirty + reconcile lag for an admin', async () => {
    await setupEnv();
    mockState.user = {
      username: 'admin',
      displayName: 'Admin',
      groups: ['decknexus-admins'],
      isAdmin: true,
      authMode: 'ldap',
    };
    mockState.dirty = { since: new Date(Date.now() - 120_000).toISOString(), reason: 'push failed' };
    const { GET } = await import('@/app/api/metrics/route');
    const res = await GET(new Request('http://localhost/api/metrics'));
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain('decknexus_policy_dirty 1');
    const lag = Number(body.match(/decknexus_policy_reconcile_lag_seconds (\d+)/)?.[1]);
    expect(lag).toBeGreaterThanOrEqual(119);
    expect(lag).toBeLessThanOrEqual(125);
    expect(body).toContain('decknexus_auth_attempts_total');
    expect(body).toContain('decknexus_step_up_total');
  });
});
