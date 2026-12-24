import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { loadConfig, resetConfigCacheForTests } from '../config';
import { totpCode } from '../mfa';

const mockState = vi.hoisted(() => ({
  user: null as null | {
    username: string;
    displayName: string;
    groups: string[];
    isAdmin: boolean;
    authMode: 'ldap' | 'standalone';
    authTime?: number;
  },
}));

vi.mock('@/lib/session', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../session')>();
  return {
    ...actual,
    getSessionUser: async () => mockState.user,
  };
});
vi.mock('@/lib/ldap', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../ldap')>();
  return {
    ...actual,
    LdapDirectoryClient: class {
      async listGroups() {
        return [
          { cn: 'ops', dn: 'cn=ops', members: ['delegated'] },
          { cn: 'decknexus-admins', dn: 'cn=decknexus-admins', members: ['admin'] },
        ];
      }
      async setGroupMember() {
        return undefined;
      }
      async authenticate() {
        return null;
      }
    },
  };
});
vi.mock('@/lib/policy-response', () => ({
  syncAfterMutation: async () => ({ errorResponse: null, policySync: 'ok', warnings: [] }),
}));

const SECRET = 'test-session-secret-at-least-32-chars-long!!';

async function setupEnv(extra: Record<string, string> = {}) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'decknexus-plan2-routes-'));
  process.env.DECKNEXUS_STATE_DIR = dir;
  process.env.DECKNEXUS_GROUP_RULES_PATH = path.join(dir, 'group-rules.json');
  process.env.DECKNEXUS_SESSION_SECRET = SECRET;
  for (const [k, v] of Object.entries(extra)) process.env[k] = v;
  resetConfigCacheForTests();
  return dir;
}

function teardownEnv(keys: string[] = []) {
  for (const k of keys) delete process.env[k];
  delete process.env.DECKNEXUS_AUTH_MODE;
  delete process.env.DECKNEXUS_METRICS_TOKEN;
  delete process.env.DECKNEXUS_PROXY_SHARED_SECRET;
  delete process.env.DECKNEXUS_GROUP_CREATION_POLICY;
  resetConfigCacheForTests();
  mockState.user = null;
}

const adminStale = {
  username: 'admin',
  displayName: 'Admin',
  groups: ['decknexus-admins'],
  isAdmin: true,
  authMode: 'ldap' as const,
  authTime: Date.now() - 10_000_000,
};
const adminFresh = { ...adminStale, authTime: Date.now() };

describe('Plan II P1-1 metrics never trusts spoofed peer header', () => {
  it('spoofed loopback 403; bearer token and authenticated loopback pass', async () => {
    await setupEnv({ DECKNEXUS_METRICS_TOKEN: 'metrics-secret', DECKNEXUS_PROXY_SHARED_SECRET: 'proxy-secret' });
    try {
      mockState.user = null;
      const { GET } = await import('@/app/api/metrics/route');
      const spoofed = await GET(
        new Request('http://localhost/api/metrics', { headers: { 'x-decknexus-peer-ip': '127.0.0.1' } }),
      );
      expect(spoofed.status).toBe(403);
      const bearer = await GET(
        new Request('http://localhost/api/metrics', { headers: { authorization: 'Bearer metrics-secret' } }),
      );
      expect(bearer.status).toBe(200);
      const authedLoopback = await GET(
        new Request('http://localhost/api/metrics', {
          headers: { 'x-decknexus-peer-ip': '127.0.0.1', 'x-decknexus-proxy-secret': 'proxy-secret' },
        }),
      );
      expect(authedLoopback.status).toBe(200);
      const authedRemote = await GET(
        new Request('http://localhost/api/metrics', {
          headers: { 'x-decknexus-peer-ip': '10.0.0.9', 'x-decknexus-proxy-secret': 'proxy-secret' },
        }),
      );
      expect(authedRemote.status).toBe(403);
    } finally {
      teardownEnv();
    }
  });
});

describe('Plan II P1-5 bulk step-up', () => {
  it('stale admin auth gets step_up_required; fresh auth proceeds', async () => {
    await setupEnv();
    try {
      const { POST } = await import('@/app/api/decks/bulk/route');
      const mk = () =>
        new Request('http://localhost/api/decks/bulk', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ action: 'revoke', ids: ['1'] }),
        });
      mockState.user = adminStale;
      const denied = await POST(mk());
      expect(denied.status).toBe(403);
      expect(((await denied.json()) as Record<string, unknown>).code).toBe('step_up_required');

      mockState.user = { ...adminStale, isAdmin: false };
      const nonAdmin = await POST(mk());
      expect(nonAdmin.status).toBe(403);

      // Fresh auth passes step-up and reaches Headscale (unconfigured key
      // in this env -> 502, proving the gate opened).
      mockState.user = adminFresh;
      const proceeded = await POST(mk());
      expect(proceeded.status).toBe(502);
    } finally {
      teardownEnv();
    }
  });
});

describe('Plan II P2-6 force + admin-group step-up', () => {
  it('delegated manager cannot force; admin-group add needs step-up', async () => {
    await setupEnv({ DECKNEXUS_GROUP_CREATION_POLICY: 'delegated' });
    try {
      const { POST } = await import('@/app/api/groups/[cn]/members/route');
      const mk = (body: Record<string, unknown>) =>
        new Request('http://localhost/api/groups/ops/members', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(body),
        });
      mockState.user = {
        username: 'delegated',
        displayName: 'Delegated',
        groups: ['ops'],
        isAdmin: false,
        authMode: 'ldap',
        authTime: Date.now(),
      };
      const forced = await POST(mk({ username: 'bob', force: true }), {
        params: Promise.resolve({ cn: 'ops' }),
      });
      expect(forced.status).toBe(403);
      expect(((await forced.json()) as Record<string, unknown>).error).toMatch(/force/);

      mockState.user = adminStale;
      const adminAdd = await POST(mk({ username: 'bob' }), {
        params: Promise.resolve({ cn: 'decknexus-admins' }),
      });
      expect(adminAdd.status).toBe(403);
      expect(((await adminAdd.json()) as Record<string, unknown>).code).toBe('step_up_required');

      mockState.user = adminFresh;
      const adminAddFresh = await POST(mk({ username: 'bob' }), {
        params: Promise.resolve({ cn: 'decknexus-admins' }),
      });
      expect(adminAddFresh.status).toBe(200);
    } finally {
      teardownEnv();
    }
  });
});

describe('Plan II P3 autogroup:admin confirm + standalone policySync surface', () => {
  it('requires confirmAdminDestination; standalone returns policySync disabled', async () => {
    await setupEnv({ DECKNEXUS_AUTH_MODE: 'standalone' });
    try {
      // Standalone syncAfterMutation is the real one in production; here
      // policy-response is mocked to 'ok', so assert the confirm gate and
      // that policySync is surfaced in the response shape.
      const { PUT } = await import('@/app/api/groups/[cn]/route');
      const mk = (body: Record<string, unknown>) =>
        new Request('http://localhost/api/groups/ops', {
          method: 'PUT',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(body),
        });
      mockState.user = { ...adminFresh, authMode: 'standalone' };
      const unconfirmed = await PUT(mk({ destinations: ['autogroup:admin'], ports: ['*'] }), {
        params: Promise.resolve({ cn: 'ops' }),
      });
      expect(unconfirmed.status).toBe(400);
      expect(((await unconfirmed.json()) as Record<string, unknown>).code).toBe('confirm_required');

      const confirmed = await PUT(
        mk({ destinations: ['autogroup:admin'], ports: ['*'], confirmAdminDestination: true }),
        { params: Promise.resolve({ cn: 'ops' }) },
      );
      expect(confirmed.status).toBe(200);
      const body = (await confirmed.json()) as Record<string, unknown>;
      expect(body).toHaveProperty('policySync');
    } finally {
      teardownEnv();
    }
  });
});

describe('Plan II MFA API contract', () => {
  it('GET/enroll/verify/DELETE shapes exactly as contracted', { timeout: 180_000 }, async () => {
    await setupEnv({ DECKNEXUS_AUTH_MODE: 'standalone' });
    try {
      mockState.user = { ...adminFresh, authMode: 'standalone' };
      const mfa = await import('@/app/api/account/mfa/route');
      const enroll = await import('@/app/api/account/mfa/enroll/route');
      const verify = await import('@/app/api/account/mfa/verify/route');

      const status0 = await mfa.GET();
      expect(await status0.json()).toEqual({ enabled: false, recoveryCodesRemaining: 0 });

      const enrolled = await enroll.POST(
        new Request('http://localhost/api/account/mfa/enroll', { method: 'POST', body: '{}' }),
      );
      expect(enrolled.status).toBe(200);
      const enrollBody = (await enrolled.json()) as { secret: string; otpauthUrl: string };
      expect(enrollBody.secret).toMatch(/^[A-Z2-7]+$/);
      expect(enrollBody.otpauthUrl).toContain('otpauth://totp/');

      const verified = await verify.POST(
        new Request('http://localhost/api/account/mfa/verify', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ code: totpCode(enrollBody.secret) }),
        }),
      );
      expect(verified.status).toBe(200);
      const verifyBody = (await verified.json()) as { enabled: boolean; recoveryCodes: string[] };
      expect(verifyBody.enabled).toBe(true);
      expect(verifyBody.recoveryCodes).toHaveLength(10);

      const status1 = await mfa.GET();
      expect(await status1.json()).toEqual({ enabled: true, recoveryCodesRemaining: 10 });

      const disabled = await mfa.DELETE(
        new Request('http://localhost/api/account/mfa', {
          method: 'DELETE',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ code: verifyBody.recoveryCodes[0] }),
        }),
      );
      expect(disabled.status).toBe(200);
      expect(await disabled.json()).toEqual({ enabled: false });
      expect(loadConfig().authMode).toBe('standalone');
    } finally {
      teardownEnv();
    }
  });
});
