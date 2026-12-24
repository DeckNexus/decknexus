import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { ConfigError, loadConfig } from '../config';
import { detectNewWatchDevices, runExpiryNotificationCheck } from '../notifications';
import { isLdapEntryDisabled } from '../users-admin';

// --- Mocks for route-handler tests (users action + sessions) ---
const mockState = vi.hoisted(() => ({
  user: { username: 'admin', displayName: 'Admin', groups: ['admins'], isAdmin: true, authMode: 'ldap' as const },
  disabledCalls: [] as Array<[string, boolean]>,
  revoked: [] as string[],
}));

vi.mock('@/lib/config', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../config')>();
  return {
    ...actual,
    loadConfig: (env?: Record<string, string | undefined>) =>
      env
        ? actual.loadConfig(env)
        : actual.loadConfig({
            DECKNEXUS_AUTH_MODE: 'ldap',
            DECKNEXUS_STATE_DIR: '/tmp/decknexus-integration-test',
            DECKNEXUS_WEBHOOK_URL: 'http://127.0.0.1:9/decknexus',
            DECKNEXUS_WEBHOOK_SECRET: 'test-webhook-secret',
          }),
  };
});
vi.mock('@/lib/session', () => ({
  getSessionUser: async () => mockState.user,
  revokeAllUserSessions: (username: string) => {
    mockState.revoked.push(username);
  },
  describeCurrentSession: async () => ({
    id: 'jti-1',
    username: 'admin',
    createdAt: '2026-12-11T00:00:00.000Z',
    current: true as const,
  }),
  buildSessionCookieOptions: () => ({
    name: 'decknexus_session',
    httpOnly: true,
    sameSite: 'strict' as const,
    secure: false,
    path: '/',
    maxAge: 3600,
  }),
  SESSION_COOKIE_NAME: 'decknexus_session',
  SESSION_COOKIE_NAME_HOST: '__Host-decknexus_session',
}));
vi.mock('@/lib/step-up', () => ({ requireStepUp: async () => null }));
vi.mock('@/lib/policy-response', () => ({
  syncAfterMutation: async () => ({ errorResponse: null, policySync: 'ok', warnings: [] }),
}));
vi.mock('@/lib/ldap', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../ldap')>();
  return {
    ...actual,
    LdapDirectoryClient: class {
      async getUserProfile(username: string) {
        return username === 'alice'
          ? {
              username: 'alice',
              dn: 'uid=alice,ou=users,dc=example',
              displayName: 'Alice',
              email: 'alice@example.com',
              groups: [],
            }
          : null;
      }
    },
  };
});
vi.mock('@/lib/users-admin', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../users-admin')>();
  return {
    ...actual,
    setLdapUserDisabled: async (username: string, disabled: boolean) => {
      mockState.disabledCalls.push([username, disabled]);
    },
  };
});
vi.mock('@/lib/invites', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../invites')>();
  return {
    ...actual,
    issueToken: async () => ({
      token: 'test-token',
      expiresAt: '2026-12-11T01:00:00.000Z',
      record: { purpose: 'password-reset' as const, username: 'alice', groups: [], createdAt: '', expiresAt: '' },
    }),
  };
});

describe('integration: config Slice C vars', () => {
  it('parses DNS/webhook/token/TTL vars and defaults buildVersion 0.3.1', () => {
    const cfg = loadConfig({
      DECKNEXUS_MAGICDNS_SUFFIX: '.Tailnet.Example.com.',
      DECKNEXUS_DNS_NAMESERVERS: '10.0.0.53, fd00::53',
      DECKNEXUS_DNS_SEARCH_DOMAINS: 'corp.example.com',
      DECKNEXUS_WEBHOOK_URL: 'https://hooks.example.com/x',
      DECKNEXUS_WEBHOOK_SECRET: 'test-webhook-secret',
      DECKNEXUS_INVITE_TTL_HOURS: '24',
      DECKNEXUS_PASSWORD_RESET_TTL_MINUTES: '30',
    });
    expect(cfg.magicDnsSuffix).toBe('tailnet.example.com');
    expect(cfg.dnsNameservers).toEqual(['10.0.0.53', 'fd00::53']);
    expect(cfg.webhookUrl).toBe('https://hooks.example.com/x');
    expect(cfg.inviteTtlHours).toBe(24);
    expect(cfg.passwordResetTtlMinutes).toBe(30);
    expect(cfg.tokenStatePath).toContain('auth-tokens.json');
    expect(loadConfig({}).buildVersion).toBe('0.3.1');
  });

  it('rejects cleartext webhook, bad TTL, bad nameserver, bad suffix', () => {
    expect(() => loadConfig({ DECKNEXUS_WEBHOOK_URL: 'http://hooks.example.com/x' })).toThrow(ConfigError);
    expect(
      loadConfig({ DECKNEXUS_WEBHOOK_URL: 'http://127.0.0.1:9999/x', DECKNEXUS_WEBHOOK_SECRET: 's' }).webhookUrl,
    ).toContain('127.0.0.1');
    // Webhook secret is mandatory with a URL (token-bearing payloads).
    expect(() => loadConfig({ DECKNEXUS_WEBHOOK_URL: 'https://hooks.example.com/x' })).toThrow(/WEBHOOK_SECRET/);
    expect(() => loadConfig({ DECKNEXUS_INVITE_TTL_HOURS: '0' })).toThrow(ConfigError);
    expect(() => loadConfig({ DECKNEXUS_PASSWORD_RESET_TTL_MINUTES: 'soon' })).toThrow(ConfigError);
    expect(() => loadConfig({ DECKNEXUS_DNS_NAMESERVERS: '999.1.1.1' })).toThrow(ConfigError);
    expect(() => loadConfig({ DECKNEXUS_MAGICDNS_SUFFIX: 'bad domain!' })).toThrow(ConfigError);
  });
});

describe('integration: expiry notification dedup', () => {
  it('notifies once per device+threshold+expiry across runs', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'decknexus-expiry-'));
    const cfg = loadConfig({ DECKNEXUS_STATE_DIR: dir });
    const expiry = new Date(Date.now() + 3 * 86_400_000).toISOString();
    const nodes = [{ id: '7', givenName: 'laptop', user: 'alice', expiry }];
    let calls = 0;
    const fetchFn = (async () => {
      calls += 1;
      return new Response('ok', { status: 200 });
    }) as typeof fetch;
    const opts = {
      env: { DECKNEXUS_WEBHOOK_URL: 'https://hooks.example.com/x', DECKNEXUS_WEBHOOK_SECRET: 's' },
      fetchFn,
    };
    const first = await runExpiryNotificationCheck(cfg, nodes, opts);
    expect(first.notified).toBe(1);
    const second = await runExpiryNotificationCheck(cfg, nodes, opts);
    expect(second.notified).toBe(0);
    expect(calls).toBe(1);
    // Skipped (no webhook) does not record dedup state.
    const dir2 = await fs.mkdtemp(path.join(os.tmpdir(), 'decknexus-expiry-'));
    const cfg2 = loadConfig({ DECKNEXUS_STATE_DIR: dir2 });
    const skipped = await runExpiryNotificationCheck(cfg2, nodes, { env: {} });
    expect(skipped.notified).toBe(0);
    const later = await runExpiryNotificationCheck(cfg2, nodes, opts);
    expect(later.notified).toBe(1);
  });
});

describe('integration: watch pairing detection', () => {
  it('baselines first observation, then reports new devices once', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'decknexus-watch-'));
    const cfg = loadConfig({ DECKNEXUS_STATE_DIR: dir });
    expect(await detectNewWatchDevices(cfg, 'alice', ['dev_a'], { env: {} })).toEqual([]);
    expect(await detectNewWatchDevices(cfg, 'alice', ['dev_a', 'dev_b'], { env: {} })).toEqual(['dev_b']);
    expect(await detectNewWatchDevices(cfg, 'alice', ['dev_a', 'dev_b'], { env: {} })).toEqual([]);
  });
});

describe('integration: LDAP disabled detection', () => {
  it('shadowExpire past / pwdAccountLockedTime set means disabled', () => {
    expect(isLdapEntryDisabled('1', undefined)).toBe(true);
    expect(isLdapEntryDisabled(undefined, '20261211000000Z')).toBe(true);
    expect(isLdapEntryDisabled('-1', undefined)).toBe(false);
    expect(isLdapEntryDisabled(String(Math.floor(Date.now() / 86_400_000) + 365), undefined)).toBe(false);
    expect(isLdapEntryDisabled(undefined, undefined)).toBe(false);
  });
});

describe('route: POST /api/users/[username]', () => {
  it('disable toggles LDAP + revokes sessions; reset issues link; self-disable refused', async () => {
    const { POST } = await import('@/app/api/users/[username]/route');
    const ctx = { params: Promise.resolve({ username: 'alice' }) };
    const disable = await POST(
      new Request('http://localhost/api/users/alice', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'disable' }),
      }),
      ctx,
    );
    expect(disable.status).toBe(200);
    expect(mockState.disabledCalls).toContainEqual(['alice', true]);
    expect(mockState.revoked).toContain('alice');
    const disableBody = (await disable.json()) as Record<string, unknown>;
    expect(disableBody.policySync).toBe('ok');
    expect(disableBody.nodesExpired).toBe(0);

    const reset = await POST(
      new Request('http://localhost/api/users/alice', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'reset-password' }),
      }),
      ctx,
    );
    expect(reset.status).toBe(200);
    const body = (await reset.json()) as Record<string, unknown>;
    expect(String(body.resetUrl)).toContain('/password-reset#token=');

    const self = await POST(
      new Request('http://localhost/api/users/admin', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'disable' }),
      }),
      { params: Promise.resolve({ username: 'admin' }) },
    );
    expect(self.status).toBe(400);
  });
});

describe('route: sessions', () => {
  it('GET lists current session; revoke-all revokes + clears cookie', async () => {
    const { GET } = await import('@/app/api/auth/sessions/route');
    const res = await GET();
    expect(res.status).toBe(200);
    const body = (await res.json()) as { sessions: Array<{ current: boolean }> };
    expect(body.sessions).toHaveLength(1);
    expect(body.sessions[0].current).toBe(true);

    const { POST } = await import('@/app/api/auth/sessions/revoke-all/route');
    const revoke = await POST(new Request('http://localhost/api/auth/sessions/revoke-all', { method: 'POST' }));
    expect(revoke.status).toBe(200);
    expect(mockState.revoked).toContain('admin');
    expect(revoke.headers.get('set-cookie') || '').toContain('decknexus_session=');
  });
});
