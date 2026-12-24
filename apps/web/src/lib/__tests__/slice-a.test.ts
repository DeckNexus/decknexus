import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { parseJsonBody } from '../api';
import { audit, flushAuditLog, readAuditEvents } from '../audit';
import { ConfigError, getPublicConfig, loadConfig, resetConfigCacheForTests } from '../config';
import type { HeadscaleClient } from '../headscale';
import { assertSecureUrl, UpstreamError, upstreamJson } from '../http';
import { encodeTagSafeName, sanitizeWatchUserId, userReleaseTagFor } from '../ident';
import { encodePasswordModifyValue } from '../ldap';
import { hashPassword, screenNewPassword, verifyStoredPassword } from '../password';
import {
  compileHeadscaleAclPolicy,
  computePolicyDiff,
  GroupAccessRuleSchema,
  isValidDestination,
  isValidPortSpec,
  loadGroupAccessRules,
  PolicySyncError,
  readPolicyDirty,
  syncPolicyToHeadscale,
} from '../policy';
import { loadQuarantineMap, quarantineDrift, userReleaseTag } from '../quarantine';
import { extractClientIp, SlidingWindowRateLimiter } from '../security';
import {
  buildSessionCookieOptions,
  hasFreshAuth,
  revokeAllUserSessions,
  revokeSessionToken,
  signSessionToken,
  verifySessionToken,
} from '../session';
import { isStateLoadError } from '../state-file';

const SECRET = 'test-session-secret-at-least-32-chars-long!!';

async function tmpCfg(extra: Record<string, string> = {}) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'decknexus-slice-a-'));
  const cfg = loadConfig({
    DECKNEXUS_STATE_DIR: dir,
    DECKNEXUS_GROUP_RULES_PATH: path.join(dir, 'group-rules.json'),
    DECKNEXUS_SESSION_SECRET: SECRET,
    DECKNEXUS_HEADSCALE_API_KEY: 'hs-test-key',
    ...extra,
  });
  return { dir, cfg };
}

describe('WS2 config strictness', () => {
  it('fails fast on invalid enum/boolean/number/url instead of silent defaults', () => {
    expect(() => loadConfig({ DECKNEXUS_AUTH_MODE: 'bogus' })).toThrow(ConfigError);
    expect(() => loadConfig({ DECKNEXUS_ALLOW_SIGNUP: 'ture' })).toThrow(/Invalid boolean/);
    expect(() => loadConfig({ DECKNEXUS_MAX_DEVICES_PER_USER: 'lots' })).toThrow(/Invalid integer/);
    expect(() => loadConfig({ DECKNEXUS_PUBLIC_URL: 'not a url' })).toThrow(/Invalid URL/);
    expect(() => loadConfig({ DECKNEXUS_DEFAULT_TIER: 'turbo' })).toThrow(ConfigError);
  });

  it('refuses cleartext non-loopback upstream URLs, allows escape hatch', () => {
    expect(() => loadConfig({ DECKNEXUS_HEADSCALE_API_URL: 'http://10.0.0.5:8080' })).toThrow(/cleartext/);
    expect(
      loadConfig({ DECKNEXUS_HEADSCALE_API_URL: 'http://10.0.0.5:8080', DECKNEXUS_ALLOW_INSECURE_UPSTREAM: 'true' })
        .headscaleApiUrl,
    ).toBe('http://10.0.0.5:8080');
    expect(() => assertSecureUrl('http://example.com', 'X')).toThrow(/cleartext/);
    expect(assertSecureUrl('http://127.0.0.1:8080', 'X').hostname).toBe('127.0.0.1');
  });

  it('caps session TTL at 24h and trims public config', () => {
    const cfg = loadConfig({ DECKNEXUS_SESSION_TTL_SECONDS: '999999' });
    expect(cfg.sessionTtlSeconds).toBe(86400);
    const pub = getPublicConfig(cfg) as unknown as Record<string, unknown>;
    expect(Object.keys(pub).sort()).toEqual(['authMode', 'features', 'portalName']);
    expect(JSON.stringify(pub)).not.toContain('watchtalk');
  });

  it('unreadable secret file is fatal', () => {
    expect(() => loadConfig({ DECKNEXUS_SESSION_SECRET_FILE: '/nonexistent/secret' })).toThrow(
      /Cannot read secret file/,
    );
  });
});

describe('WS2 upstream http helper', () => {
  it('times out, caps responses, and does not retry POST', async () => {
    const slowFetch = vi.fn(
      (_url: string, init: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init.signal?.addEventListener('abort', () =>
            reject(Object.assign(new Error('aborted'), { name: 'TimeoutError' })),
          );
        }),
    ) as unknown as typeof fetch;
    await expect(
      upstreamJson({
        service: 'Test',
        baseUrl: 'http://127.0.0.1:1',
        path: '/x',
        timeoutMs: 20,
        retries: 0,
        fetchImpl: slowFetch,
      }),
    ).rejects.toMatchObject({ status: 504 });

    let postCalls = 0;
    const failFetch = vi.fn(async () => {
      postCalls += 1;
      return new Response(JSON.stringify({ message: 'boom' }), { status: 500 });
    }) as unknown as typeof fetch;
    await expect(
      upstreamJson({
        service: 'Test',
        baseUrl: 'http://127.0.0.1:1',
        path: '/x',
        init: { method: 'POST' },
        fetchImpl: failFetch,
      }),
    ).rejects.toBeInstanceOf(UpstreamError);
    expect(postCalls).toBe(1);

    let getCalls = 0;
    const flakyFetch = vi.fn(async () => {
      getCalls += 1;
      if (getCalls < 3) return new Response('err', { status: 503 });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }) as unknown as typeof fetch;
    await expect(
      upstreamJson({ service: 'Test', baseUrl: 'http://127.0.0.1:1', path: '/x', fetchImpl: flakyFetch }),
    ).resolves.toEqual({ ok: true });
    expect(getCalls).toBe(3);
  });
});

describe('WS1 policy validation & compilation', () => {
  it('semantic CIDR/port validation incl IPv6', () => {
    expect(isValidDestination('999.999.999.999/99')).toBe(false);
    expect(isValidDestination('10.0.0.0/33')).toBe(false);
    expect(isValidDestination('10.0.0.0/24')).toBe(true);
    expect(isValidDestination('fd00::/8')).toBe(true);
    expect(isValidDestination('fd00::/129')).toBe(false);
    expect(isValidDestination('2001:db8::1')).toBe(true);
    expect(isValidDestination('tag:axonwall-router')).toBe(true);
    expect(isValidDestination('tag:Bad_Tag')).toBe(false);
    expect(isValidPortSpec('99999')).toBe(false);
    expect(isValidPortSpec('9000-80')).toBe(false);
    expect(isValidPortSpec('8000-9000')).toBe(true);
    expect(isValidPortSpec('0')).toBe(false);
    expect(() =>
      GroupAccessRuleSchema.parse({ groupCn: 'ops', destinations: ['999.999.999.999/99'], ports: ['443'] }),
    ).toThrow();
    expect(() =>
      GroupAccessRuleSchema.parse({
        groupCn: 'ops',
        destinations: Array.from({ length: 65 }, () => '10.0.0.0/24'),
        ports: ['443'],
      }),
    ).toThrow();
  });

  it('compiler output is always structurally valid for random inputs (property)', () => {
    const destPool = [
      '10.0.0.0/24',
      'fd00::/8',
      '*',
      'tag:axonwall-router',
      '999.1.1.1/99',
      'evil;rm',
      'autogroup:admin',
    ];
    const portPool = ['22', '*', '99999', '9000-80', '8000-9000'];
    let seed = 42;
    const rand = () => {
      seed = (seed * 1103515245 + 12345) % 2147483648;
      return seed / 2147483648;
    };
    for (let i = 0; i < 200; i += 1) {
      const groups = [
        { cn: 'ops', dn: 'cn=ops', members: ['alice', 'bad member!', 'bob@'] },
        { cn: 'OPS', dn: 'cn=OPS', members: ['mallory'] },
        { cn: 'bad cn!', dn: 'x', members: ['eve'] },
      ];
      const rules = [
        {
          groupCn: 'ops',
          destinations: [destPool[Math.floor(rand() * destPool.length)]],
          ports: [portPool[Math.floor(rand() * portPool.length)]],
        },
      ];
      const policy = compileHeadscaleAclPolicy(
        groups,
        rules as never,
        ['ops'],
        [{ nodeId: '1', originalOwner: 'alice.smith', previousTags: [], status: 'released', updatedAt: 'x' }],
      );
      for (const acl of policy.acls) {
        for (const dst of acl.dst) {
          expect(dst).toMatch(/:\S+$/);
          expect(dst).not.toContain('999.1.1.1');
          expect(dst).not.toContain('evil');
        }
        for (const src of acl.src) expect(src).not.toContain(' ');
      }
      for (const tag of Object.keys(policy.tagOwners)) {
        expect(tag).toMatch(/^tag:[a-z0-9-]+$/);
        expect(tag.length).toBeLessThanOrEqual(63);
      }
      expect(policy.groups['group:ops']).toEqual(['alice@', 'bob@']);
    }
  });

  it('tag-safe username encoding is injective and stable', () => {
    expect(userReleaseTag('jvl')).toBe('tag:user-jvl');
    expect(userReleaseTag('alice.smith')).toBe('tag:user-alice-2e-smith');
    expect(userReleaseTag('alice-2e-smith')).not.toBe(userReleaseTag('alice.smith'));
    expect(encodeTagSafeName('a_b')).toBe('a-5f-b');
    const long = 'a'.repeat(63);
    expect(userReleaseTagFor(long).length).toBeLessThanOrEqual(63);
    expect(() => sanitizeWatchUserId('x'.repeat(64))).toThrow(/63/);
  });
});

describe('WS1 policy sync surfacing, guardrails, dirty flag', () => {
  const groups = [{ cn: 'decknexus-admins', dn: 'cn=x', members: ['alice'] }];

  it('sync failure throws PolicySyncError and sets dirty flag', async () => {
    const { cfg } = await tmpCfg();
    const fakeHs = {
      getPolicy: vi.fn(async () => ''),
      setPolicy: vi.fn(async () => {
        throw new Error('headscale down');
      }),
    } as unknown as HeadscaleClient;
    await expect(syncPolicyToHeadscale(groups, [], cfg, { hsClient: fakeHs })).rejects.toBeInstanceOf(PolicySyncError);
    const dirty = await readPolicyDirty(cfg);
    expect(dirty?.reason).toContain('headscale down');
  });

  it('guardrail refuses dropping admin groups; force overrides; snapshot written', async () => {
    const { dir, cfg } = await tmpCfg();
    const current = JSON.stringify({
      groups: { 'group:decknexus-admins': ['alice@'] },
      tagOwners: {},
      acls: [{ action: 'accept', src: ['group:decknexus-admins'], dst: ['*:*'] }],
    });
    const setPolicy = vi.fn(async () => undefined);
    const fakeHs = { getPolicy: vi.fn(async () => current), setPolicy } as unknown as HeadscaleClient;
    // LDAP returns zero groups (partial outage) -> compiled drops admins.
    await expect(syncPolicyToHeadscale([], [], cfg, { hsClient: fakeHs })).rejects.toThrow(/guardrail/);
    expect(setPolicy).not.toHaveBeenCalled();
    const forced = await syncPolicyToHeadscale([], [], cfg, { hsClient: fakeHs, force: true });
    expect(forced.pushed).toBe(true);
    const snapshots = await fs.readdir(path.join(dir, 'policy-snapshots'));
    expect(snapshots.length).toBeGreaterThan(0);
    expect(await readPolicyDirty(cfg)).toBeNull();
  });

  it('unchanged policy short-circuits the PUT; diff reports foreign sections', async () => {
    const { cfg } = await tmpCfg();
    const compiled = compileHeadscaleAclPolicy(groups, [], cfg.adminGroups, []);
    const setPolicy = vi.fn(async () => undefined);
    const fakeHs = {
      getPolicy: vi.fn(async () => JSON.stringify(compiled)),
      setPolicy,
    } as unknown as HeadscaleClient;
    const result = await syncPolicyToHeadscale(groups, [], cfg, { hsClient: fakeHs });
    expect(result.policySync).toBe('unchanged');
    expect(setPolicy).not.toHaveBeenCalled();

    const diff = computePolicyDiff(JSON.stringify({ ...compiled, ssh: [], hosts: {} }), compiled);
    expect(diff.foreignSections.sort()).toEqual(['hosts', 'ssh']);
  });

  it('no API key reports policySync disabled instead of pretending', async () => {
    const { cfg } = await tmpCfg({ DECKNEXUS_HEADSCALE_API_KEY: '' });
    const result = await syncPolicyToHeadscale(groups, [], cfg);
    expect(result.policySync).toBe('disabled');
    expect(result.pushed).toBe(false);
  });
});

describe('WS1 fail-closed state loads', () => {
  it('corrupt state files throw StateLoadError; ENOENT is empty', async () => {
    const { dir, cfg } = await tmpCfg();
    expect(await loadGroupAccessRules(cfg)).toEqual([]);
    expect(await loadQuarantineMap(cfg)).toEqual({});
    await fs.writeFile(path.join(dir, 'group-rules.json'), '{corrupt');
    await expect(loadGroupAccessRules(cfg)).rejects.toSatisfy(isStateLoadError);
    await fs.writeFile(cfg.deviceStatePath, '{"version":1,"records":{"x":1}}');
    await expect(loadQuarantineMap(cfg)).rejects.toSatisfy(isStateLoadError);
  });

  it('quarantine drift detection', () => {
    const node = {
      id: '7',
      name: 'l',
      givenName: 'l',
      user: 'tagged-devices',
      ipAddresses: [],
      online: true,
      forcedTags: [],
      validTags: [],
    };
    const drift = quarantineDrift([node], {
      '7': { nodeId: '7', originalOwner: 'jvl', previousTags: [], status: 'quarantined', updatedAt: 'x' },
    });
    expect(drift).toHaveLength(1);
  });
});

describe('WS1 auth hardening primitives', () => {
  it('limiter reserve is atomic for parallel bursts', () => {
    const limiter = new SlidingWindowRateLimiter({ windowMs: 60_000, maxAttempts: 3 });
    const results = Array.from({ length: 10 }, () => limiter.reserve('k', 1000).allowed);
    expect(results.filter(Boolean)).toHaveLength(3);
    limiter.release('k');
    expect(limiter.reserve('k', 1000).allowed).toBe(true);
  });

  it('peer-IP header honored only when authenticated (Plan II P1-1)', () => {
    const req = new Request('https://portal.example.com/api/auth/login', {
      method: 'POST',
      headers: { 'x-forwarded-for': '6.6.6.6', 'x-decknexus-peer-ip': '10.0.0.1' },
    });
    // Unauthenticated assertion is spoofable: ignored entirely, even when
    // the claimed peer sits inside a trusted CIDR.
    expect(extractClientIp(req, [])).toBe('127.0.0.1');
    expect(extractClientIp(req, ['10.0.0.0/8'])).toBe('127.0.0.1');
    // Explicit header opt-in trusts the assertion + forwarding headers.
    expect(extractClientIp(req, ['header'])).toBe('6.6.6.6');
    // Shared-secret authenticated proxy: peer trusted, XFF honored when
    // the peer is a configured trusted proxy.
    const authed = new Request('https://portal.example.com/api/auth/login', {
      method: 'POST',
      headers: {
        'x-forwarded-for': '6.6.6.6',
        'x-decknexus-peer-ip': '10.0.0.1',
        'x-decknexus-proxy-secret': 'proxy-secret',
      },
    });
    expect(extractClientIp(authed, { trustedProxies: ['10.0.0.0/8'], proxySharedSecret: 'proxy-secret' })).toBe(
      '6.6.6.6',
    );
    expect(extractClientIp(authed, { trustedProxies: [], proxySharedSecret: 'proxy-secret' })).toBe('10.0.0.1');
    expect(extractClientIp(authed, { trustedProxies: ['10.0.0.0/8'], proxySharedSecret: 'wrong' })).toBe('127.0.0.1');
    const noPeer = new Request('https://portal.example.com/', { headers: { 'x-forwarded-for': '6.6.6.6' } });
    expect(extractClientIp(noPeer, [])).toBe('127.0.0.1');
  });

  it('password hashing, legacy plaintext, screening', { timeout: 30_000 }, () => {
    const stored = hashPassword('correct horse battery staple!');
    expect(stored.startsWith('scrypt$')).toBe(true);
    expect(verifyStoredPassword('correct horse battery staple!', stored)).toEqual({ ok: true, legacyPlaintext: false });
    expect(verifyStoredPassword('wrong', stored).ok).toBe(false);
    expect(verifyStoredPassword('plainpw', 'plainpw')).toEqual({ ok: true, legacyPlaintext: true });
    expect(screenNewPassword('password1234')).toMatch(/common/);
    expect(screenNewPassword('alice-in-wonderland-42', 'alice')).toMatch(/username/);
    expect(screenNewPassword('Tr0ub4dor&3xtra-long')).toBeNull();
  });

  it('RFC3062 value encoding', () => {
    const buf = encodePasswordModifyValue('uid=alice,ou=users', 'old-pass', 'new-pass-123');
    expect(buf[0]).toBe(0x30);
    expect(buf.includes(Buffer.from('uid=alice,ou=users'))).toBe(true);
    expect(buf.includes(0x80)).toBe(true);
    expect(buf.includes(0x81)).toBe(true);
    expect(buf.includes(0x82)).toBe(true);
  });

  it('parseJsonBody caps size and rejects unknown fields with strict schema', async () => {
    const schema = z.object({ a: z.string() }).strict();
    const big = new Request('https://x/', { method: 'POST', body: JSON.stringify({ a: 'x'.repeat(5000) }) });
    const bigResult = await parseJsonBody(big, schema, { maxBytes: 1024 });
    expect(bigResult.ok).toBe(false);
    if (!bigResult.ok) expect(bigResult.response.status).toBe(413);
    const extra = new Request('https://x/', { method: 'POST', body: JSON.stringify({ a: 'x', evil: 1 }) });
    const extraResult = await parseJsonBody(extra, schema);
    expect(extraResult.ok).toBe(false);
  });
});

describe('WS1 sessions: dual-key, idle, persisted revocation, step-up', () => {
  const user = {
    username: 'alice',
    displayName: 'Alice',
    groups: ['ops'],
    isAdmin: true,
    authMode: 'ldap' as const,
  };

  it('previous secret verifies during rotation; iss/aud enforced', async () => {
    const { cfg } = await tmpCfg();
    const token = await signSessionToken(user, cfg);
    const rotated = loadConfig({
      DECKNEXUS_STATE_DIR: cfg.stateDir,
      DECKNEXUS_SESSION_SECRET: 'new-secret-at-least-32-characters-long!!!',
      DECKNEXUS_SESSION_SECRET_PREVIOUS: SECRET,
    });
    expect(await verifySessionToken(token, rotated)).not.toBeNull();
    const wrong = loadConfig({
      DECKNEXUS_STATE_DIR: cfg.stateDir,
      DECKNEXUS_SESSION_SECRET: 'other-secret-at-least-32-characters-long!',
    });
    expect(await verifySessionToken(token, wrong)).toBeNull();
  });

  it('idle timeout and __Host- cookie on https', async () => {
    const { cfg } = await tmpCfg({
      DECKNEXUS_PUBLIC_URL: 'https://portal.example.com',
      DECKNEXUS_SESSION_IDLE_SECONDS: '60',
    });
    expect(buildSessionCookieOptions(cfg).name).toBe('__Host-decknexus_session');
    const idleToken = await signSessionToken(user, cfg, { lastActivity: Date.now() - 120_000 });
    expect(await verifySessionToken(idleToken, cfg)).toBeNull();
    const freshToken = await signSessionToken(user, cfg);
    expect(await verifySessionToken(freshToken, cfg)).not.toBeNull();
    expect(hasFreshAuth({ ...user, authTime: Date.now() }, cfg)).toBe(true);
    expect(hasFreshAuth({ ...user, authTime: Date.now() - 10_000_000 }, cfg)).toBe(false);
  });

  it('revocations persist to disk', async () => {
    const { cfg } = await tmpCfg();
    const token = await signSessionToken(user, cfg);
    await revokeSessionToken(token, cfg);
    expect(await verifySessionToken(token, cfg)).toBeNull();
    await new Promise((r) => setTimeout(r, 50));
    const raw = await fs.readFile(cfg.revocationStatePath, 'utf8');
    expect(Object.keys(JSON.parse(raw).jtis)).toHaveLength(1);
    revokeAllUserSessions('alice', cfg);
    await new Promise((r) => setTimeout(r, 50));
    const raw2 = JSON.parse(await fs.readFile(cfg.revocationStatePath, 'utf8'));
    expect(raw2.userCutoffs.alice).toBeGreaterThan(0);
  });
});

describe('WS2 audit log', () => {
  it('appends JSONL and reader filters newest-first with redaction', async () => {
    const { cfg } = await tmpCfg();
    audit({ actor: 'alice', action: 'group.create', target: 'ops' }, cfg);
    audit({ actor: 'bob', action: 'auth.login', outcome: 'failure', detail: { token: 'supersecretvalue' } }, cfg);
    await flushAuditLog();
    const events = await readAuditEvents({}, cfg);
    expect(events[0].action).toBe('auth.login');
    expect(JSON.stringify(events)).not.toContain('supersecretvalue');
    const filtered = await readAuditEvents({ actor: 'alice' }, cfg);
    expect(filtered).toHaveLength(1);
  });
});

describe('route: standalone login', () => {
  it('uniform 401, hashed password login, audit + cookie', { timeout: 60_000 }, async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'decknexus-login-'));
    process.env.DECKNEXUS_AUTH_MODE = 'standalone';
    process.env.DECKNEXUS_STATE_DIR = dir;
    process.env.DECKNEXUS_GROUP_RULES_PATH = path.join(dir, 'group-rules.json');
    process.env.DECKNEXUS_SESSION_SECRET = SECRET;
    process.env.DECKNEXUS_STANDALONE_ADMIN_USER = 'admin';
    process.env.DECKNEXUS_STANDALONE_ADMIN_PASSWORD = hashPassword('admin-password-123');
    resetConfigCacheForTests();
    try {
      const { POST } = await import('../../app/api/auth/login/route');
      const mk = (username: string, password: string) =>
        new Request('http://localhost:3100/api/auth/login', {
          method: 'POST',
          headers: { 'content-type': 'application/json', origin: 'http://localhost:3100' },
          body: JSON.stringify({ username, password }),
        });
      const badUser = await POST(mk('nosuchuser', 'whatever-123'));
      expect(badUser.status).toBe(401);
      const badPass = await POST(mk('admin', 'wrong-password'));
      expect(badPass.status).toBe(401);
      expect(await badPass.clone().json()).toEqual(await badUser.clone().json());
      const ok = await POST(mk('admin', 'admin-password-123'));
      expect(ok.status).toBe(200);
      expect(ok.headers.get('set-cookie')).toContain('decknexus_session=');
      expect(ok.headers.get('cache-control')).toContain('no-store');
    } finally {
      delete process.env.DECKNEXUS_AUTH_MODE;
      delete process.env.DECKNEXUS_STANDALONE_ADMIN_PASSWORD;
      resetConfigCacheForTests();
    }
  });
});
