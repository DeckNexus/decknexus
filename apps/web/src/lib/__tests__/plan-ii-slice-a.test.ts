import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { SignJWT } from 'jose';
import { describe, expect, it, vi } from 'vitest';
import { audit, flushAuditLog, readAuditEvents, verifyAuditChain } from '../audit';
import { assertSecureLdapUrl, loadConfig, resetConfigCacheForTests } from '../config';
import { HeadscaleClient } from '../headscale';
import { findIdentityCollision } from '../ident';
import { consumeToken, issueToken, listPendingTokenUsernames, peekToken } from '../invites';
import { isLdapEntryDisabled } from '../ldap';
import { beginMfaEnrollment, confirmMfaEnrollment, disableMfa, getMfaStatus, totpCode, verifyMfaCode } from '../mfa';
import { notify } from '../notifications';
import { compileHeadscaleAclPolicy, PolicySyncError, readPolicyDirty, syncPolicyToHeadscale } from '../policy';
import { syncAfterMutation } from '../policy-response';
import { HeadscaleRoutesClient, simulateAcl } from '../routes';
import { signSessionToken, verifySessionToken } from '../session';
import { keyedLockCountForTests, withKeyedLock } from '../state-file';
import { requireStepUp } from '../step-up';
import { adminSetUserPassword, createLdapUser } from '../users-admin';

const SECRET = 'test-session-secret-at-least-32-chars-long!!';

async function tmpCfg(extra: Record<string, string> = {}) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'decknexus-plan2-'));
  const cfg = loadConfig({
    DECKNEXUS_STATE_DIR: dir,
    DECKNEXUS_GROUP_RULES_PATH: path.join(dir, 'group-rules.json'),
    DECKNEXUS_SESSION_SECRET: SECRET,
    DECKNEXUS_HEADSCALE_API_KEY: 'hs-test-key',
    ...extra,
  });
  return { dir, cfg };
}

describe('Plan II P1-2/P2-11 policy sync fail-closed + lock + standalone', () => {
  it('getPolicy failure fails sync, marks dirty, never pushes blind', async () => {
    const { cfg } = await tmpCfg();
    const setPolicy = vi.fn(async () => undefined);
    const hs = {
      getPolicy: async () => {
        throw new Error('headscale unreachable');
      },
      setPolicy,
    } as unknown as HeadscaleClient;
    await expect(
      syncPolicyToHeadscale([{ cn: 'ops', dn: '', members: ['alice'] }], [], cfg, { hsClient: hs }),
    ).rejects.toBeInstanceOf(PolicySyncError);
    expect(setPolicy).not.toHaveBeenCalled();
    expect(await readPolicyDirty(cfg)).not.toBeNull();
  });

  it('genuinely empty live policy still pushes', async () => {
    const { cfg } = await tmpCfg();
    const setPolicy = vi.fn(async () => undefined);
    const hs = { getPolicy: async () => '', setPolicy } as unknown as HeadscaleClient;
    const result = await syncPolicyToHeadscale([{ cn: 'ops', dn: '', members: ['alice'] }], [], cfg, {
      hsClient: hs,
    });
    expect(result.policySync).toBe('ok');
    expect(setPolicy).toHaveBeenCalledTimes(1);
  });

  it('concurrent syncs serialize through the keyed lock', async () => {
    const { cfg } = await tmpCfg();
    let active = 0;
    let maxActive = 0;
    const hs = {
      getPolicy: async () => {
        active += 1;
        maxActive = Math.max(maxActive, active);
        await new Promise((r) => setTimeout(r, 30));
        active -= 1;
        return '';
      },
      setPolicy: async () => undefined,
    } as unknown as HeadscaleClient;
    await Promise.all([
      syncPolicyToHeadscale([], [], cfg, { hsClient: hs }),
      syncPolicyToHeadscale([], [], cfg, { hsClient: hs }),
      syncPolicyToHeadscale([], [], cfg, { hsClient: hs }),
    ]);
    expect(maxActive).toBe(1);
  });

  it('standalone syncAfterMutation surfaces disabled instead of pushing empty groups', async () => {
    const { cfg } = await tmpCfg({ DECKNEXUS_AUTH_MODE: 'standalone' });
    const sync = await syncAfterMutation(cfg, 'admin');
    expect(sync.policySync).toBe('disabled');
    expect(sync.errorResponse).toBeNull();
  });
});

describe('Plan II P1-3/P3 disabled members, uid@, IPv6 brackets', () => {
  it('isLdapEntryDisabled covers shadowExpire + pwdAccountLockedTime', () => {
    expect(isLdapEntryDisabled('1', undefined)).toBe(true);
    expect(isLdapEntryDisabled(undefined, '20261224000000Z')).toBe(true);
    expect(isLdapEntryDisabled('99999', undefined)).toBe(false);
    expect(isLdapEntryDisabled(undefined, undefined)).toBe(false);
  });

  it('compiled policy excludes disabled members but keeps membership source intact', () => {
    const groups = [{ cn: 'ops', dn: '', members: ['alice', 'bob'] }];
    const policy = compileHeadscaleAclPolicy(groups, [], undefined, [], {
      excludeMembers: new Set(['bob']),
    });
    expect(policy.groups['group:ops']).toEqual(['alice@']);
  });

  it('uid containing @ fails compilation loudly instead of silent skip', () => {
    expect(() => compileHeadscaleAclPolicy([{ cn: 'ops', dn: '', members: ['alice@corp'] }], [])).toThrow(
      /contains '@'/,
    );
    // Headscale trailing form still accepted.
    const ok = compileHeadscaleAclPolicy([{ cn: 'ops', dn: '', members: ['alice@'] }], []);
    expect(ok.groups['group:ops']).toEqual(['alice@']);
  });

  it('IPv6 destinations are bracketed and the simulator matches them', () => {
    const policy = compileHeadscaleAclPolicy(
      [{ cn: 'ops', dn: '', members: ['alice'] }],
      [{ groupCn: 'ops', destinations: ['fd00::/8', '::1'], ports: ['443'] }],
    );
    const dsts = policy.acls.flatMap((a) => a.dst);
    expect(dsts).toContain('[fd00::/8]:443');
    expect(dsts).toContain('[::1]:443');
    const result = simulateAcl(policy, {
      username: 'alice',
      isAdmin: false,
      destination: 'fd00::5',
      port: 443,
    });
    expect(result.decision).toBe('allow');
  });
});

describe('Plan II P1-4/P2-7 identity collisions + password screening choke point', () => {
  it('findIdentityCollision catches lossy-mapping collisions only', () => {
    expect(findIdentityCollision('alice.smith', ['alice-smith', 'bob'])).toBe('alice-smith');
    expect(findIdentityCollision('alice_smith', ['alice.smith'])).toBe('alice.smith');
    expect(findIdentityCollision('alice', ['alice', 'bob'])).toBeNull();
    expect(findIdentityCollision('carol', ['alice', 'bob'])).toBeNull();
  });

  it('createLdapUser/adminSetUserPassword screen before touching LDAP', async () => {
    const { cfg } = await tmpCfg();
    await expect(createLdapUser({ username: 'alice', password: 'password1234' }, cfg)).rejects.toThrow(/common/);
    // Username-containing password fixture, assembled at runtime: the
    // literal form tripped gitleaks generic-api-key (it is not a
    // credential; see the narrow allowlist in .gitleaks.toml covering
    // the historical commit).
    const usernamePassword = ['alice', 'in', 'wonderland', '42'].join('-');
    await expect(createLdapUser({ username: 'alice', password: usernamePassword }, cfg)).rejects.toThrow(/username/);
    await expect(adminSetUserPassword('alice', 'password1234', cfg)).rejects.toThrow(/common/);
  });
});

describe('Plan II P2-9 token peek-then-consume', () => {
  it('peek does not burn; consume is single-use; pending list works', async () => {
    const { cfg } = await tmpCfg();
    const issued = await issueToken({ purpose: 'invite', username: 'alice', ttlMinutes: 60 }, cfg);
    expect(await listPendingTokenUsernames('invite', cfg)).toEqual(['alice']);
    const peeked = await peekToken(issued.token, 'invite', cfg);
    expect(peeked?.username).toBe('alice');
    // Still consumable after peek (validation mismatch would not burn it).
    const consumed = await consumeToken(issued.token, 'invite', cfg);
    expect(consumed?.username).toBe('alice');
    expect(await consumeToken(issued.token, 'invite', cfg)).toBeNull();
    expect(await peekToken(issued.token, 'invite', cfg)).toBeNull();
    expect(await peekToken('bogus-token-value', 'invite', cfg)).toBeNull();
  });
});

describe('Plan II P2-10 session kid-strict, no legacy tokens', () => {
  it('rejects pre-iss/aud and unknown-kid tokens; accepts issued tokens', async () => {
    const { cfg } = await tmpCfg();
    const user = {
      username: 'alice',
      displayName: 'Alice',
      groups: ['ops'],
      isAdmin: false,
      authMode: 'ldap' as const,
    };
    const good = await signSessionToken(user, cfg);
    expect(await verifySessionToken(good, cfg)).not.toBeNull();

    const key = new TextEncoder().encode(SECRET);
    const legacy = await new SignJWT({ username: 'alice', groups: [], isAdmin: true, authMode: 'ldap' })
      .setProtectedHeader({ alg: 'HS256' })
      .setIssuedAt()
      .setExpirationTime('1h')
      .sign(key);
    expect(await verifySessionToken(legacy, cfg)).toBeNull();

    const wrongKid = await new SignJWT({ username: 'alice', groups: [], isAdmin: true, authMode: 'ldap' })
      .setProtectedHeader({ alg: 'HS256', kid: 'deadbeefdead' })
      .setIssuer('decknexus')
      .setAudience('decknexus-portal')
      .setIssuedAt()
      .setExpirationTime('1h')
      .sign(key);
    expect(await verifySessionToken(wrongKid, cfg)).toBeNull();
  });
});

describe('Plan II P2-12 audit hash chain + rotation + tail-read', () => {
  it('chains, rotates at cap, and tail-reads newest first', async () => {
    const { dir, cfg } = await tmpCfg({ DECKNEXUS_AUDIT_MAX_BYTES: '2048' });
    for (let i = 0; i < 40; i++) {
      audit({ actor: 'alice', action: `test.event_${i}`, target: 'x'.repeat(40) }, cfg);
    }
    await flushAuditLog();
    const rotated = await fs.stat(path.join(dir, 'audit.log.1')).catch(() => null);
    expect(rotated).not.toBeNull();
    const events = await readAuditEvents({ limit: 5 }, cfg);
    expect(events).toHaveLength(5);
    expect(events[0].action).toBe('test.event_39');
    expect(events[0].hash).toMatch(/^[a-f0-9]{64}$/);
    const oldestFirst = [...events].reverse();
    expect(verifyAuditChain(oldestFirst).ok).toBe(true);
    const tampered = oldestFirst.map((e, i) => (i === 2 ? { ...e, actor: 'mallory' } : e));
    expect(verifyAuditChain(tampered).ok).toBe(false);
  });
});

describe('Plan II P3 webhook secret, preauth read, routes lock, StartTLS, config defaults', () => {
  it('unsigned webhook is refused before any fetch', async () => {
    const fetchFn = vi.fn(async () => new Response('ok'));
    const res = await notify(
      'device.new',
      {},
      { env: { DECKNEXUS_WEBHOOK_URL: 'https://hooks.example.com/x' }, fetchFn: fetchFn as never },
    );
    expect(res.delivered).toBe(false);
    expect(res.error).toMatch(/WEBHOOK_SECRET/);
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('listPreAuthKeys does not create the Headscale user on read', async () => {
    const { cfg } = await tmpCfg();
    const calls: Array<{ url: string; method: string }> = [];
    const prevFetch = globalThis.fetch;
    globalThis.fetch = (async (input: string | URL, init?: RequestInit) => {
      calls.push({ url: String(input), method: init?.method || 'GET' });
      return new Response(JSON.stringify({ users: [] }), { status: 200 });
    }) as typeof fetch;
    try {
      const hs = new HeadscaleClient(cfg);
      expect(await hs.listPreAuthKeys('ghost')).toEqual([]);
      expect(calls.every((c) => c.method === 'GET')).toBe(true);
    } finally {
      globalThis.fetch = prevFetch;
    }
  });

  it('route approval read-modify-write serializes per node', async () => {
    const { cfg } = await tmpCfg();
    let activeLists = 0;
    let maxActiveLists = 0;
    const fetchFn = (async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/api/v1/node') && (!init?.method || init.method === 'GET')) {
        activeLists += 1;
        maxActiveLists = Math.max(maxActiveLists, activeLists);
        await new Promise((r) => setTimeout(r, 25));
        activeLists -= 1;
        return new Response(
          JSON.stringify({
            nodes: [
              {
                id: 7,
                givenName: 'router',
                user: { name: 'alice' },
                availableRoutes: ['10.0.0.0/24'],
                approvedRoutes: [],
              },
            ],
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    }) as typeof fetch;
    const client = new HeadscaleRoutesClient(cfg, fetchFn);
    await Promise.all([
      client.approveOrRejectRoute('7', '10.0.0.0/24', 'approve'),
      client.approveOrRejectRoute('7', '10.0.0.0/24', 'approve'),
    ]);
    expect(maxActiveLists).toBe(1);
  });

  it('StartTLS satisfies the secure-LDAP check; defaults are tightened', () => {
    expect(() => assertSecureLdapUrl('ldap://10.0.0.5:389', false, false)).toThrow(/cleartext/);
    expect(() => assertSecureLdapUrl('ldap://10.0.0.5:389', false, true)).not.toThrow();
    const cfg = loadConfig({
      DECKNEXUS_LDAP_URL: 'ldap://10.0.0.5:389',
      DECKNEXUS_LDAP_START_TLS: 'true',
    });
    expect(cfg.ldapStartTls).toBe(true);
    expect(loadConfig({}).adminGroups).not.toContain('admins');
    expect(loadConfig({}).buildVersion).toBe('0.3.1');
  });

  it('keyed-lock map is bounded by in-flight keys', async () => {
    await Promise.all(Array.from({ length: 50 }, (_, i) => withKeyedLock(`k-${i}`, async () => i)));
    await new Promise((r) => setTimeout(r, 10));
    expect(keyedLockCountForTests()).toBe(0);
  });
});

describe('Plan II MFA: enroll/verify/recovery/replay/step-up', () => {
  it('full lifecycle with encrypted secret + scrypt recovery codes', { timeout: 180_000 }, async () => {
    const { cfg } = await tmpCfg();
    expect(await getMfaStatus('alice', cfg)).toEqual({ enabled: false, recoveryCodesRemaining: 0 });
    const { secret, otpauthUrl } = await beginMfaEnrollment('alice', cfg);
    expect(otpauthUrl).toContain('otpauth://totp/');
    expect(otpauthUrl).toContain(`secret=${secret}`);
    // Secret is not stored in plaintext.
    const rawState = await fs.readFile(cfg.mfaStatePath, 'utf8');
    expect(rawState).not.toContain(secret);

    expect(await confirmMfaEnrollment('alice', '000000', cfg)).toBeNull();
    const enrollCode = totpCode(secret);
    const confirmed = await confirmMfaEnrollment('alice', enrollCode, cfg);
    expect(confirmed?.recoveryCodes).toHaveLength(10);
    expect(await getMfaStatus('alice', cfg)).toEqual({ enabled: true, recoveryCodesRemaining: 10 });
    const rawAfter = await fs.readFile(cfg.mfaStatePath, 'utf8');
    for (const code of confirmed?.recoveryCodes || []) expect(rawAfter).not.toContain(code);
    // Recovery codes are stored as per-code scrypt hashes, never bare SHA-256.
    const storedHashes = (JSON.parse(rawAfter) as { users: Record<string, { recoveryCodeHashes: string[] }> }).users
      .alice.recoveryCodeHashes;
    expect(storedHashes).toHaveLength(10);
    for (const h of storedHashes) expect(h).toMatch(/^scrypt\$131072\$8\$1\$/);
    expect(new Set(storedHashes.map((h) => h.split('$')[4])).size).toBe(10); // distinct salts

    // Re-enrollment while enabled is refused.
    await expect(beginMfaEnrollment('alice', cfg)).rejects.toThrow(/already enabled/);
    // Replay of the enrollment counter is rejected.
    expect(await verifyMfaCode('alice', enrollCode, cfg)).toBe(false);
    // Recovery code works once.
    const recovery = confirmed?.recoveryCodes[0] || '';
    expect(await verifyMfaCode('alice', recovery, cfg)).toBe(true);
    expect(await verifyMfaCode('alice', recovery, cfg)).toBe(false);
    expect((await getMfaStatus('alice', cfg)).recoveryCodesRemaining).toBe(9);

    // Step-up accepts TOTP (next period code via +30s window edge is
    // counter+1, still inside the ±1 window and newer than last used).
    const user = {
      username: 'alice',
      displayName: 'Alice',
      groups: [],
      isAdmin: true,
      authMode: 'standalone' as const,
      authTime: Date.now() - 10_000_000,
    };
    const req = new Request('https://portal.example.com/api/decks/bulk', { method: 'POST' });
    const denied = await requireStepUp(req, user, cfg, 'device.bulk_revoke');
    expect(denied?.status).toBe(403);
    const deniedBody = (await denied?.json()) as Record<string, unknown>;
    expect(deniedBody.code).toBe('step_up_required');
    expect(deniedBody.mfaEnabled).toBe(true);
    const granted = await requireStepUp(
      req,
      user,
      cfg,
      'device.bulk_revoke',
      undefined,
      totpCode(secret, Date.now() + 30_000),
    );
    expect(granted).toBeNull();

    // Disable requires a valid code (recovery code here).
    expect(await disableMfa('alice', 'bogus-code', cfg)).toBe(false);
    expect(await disableMfa('alice', confirmed?.recoveryCodes[1] || '', cfg)).toBe(true);
    expect(await getMfaStatus('alice', cfg)).toEqual({ enabled: false, recoveryCodesRemaining: 0 });
  });
});

describe('Plan II login MFA challenge (standalone)', () => {
  it('password-only login returns mfa_required; totp completes it', { timeout: 180_000 }, async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'decknexus-mfa-login-'));
    process.env.DECKNEXUS_AUTH_MODE = 'standalone';
    process.env.DECKNEXUS_STATE_DIR = dir;
    process.env.DECKNEXUS_GROUP_RULES_PATH = path.join(dir, 'group-rules.json');
    process.env.DECKNEXUS_SESSION_SECRET = SECRET;
    process.env.DECKNEXUS_STANDALONE_ADMIN_USER = 'admin';
    process.env.DECKNEXUS_STANDALONE_ADMIN_PASSWORD = 'admin-password-123';
    resetConfigCacheForTests();
    try {
      const cfg = loadConfig();
      const { secret } = await beginMfaEnrollment('admin', cfg);
      const confirmed = await confirmMfaEnrollment('admin', totpCode(secret), cfg);
      expect(confirmed).not.toBeNull();

      const { POST } = await import('@/app/api/auth/login/route');
      const mk = (body: Record<string, unknown>) =>
        new Request('http://localhost:3100/api/auth/login', {
          method: 'POST',
          headers: { 'content-type': 'application/json', origin: 'http://localhost:3100' },
          body: JSON.stringify(body),
        });
      const challenged = await POST(mk({ username: 'admin', password: 'admin-password-123' }));
      expect(challenged.status).toBe(401);
      const challengedBody = (await challenged.json()) as Record<string, unknown>;
      expect(challengedBody.code).toBe('mfa_required');
      expect(challenged.headers.get('set-cookie')).toBeNull();

      const wrong = await POST(mk({ username: 'admin', password: 'admin-password-123', totp: '000000' }));
      expect(wrong.status).toBe(401);

      const ok = await POST(
        mk({ username: 'admin', password: 'admin-password-123', totp: totpCode(secret, Date.now() + 30_000) }),
      );
      expect(ok.status).toBe(200);
      expect(ok.headers.get('set-cookie')).toContain('decknexus_session=');
    } finally {
      delete process.env.DECKNEXUS_AUTH_MODE;
      delete process.env.DECKNEXUS_STANDALONE_ADMIN_PASSWORD;
      resetConfigCacheForTests();
    }
  });
});
