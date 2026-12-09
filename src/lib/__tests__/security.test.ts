import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { assertSecureLdapUrl, loadConfig } from '../config';
import type { HeadscaleClient } from '../headscale';
import { LdapDirectoryClient, validateSshPublicKey } from '../ldap';
import { compileHeadscaleAclPolicy } from '../policy';
import {
  assertUserCanEnrollDevice,
  isNodeQuarantined,
  upsertQuarantineRecord,
  userReleaseTag,
} from '../quarantine';
import { SlidingWindowRateLimiter, verifyCsrfOrigin } from '../security';
import {
  buildSessionCookieOptions,
  revokeAllUserSessions,
  revokeSessionToken,
  signSessionToken,
  verifySessionToken,
} from '../session';

describe('DeckNexus CSRF & Content-Type origin verification', () => {
  it('blocks missing Origin, sibling subdomains, Sec-Fetch-Site=same-site, and non-JSON body POSTs', () => {
    const cfg = { publicUrl: 'https://portal.axonwall.com' };

    expect(
      verifyCsrfOrigin(new Request('https://portal.axonwall.com/api/decks/register', { method: 'POST' }), cfg)
    ).toEqual({ ok: false, status: 403, error: 'Missing Origin header' });

    expect(
      verifyCsrfOrigin(
        new Request('https://portal.axonwall.com/api/decks/register', {
          method: 'POST',
          headers: { origin: 'https://evil.axonwall.com', 'content-type': 'application/json' },
          body: '{"key":"mkey:' + 'a'.repeat(64) + '"}',
        }),
        cfg
      )
    ).toEqual({ ok: false, status: 403, error: 'Origin mismatch' });

    expect(
      verifyCsrfOrigin(
        new Request('https://portal.axonwall.com/api/decks/register', {
          method: 'POST',
          headers: {
            origin: 'https://portal.axonwall.com',
            'sec-fetch-site': 'same-site',
            'content-type': 'application/json',
          },
          body: '{}',
        }),
        cfg
      )
    ).toEqual({ ok: false, status: 403, error: 'Cross-origin request blocked' });

    expect(
      verifyCsrfOrigin(
        new Request('https://portal.axonwall.com/api/decks/register', {
          method: 'POST',
          headers: {
            origin: 'https://portal.axonwall.com',
            'sec-fetch-site': 'same-origin',
            'content-type': 'text/plain',
          },
          body: '{"key":"mkey:' + 'a'.repeat(64) + '"}',
        }),
        cfg
      )
    ).toEqual({ ok: false, status: 415, error: 'Content-Type must be application/json' });
  });

  it('allows same-origin JSON requests, empty-body POSTs, and GET requests', () => {
    const cfg = { publicUrl: 'https://portal.axonwall.com' };

    expect(
      verifyCsrfOrigin(new Request('https://evil.axonwall.com/api/health', { method: 'GET' }), cfg)
    ).toEqual({ ok: true });

    expect(
      verifyCsrfOrigin(
        new Request('https://portal.axonwall.com/api/auth/logout', {
          method: 'POST',
          headers: { origin: 'https://portal.axonwall.com', 'sec-fetch-site': 'same-origin' },
        }),
        cfg
      )
    ).toEqual({ ok: true });

    expect(
      verifyCsrfOrigin(
        new Request('https://portal.axonwall.com/api/decks/register', {
          method: 'POST',
          headers: {
            origin: 'https://portal.axonwall.com',
            'sec-fetch-site': 'same-origin',
            'content-type': 'application/json; charset=utf-8',
          },
          body: '{"key":"x"}',
        }),
        cfg
      )
    ).toEqual({ ok: true });
  });
});

describe('Sliding-window authentication rate limiter', () => {
  it('blocks after maxAttempts within window and resets on success', () => {
    const limiter = new SlidingWindowRateLimiter({ windowMs: 60_000, maxAttempts: 3 });
    expect(limiter.check('1.2.3.4:alice', 1000).allowed).toBe(true);
    limiter.recordFailure('1.2.3.4:alice', 1000);
    limiter.recordFailure('1.2.3.4:alice', 2000);
    limiter.recordFailure('1.2.3.4:alice', 3000);
    const blocked = limiter.check('1.2.3.4:alice', 4000);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSeconds).toBeGreaterThan(0);

    limiter.reset('1.2.3.4:alice');
    expect(limiter.check('1.2.3.4:alice', 4500).allowed).toBe(true);
  });
});

describe('SSH key, LDAP transport, and reserved group hardening', () => {
  it('defaults allowSshKeyManagement to false and includes axonwall-admin in adminGroups', () => {
    const cfg = loadConfig({});
    expect(cfg.allowSshKeyManagement).toBe(false);
    expect(cfg.adminGroups).toContain('axonwall-admin');
    expect(cfg.headscalePolicyPath).toBe('/var/lib/decknexus/acl.hujson');
  });

  it('rejects ANSI/control characters in SSH key comments', () => {
    const validPayload = 'A'.repeat(68);
    expect(() =>
      validateSshPublicKey(`ssh-ed25519 ${validPayload} \x1b[31mred`)
    ).toThrow(/control characters/i);
  });

  it('enforces ldaps:// for non-loopback LDAP URLs while allowing localhost ldap://', () => {
    expect(() => assertSecureLdapUrl('ldap://127.0.0.1:389')).not.toThrow();
    expect(() => assertSecureLdapUrl('ldaps://10.80.0.202:636')).not.toThrow();
    expect(() => assertSecureLdapUrl('ldap://10.80.0.202:389')).toThrow(/ldaps:\/\//);
    expect(() => assertSecureLdapUrl('ldap://10.80.0.202:389', true)).not.toThrow();
  });

  it('rejects reserved group names during delegated group creation', async () => {
    const ldap = new LdapDirectoryClient(loadConfig({}));
    await expect(ldap.createGroup('axonwall-admin')).rejects.toThrow(/reserved/i);
    await expect(ldap.createGroup('sudo')).rejects.toThrow(/reserved/i);
    await expect(ldap.createGroup('team-admin')).rejects.toThrow(/reserved/i);
  });
});

describe('Session cookie & revocation hardening', () => {
  it('uses SameSite=Strict and enforces single-token and user-wide revocations', async () => {
    const cfg = loadConfig({
      DECKNEXUS_PUBLIC_URL: 'https://portal.axonwall.com',
      DECKNEXUS_SESSION_SECRET: 'test-session-secret-0123456789abcdef',
    });
    expect(buildSessionCookieOptions(cfg).sameSite).toBe('strict');

    const user = {
      username: 'jvl',
      displayName: 'JVL',
      groups: ['whc'],
      isAdmin: false,
      authMode: 'ldap' as const,
    };

    const t1 = await signSessionToken(user, cfg);
    expect(await verifySessionToken(t1, cfg)).not.toBeNull();

    await revokeSessionToken(t1, cfg);
    expect(await verifySessionToken(t1, cfg)).toBeNull();

    const t2 = await signSessionToken(user, cfg);
    expect(await verifySessionToken(t2, cfg)).not.toBeNull();

    revokeAllUserSessions('jvl');
    expect(await verifySessionToken(t2, cfg)).toBeNull();

    const t3 = await signSessionToken(user, cfg);
    expect(await verifySessionToken(t3, cfg)).not.toBeNull();
  });
});

describe('Quarantine persistence, Headscale v0.29 release tags, and enrollment quotas', () => {
  it('compiles release tags in tagOwners and group ACLs without polluting groups', () => {
    const policy = compileHeadscaleAclPolicy(
      [
        { cn: 'axonwall-admin', dn: 'cn=axonwall-admin', members: ['thoth3430'] },
        { cn: 'whc', dn: 'cn=whc', members: ['jvl'] },
      ],
      [{ groupCn: 'whc', destinations: ['10.80.0.0/24'], ports: ['443'] }],
      ['decknexus-admins', 'axonwall-admin'],
      [
        {
          nodeId: '42',
          originalOwner: 'jvl',
          previousTags: [],
          status: 'released',
          updatedAt: '2026-12-09T00:00:00Z',
        },
      ]
    );

    const releaseTag = userReleaseTag('jvl');
    expect(releaseTag).toBe('tag:user-jvl');
    expect(policy.groups['group:whc']).toEqual(['jvl@']);
    expect(policy.tagOwners[releaseTag]).toEqual(['group:axonwall-admin']);
    expect(policy.acls).toContainEqual({
      action: 'accept',
      src: ['group:whc', 'tag:user-jvl'],
      dst: ['10.80.0.0/24:443'],
    });
  });

  it('blocks enrollment while quarantined and counts unused Pre-Auth keys toward maxDevicesPerUser', async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'decknexus-sec-'));
    try {
      const cfg = loadConfig({
        DECKNEXUS_MAX_DEVICES_PER_USER: '2',
        DECKNEXUS_DEVICE_STATE_PATH: path.join(tmpDir, 'quarantine.json'),
      });
      await upsertQuarantineRecord(
        {
          nodeId: '7',
          originalOwner: 'jvl',
          previousTags: [],
          status: 'quarantined',
          updatedAt: '2026-12-09T00:00:00Z',
        },
        cfg
      );

      const quarantinedNode = {
        id: '7',
        name: 'laptop',
        givenName: 'laptop',
        user: 'tagged-devices',
        ipAddresses: ['100.64.0.9'],
        online: true,
        forcedTags: ['tag:quarantined'],
        validTags: [],
      };
      expect(isNodeQuarantined(quarantinedNode)).toBe(true);

      const fakeHs = {
        listNodes: vi.fn(async () => [quarantinedNode]),
        listPreAuthKeys: vi.fn(async () => []),
      } as unknown as HeadscaleClient;

      const user = {
        username: 'jvl',
        displayName: 'JVL',
        groups: ['whc'],
        isAdmin: false,
        authMode: 'ldap' as const,
      };

      const qCheck = await assertUserCanEnrollDevice(fakeHs, cfg, user, {
        includeUnusedPreAuthKeys: true,
      });
      expect(qCheck).toMatchObject({ ok: false, status: 403 });

      const cleanHs = {
        listNodes: vi.fn(async () => [
          { ...quarantinedNode, id: '8', user: 'jvl', forcedTags: [] },
        ]),
        listPreAuthKeys: vi.fn(async () => [
          {
            id: 'k1',
            user: 'jvl',
            key: 'hskey-1',
            reusable: false,
            ephemeral: false,
            used: false,
            expiration: new Date(Date.now() + 60_000).toISOString(),
            aclTags: [],
          },
        ]),
      } as unknown as HeadscaleClient;

      const quotaCheck = await assertUserCanEnrollDevice(cleanHs, cfg, user, {
        includeUnusedPreAuthKeys: true,
      });
      expect(quotaCheck).toMatchObject({ ok: false, status: 409 });
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
