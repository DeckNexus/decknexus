import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../config';
import { loadDnsConfig, magicDnsName } from '../dns';
import { consumeToken, hashToken, issueToken } from '../invites';
import { findExpiringDevices, notify } from '../notifications';
import { compileHeadscaleAclPolicy } from '../policy';
import {
  HeadscaleRoutesClient,
  computeApprovedRoutes,
  ipInCidr,
  parseNodeRoutes,
  simulateAcl,
  summarizeExitNodes,
} from '../routes';
import { readAuditEvents } from '../audit';
import { mergeAdminUsers } from '../users-admin';

describe('DNS config (§7.3)', () => {
  it('parses suffix, nameservers, split DNS, search domains; drops junk', () => {
    const cfg = loadDnsConfig({
      DECKNEXUS_MAGICDNS_SUFFIX: '.Tailnet.Example.com.',
      DECKNEXUS_DNS_NAMESERVERS: '10.0.0.53, 999.1.1.1, fd00::53',
      DECKNEXUS_DNS_SPLIT: 'corp.example.com=10.0.0.53,10.0.0.54;bad domain=1.2.3.4',
      DECKNEXUS_DNS_SEARCH_DOMAINS: 'corp.example.com, lab.example.com',
    });
    expect(cfg.magicDnsSuffix).toBe('tailnet.example.com');
    expect(cfg.nameservers).toEqual(['10.0.0.53', 'fd00::53']);
    expect(cfg.splitDns).toEqual([
      { domain: 'corp.example.com', nameservers: ['10.0.0.53', '10.0.0.54'] },
    ]);
    expect(cfg.searchDomains).toEqual(['corp.example.com', 'lab.example.com']);
    expect(magicDnsName('My Laptop!', cfg)).toBe('my-laptop.tailnet.example.com');
    expect(loadDnsConfig({}).configured).toBe(false);
    expect(magicDnsName('x', loadDnsConfig({}))).toBeNull();
  });
});

describe('notifications (§7.4)', () => {
  it('skips when no webhook configured; refuses cleartext remote http', async () => {
    expect(await notify('device.new', {}, { env: {} })).toEqual({ delivered: false, skipped: true });
    const bad = await notify(
      'device.new',
      {},
      { env: { DECKNEXUS_WEBHOOK_URL: 'http://hooks.example.com/x' }, fetchFn: vi.fn() as never }
    );
    expect(bad.delivered).toBe(false);
    expect(bad.error).toMatch(/cleartext/);
  });

  it('posts signed JSON and reports delivery', async () => {
    const fetchFn = vi.fn(async () => new Response('ok', { status: 200 }));
    const res = await notify(
      'access.requested',
      { username: 'alice', prefix: '10.0.0.0/24' },
      {
        env: {
          DECKNEXUS_WEBHOOK_URL: 'https://hooks.example.com/decknexus',
          DECKNEXUS_WEBHOOK_SECRET: 's3cret',
        },
        fetchFn: fetchFn as never,
      }
    );
    expect(res).toEqual({ delivered: true, status: 200 });
    const [, init] = fetchFn.mock.calls[0] as unknown as [string, RequestInit];
    const body = JSON.parse(String(init.body));
    expect(body.type).toBe('access.requested');
    expect(body.username).toBe('alice');
    expect((init.headers as Record<string, string>)['x-decknexus-signature']).toMatch(/^sha256=[a-f0-9]{64}$/);
  });

  it('finds 7d/1d expiry warnings, excludes expired', () => {
    const now = new Date('2026-12-11T00:00:00Z');
    const warnings = findExpiringDevices(
      [
        { id: '1', givenName: 'a', user: 'alice', expiry: '2026-12-17T00:00:00Z' },
        { id: '2', givenName: 'b', user: 'bob', expiry: '2026-12-11T12:00:00Z' },
        { id: '3', givenName: 'c', user: 'carol', expiry: '2026-12-01T00:00:00Z' },
        { id: '4', givenName: 'd', user: 'dan', expiry: '2027-06-01T00:00:00Z' },
        { id: '5', givenName: 'e', user: 'erin' },
      ],
      now
    );
    expect(warnings.map((w) => [w.nodeId, w.thresholdDays])).toEqual([
      ['2', 1],
      ['1', 7],
    ]);
  });
});

describe('routes (§7.1)', () => {
  const rawNodes = [
    {
      id: 1,
      givenName: 'router',
      user: { name: 'alice' },
      online: true,
      availableRoutes: ['10.0.0.0/24', '0.0.0.0/0', '::/0'],
      approvedRoutes: ['10.0.0.0/24'],
      subnetRoutes: ['10.0.0.0/24'],
    },
    {
      id: 2,
      givenName: 'laptop',
      user: { name: 'bob' },
      online: false,
      availableRoutes: [],
      approvedRoutes: [],
      subnetRoutes: [],
    },
  ];

  it('keeps exit prefixes and marks pending', () => {
    const entries = parseNodeRoutes(rawNodes);
    expect(entries).toHaveLength(3);
    expect(entries.filter((e) => e.pending).map((e) => e.prefix).sort()).toEqual([
      '0.0.0.0/0',
      '::/0',
    ]);
    const exits = summarizeExitNodes(entries);
    expect(exits).toHaveLength(1);
    expect(exits[0]).toMatchObject({ nodeId: '1', approved: false, online: true });
  });

  it('approve computes full replacement incl. exit pair; reject removes', () => {
    expect(computeApprovedRoutes(rawNodes[0], '0.0.0.0/0', 'approve')).toEqual([
      '0.0.0.0/0',
      '10.0.0.0/24',
      '::/0',
    ]);
    expect(computeApprovedRoutes(rawNodes[0], '10.0.0.0/24', 'reject')).toEqual([]);
  });

  it('client POSTs approve_routes with union and fails loudly', async () => {
    const cfg = loadConfig({
      DECKNEXUS_HEADSCALE_API_URL: 'http://127.0.0.1:8080',
      DECKNEXUS_HEADSCALE_API_KEY: 'test-key',
    });
    const calls: Array<[string, RequestInit]> = [];
    const fetchFn = vi.fn(async (url: string, init: RequestInit) => {
      calls.push([url, init]);
      if (init.method === 'POST') return new Response('{}', { status: 200 });
      return new Response(JSON.stringify({ nodes: rawNodes }), { status: 200 });
    });
    const client = new HeadscaleRoutesClient(cfg, fetchFn as never);
    const result = await client.approveOrRejectRoute('1', '0.0.0.0/0', 'approve');
    expect(result.approvedRoutes).toEqual(['0.0.0.0/0', '10.0.0.0/24', '::/0']);
    expect(calls[1][0]).toBe('http://127.0.0.1:8080/api/v1/node/1/approve_routes');
    expect(JSON.parse(String(calls[1][1].body))).toEqual({
      routes: ['0.0.0.0/0', '10.0.0.0/24', '::/0'],
    });

    await expect(client.approveOrRejectRoute('1', '192.168.0.0/24', 'approve')).rejects.toThrow(
      /does not advertise/
    );

    const failing = new HeadscaleRoutesClient(
      cfg,
      vi.fn(async () => new Response(JSON.stringify({ message: 'boom' }), { status: 500 })) as never
    );
    await expect(failing.setApprovedRoutes('1', [])).rejects.toThrow(/Headscale API error \(500\): boom/);
  });

  it('expirePreAuthKey posts id to preauthkey/expire', async () => {
    const cfg = loadConfig({ DECKNEXUS_HEADSCALE_API_KEY: 'k' });
    const fetchFn = vi.fn(async () => new Response('{}', { status: 200 }));
    const client = new HeadscaleRoutesClient(cfg, fetchFn as never);
    await client.expirePreAuthKey({ id: '42', key: 'hskey-abc', userId: '7' });
    const [url, init] = fetchFn.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toContain('/api/v1/preauthkey/expire');
    expect(JSON.parse(String(init.body))).toEqual({ id: '42', key: 'hskey-abc', user: { id: '7' } });
  });
});

describe('ACL simulator (§7.4)', () => {
  const policy = compileHeadscaleAclPolicy(
    [
      { cn: 'decknexus-admins', dn: '', members: ['root'] },
      { cn: 'ops', dn: '', members: ['alice'] },
    ],
    [{ groupCn: 'ops', destinations: ['10.11.5.0/24'], ports: ['22', '8000-9000'] }]
  );

  it('allows group member to granted CIDR/port, denies other port/user', () => {
    const allow = simulateAcl(policy, {
      username: 'alice',
      isAdmin: false,
      destination: '10.11.5.9',
      port: 22,
    });
    expect(allow.decision).toBe('allow');
    expect(allow.matchedSrc).toBe('group:ops');
    expect(
      simulateAcl(policy, { username: 'alice', isAdmin: false, destination: '10.11.5.9', port: 443 })
        .decision
    ).toBe('deny');
    expect(
      simulateAcl(policy, { username: 'alice', isAdmin: false, destination: '10.11.5.9', port: 8443 })
        .decision
    ).toBe('allow');
    expect(
      simulateAcl(policy, { username: 'mallory', isAdmin: false, destination: '10.11.5.9', port: 22 })
        .decision
    ).toBe('deny');
  });

  it('admin wildcard and autogroup:self', () => {
    expect(
      simulateAcl(policy, { username: 'root', isAdmin: true, destination: '8.8.8.8', port: 53 })
        .decision
    ).toBe('allow');
    expect(
      simulateAcl(policy, {
        username: 'alice',
        isAdmin: false,
        destination: 'node:9',
        destinationOwner: 'alice',
        port: 22,
      }).decision
    ).toBe('allow');
  });

  it('ipInCidr v4/v6', () => {
    expect(ipInCidr('10.0.0.5', '10.0.0.0/24')).toBe(true);
    expect(ipInCidr('10.0.1.5', '10.0.0.0/24')).toBe(false);
    expect(ipInCidr('fd00::1', 'fd00::/8')).toBe(true);
    expect(ipInCidr('10.0.0.5', 'fd00::/8')).toBe(false);
    expect(ipInCidr('999.0.0.1', '0.0.0.0/0')).toBe(false);
  });
});

describe('invite/reset tokens (§7.4)', () => {
  let dir: string;
  let env: Record<string, string>;
  const cfg = loadConfig({});

  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'decknexus-tokens-'));
    env = { DECKNEXUS_TOKEN_STATE_PATH: path.join(dir, 'auth-tokens.json') };
  });
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it('issues hashed-at-rest, consumes exactly once, purpose-checked', async () => {
    const issued = await issueToken(
      { purpose: 'invite', username: 'Alice', groups: ['ops'], ttlMinutes: 60 },
      cfg,
      env
    );
    const onDisk = await fs.readFile(env.DECKNEXUS_TOKEN_STATE_PATH, 'utf8');
    expect(onDisk).not.toContain(issued.token);
    expect(onDisk).toContain(hashToken(issued.token));

    expect(await consumeToken(issued.token, 'password-reset', cfg, env)).toBeNull();
    const record = await consumeToken(issued.token, 'invite', cfg, env);
    expect(record).toMatchObject({ username: 'alice', groups: ['ops'] });
    expect(await consumeToken(issued.token, 'invite', cfg, env)).toBeNull();
  });

  it('re-issue revokes prior token; expired tokens rejected', async () => {
    const first = await issueToken({ purpose: 'password-reset', username: 'bob', ttlMinutes: 60 }, cfg, env);
    const second = await issueToken({ purpose: 'password-reset', username: 'bob', ttlMinutes: 60 }, cfg, env);
    expect(await consumeToken(first.token, 'password-reset', cfg, env)).toBeNull();
    expect(await consumeToken(second.token, 'password-reset', cfg, env)).not.toBeNull();

    const expired = await issueToken({ purpose: 'invite', username: 'carol', ttlMinutes: -1 }, cfg, env);
    expect(await consumeToken(expired.token, 'invite', cfg, env)).toBeNull();
  });
});

describe('users-admin merge + audit parse (§7.4)', () => {
  it('merges groups, admin flag, device counts; filters by q', () => {
    const users = mergeAdminUsers({
      users: [
        { username: 'alice', displayName: 'Alice A', email: 'alice@example.com', source: 'ldap' },
        { username: 'root', displayName: 'Root', source: 'ldap' },
      ],
      groups: [
        { cn: 'ops', members: ['alice'] },
        { cn: 'decknexus-admins', members: ['root'] },
      ],
      adminGroups: ['decknexus-admins'],
      nodes: [
        { user: 'alice', online: true, lastSeen: '2026-12-11T00:00:00Z' },
        { user: 'alice', online: false, lastSeen: '2026-12-10T00:00:00Z' },
      ],
      query: 'ali',
    });
    expect(users).toHaveLength(1);
    expect(users[0]).toMatchObject({
      username: 'alice',
      groups: ['ops'],
      isAdmin: false,
      deviceCount: 2,
      onlineDeviceCount: 1,
    });
  });

  it('audit reader: JSONL newest-first, skips malformed, filters (unified reader)', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'decknexus-audit-'));
    const file = path.join(dir, 'audit.log');
    const content = [
      JSON.stringify({ ts: '2026-12-11T01:00:00Z', actor: 'alice', action: 'route.approve', outcome: 'success' }),
      'not json',
      JSON.stringify({ ts: '2026-12-11T02:00:00Z', actor: 'bob', action: 'user.invite', outcome: 'success' }),
      '',
    ].join('\n');
    await fs.writeFile(file, content);
    const cfg = loadConfig({ DECKNEXUS_AUDIT_LOG_PATH: file, DECKNEXUS_STATE_DIR: dir });
    expect((await readAuditEvents({}, cfg)).map((e) => e.action)).toEqual(['user.invite', 'route.approve']);
    expect(await readAuditEvents({ actor: 'ALICE' }, cfg)).toHaveLength(1);
    const emptyCfg = loadConfig({ DECKNEXUS_AUDIT_LOG_PATH: path.join(dir, 'absent.log'), DECKNEXUS_STATE_DIR: dir });
    expect(await readAuditEvents({}, emptyCfg)).toEqual([]);
  });
});
