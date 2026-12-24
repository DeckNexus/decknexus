import { Attribute, Change, Client } from 'ldapts';
import { assertSecureLdapUrl, type DeckNexusConfig, loadConfig } from './config';
import { HeadscaleClient } from './headscale';
import { findIdentityCollision } from './ident';
import { assertValidLdapIdent, isLdapEntryDisabled, LdapDirectoryClient } from './ldap';
import { screenNewPassword } from './password';
import { effectiveNodeOwner, loadQuarantineMap } from './quarantine';

/**
 * User administration (Plan I §7.4). LDAP operations live here on the
 * service-bind pattern. Audit events go through src/lib/audit.ts
 * (auditEvent/readAuditEvents) — the single writer/reader.
 */

export interface AdminUserRecord {
  username: string;
  displayName: string;
  email?: string;
  groups: string[];
  isAdmin: boolean;
  deviceCount: number;
  onlineDeviceCount: number;
  disabled: boolean;
  lastSeen?: string;
  source: 'ldap' | 'standalone' | 'headscale';
}

function asStringArray(val: unknown): string[] {
  if (Array.isArray(val)) return val.map((v) => String(v));
  if (typeof val === 'string' && val.length > 0) return [val];
  if (Buffer.isBuffer(val)) return [val.toString('utf8')];
  return [];
}

async function withServiceBind<T>(cfg: DeckNexusConfig, fn: (client: Client) => Promise<T>): Promise<T> {
  assertSecureLdapUrl(cfg.ldapUrl, cfg.allowInsecureLdap, cfg.ldapStartTls);
  if (!cfg.ldapBindDn || !cfg.ldapBindPassword) {
    throw new Error('LDAP service bind credentials are not configured');
  }
  const tlsOptions = cfg.ldapCaFile
    ? { ca: (await import('node:fs')).readFileSync(cfg.ldapCaFile), rejectUnauthorized: true }
    : { rejectUnauthorized: true };
  const client = new Client({ url: cfg.ldapUrl, timeout: 8000, connectTimeout: 5000, tlsOptions });
  try {
    if (cfg.ldapStartTls && cfg.ldapUrl.startsWith('ldap://')) {
      await client.startTLS(tlsOptions);
    }
    await client.bind(cfg.ldapBindDn, cfg.ldapBindPassword);
    return await fn(client);
  } finally {
    await client.unbind().catch(() => undefined);
  }
}

/** All LDAP users under the users OU (uid, cn/displayName, mail). */
export async function listLdapUsers(
  cfg: DeckNexusConfig = loadConfig(),
): Promise<Array<{ username: string; displayName: string; email?: string; dn: string; disabled: boolean }>> {
  return withServiceBind(cfg, async (client) => {
    const { searchEntries } = await client.search(cfg.ldapUsersOu, {
      scope: 'sub',
      filter: '(uid=*)',
      attributes: ['uid', 'cn', 'displayName', 'mail', 'shadowExpire', 'pwdAccountLockedTime'],
    });
    const out: Array<{ username: string; displayName: string; email?: string; dn: string; disabled: boolean }> = [];
    for (const e of searchEntries) {
      const username = asStringArray(e.uid)[0]?.trim();
      if (!username) continue;
      out.push({
        username,
        displayName: asStringArray(e.displayName)[0] || asStringArray(e.cn)[0] || username,
        email: asStringArray(e.mail)[0],
        dn: String(e.dn || `uid=${username},${cfg.ldapUsersOu}`),
        disabled: isLdapEntryDisabled(e.shadowExpire, e.pwdAccountLockedTime),
      });
    }
    return out.sort((a, b) => a.username.localeCompare(b.username));
  });
}

/**
 * Create a posixAccount/inetOrgPerson user via the service bind (invite
 * accept). UID/GID allocation is list-then-max+1 over existing users —
 * same known race shape as group GID allocation in ldap.ts (§4.5 tracks
 * the general fix); acceptable for admin-driven invites.
 */
export async function createLdapUser(
  opts: { username: string; password: string; displayName?: string; email?: string },
  cfg: DeckNexusConfig = loadConfig(),
): Promise<{ username: string; dn: string }> {
  const username = assertValidLdapIdent(opts.username, 'username').toLowerCase();
  // Screening choke point (Plan II P2-7): signup/invite/admin-create all
  // funnel here, so common/username-containing passwords die here.
  const screenError = screenNewPassword(opts.password, username);
  if (screenError) throw new Error(screenError);
  const ldap = new LdapDirectoryClient(cfg);
  const existing = await ldap.getUserProfile(username, { allowDisabled: true }).catch(() => null);
  if (existing) throw new Error(`User "${username}" already exists`);
  // Identity-collision rejection (P1-4): alice.smith must not silently
  // share alice-smith's Headscale user / WatchTalk tenant.
  const allUsers = await listLdapUsers(cfg);
  const collision = findIdentityCollision(
    username,
    allUsers.map((u) => u.username),
  );
  if (collision) {
    throw new Error(
      `Username "${username}" collides with existing user "${collision}" in Headscale/WatchTalk identity mapping; choose a different username`,
    );
  }

  const dn = `uid=${username},${cfg.ldapUsersOu}`;
  const displayName = (opts.displayName || username).trim().slice(0, 128) || username;
  await withServiceBind(cfg, async (client) => {
    const { searchEntries } = await client.search(cfg.ldapUsersOu, {
      scope: 'sub',
      filter: '(uidNumber=*)',
      attributes: ['uidNumber'],
    });
    const maxUid = searchEntries.reduce(
      (max, e) => Math.max(max, Number.parseInt(String(e.uidNumber || '0'), 10) || 0),
      10000,
    );
    const uidNumber = maxUid + 1;
    if (uidNumber >= 60000) throw new Error('Maximum POSIX UID limit reached');
    const entry: Record<string, string | string[]> = {
      objectClass: ['top', 'posixAccount', 'inetOrgPerson', 'shadowAccount'],
      uid: username,
      cn: displayName,
      sn: displayName.split(/\s+/).slice(-1)[0] || username,
      displayName,
      uidNumber: String(uidNumber),
      gidNumber: String(uidNumber),
      homeDirectory: `/home/${username}`,
      loginShell: '/bin/bash',
      userPassword: opts.password,
    };
    if (opts.email) entry.mail = opts.email;
    await client.add(dn, entry);
  });
  return { username, dn };
}

/**
 * Admin/service-bind password reset (password-reset token completion).
 * Relies on the directory's password-hashing overlay, same assumption as
 * LdapDirectoryClient.changeUserPassword (§4.5 tracks RFC 3062).
 */
export async function adminSetUserPassword(
  rawUsername: string,
  newPassword: string,
  cfg: DeckNexusConfig = loadConfig(),
): Promise<void> {
  const username = assertValidLdapIdent(rawUsername, 'username');
  // Screening choke point (P2-7): reset completion funnels here.
  const screenError = screenNewPassword(newPassword, username);
  if (screenError) throw new Error(screenError);
  const profile = await new LdapDirectoryClient(cfg).getUserProfile(username, { allowDisabled: true });
  if (!profile) throw new Error(`User "${username}" not found`);
  await withServiceBind(cfg, async (client) => {
    await client.modify(
      profile.dn,
      new Change({
        operation: 'replace',
        modification: new Attribute({ type: 'userPassword', values: [newPassword] }),
      }),
    );
  });
}

/** Pure merge: directory users + group memberships + device stats. */
export function mergeAdminUsers(input: {
  users: Array<{
    username: string;
    displayName: string;
    email?: string;
    disabled?: boolean;
    source: AdminUserRecord['source'];
  }>;
  groups: Array<{ cn: string; members: string[] }>;
  adminGroups: string[];
  nodes: Array<{ user: string; online: boolean; lastSeen?: string }>;
  query?: string;
  limit?: number;
}): AdminUserRecord[] {
  const groupsByUser = new Map<string, string[]>();
  for (const g of input.groups) {
    for (const m of g.members) {
      const key = m.trim().toLowerCase();
      const list = groupsByUser.get(key) || [];
      list.push(g.cn);
      groupsByUser.set(key, list);
    }
  }
  const devicesByUser = new Map<string, { count: number; online: number; lastSeen?: string }>();
  for (const n of input.nodes) {
    const key = n.user.trim().toLowerCase();
    if (!key || key === 'tagged-devices') continue;
    const rec = devicesByUser.get(key) || { count: 0, online: 0 };
    rec.count += 1;
    if (n.online) rec.online += 1;
    if (n.lastSeen && (!rec.lastSeen || n.lastSeen > rec.lastSeen)) rec.lastSeen = n.lastSeen;
    devicesByUser.set(key, rec);
  }

  const adminSet = new Set(input.adminGroups.map((g) => g.toLowerCase()));
  const q = (input.query || '').trim().toLowerCase();
  const records = input.users
    .map((u) => {
      const groups = (groupsByUser.get(u.username.toLowerCase()) || []).sort();
      const devices = devicesByUser.get(u.username.toLowerCase());
      return {
        username: u.username,
        displayName: u.displayName,
        email: u.email,
        groups,
        isAdmin: groups.some((g) => adminSet.has(g.toLowerCase())),
        disabled: Boolean(u.disabled),
        deviceCount: devices?.count ?? 0,
        onlineDeviceCount: devices?.online ?? 0,
        lastSeen: devices?.lastSeen,
        source: u.source,
      } satisfies AdminUserRecord;
    })
    .filter(
      (r) =>
        !q ||
        r.username.toLowerCase().includes(q) ||
        r.displayName.toLowerCase().includes(q) ||
        (r.email || '').toLowerCase().includes(q),
    )
    .sort((a, b) => a.username.localeCompare(b.username));
  const limit = Math.min(Math.max(input.limit ?? 200, 1), 1000);
  return records.slice(0, limit);
}

/**
 * Admin user list/search. LDAP mode: directory users + groups. Standalone
 * mode degrades to the standalone admin + Headscale-known users. Device
 * counts come from Headscale when configured; failures degrade to zero
 * counts with `degraded` set rather than failing the whole list.
 */
export async function listAdminUsers(
  cfg: DeckNexusConfig = loadConfig(),
  opts: { query?: string; limit?: number } = {},
): Promise<{ users: AdminUserRecord[]; authMode: string; degraded: string[] }> {
  const degraded: string[] = [];
  let nodes: Array<{ user: string; online: boolean; lastSeen?: string }> = [];
  let headscaleUsers: string[] = [];
  if (cfg.headscaleApiKey) {
    try {
      const hs = new HeadscaleClient(cfg);
      const [allNodes, qMap, hsUsers] = await Promise.all([
        hs.listNodes(),
        loadQuarantineMap(cfg).catch(() => ({})),
        hs.listUsers().catch(() => []),
      ]);
      nodes = allNodes.map((n) => ({
        user: effectiveNodeOwner(n, (qMap as Record<string, never>)[n.id]),
        online: n.online,
        lastSeen: n.lastSeen,
      }));
      headscaleUsers = hsUsers.map((u) => u.name).filter(Boolean);
    } catch {
      degraded.push('headscale');
    }
  } else {
    degraded.push('headscale-not-configured');
  }

  if (cfg.authMode === 'ldap') {
    const [ldapUsers, groups] = await Promise.all([listLdapUsers(cfg), new LdapDirectoryClient(cfg).listGroups()]);
    return {
      users: mergeAdminUsers({
        users: ldapUsers.map((u) => ({ ...u, source: 'ldap' as const })),
        groups,
        adminGroups: cfg.adminGroups,
        nodes,
        query: opts.query,
        limit: opts.limit,
      }),
      authMode: cfg.authMode,
      degraded,
    };
  }

  const seen = new Set<string>();
  const users: Array<{ username: string; displayName: string; source: AdminUserRecord['source'] }> = [];
  const adminName = cfg.standaloneAdminUser || 'admin';
  users.push({ username: adminName, displayName: adminName, source: 'standalone' });
  seen.add(adminName.toLowerCase());
  for (const name of headscaleUsers) {
    if (seen.has(name.toLowerCase())) continue;
    seen.add(name.toLowerCase());
    users.push({ username: name, displayName: name, source: 'headscale' });
  }
  const records = mergeAdminUsers({
    users,
    groups: [],
    adminGroups: cfg.adminGroups,
    nodes,
    query: opts.query,
    limit: opts.limit,
  }).map((r) => (r.username.toLowerCase() === adminName.toLowerCase() ? { ...r, isAdmin: true } : r));
  return { users: records, authMode: cfg.authMode, degraded };
}

export { isLdapEntryDisabled };

/**
 * Disable/enable an LDAP account. Primary mechanism: shadowExpire
 * (1 = expired in 1970; delete attribute = never expires). Fallback:
 * pwdAccountLockedTime (ppolicy overlay) when shadowAccount is absent.
 * Throws if neither mechanism is accepted by the directory.
 */
export async function setLdapUserDisabled(
  rawUsername: string,
  disabled: boolean,
  cfg: DeckNexusConfig = loadConfig(),
): Promise<void> {
  const username = assertValidLdapIdent(rawUsername, 'username');
  const profile = await new LdapDirectoryClient(cfg).getUserProfile(username, { allowDisabled: true });
  if (!profile) throw new Error(`User "${username}" not found`);
  await withServiceBind(cfg, async (client) => {
    const attempts: Array<() => Promise<void>> = [
      async () => {
        await client.modify(
          profile.dn,
          new Change({
            operation: disabled ? 'replace' : 'delete',
            modification: new Attribute({ type: 'shadowExpire', values: disabled ? ['1'] : [] }),
          }),
        );
      },
      async () => {
        const now = new Date();
        const generalized = now
          .toISOString()
          .replace(/[-:]/g, '')
          .replace(/\.\d+Z$/, 'Z');
        await client.modify(
          profile.dn,
          new Change({
            operation: disabled ? 'replace' : 'delete',
            modification: new Attribute({ type: 'pwdAccountLockedTime', values: disabled ? [generalized] : [] }),
          }),
        );
      },
    ];
    let lastErr: unknown;
    for (const attempt of attempts) {
      try {
        await attempt();
        return;
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error('Directory refused account disable/enable');
  });
}
