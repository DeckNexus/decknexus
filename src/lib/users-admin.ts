import fs from 'node:fs/promises';
import path from 'node:path';
import { Client, Change, Attribute } from 'ldapts';
import { assertSecureLdapUrl, loadConfig, type DeckNexusConfig } from './config';
import { HeadscaleClient } from './headscale';
import {
  LdapDirectoryClient,
  assertValidLdapIdent,
} from './ldap';
import { effectiveNodeOwner, loadQuarantineMap } from './quarantine';

/**
 * User administration + audit-log reading (Plan I §7.4).
 *
 * Slice A owns src/lib/ldap.ts (no list-users / create-user / admin-reset
 * API there), so the LDAP operations this slice needs live here, built on
 * the same service-bind pattern. Audit reading follows the contract Slice A
 * is implementing in src/lib/audit.ts: JSONL at DECKNEXUS_AUDIT_LOG_PATH or
 * <stateDir>/audit.jsonl, one {ts,actor,action,target,ip,outcome} object
 * per line. Absent file = no events yet, not an error.
 */

export interface AdminUserRecord {
  username: string;
  displayName: string;
  email?: string;
  groups: string[];
  isAdmin: boolean;
  deviceCount: number;
  onlineDeviceCount: number;
  lastSeen?: string;
  source: 'ldap' | 'standalone' | 'headscale';
}

function asStringArray(val: unknown): string[] {
  if (Array.isArray(val)) return val.map((v) => String(v));
  if (typeof val === 'string' && val.length > 0) return [val];
  if (Buffer.isBuffer(val)) return [val.toString('utf8')];
  return [];
}

async function withServiceBind<T>(
  cfg: DeckNexusConfig,
  fn: (client: Client) => Promise<T>
): Promise<T> {
  assertSecureLdapUrl(cfg.ldapUrl, cfg.allowInsecureLdap);
  const client = new Client({ url: cfg.ldapUrl, timeout: 8000, connectTimeout: 5000 });
  try {
    if (cfg.ldapBindDn && cfg.ldapBindPassword) {
      await client.bind(cfg.ldapBindDn, cfg.ldapBindPassword);
    }
    return await fn(client);
  } finally {
    await client.unbind().catch(() => undefined);
  }
}

/** All LDAP users under the users OU (uid, cn/displayName, mail). */
export async function listLdapUsers(
  cfg: DeckNexusConfig = loadConfig()
): Promise<Array<{ username: string; displayName: string; email?: string; dn: string }>> {
  return withServiceBind(cfg, async (client) => {
    const { searchEntries } = await client.search(cfg.ldapUsersOu, {
      scope: 'sub',
      filter: '(uid=*)',
      attributes: ['uid', 'cn', 'displayName', 'mail'],
    });
    const out: Array<{ username: string; displayName: string; email?: string; dn: string }> = [];
    for (const e of searchEntries) {
      const username = asStringArray(e.uid)[0]?.trim();
      if (!username) continue;
      out.push({
        username,
        displayName:
          asStringArray(e.displayName)[0] || asStringArray(e.cn)[0] || username,
        email: asStringArray(e.mail)[0],
        dn: String(e.dn || `uid=${username},${cfg.ldapUsersOu}`),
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
  cfg: DeckNexusConfig = loadConfig()
): Promise<{ username: string; dn: string }> {
  const username = assertValidLdapIdent(opts.username, 'username').toLowerCase();
  if (opts.password.length < 12) {
    throw new Error('Password must be at least 12 characters');
  }
  const ldap = new LdapDirectoryClient(cfg);
  const existing = await ldap.getUserProfile(username).catch(() => null);
  if (existing) throw new Error(`User "${username}" already exists`);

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
      10000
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
  cfg: DeckNexusConfig = loadConfig()
): Promise<void> {
  const username = assertValidLdapIdent(rawUsername, 'username');
  if (newPassword.length < 12) {
    throw new Error('New password must be at least 12 characters');
  }
  const profile = await new LdapDirectoryClient(cfg).getUserProfile(username);
  if (!profile) throw new Error(`User "${username}" not found`);
  await withServiceBind(cfg, async (client) => {
    await client.modify(
      profile.dn,
      new Change({
        operation: 'replace',
        modification: new Attribute({ type: 'userPassword', values: [newPassword] }),
      })
    );
  });
}

/** Pure merge: directory users + group memberships + device stats. */
export function mergeAdminUsers(input: {
  users: Array<{ username: string; displayName: string; email?: string; source: AdminUserRecord['source'] }>;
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
        (r.email || '').toLowerCase().includes(q)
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
  opts: { query?: string; limit?: number } = {}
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
    const [ldapUsers, groups] = await Promise.all([
      listLdapUsers(cfg),
      new LdapDirectoryClient(cfg).listGroups(),
    ]);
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
  }).map((r) =>
    r.username.toLowerCase() === adminName.toLowerCase() ? { ...r, isAdmin: true } : r
  );
  return { users: records, authMode: cfg.authMode, degraded };
}

// ---------------------------------------------------------------------------
// Audit log (contract with Slice A's src/lib/audit.ts — see header).
// ---------------------------------------------------------------------------

export interface AuditEvent {
  ts: string;
  actor: string;
  action: string;
  target?: string;
  ip?: string;
  outcome: string;
  [key: string]: unknown;
}

export function auditLogPath(
  cfg: DeckNexusConfig = loadConfig(),
  env: Record<string, string | undefined> = process.env
): string {
  const explicit = (env.DECKNEXUS_AUDIT_LOG_PATH || '').trim();
  if (explicit) return explicit;
  return path.join(path.dirname(cfg.groupRulesPath), 'audit.jsonl');
}

/** Append one audit event (best-effort; never throws into a mutation). */
export async function appendAuditEvent(
  event: Omit<AuditEvent, 'ts'> & { ts?: string },
  cfg: DeckNexusConfig = loadConfig(),
  env: Record<string, string | undefined> = process.env
): Promise<void> {
  try {
    const filePath = auditLogPath(cfg, env);
    await fs.mkdir(path.dirname(filePath), { recursive: true, mode: 0o750 });
    const line = JSON.stringify({ ts: new Date().toISOString(), ...event }) + '\n';
    await fs.appendFile(filePath, line, { mode: 0o640 });
  } catch {
    // Audit persistence is Slice A's audit.ts responsibility long-term;
    // a failed append must not fail the user-visible mutation here.
  }
}

/** Parse JSONL audit content; malformed lines are skipped, newest first. */
export function parseAuditJsonl(
  content: string,
  opts: { limit?: number; action?: string; actor?: string } = {}
): AuditEvent[] {
  const events: AuditEvent[] = [];
  for (const line of content.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed) as AuditEvent;
      if (!parsed || typeof parsed !== 'object' || typeof parsed.action !== 'string') continue;
      if (opts.action && parsed.action !== opts.action) continue;
      if (opts.actor && String(parsed.actor || '').toLowerCase() !== opts.actor.toLowerCase()) continue;
      events.push(parsed);
    } catch {
      continue;
    }
  }
  events.sort((a, b) => String(b.ts || '').localeCompare(String(a.ts || '')));
  const limit = Math.min(Math.max(opts.limit ?? 200, 1), 1000);
  return events.slice(0, limit);
}

export async function readAuditEvents(
  cfg: DeckNexusConfig = loadConfig(),
  opts: { limit?: number; action?: string; actor?: string } = {},
  env: Record<string, string | undefined> = process.env
): Promise<AuditEvent[]> {
  try {
    const content = await fs.readFile(auditLogPath(cfg, env), 'utf8');
    return parseAuditJsonl(content, opts);
  } catch (err: unknown) {
    if (err && typeof err === 'object' && 'code' in err && (err as { code?: string }).code === 'ENOENT') {
      return [];
    }
    throw err;
  }
}

