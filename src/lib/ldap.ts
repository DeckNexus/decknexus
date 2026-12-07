import { Client, Change, Attribute } from 'ldapts';
import { loadConfig, type DeckNexusConfig } from './config';

export interface LdapUserRecord {
  username: string;
  dn: string;
  displayName: string;
  email?: string;
  groups: string[];
}

export interface LdapGroupRecord {
  cn: string;
  dn: string;
  gidNumber?: number;
  description?: string;
  members: string[];
}

const VALID_LDAP_IDENT_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/;

export function assertValidLdapIdent(value: string, label: string): string {
  const clean = value.trim();
  if (!VALID_LDAP_IDENT_RE.test(clean)) {
    throw new Error(`Invalid ${label}: must match [a-zA-Z0-9._-] (1-63 chars)`);
  }
  return clean;
}

export function escapeLdapFilterValue(value: string): string {
  return value.replace(/[\0()*\\]/g, (ch) => `\\${ch.charCodeAt(0).toString(16).padStart(2, '0')}`);
}

function asStringArray(val: unknown): string[] {
  if (Array.isArray(val)) return val.map((v) => String(v));
  if (typeof val === 'string' && val.length > 0) return [val];
  if (Buffer.isBuffer(val)) return [val.toString('utf8')];
  return [];
}

export class LdapDirectoryClient {
  private readonly cfg: DeckNexusConfig;

  constructor(cfg: DeckNexusConfig = loadConfig()) {
    this.cfg = cfg;
  }

  private createClient(): Client {
    return new Client({
      url: this.cfg.ldapUrl,
      timeout: 8000,
      connectTimeout: 5000,
    });
  }

  private async withServiceBind<T>(fn: (client: Client) => Promise<T>): Promise<T> {
    const client = this.createClient();
    try {
      if (this.cfg.ldapBindDn && this.cfg.ldapBindPassword) {
        await client.bind(this.cfg.ldapBindDn, this.cfg.ldapBindPassword);
      }
      return await fn(client);
    } finally {
      await client.unbind().catch(() => undefined);
    }
  }

  async authenticate(rawUsername: string, password: string): Promise<LdapUserRecord | null> {
    if (!password) return null;
    const username = assertValidLdapIdent(rawUsername, 'username');
    const userDn = `uid=${username},${this.cfg.ldapUsersOu}`;

    // Verify user password via direct LDAP bind
    const userClient = this.createClient();
    try {
      await userClient.bind(userDn, password);
    } catch {
      return null;
    } finally {
      await userClient.unbind().catch(() => undefined);
    }

    // Fetch user attributes & posixGroup memberships
    return this.withServiceBind(async (client) => {
      const { searchEntries } = await client.search(this.cfg.ldapUsersOu, {
        scope: 'sub',
        filter: `(uid=${escapeLdapFilterValue(username)})`,
        attributes: ['uid', 'cn', 'displayName', 'mail'],
      });
      const entry = searchEntries[0];
      const displayName =
        asStringArray(entry?.displayName)[0] ||
        asStringArray(entry?.cn)[0] ||
        username;
      const email = asStringArray(entry?.mail)[0];
      const groups = await this.getUserGroupsWithClient(client, username);
      return {
        username,
        dn: userDn,
        displayName,
        email,
        groups,
      };
    });
  }

  private async getUserGroupsWithClient(client: Client, username: string): Promise<string[]> {
    const { searchEntries } = await client.search(this.cfg.ldapGroupsOu, {
      scope: 'sub',
      filter: `(&(objectClass=posixGroup)(memberUid=${escapeLdapFilterValue(username)}))`,
      attributes: ['cn'],
    });
    return searchEntries
      .map((e) => String(e.cn || '').trim())
      .filter(Boolean)
      .sort();
  }

  async listGroups(): Promise<LdapGroupRecord[]> {
    return this.withServiceBind(async (client) => {
      const { searchEntries } = await client.search(this.cfg.ldapGroupsOu, {
        scope: 'sub',
        filter: '(objectClass=posixGroup)',
        attributes: ['cn', 'gidNumber', 'description', 'memberUid'],
      });
      return searchEntries
        .map((e) => ({
          cn: String(e.cn || ''),
          dn: String(e.dn || ''),
          gidNumber: e.gidNumber ? Number.parseInt(String(e.gidNumber), 10) : undefined,
          description: e.description ? String(e.description) : undefined,
          members: asStringArray(e.memberUid).sort(),
        }))
        .filter((g) => g.cn.length > 0)
        .sort((a, b) => a.cn.localeCompare(b.cn));
    });
  }

  async createGroup(rawCn: string, description?: string): Promise<LdapGroupRecord> {
    const cn = assertValidLdapIdent(rawCn, 'group name').toLowerCase();
    const existing = await this.listGroups();
    if (existing.some((g) => g.cn.toLowerCase() === cn)) {
      throw new Error(`Group "${cn}" already exists`);
    }
    const maxGid = existing.reduce((max, g) => Math.max(max, g.gidNumber || 10000), 10000);
    const nextGid = maxGid + 1;
    const dn = `cn=${cn},${this.cfg.ldapGroupsOu}`;

    await this.withServiceBind(async (client) => {
      const entry: Record<string, string | string[]> = {
        objectClass: ['top', 'posixGroup'],
        cn,
        gidNumber: String(nextGid),
      };
      if (description && description.trim()) {
        entry.description = description.trim().slice(0, 200);
      }
      await client.add(dn, entry);
    });

    return {
      cn,
      dn,
      gidNumber: nextGid,
      description: description?.trim(),
      members: [],
    };
  }

  async deleteGroup(rawCn: string): Promise<void> {
    const cn = assertValidLdapIdent(rawCn, 'group name');
    if (this.cfg.adminGroups.includes(cn.toLowerCase())) {
      throw new Error(`Refusing to delete protected admin group "${cn}"`);
    }
    const dn = `cn=${cn},${this.cfg.ldapGroupsOu}`;
    await this.withServiceBind(async (client) => {
      await client.del(dn);
    });
  }

  async setGroupMember(rawCn: string, rawUsername: string, action: 'add' | 'delete'): Promise<void> {
    const cn = assertValidLdapIdent(rawCn, 'group name');
    const username = assertValidLdapIdent(rawUsername, 'username');
    const dn = `cn=${cn},${this.cfg.ldapGroupsOu}`;
    await this.withServiceBind(async (client) => {
      const change = new Change({
        operation: action,
        modification: new Attribute({
          type: 'memberUid',
          values: [username],
        }),
      });
      await client.modify(dn, change);
    });
  }

  async changeUserPassword(rawUsername: string, currentPassword: string, newPassword: string): Promise<void> {
    const username = assertValidLdapIdent(rawUsername, 'username');
    if (newPassword.length < 12) {
      throw new Error('New password must be at least 12 characters');
    }
    // Verify current password first (prevents unauthenticated or spoofed changes)
    const verified = await this.authenticate(username, currentPassword);
    if (!verified) {
      throw new Error('Current password verification failed');
    }
    const userDn = `uid=${username},${this.cfg.ldapUsersOu}`;
    const userClient = this.createClient();
    try {
      await userClient.bind(userDn, currentPassword);
      await userClient.modify(
        userDn,
        new Change({
          operation: 'replace',
          modification: new Attribute({
            type: 'userPassword',
            values: [newPassword],
          }),
        })
      );
    } finally {
      await userClient.unbind().catch(() => undefined);
    }
  }
}
