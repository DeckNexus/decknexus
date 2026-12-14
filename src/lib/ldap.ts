import { Client, Change, Attribute } from 'ldapts';
import { assertSecureLdapUrl, loadConfig, type DeckNexusConfig } from './config';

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

export const SUPPORTED_SSH_KEY_TYPES = [
  'ssh-ed25519',
  'ssh-rsa',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'sk-ssh-ed25519@openssh.com',
  'sk-ecdsa-sha2-nistp256@openssh.com',
] as const;

const SUPPORTED_SSH_KEY_TYPE_SET = new Set<string>(SUPPORTED_SSH_KEY_TYPES);
const BASE64_KEY_RE = /^[A-Za-z0-9+/]+={0,2}$/;

export function validateSshPublicKey(rawKey: string): string {
  if (!/^[\x20-\x7e]*$/.test(rawKey)) {
    throw new Error('SSH public key must be a single line without control characters');
  }
  const trimmed = rawKey.trim();
  if (!trimmed) {
    throw new Error('SSH public key cannot be empty');
  }
  if (trimmed.length > 4096) {
    throw new Error('SSH public key exceeds maximum length of 4096 characters');
  }

  const parts = trimmed.split(/\s+/);
  const [keyType, keyData, ...commentParts] = parts;
  if (!keyType || !SUPPORTED_SSH_KEY_TYPE_SET.has(keyType)) {
    throw new Error(
      `Unsupported SSH key type "${keyType || ''}". Supported types: ${SUPPORTED_SSH_KEY_TYPES.join(', ')}`
    );
  }
  if (
    !keyData ||
    keyData.length < 32 ||
    keyData.length % 4 !== 0 ||
    !BASE64_KEY_RE.test(keyData)
  ) {
    throw new Error('Invalid SSH public key base64 payload');
  }

  return commentParts.length > 0
    ? `${keyType} ${keyData} ${commentParts.join(' ')}`
    : `${keyType} ${keyData}`;
}

export function normalizeSshPublicKeys(rawKeys: string[], maxKeys = 20): string[] {
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const raw of rawKeys) {
    const clean = validateSshPublicKey(raw);
    if (!seen.has(clean)) {
      seen.add(clean);
      normalized.push(clean);
      if (normalized.length > maxKeys) {
        throw new Error(`Maximum of ${maxKeys} SSH public keys allowed`);
      }
    }
  }
  return normalized;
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
    assertSecureLdapUrl(this.cfg.ldapUrl, this.cfg.allowInsecureLdap);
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
    } catch (err: unknown) {
      const code = (err as { code?: unknown; name?: unknown })?.code;
      const name = (err as { name?: unknown })?.name;
      // Only treat LDAP invalid credentials (code 49) as bad username/password.
      // Network, DNS (ENOTFOUND), and TLS errors must propagate as 503 Directory unavailable.
      if (code === 49 || name === 'InvalidCredentialsError') {
        return null;
      }
      throw err;
    } finally {
      await userClient.unbind().catch(() => undefined);
    }

    // Fetch canonical user attributes & posixGroup memberships
    return this.withServiceBind(async (client) => {
      const { searchEntries } = await client.search(this.cfg.ldapUsersOu, {
        scope: 'sub',
        filter: `(uid=${escapeLdapFilterValue(username)})`,
        attributes: ['uid', 'cn', 'displayName', 'mail'],
      });
      const entry = searchEntries[0];
      if (!entry) return null;
      const canonicalUsername = assertValidLdapIdent(
        asStringArray(entry.uid)[0] || username,
        'username'
      );
      const canonicalDn = entry.dn ? String(entry.dn) : userDn;
      const displayName =
        asStringArray(entry.displayName)[0] ||
        asStringArray(entry.cn)[0] ||
        canonicalUsername;
      const email = asStringArray(entry.mail)[0];
      const groups = await this.getUserGroupsWithClient(client, canonicalUsername);
      return {
        username: canonicalUsername,
        dn: canonicalDn,
        displayName,
        email,
        groups,
      };
    });
  }

  async getUserProfile(rawUsername: string): Promise<LdapUserRecord | null> {
    const username = assertValidLdapIdent(rawUsername, 'username');
    return this.withServiceBind(async (client) => {
      const { searchEntries } = await client.search(this.cfg.ldapUsersOu, {
        scope: 'sub',
        filter: `(uid=${escapeLdapFilterValue(username)})`,
        attributes: ['uid', 'cn', 'displayName', 'mail'],
      });
      const entry = searchEntries[0];
      if (!entry) return null;
      const canonicalUsername = assertValidLdapIdent(
        asStringArray(entry.uid)[0] || username,
        'username'
      );
      const canonicalDn = entry.dn ? String(entry.dn) : `uid=${canonicalUsername},${this.cfg.ldapUsersOu}`;
      const displayName =
        asStringArray(entry.displayName)[0] ||
        asStringArray(entry.cn)[0] ||
        canonicalUsername;
      const email = asStringArray(entry.mail)[0];
      const groups = await this.getUserGroupsWithClient(client, canonicalUsername);
      return {
        username: canonicalUsername,
        dn: canonicalDn,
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
    if (
      /^(?:root|wheel|sudo|shadow|adm|disk|docker|libvirt|kvm|axonwall.*|decknexus.*|headscale.*|watchtalk.*|eluvix.*|systemd-.*|.*-admins?)$/i.test(
        cn
      )
    ) {
      throw new Error(`Group name "${cn}" is reserved`);
    }
    const existing = await this.listGroups();
    if (existing.some((g) => g.cn.toLowerCase() === cn)) {
      throw new Error(`Group "${cn}" already exists`);
    }
    const maxGid = existing.reduce((max, g) => Math.max(max, g.gidNumber || 10000), 10000);
    const nextGid = maxGid + 1;
    if (nextGid >= 60000) {
      throw new Error('Maximum POSIX GID limit reached');
    }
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

  async getUserSshKeys(rawUsername: string): Promise<string[]> {
    const username = assertValidLdapIdent(rawUsername, 'username');
    return this.withServiceBind(async (client) => {
      const { searchEntries } = await client.search(this.cfg.ldapUsersOu, {
        scope: 'sub',
        filter: `(uid=${escapeLdapFilterValue(username)})`,
        attributes: ['sshPublicKey'],
      });
      const entry = searchEntries[0];
      return asStringArray(entry?.sshPublicKey);
    });
  }

  async setUserSshKeys(
    rawUsername: string,
    rawKeys: string[],
    currentPassword: string
  ): Promise<string[]> {
    const username = assertValidLdapIdent(rawUsername, 'username');
    if (!currentPassword) {
      throw new Error('Current password verification failed');
    }
    const verified = await this.authenticate(username, currentPassword);
    if (!verified) {
      throw new Error('Current password verification failed');
    }
    const keys = normalizeSshPublicKeys(rawKeys);
    const userDn = verified.dn;

    await this.withServiceBind(async (client) => {
      const { searchEntries } = await client.search(this.cfg.ldapUsersOu, {
        scope: 'sub',
        filter: `(uid=${escapeLdapFilterValue(username)})`,
        attributes: ['objectClass', 'sshPublicKey'],
      });
      const entry = searchEntries[0];
      if (!entry) {
        throw new Error('User entry not found in LDAP');
      }

      const objectClasses = asStringArray(entry.objectClass).map((c) => c.toLowerCase());
      const existingKeys = asStringArray(entry.sshPublicKey);
      const changes: Change[] = [];

      if (!objectClasses.includes('ldappublickey')) {
        changes.push(
          new Change({
            operation: 'add',
            modification: new Attribute({
              type: 'objectClass',
              values: ['ldapPublicKey'],
            }),
          })
        );
      }

      if (keys.length > 0) {
        changes.push(
          new Change({
            operation: 'replace',
            modification: new Attribute({
              type: 'sshPublicKey',
              values: keys,
            }),
          })
        );
      } else if (existingKeys.length > 0) {
        changes.push(
          new Change({
            operation: 'delete',
            modification: new Attribute({
              type: 'sshPublicKey',
              values: [],
            }),
          })
        );
      }

      if (changes.length > 0) {
        await client.modify(userDn, changes);
      }
    });

    return keys;
  }
}
