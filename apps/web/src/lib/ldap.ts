import crypto from 'node:crypto';
import fs from 'node:fs';
import { Attribute, Change, Client } from 'ldapts';
import { assertSecureLdapUrl, type DeckNexusConfig, loadConfig } from './config';
import { logger } from './logger';
import { recordUpstreamAttempt } from './metrics';
import { screenNewPassword } from './password';
import { withKeyedLock } from './state-file';

/**
 * LDAP directory client. Group schema: posixGroup with memberUid only
 * (`member`/`memberOf` schemas are NOT supported — admins on those schemas
 * will see empty groups; plan §4.5).
 */

export interface LdapUserRecord {
  username: string;
  dn: string;
  displayName: string;
  email?: string;
  groups: string[];
  /** shadowExpire in the past or pwdAccountLockedTime set (Plan II P1-3). */
  disabled: boolean;
}

/** shadowExpire in the past (days since epoch) or pwdAccountLockedTime set. */
export function isLdapEntryDisabled(shadowExpire: unknown, pwdAccountLockedTime: unknown): boolean {
  const locked = asStringArray(pwdAccountLockedTime)[0];
  if (locked) return true;
  const raw = asStringArray(shadowExpire)[0];
  if (!raw) return false;
  const days = Number.parseInt(raw, 10);
  if (!Number.isFinite(days) || days < 0) return false;
  return days * 86_400_000 <= Date.now();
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

/** Parse one SSH wire-format string field; returns [value, nextOffset]. */
function readSshString(buf: Buffer, offset: number): [Buffer, number] {
  if (offset + 4 > buf.length) throw new Error('Invalid SSH public key payload');
  const len = buf.readUInt32BE(offset);
  const start = offset + 4;
  if (len > 8192 || start + len > buf.length) throw new Error('Invalid SSH public key payload');
  return [buf.subarray(start, start + len), start + len];
}

function mpintBitLength(buf: Buffer): number {
  let i = 0;
  while (i < buf.length && buf[i] === 0) i += 1;
  if (i >= buf.length) return 0;
  const first = buf[i];
  let bits = (buf.length - i - 1) * 8;
  let v = first;
  while (v > 0) {
    bits += 1;
    v >>= 1;
  }
  return bits;
}

/**
 * Proper SSH public-key parsing (WS1 §4.6): embedded algorithm must match
 * the declared type, key material must be structurally valid, RSA >= 3072.
 */
export function validateSshPublicKey(rawKey: string): string {
  if (!/^[\x20-\x7e]*$/.test(rawKey)) {
    throw new Error('SSH public key must be a single line without control characters');
  }
  const trimmed = rawKey.trim();
  if (!trimmed) throw new Error('SSH public key cannot be empty');
  if (trimmed.length > 4096) throw new Error('SSH public key exceeds maximum length of 4096 characters');

  const parts = trimmed.split(/\s+/);
  const [keyType, keyData, ...commentParts] = parts;
  if (!keyType || !SUPPORTED_SSH_KEY_TYPE_SET.has(keyType)) {
    throw new Error(
      `Unsupported SSH key type "${keyType || ''}". Supported types: ${SUPPORTED_SSH_KEY_TYPES.join(', ')}`,
    );
  }
  if (!keyData || keyData.length < 32 || keyData.length % 4 !== 0 || !BASE64_KEY_RE.test(keyData)) {
    throw new Error('Invalid SSH public key base64 payload');
  }
  const blob = Buffer.from(keyData, 'base64');
  const [algoBuf, afterAlgo] = readSshString(blob, 0);
  const embeddedAlgo = algoBuf.toString('utf8');
  if (embeddedAlgo !== keyType) {
    throw new Error(`SSH public key algorithm mismatch: declared ${keyType}, embedded ${embeddedAlgo}`);
  }
  if (keyType === 'ssh-rsa') {
    const [, afterE] = readSshString(blob, afterAlgo);
    const [modulus] = readSshString(blob, afterE);
    const bits = mpintBitLength(modulus);
    if (bits < 3072) throw new Error(`RSA SSH keys must be at least 3072 bits (got ${bits})`);
  } else if (keyType === 'ssh-ed25519' || keyType === 'sk-ssh-ed25519@openssh.com') {
    const [keyBytes] = readSshString(blob, afterAlgo);
    if (keyBytes.length !== 32) throw new Error('Invalid Ed25519 SSH public key length');
  } else if (keyType.startsWith('ecdsa-') || keyType.startsWith('sk-ecdsa-')) {
    const [curve, afterCurve] = readSshString(blob, afterAlgo);
    const expectedCurve = keyType.includes('nistp256')
      ? 'nistp256'
      : keyType.includes('nistp384')
        ? 'nistp384'
        : 'nistp521';
    if (curve.toString('utf8') !== expectedCurve) {
      throw new Error('ECDSA SSH public key curve mismatch');
    }
    const [point] = readSshString(blob, afterCurve);
    if (point.length === 0 || point[0] !== 0x04) throw new Error('Invalid ECDSA SSH public key point');
  }

  return commentParts.length > 0 ? `${keyType} ${keyData} ${commentParts.join(' ')}` : `${keyType} ${keyData}`;
}

export function sshKeyFingerprint(rawKey: string): string {
  const parts = rawKey.trim().split(/\s+/);
  const blob = Buffer.from(parts[1] || '', 'base64');
  const digest = crypto.createHash('sha256').update(blob).digest('base64').replace(/=+$/, '');
  return `SHA256:${digest}`;
}

export function normalizeSshPublicKeys(rawKeys: string[], maxKeys = 20): string[] {
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const raw of rawKeys) {
    const clean = validateSshPublicKey(raw);
    if (!seen.has(clean)) {
      seen.add(clean);
      normalized.push(clean);
      if (normalized.length > maxKeys) throw new Error(`Maximum of ${maxKeys} SSH public keys allowed`);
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

/** BER-encode an RFC 3062 Password Modify request value. */
export function encodePasswordModifyValue(userIdentity: string, oldPassword: string, newPassword: string): Buffer {
  const field = (tag: number, value: string): Buffer => {
    const data = Buffer.from(value, 'utf8');
    const lenBytes: number[] = [];
    if (data.length < 128) lenBytes.push(data.length);
    else if (data.length < 256) lenBytes.push(0x81, data.length);
    else lenBytes.push(0x82, (data.length >> 8) & 0xff, data.length & 0xff);
    return Buffer.concat([Buffer.from([tag, ...lenBytes]), data]);
  };
  const body = Buffer.concat([field(0x80, userIdentity), field(0x81, oldPassword), field(0x82, newPassword)]);
  const lenBytes: number[] = [];
  if (body.length < 128) lenBytes.push(body.length);
  else if (body.length < 256) lenBytes.push(0x81, body.length);
  else lenBytes.push(0x82, (body.length >> 8) & 0xff, body.length & 0xff);
  return Buffer.concat([Buffer.from([0x30, ...lenBytes]), body]);
}

export class LdapDirectoryClient {
  private readonly cfg: DeckNexusConfig;

  constructor(cfg: DeckNexusConfig = loadConfig()) {
    this.cfg = cfg;
  }

  private tlsOptions(): { ca?: Buffer; rejectUnauthorized: boolean } {
    if (this.cfg.ldapCaFile) {
      return { ca: fs.readFileSync(this.cfg.ldapCaFile), rejectUnauthorized: true };
    }
    return { rejectUnauthorized: true };
  }

  private createClient(): Client {
    assertSecureLdapUrl(this.cfg.ldapUrl, this.cfg.allowInsecureLdap, this.cfg.ldapStartTls);
    return new Client({
      url: this.cfg.ldapUrl,
      timeout: 8000,
      connectTimeout: 5000,
      tlsOptions: this.tlsOptions(),
    });
  }

  private async maybeStartTls(client: Client): Promise<void> {
    if (this.cfg.ldapStartTls && this.cfg.ldapUrl.startsWith('ldap://')) {
      await client.startTLS(this.tlsOptions());
    }
  }

  /**
   * Upstream metrics for one LDAP operation (service="ldap" in the
   * shared upstream counters/summary + dependency_up gauge). Expected
   * credential failures pass countsAsError=false: they are auth
   * outcomes, not directory health.
   */
  private async trackLdap<T>(
    method: string,
    fn: () => Promise<T>,
    opts: { isExpectedFailure?: (err: unknown) => boolean } = {},
  ): Promise<T> {
    const started = Date.now();
    try {
      const result = await fn();
      recordUpstreamAttempt({ service: 'ldap', method, latencyMs: Date.now() - started });
      return result;
    } catch (err) {
      const expected = opts.isExpectedFailure?.(err) ?? false;
      recordUpstreamAttempt({
        service: 'ldap',
        method,
        latencyMs: Date.now() - started,
        errorStatus: 'error',
        countsAsError: !expected,
      });
      throw err;
    }
  }

  private async withServiceBind<T>(fn: (client: Client) => Promise<T>): Promise<T> {
    // Fail closed: no silent anonymous bind feeding policy compilation.
    if (!this.cfg.ldapBindDn || !this.cfg.ldapBindPassword) {
      throw new Error('LDAP service bind credentials are not configured');
    }
    return this.trackLdap('service_bind', async () => {
      const client = this.createClient();
      try {
        await this.maybeStartTls(client);
        await client.bind(this.cfg.ldapBindDn, this.cfg.ldapBindPassword);
        return await fn(client);
      } finally {
        await client.unbind().catch(() => undefined);
      }
    });
  }

  private async findUserEntry(client: Client, username: string) {
    const { searchEntries } = await client.search(this.cfg.ldapUsersOu, {
      scope: 'sub',
      filter: `(uid=${escapeLdapFilterValue(username)})`,
      attributes: ['uid', 'cn', 'displayName', 'mail', 'shadowExpire', 'pwdAccountLockedTime'],
    });
    if (searchEntries.length > 1) {
      throw new Error(`Ambiguous LDAP identity: multiple entries for uid=${username}`);
    }
    return searchEntries[0] ?? null;
  }

  private recordFromEntry(
    entry: NonNullable<Awaited<ReturnType<LdapDirectoryClient['findUserEntry']>>>,
    username: string,
    groups: string[],
  ): LdapUserRecord {
    const canonicalUsername = assertValidLdapIdent(asStringArray(entry.uid)[0] || username, 'username');
    return {
      username: canonicalUsername,
      dn: entry.dn ? String(entry.dn) : `uid=${canonicalUsername},${this.cfg.ldapUsersOu}`,
      displayName: asStringArray(entry.displayName)[0] || asStringArray(entry.cn)[0] || canonicalUsername,
      email: asStringArray(entry.mail)[0],
      groups,
      disabled: isLdapEntryDisabled(entry.shadowExpire, entry.pwdAccountLockedTime),
    };
  }

  async authenticate(rawUsername: string, password: string): Promise<LdapUserRecord | null> {
    if (!password) return null;
    const username = assertValidLdapIdent(rawUsername, 'username');
    // Resolve the canonical DN first so bind identity == profile identity.
    const profile = await this.withServiceBind(async (client) => {
      const entry = await this.findUserEntry(client, username);
      if (!entry) return null;
      const groups = await this.getUserGroupsWithClient(client, username);
      return this.recordFromEntry(entry, username, groups);
    });
    if (!profile) return null;

    const userClient = this.createClient();
    try {
      await this.trackLdap(
        'user_bind',
        async () => {
          await this.maybeStartTls(userClient);
          await userClient.bind(profile.dn, password);
        },
        {
          isExpectedFailure: (err) => {
            const e = err as { code?: unknown; name?: unknown };
            return e?.code === 49 || e?.name === 'InvalidCredentialsError';
          },
        },
      );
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
    // Disabled accounts fail closed even with a correct password. Checked
    // after the bind so disabled vs wrong-password stays indistinguishable.
    if (profile.disabled) return null;
    return profile;
  }

  /**
   * Profile lookup. Disabled accounts return null by default (fail-closed
   * session refresh path); admin flows that must see disabled users
   * (enable, reset, existence checks) pass allowDisabled.
   */
  async getUserProfile(rawUsername: string, opts: { allowDisabled?: boolean } = {}): Promise<LdapUserRecord | null> {
    const username = assertValidLdapIdent(rawUsername, 'username');
    const profile = await this.withServiceBind(async (client) => {
      const entry = await this.findUserEntry(client, username);
      if (!entry) return null;
      const groups = await this.getUserGroupsWithClient(client, username);
      return this.recordFromEntry(entry, username, groups);
    });
    if (profile?.disabled && !opts.allowDisabled) return null;
    return profile;
  }

  /** Slice B (account profile API): update display name / email. */
  async updateUserProfile(
    rawUsername: string,
    profile: { displayName: string; email?: string },
  ): Promise<LdapUserRecord> {
    const username = assertValidLdapIdent(rawUsername, 'username');
    const displayName = profile.displayName.trim().slice(0, 128);
    if (!displayName) throw new Error('Display name is required');
    return this.withServiceBind(async (client) => {
      const entry = await this.findUserEntry(client, username);
      if (!entry) throw new Error(`User "${username}" does not exist in the directory`);
      const dn = String(entry.dn);
      const changes = [
        new Change({
          operation: 'replace',
          modification: new Attribute({ type: 'displayName', values: [displayName] }),
        }),
        new Change({ operation: 'replace', modification: new Attribute({ type: 'cn', values: [displayName] }) }),
      ];
      if (profile.email !== undefined) {
        changes.push(
          profile.email.trim()
            ? new Change({
                operation: 'replace',
                modification: new Attribute({ type: 'mail', values: [profile.email.trim()] }),
              })
            : new Change({ operation: 'delete', modification: new Attribute({ type: 'mail', values: [] }) }),
        );
      }
      await client.modify(dn, changes);
      const groups = await this.getUserGroupsWithClient(client, username);
      return {
        username,
        dn,
        displayName,
        email: profile.email?.trim() || undefined,
        groups,
        disabled: isLdapEntryDisabled(entry.shadowExpire, entry.pwdAccountLockedTime),
      };
    });
  }

  async userExists(rawUsername: string): Promise<boolean> {
    const username = assertValidLdapIdent(rawUsername, 'username');
    return this.withServiceBind(async (client) => {
      const entry = await this.findUserEntry(client, username);
      return entry !== null;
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

  async createGroup(rawCn: string, description?: string, creatorUsername?: string): Promise<LdapGroupRecord> {
    const cn = assertValidLdapIdent(rawCn, 'group name').toLowerCase();
    if (
      /^(?:root|wheel|sudo|shadow|adm|disk|docker|libvirt|kvm|axonwall.*|decknexus.*|headscale.*|watchtalk.*|eluvix.*|systemd-.*|.*-admins?)$/i.test(
        cn,
      )
    ) {
      throw new Error(`Group name "${cn}" is reserved`);
    }
    // Serialize GID allocation (list-then-max+1) within this process.
    return withKeyedLock('ldap-gid-allocation', async () => {
      const existing = await this.listGroups();
      if (existing.some((g) => g.cn.toLowerCase() === cn)) {
        throw new Error(`Group "${cn}" already exists`);
      }
      const maxGid = existing.reduce((max, g) => Math.max(max, g.gidNumber || 10000), 10000);
      const nextGid = maxGid + 1;
      if (nextGid >= 60000) throw new Error('Maximum POSIX GID limit reached');
      const dn = `cn=${cn},${this.cfg.ldapGroupsOu}`;
      const members = creatorUsername ? [assertValidLdapIdent(creatorUsername, 'username')] : [];
      await this.withServiceBind(async (client) => {
        const entry: Record<string, string | string[]> = {
          objectClass: ['top', 'posixGroup'],
          cn,
          gidNumber: String(nextGid),
        };
        if (description && description.trim()) entry.description = description.trim().slice(0, 200);
        if (members.length > 0) entry.memberUid = members;
        await client.add(dn, entry);
      });
      return { cn, dn, gidNumber: nextGid, description: description?.trim(), members };
    });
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

  async setGroupMember(
    rawCn: string,
    rawUsername: string,
    action: 'add' | 'delete',
    opts: { actorUsername?: string } = {},
  ): Promise<void> {
    const cn = assertValidLdapIdent(rawCn, 'group name');
    const username = assertValidLdapIdent(rawUsername, 'username');

    if (action === 'add') {
      // No latent privilege: target must exist now.
      if (!(await this.userExists(username))) {
        throw new Error(`User "${username}" does not exist in the directory`);
      }
    }
    if (action === 'delete' && this.cfg.adminGroups.includes(cn.toLowerCase())) {
      const groups = await this.listGroups();
      const adminMembers = new Set<string>();
      for (const g of groups) {
        if (this.cfg.adminGroups.includes(g.cn.toLowerCase())) {
          for (const m of g.members) adminMembers.add(m.toLowerCase());
        }
      }
      const remaining = new Set(adminMembers);
      // Only counts as removal from the admin set if this is their last admin group.
      const inOtherAdminGroup = groups.some(
        (g) =>
          this.cfg.adminGroups.includes(g.cn.toLowerCase()) &&
          g.cn.toLowerCase() !== cn.toLowerCase() &&
          g.members.some((m) => m.toLowerCase() === username.toLowerCase()),
      );
      if (!inOtherAdminGroup) remaining.delete(username.toLowerCase());
      if (remaining.size === 0) {
        throw new Error('Refusing to remove the last administrator');
      }
      if (opts.actorUsername && opts.actorUsername.toLowerCase() === username.toLowerCase() && remaining.size === 0) {
        throw new Error('Refusing self-demotion of the last administrator');
      }
    }

    const dn = `cn=${cn},${this.cfg.ldapGroupsOu}`;
    await this.withServiceBind(async (client) => {
      const change = new Change({
        operation: action,
        modification: new Attribute({ type: 'memberUid', values: [username] }),
      });
      await client.modify(dn, change);
    });
  }

  async changeUserPassword(rawUsername: string, currentPassword: string, newPassword: string): Promise<void> {
    const username = assertValidLdapIdent(rawUsername, 'username');
    const screenError = screenNewPassword(newPassword, username);
    if (screenError) throw new Error(screenError);
    if (newPassword === currentPassword) {
      throw new Error('New password must differ from the current password');
    }
    const verified = await this.authenticate(username, currentPassword);
    if (!verified) throw new Error('Current password verification failed');

    const userClient = this.createClient();
    try {
      await this.trackLdap('password_modify', async () => {
        await this.maybeStartTls(userClient);
        await userClient.bind(verified.dn, currentPassword);
        try {
          // RFC 3062 Password Modify extended operation.
          await userClient.exop(
            '1.3.6.1.4.1.4203.1.11.1',
            encodePasswordModifyValue(verified.dn, currentPassword, newPassword),
          );
        } catch (err) {
          logger.warn('RFC3062 password modify failed; falling back to userPassword replace', { error: err });
          await userClient.modify(
            verified.dn,
            new Change({
              operation: 'replace',
              modification: new Attribute({ type: 'userPassword', values: [newPassword] }),
            }),
          );
        }
      });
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
      if (searchEntries.length > 1) throw new Error(`Ambiguous LDAP identity: multiple entries for uid=${username}`);
      return asStringArray(searchEntries[0]?.sshPublicKey);
    });
  }

  async setUserSshKeys(rawUsername: string, rawKeys: string[], currentPassword: string): Promise<string[]> {
    const username = assertValidLdapIdent(rawUsername, 'username');
    if (!currentPassword) throw new Error('Current password verification failed');
    const verified = await this.authenticate(username, currentPassword);
    if (!verified) throw new Error('Current password verification failed');
    const keys = normalizeSshPublicKeys(rawKeys);
    const userDn = verified.dn;

    await this.withServiceBind(async (client) => {
      const { searchEntries } = await client.search(this.cfg.ldapUsersOu, {
        scope: 'sub',
        filter: `(uid=${escapeLdapFilterValue(username)})`,
        attributes: ['objectClass', 'sshPublicKey'],
      });
      if (searchEntries.length > 1) throw new Error(`Ambiguous LDAP identity: multiple entries for uid=${username}`);
      const entry = searchEntries[0];
      if (!entry) throw new Error('User entry not found in LDAP');
      const objectClasses = asStringArray(entry.objectClass).map((c) => c.toLowerCase());
      const existingKeys = asStringArray(entry.sshPublicKey);
      const changes: Change[] = [];
      if (!objectClasses.includes('ldappublickey')) {
        changes.push(
          new Change({
            operation: 'add',
            modification: new Attribute({ type: 'objectClass', values: ['ldapPublicKey'] }),
          }),
        );
      }
      if (keys.length > 0) {
        changes.push(
          new Change({
            operation: 'replace',
            modification: new Attribute({ type: 'sshPublicKey', values: keys }),
          }),
        );
      } else if (existingKeys.length > 0) {
        changes.push(
          new Change({
            operation: 'delete',
            modification: new Attribute({ type: 'sshPublicKey', values: [] }),
          }),
        );
      }
      if (changes.length > 0) await client.modify(userDn, changes);
    });
    return keys;
  }
}
