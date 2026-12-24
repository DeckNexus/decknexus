import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { z } from 'zod';
import { audit } from './audit';
import { type DeckNexusConfig, loadConfig } from './config';
import { HeadscaleClient } from './headscale';
import { isValidHeadscaleTag } from './ident';
import type { LdapGroupRecord } from './ldap';
import { logger } from './logger';
import { incCounter, recordPolicySync } from './metrics';
import { loadQuarantineMap, type QuarantineRecord, userReleaseTag } from './quarantine';
import { loadJsonState, saveJsonState, withKeyedLock } from './state-file';

/**
 * Headscale ACL policy compilation + sync (WS1 §4.1-§4.4).
 * DeckNexus owns the whole Headscale policy (plan Q2): sync replaces it,
 * but only after snapshotting the live policy and passing shrink/admin
 * guardrails. Failures surface and set a persisted dirty flag that the
 * reconciler retries until live == compiled.
 */

export const MAX_DESTINATIONS = 64;
export const MAX_PORTS = 32;
export const MAX_RULES = 256;

export function isValidDestination(dest: string): boolean {
  if (dest === '*') return true;
  if (dest.startsWith('tag:')) return isValidHeadscaleTag(dest);
  if (/^autogroup:[a-z0-9-]+$/.test(dest)) return true;
  const [addr, prefixRaw, ...rest] = dest.split('/');
  if (rest.length > 0 || !addr) return false;
  const family = net.isIP(addr);
  if (family === 0) return false;
  if (prefixRaw === undefined) return true;
  if (!/^\d{1,3}$/.test(prefixRaw)) return false;
  const prefix = Number.parseInt(prefixRaw, 10);
  return family === 4 ? prefix <= 32 : prefix <= 128;
}

export function isValidPortSpec(spec: string): boolean {
  if (spec === '*') return true;
  const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(spec);
  if (!m) return false;
  const lo = Number.parseInt(m[1], 10);
  const hi = m[2] ? Number.parseInt(m[2], 10) : lo;
  return lo >= 1 && hi <= 65535 && lo <= hi;
}

export const GroupAccessRuleSchema = z.object({
  groupCn: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/),
  destinations: z
    .array(z.string().refine(isValidDestination, 'Invalid destination CIDR, tag, or autogroup'))
    .min(1)
    .max(MAX_DESTINATIONS),
  ports: z.array(z.string().refine(isValidPortSpec, 'Invalid port or port range')).max(MAX_PORTS).default(['*']),
  description: z.string().max(200).optional(),
});
export type GroupAccessRule = z.infer<typeof GroupAccessRuleSchema>;

export const GroupAccessRulesFileSchema = z.object({
  version: z.literal(1).default(1),
  rules: z.array(GroupAccessRuleSchema).max(MAX_RULES).default([]),
});

const WILDCARD_DESTINATIONS = new Set(['*', 'autogroup:admin', 'tag:quarantined', 'tag:axonwall-router']);

/** Non-blocking warnings for semantically valid but dangerous rules. */
export function groupAccessRuleWarnings(rule: GroupAccessRule): string[] {
  const warnings: string[] = [];
  for (const dest of rule.destinations) {
    if (WILDCARD_DESTINATIONS.has(dest)) {
      warnings.push(`destination "${dest}" is a wildcard/high-privilege target`);
    }
    if (dest === '0.0.0.0/0' || dest === '::/0') {
      warnings.push(`destination "${dest}" matches all addresses`);
    }
  }
  if (rule.ports.includes('*')) warnings.push('all ports (*) are allowed');
  return warnings;
}

export function withGroupRulesLock<T>(fn: () => Promise<T>): Promise<T> {
  return withKeyedLock('group-rules', fn);
}

/** Fail-closed: ENOENT = no rules, corrupt throws StateLoadError. */
export async function loadGroupAccessRules(cfg: DeckNexusConfig = loadConfig()): Promise<GroupAccessRule[]> {
  const data = await loadJsonState(cfg.groupRulesPath, GroupAccessRulesFileSchema, {
    version: 1 as const,
    rules: [],
  });
  return data.rules;
}

export async function saveGroupAccessRules(
  rules: GroupAccessRule[],
  cfg: DeckNexusConfig = loadConfig(),
): Promise<void> {
  const validated = GroupAccessRulesFileSchema.parse({ version: 1, rules });
  await saveJsonState(cfg.groupRulesPath, validated);
}

export interface CompiledHeadscalePolicy {
  groups: Record<string, string[]>;
  tagOwners: Record<string, string[]>;
  acls: Array<{ action: 'accept'; src: string[]; dst: string[] }>;
}

const VALID_CN_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/;
const VALID_MEMBER_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/;

export function compileHeadscaleAclPolicyWithWarnings(
  ldapGroups: LdapGroupRecord[],
  rules: GroupAccessRule[],
  adminGroups: string[] = ['decknexus-admins', 'axonwall-admin', 'axonwall-admins'],
  quarantineRecords: QuarantineRecord[] = [],
  opts: { excludeMembers?: ReadonlySet<string> } = {},
): { policy: CompiledHeadscalePolicy; warnings: string[] } {
  const warnings: string[] = [];
  const groups: Record<string, string[]> = {};
  for (const g of ldapGroups) {
    if (!VALID_CN_RE.test(g.cn)) {
      warnings.push(`skipping LDAP group with invalid cn "${g.cn}"`);
      continue;
    }
    const key = `group:${g.cn.toLowerCase()}`;
    if (key in groups) {
      warnings.push(`duplicate LDAP group cn (case-variant) "${g.cn}"; keeping first`);
      continue;
    }
    const members: string[] = [];
    for (const m of g.members) {
      const trimmed = m.trim().toLowerCase();
      // A uid containing '@' (other than the Headscale trailing form)
      // cannot be represented in the policy; silently skipping it would
      // quietly strip that user's access, so fail the whole sync loudly
      // for an operator to fix the directory entry (Plan II P3).
      if (trimmed.includes('@') && !/^[^@]+@$/.test(trimmed)) {
        throw new Error(
          `LDAP member uid "${m}" in group ${g.cn} contains '@' and cannot be represented in Headscale policy; rename the account or remove it from the group`,
        );
      }
      const clean = trimmed.replace(/@$/, '');
      if (!VALID_MEMBER_RE.test(clean)) {
        warnings.push(`skipping invalid member "${m}" in group ${g.cn}`);
        continue;
      }
      // Disabled accounts are excluded from the compiled policy so
      // disabling revokes network access without destroying group
      // membership (re-enable restores it). Plan II P1-3.
      if (opts.excludeMembers?.has(clean)) {
        warnings.push(`excluding disabled member "${clean}" in group ${g.cn}`);
        continue;
      }
      members.push(`${clean}@`);
    }
    groups[key] = Array.from(new Set(members)).sort();
  }

  const adminGroupKeys = adminGroups.map((g) => `group:${g.toLowerCase()}`).filter((k) => k in groups);
  const tagAdminOwners = adminGroupKeys.length > 0 ? adminGroupKeys : ['autogroup:admin'];
  const tagOwners: Record<string, string[]> = {
    'tag:axonwall-router': tagAdminOwners,
    'tag:quarantined': tagAdminOwners,
    'tag:watchtalk-server': tagAdminOwners,
    'tag:eluvix-gateway': tagAdminOwners,
  };

  const releasedOwners = new Set<string>();
  for (const rec of quarantineRecords) {
    if (!rec.originalOwner) continue;
    const owner = rec.originalOwner.trim().toLowerCase();
    if (!owner || owner === 'tagged-devices') continue;
    if (!VALID_MEMBER_RE.test(owner)) {
      warnings.push(`skipping quarantine record with invalid owner "${rec.originalOwner}"`);
      continue;
    }
    tagOwners[userReleaseTag(owner)] = tagAdminOwners;
    if (rec.status === 'released') releasedOwners.add(owner);
  }

  const acls: CompiledHeadscalePolicy['acls'] = [
    { action: 'accept', src: ['autogroup:member'], dst: ['autogroup:self:*'] },
  ];
  const sortedReleasedOwners = Array.from(releasedOwners).sort();
  for (const owner of sortedReleasedOwners) {
    const rTag = userReleaseTag(owner);
    acls.push({ action: 'accept', src: [`${owner}@`, rTag], dst: [`${rTag}:*`, `${owner}@:*`] });
  }
  const releasedTagsForGroup = (groupKey: string): string[] => {
    const members = new Set(groups[groupKey] || []);
    return sortedReleasedOwners.filter((o) => members.has(`${o}@`)).map((o) => userReleaseTag(o));
  };

  if (adminGroupKeys.length > 0) {
    const adminReleaseTags = Array.from(new Set(adminGroupKeys.flatMap(releasedTagsForGroup))).sort();
    acls.push({ action: 'accept', src: [...adminGroupKeys, ...adminReleaseTags], dst: ['*:*'] });
  }

  for (const rule of rules.slice(0, MAX_RULES)) {
    const parsed = GroupAccessRuleSchema.safeParse(rule);
    if (!parsed.success) {
      warnings.push(`skipping invalid access rule for group "${rule.groupCn}"`);
      continue;
    }
    const groupKey = `group:${rule.groupCn.toLowerCase()}`;
    if (!(groupKey in groups)) {
      warnings.push(`access rule references unknown group "${rule.groupCn}"; ACL emitted without group definition`);
    }
    const ports = rule.ports.length > 0 ? rule.ports : ['*'];
    const dsts: string[] = [];
    for (const dest of rule.destinations) {
      for (const port of ports) {
        // IPv6 destinations are bracketed so the port separator is
        // unambiguous: [fd00::/8]:443, [::1]:*.
        const isIpv6 = dest.includes(':') && !dest.startsWith('tag:') && !dest.startsWith('autogroup:');
        dsts.push(isIpv6 ? `[${dest}]:${port}` : `${dest}:${port}`);
      }
    }
    if (dsts.length > 0) {
      acls.push({ action: 'accept', src: [groupKey, ...releasedTagsForGroup(groupKey)], dst: dsts });
    }
  }

  return { policy: { groups, tagOwners, acls }, warnings };
}

export function compileHeadscaleAclPolicy(
  ldapGroups: LdapGroupRecord[],
  rules: GroupAccessRule[],
  adminGroups: string[] = ['decknexus-admins', 'axonwall-admin', 'axonwall-admins'],
  quarantineRecords: QuarantineRecord[] = [],
  opts: { excludeMembers?: ReadonlySet<string> } = {},
): CompiledHeadscalePolicy {
  return compileHeadscaleAclPolicyWithWarnings(ldapGroups, rules, adminGroups, quarantineRecords, opts).policy;
}

export function policyHash(policy: CompiledHeadscalePolicy): string {
  return crypto.createHash('sha256').update(JSON.stringify(policy)).digest('hex');
}

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== undefined)
      .sort(([a], [b]) => a.localeCompare(b));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonical(v)}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

export function parsePolicyText(raw: string): CompiledHeadscalePolicy | null {
  if (!raw.trim()) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<CompiledHeadscalePolicy>;
    return {
      groups: parsed.groups ?? {},
      tagOwners: parsed.tagOwners ?? {},
      acls: parsed.acls ?? [],
    };
  } catch {
    return null; // HuJSON with comments etc.: snapshot-only, no diff/guardrail math
  }
}

export interface PolicyDiff {
  addedGroups: string[];
  removedGroups: string[];
  addedAcls: string[];
  removedAcls: string[];
  foreignSections: string[];
  currentParseable: boolean;
}

export function computePolicyDiff(currentRaw: string, compiled: CompiledHeadscalePolicy): PolicyDiff {
  const current = parsePolicyText(currentRaw);
  if (!current) {
    return {
      addedGroups: Object.keys(compiled.groups),
      removedGroups: [],
      addedAcls: compiled.acls.map((a) => canonical(a)),
      removedAcls: [],
      foreignSections: [],
      currentParseable: false,
    };
  }
  let foreignSections: string[] = [];
  try {
    const rawObj = JSON.parse(currentRaw) as Record<string, unknown>;
    foreignSections = Object.keys(rawObj).filter((k) => !['groups', 'tagOwners', 'acls'].includes(k));
  } catch {
    foreignSections = [];
  }
  const curAcls = new Set(current.acls.map((a) => canonical(a)));
  const newAcls = new Set(compiled.acls.map((a) => canonical(a)));
  return {
    addedGroups: Object.keys(compiled.groups).filter((k) => !(k in current.groups)),
    removedGroups: Object.keys(current.groups).filter((k) => !(k in compiled.groups)),
    addedAcls: [...newAcls].filter((a) => !curAcls.has(a)),
    removedAcls: [...curAcls].filter((a) => !newAcls.has(a)),
    foreignSections,
    currentParseable: true,
  };
}

const PolicyDirtySchema = z.object({
  since: z.string(),
  reason: z.string(),
  hash: z.string().optional(),
});

export async function markPolicyDirty(cfg: DeckNexusConfig, reason: string, hash?: string): Promise<void> {
  await saveJsonState(cfg.policyDirtyPath, { since: new Date().toISOString(), reason, hash }).catch((err) =>
    logger.error('failed to persist policy-dirty flag', { error: err }),
  );
  incCounter('decknexus_policy_sync_drift_total');
}

export async function clearPolicyDirty(cfg: DeckNexusConfig): Promise<void> {
  await fs.rm(cfg.policyDirtyPath, { force: true }).catch(() => undefined);
}

export async function readPolicyDirty(
  cfg: DeckNexusConfig = loadConfig(),
): Promise<{ since: string; reason: string; hash?: string } | null> {
  try {
    return await loadJsonState(cfg.policyDirtyPath, PolicyDirtySchema, null as never);
  } catch {
    return { since: 'unknown', reason: 'policy-dirty flag unreadable' };
  }
}

export class PolicySyncError extends Error {
  readonly compiled: CompiledHeadscalePolicy;
  constructor(message: string, compiled: CompiledHeadscalePolicy) {
    super(message);
    this.name = 'PolicySyncError';
    this.compiled = compiled;
  }
}

export interface PolicySyncResult {
  compiled: CompiledHeadscalePolicy;
  hash: string;
  pushed: boolean;
  policySync: 'ok' | 'disabled' | 'unchanged';
  warnings: string[];
  diff?: PolicyDiff;
}

async function snapshotCurrentPolicy(cfg: DeckNexusConfig, currentRaw: string): Promise<void> {
  if (!currentRaw.trim()) return;
  await fs.mkdir(cfg.policySnapshotDir, { recursive: true, mode: 0o750 });
  const name = `policy-${new Date().toISOString().replace(/[:.]/g, '-')}.hujson`;
  // Snapshot dir is operator configuration only (cfg.policySnapshotDir,
  // resolved absolute in config.ts); name is a generated timestamp.
  // codeql[js/http-to-file-access]
  await fs.writeFile(path.join(cfg.policySnapshotDir, name), currentRaw, { mode: 0o640, flag: 'wx' });
  const entries = (await fs.readdir(cfg.policySnapshotDir)).filter((e) => e.startsWith('policy-')).sort();
  for (const stale of entries.slice(0, Math.max(0, entries.length - 20))) {
    await fs.rm(path.join(cfg.policySnapshotDir, stale), { force: true }).catch(() => undefined);
  }
}

export async function syncPolicyToHeadscale(
  ldapGroups: LdapGroupRecord[],
  rules: GroupAccessRule[],
  cfg: DeckNexusConfig = loadConfig(),
  opts: {
    actor?: string;
    force?: boolean;
    hsClient?: HeadscaleClient;
    excludeMembers?: ReadonlySet<string>;
  } = {},
): Promise<PolicySyncResult> {
  // Keyed lock: concurrent mutations + the reconciler must not interleave
  // snapshot/guardrail/push sequences (Plan II P2-11).
  try {
    const result = await withKeyedLock('policy-sync', () => syncPolicyToHeadscaleLocked(ldapGroups, rules, cfg, opts));
    // 'disabled' (no Headscale key) is neither success nor failure and
    // must not stamp last-success; 'unchanged' is a successful reconcile.
    if (result.policySync !== 'disabled') recordPolicySync('success');
    return result;
  } catch (err) {
    recordPolicySync('failure');
    throw err;
  }
}

async function syncPolicyToHeadscaleLocked(
  ldapGroups: LdapGroupRecord[],
  rules: GroupAccessRule[],
  cfg: DeckNexusConfig,
  opts: {
    actor?: string;
    force?: boolean;
    hsClient?: HeadscaleClient;
    excludeMembers?: ReadonlySet<string>;
  },
): Promise<PolicySyncResult> {
  const quarantineMap = await loadQuarantineMap(cfg); // fail-closed (§4.2)
  const { policy: compiled, warnings } = compileHeadscaleAclPolicyWithWarnings(
    ldapGroups,
    rules,
    cfg.adminGroups,
    Object.values(quarantineMap),
    { excludeMembers: opts.excludeMembers },
  );
  for (const w of warnings) logger.warn('policy compile warning', { warning: w });
  const hash = policyHash(compiled);
  const jsonText = JSON.stringify(compiled, null, 2) + '\n';

  const writeLocal = async () => {
    if (!cfg.headscalePolicyPath) return;
    try {
      // Path is operator configuration only (cfg.headscalePolicyPath,
      // resolved absolute in config.ts); content is the compiled policy
      // (group names/CIDRs already semantically validated in the compiler).
      // Written atomically via a fresh O_EXCL temp file + rename.
      await fs.mkdir(path.dirname(cfg.headscalePolicyPath), { recursive: true, mode: 0o750 });
      const tmpPath = `${cfg.headscalePolicyPath}.tmp.${process.pid}.${crypto.randomUUID()}`;
      // codeql[js/http-to-file-access]
      await fs.writeFile(tmpPath, jsonText, { mode: 0o640, flag: 'wx' });
      await fs.rename(tmpPath, cfg.headscalePolicyPath);
    } catch (err) {
      logger.warn('failed to write local policy file', { error: err });
    }
  };

  if (!cfg.headscaleApiKey) {
    await writeLocal();
    logger.warn('policy sync disabled: no Headscale API key', { policySync: 'disabled', hash });
    audit(
      {
        actor: opts.actor ?? 'system',
        action: 'policy.sync',
        outcome: 'denied',
        detail: { policySync: 'disabled', hash },
      },
      cfg,
    );
    return { compiled, hash, pushed: false, policySync: 'disabled', warnings };
  }

  const hs = opts.hsClient ?? new HeadscaleClient(cfg);
  try {
    // Fail closed: a getPolicy failure must NOT look like an empty live
    // policy — that skipped the snapshot + shrink/admin guardrails and
    // pushed blind (Plan II P1-2). The error lands in the catch below,
    // marks dirty, and the reconciler retries. A genuinely empty policy
    // ('') still flows through as empty.
    const currentRaw = await hs.getPolicy();
    const current = parsePolicyText(currentRaw);
    const diff = computePolicyDiff(currentRaw, compiled);

    if (current && canonical(current) === canonical(compiled)) {
      await clearPolicyDirty(cfg);
      await writeLocal();
      return { compiled, hash, pushed: false, policySync: 'unchanged', warnings, diff };
    }

    if (current && !opts.force) {
      const adminKeys = cfg.adminGroups.map((g) => `group:${g.toLowerCase()}`);
      const droppedAdmin = adminKeys.filter((k) => k in current.groups && !(k in compiled.groups));
      const currentTotal = Object.keys(current.groups).length + current.acls.length;
      const compiledTotal = Object.keys(compiled.groups).length + compiled.acls.length;
      const shrinkRefused = currentTotal > 0 && compiledTotal < currentTotal * (1 - cfg.policyShrinkThreshold);
      if (droppedAdmin.length > 0 || shrinkRefused) {
        const reason =
          droppedAdmin.length > 0
            ? `compiled policy drops admin group(s): ${droppedAdmin.join(', ')}`
            : `compiled policy shrinks from ${currentTotal} to ${compiledTotal} entries (threshold ${cfg.policyShrinkThreshold})`;
        await markPolicyDirty(cfg, `guardrail refused push: ${reason}`, hash);
        audit(
          { actor: opts.actor ?? 'system', action: 'policy.sync', outcome: 'denied', detail: { reason, hash } },
          cfg,
        );
        throw new PolicySyncError(
          `Policy push refused by guardrail: ${reason}. Use force override if intended.`,
          compiled,
        );
      }
      if (diff.foreignSections.length > 0) {
        warnings.push(
          `live policy has foreign sections (${diff.foreignSections.join(', ')}) that DeckNexus whole-policy ownership will remove`,
        );
      }
    }

    await snapshotCurrentPolicy(cfg, currentRaw);
    await hs.setPolicy(jsonText);
    await clearPolicyDirty(cfg);
    await writeLocal();
    audit(
      {
        actor: opts.actor ?? 'system',
        action: 'policy.sync',
        detail: { hash, previousHash: current ? policyHash(current) : null, warnings },
      },
      cfg,
    );
    return { compiled, hash, pushed: true, policySync: 'ok', warnings, diff };
  } catch (err) {
    if (err instanceof PolicySyncError) throw err;
    const reason = err instanceof Error ? err.message : String(err);
    await markPolicyDirty(cfg, reason, hash);
    audit({ actor: opts.actor ?? 'system', action: 'policy.sync', outcome: 'failure', detail: { hash, reason } }, cfg);
    throw new PolicySyncError(`Policy sync to Headscale failed: ${reason}`, compiled);
  }
}

/** Dry-run diff for the admin policy-diff endpoint (§4.4). */
export async function policyDiffForCurrentState(
  ldapGroups: LdapGroupRecord[],
  rules: GroupAccessRule[],
  cfg: DeckNexusConfig = loadConfig(),
  hsClient?: HeadscaleClient,
  opts: { excludeMembers?: ReadonlySet<string> } = {},
): Promise<{ compiled: CompiledHeadscalePolicy; hash: string; warnings: string[]; diff: PolicyDiff; dirty: unknown }> {
  const quarantineMap = await loadQuarantineMap(cfg);
  const { policy: compiled, warnings } = compileHeadscaleAclPolicyWithWarnings(
    ldapGroups,
    rules,
    cfg.adminGroups,
    Object.values(quarantineMap),
    { excludeMembers: opts.excludeMembers },
  );
  let currentRaw = '';
  if (cfg.headscaleApiKey) {
    const hs = hsClient ?? new HeadscaleClient(cfg);
    currentRaw = await hs.getPolicy();
  }
  return {
    compiled,
    hash: policyHash(compiled),
    warnings,
    diff: computePolicyDiff(currentRaw, compiled),
    dirty: await readPolicyDirty(cfg),
  };
}

let reconcilerTimer: ReturnType<typeof setInterval> | null = null;

/** Periodic dirty-policy reconciler (plan §4.1): 60s + on startup. */
export function startPolicyReconciler(cfg: DeckNexusConfig = loadConfig()): void {
  if (reconcilerTimer) return;
  const tick = async () => {
    try {
      // Standalone mode has no directory to compile groups from; pushing
      // an empty-group policy would wipe live access. Refuse outright —
      // standalone rule updates surface policySync:'disabled' instead.
      if (cfg.authMode === 'standalone') return;
      const dirty = await readPolicyDirty(cfg);
      if (!dirty || !cfg.headscaleApiKey) return;
      const rules = await loadGroupAccessRules(cfg);
      const { LdapDirectoryClient } = await import('./ldap');
      const { listLdapUsers } = await import('./users-admin');
      const [groups, users] = await Promise.all([new LdapDirectoryClient(cfg).listGroups(), listLdapUsers(cfg)]);
      const excludeMembers = new Set(users.filter((u) => u.disabled).map((u) => u.username.toLowerCase()));
      await syncPolicyToHeadscale(groups, rules, cfg, { actor: 'reconciler', excludeMembers });
      logger.info('policy reconciler cleared dirty flag', {});
    } catch (err) {
      logger.warn('policy reconciler tick failed; will retry', { error: err });
    }
  };
  reconcilerTimer = setInterval(() => void tick(), 60_000);
  reconcilerTimer.unref?.();
  void tick();
}

export function evaluateUserNetworkAccess(
  userGroups: string[],
  isAdmin: boolean,
  rules: GroupAccessRule[],
  advertisedPrefixes: Array<{ prefix: string; nodeName: string; enabled: boolean }>,
) {
  const userGroupSet = new Set(userGroups.map((g) => g.toLowerCase()));
  return advertisedPrefixes.map((route) => {
    const matchingRules = rules.filter(
      (r) =>
        userGroupSet.has(r.groupCn.toLowerCase()) &&
        (r.destinations.includes('*') || r.destinations.includes(route.prefix)),
    );
    const granted = isAdmin || matchingRules.length > 0;
    return {
      prefix: route.prefix,
      nodeName: route.nodeName,
      enabled: route.enabled,
      granted,
      grantedBy: isAdmin ? ['admin'] : Array.from(new Set(matchingRules.map((r) => r.groupCn))),
      ports: isAdmin ? ['*'] : Array.from(new Set(matchingRules.flatMap((r) => r.ports))),
    };
  });
}
