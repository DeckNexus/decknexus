import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { loadConfig, type DeckNexusConfig } from './config';
import { HeadscaleClient } from './headscale';
import type { LdapGroupRecord } from './ldap';
import { loadQuarantineMap, userReleaseTag, type QuarantineRecord } from './quarantine';

const CIDR_OR_TARGET_RE = /^(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?:\/[0-9]{1,2})?|tag:[a-z0-9-]+|autogroup:[a-z0-9-]+|\*)$/;
const PORT_SPEC_RE = /^(?:\*|[0-9]{1,5}(?:-[0-9]{1,5})?)$/;

export const GroupAccessRuleSchema = z.object({
  groupCn: z.string().regex(/^[a-zA-Z0-9._-]{1,63}$/),
  destinations: z
    .array(z.string().regex(CIDR_OR_TARGET_RE, 'Invalid destination CIDR, tag, or autogroup'))
    .min(1),
  ports: z.array(z.string().regex(PORT_SPEC_RE, 'Invalid port or port range')).default(['*']),
  description: z.string().max(200).optional(),
});

export type GroupAccessRule = z.infer<typeof GroupAccessRuleSchema>;

export const GroupAccessRulesFileSchema = z.object({
  version: z.literal(1).default(1),
  rules: z.array(GroupAccessRuleSchema).default([]),
});

let groupRulesLock: Promise<unknown> = Promise.resolve();

export function withGroupRulesLock<T>(fn: () => Promise<T>): Promise<T> {
  const next = groupRulesLock.then(fn, fn);
  groupRulesLock = next.catch(() => undefined);
  return next;
}

export async function loadGroupAccessRules(cfg: DeckNexusConfig = loadConfig()): Promise<GroupAccessRule[]> {
  try {
    const raw = await fs.readFile(cfg.groupRulesPath, 'utf8');
    const parsed = GroupAccessRulesFileSchema.parse(JSON.parse(raw));
    return parsed.rules;
  } catch (err: unknown) {
    if (err && typeof err === 'object' && 'code' in err && (err as { code?: string }).code === 'ENOENT') {
      return [];
    }
    throw err;
  }
}

export async function saveGroupAccessRules(
  rules: GroupAccessRule[],
  cfg: DeckNexusConfig = loadConfig()
): Promise<void> {
  const validated = GroupAccessRulesFileSchema.parse({ version: 1, rules });
  await fs.mkdir(path.dirname(cfg.groupRulesPath), { recursive: true, mode: 0o750 });
  const tmpPath = `${cfg.groupRulesPath}.tmp.${process.pid}.${crypto.randomUUID()}`;
  await fs.writeFile(tmpPath, JSON.stringify(validated, null, 2) + '\n', { mode: 0o640 });
  await fs.rename(tmpPath, cfg.groupRulesPath);
}

export interface CompiledHeadscalePolicy {
  groups: Record<string, string[]>;
  tagOwners: Record<string, string[]>;
  acls: Array<{
    action: 'accept';
    src: string[];
    dst: string[];
  }>;
}

/**
 * Compiles Axonwall LDAP posixGroup memberships + DeckNexus group-to-network rules
 * into a deterministic Headscale HuJSON ACL policy.
 */
export function compileHeadscaleAclPolicy(
  ldapGroups: LdapGroupRecord[],
  rules: GroupAccessRule[],
  adminGroups: string[] = ['decknexus-admins', 'axonwall-admin', 'axonwall-admins'],
  quarantineRecords: QuarantineRecord[] = []
): CompiledHeadscalePolicy {
  const groups: Record<string, string[]> = {};
  for (const g of ldapGroups) {
    const key = `group:${g.cn.toLowerCase()}`;
    groups[key] = Array.from(
      new Set(
        g.members
          .map((m) => m.trim().toLowerCase())
          .filter(Boolean)
          .map((m) => (m.includes('@') ? m : `${m}@`))
      )
    ).sort();
  }

  const adminGroupKeys = adminGroups
    .map((g) => `group:${g.toLowerCase()}`)
    .filter((k) => k in groups);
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
    const rTag = userReleaseTag(owner);
    tagOwners[rTag] = tagAdminOwners;
    if (rec.status === 'released') {
      releasedOwners.add(owner);
    }
  }

  const acls: CompiledHeadscalePolicy['acls'] = [
    // Users can always reach their own devices
    {
      action: 'accept',
      src: ['autogroup:member'],
      dst: ['autogroup:self:*'],
    },
  ];

  const sortedReleasedOwners = Array.from(releasedOwners).sort();
  for (const owner of sortedReleasedOwners) {
    const rTag = userReleaseTag(owner);
    acls.push({
      action: 'accept',
      src: [`${owner}@`, rTag],
      dst: [`${rTag}:*`, `${owner}@:*`],
    });
  }

  const releasedTagsForGroup = (groupKey: string): string[] => {
    const members = new Set(groups[groupKey] || []);
    return sortedReleasedOwners
      .filter((owner) => members.has(`${owner}@`))
      .map((owner) => userReleaseTag(owner));
  };

  if (adminGroupKeys.length > 0) {
    const adminReleaseTags = Array.from(
      new Set(adminGroupKeys.flatMap((gk) => releasedTagsForGroup(gk)))
    ).sort();
    acls.push({
      action: 'accept',
      src: [...adminGroupKeys, ...adminReleaseTags],
      dst: ['*:*'],
    });
  }

  for (const rule of rules) {
    const groupKey = `group:${rule.groupCn.toLowerCase()}`;
    const ports = rule.ports.length > 0 ? rule.ports : ['*'];
    const dsts: string[] = [];
    for (const dest of rule.destinations) {
      for (const port of ports) {
        dsts.push(`${dest}:${port}`);
      }
    }
    if (dsts.length > 0) {
      const releaseTags = releasedTagsForGroup(groupKey);
      acls.push({
        action: 'accept',
        src: [groupKey, ...releaseTags],
        dst: dsts,
      });
    }
  }

  return { groups, tagOwners, acls };
}

export async function syncPolicyToHeadscale(
  ldapGroups: LdapGroupRecord[],
  rules: GroupAccessRule[],
  cfg: DeckNexusConfig = loadConfig()
): Promise<CompiledHeadscalePolicy> {
  const quarantineMap = await loadQuarantineMap(cfg).catch(() => ({} as Record<string, QuarantineRecord>));
  const compiled = compileHeadscaleAclPolicy(
    ldapGroups,
    rules,
    cfg.adminGroups,
    Object.values(quarantineMap)
  );
  const jsonText = JSON.stringify(compiled, null, 2) + '\n';

  // Push via Headscale API when API key is configured
  if (cfg.headscaleApiKey) {
    const hs = new HeadscaleClient(cfg);
    await hs.setPolicy(jsonText);
  }

  // Also persist local policy file if path is writable
  if (cfg.headscalePolicyPath) {
    try {
      await fs.mkdir(path.dirname(cfg.headscalePolicyPath), { recursive: true, mode: 0o750 });
      await fs.writeFile(cfg.headscalePolicyPath, jsonText, { mode: 0o640 });
    } catch {
      // Non-fatal if Headscale runs remotely or policy is managed purely via API
    }
  }

  return compiled;
}

export function evaluateUserNetworkAccess(
  userGroups: string[],
  isAdmin: boolean,
  rules: GroupAccessRule[],
  advertisedPrefixes: Array<{ prefix: string; nodeName: string; enabled: boolean }>
) {
  const userGroupSet = new Set(userGroups.map((g) => g.toLowerCase()));
  return advertisedPrefixes.map((route) => {
    const matchingRules = rules.filter(
      (r) =>
        userGroupSet.has(r.groupCn.toLowerCase()) &&
        (r.destinations.includes('*') || r.destinations.includes(route.prefix))
    );
    const granted = isAdmin || matchingRules.length > 0;
    return {
      prefix: route.prefix,
      nodeName: route.nodeName,
      enabled: route.enabled,
      granted,
      grantedBy: isAdmin
        ? ['admin']
        : Array.from(new Set(matchingRules.map((r) => r.groupCn))),
      ports: isAdmin
        ? ['*']
        : Array.from(new Set(matchingRules.flatMap((r) => r.ports))),
    };
  });
}
