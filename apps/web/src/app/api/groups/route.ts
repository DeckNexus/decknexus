import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import { loadGroupAccessRules } from '@/lib/policy';
import { syncAfterMutation } from '@/lib/policy-response';
import { extractClientIp, groupCreateLimiter, mutationLimiter } from '@/lib/security';
import { getSessionUser, invalidateLdapProfileCache } from '@/lib/session';

const CreateGroupSchema = z
  .object({
    cn: z.string().trim().min(2).max(63),
    description: z.string().trim().max(200).optional(),
  })
  .strict();

export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  try {
    const allRules = await loadGroupAccessRules(cfg); // fail-closed
    if (cfg.authMode !== 'ldap') {
      const visibleGroups = user.groups.map((cn) => ({ cn, dn: '', members: [user.username] }));
      const visibleRules = user.isAdmin
        ? allRules
        : allRules.filter((r) => user.groups.some((g) => g.toLowerCase() === r.groupCn.toLowerCase()));
      return jsonOk({
        groups: visibleGroups,
        rules: visibleRules,
        canCreateGroup: false,
        canManageGroups: user.isAdmin,
      });
    }
    const allGroups = await new LdapDirectoryClient(cfg).listGroups();
    const caller = user.username.toLowerCase();
    const groups = user.isAdmin
      ? allGroups
      : allGroups
          .filter((g) => g.members.some((m) => m.toLowerCase() === caller))
          .map((g) => ({ ...g, members: [user.username] }));
    const visibleGroupNames = new Set(groups.map((g) => g.cn.toLowerCase()));
    const rules = user.isAdmin ? allRules : allRules.filter((r) => visibleGroupNames.has(r.groupCn.toLowerCase()));
    const canCreateGroup =
      cfg.groupCreationPolicy === 'delegated' || (cfg.groupCreationPolicy === 'admins' && user.isAdmin);
    return jsonOk({ groups, rules, canCreateGroup, canManageGroups: user.isAdmin });
  } catch (err) {
    return errorResponse(err, 'Failed to list groups', { status: 502 });
  }
}

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (cfg.authMode !== 'ldap') return jsonError('Group management requires LDAP mode', 400);
  const allowed = cfg.groupCreationPolicy === 'delegated' || (cfg.groupCreationPolicy === 'admins' && user.isAdmin);
  if (!allowed) return jsonError('Group creation is restricted by policy', 403);
  const parsed = await parseJsonBody(req, CreateGroupSchema, {
    maxBytes: 4096,
    invalidMessage: 'Valid group name is required',
  });
  if (!parsed.ok) return parsed.response;
  const ip = extractClientIp(req, cfg.trustedProxies);

  const mut = mutationLimiter.reserve(`mut:${user.username.toLowerCase()}`);
  if (!mut.allowed) {
    return jsonError(
      'Too many requests. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(mut.retryAfterSeconds) },
    );
  }
  if (!user.isAdmin) {
    const quota = groupCreateLimiter.reserve(`groupcreate:${user.username.toLowerCase()}`);
    if (!quota.allowed) {
      return jsonError(
        'Group creation quota reached. Please wait before creating more groups.',
        429,
        {},
        { 'Retry-After': String(quota.retryAfterSeconds) },
      );
    }
  }

  try {
    const ldap = new LdapDirectoryClient(cfg);
    // Creator becomes a member (delegated ownership, §4.6) instead of an orphan group.
    const group = await ldap.createGroup(parsed.data.cn, parsed.data.description, user.username);
    invalidateLdapProfileCache();
    auditFromRequest(req, ip, { actor: user.username, action: 'group.create', target: group.cn }, cfg);
    const sync = await syncAfterMutation(cfg, user.username);
    if (sync.errorResponse) return sync.errorResponse;
    return jsonOk({ group, policySync: sync.policySync, warnings: sync.warnings }, 201);
  } catch (err) {
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'group.create', target: parsed.data.cn, outcome: 'failure' },
      cfg,
    );
    return errorResponse(err, 'Failed to create group', { status: 400, req, allowSafeValidation: true });
  }
}
