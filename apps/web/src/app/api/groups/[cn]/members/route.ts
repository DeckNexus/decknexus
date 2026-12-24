import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import { syncAfterMutation } from '@/lib/policy-response';
import { extractClientIp, mutationLimiter } from '@/lib/security';
import { getSessionUser, invalidateLdapProfileCache } from '@/lib/session';
import { requireStepUp } from '@/lib/step-up';

const MemberSchema = z
  .object({
    username: z.string().trim().min(1).max(63),
    currentPassword: z.string().min(1).max(256).optional(),
    password: z.string().min(1).max(256).optional(),
    totp: z.string().trim().min(1).max(32).optional(),
    force: z.boolean().optional().default(false),
  })
  .strict();

async function handleMemberMutation(req: Request, cn: string, action: 'add' | 'delete') {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (cfg.authMode !== 'ldap') return jsonError('Membership management requires LDAP mode', 400);
  const parsed = await parseJsonBody(req, MemberSchema, {
    maxBytes: 4096,
    invalidMessage: 'Valid username is required',
  });
  if (!parsed.ok) return parsed.response;
  const ip = extractClientIp(req, cfg);

  // Admins manage any group; delegated creators manage groups they belong
  // to (scoped member management, §4.6) but never admin groups.
  const ldap = new LdapDirectoryClient(cfg);
  let authorized = user.isAdmin;
  if (!authorized && cfg.groupCreationPolicy === 'delegated' && !cfg.adminGroups.includes(cn.toLowerCase())) {
    const groups = await ldap.listGroups().catch(() => []);
    const group = groups.find((g) => g.cn.toLowerCase() === cn.toLowerCase());
    authorized = Boolean(group?.members.some((m) => m.toLowerCase() === user.username.toLowerCase()));
  }
  if (!authorized) return jsonError('Only administrators can modify group membership', 403);

  // force:true bypasses policy guardrails — admin + step-up only, never
  // delegated group managers (Plan II P2-6).
  if (parsed.data.force && !user.isAdmin) {
    return jsonError('Only administrators can force policy sync past guardrails', 403);
  }
  const isAdminGroup = cfg.adminGroups.includes(cn.toLowerCase());
  if (parsed.data.force || isAdminGroup) {
    // Adding to (or removing from) an admin group is privilege escalation
    // surface: step-up either direction.
    const stepUpAction = parsed.data.force
      ? 'group.member_force_sync'
      : action === 'add'
        ? 'group.member_add_admin'
        : 'group.member_remove_admin';
    const stepUp = await requireStepUp(
      req,
      user,
      cfg,
      stepUpAction,
      parsed.data.currentPassword ?? parsed.data.password,
      parsed.data.totp,
    );
    if (stepUp) return stepUp;
  }
  const mut = mutationLimiter.reserve(`mut:${user.username.toLowerCase()}`);
  if (!mut.allowed) {
    return jsonError(
      'Too many requests. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(mut.retryAfterSeconds) },
    );
  }

  try {
    await ldap.setGroupMember(cn, parsed.data.username, action, { actorUsername: user.username });
    invalidateLdapProfileCache(parsed.data.username);
    auditFromRequest(
      req,
      ip,
      {
        actor: user.username,
        action: action === 'add' ? 'group.member_add' : 'group.member_remove',
        target: cn,
        detail: { member: parsed.data.username },
      },
      cfg,
    );
    const sync = await syncAfterMutation(cfg, user.username, { force: parsed.data.force });
    if (sync.errorResponse) return sync.errorResponse;
    return jsonOk({ ok: true, policySync: sync.policySync, warnings: sync.warnings });
  } catch (err) {
    auditFromRequest(
      req,
      ip,
      {
        actor: user.username,
        action: action === 'add' ? 'group.member_add' : 'group.member_remove',
        target: cn,
        outcome: 'failure',
        detail: { member: parsed.data.username },
      },
      cfg,
    );
    return errorResponse(err, 'Membership update failed', { status: 400, req, allowSafeValidation: true });
  }
}

export async function POST(req: Request, context: { params: Promise<{ cn: string }> }) {
  const { cn } = await context.params;
  return handleMemberMutation(req, cn, 'add');
}

export async function DELETE(req: Request, context: { params: Promise<{ cn: string }> }) {
  const { cn } = await context.params;
  return handleMemberMutation(req, cn, 'delete');
}
