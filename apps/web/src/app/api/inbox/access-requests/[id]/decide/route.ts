import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { decideAccessRequest, getAccessRequest, pushNotification } from '@/lib/inbox';
import { LdapDirectoryClient } from '@/lib/ldap';
import { loadGroupAccessRules } from '@/lib/policy';
import { syncAfterMutation } from '@/lib/policy-response';
import { extractClientIp, mutationLimiter } from '@/lib/security';
import { getSessionUser, invalidateLdapProfileCache } from '@/lib/session';
import { requireStepUp } from '@/lib/step-up';

export const dynamic = 'force-dynamic';

const DecideSchema = z
  .object({
    action: z.enum(['approve', 'deny']),
    groupCn: z.string().trim().min(1).max(63).optional(),
    reason: z.string().trim().max(500).optional(),
    currentPassword: z.string().min(1).max(256).optional(),
    code: z.string().trim().min(6).max(16).optional(),
  })
  .strict();

/**
 * Approve = one-click add of the requester to a granting group (the
 * group whose rule covers the requested prefix; admin picks when
 * several grant it), then policy sync. Deny records the decision.
 * Either way the requester gets an in-portal notification.
 */
export async function POST(req: Request, context: { params: Promise<{ id: string }> }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!user.isAdmin) return jsonError('Only administrators can decide access requests.', 403);
  const { id } = await context.params;
  const parsed = await parseJsonBody(req, DecideSchema, { maxBytes: 4096, invalidMessage: 'action is required' });
  if (!parsed.ok) return parsed.response;
  const mut = mutationLimiter.reserve(`mut:${user.username.toLowerCase()}`);
  if (!mut.allowed) {
    return jsonError(
      'Too many requests. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(mut.retryAfterSeconds) },
    );
  }
  const ip = extractClientIp(req, cfg.trustedProxies);

  try {
    const request = await getAccessRequest(id, cfg);
    if (!request) return jsonError('Access request not found', 404);
    if (request.status !== 'pending') return jsonError(`Request already ${request.status}`, 409);

    if (parsed.data.action === 'deny') {
      const decided = await decideAccessRequest(
        id,
        { status: 'denied', decidedBy: user.username, denyReason: parsed.data.reason },
        cfg,
      );
      await pushNotification(
        {
          username: request.username,
          kind: 'access.denied',
          title: `Access to ${request.prefix} was denied`,
          body: parsed.data.reason,
          href: '/nexus',
        },
        cfg,
      ).catch(() => undefined);
      auditFromRequest(
        req,
        ip,
        {
          actor: user.username,
          action: 'access.deny',
          target: request.prefix,
          detail: { requestId: id, requester: request.username },
        },
        cfg,
      );
      return jsonOk({ ok: true, request: decided });
    }

    // Approve: resolve the granting group.
    if (cfg.authMode !== 'ldap') {
      return jsonError('Approving access requests requires LDAP mode (group membership is the grant).', 400);
    }
    const rules = await loadGroupAccessRules(cfg);
    const candidates = rules
      .filter((r) => r.destinations.includes(request.prefix) || r.destinations.includes('*'))
      .map((r) => r.groupCn);
    const groupCn = parsed.data.groupCn || (candidates.length === 1 ? candidates[0] : undefined);
    if (!groupCn) {
      return jsonError(
        candidates.length === 0
          ? 'No group rule grants this prefix yet — create a rule in Groups & ACLs, or pass groupCn explicitly.'
          : 'Several groups grant this prefix — pick one.',
        409,
        { candidates },
      );
    }
    if (cfg.adminGroups.includes(groupCn.toLowerCase())) {
      const stepUp = await requireStepUp(req, user, cfg, 'access.approve_admin_group', parsed.data.currentPassword);
      if (stepUp) return stepUp;
    }
    const ldap = new LdapDirectoryClient(cfg);
    await ldap.setGroupMember(groupCn, request.username, 'add', { actorUsername: user.username });
    invalidateLdapProfileCache(request.username);
    const sync = await syncAfterMutation(cfg, user.username);
    const decided = await decideAccessRequest(
      id,
      { status: 'approved', decidedBy: user.username, grantedGroup: groupCn },
      cfg,
    );
    await pushNotification(
      {
        username: request.username,
        kind: 'access.approved',
        title: `Access to ${request.prefix} approved`,
        body: `You were added to group ${groupCn}.`,
        href: '/nexus',
      },
      cfg,
    ).catch(() => undefined);
    auditFromRequest(
      req,
      ip,
      {
        actor: user.username,
        action: 'access.approve',
        target: request.prefix,
        detail: { requestId: id, requester: request.username, groupCn, policySync: sync.policySync },
      },
      cfg,
    );
    if (sync.errorResponse) return sync.errorResponse;
    return jsonOk({ ok: true, request: decided, groupCn, policySync: sync.policySync, warnings: sync.warnings });
  } catch (err) {
    auditFromRequest(req, ip, { actor: user.username, action: 'access.decide', target: id, outcome: 'failure' }, cfg);
    return errorResponse(err, 'Failed to decide access request', { status: 502, req, allowSafeValidation: true });
  }
}
