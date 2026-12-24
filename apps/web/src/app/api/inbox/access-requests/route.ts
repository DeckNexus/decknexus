import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { createAccessRequest, markAccessRequestWebhook, pushNotification } from '@/lib/inbox';
import { LdapDirectoryClient } from '@/lib/ldap';
import { notify } from '@/lib/notifications';
import { extractClientIp, mutationLimiter } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

export const dynamic = 'force-dynamic';

const RequestSchema = z
  .object({
    prefix: z.string().trim().min(3).max(64),
    nodeName: z.string().trim().max(128).optional(),
    reason: z.string().trim().max(500).optional(),
  })
  .strict();

/**
 * Stored access request (Plan II §4.3): persisted first, webhook second.
 * Success means stored — the response says explicitly whether the
 * webhook also delivered, so the UI never toasts a false success.
 */
export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  const parsed = await parseJsonBody(req, RequestSchema, { maxBytes: 4096, invalidMessage: 'prefix is required' });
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
    const { request, duplicate } = await createAccessRequest(
      {
        username: user.username,
        prefix: parsed.data.prefix,
        nodeName: parsed.data.nodeName,
        reason: parsed.data.reason,
      },
      cfg,
    );
    let webhookDelivered = false;
    if (!duplicate) {
      const delivery = await notify('access.requested', {
        username: user.username,
        email: user.email,
        groups: user.groups,
        prefix: parsed.data.prefix,
        nodeName: parsed.data.nodeName,
        reason: parsed.data.reason,
        requestId: request.id,
      });
      webhookDelivered = delivery.delivered;
      await markAccessRequestWebhook(request.id, webhookDelivered, cfg).catch(() => undefined);
      // In-portal notification to every admin (best-effort).
      if (cfg.authMode === 'ldap') {
        const groups = await new LdapDirectoryClient(cfg).listGroups().catch(() => []);
        const admins = new Set(
          groups.filter((g) => cfg.adminGroups.includes(g.cn.toLowerCase())).flatMap((g) => g.members),
        );
        for (const admin of admins) {
          await pushNotification(
            {
              username: admin,
              kind: 'access.requested',
              title: `${user.username} requested access to ${parsed.data.prefix}`,
              body: parsed.data.reason,
              href: '/inbox',
            },
            cfg,
          ).catch(() => undefined);
        }
      }
    }
    auditFromRequest(
      req,
      ip,
      {
        actor: user.username,
        action: 'access.request',
        target: parsed.data.prefix,
        detail: { requestId: request.id, duplicate, webhookDelivered, stored: true },
      },
      cfg,
    );
    return jsonOk({ ok: true, stored: true, duplicate, webhookDelivered, request }, duplicate ? 200 : 201);
  } catch (err) {
    return errorResponse(err, 'Failed to store access request', { status: 502, req });
  }
}
