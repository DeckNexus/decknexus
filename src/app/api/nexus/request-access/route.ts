import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { notify } from '@/lib/notifications';
import { evaluateUserNetworkAccess, loadGroupAccessRules } from '@/lib/policy';
import { HeadscaleRoutesClient } from '@/lib/routes';
import { extractClientIp, sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { auditEvent, mapAuditOutcome } from '@/lib/audit';

/**
 * §6.5/§7.4 access requests. The existing GET /api/nexus hides restricted
 * networks from non-admins; this endpoint (new file, Slice C) exposes
 * restricted name/prefix only and lets users request access, delivered to
 * admins via the access.requested webhook + audit log.
 */
export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  try {
    const client = new HeadscaleRoutesClient(cfg);
    const [{ routes }, rules] = await Promise.all([
      client.listRoutes(),
      loadGroupAccessRules(cfg),
    ]);
    const subnetRoutes = routes.filter((r) => !r.isExitNode);
    const matrix = evaluateUserNetworkAccess(
      user.groups,
      user.isAdmin,
      rules,
      subnetRoutes.map((r) => ({ prefix: r.prefix, nodeName: r.nodeName, enabled: r.approved }))
    );
    return NextResponse.json(
      {
        granted: matrix.filter((n) => n.granted),
        restricted: matrix
          .filter((n) => !n.granted)
          .map((n) => ({ prefix: n.prefix, nodeName: n.nodeName, enabled: n.enabled })),
      },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to load restricted networks') },
      { status: 502 }
    );
  }
}

const RequestSchema = z.object({
  prefix: z.string().trim().min(3).max(64),
  nodeName: z.string().trim().max(128).optional(),
  reason: z.string().trim().max(500).optional(),
});

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }
  const parsed = RequestSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'prefix is required' }, { status: 400 });
  }

  const delivery = await notify('access.requested', {
    username: user.username,
    email: user.email,
    groups: user.groups,
    prefix: parsed.data.prefix,
    nodeName: parsed.data.nodeName,
    reason: parsed.data.reason,
  });
  auditEvent(
    {
      actor: user.username,
      action: 'access.request',
      target: parsed.data.prefix,
      sourceIp: extractClientIp(req),
      ...mapAuditOutcome(delivery.delivered ? 'ok' : delivery.skipped ? 'no-webhook' : 'delivery-failed'),
    },
    cfg
  );
  return NextResponse.json(
    { ok: true, webhookDelivered: delivery.delivered },
    { status: 202, headers: { 'Cache-Control': 'no-store' } }
  );
}
