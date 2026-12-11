import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { notify } from '@/lib/notifications';
import { HeadscaleRoutesClient } from '@/lib/routes';
import { extractClientIp, sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { auditEvent, mapAuditOutcome } from '@/lib/audit';

/**
 * §7.1 subnet-route / exit-node approval.
 * GET: admins see every route + pending queue; non-admins see approved
 * exit nodes (available to use) + routes on their own nodes.
 * POST (admin): { nodeId, prefix, action: 'approve' | 'reject' }.
 */
export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  try {
    const client = new HeadscaleRoutesClient(cfg);
    const { routes, pending, exitNodes } = await client.listRoutes();
    if (user.isAdmin) {
      return NextResponse.json(
        { routes, pending, exitNodes, isAdmin: true },
        { headers: { 'Cache-Control': 'no-store' } }
      );
    }
    const me = user.username.toLowerCase();
    return NextResponse.json(
      {
        routes: routes.filter((r) => r.owner.toLowerCase() === me),
        pending: pending.filter((r) => r.owner.toLowerCase() === me),
        exitNodes: exitNodes.filter((e) => e.approved),
        isAdmin: false,
      },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to query Headscale routes') },
      { status: 502 }
    );
  }
}

const PostSchema = z.object({
  nodeId: z.string().regex(/^\d+$/),
  prefix: z.string().trim().min(3).max(64),
  action: z.enum(['approve', 'reject']),
});

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (!user.isAdmin) {
    return NextResponse.json(
      { error: 'Only administrators can approve or reject routes.' },
      { status: 403 }
    );
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }
  const parsed = PostSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'nodeId, prefix, and action (approve|reject) are required' },
      { status: 400 }
    );
  }

  const ip = extractClientIp(req);
  try {
    const client = new HeadscaleRoutesClient(cfg);
    const result = await client.approveOrRejectRoute(
      parsed.data.nodeId,
      parsed.data.prefix,
      parsed.data.action
    );
    auditEvent(
      {
        actor: user.username,
        action: `route.${parsed.data.action}`,
        target: `${result.nodeId}:${result.prefix}`,
        sourceIp: ip,
        ...mapAuditOutcome('ok'),
      },
      cfg
    );
    void notify(parsed.data.action === 'approve' ? 'route.approved' : 'route.rejected', {
      actor: user.username,
      nodeId: result.nodeId,
      prefix: result.prefix,
      approvedRoutes: result.approvedRoutes,
    });
    return NextResponse.json({ ok: true, ...result }, { headers: { 'Cache-Control': 'no-store' } });
  } catch (err) {
    auditEvent(
      {
        actor: user.username,
        action: `route.${parsed.data.action}`,
        target: `${parsed.data.nodeId}:${parsed.data.prefix}`,
        sourceIp: ip,
        ...mapAuditOutcome('error'),
      },
      cfg
    );
    const rawMsg = err instanceof Error ? err.message : '';
    const status = /not found|does not advertise|neither advertises/.test(rawMsg) ? 409 : 502;
    return NextResponse.json(
      {
        error: sanitizePublicError(err, 'Route approval failed in Headscale', {
          allowSafeValidation: true,
        }),
      },
      { status }
    );
  }
}
