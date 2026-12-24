import { NextResponse } from 'next/server';
import { loadConfig } from '@/lib/config';
import { evaluateUserNetworkAccess, loadGroupAccessRules } from '@/lib/policy';
import { HeadscaleRoutesClient } from '@/lib/routes';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { POST as createStoredAccessRequest } from '../../inbox/access-requests/route';

/**
 * §6.5/§7.4 access requests. GET exposes restricted name/prefix only.
 * POST is the legacy request-access endpoint, retired into the Slice B
 * inbox: it delegates to POST /api/inbox/access-requests so the request
 * is stored (admin queue + in-portal notifications) instead of
 * evaporating into a webhook + audit line. Auth, rate limiting, and
 * audit are the inbox handler's; the response keeps the legacy
 * 202 { ok, webhookDelivered } shape and adds the stored request id.
 */
export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  try {
    const client = new HeadscaleRoutesClient(cfg);
    const [{ routes }, rules] = await Promise.all([client.listRoutes(), loadGroupAccessRules(cfg)]);
    const subnetRoutes = routes.filter((r) => !r.isExitNode);
    const matrix = evaluateUserNetworkAccess(
      user.groups,
      user.isAdmin,
      rules,
      subnetRoutes.map((r) => ({ prefix: r.prefix, nodeName: r.nodeName, enabled: r.approved })),
    );
    return NextResponse.json(
      {
        granted: matrix.filter((n) => n.granted),
        restricted: matrix
          .filter((n) => !n.granted)
          .map((n) => ({ prefix: n.prefix, nodeName: n.nodeName, enabled: n.enabled })),
      },
      { headers: { 'Cache-Control': 'no-store' } },
    );
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to load restricted networks') },
      { status: 502 },
    );
  }
}

export async function POST(req: Request) {
  const res = await createStoredAccessRequest(req);
  if (!res.ok) return res;
  const body = (await res.json()) as {
    webhookDelivered?: boolean;
    duplicate?: boolean;
    request?: { id: string };
  };
  return NextResponse.json(
    {
      ok: true,
      webhookDelivered: body.webhookDelivered ?? false,
      stored: true,
      duplicate: body.duplicate ?? false,
      id: body.request?.id,
      requestId: body.request?.id,
      request: body.request,
    },
    { status: 202, headers: { 'Cache-Control': 'no-store' } },
  );
}
