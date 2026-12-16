import { errorResponse, jsonError, jsonOk } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { extractClientIp } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { WatchTalkAdminClient } from '@/lib/watchtalk';

export const dynamic = 'force-dynamic';

export async function DELETE(req: Request, context: { params: Promise<{ deviceId: string }> }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  const { deviceId } = await context.params;
  if (!/^dev_[a-f0-9]{12}$/.test(deviceId)) return jsonError('Invalid device ID', 400);
  const ip = extractClientIp(req, cfg.trustedProxies);
  try {
    await new WatchTalkAdminClient(cfg).revokeDevice(user.username, deviceId);
    auditFromRequest(req, ip, { actor: user.username, action: 'watch.revoke', target: deviceId }, cfg);
    return jsonOk({ ok: true, revoked: deviceId });
  } catch (err) {
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'watch.revoke', target: deviceId, outcome: 'failure' },
      cfg,
    );
    return errorResponse(err, 'Watch revocation failed', { status: 502, req });
  }
}
