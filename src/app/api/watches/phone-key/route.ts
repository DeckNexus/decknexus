import { errorResponse, jsonError, jsonOk } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { assertUserCanEnrollDevice, withEnrollmentLock } from '@/lib/quarantine';
import { extractClientIp, mutationLimiter } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

export const dynamic = 'force-dynamic';

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!cfg.allowDeviceRegistration && !user.isAdmin) {
    return jsonError('Device self-registration is disabled.', 403);
  }
  if (!cfg.headscaleApiKey) return jsonError('Headscale API key not configured', 503);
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

  try {
    const result = await withEnrollmentLock(user.username, async () => {
      const hs = new HeadscaleClient(cfg);
      const gate = await assertUserCanEnrollDevice(hs, cfg, user, { includeUnusedPreAuthKeys: true });
      if (!gate.ok) return { gate };
      const key = await hs.createPreAuthKey({
        user: user.username,
        reusable: false,
        ephemeral: false,
        ttlMinutes: 30,
      });
      return { key };
    });
    if ('gate' in result && result.gate) return jsonError(result.gate.error, result.gate.status);
    const key = result.key!;
    const command = `tailscale up --login-server ${cfg.headscalePublicUrl} --authkey ${key.key}`;
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'preauth.mint', target: key.id, detail: { phoneKey: true } },
      cfg,
    );
    return jsonOk({ key, command, loginServer: cfg.headscalePublicUrl }, 201);
  } catch (err) {
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'preauth.mint', outcome: 'failure', detail: { phoneKey: true } },
      cfg,
    );
    return errorResponse(err, 'Failed to mint Headscale key', { status: 502, req });
  }
}
