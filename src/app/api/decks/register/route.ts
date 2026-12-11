import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { notify } from '@/lib/notifications';
import { assertUserCanEnrollDevice, withEnrollmentLock } from '@/lib/quarantine';
import { extractClientIp, mutationLimiter } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

const RegisterSchema = z.object({ key: z.string().trim().min(10).max(512) }).strict();

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!cfg.allowDeviceRegistration && !user.isAdmin) {
    return jsonError('Device self-registration is disabled.', 403);
  }
  const parsed = await parseJsonBody(req, RegisterSchema, {
    maxBytes: 4096,
    invalidMessage: 'Valid node registration key or command is required',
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

  try {
    const result = await withEnrollmentLock(user.username, async () => {
      const hs = new HeadscaleClient(cfg);
      const gate = await assertUserCanEnrollDevice(hs, cfg, user, { includeUnusedPreAuthKeys: false });
      if (!gate.ok) return { gate };
      const node = await hs.registerNode(user.username, parsed.data.key);
      return { node };
    });
    if ('gate' in result && result.gate) return jsonError(result.gate.error, result.gate.status);
    auditFromRequest(req, ip, { actor: user.username, action: 'device.register', target: result.node!.id }, cfg);
    void notify('device.new', {
      username: user.username,
      nodeId: result.node!.id,
      nodeName: result.node!.givenName || result.node!.name,
      via: 'register',
    });
    return jsonOk({ node: result.node }, 201);
  } catch (err) {
    auditFromRequest(req, ip, { actor: user.username, action: 'device.register', outcome: 'failure' }, cfg);
    const rawMsg = err instanceof Error ? err.message : '';
    const isValidation = rawMsg.includes('Invalid node') || rawMsg.includes('Registration key');
    return errorResponse(err, 'Device registration failed', {
      status: isValidation ? 400 : 502,
      req,
      allowSafeValidation: isValidation,
    });
  }
}
