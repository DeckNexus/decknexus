import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient, sanitizeHeadscaleUsername } from '@/lib/headscale';
import { upstreamJson } from '@/lib/http';
import { extractClientIp, mutationLimiter } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

export const dynamic = 'force-dynamic';

const Schema = z.object({ disable: z.literal(true) }).strict();

/**
 * Disable device key expiry (Plan II §4.5, new Slice B route).
 * Headscale: POST /api/v1/node/{id}/expire {disableExpiry:true}
 * (newer Headscale; older builds reject it — surfaced honestly, and
 * success is verified by re-reading the node expiry).
 */
export async function POST(req: Request, context: { params: Promise<{ id: string }> }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  const { id } = await context.params;
  if (!/^\d+$/.test(id)) return jsonError('Invalid device ID', 400);
  const parsed = await parseJsonBody(req, Schema, { maxBytes: 1024, invalidMessage: 'disable:true is required' });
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
    const hs = new HeadscaleClient(cfg);
    const node = (await hs.listNodes()).find((n) => n.id === id);
    if (!node) return jsonError('Device not found', 404);
    if (!user.isAdmin && node.user.toLowerCase() !== sanitizeHeadscaleUsername(user.username)) {
      return jsonError('Device not found or access denied', 404);
    }
    await upstreamJson({
      service: 'Headscale',
      baseUrl: cfg.headscaleApiUrl,
      path: `/api/v1/node/${id}/expire`,
      init: { method: 'POST', body: JSON.stringify({ disableExpiry: true }) },
      authHeader: `Bearer ${cfg.headscaleApiKey}`,
      timeoutMs: cfg.upstreamTimeoutMs,
    });
    const after = (await hs.listNodes()).find((n) => n.id === id);
    const expiry = after?.expiry;
    const disabled = !expiry || Date.parse(expiry) <= 0 || expiry.startsWith('0001-');
    auditFromRequest(
      req,
      ip,
      {
        actor: user.username,
        action: 'device.key_expiry_disable',
        target: id,
        outcome: disabled ? 'success' : 'failure',
        detail: { expiry },
      },
      cfg,
    );
    if (!disabled) {
      return jsonError(
        'Headscale accepted the request but the node still has an expiry — this Headscale version may not support disabling key expiry.',
        502,
        { code: 'expiry_disable_unverified', expiry },
      );
    }
    return jsonOk({ ok: true, expiry: null });
  } catch (err) {
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'device.key_expiry_disable', target: id, outcome: 'failure' },
      cfg,
    );
    return errorResponse(err, 'Failed to disable key expiry (Headscale may be too old)', {
      status: 502,
      req,
      allowSafeValidation: true,
    });
  }
}
