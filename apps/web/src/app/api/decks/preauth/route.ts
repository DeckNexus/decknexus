import QRCode from 'qrcode';
import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { assertUserCanEnrollDevice, withEnrollmentLock } from '@/lib/quarantine';
import { extractClientIp, mutationLimiter, reusableKeyLimiter } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { requireStepUp } from '@/lib/step-up';

const PreAuthSchema = z
  .object({
    reusable: z.boolean().optional().default(false),
    ephemeral: z.boolean().optional().default(false),
    ttlMinutes: z
      .number()
      .int()
      .min(5)
      .max(60 * 24 * 30)
      .optional()
      .default(60),
    aclTags: z
      .array(z.string().regex(/^tag:[a-z0-9-]+$/))
      .max(16)
      .optional()
      .default([]),
    currentPassword: z.string().min(1).max(256).optional(),
    password: z.string().min(1).max(256).optional(),
    totp: z.string().trim().min(1).max(32).optional(),
  })
  .strict();

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!cfg.allowDeviceRegistration && !user.isAdmin) {
    return jsonError('Device self-registration is disabled.', 403);
  }
  const parsed = await parseJsonBody(req, PreAuthSchema, {
    maxBytes: 4096,
    allowEmpty: true,
    invalidMessage: 'Invalid pre-auth key options',
  });
  if (!parsed.ok) return parsed.response;

  if (!user.isAdmin && parsed.data.reusable) {
    return jsonError('Only administrators can create reusable pre-auth keys.', 403);
  }
  if (!user.isAdmin && parsed.data.aclTags.length > 0) {
    return jsonError('Only administrators can create tagged pre-auth keys.', 403);
  }
  const ttlMinutes = user.isAdmin ? parsed.data.ttlMinutes : Math.min(parsed.data.ttlMinutes, 60);
  const ip = extractClientIp(req, cfg);

  const mut = mutationLimiter.reserve(`mut:${user.username.toLowerCase()}`);
  if (!mut.allowed) {
    return jsonError(
      'Too many requests. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(mut.retryAfterSeconds) },
    );
  }
  if (parsed.data.reusable) {
    const stepUp = await requireStepUp(
      req,
      user,
      cfg,
      'preauth.reusable_mint',
      parsed.data.currentPassword ?? parsed.data.password,
      parsed.data.totp,
    );
    if (stepUp) return stepUp;
    const quota = reusableKeyLimiter.reserve(`reusable:${user.username.toLowerCase()}`);
    if (!quota.allowed) {
      return jsonError(
        'Reusable key quota reached. Please wait before minting more.',
        429,
        {},
        { 'Retry-After': String(quota.retryAfterSeconds) },
      );
    }
  }

  try {
    const result = await withEnrollmentLock(user.username, async () => {
      const hs = new HeadscaleClient(cfg);
      const gate = await assertUserCanEnrollDevice(hs, cfg, user, { includeUnusedPreAuthKeys: true });
      if (!gate.ok) return { gate };
      const key = await hs.createPreAuthKey({
        user: user.username,
        reusable: user.isAdmin ? parsed.data.reusable : false,
        ephemeral: parsed.data.ephemeral,
        ttlMinutes,
        aclTags: user.isAdmin ? parsed.data.aclTags : [],
      });
      return { key };
    });
    if ('gate' in result && result.gate) return jsonError(result.gate.error, result.gate.status);
    const key = result.key!;
    const command = `tailscale up --login-server=${cfg.headscalePublicUrl} --authkey=${key.key}`;
    const qrDataUrl = await QRCode.toDataURL(command, {
      margin: 1,
      width: 220,
      color: { dark: '#22d3ee', light: '#07090f' },
    });
    auditFromRequest(
      req,
      ip,
      {
        actor: user.username,
        action: 'preauth.mint',
        target: key.id,
        detail: { reusable: key.reusable, ephemeral: key.ephemeral, ttlMinutes, aclTags: key.aclTags },
      },
      cfg,
    );
    return jsonOk({ preAuthKey: key, command, qrDataUrl }, 201);
  } catch (err) {
    auditFromRequest(req, ip, { actor: user.username, action: 'preauth.mint', outcome: 'failure' }, cfg);
    return errorResponse(err, 'Failed to create pre-auth key', { status: 502, req });
  }
}
