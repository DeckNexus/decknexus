import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { beginMfaEnrollment } from '@/lib/mfa';
import { extractClientIp } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { requireStepUp } from '@/lib/step-up';

const EnrollSchema = z
  .object({
    currentPassword: z.string().min(1).max(256).optional(),
    password: z.string().min(1).max(256).optional(),
    totp: z.string().trim().min(1).max(32).optional(),
  })
  .strict();

/**
 * POST /api/account/mfa/enroll (auth + step-up) -> {secret, otpauthUrl}.
 * The secret is pending for 10 minutes until POST .../verify confirms it.
 */
export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  const parsed = await parseJsonBody(req, EnrollSchema, { maxBytes: 4096, allowEmpty: true });
  if (!parsed.ok) return parsed.response;
  const stepUp = await requireStepUp(
    req,
    user,
    cfg,
    'auth.mfa_enroll',
    parsed.data.currentPassword ?? parsed.data.password,
    parsed.data.totp,
  );
  if (stepUp) return stepUp;
  const ip = extractClientIp(req, cfg);
  try {
    const enrollment = await beginMfaEnrollment(user.username, cfg);
    auditFromRequest(req, ip, { actor: user.username, action: 'auth.mfa_enroll' }, cfg);
    return jsonOk(enrollment);
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    if (/already enabled/.test(msg)) return jsonError(msg, 409, { code: 'mfa_already_enabled' });
    return errorResponse(err, 'Failed to start MFA enrollment', { status: 503, req });
  }
}
