import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { confirmMfaEnrollment } from '@/lib/mfa';
import { credentialMutationLimiter, extractClientIp } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

const VerifySchema = z.object({ code: z.string().trim().min(1).max(32) }).strict();

/**
 * POST /api/account/mfa/verify {code} -> {enabled:true, recoveryCodes:[...]}.
 * Recovery codes are shown exactly once; only hashes are stored.
 */
export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  const parsed = await parseJsonBody(req, VerifySchema, {
    maxBytes: 4096,
    invalidMessage: 'A TOTP code is required',
  });
  if (!parsed.ok) return parsed.response;
  const ip = extractClientIp(req, cfg);
  const limitKey = `mfa:${ip}:${user.username.toLowerCase()}`;
  const limit = credentialMutationLimiter.reserve(limitKey);
  if (!limit.allowed) {
    return jsonError(
      'Too many attempts. Please wait before trying again.',
      429,
      {},
      {
        'Retry-After': String(limit.retryAfterSeconds),
      },
    );
  }
  try {
    const result = await confirmMfaEnrollment(user.username, parsed.data.code, cfg);
    if (!result) {
      auditFromRequest(req, ip, { actor: user.username, action: 'auth.mfa_enable', outcome: 'failure' }, cfg);
      return jsonError('Invalid or expired MFA enrollment code', 401, { code: 'mfa_failed' });
    }
    credentialMutationLimiter.reset(limitKey);
    auditFromRequest(req, ip, { actor: user.username, action: 'auth.mfa_enable' }, cfg);
    return jsonOk({ enabled: true, recoveryCodes: result.recoveryCodes });
  } catch (err) {
    return errorResponse(err, 'Failed to enable MFA', { status: 503, req });
  }
}
