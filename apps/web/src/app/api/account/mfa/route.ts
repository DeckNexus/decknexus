import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { disableMfa, getMfaStatus } from '@/lib/mfa';
import { credentialMutationLimiter, extractClientIp } from '@/lib/security';
import { buildSessionCookieOptions, getSessionUser, revokeAllUserSessions, signSessionToken } from '@/lib/session';

export const dynamic = 'force-dynamic';

const DeleteSchema = z.object({ code: z.string().trim().min(1).max(32) }).strict();

/** GET /api/account/mfa -> {enabled, recoveryCodesRemaining} */
export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  try {
    return jsonOk(await getMfaStatus(user.username, cfg));
  } catch (err) {
    return errorResponse(err, 'Failed to read MFA status', { status: 503 });
  }
}

/**
 * DELETE /api/account/mfa {code} (TOTP or recovery code) -> {enabled:false}.
 * Other sessions are revoked; the current session is re-issued.
 */
export async function DELETE(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  const parsed = await parseJsonBody(req, DeleteSchema, {
    maxBytes: 4096,
    invalidMessage: 'A TOTP or recovery code is required',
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
    const ok = await disableMfa(user.username, parsed.data.code, cfg);
    if (!ok) {
      auditFromRequest(req, ip, { actor: user.username, action: 'auth.mfa_disable', outcome: 'failure' }, cfg);
      return jsonError('Invalid MFA code', 401, { code: 'mfa_failed' });
    }
    credentialMutationLimiter.reset(limitKey);
    revokeAllUserSessions(user.username, cfg);
    auditFromRequest(req, ip, { actor: user.username, action: 'auth.mfa_disable' }, cfg);
    const token = await signSessionToken(user, cfg, { authTime: Date.now() });
    const res = jsonOk({ enabled: false });
    const cookieOpts = buildSessionCookieOptions(cfg);
    res.cookies.set(cookieOpts.name, token, cookieOpts);
    return res;
  } catch (err) {
    return errorResponse(err, 'Failed to disable MFA', { status: 503, req });
  }
}
