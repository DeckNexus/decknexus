import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import { credentialMutationLimiter, extractClientIp } from '@/lib/security';
import { buildSessionCookieOptions, getSessionUser, revokeAllUserSessions, signSessionToken } from '@/lib/session';

const PasswordChangeSchema = z
  .object({
    currentPassword: z.string().min(1).max(256),
    newPassword: z.string().min(12).max(256),
  })
  .strict();

export async function POST(req: Request) {
  const cfg = loadConfig();
  if (!cfg.allowPasswordChange) {
    return jsonError('Self-service password changes are disabled by administrator policy.', 403);
  }
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (user.authMode !== 'ldap') {
    return jsonError('Password changes require LDAP authentication mode.', 400);
  }
  const parsed = await parseJsonBody(req, PasswordChangeSchema, {
    maxBytes: 4096,
    invalidMessage: 'Current password and a new password of at least 12 characters are required.',
  });
  if (!parsed.ok) return parsed.response;

  const ip = extractClientIp(req, cfg.trustedProxies);
  const limitKey = `pw:${ip}:${user.username.toLowerCase()}`;
  const res = credentialMutationLimiter.reserve(limitKey);
  if (!res.allowed) {
    return jsonError(
      'Too many credential update attempts. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(res.retryAfterSeconds) },
    );
  }

  try {
    await new LdapDirectoryClient(cfg).changeUserPassword(
      user.username,
      parsed.data.currentPassword,
      parsed.data.newPassword,
    );
    credentialMutationLimiter.reset(limitKey);
    revokeAllUserSessions(user.username, cfg);
    auditFromRequest(req, ip, { actor: user.username, action: 'auth.password_change' }, cfg);
    const freshToken = await signSessionToken(user, cfg, { authTime: Date.now() });
    const response = jsonOk({ ok: true });
    const cookieOpts = buildSessionCookieOptions(cfg);
    response.cookies.set(cookieOpts.name, freshToken, cookieOpts);
    return response;
  } catch (err) {
    auditFromRequest(req, ip, { actor: user.username, action: 'auth.password_change', outcome: 'failure' }, cfg);
    const rawMsg = err instanceof Error ? err.message : '';
    const status = rawMsg.includes('verification failed') ? 401 : 400;
    return errorResponse(err, 'Password update failed', { status, req, allowSafeValidation: true });
  }
}
