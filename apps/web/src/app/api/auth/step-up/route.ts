import { z } from 'zod';
import { jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import { recordStepUp } from '@/lib/metrics';
import { isMfaEnabled, verifyMfaCode } from '@/lib/mfa';
import { verifyStoredPassword } from '@/lib/password';
import { credentialMutationLimiter, extractClientIp } from '@/lib/security';
import { buildSessionCookieOptions, getSessionUser, signSessionToken } from '@/lib/session';

const StepUpSchema = z
  .object({
    currentPassword: z.string().min(1).max(256).optional(),
    password: z.string().min(1).max(256).optional(),
    totp: z.string().trim().min(1).max(32).optional(),
  })
  .strict()
  .refine((v) => Boolean(v.currentPassword || v.password || v.totp), {
    message: 'currentPassword, password, or totp is required',
  });

/** Re-authenticate to refresh auth_time: {currentPassword}|{password}|{totp}. */
export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  const parsed = await parseJsonBody(req, StepUpSchema, { maxBytes: 4096 });
  if (!parsed.ok) return parsed.response;

  const ip = extractClientIp(req, cfg);
  const limitKey = `stepup:${ip}:${user.username.toLowerCase()}`;
  const res = credentialMutationLimiter.reserve(limitKey);
  if (!res.allowed) {
    recordStepUp('locked');
    return jsonError(
      'Too many attempts. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(res.retryAfterSeconds) },
    );
  }

  const presentedPassword = parsed.data.currentPassword ?? parsed.data.password;
  let ok = false;
  try {
    if (parsed.data.totp && (await isMfaEnabled(user.username, cfg))) {
      ok = await verifyMfaCode(user.username, parsed.data.totp, cfg);
    } else if (presentedPassword && cfg.authMode === 'standalone') {
      ok = verifyStoredPassword(presentedPassword, cfg.standaloneAdminPassword).ok;
    } else if (presentedPassword) {
      ok = Boolean(await new LdapDirectoryClient(cfg).authenticate(user.username, presentedPassword));
    }
  } catch {
    ok = false;
  }
  if (!ok) {
    recordStepUp('failure');
    auditFromRequest(req, ip, { actor: user.username, action: 'auth.step_up', outcome: 'failure' }, cfg);
    return jsonError('Step-up verification failed', 401, { code: 'step_up_failed' });
  }
  recordStepUp('success');
  credentialMutationLimiter.reset(limitKey);
  auditFromRequest(req, ip, { actor: user.username, action: 'auth.step_up' }, cfg);
  const token = await signSessionToken(user, cfg, { authTime: Date.now() });
  const response = jsonOk({ ok: true });
  const cookieOpts = buildSessionCookieOptions(cfg);
  response.cookies.set(cookieOpts.name, token, cookieOpts);
  return response;
}
