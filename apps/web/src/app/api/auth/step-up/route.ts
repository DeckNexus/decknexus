import { z } from 'zod';
import { jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import { verifyStoredPassword } from '@/lib/password';
import { credentialMutationLimiter, extractClientIp } from '@/lib/security';
import { buildSessionCookieOptions, getSessionUser, signSessionToken } from '@/lib/session';

const StepUpSchema = z.object({ currentPassword: z.string().min(1).max(256) }).strict();

/** Re-authenticate to refresh auth_time for destructive admin actions. */
export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  const parsed = await parseJsonBody(req, StepUpSchema, { maxBytes: 4096 });
  if (!parsed.ok) return parsed.response;

  const ip = extractClientIp(req, cfg.trustedProxies);
  const limitKey = `stepup:${ip}:${user.username.toLowerCase()}`;
  const res = credentialMutationLimiter.reserve(limitKey);
  if (!res.allowed) {
    return jsonError(
      'Too many attempts. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(res.retryAfterSeconds) },
    );
  }

  let ok = false;
  try {
    if (cfg.authMode === 'standalone') {
      ok = verifyStoredPassword(parsed.data.currentPassword, cfg.standaloneAdminPassword).ok;
    } else {
      ok = Boolean(await new LdapDirectoryClient(cfg).authenticate(user.username, parsed.data.currentPassword));
    }
  } catch {
    ok = false;
  }
  if (!ok) {
    auditFromRequest(req, ip, { actor: user.username, action: 'auth.step_up', outcome: 'failure' }, cfg);
    return jsonError('Current password verification failed', 401);
  }
  credentialMutationLimiter.reset(limitKey);
  auditFromRequest(req, ip, { actor: user.username, action: 'auth.step_up' }, cfg);
  const token = await signSessionToken(user, cfg, { authTime: Date.now() });
  const response = jsonOk({ ok: true });
  const cookieOpts = buildSessionCookieOptions(cfg);
  response.cookies.set(cookieOpts.name, token, cookieOpts);
  return response;
}
