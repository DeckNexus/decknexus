import type { NextResponse } from 'next/server';
import { jsonError } from './api';
import { auditFromRequest } from './audit';
import type { DeckNexusConfig } from './config';
import { LdapDirectoryClient } from './ldap';
import { verifyStoredPassword } from './password';
import { credentialMutationLimiter, extractClientIp } from './security';
import { hasFreshAuth, type SessionUser } from './session';

/**
 * Step-up authentication for destructive admin actions (plan §4.5).
 * Passes when auth_time is fresh, or when the request body carries a
 * correct currentPassword (verified inline, rate-limited). Otherwise
 * returns a 403 with code=step_up_required so the UI can prompt and
 * either retry with currentPassword or POST /api/auth/step-up.
 */
export async function requireStepUp(
  req: Request,
  user: SessionUser,
  cfg: DeckNexusConfig,
  action: string,
  bodyPassword?: string,
): Promise<NextResponse | null> {
  if (hasFreshAuth(user, cfg)) return null;
  const ip = extractClientIp(req, cfg.trustedProxies);
  // False positive (js/user-controlled-bypass): the flagged "sensitive
  // actions" are the password verifications below, and the user-controlled
  // condition is merely the presence of a password to verify. Presence
  // alone never grants: the only grant paths are fresh auth_time (above)
  // or a successful verifyStoredPassword/LDAP authenticate (rate-limited);
  // absent password falls through to 403 step_up_required, wrong password
  // to 401. Covered by step-up tests (absent/wrong/correct).
  // codeql[js/user-controlled-bypass]
  if (bodyPassword) {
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
        ok = verifyStoredPassword(bodyPassword, cfg.standaloneAdminPassword).ok;
      } else {
        ok = Boolean(await new LdapDirectoryClient(cfg).authenticate(user.username, bodyPassword));
      }
    } catch {
      ok = false;
    }
    if (ok) {
      credentialMutationLimiter.reset(limitKey);
      auditFromRequest(req, ip, { actor: user.username, action: 'auth.step_up', detail: { forAction: action } }, cfg);
      return null;
    }
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'auth.step_up', outcome: 'failure', detail: { forAction: action } },
      cfg,
    );
    return jsonError('Current password verification failed', 401, { code: 'step_up_failed' });
  }
  auditFromRequest(
    req,
    ip,
    { actor: user.username, action: 'auth.step_up', outcome: 'denied', detail: { forAction: action } },
    cfg,
  );
  return jsonError('This action requires recent authentication. Re-enter your password to continue.', 403, {
    code: 'step_up_required',
  });
}
