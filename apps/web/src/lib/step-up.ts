import type { NextResponse } from 'next/server';
import { jsonError } from './api';
import { auditFromRequest } from './audit';
import type { DeckNexusConfig } from './config';
import { LdapDirectoryClient } from './ldap';
import { recordStepUp } from './metrics';
import { isMfaEnabled, verifyMfaCode } from './mfa';
import { verifyStoredPassword } from './password';
import { credentialMutationLimiter, extractClientIp } from './security';
import { hasFreshAuth, type SessionUser } from './session';

/**
 * Step-up authentication for destructive admin actions (plan §4.5).
 * Passes when auth_time is fresh, or when the request body carries a
 * correct currentPassword/password (verified inline, rate-limited) or,
 * when MFA is enabled, a valid totp (TOTP or recovery code). Otherwise
 * returns a 403 with code=step_up_required (plus mfaEnabled so the UI
 * knows which prompt to show) and the caller can retry inline or via
 * POST /api/auth/step-up.
 */
export async function requireStepUp(
  req: Request,
  user: SessionUser,
  cfg: DeckNexusConfig,
  action: string,
  bodyPassword?: string,
  totpCode?: string,
): Promise<NextResponse | null> {
  if (hasFreshAuth(user, cfg)) return null;
  const ip = extractClientIp(req, cfg);
  // False positive (js/user-controlled-bypass): the flagged "sensitive
  // actions" are the password verifications below, and the user-controlled
  // condition is merely the presence of a password to verify. Presence
  // alone never grants: the only grant paths are fresh auth_time (above)
  // or a successful verifyStoredPassword/LDAP authenticate (rate-limited);
  // absent password falls through to 403 step_up_required, wrong password
  // to 401. Covered by step-up tests (absent/wrong/correct).
  // codeql[js/user-controlled-bypass]
  if (bodyPassword || totpCode) {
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
    let ok = false;
    try {
      if (totpCode && (await isMfaEnabled(user.username, cfg))) {
        ok = await verifyMfaCode(user.username, totpCode, cfg);
      } else if (bodyPassword && cfg.authMode === 'standalone') {
        ok = verifyStoredPassword(bodyPassword, cfg.standaloneAdminPassword).ok;
      } else if (bodyPassword) {
        ok = Boolean(await new LdapDirectoryClient(cfg).authenticate(user.username, bodyPassword));
      }
    } catch {
      ok = false;
    }
    if (ok) {
      recordStepUp('success');
      credentialMutationLimiter.reset(limitKey);
      auditFromRequest(req, ip, { actor: user.username, action: 'auth.step_up', detail: { forAction: action } }, cfg);
      return null;
    }
    recordStepUp('failure');
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'auth.step_up', outcome: 'failure', detail: { forAction: action } },
      cfg,
    );
    return jsonError('Step-up verification failed', 401, { code: 'step_up_failed' });
  }
  recordStepUp('denied');
  auditFromRequest(
    req,
    ip,
    { actor: user.username, action: 'auth.step_up', outcome: 'denied', detail: { forAction: action } },
    cfg,
  );
  const mfaEnabled = await isMfaEnabled(user.username, cfg).catch(() => false);
  return jsonError('This action requires recent authentication. Re-enter your password to continue.', 403, {
    code: 'step_up_required',
    mfaEnabled,
  });
}
