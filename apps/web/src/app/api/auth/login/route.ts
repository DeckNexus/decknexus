import { z } from 'zod';
import { jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import { logger } from '@/lib/logger';
import { recordAuthAttempt } from '@/lib/metrics';
import { isMfaEnabled, verifyMfaCode } from '@/lib/mfa';
import { dummyPasswordVerify, verifyStoredPassword } from '@/lib/password';
import {
  extractClientIp,
  loginAccountLimiter,
  loginGlobalAccountLimiter,
  loginIpLimiter,
  progressiveDelayMs,
} from '@/lib/security';
import { buildSessionCookieOptions, type SessionUser, signSessionToken } from '@/lib/session';

const LoginSchema = z
  .object({
    username: z.string().trim().min(1).max(64),
    totp: z.string().trim().min(1).max(32).optional(),
    password: z.string().min(1).max(256),
  })
  .strict();

export async function POST(req: Request) {
  const cfg = loadConfig();
  const parsed = await parseJsonBody(req, LoginSchema, {
    maxBytes: 4096,
    invalidMessage: 'Username and password are required',
  });
  if (!parsed.ok) return parsed.response;
  const { username, password, totp } = parsed.data;

  const ip = extractClientIp(req, cfg);
  const accountKey = `${ip}:${username.toLowerCase()}`;
  const globalKey = `acct:${username.toLowerCase()}`;
  // Reserve before verification: parallel bursts cannot all pass (§4.5).
  // The global per-account bucket deliberately does NOT hard-block: an
  // attacker who knows a username could otherwise lock the victim out
  // from anywhere (lockout DoS). It only feeds the progressive delay
  // below and counts failures; hard limits are per-IP and per-IP+account.
  const ipRes = loginIpLimiter.reserve(ip);
  const acctRes = loginAccountLimiter.reserve(accountKey);
  if (!ipRes.allowed || !acctRes.allowed) {
    if (ipRes.allowed) loginIpLimiter.release(ip);
    if (acctRes.allowed) loginAccountLimiter.release(accountKey);
    auditFromRequest(
      req,
      ip,
      { actor: username, action: 'auth.login', outcome: 'denied', detail: { reason: 'rate_limited' } },
      cfg,
    );
    recordAuthAttempt('locked', cfg.authMode);
    const retryAfter = Math.max(ipRes.retryAfterSeconds, acctRes.retryAfterSeconds, 1);
    return jsonError(
      'Too many login attempts. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(retryAfter) },
    );
  }

  const delay = progressiveDelayMs(loginGlobalAccountLimiter.count(globalKey));
  if (delay > 0) await new Promise((r) => setTimeout(r, delay));

  let user: SessionUser | null = null;
  let directoryUnavailable = false;

  if (cfg.authMode === 'standalone') {
    const isAdminUser = username.toLowerCase() === cfg.standaloneAdminUser.toLowerCase();
    if (isAdminUser && cfg.standaloneAdminPassword) {
      const result = verifyStoredPassword(password, cfg.standaloneAdminPassword);
      if (result.legacyPlaintext) {
        logger.warn('standalone admin password is legacy plaintext; store a scrypt$ hash instead', {});
        // Timing oracle: a legacy plaintext compare is ~instant while
        // unknown accounts burn a scrypt dummy. Burn the same dummy so
        // response time does not reveal the admin username / storage form.
        dummyPasswordVerify(password);
      }
      if (result.ok) {
        user = {
          username: cfg.standaloneAdminUser,
          displayName: cfg.standaloneAdminUser,
          groups: ['decknexus-admins'],
          isAdmin: true,
          authMode: 'standalone',
        };
      }
    } else {
      dummyPasswordVerify(password);
    }
  } else {
    try {
      const record = await new LdapDirectoryClient(cfg).authenticate(username, password);
      if (record) {
        user = {
          username: record.username,
          displayName: record.displayName,
          email: record.email,
          dn: record.dn,
          groups: record.groups,
          isAdmin: record.groups.some((g) => cfg.adminGroups.includes(g.toLowerCase())),
          authMode: 'ldap',
        };
      } else {
        dummyPasswordVerify(password);
      }
    } catch (err) {
      // Invalid ident format is indistinguishable from bad credentials (401);
      // genuine directory failures are 503.
      if (err instanceof Error && /Invalid username/.test(err.message)) {
        dummyPasswordVerify(password);
      } else {
        directoryUnavailable = true;
        logger.error('directory authentication unavailable', { error: err });
      }
    }
  }

  if (directoryUnavailable) {
    loginIpLimiter.release(ip);
    loginAccountLimiter.release(accountKey);
    auditFromRequest(
      req,
      ip,
      { actor: username, action: 'auth.login', outcome: 'failure', detail: { reason: 'directory_unavailable' } },
      cfg,
    );
    return jsonError('Directory authentication unavailable', 503);
  }

  if (!user) {
    recordAuthAttempt('failure', cfg.authMode);
    loginGlobalAccountLimiter.recordFailure(globalKey);
    auditFromRequest(req, ip, { actor: username, action: 'auth.login', outcome: 'failure' }, cfg);
    return jsonError('Invalid username or password', 401);
  }

  // MFA second factor: password alone never mints a session when MFA is
  // enabled. Without a code: 401 code=mfa_required (no cookie); the
  // client retries this endpoint with {username, password, totp} where
  // totp is a TOTP or recovery code. Failures keep counting against the
  // limiters (no reset until full success).
  let mfaEnabled = false;
  try {
    mfaEnabled = await isMfaEnabled(user.username, cfg);
  } catch (err) {
    // Fail closed: unreadable MFA state must not silently drop the
    // second factor.
    logger.error('MFA state unreadable at login', { error: err });
    return jsonError('Authentication unavailable', 503);
  }
  if (mfaEnabled) {
    if (!totp) {
      auditFromRequest(
        req,
        ip,
        { actor: user.username, action: 'auth.mfa_challenge', detail: { authMode: user.authMode } },
        cfg,
      );
      return jsonError('MFA code required', 401, { code: 'mfa_required', mfaRequired: true });
    }
    const mfaOk = await verifyMfaCode(user.username, totp, cfg).catch(() => false);
    if (!mfaOk) {
      recordAuthAttempt('failure', cfg.authMode);
      loginGlobalAccountLimiter.recordFailure(globalKey);
      auditFromRequest(req, ip, { actor: user.username, action: 'auth.mfa_challenge', outcome: 'failure' }, cfg);
      return jsonError('Invalid MFA code', 401, { code: 'mfa_failed' });
    }
  }

  recordAuthAttempt('success', cfg.authMode);
  loginAccountLimiter.reset(accountKey);
  loginGlobalAccountLimiter.reset(globalKey);
  loginIpLimiter.release(ip);
  const token = await signSessionToken(user, cfg, { authTime: Date.now() });
  auditFromRequest(
    req,
    ip,
    { actor: user.username, action: 'auth.login', detail: { authMode: user.authMode, isAdmin: user.isAdmin } },
    cfg,
  );
  const res = jsonOk({ user });
  const cookieOpts = buildSessionCookieOptions(cfg);
  res.cookies.set(cookieOpts.name, token, cookieOpts);
  return res;
}
