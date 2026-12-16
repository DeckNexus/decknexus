import { z } from 'zod';
import { jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import { logger } from '@/lib/logger';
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
  const { username, password } = parsed.data;

  const ip = extractClientIp(req, cfg.trustedProxies);
  const accountKey = `${ip}:${username.toLowerCase()}`;
  const globalKey = `acct:${username.toLowerCase()}`;
  // Reserve before verification: parallel bursts cannot all pass (§4.5).
  const ipRes = loginIpLimiter.reserve(ip);
  const acctRes = loginAccountLimiter.reserve(accountKey);
  const globalRes = loginGlobalAccountLimiter.reserve(globalKey);
  if (!ipRes.allowed || !acctRes.allowed || !globalRes.allowed) {
    if (ipRes.allowed) loginIpLimiter.release(ip);
    if (acctRes.allowed) loginAccountLimiter.release(accountKey);
    if (globalRes.allowed) loginGlobalAccountLimiter.release(globalKey);
    auditFromRequest(
      req,
      ip,
      { actor: username, action: 'auth.login', outcome: 'denied', detail: { reason: 'rate_limited' } },
      cfg,
    );
    const retryAfter = Math.max(ipRes.retryAfterSeconds, acctRes.retryAfterSeconds, globalRes.retryAfterSeconds, 1);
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
    loginGlobalAccountLimiter.release(globalKey);
    auditFromRequest(
      req,
      ip,
      { actor: username, action: 'auth.login', outcome: 'failure', detail: { reason: 'directory_unavailable' } },
      cfg,
    );
    return jsonError('Directory authentication unavailable', 503);
  }

  if (!user) {
    auditFromRequest(req, ip, { actor: username, action: 'auth.login', outcome: 'failure' }, cfg);
    return jsonError('Invalid username or password', 401);
  }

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
