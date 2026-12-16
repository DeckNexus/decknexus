import { jsonError, jsonOk } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { extractClientIp } from '@/lib/security';
import {
  buildSessionCookieOptions,
  getSessionUser,
  revokeAllUserSessions,
  SESSION_COOKIE_NAME,
  SESSION_COOKIE_NAME_HOST,
} from '@/lib/session';

export const dynamic = 'force-dynamic';

/** Revoke every session for the caller (including this one) and clear cookies. */
export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  revokeAllUserSessions(user.username, cfg);
  auditFromRequest(
    req,
    extractClientIp(req, cfg.trustedProxies),
    { actor: user.username, action: 'auth.sessions_revoke_all', target: user.username },
    cfg,
  );
  const res = jsonOk({ ok: true, message: 'All sessions revoked. Sign in again to continue.' });
  const opts = buildSessionCookieOptions(cfg);
  for (const name of new Set([opts.name, SESSION_COOKIE_NAME, SESSION_COOKIE_NAME_HOST])) {
    res.cookies.set(name, '', { ...opts, name, maxAge: 0 });
  }
  return res;
}
