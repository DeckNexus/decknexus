import { jsonError, jsonOk } from '@/lib/api';
import { getAuthenticatedConfig, loadConfig } from '@/lib/config';
import { buildSessionCookieOptions, getSessionUser, signSessionToken } from '@/lib/session';

export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  const res = jsonOk({ user, config: getAuthenticatedConfig(cfg) });
  // Sliding idle window: refresh activity timestamp when past half the idle TTL.
  const idleMs = cfg.sessionIdleSeconds * 1000;
  if (user.lastActivity && Date.now() - user.lastActivity > idleMs / 2) {
    const token = await signSessionToken(user, cfg);
    const cookieOpts = buildSessionCookieOptions(cfg);
    res.cookies.set(cookieOpts.name, token, cookieOpts);
  }
  return res;
}
