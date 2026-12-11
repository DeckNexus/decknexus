import { jsonOk } from '@/lib/api';
import { audit } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import {
  buildSessionCookieOptions,
  getSessionUser,
  readSessionTokenFromCookies,
  revokeSessionToken,
  SESSION_COOKIE_NAME,
  SESSION_COOKIE_NAME_HOST,
} from '@/lib/session';

export async function POST() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg).catch(() => null);
  const token = await readSessionTokenFromCookies(cfg);
  if (token) await revokeSessionToken(token, cfg);
  if (user) audit({ actor: user.username, action: 'auth.logout' }, cfg);

  const res = jsonOk({ ok: true });
  const cookieOpts = buildSessionCookieOptions(cfg);
  res.cookies.set(cookieOpts.name, '', { ...cookieOpts, maxAge: 0 });
  // Clear the alternate cookie name too (https __Host- migration).
  const other = cookieOpts.name === SESSION_COOKIE_NAME_HOST ? SESSION_COOKIE_NAME : SESSION_COOKIE_NAME_HOST;
  res.cookies.set(other, '', { ...cookieOpts, maxAge: 0, secure: cookieOpts.secure });
  return res;
}
