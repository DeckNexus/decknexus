import { cookies } from 'next/headers';
import { NextResponse } from 'next/server';
import { loadConfig } from '@/lib/config';
import {
  buildSessionCookieOptions,
  revokeSessionToken,
  SESSION_COOKIE_NAME,
} from '@/lib/session';

export async function POST() {
  const cfg = loadConfig();
  const store = await cookies();
  const token = store.get(SESSION_COOKIE_NAME)?.value;
  if (token) {
    await revokeSessionToken(token, cfg);
  }

  const res = NextResponse.json({ ok: true }, { headers: { 'Cache-Control': 'no-store' } });
  const cookieOpts = buildSessionCookieOptions(cfg);
  res.cookies.set(cookieOpts.name, '', {
    ...cookieOpts,
    maxAge: 0,
  });
  return res;
}
