import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import {
  extractClientIp,
  loginAccountLimiter,
  loginIpLimiter,
} from '@/lib/security';
import { buildSessionCookieOptions, signSessionToken, type SessionUser } from '@/lib/session';

const LoginSchema = z.object({
  username: z.string().trim().min(1).max(64),
  password: z.string().min(1).max(256),
});

function timingSafeEqualStr(a: string, b: string): boolean {
  const aBuf = crypto.createHash('sha256').update(a).digest();
  const bBuf = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(aBuf, bBuf);
}

export async function POST(req: Request) {
  const cfg = loadConfig();
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }

  const parsed = LoginSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Username and password are required' }, { status: 400 });
  }

  const { username, password } = parsed.data;
  const ip = extractClientIp(req);
  const accountKey = `${ip}:${username.toLowerCase()}`;
  const ipCheck = loginIpLimiter.check(ip);
  const accountCheck = loginAccountLimiter.check(accountKey);
  if (!ipCheck.allowed || !accountCheck.allowed) {
    const retryAfter = Math.max(ipCheck.retryAfterSeconds, accountCheck.retryAfterSeconds, 1);
    return NextResponse.json(
      { error: 'Too many login attempts. Please wait before trying again.' },
      { status: 429, headers: { 'Retry-After': String(retryAfter), 'Cache-Control': 'no-store' } }
    );
  }

  let user: SessionUser | null = null;

  if (cfg.authMode === 'standalone') {
    if (
      cfg.standaloneAdminPassword &&
      username.toLowerCase() === cfg.standaloneAdminUser.toLowerCase() &&
      timingSafeEqualStr(password, cfg.standaloneAdminPassword)
    ) {
      user = {
        username: cfg.standaloneAdminUser,
        displayName: cfg.standaloneAdminUser,
        groups: ['decknexus-admins'],
        isAdmin: true,
        authMode: 'standalone',
      };
    }
  } else {
    try {
      const ldap = new LdapDirectoryClient(cfg);
      const record = await ldap.authenticate(username, password);
      if (record) {
        const isAdmin = record.groups.some((g) => cfg.adminGroups.includes(g.toLowerCase()));
        user = {
          username: record.username,
          displayName: record.displayName,
          email: record.email,
          dn: record.dn,
          groups: record.groups,
          isAdmin,
          authMode: 'ldap',
        };
      }
    } catch (err) {
      console.error('[decknexus] LDAP auth error:', err);
      return NextResponse.json({ error: 'Directory authentication unavailable' }, { status: 503 });
    }
  }

  if (!user) {
    loginIpLimiter.recordFailure(ip);
    loginAccountLimiter.recordFailure(accountKey);
    return NextResponse.json({ error: 'Invalid username or password' }, { status: 401 });
  }

  loginAccountLimiter.reset(accountKey);
  const token = await signSessionToken(user, cfg);
  const res = NextResponse.json({ user }, { headers: { 'Cache-Control': 'no-store' } });
  const cookieOpts = buildSessionCookieOptions(cfg);
  res.cookies.set(cookieOpts.name, token, cookieOpts);
  return res;
}
