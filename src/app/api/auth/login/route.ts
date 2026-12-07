import crypto from 'node:crypto';
import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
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
    } catch {
      return NextResponse.json({ error: 'Directory authentication unavailable' }, { status: 503 });
    }
  }

  if (!user) {
    return NextResponse.json({ error: 'Invalid username or password' }, { status: 401 });
  }

  const token = await signSessionToken(user, cfg);
  const res = NextResponse.json({ user }, { headers: { 'Cache-Control': 'no-store' } });
  const cookieOpts = buildSessionCookieOptions(cfg);
  res.cookies.set(cookieOpts.name, token, cookieOpts);
  return res;
}
