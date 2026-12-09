import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import { credentialMutationLimiter, extractClientIp, sanitizePublicError } from '@/lib/security';
import {
  buildSessionCookieOptions,
  getSessionUser,
  revokeAllUserSessions,
  signSessionToken,
} from '@/lib/session';

const PasswordChangeSchema = z.object({
  currentPassword: z.string().min(1).max(256),
  newPassword: z.string().min(12).max(256),
});

export async function POST(req: Request) {
  const cfg = loadConfig();
  if (!cfg.allowPasswordChange) {
    return NextResponse.json(
      { error: 'Self-service password changes are disabled by administrator policy.' },
      { status: 403 }
    );
  }

  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  if (user.authMode !== 'ldap') {
    return NextResponse.json({ error: 'Password changes require LDAP authentication mode.' }, { status: 400 });
  }

  const ip = extractClientIp(req);
  const limitKey = `pw:${ip}:${user.username.toLowerCase()}`;
  const limitCheck = credentialMutationLimiter.check(limitKey);
  if (!limitCheck.allowed) {
    return NextResponse.json(
      { error: 'Too many credential update attempts. Please wait before trying again.' },
      { status: 429, headers: { 'Retry-After': String(limitCheck.retryAfterSeconds) } }
    );
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }

  const parsed = PasswordChangeSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'Current password and a new password of at least 12 characters are required.' },
      { status: 400 }
    );
  }

  try {
    const ldap = new LdapDirectoryClient(cfg);
    await ldap.changeUserPassword(user.username, parsed.data.currentPassword, parsed.data.newPassword);
    credentialMutationLimiter.reset(limitKey);
    revokeAllUserSessions(user.username);
    const freshToken = await signSessionToken(user, cfg);
    const res = NextResponse.json({ ok: true }, { headers: { 'Cache-Control': 'no-store' } });
    const cookieOpts = buildSessionCookieOptions(cfg);
    res.cookies.set(cookieOpts.name, freshToken, cookieOpts);
    return res;
  } catch (err) {
    credentialMutationLimiter.recordFailure(limitKey);
    const rawMsg = err instanceof Error ? err.message : '';
    const status = rawMsg.includes('verification failed') ? 401 : 400;
    return NextResponse.json(
      {
        error: sanitizePublicError(err, 'Password update failed', {
          allowSafeValidation: true,
        }),
      },
      { status }
    );
  }
}
