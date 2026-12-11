import { NextResponse } from 'next/server';
import { z } from 'zod';
import { auditEvent, mapAuditOutcome } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { issueToken } from '@/lib/invites';
import { assertValidLdapIdent, LdapDirectoryClient } from '@/lib/ldap';
import { notify } from '@/lib/notifications';
import { credentialMutationLimiter, extractClientIp } from '@/lib/security';
import { listLdapUsers } from '@/lib/users-admin';

const ResetRequestSchema = z
  .object({
    username: z.string().trim().min(1).max(63).optional(),
    email: z.string().trim().email().max(254).optional(),
  })
  .refine((v) => Boolean(v.username || v.email), { message: 'username or email required' });

/**
 * §7.4 password reset issuance. Gated by the fail-closed
 * DECKNEXUS_ALLOW_PASSWORD_RESET flag; delivery via DECKNEXUS_WEBHOOK_URL
 * (auth.password_reset event, §11 Q6). Responses are enumeration-safe:
 * unknown users get the same generic success as known ones, with no
 * webhook fired. TTL: DECKNEXUS_PASSWORD_RESET_TTL_MINUTES (default 60).
 * Completion: POST /api/auth/password-reset/complete.
 */
export async function POST(req: Request) {
  const cfg = loadConfig();
  if (!cfg.allowPasswordReset) {
    return NextResponse.json(
      { error: 'Unauthenticated password resets are disabled by administrator policy.' },
      { status: 403 },
    );
  }
  if (cfg.authMode !== 'ldap') {
    return NextResponse.json({ error: 'Password resets require LDAP authentication mode.' }, { status: 501 });
  }
  if (!cfg.webhookUrl) {
    return NextResponse.json(
      { error: 'Password reset delivery is not configured (DECKNEXUS_WEBHOOK_URL).' },
      { status: 501 },
    );
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }
  const parsed = ResetRequestSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Username or email is required.' }, { status: 400 });
  }

  const ip = extractClientIp(req);
  const generic = NextResponse.json(
    { ok: true, message: 'If that account exists, a reset link has been sent.' },
    { headers: { 'Cache-Control': 'no-store' } },
  );

  let username: string;
  if (parsed.data.username) {
    try {
      username = assertValidLdapIdent(parsed.data.username, 'username').toLowerCase();
    } catch {
      return generic;
    }
  } else {
    // Email identifier: resolve to a username; unknown email gets the
    // same generic response (enumeration-safe).
    const email = (parsed.data.email || '').trim().toLowerCase();
    const match = await listLdapUsers(cfg)
      .then((users) => users.find((u) => (u.email || '').toLowerCase() === email))
      .catch(() => undefined);
    if (!match) return generic;
    username = match.username.toLowerCase();
  }

  const limitKey = `pw-reset:${ip}:${username}`;
  if (!credentialMutationLimiter.check(limitKey).allowed) {
    return generic;
  }
  credentialMutationLimiter.recordFailure(limitKey);

  try {
    const profile = await new LdapDirectoryClient(cfg).getUserProfile(username).catch(() => null);
    if (!profile) return generic;

    const ttlMinutes = cfg.passwordResetTtlMinutes;
    const issued = await issueToken({ purpose: 'password-reset', username, email: profile.email, ttlMinutes }, cfg);
    const resetUrl = `${cfg.publicUrl}/password-reset?token=${encodeURIComponent(issued.token)}`;
    const delivery = await notify('auth.password_reset', {
      username,
      email: profile.email,
      token: issued.token,
      resetUrl,
      expiresAt: issued.expiresAt,
    });
    auditEvent(
      {
        actor: username,
        action: 'auth.password_reset_request',
        target: username,
        sourceIp: ip,
        ...mapAuditOutcome(delivery.delivered ? 'ok' : 'delivery-failed'),
      },
      cfg,
    );
  } catch {
    auditEvent(
      {
        actor: username,
        action: 'auth.password_reset_request',
        target: username,
        sourceIp: ip,
        ...mapAuditOutcome('error'),
      },
      cfg,
    );
  }
  return generic;
}
