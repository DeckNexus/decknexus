import { NextResponse } from 'next/server';
import { parseJsonBody } from '@/lib/api';
import { z } from 'zod';
import { auditEvent, mapAuditOutcome } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { consumeToken, peekToken } from '@/lib/invites';
import { screenNewPassword } from '@/lib/password';
import { credentialMutationLimiter, extractClientIp, sanitizePublicError } from '@/lib/security';
import { revokeAllUserSessions } from '@/lib/session';
import { adminSetUserPassword } from '@/lib/users-admin';

const CompleteSchema = z.object({
  token: z.string().min(16).max(256),
  newPassword: z.string().min(12).max(256),
});

/** §7.4 password reset completion: single-use token → new LDAP password. */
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

  const ip = extractClientIp(req, cfg);
  const limitKey = `pw-reset-complete:${ip}`;
  const limitCheck = credentialMutationLimiter.check(limitKey);
  if (!limitCheck.allowed) {
    return NextResponse.json(
      { error: 'Too many attempts. Please wait before trying again.' },
      { status: 429, headers: { 'Retry-After': String(limitCheck.retryAfterSeconds) } },
    );
  }

  const parsed = await parseJsonBody(req, CompleteSchema, {
    maxBytes: 16_384,
    invalidMessage: 'Reset token and a new password of at least 12 characters are required.',
  });
  if (!parsed.ok) return parsed.response;

  // Peek-then-consume (P2-9): screen the new password first so a
  // rejected password does not burn the single-use reset token.
  const peeked = await peekToken(parsed.data.token, 'password-reset', cfg).catch(() => null);
  if (!peeked) {
    credentialMutationLimiter.recordFailure(limitKey);
    return NextResponse.json({ error: 'Reset token is invalid or expired.' }, { status: 400 });
  }
  const screenError = screenNewPassword(parsed.data.newPassword, peeked.username);
  if (screenError) {
    return NextResponse.json({ error: screenError }, { status: 400 });
  }
  const record = await consumeToken(parsed.data.token, 'password-reset', cfg).catch(() => null);
  if (!record) {
    credentialMutationLimiter.recordFailure(limitKey);
    return NextResponse.json({ error: 'Reset token is invalid or expired.' }, { status: 400 });
  }

  try {
    await adminSetUserPassword(record.username, parsed.data.newPassword, cfg);
    revokeAllUserSessions(record.username);
    credentialMutationLimiter.reset(limitKey);
    auditEvent(
      {
        actor: record.username,
        action: 'auth.password_reset_complete',
        target: record.username,
        sourceIp: ip,
        ...mapAuditOutcome('ok'),
      },
      cfg,
    );
    return NextResponse.json({ ok: true, username: record.username }, { headers: { 'Cache-Control': 'no-store' } });
  } catch (err) {
    auditEvent(
      {
        actor: record.username,
        action: 'auth.password_reset_complete',
        target: record.username,
        sourceIp: ip,
        ...mapAuditOutcome('error'),
      },
      cfg,
    );
    return NextResponse.json(
      {
        error: sanitizePublicError(err, 'Password reset failed; request a new reset link.', {
          allowSafeValidation: true,
        }),
      },
      { status: 400 },
    );
  }
}
