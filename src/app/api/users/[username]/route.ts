import { NextResponse } from 'next/server';
import { z } from 'zod';
import { auditEvent } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { issueToken } from '@/lib/invites';
import { assertValidLdapIdent, LdapDirectoryClient } from '@/lib/ldap';
import { notify } from '@/lib/notifications';
import { extractClientIp, sanitizePublicError } from '@/lib/security';
import { getSessionUser, revokeAllUserSessions } from '@/lib/session';
import { requireStepUp } from '@/lib/step-up';
import { setLdapUserDisabled } from '@/lib/users-admin';

const ActionSchema = z
  .object({
    action: z.enum(['disable', 'enable', 'reset-password']),
    currentPassword: z.string().min(1).max(256).optional(),
  })
  .strict();

/**
 * §7.4 admin user actions: POST /api/users/[username] {action}.
 * disable/enable toggle LDAP shadowExpire (pwdAccountLockedTime fallback)
 * and revoke sessions on disable; reset-password issues a single-use
 * reset token delivered via webhook and returned to the admin once.
 * All actions are admin + step-up gated.
 */
export async function POST(req: Request, context: { params: Promise<{ username: string }> }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (!user.isAdmin) {
    return NextResponse.json({ error: 'Only administrators can manage users.' }, { status: 403 });
  }
  if (cfg.authMode !== 'ldap') {
    return NextResponse.json({ error: 'User actions require LDAP authentication mode.' }, { status: 501 });
  }
  const { username: rawUsername } = await context.params;
  let username: string;
  try {
    username = assertValidLdapIdent(decodeURIComponent(rawUsername), 'username').toLowerCase();
  } catch {
    return NextResponse.json({ error: 'Invalid username' }, { status: 400 });
  }
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }
  const parsed = ActionSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'action must be disable, enable, or reset-password' }, { status: 400 });
  }
  const { action } = parsed.data;
  if (action === 'disable' && username === user.username.toLowerCase()) {
    return NextResponse.json({ error: 'You cannot disable your own account.' }, { status: 400 });
  }
  const stepUp = await requireStepUp(req, user, cfg, `user.${action}`, parsed.data.currentPassword);
  if (stepUp) return stepUp;

  const ip = extractClientIp(req, cfg.trustedProxies);
  try {
    const profile = await new LdapDirectoryClient(cfg).getUserProfile(username);
    if (!profile) return NextResponse.json({ error: `User "${username}" not found` }, { status: 404 });

    if (action === 'reset-password') {
      const issued = await issueToken(
        {
          purpose: 'password-reset',
          username,
          email: profile.email,
          createdBy: user.username,
          ttlMinutes: cfg.passwordResetTtlMinutes,
        },
        cfg,
      );
      const resetUrl = `${cfg.publicUrl}/password-reset?token=${encodeURIComponent(issued.token)}`;
      const delivery = await notify('auth.password_reset', {
        username,
        email: profile.email,
        token: issued.token,
        resetUrl,
        expiresAt: issued.expiresAt,
        issuedByAdmin: user.username,
      });
      revokeAllUserSessions(username, cfg);
      auditEvent(
        {
          actor: user.username,
          action: 'user.reset_password',
          target: username,
          sourceIp: ip,
          detail: { webhookDelivered: delivery.delivered },
        },
        cfg,
      );
      return NextResponse.json(
        {
          ok: true,
          username,
          message: delivery.delivered
            ? `Password reset link sent for ${username}; existing sessions revoked.`
            : `Password reset link issued for ${username} (webhook not delivered); existing sessions revoked.`,
          resetUrl,
          expiresAt: issued.expiresAt,
          webhookDelivered: delivery.delivered,
        },
        { headers: { 'Cache-Control': 'no-store' } },
      );
    }

    const disabled = action === 'disable';
    await setLdapUserDisabled(username, disabled, cfg);
    if (disabled) revokeAllUserSessions(username, cfg);
    auditEvent({ actor: user.username, action: `user.${action}`, target: username, sourceIp: ip }, cfg);
    return NextResponse.json(
      {
        ok: true,
        username,
        disabled,
        message: disabled ? `Disabled ${username}; existing sessions revoked.` : `Enabled ${username}.`,
      },
      { headers: { 'Cache-Control': 'no-store' } },
    );
  } catch (err) {
    auditEvent(
      { actor: user.username, action: `user.${action}`, target: username, sourceIp: ip, outcome: 'failure' },
      cfg,
    );
    return NextResponse.json(
      { error: sanitizePublicError(err, `Failed to ${action} user`, { allowSafeValidation: true }) },
      { status: 502 },
    );
  }
}
