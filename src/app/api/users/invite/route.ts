import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { issueToken } from '@/lib/invites';
import { LdapDirectoryClient, assertValidLdapIdent } from '@/lib/ldap';
import { notify } from '@/lib/notifications';
import { extractClientIp, sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { appendAuditEvent } from '@/lib/users-admin';

const InviteSchema = z.object({
  username: z.string().trim().min(1).max(63),
  email: z.string().trim().email().max(254).optional(),
  groups: z.array(z.string().trim().min(1).max(63)).max(32).optional(),
});

/**
 * §7.4 admin invite. Gated by the fail-closed allowSignup flag. The token
 * is returned to the inviting admin exactly once and also delivered via
 * the DECKNEXUS_WEBHOOK_URL webhook (user.invited) for mailer bridges.
 * TTL: DECKNEXUS_INVITE_TTL_HOURS (default 72).
 */
export async function POST(req: Request) {
  const cfg = loadConfig();
  if (!cfg.allowSignup) {
    return NextResponse.json(
      { error: 'Invites are disabled by administrator policy (DECKNEXUS_ALLOW_SIGNUP).' },
      { status: 403 }
    );
  }
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (!user.isAdmin) {
    return NextResponse.json({ error: 'Only administrators can invite users.' }, { status: 403 });
  }
  if (cfg.authMode !== 'ldap') {
    return NextResponse.json(
      { error: 'Invites require LDAP authentication mode.' },
      { status: 501 }
    );
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }
  const parsed = InviteSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Valid username (and optional email/groups) required' }, { status: 400 });
  }

  try {
    const username = assertValidLdapIdent(parsed.data.username, 'username').toLowerCase();
    const existing = await new LdapDirectoryClient(cfg).getUserProfile(username).catch(() => null);
    if (existing) {
      return NextResponse.json({ error: `User "${username}" already exists` }, { status: 409 });
    }
    const ttlHoursRaw = Number.parseInt(process.env.DECKNEXUS_INVITE_TTL_HOURS || '72', 10);
    const ttlHours = Number.isFinite(ttlHoursRaw) ? Math.min(Math.max(ttlHoursRaw, 1), 24 * 30) : 72;
    const issued = await issueToken(
      {
        purpose: 'invite',
        username,
        email: parsed.data.email,
        groups: parsed.data.groups || [],
        createdBy: user.username,
        ttlMinutes: ttlHours * 60,
      },
      cfg
    );
    const inviteUrl = `${cfg.publicUrl}/invite?token=${encodeURIComponent(issued.token)}`;
    const delivery = await notify('user.invited', {
      username,
      email: parsed.data.email,
      groups: parsed.data.groups || [],
      invitedBy: user.username,
      token: issued.token,
      inviteUrl,
      expiresAt: issued.expiresAt,
    });
    await appendAuditEvent(
      {
        actor: user.username,
        action: 'user.invite',
        target: username,
        ip: extractClientIp(req),
        outcome: 'ok',
      },
      cfg
    );
    return NextResponse.json(
      {
        ok: true,
        username,
        inviteUrl,
        token: issued.token,
        expiresAt: issued.expiresAt,
        webhookDelivered: delivery.delivered,
      },
      { status: 201, headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to create invite', { allowSafeValidation: true }) },
      { status: 400 }
    );
  }
}
