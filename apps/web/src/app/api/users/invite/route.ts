import { NextResponse } from 'next/server';
import { z } from 'zod';
import { parseJsonBody } from '@/lib/api';
import { auditEvent, mapAuditOutcome } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { findIdentityCollision } from '@/lib/ident';
import { issueToken, listPendingTokenUsernames, resolveInviteTtlHours } from '@/lib/invites';
import { assertValidLdapIdent, LdapDirectoryClient } from '@/lib/ldap';
import { notify } from '@/lib/notifications';
import { extractClientIp, sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { requireStepUp } from '@/lib/step-up';
import { listLdapUsers } from '@/lib/users-admin';

const InviteSchema = z.object({
  username: z.string().trim().min(1).max(63),
  email: z.string().trim().email().max(254).optional(),
  groups: z.array(z.string().trim().min(1).max(63)).max(32).optional(),
  // Admin-chosen link expiry (UI: 24/72/168/720). Clamped server-side
  // to [1, 720] in resolveInviteTtlHours; absent = cfg.inviteTtlHours.
  expiryHours: z.number().finite().optional(),
  currentPassword: z.string().min(1).max(256).optional(),
  password: z.string().min(1).max(256).optional(),
  totp: z.string().trim().min(1).max(32).optional(),
});

/**
 * §7.4 admin invite. Gated by the fail-closed allowSignup flag. The token
 * is returned to the inviting admin exactly once and also delivered via
 * the DECKNEXUS_WEBHOOK_URL webhook (user.invited) for mailer bridges.
 * TTL: expiryHours when sent (clamped 1h–30d), else
 * DECKNEXUS_INVITE_TTL_HOURS (default 72).
 */
export async function POST(req: Request) {
  const cfg = loadConfig();
  if (!cfg.allowSignup) {
    return NextResponse.json(
      { error: 'Invites are disabled by administrator policy (DECKNEXUS_ALLOW_SIGNUP).' },
      { status: 403 },
    );
  }
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (!user.isAdmin) {
    return NextResponse.json({ error: 'Only administrators can invite users.' }, { status: 403 });
  }
  if (cfg.authMode !== 'ldap') {
    return NextResponse.json({ error: 'Invites require LDAP authentication mode.' }, { status: 501 });
  }

  const parsed = await parseJsonBody(req, InviteSchema, {
    maxBytes: 16_384,
    invalidMessage: 'Valid username (and optional email/groups) required',
  });
  if (!parsed.ok) return parsed.response;

  // Pre-assigning an admin group at invite time is adding to an admin
  // group: step-up required (Plan II P2-6).
  if ((parsed.data.groups || []).some((g) => cfg.adminGroups.includes(g.toLowerCase()))) {
    const stepUp = await requireStepUp(
      req,
      user,
      cfg,
      'user.invite_admin_group',
      parsed.data.currentPassword ?? parsed.data.password,
      parsed.data.totp,
    );
    if (stepUp) return stepUp;
  }

  try {
    const username = assertValidLdapIdent(parsed.data.username, 'username').toLowerCase();
    const existing = await new LdapDirectoryClient(cfg)
      .getUserProfile(username, { allowDisabled: true })
      .catch(() => null);
    if (existing) {
      return NextResponse.json({ error: `User "${username}" already exists` }, { status: 409 });
    }
    // Identity-collision rejection (P1-4) against directory users and
    // other pending invites.
    const [allUsers, pendingInvites] = await Promise.all([
      listLdapUsers(cfg),
      listPendingTokenUsernames('invite', cfg),
    ]);
    const collision = findIdentityCollision(username, [...allUsers.map((u) => u.username), ...pendingInvites]);
    if (collision) {
      return NextResponse.json(
        {
          error: `Username "${username}" collides with existing user "${collision}" in Headscale/WatchTalk identity mapping; choose a different username`,
        },
        { status: 409 },
      );
    }
    const ttlHours = resolveInviteTtlHours(parsed.data.expiryHours, cfg);
    const issued = await issueToken(
      {
        purpose: 'invite',
        username,
        email: parsed.data.email,
        groups: parsed.data.groups || [],
        createdBy: user.username,
        ttlMinutes: ttlHours * 60,
      },
      cfg,
    );
    const inviteUrl = `${cfg.publicUrl}/invite#token=${encodeURIComponent(issued.token)}`;
    const delivery = await notify('user.invited', {
      username,
      email: parsed.data.email,
      groups: parsed.data.groups || [],
      invitedBy: user.username,
      token: issued.token,
      inviteUrl,
      expiresAt: issued.expiresAt,
    });
    auditEvent(
      {
        actor: user.username,
        action: 'user.invite',
        target: username,
        sourceIp: extractClientIp(req, cfg),
        detail: { expiryHours: ttlHours },
        ...mapAuditOutcome('ok'),
      },
      cfg,
    );
    return NextResponse.json(
      {
        ok: true,
        username,
        inviteUrl,
        token: issued.token,
        expiresAt: issued.expiresAt,
        expiryHours: ttlHours,
        webhookDelivered: delivery.delivered,
      },
      { status: 201, headers: { 'Cache-Control': 'no-store' } },
    );
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to create invite', { allowSafeValidation: true }) },
      { status: 400 },
    );
  }
}
