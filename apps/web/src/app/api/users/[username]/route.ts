import { NextResponse } from 'next/server';
import { z } from 'zod';
import { parseJsonBody } from '@/lib/api';
import { auditEvent } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient, sanitizeHeadscaleUsername } from '@/lib/headscale';
import { issueToken } from '@/lib/invites';
import { assertValidLdapIdent, LdapDirectoryClient } from '@/lib/ldap';
import { notify } from '@/lib/notifications';
import { syncAfterMutation } from '@/lib/policy-response';
import { effectiveNodeOwner, loadQuarantineMap } from '@/lib/quarantine';
import { extractClientIp, sanitizePublicError } from '@/lib/security';
import { getSessionUser, revokeAllUserSessions } from '@/lib/session';
import { requireStepUp } from '@/lib/step-up';
import { setLdapUserDisabled } from '@/lib/users-admin';

const ActionSchema = z
  .object({
    action: z.enum(['disable', 'enable', 'reset-password']),
    currentPassword: z.string().min(1).max(256).optional(),
    password: z.string().min(1).max(256).optional(),
    totp: z.string().trim().min(1).max(32).optional(),
  })
  .strict();

/**
 * §7.4 admin user actions: POST /api/users/[username] {action}.
 * disable toggles LDAP shadowExpire (pwdAccountLockedTime fallback),
 * revokes sessions, expires the user's Headscale nodes, revokes their
 * pre-auth keys, and syncs policy (disabled members are excluded from
 * the compiled policy) — revocation must actually revoke (Plan II
 * P1-3). Enable re-syncs policy. reset-password issues a single-use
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
  const parsed = await parseJsonBody(req, ActionSchema, {
    maxBytes: 16_384,
    invalidMessage: 'action must be disable, enable, or reset-password',
  });
  if (!parsed.ok) return parsed.response;
  const { action } = parsed.data;
  if (action === 'disable' && username === user.username.toLowerCase()) {
    return NextResponse.json({ error: 'You cannot disable your own account.' }, { status: 400 });
  }
  const stepUp = await requireStepUp(
    req,
    user,
    cfg,
    `user.${action}`,
    parsed.data.currentPassword ?? parsed.data.password,
    parsed.data.totp,
  );
  if (stepUp) return stepUp;

  const ip = extractClientIp(req, cfg);
  try {
    const profile = await new LdapDirectoryClient(cfg).getUserProfile(username, { allowDisabled: true });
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
      const resetUrl = `${cfg.publicUrl}/password-reset#token=${encodeURIComponent(issued.token)}`;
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
    let nodesExpired = 0;
    let preAuthKeysRevoked = 0;
    const revocationFailures: string[] = [];
    if (disabled) {
      revokeAllUserSessions(username, cfg);
      if (cfg.headscaleApiKey) {
        const hs = new HeadscaleClient(cfg);
        const ownerKey = sanitizeHeadscaleUsername(username);
        try {
          const [nodes, qMap] = await Promise.all([hs.listNodes(), loadQuarantineMap(cfg)]);
          for (const node of nodes.filter((n) => effectiveNodeOwner(n, qMap[n.id]) === ownerKey)) {
            try {
              await hs.expireNode(node.id);
              nodesExpired += 1;
            } catch {
              revocationFailures.push(`node ${node.id} expire failed`);
            }
          }
        } catch {
          revocationFailures.push('node listing failed');
        }
        try {
          const keys = await hs.listPreAuthKeys(username);
          for (const key of keys.filter((k) => !k.used)) {
            try {
              await hs.expirePreAuthKey(key.id);
              preAuthKeysRevoked += 1;
            } catch {
              revocationFailures.push(`pre-auth key ${key.id} revoke failed`);
            }
          }
        } catch {
          revocationFailures.push('pre-auth key listing failed');
        }
      } else {
        revocationFailures.push('headscale not configured; nodes/keys not revoked');
      }
    }
    const sync = await syncAfterMutation(cfg, user.username);
    auditEvent(
      {
        actor: user.username,
        action: `user.${action}`,
        target: username,
        sourceIp: ip,
        detail: { nodesExpired, preAuthKeysRevoked, revocationFailures, policySync: sync.policySync },
      },
      cfg,
    );
    if (sync.errorResponse) return sync.errorResponse;
    return NextResponse.json(
      {
        ok: true,
        username,
        disabled,
        nodesExpired,
        preAuthKeysRevoked,
        revocationFailures,
        policySync: sync.policySync,
        warnings: sync.warnings,
        message: disabled
          ? `Disabled ${username}; sessions revoked, ${nodesExpired} node(s) expired, ${preAuthKeysRevoked} pre-auth key(s) revoked.`
          : `Enabled ${username}.`,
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
