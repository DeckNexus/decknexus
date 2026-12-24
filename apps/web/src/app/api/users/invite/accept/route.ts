import { NextResponse } from 'next/server';
import { z } from 'zod';
import { parseJsonBody } from '@/lib/api';
import { auditEvent, mapAuditOutcome } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { findIdentityCollision } from '@/lib/ident';
import { consumeToken, peekToken } from '@/lib/invites';
import { LdapDirectoryClient } from '@/lib/ldap';
import { screenNewPassword } from '@/lib/password';
import { credentialMutationLimiter, extractClientIp, sanitizePublicError } from '@/lib/security';
import { invalidateLdapProfileCache } from '@/lib/session';
import { createLdapUser, listLdapUsers } from '@/lib/users-admin';

const AcceptSchema = z.object({
  token: z.string().min(16).max(256),
  password: z.string().min(12).max(256),
  displayName: z.string().trim().min(1).max(128).optional(),
});

/** §7.4 invite accept: single-use token → LDAP user (+ invited groups). */
export async function POST(req: Request) {
  const cfg = loadConfig();
  if (!cfg.allowSignup) {
    return NextResponse.json(
      { error: 'Invites are disabled by administrator policy (DECKNEXUS_ALLOW_SIGNUP).' },
      { status: 403 },
    );
  }
  if (cfg.authMode !== 'ldap') {
    return NextResponse.json({ error: 'Invites require LDAP authentication mode.' }, { status: 501 });
  }

  const ip = extractClientIp(req, cfg);
  const limitKey = `invite-accept:${ip}`;
  const limitCheck = credentialMutationLimiter.check(limitKey);
  if (!limitCheck.allowed) {
    return NextResponse.json(
      { error: 'Too many attempts. Please wait before trying again.' },
      { status: 429, headers: { 'Retry-After': String(limitCheck.retryAfterSeconds) } },
    );
  }

  const parsed = await parseJsonBody(req, AcceptSchema, {
    maxBytes: 16_384,
    invalidMessage: 'Invite token and a password of at least 12 characters are required.',
  });
  if (!parsed.ok) return parsed.response;

  // Peek-then-consume (P2-9): validate password screening against the
  // invited username before burning the single-use token.
  const peeked = await peekToken(parsed.data.token, 'invite', cfg).catch(() => null);
  if (!peeked) {
    credentialMutationLimiter.recordFailure(limitKey);
    return NextResponse.json({ error: 'Invite token is invalid or expired.' }, { status: 400 });
  }
  const screenError = screenNewPassword(parsed.data.password, peeked.username);
  if (screenError) {
    return NextResponse.json({ error: screenError }, { status: 400 });
  }
  const collision = findIdentityCollision(
    peeked.username,
    (await listLdapUsers(cfg).catch(() => [])).map((u) => u.username),
  );
  if (collision) {
    return NextResponse.json({ error: 'This invite cannot be completed; contact an administrator.' }, { status: 409 });
  }
  const record = await consumeToken(parsed.data.token, 'invite', cfg).catch(() => null);
  if (!record) {
    credentialMutationLimiter.recordFailure(limitKey);
    return NextResponse.json({ error: 'Invite token is invalid or expired.' }, { status: 400 });
  }

  try {
    const created = await createLdapUser(
      {
        username: record.username,
        password: parsed.data.password,
        displayName: parsed.data.displayName,
        email: record.email,
      },
      cfg,
    );
    const ldap = new LdapDirectoryClient(cfg);
    const joinedGroups: string[] = [];
    const failedGroups: string[] = [];
    for (const cn of record.groups) {
      try {
        await ldap.setGroupMember(cn, record.username, 'add');
        joinedGroups.push(cn);
      } catch {
        failedGroups.push(cn);
      }
    }
    invalidateLdapProfileCache(record.username);
    credentialMutationLimiter.reset(limitKey);
    auditEvent(
      {
        actor: record.username,
        action: 'user.invite_accept',
        target: record.username,
        sourceIp: ip,
        ...mapAuditOutcome(failedGroups.length ? 'partial' : 'ok'),
      },
      cfg,
    );
    return NextResponse.json(
      { ok: true, username: created.username, groups: joinedGroups, failedGroups },
      { status: 201, headers: { 'Cache-Control': 'no-store' } },
    );
  } catch (err) {
    // Token is already consumed (single-use); the admin must re-invite.
    auditEvent(
      {
        actor: record.username,
        action: 'user.invite_accept',
        target: record.username,
        sourceIp: ip,
        ...mapAuditOutcome('error'),
      },
      cfg,
    );
    return NextResponse.json(
      {
        error: sanitizePublicError(
          err,
          'Failed to create account from invite; ask an administrator to re-invite you.',
          { allowSafeValidation: true },
        ),
      },
      { status: 400 },
    );
  }
}
