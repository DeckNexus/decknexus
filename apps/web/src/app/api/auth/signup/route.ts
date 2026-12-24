import { NextResponse } from 'next/server';
import { z } from 'zod';
import { parseJsonBody } from '@/lib/api';
import { auditEvent } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { findIdentityCollision } from '@/lib/ident';
import { consumeToken, peekToken } from '@/lib/invites';
import { assertValidLdapIdent, LdapDirectoryClient } from '@/lib/ldap';
import { screenNewPassword } from '@/lib/password';
import { credentialMutationLimiter, extractClientIp, sanitizePublicError } from '@/lib/security';
import { invalidateLdapProfileCache } from '@/lib/session';
import { createLdapUser, listLdapUsers } from '@/lib/users-admin';

const SignupSchema = z
  .object({
    username: z.string().trim().min(1).max(63),
    password: z.string().min(12).max(256),
    email: z.string().trim().email().max(254).optional(),
    displayName: z.string().trim().min(1).max(128).optional(),
    inviteToken: z.string().trim().min(1).max(256).optional(),
  })
  .strict();

/**
 * §7.4 account creation. Gated by the fail-closed allowSignup flag and
 * LDAP mode. With inviteToken: consumes the single-use invite (username,
 * email, and groups come from the invite record — the submitted username
 * must match it). Without: direct self-service creation with no groups,
 * only because the operator explicitly enabled signup.
 */
export async function POST(req: Request) {
  const cfg = loadConfig();
  if (!cfg.allowSignup) {
    return NextResponse.json(
      { error: 'Self-service account creation is disabled by administrator policy.' },
      { status: 403 },
    );
  }
  if (cfg.authMode !== 'ldap') {
    return NextResponse.json({ error: 'Account creation requires LDAP authentication mode.' }, { status: 501 });
  }
  const ip = extractClientIp(req, cfg);
  const limitKey = `signup:${ip}`;
  const limitCheck = credentialMutationLimiter.check(limitKey);
  if (!limitCheck.allowed) {
    return NextResponse.json(
      { error: 'Too many attempts. Please wait before trying again.' },
      { status: 429, headers: { 'Retry-After': String(limitCheck.retryAfterSeconds) } },
    );
  }
  const parsed = await parseJsonBody(req, SignupSchema, {
    maxBytes: 16_384,
    invalidMessage: 'Username and a password of at least 12 characters are required.',
  });
  if (!parsed.ok) return parsed.response;

  try {
    let username = assertValidLdapIdent(parsed.data.username, 'username').toLowerCase();
    let email = parsed.data.email;
    let groups: string[] = [];
    let viaInvite = false;

    if (parsed.data.inviteToken) {
      // Peek-then-consume (P2-9): a username mismatch or screened
      // password must neither burn the token nor leak the invited
      // username — every failure is the same generic message.
      const peeked = await peekToken(parsed.data.inviteToken, 'invite', cfg).catch(() => null);
      if (!peeked || peeked.username.toLowerCase() !== username) {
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
        return NextResponse.json(
          { error: 'This invite cannot be completed; contact an administrator.' },
          { status: 409 },
        );
      }
      const record = await consumeToken(parsed.data.inviteToken, 'invite', cfg).catch(() => null);
      if (!record) {
        credentialMutationLimiter.recordFailure(limitKey);
        return NextResponse.json({ error: 'Invite token is invalid or expired.' }, { status: 400 });
      }
      username = record.username.toLowerCase();
      email = record.email || email;
      groups = record.groups;
      viaInvite = true;
    }

    const created = await createLdapUser(
      { username, password: parsed.data.password, displayName: parsed.data.displayName, email },
      cfg,
    );
    const ldap = new LdapDirectoryClient(cfg);
    const joinedGroups: string[] = [];
    const failedGroups: string[] = [];
    for (const cn of groups) {
      try {
        await ldap.setGroupMember(cn, username, 'add');
        joinedGroups.push(cn);
      } catch {
        failedGroups.push(cn);
      }
    }
    invalidateLdapProfileCache(username);
    credentialMutationLimiter.reset(limitKey);
    auditEvent(
      {
        actor: username,
        action: viaInvite ? 'user.invite_accept' : 'user.signup',
        target: username,
        sourceIp: ip,
        ...(failedGroups.length ? { detail: { rawOutcome: 'partial', failedGroups } } : {}),
      },
      cfg,
    );
    return NextResponse.json(
      {
        ok: true,
        username: created.username,
        groups: joinedGroups,
        failedGroups,
        message: 'Account created — you can now sign in.',
      },
      { status: 201, headers: { 'Cache-Control': 'no-store' } },
    );
  } catch (err) {
    credentialMutationLimiter.recordFailure(limitKey);
    return NextResponse.json(
      {
        error: sanitizePublicError(err, 'Account creation failed', { allowSafeValidation: true }),
      },
      { status: 400 },
    );
  }
}
