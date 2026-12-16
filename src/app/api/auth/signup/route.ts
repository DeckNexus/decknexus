import { NextResponse } from 'next/server';
import { z } from 'zod';
import { auditEvent } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { consumeToken } from '@/lib/invites';
import { assertValidLdapIdent, LdapDirectoryClient } from '@/lib/ldap';
import { credentialMutationLimiter, extractClientIp, sanitizePublicError } from '@/lib/security';
import { invalidateLdapProfileCache } from '@/lib/session';
import { createLdapUser } from '@/lib/users-admin';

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
  const ip = extractClientIp(req, cfg.trustedProxies);
  const limitKey = `signup:${ip}`;
  const limitCheck = credentialMutationLimiter.check(limitKey);
  if (!limitCheck.allowed) {
    return NextResponse.json(
      { error: 'Too many attempts. Please wait before trying again.' },
      { status: 429, headers: { 'Retry-After': String(limitCheck.retryAfterSeconds) } },
    );
  }
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }
  const parsed = SignupSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'Username and a password of at least 12 characters are required.' },
      { status: 400 },
    );
  }

  try {
    let username = assertValidLdapIdent(parsed.data.username, 'username').toLowerCase();
    let email = parsed.data.email;
    let groups: string[] = [];
    let viaInvite = false;

    if (parsed.data.inviteToken) {
      const record = await consumeToken(parsed.data.inviteToken, 'invite', cfg).catch(() => null);
      if (!record) {
        credentialMutationLimiter.recordFailure(limitKey);
        return NextResponse.json({ error: 'Invite token is invalid or expired.' }, { status: 400 });
      }
      if (record.username.toLowerCase() !== username) {
        credentialMutationLimiter.recordFailure(limitKey);
        return NextResponse.json(
          { error: `This invite is for username "${record.username}"; sign up with that username.` },
          { status: 400 },
        );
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
