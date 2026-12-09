import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import { credentialMutationLimiter, extractClientIp, sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

const SshKeysUpdateSchema = z.object({
  currentPassword: z.string().min(1).max(256),
  keys: z.array(z.string().max(4096)).max(20),
});

export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  if (user.authMode !== 'ldap') {
    return NextResponse.json(
      { error: 'SSH key management requires LDAP authentication mode.' },
      { status: 400 }
    );
  }

  try {
    const ldap = new LdapDirectoryClient(cfg);
    const keys = await ldap.getUserSshKeys(user.username);
    return NextResponse.json({ keys }, { headers: { 'Cache-Control': 'no-store' } });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to load SSH keys') },
      { status: 500 }
    );
  }
}

export async function PUT(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  if (!cfg.allowSshKeyManagement) {
    return NextResponse.json(
      { error: 'Self-service SSH key management is disabled by administrator policy.' },
      { status: 403 }
    );
  }
  if (user.authMode !== 'ldap') {
    return NextResponse.json(
      { error: 'SSH key management requires LDAP authentication mode.' },
      { status: 400 }
    );
  }

  const ip = extractClientIp(req);
  const limitKey = `ssh:${ip}:${user.username.toLowerCase()}`;
  const limitCheck = credentialMutationLimiter.check(limitKey);
  if (!limitCheck.allowed) {
    return NextResponse.json(
      { error: 'Too many SSH key update attempts. Please wait before trying again.' },
      { status: 429, headers: { 'Retry-After': String(limitCheck.retryAfterSeconds) } }
    );
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }

  const parsed = SshKeysUpdateSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'Current password and { keys: string[] } (max 20) are required.' },
      { status: 400 }
    );
  }

  try {
    const ldap = new LdapDirectoryClient(cfg);
    const saved = await ldap.setUserSshKeys(
      user.username,
      parsed.data.keys,
      parsed.data.currentPassword
    );
    credentialMutationLimiter.reset(limitKey);
    return NextResponse.json({ ok: true, keys: saved }, { headers: { 'Cache-Control': 'no-store' } });
  } catch (err) {
    credentialMutationLimiter.recordFailure(limitKey);
    const rawMsg = err instanceof Error ? err.message : '';
    if (rawMsg.includes('verification failed')) {
      return NextResponse.json({ error: 'Current password verification failed' }, { status: 401 });
    }
    const isValidation =
      /SSH|key|Invalid|Maximum|empty|exceeds|User entry not found/i.test(rawMsg);
    return NextResponse.json(
      {
        error: sanitizePublicError(err, 'Failed to update SSH keys', {
          allowSafeValidation: isValidation,
        }),
      },
      { status: isValidation ? 400 : 500 }
    );
  }
}
