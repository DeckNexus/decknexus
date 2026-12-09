import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import { getSessionUser } from '@/lib/session';

const SshKeysUpdateSchema = z.object({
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
    return NextResponse.json({ keys });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to load SSH keys';
    return NextResponse.json({ error: message }, { status: 500 });
  }
}

export async function PUT(req: Request) {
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

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }

  const parsed = SshKeysUpdateSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'Expected { keys: string[] } with at most 20 keys.' },
      { status: 400 }
    );
  }

  try {
    const ldap = new LdapDirectoryClient(cfg);
    const saved = await ldap.setUserSshKeys(user.username, parsed.data.keys);
    return NextResponse.json({ ok: true, keys: saved });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to update SSH keys';
    const isValidation =
      /SSH|key|Invalid|Maximum|empty|exceeds|User entry not found/i.test(message);
    return NextResponse.json({ error: message }, { status: isValidation ? 400 : 500 });
  }
}
