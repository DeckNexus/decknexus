import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import { loadGroupAccessRules, syncPolicyToHeadscale } from '@/lib/policy';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser, invalidateLdapProfileCache } from '@/lib/session';

const MemberSchema = z.object({
  username: z.string().trim().min(1).max(63),
});

async function handleMemberMutation(
  req: Request,
  cn: string,
  action: 'add' | 'delete'
) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (!user.isAdmin) {
    return NextResponse.json({ error: 'Only administrators can modify group membership' }, { status: 403 });
  }
  if (cfg.authMode !== 'ldap') {
    return NextResponse.json({ error: 'Membership management requires LDAP mode' }, { status: 400 });
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }
  const parsed = MemberSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Valid username is required' }, { status: 400 });
  }

  try {
    const ldap = new LdapDirectoryClient(cfg);
    await ldap.setGroupMember(cn, parsed.data.username, action);
    invalidateLdapProfileCache(parsed.data.username);
    const [groups, rules] = await Promise.all([ldap.listGroups(), loadGroupAccessRules(cfg)]);
    await syncPolicyToHeadscale(groups, rules, cfg).catch(() => undefined);
    return NextResponse.json({ ok: true });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Membership update failed', { allowSafeValidation: true }) },
      { status: 400 }
    );
  }
}

export async function POST(req: Request, context: { params: Promise<{ cn: string }> }) {
  const { cn } = await context.params;
  return handleMemberMutation(req, cn, 'add');
}

export async function DELETE(req: Request, context: { params: Promise<{ cn: string }> }) {
  const { cn } = await context.params;
  return handleMemberMutation(req, cn, 'delete');
}
