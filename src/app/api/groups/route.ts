import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import { loadGroupAccessRules, syncPolicyToHeadscale } from '@/lib/policy';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser, invalidateLdapProfileCache } from '@/lib/session';

const CreateGroupSchema = z.object({
  cn: z.string().trim().min(2).max(63),
  description: z.string().trim().max(200).optional(),
});

export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  try {
    const allRules = await loadGroupAccessRules(cfg).catch(() => []);
    if (cfg.authMode !== 'ldap') {
      const visibleGroups = user.groups.map((cn) => ({ cn, dn: '', members: [user.username] }));
      const visibleRules = user.isAdmin
        ? allRules
        : allRules.filter((r) =>
            user.groups.some((g) => g.toLowerCase() === r.groupCn.toLowerCase())
          );
      return NextResponse.json(
        {
          groups: visibleGroups,
          rules: visibleRules,
          canCreateGroup: false,
          canManageGroups: user.isAdmin,
        },
        { headers: { 'Cache-Control': 'no-store' } }
      );
    }

    const ldap = new LdapDirectoryClient(cfg);
    const allGroups = await ldap.listGroups();
    const caller = user.username.toLowerCase();

    const groups = user.isAdmin
      ? allGroups
      : allGroups
          .filter((g) => g.members.some((m) => m.toLowerCase() === caller))
          .map((g) => ({
            ...g,
            members: [user.username],
          }));

    const visibleGroupNames = new Set(groups.map((g) => g.cn.toLowerCase()));
    const rules = user.isAdmin
      ? allRules
      : allRules.filter((r) => visibleGroupNames.has(r.groupCn.toLowerCase()));

    const canCreateGroup =
      cfg.groupCreationPolicy === 'delegated' ||
      (cfg.groupCreationPolicy === 'admins' && user.isAdmin);
    return NextResponse.json(
      { groups, rules, canCreateGroup, canManageGroups: user.isAdmin },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to list groups') },
      { status: 502 }
    );
  }
}

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (cfg.authMode !== 'ldap') {
    return NextResponse.json({ error: 'Group management requires LDAP mode' }, { status: 400 });
  }
  const allowed =
    cfg.groupCreationPolicy === 'delegated' ||
    (cfg.groupCreationPolicy === 'admins' && user.isAdmin);
  if (!allowed) {
    return NextResponse.json({ error: 'Group creation is restricted by policy' }, { status: 403 });
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }
  const parsed = CreateGroupSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Valid group name is required' }, { status: 400 });
  }

  try {
    const ldap = new LdapDirectoryClient(cfg);
    const group = await ldap.createGroup(parsed.data.cn, parsed.data.description);
    invalidateLdapProfileCache();
    const [allGroups, rules] = await Promise.all([ldap.listGroups(), loadGroupAccessRules(cfg)]);
    await syncPolicyToHeadscale(allGroups, rules, cfg).catch(() => undefined);
    return NextResponse.json({ group }, { status: 201 });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to create group', { allowSafeValidation: true }) },
      { status: 400 }
    );
  }
}
