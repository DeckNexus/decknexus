import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import {
  GroupAccessRuleSchema,
  loadGroupAccessRules,
  saveGroupAccessRules,
  syncPolicyToHeadscale,
  withGroupRulesLock,
} from '@/lib/policy';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser, invalidateLdapProfileCache } from '@/lib/session';

const PutAccessSchema = z.object({
  destinations: z.array(z.string().trim().min(1)).default([]),
  ports: z.array(z.string().trim().min(1)).default(['*']),
  description: z.string().trim().max(200).optional(),
});

export async function PUT(req: Request, context: { params: Promise<{ cn: string }> }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (!user.isAdmin) {
    return NextResponse.json({ error: 'Only administrators can modify firewall/network access rules' }, { status: 403 });
  }

  const { cn } = await context.params;
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }
  const parsed = PutAccessSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid access rule payload' }, { status: 400 });
  }

  try {
    const filtered = await withGroupRulesLock(async () => {
      const existing = await loadGroupAccessRules(cfg);
      const next = existing.filter((r) => r.groupCn.toLowerCase() !== cn.toLowerCase());
      if (parsed.data.destinations.length > 0) {
        const rule = GroupAccessRuleSchema.parse({
          groupCn: cn,
          destinations: parsed.data.destinations,
          ports: parsed.data.ports.length > 0 ? parsed.data.ports : ['*'],
          description: parsed.data.description,
        });
        next.push(rule);
      }
      await saveGroupAccessRules(next, cfg);
      return next;
    });

    if (cfg.authMode === 'ldap') {
      const ldap = new LdapDirectoryClient(cfg);
      const groups = await ldap.listGroups();
      await syncPolicyToHeadscale(groups, filtered, cfg);
    }
    return NextResponse.json({ ok: true, rules: filtered });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to update access rules', { allowSafeValidation: true }) },
      { status: 400 }
    );
  }
}

export async function DELETE(_req: Request, context: { params: Promise<{ cn: string }> }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (!user.isAdmin) {
    return NextResponse.json({ error: 'Only administrators can delete groups' }, { status: 403 });
  }
  if (cfg.authMode !== 'ldap') {
    return NextResponse.json({ error: 'Group deletion requires LDAP mode' }, { status: 400 });
  }

  const { cn } = await context.params;
  try {
    const ldap = new LdapDirectoryClient(cfg);
    await ldap.deleteGroup(cn);
    invalidateLdapProfileCache();
    const filtered = await withGroupRulesLock(async () => {
      const existing = await loadGroupAccessRules(cfg);
      const next = existing.filter((r) => r.groupCn.toLowerCase() !== cn.toLowerCase());
      await saveGroupAccessRules(next, cfg);
      return next;
    });
    const groups = await ldap.listGroups();
    await syncPolicyToHeadscale(groups, filtered, cfg).catch(() => undefined);
    return NextResponse.json({ ok: true });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to delete group', { allowSafeValidation: true }) },
      { status: 400 }
    );
  }
}
