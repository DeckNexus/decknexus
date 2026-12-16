import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import {
  compileHeadscaleAclPolicyWithWarnings,
  GroupAccessRuleSchema,
  groupAccessRuleWarnings,
  loadGroupAccessRules,
  saveGroupAccessRules,
  withGroupRulesLock,
} from '@/lib/policy';
import { syncAfterMutation } from '@/lib/policy-response';
import { extractClientIp } from '@/lib/security';
import { getSessionUser, invalidateLdapProfileCache } from '@/lib/session';
import { requireStepUp } from '@/lib/step-up';

const PutAccessSchema = z
  .object({
    destinations: z.array(z.string().trim().min(1)).max(64).default([]),
    ports: z.array(z.string().trim().min(1)).max(32).default(['*']),
    description: z.string().trim().max(200).optional(),
    currentPassword: z.string().min(1).max(256).optional(),
    force: z.boolean().optional().default(false),
  })
  .strict();

const DeleteSchema = z
  .object({
    currentPassword: z.string().min(1).max(256).optional(),
    force: z.boolean().optional().default(false),
  })
  .strict();

export async function PUT(req: Request, context: { params: Promise<{ cn: string }> }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!user.isAdmin) return jsonError('Only administrators can modify firewall/network access rules', 403);
  const { cn } = await context.params;
  const parsed = await parseJsonBody(req, PutAccessSchema, {
    maxBytes: 16_384,
    invalidMessage: 'Invalid access rule payload',
  });
  if (!parsed.ok) return parsed.response;
  const ip = extractClientIp(req, cfg.trustedProxies);
  const stepUp = await requireStepUp(req, user, cfg, 'group.rule_update', parsed.data.currentPassword);
  if (stepUp) return stepUp;

  try {
    // Validate -> dry-run compile -> persist -> sync (§4.3). Nothing is
    // saved if validation or group existence fails.
    let ruleWarnings: string[] = [];
    if (cfg.authMode === 'ldap' && parsed.data.destinations.length > 0) {
      const groups = await new LdapDirectoryClient(cfg).listGroups();
      if (!groups.some((g) => g.cn.toLowerCase() === cn.toLowerCase())) {
        return jsonError(`Group "${cn}" does not exist`, 404);
      }
    }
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
        ruleWarnings = groupAccessRuleWarnings(rule);
        next.push(rule);
      }
      // Dry-run compile before persisting.
      compileHeadscaleAclPolicyWithWarnings([], next, cfg.adminGroups, []);
      await saveGroupAccessRules(next, cfg);
      return next;
    });

    auditFromRequest(
      req,
      ip,
      {
        actor: user.username,
        action: 'group.rule_update',
        target: cn,
        detail: { destinations: parsed.data.destinations, ports: parsed.data.ports, warnings: ruleWarnings },
      },
      cfg,
    );
    if (cfg.authMode === 'ldap') {
      const sync = await syncAfterMutation(cfg, user.username, { force: parsed.data.force });
      if (sync.errorResponse) return sync.errorResponse;
      return jsonOk({
        ok: true,
        rules: filtered,
        policySync: sync.policySync,
        warnings: [...ruleWarnings, ...sync.warnings],
      });
    }
    return jsonOk({ ok: true, rules: filtered, warnings: ruleWarnings });
  } catch (err) {
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'group.rule_update', target: cn, outcome: 'failure' },
      cfg,
    );
    return errorResponse(err, 'Failed to update access rules', { status: 400, req, allowSafeValidation: true });
  }
}

export async function DELETE(req: Request, context: { params: Promise<{ cn: string }> }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!user.isAdmin) return jsonError('Only administrators can delete groups', 403);
  if (cfg.authMode !== 'ldap') return jsonError('Group deletion requires LDAP mode', 400);
  const { cn } = await context.params;
  const parsed = await parseJsonBody(req, DeleteSchema, { maxBytes: 4096, allowEmpty: true });
  if (!parsed.ok) return parsed.response;
  const ip = extractClientIp(req, cfg.trustedProxies);
  const stepUp = await requireStepUp(req, user, cfg, 'group.delete', parsed.data.currentPassword);
  if (stepUp) return stepUp;

  try {
    const ldap = new LdapDirectoryClient(cfg);
    await ldap.deleteGroup(cn);
    invalidateLdapProfileCache();
    await withGroupRulesLock(async () => {
      const existing = await loadGroupAccessRules(cfg);
      const next = existing.filter((r) => r.groupCn.toLowerCase() !== cn.toLowerCase());
      await saveGroupAccessRules(next, cfg);
      return next;
    });
    auditFromRequest(req, ip, { actor: user.username, action: 'group.delete', target: cn }, cfg);
    const sync = await syncAfterMutation(cfg, user.username, { force: parsed.data.force });
    if (sync.errorResponse) return sync.errorResponse;
    return jsonOk({ ok: true, policySync: sync.policySync, warnings: sync.warnings });
  } catch (err) {
    auditFromRequest(req, ip, { actor: user.username, action: 'group.delete', target: cn, outcome: 'failure' }, cfg);
    return errorResponse(err, 'Failed to delete group', { status: 400, req, allowSafeValidation: true });
  }
}
