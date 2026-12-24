import { errorResponse, jsonError, jsonOk } from '@/lib/api';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import { loadGroupAccessRules, policyDiffForCurrentState } from '@/lib/policy';
import { getSessionUser } from '@/lib/session';
import { listLdapUsers } from '@/lib/users-admin';

export const dynamic = 'force-dynamic';

/** Admin dry-run: compiled policy + diff vs live Headscale policy (§4.4). */
export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!user.isAdmin) return jsonError('Only administrators can view the policy diff', 403);
  try {
    const [groups, rules, users] = await Promise.all([
      cfg.authMode === 'ldap' ? new LdapDirectoryClient(cfg).listGroups() : Promise.resolve([]),
      loadGroupAccessRules(cfg),
      cfg.authMode === 'ldap' ? listLdapUsers(cfg) : Promise.resolve([]),
    ]);
    const excludeMembers = new Set(users.filter((u) => u.disabled).map((u) => u.username.toLowerCase()));
    const result = await policyDiffForCurrentState(groups, rules, cfg, undefined, { excludeMembers });
    return jsonOk({
      compiled: result.compiled,
      hash: result.hash,
      warnings: result.warnings,
      diff: result.diff,
      policyDirty: result.dirty,
      policySync: cfg.headscaleApiKey ? 'enabled' : 'disabled',
    });
  } catch (err) {
    return errorResponse(err, 'Failed to compute policy diff', { status: 502 });
  }
}
