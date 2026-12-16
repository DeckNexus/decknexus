import type { NextResponse } from 'next/server';
import { jsonError } from './api';
import type { DeckNexusConfig } from './config';
import { LdapDirectoryClient } from './ldap';
import { notify } from './notifications';
import { loadGroupAccessRules, PolicySyncError, syncPolicyToHeadscale } from './policy';

/**
 * Run policy sync after an LDAP mutation and surface failure as 502 with
 * the LDAP change explicitly noted as applied (plan §4.1). Returns null on
 * success (caller builds its own response), or the error response.
 */
export async function syncAfterMutation(
  cfg: DeckNexusConfig,
  actor: string,
  opts: { force?: boolean } = {},
): Promise<{ errorResponse: NextResponse | null; policySync: string; warnings: string[] }> {
  try {
    const ldap = new LdapDirectoryClient(cfg);
    const [groups, rules] = await Promise.all([ldap.listGroups(), loadGroupAccessRules(cfg)]);
    const result = await syncPolicyToHeadscale(groups, rules, cfg, { actor, force: opts.force });
    if (result.policySync === 'ok') {
      void notify('acl.changed', { actor, policySync: result.policySync, hash: result.hash });
    }
    return { errorResponse: null, policySync: result.policySync, warnings: result.warnings };
  } catch (err) {
    if (err instanceof PolicySyncError) {
      return {
        errorResponse: jsonError(
          'Directory change was applied, but Headscale policy sync failed. Access changes may not take effect until sync succeeds (reconciler will retry).',
          502,
          { code: 'policy_sync_failed', policyDirty: true, ldapChangeApplied: true },
        ),
        policySync: 'failed',
        warnings: [],
      };
    }
    throw err;
  }
}
