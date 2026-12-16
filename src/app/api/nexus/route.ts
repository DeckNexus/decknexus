import { errorResponse, jsonError, jsonOk } from '@/lib/api';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { evaluateUserNetworkAccess, loadGroupAccessRules } from '@/lib/policy';
import { getSessionUser } from '@/lib/session';

export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  try {
    const hs = new HeadscaleClient(cfg);
    const rules = await loadGroupAccessRules(cfg); // fail-closed
    let routes: Awaited<ReturnType<HeadscaleClient['listRoutes']>> = [];
    const degraded: string[] = [];
    try {
      routes = await hs.listRoutes();
    } catch {
      degraded.push('routes');
    }
    const accessMatrix = evaluateUserNetworkAccess(
      user.groups,
      user.isAdmin,
      rules,
      routes.map((r) => ({ prefix: r.prefix, nodeName: r.nodeName, enabled: r.enabled })),
    );
    // Restricted networks are visible (name/prefix) so users can discover
    // what to request; rule details stay admin/member-scoped (§6.5).
    return jsonOk({
      userGroups: user.groups,
      isAdmin: user.isAdmin,
      networks: accessMatrix,
      rules: user.isAdmin
        ? rules
        : rules.filter((r) => user.groups.some((g) => g.toLowerCase() === r.groupCn.toLowerCase())),
      ...(degraded.length ? { degraded } : {}),
    });
  } catch (err) {
    return errorResponse(err, 'Failed to load Nexus access matrix', { status: 502 });
  }
}
