import { jsonError, jsonOk } from '@/lib/api';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient, sanitizeHeadscaleUsername } from '@/lib/headscale';
import { LdapDirectoryClient } from '@/lib/ldap';
import { evaluateUserNetworkAccess, loadGroupAccessRules } from '@/lib/policy';
import { getSessionUser } from '@/lib/session';
import { listAdminUsers } from '@/lib/users-admin';

export const dynamic = 'force-dynamic';

/**
 * Global search / command palette backend (Plan II §4.11): devices,
 * users (admin), groups, networks. Scoped like the pages they link to:
 * non-admins see their own devices, their groups, and network
 * name/prefix only.
 */
export async function GET(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  const q = (new URL(req.url).searchParams.get('q') || '').trim().toLowerCase().slice(0, 100);
  if (q.length < 2) return jsonOk({ results: [] });

  const results: Array<{ type: string; title: string; detail: string; href: string }> = [];
  const matches = (...fields: Array<string | undefined>) => fields.some((f) => f && f.toLowerCase().includes(q));

  if (cfg.headscaleApiKey) {
    try {
      const hs = new HeadscaleClient(cfg);
      const [nodes, routes, rules] = await Promise.all([
        hs.listNodes(),
        hs.listRoutes().catch(() => []),
        loadGroupAccessRules(cfg).catch(() => []),
      ]);
      const me = sanitizeHeadscaleUsername(user.username);
      for (const node of nodes) {
        if (!user.isAdmin && node.user.toLowerCase() !== me) continue;
        if (matches(node.givenName, node.name, node.user, ...node.ipAddresses, ...(node.forcedTags || []))) {
          results.push({
            type: 'device',
            title: node.givenName || node.name,
            detail: `${node.online ? 'online' : 'offline'} • ${node.ipAddresses.join(', ') || 'no IPs'} • ${node.user}`,
            href: '/decks',
          });
        }
      }
      const matrix = evaluateUserNetworkAccess(
        user.groups,
        user.isAdmin,
        rules,
        routes.map((r) => ({ prefix: r.prefix, nodeName: r.nodeName, enabled: r.enabled })),
      );
      for (const net of matrix) {
        if (matches(net.prefix, net.nodeName)) {
          results.push({
            type: 'network',
            title: net.prefix,
            detail: `${net.granted ? 'granted' : 'restricted'} • via ${net.nodeName}`,
            href: '/nexus',
          });
        }
      }
    } catch {
      /* degraded: return what we have */
    }
  }

  if (cfg.authMode === 'ldap') {
    try {
      const groups = await new LdapDirectoryClient(cfg).listGroups();
      for (const g of groups) {
        const member = g.members.some((m) => m.toLowerCase() === user.username.toLowerCase());
        if (!user.isAdmin && !member) continue;
        if (matches(g.cn, g.description)) {
          results.push({
            type: 'group',
            title: g.cn,
            detail: `${g.members.length} member(s)${g.description ? ` • ${g.description}` : ''}`,
            href: '/groups',
          });
        }
      }
    } catch {
      /* degraded */
    }
    if (user.isAdmin) {
      try {
        const { users } = await listAdminUsers(cfg);
        for (const u of users) {
          if (matches(u.username, u.displayName, u.email)) {
            results.push({
              type: 'user',
              title: u.username,
              detail: [u.displayName, u.email].filter(Boolean).join(' • '),
              href: '/users',
            });
          }
        }
      } catch {
        /* degraded */
      }
    }
  }

  return jsonOk({ results: results.slice(0, 30) });
}
