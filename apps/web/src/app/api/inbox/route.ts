import { errorResponse, jsonError, jsonOk } from '@/lib/api';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { sanitizeHeadscaleUsername } from '@/lib/ident';
import { listAccessRequests, listNotifications } from '@/lib/inbox';
import { loadGroupAccessRules, readPolicyDirty } from '@/lib/policy';
import { isNodeQuarantined, loadQuarantineMap } from '@/lib/quarantine';
import { HeadscaleRoutesClient } from '@/lib/routes';
import { getSessionUser } from '@/lib/session';

export const dynamic = 'force-dynamic';

/**
 * Unified Approvals/Inbox (Plan II §4.3). Generic Secretary-ready queue
 * item shape: { id, type, title, requester, evidence, createdAt,
 * actions: { approve?: {method,path,body}, deny?: {...} } }.
 * Admins see the full queue; users see their own requests, expiring
 * keys and quarantined devices, plus their notifications.
 */
export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);

  try {
    const [allRequests, notifications, rules, dirty] = await Promise.all([
      listAccessRequests(cfg),
      listNotifications(user.username, cfg),
      loadGroupAccessRules(cfg).catch(() => []),
      readPolicyDirty(cfg),
    ]);
    const grantingGroups = (prefix: string) =>
      rules.filter((r) => r.destinations.includes(prefix) || r.destinations.includes('*')).map((r) => r.groupCn);

    const queue: Array<Record<string, unknown>> = [];
    const visibleRequests = user.isAdmin ? allRequests : allRequests.filter((r) => r.username === user.username);
    for (const r of visibleRequests.filter((x) => x.status === 'pending')) {
      queue.push({
        id: r.id,
        type: 'access-request',
        title: `Access to ${r.prefix}${r.nodeName ? ` via ${r.nodeName}` : ''}`,
        requester: r.username,
        evidence: {
          prefix: r.prefix,
          nodeName: r.nodeName,
          reason: r.reason,
          grantingGroups: grantingGroups(r.prefix),
        },
        createdAt: r.createdAt,
        actions: user.isAdmin
          ? {
              approve: {
                method: 'POST',
                path: `/api/inbox/access-requests/${r.id}/decide`,
                body: { action: 'approve' },
              },
              deny: { method: 'POST', path: `/api/inbox/access-requests/${r.id}/decide`, body: { action: 'deny' } },
            }
          : {},
      });
    }

    const degraded: string[] = [];
    if (dirty) degraded.push(`policy-sync dirty since ${dirty.since}: ${dirty.reason}`);

    if (cfg.headscaleApiKey) {
      try {
        const [nodes, qMap, routes] = await Promise.all([
          new HeadscaleClient(cfg).listNodes(),
          loadQuarantineMap(cfg),
          new HeadscaleRoutesClient(cfg).listRoutes(),
        ]);
        const me = sanitizeHeadscaleUsername(user.username);
        for (const route of routes.pending) {
          if (!user.isAdmin && route.owner.toLowerCase() !== me) continue;
          queue.push({
            id: `route:${route.nodeId}:${route.prefix}`,
            type: 'route-approval',
            title: `${route.isExitNode ? 'Exit node' : 'Subnet route'} ${route.prefix} on ${route.nodeName}`,
            requester: route.owner,
            evidence: {
              nodeId: route.nodeId,
              nodeName: route.nodeName,
              prefix: route.prefix,
              isExitNode: route.isExitNode,
            },
            createdAt: null,
            actions: user.isAdmin
              ? {
                  approve: {
                    method: 'POST',
                    path: '/api/routes',
                    body: { nodeId: route.nodeId, prefix: route.prefix, action: 'approve' },
                  },
                  deny: {
                    method: 'POST',
                    path: '/api/routes',
                    body: { nodeId: route.nodeId, prefix: route.prefix, action: 'reject' },
                  },
                }
              : {},
          });
        }
        const soon = Date.now() + 7 * 86_400_000;
        for (const node of nodes) {
          const mine = node.user.toLowerCase() === me;
          if (!user.isAdmin && !mine) continue;
          if (isNodeQuarantined(node, qMap[node.id])) {
            queue.push({
              id: `quarantine:${node.id}`,
              type: 'quarantined-device',
              title: `Quarantined: ${node.givenName || node.name}`,
              requester: node.user,
              evidence: { nodeId: node.id, online: node.online, lastSeen: node.lastSeen },
              createdAt: null,
              actions: {},
              href: '/decks',
            });
          }
          const expiry = node.expiry ? Date.parse(node.expiry) : NaN;
          if (!Number.isNaN(expiry) && expiry <= soon) {
            queue.push({
              id: `expiry:${node.id}`,
              type: 'expiring-key',
              title: `Key ${expiry <= Date.now() ? 'expired' : 'expiring'}: ${node.givenName || node.name}`,
              requester: node.user,
              evidence: { nodeId: node.id, expiry: node.expiry, online: node.online },
              createdAt: null,
              actions: {},
              href: '/decks',
            });
          }
        }
      } catch {
        degraded.push('headscale unreachable — device/route queue unavailable');
      }
    } else {
      degraded.push('headscale API key not configured');
    }

    for (const d of degraded) {
      queue.push({
        id: `degraded:${d.slice(0, 40)}`,
        type: 'degraded-dependency',
        title: d,
        requester: 'system',
        evidence: {},
        createdAt: null,
        actions: {},
        href: '/status',
      });
    }

    const unread = notifications.filter((n) => !n.readAt).length;
    return jsonOk({
      queue,
      requests: visibleRequests,
      notifications,
      counts: {
        pending: queue.filter((q) => q.type === 'access-request' || q.type === 'route-approval').length,
        unread,
      },
      isAdmin: user.isAdmin,
    });
  } catch (err) {
    return errorResponse(err, 'Failed to load inbox', { status: 502 });
  }
}
