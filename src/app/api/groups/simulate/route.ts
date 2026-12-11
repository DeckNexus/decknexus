import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { LdapDirectoryClient } from '@/lib/ldap';
import { compileHeadscaleAclPolicy, loadGroupAccessRules } from '@/lib/policy';
import { loadQuarantineMap } from '@/lib/quarantine';
import { simulateAcl } from '@/lib/routes';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

const SimulateSchema = z
  .object({
    username: z.string().trim().min(1).max(63).optional(),
    nodeId: z.string().regex(/^\d+$/).optional(),
    destination: z.string().trim().min(1).max(128),
    port: z.number().int().min(1).max(65535),
  })
  .refine((v) => Boolean(v.username || v.nodeId), {
    message: 'username or nodeId is required',
  });

/**
 * §6.4/§7.4 ACL simulator: POST {username|nodeId, destination, port}
 * → {decision, matchedRuleIndex, matchedSrc, matchedDst, explanation}.
 * Evaluates the compiled policy read-only; nothing is pushed. Non-admins
 * may only simulate themselves / their own nodes. Destination may be an
 * IP, CIDR, tag:…, autogroup:self, or a node id via "node:<id>".
 */
export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }
  const parsed = SimulateSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'username or nodeId, destination, and port (1..65535) are required' },
      { status: 400 }
    );
  }
  const { destination, port } = parsed.data;

  try {
    const hs = cfg.headscaleApiKey ? new HeadscaleClient(cfg) : null;
    const nodes = hs ? await hs.listNodes().catch(() => []) : [];

    let username = parsed.data.username?.toLowerCase();
    let nodeTags: string[] = [];
    if (parsed.data.nodeId) {
      const node = nodes.find((n) => n.id === parsed.data.nodeId);
      if (!node) return NextResponse.json({ error: 'Source node not found' }, { status: 404 });
      username = node.user.toLowerCase();
      nodeTags = Array.from(new Set([...node.forcedTags, ...node.validTags]));
    }
    if (!username) return NextResponse.json({ error: 'username or nodeId is required' }, { status: 400 });
    if (!user.isAdmin && username !== user.username.toLowerCase()) {
      return NextResponse.json(
        { error: 'Only administrators can simulate access for other users.' },
        { status: 403 }
      );
    }

    let destinationOwner: string | undefined;
    let destinationTags: string[] = [];
    let destinationIps: string[] = [];
    const destNodeMatch = destination.match(/^node:(\d+)$/);
    if (destNodeMatch) {
      const destNode = nodes.find((n) => n.id === destNodeMatch[1]);
      if (!destNode) return NextResponse.json({ error: 'Destination node not found' }, { status: 404 });
      destinationOwner = destNode.user;
      destinationTags = Array.from(new Set([...destNode.forcedTags, ...destNode.validTags]));
      destinationIps = destNode.ipAddresses;
    }

    const [groups, rules, qMap] = await Promise.all([
      cfg.authMode === 'ldap'
        ? new LdapDirectoryClient(cfg).listGroups()
        : Promise.resolve(
            user.groups.map((cn) => ({ cn, dn: '', members: [user.username] }))
          ),
      loadGroupAccessRules(cfg),
      loadQuarantineMap(cfg).catch(() => ({})),
    ]);
    const policy = compileHeadscaleAclPolicy(
      groups,
      rules,
      cfg.adminGroups,
      Object.values(qMap)
    );
    const subjectIsAdmin =
      username === user.username.toLowerCase()
        ? user.isAdmin
        : groups.some(
            (g) =>
              cfg.adminGroups.includes(g.cn.toLowerCase()) &&
              g.members.some((m) => m.toLowerCase() === username)
          );

    const result = simulateAcl(policy, {
      username,
      isAdmin: subjectIsAdmin,
      nodeTags,
      destination,
      port,
      destinationOwner,
      destinationTags,
      destinationIps,
    });
    return NextResponse.json(
      { username, destination, port, ...result },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'ACL simulation failed') },
      { status: 502 }
    );
  }
}
