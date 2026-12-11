import { errorResponse, jsonError, jsonOk } from '@/lib/api';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient, sanitizeHeadscaleUsername } from '@/lib/headscale';
import { effectiveNodeOwner, isNodeQuarantined, loadQuarantineMap, quarantineDrift } from '@/lib/quarantine';
import { getSessionUser } from '@/lib/session';

export async function GET(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  const scopeAll = user.isAdmin && new URL(req.url).searchParams.get('all') === '1';

  try {
    const hs = new HeadscaleClient(cfg);
    // Fail-closed state load; pre-auth list failure degrades explicitly.
    const [allNodes, qMap] = await Promise.all([hs.listNodes(), loadQuarantineMap(cfg)]);
    let preAuthKeys: Array<Record<string, unknown>> = [];
    let degraded: string[] = [];
    try {
      const rawKeys = await hs.listPreAuthKeys(user.username);
      // Show-once: list carries metadata only, never key material (§4.6).
      preAuthKeys = rawKeys.map((k) => ({
        id: k.id,
        user: k.user,
        keyPrefix: k.key ? `${k.key.slice(0, 12)}…` : '',
        reusable: k.reusable,
        ephemeral: k.ephemeral,
        used: k.used,
        expiration: k.expiration,
        createdAt: k.createdAt,
        aclTags: k.aclTags,
      }));
    } catch {
      degraded = ['preAuthKeys'];
    }

    const ownerKey = sanitizeHeadscaleUsername(user.username);
    const normalizedNodes = allNodes.map((n) => {
      const rec = qMap[n.id];
      const owner = effectiveNodeOwner(n, rec);
      const forcedTags =
        isNodeQuarantined(n, rec) && !n.forcedTags.includes('tag:quarantined')
          ? [...n.forcedTags, 'tag:quarantined']
          : n.forcedTags;
      return { ...n, user: owner || n.user, forcedTags, quarantineStatus: rec?.status ?? null };
    });
    const nodes = scopeAll ? normalizedNodes : normalizedNodes.filter((n) => n.user.toLowerCase() === ownerKey);

    return jsonOk({
      nodes,
      preAuthKeys,
      headscalePublicUrl: cfg.headscalePublicUrl,
      maxDevicesPerUser: cfg.maxDevicesPerUser,
      isAdmin: user.isAdmin,
      ...(degraded.length ? { degraded } : {}),
      ...(user.isAdmin ? { quarantineDrift: quarantineDrift(allNodes, qMap) } : {}),
    });
  } catch (err) {
    return errorResponse(err, 'Failed to query Headscale', { status: 502, req });
  }
}
