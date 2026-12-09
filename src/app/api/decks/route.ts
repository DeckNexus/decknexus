import { NextResponse } from 'next/server';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient, sanitizeHeadscaleUsername } from '@/lib/headscale';
import {
  effectiveNodeOwner,
  isNodeQuarantined,
  loadQuarantineMap,
  type QuarantineRecord,
} from '@/lib/quarantine';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

export async function GET(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }

  const url = new URL(req.url);
  const scopeAll = user.isAdmin && url.searchParams.get('all') === '1';

  try {
    const hs = new HeadscaleClient(cfg);
    const [allNodes, preAuthKeys, qMap] = await Promise.all([
      hs.listNodes(),
      hs.listPreAuthKeys(user.username).catch(() => []),
      loadQuarantineMap(cfg).catch(() => ({} as Record<string, QuarantineRecord>)),
    ]);

    const ownerKey = sanitizeHeadscaleUsername(user.username);
    const normalizedNodes = allNodes.map((n) => {
      const rec = qMap[n.id];
      const owner = effectiveNodeOwner(n, rec);
      const forcedTags =
        isNodeQuarantined(n, rec) && !n.forcedTags.includes('tag:quarantined')
          ? [...n.forcedTags, 'tag:quarantined']
          : n.forcedTags;
      return {
        ...n,
        user: owner || n.user,
        forcedTags,
      };
    });

    const nodes = scopeAll
      ? normalizedNodes
      : normalizedNodes.filter((n) => n.user.toLowerCase() === ownerKey);

    return NextResponse.json(
      {
        nodes,
        preAuthKeys,
        headscalePublicUrl: cfg.headscalePublicUrl,
        maxDevicesPerUser: cfg.maxDevicesPerUser,
        isAdmin: user.isAdmin,
      },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to query Headscale') },
      { status: 502 }
    );
  }
}
