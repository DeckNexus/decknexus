import { NextResponse } from 'next/server';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { evaluateUserNetworkAccess, loadGroupAccessRules } from '@/lib/policy';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  try {
    const hs = new HeadscaleClient(cfg);
    const [routes, rules] = await Promise.all([
      hs.listRoutes().catch(() => []),
      loadGroupAccessRules(cfg).catch(() => []),
    ]);

    const accessMatrix = evaluateUserNetworkAccess(
      user.groups,
      user.isAdmin,
      rules,
      routes.map((r) => ({
        prefix: r.prefix,
        nodeName: r.nodeName,
        enabled: r.enabled,
      }))
    );

    const visibleNetworks = user.isAdmin
      ? accessMatrix
      : accessMatrix.filter((n) => n.granted);

    return NextResponse.json(
      {
        userGroups: user.groups,
        isAdmin: user.isAdmin,
        networks: visibleNetworks,
        rules: user.isAdmin
          ? rules
          : rules.filter((r) =>
              user.groups.some((g) => g.toLowerCase() === r.groupCn.toLowerCase())
            ),
      },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to load Nexus access matrix') },
      { status: 502 }
    );
  }
}
