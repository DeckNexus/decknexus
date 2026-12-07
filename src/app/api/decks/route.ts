import { NextResponse } from 'next/server';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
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
    const [nodes, preAuthKeys] = await Promise.all([
      hs.listNodes(scopeAll ? undefined : user.username),
      hs.listPreAuthKeys(user.username).catch(() => []),
    ]);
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
    const message = err instanceof Error ? err.message : 'Failed to query Headscale';
    return NextResponse.json({ error: message }, { status: 502 });
  }
}
