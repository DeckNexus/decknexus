import { NextResponse } from 'next/server';
import { z } from 'zod';
import { ELUVIX_TIERS, loadConfig } from '@/lib/config';
import { HeadscaleClient, sanitizeHeadscaleUsername } from '@/lib/headscale';
import { provisionWatchPairingForUser } from '@/lib/orchestrator';
import {
  effectiveNodeOwner,
  isNodeQuarantined,
  loadQuarantineMap,
  type QuarantineRecord,
} from '@/lib/quarantine';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { sanitizeWatchUserId, WatchTalkAdminClient } from '@/lib/watchtalk';

export const dynamic = 'force-dynamic';

const CreatePairingSchema = z.object({
  deviceLabel: z.string().trim().min(1).max(64).optional(),
  tier: z.enum(ELUVIX_TIERS).optional(),
  memoryOn: z.boolean().optional(),
  ttlSeconds: z.number().int().min(30).max(900).optional(),
});

export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  let uid: string;
  try {
    uid = sanitizeWatchUserId(user.username);
  } catch {
    return NextResponse.json(
      { error: 'Current username cannot map to a WatchTalk tenant.' },
      { status: 400 }
    );
  }

  let tenant = null;
  let watchtalkError: string | null = null;
  if (cfg.watchtalkAdminToken) {
    try {
      const wt = new WatchTalkAdminClient(cfg);
      const users = await wt.listUsers();
      tenant = users.find((u) => u.user_id === uid) || null;
    } catch (err) {
      watchtalkError = sanitizePublicError(err, 'WatchTalk unavailable');
    }
  } else {
    watchtalkError = 'WatchTalk admin token not configured';
  }

  let phoneNodes: Awaited<ReturnType<HeadscaleClient['listNodes']>> = [];
  if (cfg.headscaleApiKey) {
    try {
      const [allNodes, qMap] = await Promise.all([
        new HeadscaleClient(cfg).listNodes(),
        loadQuarantineMap(cfg).catch(() => ({} as Record<string, QuarantineRecord>)),
      ]);
      const ownerKey = sanitizeHeadscaleUsername(user.username);
      phoneNodes = allNodes.filter((n) => effectiveNodeOwner(n, qMap[n.id]) === ownerKey);
    } catch {
      phoneNodes = [];
    }
  }

  return NextResponse.json(
    {
      tenant,
      phoneNodes,
      watchtalkError,
      tailnetWsUrl: cfg.watchtalkTailnetWsUrl,
      wanWsUrl: cfg.watchtalkWanWsUrl,
      headscalePublicUrl: cfg.headscalePublicUrl,
    },
    { headers: { 'Cache-Control': 'no-store' } }
  );
}

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (!cfg.allowDeviceRegistration && !user.isAdmin) {
    return NextResponse.json({ error: 'Device self-registration is disabled.' }, { status: 403 });
  }

  let rawBody: unknown = {};
  try {
    rawBody = await req.json();
  } catch {
    rawBody = {};
  }
  const parsed = CreatePairingSchema.safeParse(rawBody);
  if (!parsed.success) {
    return NextResponse.json({ error: parsed.error.issues[0]?.message || 'Invalid pairing options' }, { status: 400 });
  }

  if (cfg.headscaleApiKey && !user.isAdmin) {
    try {
      const [allNodes, qMap] = await Promise.all([
        new HeadscaleClient(cfg).listNodes(),
        loadQuarantineMap(cfg).catch(() => ({} as Record<string, QuarantineRecord>)),
      ]);
      const ownerKey = sanitizeHeadscaleUsername(user.username);
      const hasQuarantined = allNodes.some(
        (n) => effectiveNodeOwner(n, qMap[n.id]) === ownerKey && isNodeQuarantined(n, qMap[n.id])
      );
      if (hasQuarantined) {
        return NextResponse.json(
          { error: 'Device pairing is suspended while one of your devices is quarantined.' },
          { status: 403 }
        );
      }
    } catch {
      const qMap = await loadQuarantineMap(cfg).catch(() => ({} as Record<string, QuarantineRecord>));
      const ownerKey = sanitizeHeadscaleUsername(user.username);
      if (
        Object.values(qMap).some(
          (r) =>
            r.originalOwner.toLowerCase() === ownerKey &&
            (r.status === 'quarantined' || r.status === 'blocked')
        )
      ) {
        return NextResponse.json(
          { error: 'Device pairing is suspended while one of your devices is quarantined.' },
          { status: 403 }
        );
      }
    }
  }

  try {
    const result = await provisionWatchPairingForUser(user, {
      ...parsed.data,
      cfg,
    });
    return NextResponse.json(result, { status: 201, headers: { 'Cache-Control': 'no-store' } });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to provision pairing') },
      { status: 502 }
    );
  }
}
