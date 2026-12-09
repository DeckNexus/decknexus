import { NextResponse } from 'next/server';
import { z } from 'zod';
import { ELUVIX_TIERS, loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { provisionWatchPairingForUser } from '@/lib/orchestrator';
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

  const uid = sanitizeWatchUserId(user.username);
  let tenant = null;
  let watchtalkError: string | null = null;
  if (cfg.watchtalkAdminToken) {
    try {
      const wt = new WatchTalkAdminClient(cfg);
      const users = await wt.listUsers();
      tenant = users.find((u) => u.user_id === uid) || null;
    } catch (err) {
      watchtalkError = err instanceof Error ? err.message : 'WatchTalk unavailable';
    }
  } else {
    watchtalkError = 'WatchTalk admin token not configured';
  }

  let phoneNodes: Awaited<ReturnType<HeadscaleClient['listNodes']>> = [];
  if (cfg.headscaleApiKey) {
    try {
      phoneNodes = await new HeadscaleClient(cfg).listNodes(user.username);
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
  const user = await getSessionUser(cfg);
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

  try {
    const result = await provisionWatchPairingForUser(user, {
      ...parsed.data,
      cfg,
    });
    return NextResponse.json(result, { status: 201, headers: { 'Cache-Control': 'no-store' } });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to provision pairing';
    return NextResponse.json({ error: message }, { status: 502 });
  }
}
