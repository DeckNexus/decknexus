import { NextResponse } from 'next/server';
import { z } from 'zod';
import { ELUVIX_TIERS, loadConfig } from '@/lib/config';
import { EluvixAdminClient, eluvixUserIdFor } from '@/lib/eluvix';
import { getSessionUser } from '@/lib/session';
import { sanitizeWatchUserId, WatchTalkAdminClient } from '@/lib/watchtalk';

export const dynamic = 'force-dynamic';

const UpdateAiSchema = z.object({
  tier: z.enum(ELUVIX_TIERS),
  memoryOn: z.boolean(),
});

export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const uid = sanitizeWatchUserId(user.username);
  let tier = cfg.defaultTier;
  let memoryOn = true;
  let keySetOnWatchTalk = false;

  if (cfg.watchtalkAdminToken) {
    try {
      const wt = new WatchTalkAdminClient(cfg);
      const found = (await wt.listUsers()).find((u) => u.user_id === uid);
      if (found) {
        tier = found.eluvix_tier;
        memoryOn = found.eluvix_memory_on;
        keySetOnWatchTalk = found.eluvix_key_set;
      }
    } catch {
      // fall through
    }
  }

  let keys: Awaited<ReturnType<EluvixAdminClient['listKeysForUser']>> = [];
  let gateway = null;
  if (cfg.eluvixAdminKey) {
    const eluvix = new EluvixAdminClient(cfg);
    try {
      keys = await eluvix.listKeysForUser(user.username);
    } catch {
      keys = [];
    }
    gateway = await eluvix.probeGateway(tier);
  }

  return NextResponse.json(
    {
      eluvixUserId: eluvixUserIdFor(user.username),
      tier,
      memoryOn,
      tiers: [...ELUVIX_TIERS],
      keySetOnWatchTalk,
      keys,
      gateway,
      adminConfigured: Boolean(cfg.eluvixAdminKey),
    },
    { headers: { 'Cache-Control': 'no-store' } }
  );
}

export async function PUT(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }
  const parsed = UpdateAiSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: parsed.error.issues[0]?.message || 'Invalid settings' }, { status: 400 });
  }

  try {
    const updated = await new WatchTalkAdminClient(cfg).upsertUser(user.username, {
      display_name: user.displayName,
      eluvix_url: cfg.eluvixApiUrl,
      eluvix_tier: parsed.data.tier,
      eluvix_memory_on: parsed.data.memoryOn,
    });
    return NextResponse.json({ tenant: updated }, { headers: { 'Cache-Control': 'no-store' } });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to update AI settings';
    return NextResponse.json({ error: message }, { status: 502 });
  }
}

export async function POST() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  if (!cfg.eluvixAdminKey) {
    return NextResponse.json({ error: 'Eluvix admin key is not configured' }, { status: 503 });
  }

  try {
    const minted = await new EluvixAdminClient(cfg).rotateUserKey(user.username);
    if (cfg.watchtalkAdminToken) {
      await new WatchTalkAdminClient(cfg).upsertUser(user.username, {
        display_name: user.displayName,
        eluvix_url: cfg.eluvixApiUrl,
        eluvix_api_key: minted.key,
      });
    }
    return NextResponse.json(
      {
        rotated: true,
        keyId: minted.id,
        keyPrefix: minted.key.slice(0, 10),
        userId: minted.userId,
      },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Key rotation failed';
    return NextResponse.json({ error: message }, { status: 502 });
  }
}
