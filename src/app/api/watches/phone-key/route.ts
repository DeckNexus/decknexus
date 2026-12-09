import { NextResponse } from 'next/server';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { assertUserCanEnrollDevice } from '@/lib/quarantine';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

export const dynamic = 'force-dynamic';

export async function POST() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (!cfg.allowDeviceRegistration && !user.isAdmin) {
    return NextResponse.json({ error: 'Device self-registration is disabled.' }, { status: 403 });
  }

  if (!cfg.headscaleApiKey) {
    return NextResponse.json({ error: 'Headscale API key not configured' }, { status: 503 });
  }

  try {
    const hs = new HeadscaleClient(cfg);
    const gate = await assertUserCanEnrollDevice(hs, cfg, user, {
      includeUnusedPreAuthKeys: true,
    });
    if (!gate.ok) {
      return NextResponse.json({ error: gate.error }, { status: gate.status });
    }
    const key = await hs.createPreAuthKey({
      user: user.username,
      reusable: false,
      ephemeral: false,
      ttlMinutes: 30,
    });
    const command = `tailscale up --login-server ${cfg.headscalePublicUrl} --authkey ${key.key}`;
    return NextResponse.json(
      { key, command, loginServer: cfg.headscalePublicUrl },
      { status: 201, headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to mint Headscale key') },
      { status: 502 }
    );
  }
}
