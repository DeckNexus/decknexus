import { NextResponse } from 'next/server';
import { loadConfig } from '@/lib/config';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { WatchTalkAdminClient } from '@/lib/watchtalk';

export const dynamic = 'force-dynamic';

export async function DELETE(
  _req: Request,
  context: { params: Promise<{ deviceId: string }> }
) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const { deviceId } = await context.params;
  if (!/^dev_[a-f0-9]{12}$/.test(deviceId)) {
    return NextResponse.json({ error: 'Invalid device ID' }, { status: 400 });
  }

  try {
    await new WatchTalkAdminClient(cfg).revokeDevice(user.username, deviceId);
    return NextResponse.json({ ok: true, revoked: deviceId }, { headers: { 'Cache-Control': 'no-store' } });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Watch revocation failed') },
      { status: 502 }
    );
  }
}
