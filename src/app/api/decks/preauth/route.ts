import { NextResponse } from 'next/server';
import QRCode from 'qrcode';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { assertUserCanEnrollDevice } from '@/lib/quarantine';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

const PreAuthSchema = z.object({
  reusable: z.boolean().optional().default(false),
  ephemeral: z.boolean().optional().default(false),
  ttlMinutes: z.number().int().min(5).max(60 * 24 * 30).optional().default(60),
});

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  if (!cfg.allowDeviceRegistration && !user.isAdmin) {
    return NextResponse.json({ error: 'Device self-registration is disabled.' }, { status: 403 });
  }

  let body: unknown = {};
  try {
    body = await req.json();
  } catch {
    body = {};
  }
  const parsed = PreAuthSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid pre-auth key options' }, { status: 400 });
  }

  if (!user.isAdmin && parsed.data.reusable) {
    return NextResponse.json(
      { error: 'Only administrators can create reusable pre-auth keys.' },
      { status: 403 }
    );
  }
  const ttlMinutes = user.isAdmin ? parsed.data.ttlMinutes : Math.min(parsed.data.ttlMinutes, 60);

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
      reusable: user.isAdmin ? parsed.data.reusable : false,
      ephemeral: parsed.data.ephemeral,
      ttlMinutes,
    });
    const command = `tailscale up --login-server=${cfg.headscalePublicUrl} --authkey=${key.key}`;
    const qrDataUrl = await QRCode.toDataURL(command, {
      margin: 1,
      width: 220,
      color: { dark: '#22d3ee', light: '#07090f' },
    });
    return NextResponse.json(
      { preAuthKey: key, command, qrDataUrl },
      { status: 201, headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to create pre-auth key') },
      { status: 502 }
    );
  }
}
