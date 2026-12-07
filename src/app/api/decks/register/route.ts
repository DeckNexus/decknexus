import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { getSessionUser } from '@/lib/session';

const RegisterSchema = z.object({
  key: z.string().trim().min(10).max(512),
});

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) {
    return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  }
  if (!cfg.allowDeviceRegistration && !user.isAdmin) {
    return NextResponse.json({ error: 'Device self-registration is disabled.' }, { status: 403 });
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }
  const parsed = RegisterSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Valid node registration key or command is required' }, { status: 400 });
  }

  try {
    const hs = new HeadscaleClient(cfg);
    if (!user.isAdmin) {
      const existing = await hs.listNodes(user.username);
      if (existing.length >= cfg.maxDevicesPerUser) {
        return NextResponse.json(
          { error: `Device limit reached (${cfg.maxDevicesPerUser} max devices).` },
          { status: 409 }
        );
      }
    }
    const node = await hs.registerNode(user.username, parsed.data.key);
    return NextResponse.json({ node }, { status: 201 });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Device registration failed';
    const status = message.includes('Invalid node') ? 400 : 502;
    return NextResponse.json({ error: message }, { status });
  }
}
