import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { assertUserCanEnrollDevice } from '@/lib/quarantine';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

const RegisterSchema = z.object({
  key: z.string().trim().min(10).max(512),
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
    const gate = await assertUserCanEnrollDevice(hs, cfg, user, {
      includeUnusedPreAuthKeys: false,
    });
    if (!gate.ok) {
      return NextResponse.json({ error: gate.error }, { status: gate.status });
    }
    const node = await hs.registerNode(user.username, parsed.data.key);
    return NextResponse.json({ node }, { status: 201 });
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : '';
    const isValidation = rawMsg.includes('Invalid node') || rawMsg.includes('Registration key');
    return NextResponse.json(
      {
        error: sanitizePublicError(err, 'Device registration failed', {
          allowSafeValidation: isValidation,
        }),
      },
      { status: isValidation ? 400 : 502 }
    );
  }
}
