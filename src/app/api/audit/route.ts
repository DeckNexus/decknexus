import { NextResponse } from 'next/server';
import { loadConfig } from '@/lib/config';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { readAuditEvents } from '@/lib/users-admin';

/**
 * §7.4 audit viewer API (admin). Contract with Slice A's audit.ts:
 * JSONL at DECKNEXUS_AUDIT_LOG_PATH or <stateDir>/audit.jsonl, one
 * {ts,actor,action,target,ip,outcome} per line; absent file → {events:[]}.
 * Query: ?limit= (1..1000, default 200) &action= &actor=. Newest first.
 */
export async function GET(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (!user.isAdmin) {
    return NextResponse.json({ error: 'Only administrators can read the audit log.' }, { status: 403 });
  }
  const url = new URL(req.url);
  const limitRaw = Number.parseInt(url.searchParams.get('limit') || '', 10);
  try {
    const events = await readAuditEvents(cfg, {
      limit: Number.isFinite(limitRaw) ? limitRaw : undefined,
      action: url.searchParams.get('action') || undefined,
      actor: url.searchParams.get('actor') || undefined,
    });
    return NextResponse.json({ events }, { headers: { 'Cache-Control': 'no-store' } });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to read audit log') },
      { status: 502 }
    );
  }
}
