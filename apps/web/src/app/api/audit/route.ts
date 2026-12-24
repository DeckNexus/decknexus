import { NextResponse } from 'next/server';
import { readAuditEvents } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

/**
 * §7.4 audit viewer API (admin). Single reader: src/lib/audit.ts
 * readAuditEvents over cfg.auditLogPath. Query: ?limit= &action= &actor=.
 * Newest first; sourceIp is also exposed as ip for the UI.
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
    const raw = await readAuditEvents(
      {
        limit: Number.isFinite(limitRaw) ? limitRaw : undefined,
        action: url.searchParams.get('action') || undefined,
        actor: url.searchParams.get('actor') || undefined,
        since: url.searchParams.get('since') || undefined,
      },
      cfg,
    );
    const events = raw.map((e) => ({ ...e, ip: e.sourceIp }));
    return NextResponse.json({ events }, { headers: { 'Cache-Control': 'no-store' } });
  } catch (err) {
    return NextResponse.json({ error: sanitizePublicError(err, 'Failed to read audit log') }, { status: 502 });
  }
}
