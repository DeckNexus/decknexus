import { NextResponse } from 'next/server';
import { loadConfig } from '@/lib/config';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { listAdminUsers } from '@/lib/users-admin';

/** §7.4 admin user list/search (?q= typeahead, ?limit=). */
export async function GET(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (!user.isAdmin) {
    return NextResponse.json({ error: 'Only administrators can list users.' }, { status: 403 });
  }
  const url = new URL(req.url);
  const q = url.searchParams.get('q') || undefined;
  const limitRaw = Number.parseInt(url.searchParams.get('limit') || '', 10);
  try {
    const result = await listAdminUsers(cfg, {
      query: q,
      limit: Number.isFinite(limitRaw) ? limitRaw : undefined,
    });
    return NextResponse.json(result, { headers: { 'Cache-Control': 'no-store' } });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to list users') },
      { status: 502 }
    );
  }
}
