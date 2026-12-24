import { jsonError, jsonOk } from '@/lib/api';
import { loadConfig } from '@/lib/config';
import { listAccessRequests, listNotifications } from '@/lib/inbox';
import { getSessionUser } from '@/lib/session';

export const dynamic = 'force-dynamic';

/** Cheap nav-badge counts: pending access requests (admin) + unread. */
export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  try {
    const [pending, notifications] = await Promise.all([
      user.isAdmin ? listAccessRequests(cfg, { status: 'pending' }) : Promise.resolve([]),
      listNotifications(user.username, cfg),
    ]);
    return jsonOk({ pending: pending.length, unread: notifications.filter((n) => !n.readAt).length });
  } catch {
    return jsonOk({ pending: 0, unread: 0, degraded: true });
  }
}
