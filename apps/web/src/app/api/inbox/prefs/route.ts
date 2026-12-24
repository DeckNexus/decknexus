import { jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { loadConfig } from '@/lib/config';
import { getNotificationPrefs, NotificationPrefsSchema, setNotificationPrefs } from '@/lib/inbox';
import { getSessionUser } from '@/lib/session';

export const dynamic = 'force-dynamic';

export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  return jsonOk({ prefs: await getNotificationPrefs(user.username, cfg) });
}

export async function PUT(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  const parsed = await parseJsonBody(req, NotificationPrefsSchema.strict(), {
    maxBytes: 4096,
    invalidMessage: 'Invalid notification preferences',
  });
  if (!parsed.ok) return parsed.response;
  return jsonOk({ ok: true, prefs: await setNotificationPrefs(user.username, parsed.data, cfg) });
}
