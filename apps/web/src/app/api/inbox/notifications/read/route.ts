import { z } from 'zod';
import { jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { loadConfig } from '@/lib/config';
import { markNotificationsRead } from '@/lib/inbox';
import { getSessionUser } from '@/lib/session';

export const dynamic = 'force-dynamic';

const Schema = z.object({ ids: z.union([z.literal('all'), z.array(z.string().max(64)).max(200)]) }).strict();

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  const parsed = await parseJsonBody(req, Schema, { maxBytes: 8192, invalidMessage: 'ids is required' });
  if (!parsed.ok) return parsed.response;
  const marked = await markNotificationsRead(user.username, parsed.data.ids, cfg);
  return jsonOk({ ok: true, marked });
}
