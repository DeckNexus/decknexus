import { jsonError, jsonOk } from '@/lib/api';
import { loadConfig } from '@/lib/config';
import { describeCurrentSession, getSessionUser } from '@/lib/session';

export const dynamic = 'force-dynamic';

/**
 * Active sessions. Sessions are stateless JWTs with no server-side
 * registry, so this lists the caller's current session (from verified
 * claims) and says so; revoke-all uses the persisted user-wide cutoff.
 */
export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  const current = await describeCurrentSession(cfg);
  return jsonOk({
    sessions: current ? [current] : [],
    note: 'DeckNexus sessions are stateless; only the current session can be listed. Revoke-all invalidates every session for your account, including this one.',
  });
}
