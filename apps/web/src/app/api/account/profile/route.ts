import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest, readAuditEvents } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient } from '@/lib/ldap';
import { extractClientIp, mutationLimiter } from '@/lib/security';
import { getSessionUser, invalidateLdapProfileCache } from '@/lib/session';

export const dynamic = 'force-dynamic';

/**
 * Account profile API (Plan II §4.14, Slice B-owned): display-name /
 * email edit (LDAP) + login history from the audit log.
 */
export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  let loginHistory: Array<{ ts: string; outcome: string; ip?: string }> = [];
  try {
    const events = await readAuditEvents({ limit: 1000, actor: user.username }, cfg);
    loginHistory = events
      .filter((e) => e.action === 'auth.login' || e.action === 'auth.logout' || e.action === 'auth.step_up')
      .slice(0, 25)
      .map((e) => ({ ts: e.ts, outcome: e.outcome, ip: e.sourceIp }));
  } catch {
    loginHistory = [];
  }
  return jsonOk({
    username: user.username,
    displayName: user.displayName,
    email: user.email ?? '',
    authMode: user.authMode,
    editable: cfg.authMode === 'ldap',
    loginHistory,
  });
}

const Schema = z
  .object({
    displayName: z.string().trim().min(1).max(128),
    email: z.union([z.literal(''), z.string().trim().email().max(254)]).optional(),
  })
  .strict();

export async function PUT(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (cfg.authMode !== 'ldap') {
    return jsonError('Profile editing requires LDAP mode; standalone profile is operator-managed.', 400);
  }
  const parsed = await parseJsonBody(req, Schema, { maxBytes: 4096, invalidMessage: 'displayName is required' });
  if (!parsed.ok) return parsed.response;
  const mut = mutationLimiter.reserve(`mut:${user.username.toLowerCase()}`);
  if (!mut.allowed) {
    return jsonError(
      'Too many requests. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(mut.retryAfterSeconds) },
    );
  }
  const ip = extractClientIp(req, cfg.trustedProxies);
  try {
    const updated = await new LdapDirectoryClient(cfg).updateUserProfile(user.username, {
      displayName: parsed.data.displayName,
      email: parsed.data.email,
    });
    invalidateLdapProfileCache(user.username);
    auditFromRequest(
      req,
      ip,
      {
        actor: user.username,
        action: 'account.profile_update',
        detail: { displayName: updated.displayName, emailSet: Boolean(updated.email) },
      },
      cfg,
    );
    return jsonOk({ ok: true, displayName: updated.displayName, email: updated.email ?? '' });
  } catch (err) {
    auditFromRequest(req, ip, { actor: user.username, action: 'account.profile_update', outcome: 'failure' }, cfg);
    return errorResponse(err, 'Profile update failed', { status: 502, req, allowSafeValidation: true });
  }
}
