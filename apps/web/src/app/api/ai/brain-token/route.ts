import { errorResponse, jsonError, jsonOk } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { hasEluvixBrainAccess, mintBrainPortalToken } from '@/lib/eluvix';
import { extractClientIp, keyRotationLimiter } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

export const dynamic = 'force-dynamic';

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);

  if (!hasEluvixBrainAccess(user, cfg)) {
    return jsonError(
      `Access denied: membership in LDAP group "${cfg.eluvixBrainGroup}" is required for Eluvix Brain.`,
      403,
    );
  }

  if (!cfg.eluvixBrainUrl || !cfg.eluvixBrainGatewaySecret) {
    return jsonError('Eluvix Brain integration is not configured on this portal.', 503);
  }

  const quota = keyRotationLimiter.reserve(`brain-token:${user.username.toLowerCase()}`);
  if (!quota.allowed) {
    return jsonError(
      'Too many token requests. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(quota.retryAfterSeconds) },
    );
  }

  const ip = extractClientIp(req, cfg.trustedProxies);
  try {
    const minted = await mintBrainPortalToken(cfg, user);
    auditFromRequest(
      req,
      ip,
      {
        actor: user.username,
        action: 'ai.brain_token_mint',
        target: minted.tenantId,
        detail: { rolePreset: minted.rolePreset },
      },
      cfg,
    );
    return jsonOk(minted);
  } catch (err) {
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'ai.brain_token_mint', outcome: 'failure' },
      cfg,
    );
    return errorResponse(err, 'Failed to mint Eluvix Brain token', { status: 502, req });
  }
}
