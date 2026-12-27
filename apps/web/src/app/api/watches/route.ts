import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { ELUVIX_TIERS, loadConfig } from '@/lib/config';
import { hasEluvixBrainAccess } from '@/lib/eluvix';
import { HeadscaleClient, sanitizeHeadscaleUsername } from '@/lib/headscale';
import { detectNewWatchDevices } from '@/lib/notifications';
import { provisionWatchPairingForUser } from '@/lib/orchestrator';
import { effectiveNodeOwner, isNodeQuarantined, loadQuarantineMap } from '@/lib/quarantine';
import { extractClientIp, mutationLimiter, pairingLimiter, sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { publicWatchTalkTenant, sanitizeWatchUserId, WatchTalkAdminClient } from '@/lib/watchtalk';

export const dynamic = 'force-dynamic';

const CreatePairingSchema = z
  .object({
    deviceLabel: z.string().trim().min(1).max(64).optional(),
    tier: z.enum(ELUVIX_TIERS).optional(),
    memoryOn: z.boolean().optional(),
    ttlSeconds: z.number().int().min(30).max(900).optional(),
  })
  .strict();

export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  let uid: string;
  try {
    uid = sanitizeWatchUserId(user.username);
  } catch {
    return jsonError('Current username cannot map to a WatchTalk tenant.', 400);
  }

  let tenant = null;
  let watchtalkError: string | null = null;
  if (cfg.watchtalkAdminToken) {
    try {
      const users = await new WatchTalkAdminClient(cfg).listUsers();
      const found = users.find((u) => u.user_id === uid);
      tenant = found ? publicWatchTalkTenant(found) : null;
      if (tenant) {
        // Pairing completion detection: newly appeared devices fire
        // watch.pairing_complete (baseline on first observation).
        void detectNewWatchDevices(
          cfg,
          user.username,
          tenant.devices.map((d) => d.device_id),
        ).catch(() => undefined);
      }
    } catch (err) {
      watchtalkError = sanitizePublicError(err, 'WatchTalk unavailable');
    }
  } else {
    watchtalkError = 'WatchTalk admin token not configured';
  }

  let phoneNodes: Awaited<ReturnType<HeadscaleClient['listNodes']>> = [];
  const degraded: string[] = [];
  if (cfg.headscaleApiKey) {
    try {
      const [allNodes, qMap] = await Promise.all([new HeadscaleClient(cfg).listNodes(), loadQuarantineMap(cfg)]);
      const ownerKey = sanitizeHeadscaleUsername(user.username);
      phoneNodes = allNodes.filter((n) => effectiveNodeOwner(n, qMap[n.id]) === ownerKey);
    } catch {
      degraded.push('phoneNodes');
    }
  }

  return jsonOk({
    tenant,
    phoneNodes,
    watchtalkError,
    tailnetWsUrl: cfg.watchtalkTailnetWsUrl,
    wanWsUrl: cfg.watchtalkWanWsUrl,
    headscalePublicUrl: cfg.headscalePublicUrl,
    ...(degraded.length ? { degraded } : {}),
  });
}

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!hasEluvixBrainAccess(user, cfg)) {
    return jsonError(
      `Access denied: membership in LDAP group "${cfg.eluvixBrainGroup}" is required for WatchTalk / Eluvix.`,
      403,
    );
  }
  if (!cfg.allowDeviceRegistration && !user.isAdmin) {
    return jsonError('Device self-registration is disabled.', 403);
  }
  const parsed = await parseJsonBody(req, CreatePairingSchema, { maxBytes: 4096, allowEmpty: true });
  if (!parsed.ok) return parsed.response;
  const ip = extractClientIp(req, cfg);

  const mut = mutationLimiter.reserve(`mut:${user.username.toLowerCase()}`);
  if (!mut.allowed) {
    return jsonError(
      'Too many requests. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(mut.retryAfterSeconds) },
    );
  }
  const quota = pairingLimiter.reserve(`pairing:${user.username.toLowerCase()}`);
  if (!quota.allowed) {
    return jsonError(
      'Pairing quota reached. Please wait before minting more codes.',
      429,
      {},
      { 'Retry-After': String(quota.retryAfterSeconds) },
    );
  }

  if (!user.isAdmin) {
    // Fail-closed quarantine check (§4.2): degraded state blocks pairing.
    try {
      const qMap = await loadQuarantineMap(cfg);
      const ownerKey = sanitizeHeadscaleUsername(user.username);
      let hasQuarantined = Object.values(qMap).some(
        (r) => r.originalOwner.toLowerCase() === ownerKey && (r.status === 'quarantined' || r.status === 'blocked'),
      );
      if (!hasQuarantined && cfg.headscaleApiKey) {
        const allNodes = await new HeadscaleClient(cfg).listNodes();
        hasQuarantined = allNodes.some(
          (n) => effectiveNodeOwner(n, qMap[n.id]) === ownerKey && isNodeQuarantined(n, qMap[n.id]),
        );
      }
      if (hasQuarantined) {
        return jsonError('Device pairing is suspended while one of your devices is quarantined.', 403);
      }
    } catch (err) {
      return errorResponse(err, 'Failed to verify device state', { status: 503, req });
    }
  }

  try {
    const result = await provisionWatchPairingForUser(user, { ...parsed.data, cfg });
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'watch.pairing_mint', target: result.pairing.user_id },
      cfg,
    );
    return jsonOk(result, 201);
  } catch (err) {
    auditFromRequest(req, ip, { actor: user.username, action: 'watch.pairing_mint', outcome: 'failure' }, cfg);
    return errorResponse(err, 'Failed to provision pairing', { status: 502, req });
  }
}
