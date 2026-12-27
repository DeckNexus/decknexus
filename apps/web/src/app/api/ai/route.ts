import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { ELUVIX_TIERS, loadConfig } from '@/lib/config';
import { EluvixAdminClient, eluvixUserIdFor, hasEluvixBrainAccess } from '@/lib/eluvix';
import { extractClientIp, keyRotationLimiter, mutationLimiter } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { requireStepUp } from '@/lib/step-up';
import { publicWatchTalkTenant, sanitizeWatchUserId, WatchTalkAdminClient } from '@/lib/watchtalk';

export const dynamic = 'force-dynamic';

const UpdateAiSchema = z.object({ tier: z.enum(ELUVIX_TIERS), memoryOn: z.boolean() }).strict();
const RotateSchema = z.object({ currentPassword: z.string().min(1).max(256).optional() }).strict();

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

  let tier = cfg.defaultTier;
  let memoryOn = true;
  let keySetOnWatchTalk = false;
  const degraded: string[] = [];
  if (cfg.watchtalkAdminToken) {
    try {
      const found = (await new WatchTalkAdminClient(cfg).listUsers()).find((u) => u.user_id === uid);
      if (found) {
        tier = found.eluvix_tier;
        memoryOn = found.eluvix_memory_on;
        keySetOnWatchTalk = found.eluvix_key_set;
      }
    } catch {
      degraded.push('watchtalk');
    }
  }

  let keys: Array<Record<string, unknown>> = [];
  let gateway = null;
  if (cfg.eluvixAdminKey) {
    const eluvix = new EluvixAdminClient(cfg);
    try {
      const rawKeys = await eluvix.listKeysForUser(user.username);
      keys = rawKeys.map((k) => ({
        id: k.id,
        label: k.label,
        keyPrefix: k.key ? k.key.slice(0, 10) : '',
        userId: k.userId,
        role: k.role,
        scopes: k.scopes,
        maxDailySpendUsd: k.maxDailySpendUsd,
        createdAt: k.createdAt,
      }));
    } catch {
      degraded.push('eluvixKeys');
    }
    gateway = await eluvix.probeGateway(tier); // 30s cached; no per-request route-explain
  }

  return jsonOk({
    eluvixUserId: eluvixUserIdFor(user.username),
    tier,
    memoryOn,
    tiers: [...ELUVIX_TIERS],
    keySetOnWatchTalk,
    keys,
    gateway,
    adminConfigured: Boolean(cfg.eluvixAdminKey),
    brainAccess: hasEluvixBrainAccess(user, cfg),
    brainGroup: cfg.eluvixBrainGroup,
    brainConfigured: Boolean(cfg.eluvixBrainUrl && cfg.eluvixBrainGatewaySecret),
    brainPublicUrl: cfg.eluvixBrainPublicUrl || 'https://brain.eluvix.com',
    ...(degraded.length ? { degraded } : {}),
  });
}

export async function PUT(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!hasEluvixBrainAccess(user, cfg)) {
    return jsonError(
      `Access denied: membership in LDAP group "${cfg.eluvixBrainGroup}" is required for Eluvix.`,
      403,
    );
  }
  const parsed = await parseJsonBody(req, UpdateAiSchema, { maxBytes: 4096 });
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
  try {
    const updated = await new WatchTalkAdminClient(cfg).upsertUser(user.username, {
      display_name: user.displayName,
      eluvix_url: cfg.eluvixApiUrl,
      eluvix_tier: parsed.data.tier,
      eluvix_memory_on: parsed.data.memoryOn,
    });
    auditFromRequest(
      req,
      extractClientIp(req, cfg),
      {
        actor: user.username,
        action: 'ai.settings_update',
        detail: { tier: parsed.data.tier, memoryOn: parsed.data.memoryOn },
      },
      cfg,
    );
    return jsonOk({ tenant: publicWatchTalkTenant(updated) });
  } catch (err) {
    return errorResponse(err, 'Failed to update AI settings', { status: 502, req });
  }
}

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!hasEluvixBrainAccess(user, cfg)) {
    return jsonError(
      `Access denied: membership in LDAP group "${cfg.eluvixBrainGroup}" is required for Eluvix.`,
      403,
    );
  }
  if (!cfg.eluvixAdminKey) return jsonError('Eluvix admin key is not configured', 503);
  const parsed = await parseJsonBody(req, RotateSchema, { maxBytes: 4096, allowEmpty: true });
  if (!parsed.ok) return parsed.response;
  const ip = extractClientIp(req, cfg);
  const stepUp = await requireStepUp(req, user, cfg, 'ai.key_rotate', parsed.data.currentPassword);
  if (stepUp) return stepUp;
  const quota = keyRotationLimiter.reserve(`rotate:${user.username.toLowerCase()}`);
  if (!quota.allowed) {
    return jsonError(
      'Key rotation quota reached. Please wait before rotating again.',
      429,
      {},
      { 'Retry-After': String(quota.retryAfterSeconds) },
    );
  }

  try {
    const minted = await new EluvixAdminClient(cfg).rotateUserKey(user.username);
    if (cfg.watchtalkAdminToken) {
      await new WatchTalkAdminClient(cfg).upsertUser(user.username, {
        display_name: user.displayName,
        eluvix_url: cfg.eluvixApiUrl,
        eluvix_api_key: minted.key,
      });
    }
    auditFromRequest(req, ip, { actor: user.username, action: 'ai.key_rotate', target: minted.id }, cfg);
    return jsonOk({
      rotated: true,
      keyId: minted.id,
      keyPrefix: minted.key.slice(0, 10),
      userId: minted.userId,
    });
  } catch (err) {
    auditFromRequest(req, ip, { actor: user.username, action: 'ai.key_rotate', outcome: 'failure' }, cfg);
    return errorResponse(err, 'Key rotation failed', { status: 502, req, allowSafeValidation: true });
  }
}
