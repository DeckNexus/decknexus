import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { EluvixAdminClient, eluvixUserIdFor } from '@/lib/eluvix';
import { upstreamJson } from '@/lib/http';
import { extractClientIp, mutationLimiter } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { requireStepUp } from '@/lib/step-up';

export const dynamic = 'force-dynamic';

/**
 * Named scoped expiring agent keys (Plan II §4.6, Slice B ai extension).
 * Mint accepts label/scopes/cap/expiry; the key secret is returned once.
 * Spend-today and expiry are passed through only when the Eluvix
 * upstream actually reports them — never invented.
 */
async function eluvix<T>(cfg: ReturnType<typeof loadConfig>, path: string, init: RequestInit = {}): Promise<T> {
  return upstreamJson<T>({
    service: 'Eluvix',
    baseUrl: cfg.eluvixApiUrl,
    path,
    init,
    authHeader: `Bearer ${cfg.eluvixAdminKey}`,
    timeoutMs: cfg.upstreamTimeoutMs,
  });
}

function spendToday(k: Record<string, unknown>): number | null {
  for (const field of ['spentTodayUsd', 'dailySpendUsd', 'spendTodayUsd', 'usageTodayUsd', 'spentUsd']) {
    if (typeof k[field] === 'number') return k[field] as number;
  }
  return null;
}

export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  if (!cfg.eluvixAdminKey) return jsonOk({ adminConfigured: false, keys: [], models: [], degraded: ['eluvix'] });
  const degraded: string[] = [];
  let keys: Array<Record<string, unknown>> = [];
  let models: string[] = [];
  try {
    const data = await eluvix<{ data?: Array<Record<string, unknown>> }>(cfg, '/api/v1/keys');
    const target = eluvixUserIdFor(user.username);
    keys = (data.data || [])
      .filter((k) => String(k.userId || '').toLowerCase() === target)
      .map((k) => ({
        id: String(k.id ?? ''),
        label: String(k.label ?? ''),
        keyPrefix: typeof k.key === 'string' && k.key ? k.key.slice(0, 10) : '',
        role: String(k.role ?? 'operator'),
        scopes: Array.isArray(k.scopes) ? k.scopes.map(String) : [],
        maxDailySpendUsd: typeof k.maxDailySpendUsd === 'number' ? k.maxDailySpendUsd : null,
        spentTodayUsd: spendToday(k),
        createdAt: typeof k.createdAt === 'string' ? k.createdAt : null,
        expiresAt: typeof k.expiresAt === 'string' ? k.expiresAt : null,
      }));
  } catch {
    degraded.push('eluvixKeys');
  }
  try {
    const data = await eluvix<{ data?: Array<Record<string, unknown>> }>(cfg, '/api/v1/models');
    models = (data.data || []).map((m) => String(m.id ?? m.name ?? '')).filter(Boolean);
  } catch {
    degraded.push('eluvixModels');
  }
  return jsonOk({ adminConfigured: true, keys, models, ...(degraded.length ? { degraded } : {}) });
}

export const MINTABLE_ELUVIX_SCOPES = ['chat', 'embeddings', 'audio', 'images', 'mcp', 'rerank'] as const;

const MintSchema = z
  .object({
    label: z.string().trim().min(1).max(80),
    scopes: z.array(z.enum(MINTABLE_ELUVIX_SCOPES)).min(1).max(MINTABLE_ELUVIX_SCOPES.length).default(['chat']),
    maxDailySpendUsd: z.number().min(0).max(1000).optional(),
    expiresInDays: z.number().int().min(1).max(365).optional(),
    currentPassword: z.string().min(1).max(256).optional(),
    code: z.string().trim().min(6).max(16).optional(),
  })
  .strict();

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!cfg.eluvixAdminKey) return jsonError('Eluvix admin key is not configured', 503);
  const parsed = await parseJsonBody(req, MintSchema, { maxBytes: 4096, invalidMessage: 'label is required' });
  if (!parsed.ok) return parsed.response;
  const stepUp = await requireStepUp(req, user, cfg, 'ai.agent_key_mint', parsed.data.currentPassword);
  if (stepUp) return stepUp;
  const mut = mutationLimiter.reserve(`mut:${user.username.toLowerCase()}`);
  if (!mut.allowed) {
    return jsonError(
      'Too many requests. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(mut.retryAfterSeconds) },
    );
  }
  const ip = extractClientIp(req, cfg);
  try {
    const expiresAt = parsed.data.expiresInDays
      ? new Date(Date.now() + parsed.data.expiresInDays * 86_400_000).toISOString()
      : undefined;
    const created = await eluvix<Record<string, unknown>>(cfg, '/api/v1/keys', {
      method: 'POST',
      body: JSON.stringify({
        label: `${parsed.data.label} (${user.username})`,
        origin: 'client',
        userId: eluvixUserIdFor(user.username),
        role: 'operator',
        scopes: parsed.data.scopes,
        maxDailySpendUsd: parsed.data.maxDailySpendUsd ?? cfg.defaultDailySpendUsd,
        ...(expiresAt ? { expiresAt } : {}),
      }),
    });
    auditFromRequest(
      req,
      ip,
      {
        actor: user.username,
        action: 'ai.agent_key_mint',
        target: String(created.id ?? ''),
        detail: { label: parsed.data.label, scopes: parsed.data.scopes, expiresAt },
      },
      cfg,
    );
    return jsonOk(
      {
        id: String(created.id ?? ''),
        label: String(created.label ?? parsed.data.label),
        // Secret shown once to the owner; never stored by DeckNexus.
        key: String(created.key ?? ''),
        scopes: Array.isArray(created.scopes) ? created.scopes.map(String) : parsed.data.scopes,
        maxDailySpendUsd:
          typeof created.maxDailySpendUsd === 'number'
            ? created.maxDailySpendUsd
            : (parsed.data.maxDailySpendUsd ?? cfg.defaultDailySpendUsd),
        expiresAt: typeof created.expiresAt === 'string' ? created.expiresAt : (expiresAt ?? null),
        expiryHonored: typeof created.expiresAt === 'string',
      },
      201,
    );
  } catch (err) {
    auditFromRequest(req, ip, { actor: user.username, action: 'ai.agent_key_mint', outcome: 'failure' }, cfg);
    return errorResponse(err, 'Agent key mint failed', { status: 502, req, allowSafeValidation: true });
  }
}

export async function DELETE(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!cfg.eluvixAdminKey) return jsonError('Eluvix admin key is not configured', 503);
  const id = new URL(req.url).searchParams.get('id') || '';
  if (!id) return jsonError('id is required', 400);
  const mut = mutationLimiter.reserve(`mut:${user.username.toLowerCase()}`);
  if (!mut.allowed) {
    return jsonError(
      'Too many requests. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(mut.retryAfterSeconds) },
    );
  }
  const ip = extractClientIp(req, cfg);
  try {
    const client = new EluvixAdminClient(cfg);
    const mine = await client.listKeysForUser(user.username);
    if (!mine.some((k) => k.id === id)) return jsonError('Key not found', 404);
    await client.revokeKey(id);
    auditFromRequest(req, ip, { actor: user.username, action: 'ai.agent_key_revoke', target: id }, cfg);
    return jsonOk({ ok: true });
  } catch (err) {
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'ai.agent_key_revoke', target: id, outcome: 'failure' },
      cfg,
    );
    return errorResponse(err, 'Agent key revoke failed', { status: 502, req, allowSafeValidation: true });
  }
}
