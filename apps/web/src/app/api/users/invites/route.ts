import fs from 'node:fs/promises';
import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { extractClientIp, mutationLimiter } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { loadJsonState, saveJsonState, withKeyedLock } from '@/lib/state-file';

export const dynamic = 'force-dynamic';

/**
 * Pending-invite list/revoke (Plan II §4.9, new Slice B route).
 * Reads the token state file shape from lib/invites.ts without exposing
 * token hashes; revoke removes the record so the link stops working.
 * NOTE for integration: if Slice A adds a list/revoke helper to
 * lib/invites.ts, this route should delegate to it.
 */
const TokenRecordSchema = z.object({
  tokenHash: z.string(),
  purpose: z.enum(['invite', 'password-reset']),
  username: z.string(),
  email: z.string().optional(),
  groups: z.array(z.string()).default([]),
  createdBy: z.string().optional(),
  createdAt: z.string(),
  expiresAt: z.string(),
});
const TokenFileSchema = z.object({
  version: z.literal(1).default(1),
  tokens: z.array(TokenRecordSchema).default([]),
});

export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  if (!user.isAdmin) return jsonError('Only administrators can view pending invites.', 403);
  try {
    const state = await loadJsonState(cfg.tokenStatePath, TokenFileSchema, { version: 1 as const, tokens: [] });
    const now = Date.now();
    const invites = state.tokens
      .filter((t) => t.purpose === 'invite' && Date.parse(t.expiresAt) > now)
      .map((t) => ({
        username: t.username,
        email: t.email,
        groups: t.groups,
        createdBy: t.createdBy,
        createdAt: t.createdAt,
        expiresAt: t.expiresAt,
      }));
    return jsonOk({ invites });
  } catch (err) {
    return errorResponse(err, 'Failed to load pending invites', { status: 502 });
  }
}

const RevokeSchema = z
  .object({ username: z.string().trim().min(1).max(63), createdAt: z.string().optional() })
  .strict();

export async function DELETE(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!user.isAdmin) return jsonError('Only administrators can revoke invites.', 403);
  const parsed = await parseJsonBody(req, RevokeSchema, { maxBytes: 2048, invalidMessage: 'username is required' });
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
    const removed = await withKeyedLock('auth-tokens', async () => {
      // Ensure the file exists in the expected shape before rewriting.
      await fs.access(cfg.tokenStatePath).catch(() => undefined);
      const state = await loadJsonState(cfg.tokenStatePath, TokenFileSchema, { version: 1 as const, tokens: [] });
      const before = state.tokens.length;
      state.tokens = state.tokens.filter(
        (t) =>
          !(
            t.purpose === 'invite' &&
            t.username.toLowerCase() === parsed.data.username.toLowerCase() &&
            (!parsed.data.createdAt || t.createdAt === parsed.data.createdAt)
          ),
      );
      if (state.tokens.length !== before) await saveJsonState(cfg.tokenStatePath, state);
      return before - state.tokens.length;
    });
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'user.invite_revoke', target: parsed.data.username, detail: { removed } },
      cfg,
    );
    return jsonOk({ ok: true, removed });
  } catch (err) {
    return errorResponse(err, 'Failed to revoke invite', { status: 502, req });
  }
}
