import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { type DeckNexusConfig, loadConfig } from './config';
import { saveJsonState } from './state-file';

/**
 * Single-use expiring tokens for invites + password resets (Plan I §7.4).
 *
 * Tokens are random 32-byte values; only their SHA-256 hash is persisted
 * (state-dir JSON, 0640, atomic tmp+rename, in-process lock — same pattern
 * as policy.ts/quarantine.ts). A token is consumed exactly once: consume
 * removes it before returning, so replay fails even if the caller then
 * errors. Expired tokens are pruned on every write.
 *
 * State path: cfg.tokenStatePath (DECKNEXUS_TOKEN_STATE_PATH, else
 * <stateDir>/auth-tokens.json), validated in src/lib/config.ts.
 */

export const TokenPurposeSchema = z.enum(['invite', 'password-reset']);
export type TokenPurpose = z.infer<typeof TokenPurposeSchema>;

const TokenRecordSchema = z.object({
  tokenHash: z.string().regex(/^[a-f0-9]{64}$/),
  purpose: TokenPurposeSchema,
  username: z.string().min(1).max(63),
  email: z.string().max(254).optional(),
  groups: z.array(z.string().max(63)).max(32).default([]),
  createdBy: z.string().max(63).optional(),
  createdAt: z.string(),
  expiresAt: z.string(),
});
export type TokenRecord = z.infer<typeof TokenRecordSchema>;

const TokenFileSchema = z.object({
  version: z.literal(1).default(1),
  tokens: z.array(TokenRecordSchema).default([]),
});

export function tokenStatePath(
  cfg: DeckNexusConfig = loadConfig(),
  env: Record<string, string | undefined> = process.env,
): string {
  const explicit = (env.DECKNEXUS_TOKEN_STATE_PATH || '').trim();
  if (explicit) return explicit;
  if (cfg.tokenStatePath) return cfg.tokenStatePath;
  return path.join(path.dirname(cfg.groupRulesPath), 'auth-tokens.json');
}

export const INVITE_TTL_MIN_HOURS = 1;
export const INVITE_TTL_MAX_HOURS = 24 * 30;

/**
 * Invite TTL from the admin's expiryHours choice (Slice B UI sends
 * 24/72/168/720): honored when present, clamped to sane bounds
 * [1h, 30d] — the same ceiling config enforces on
 * DECKNEXUS_INVITE_TTL_HOURS — and defaulting to cfg.inviteTtlHours
 * when absent or not a finite number.
 */
export function resolveInviteTtlHours(requested: number | undefined, cfg: DeckNexusConfig = loadConfig()): number {
  if (requested === undefined || !Number.isFinite(requested)) return cfg.inviteTtlHours;
  return Math.min(INVITE_TTL_MAX_HOURS, Math.max(INVITE_TTL_MIN_HOURS, Math.floor(requested)));
}

export function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

let tokenLock: Promise<unknown> = Promise.resolve();
function withTokenLock<T>(fn: () => Promise<T>): Promise<T> {
  const next = tokenLock.then(fn, fn);
  tokenLock = next.catch(() => undefined);
  return next;
}

async function loadTokens(filePath: string): Promise<TokenRecord[]> {
  try {
    const raw = await fs.readFile(filePath, 'utf8');
    return TokenFileSchema.parse(JSON.parse(raw)).tokens;
  } catch (err: unknown) {
    if (err && typeof err === 'object' && 'code' in err && (err as { code?: string }).code === 'ENOENT') {
      return [];
    }
    throw err;
  }
}

async function saveTokens(filePath: string, tokens: TokenRecord[]): Promise<void> {
  const validated = TokenFileSchema.parse({ version: 1, tokens });
  await saveJsonState(path.resolve(filePath), validated);
}

function pruneExpired(tokens: TokenRecord[], nowMs: number): TokenRecord[] {
  return tokens.filter((t) => Date.parse(t.expiresAt) > nowMs);
}

export interface IssuedToken {
  /** Plaintext token — show/deliver once, never persisted. */
  token: string;
  expiresAt: string;
  record: Omit<TokenRecord, 'tokenHash'>;
}

export async function issueToken(
  opts: {
    purpose: TokenPurpose;
    username: string;
    email?: string;
    groups?: string[];
    createdBy?: string;
    ttlMinutes: number;
  },
  cfg: DeckNexusConfig = loadConfig(),
  env: Record<string, string | undefined> = process.env,
): Promise<IssuedToken> {
  const filePath = tokenStatePath(cfg, env);
  const token = crypto.randomBytes(32).toString('base64url');
  const now = Date.now();
  const record: TokenRecord = {
    tokenHash: hashToken(token),
    purpose: opts.purpose,
    username: opts.username.trim().toLowerCase(),
    email: opts.email,
    groups: opts.groups || [],
    createdBy: opts.createdBy,
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + opts.ttlMinutes * 60_000).toISOString(),
  };
  await withTokenLock(async () => {
    const existing = pruneExpired(await loadTokens(filePath), now).filter(
      // One live token per (purpose, username): re-issuing revokes the old.
      (t) => !(t.purpose === record.purpose && t.username === record.username),
    );
    await saveTokens(filePath, [...existing, record]);
  });
  const { tokenHash: _omit, ...publicRecord } = record;
  return { token, expiresAt: record.expiresAt, record: publicRecord };
}

/**
 * Consume a token exactly once. Returns the record, or null when the token
 * is unknown, expired, or for a different purpose. The record is removed
 * from disk before returning.
 */
export async function consumeToken(
  token: string,
  purpose: TokenPurpose,
  cfg: DeckNexusConfig = loadConfig(),
  env: Record<string, string | undefined> = process.env,
): Promise<TokenRecord | null> {
  if (!token || token.length > 256) return null;
  const filePath = tokenStatePath(cfg, env);
  const wanted = hashToken(token);
  return withTokenLock(async () => {
    const now = Date.now();
    const tokens = await loadTokens(filePath);
    const idx = tokens.findIndex(
      (t) =>
        t.purpose === purpose &&
        t.tokenHash.length === wanted.length &&
        crypto.timingSafeEqual(Buffer.from(t.tokenHash), Buffer.from(wanted)),
    );
    if (idx < 0) {
      const pruned = pruneExpired(tokens, now);
      if (pruned.length !== tokens.length) await saveTokens(filePath, pruned);
      return null;
    }
    const [record] = tokens.splice(idx, 1);
    await saveTokens(filePath, pruneExpired(tokens, now));
    if (Date.parse(record.expiresAt) <= now) return null;
    return record;
  });
}

/**
 * Peek at a token WITHOUT consuming it (Plan II P2-9): callers validate
 * everything that can fail (password screening, username match, account
 * existence/collision) against the peeked record first, then consume —
 * so a validation mismatch never burns a single-use token.
 */
export async function peekToken(
  token: string,
  purpose: TokenPurpose,
  cfg: DeckNexusConfig = loadConfig(),
  env: Record<string, string | undefined> = process.env,
): Promise<TokenRecord | null> {
  if (!token || token.length > 256) return null;
  const wanted = hashToken(token);
  const tokens = await loadTokens(tokenStatePath(cfg, env));
  const now = Date.now();
  const record = tokens.find(
    (t) =>
      t.purpose === purpose &&
      t.tokenHash.length === wanted.length &&
      crypto.timingSafeEqual(Buffer.from(t.tokenHash), Buffer.from(wanted)),
  );
  if (!record || Date.parse(record.expiresAt) <= now) return null;
  return record;
}

/** Usernames with a live pending token of a purpose (collision checks). */
export async function listPendingTokenUsernames(
  purpose: TokenPurpose,
  cfg: DeckNexusConfig = loadConfig(),
  env: Record<string, string | undefined> = process.env,
): Promise<string[]> {
  const tokens = await loadTokens(tokenStatePath(cfg, env)).catch(() => []);
  const now = Date.now();
  return tokens.filter((t) => t.purpose === purpose && Date.parse(t.expiresAt) > now).map((t) => t.username);
}
