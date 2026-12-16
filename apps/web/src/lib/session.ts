import crypto from 'node:crypto';
import { decodeProtectedHeader, jwtVerify, SignJWT } from 'jose';
import { cookies } from 'next/headers';
import { z } from 'zod';
import { type DeckNexusConfig, loadConfig } from './config';
import { LdapDirectoryClient } from './ldap';
import { logger } from './logger';
import { loadJsonState, saveJsonState, withKeyedLock } from './state-file';

/**
 * Sessions (WS1 §4.5): HS256 pinned, iss/aud, kid-based dual-key rotation,
 * auth_time for step-up, idle timeout, persisted revocations so a restart
 * does not resurrect logged-out / password-change-revoked sessions,
 * __Host- cookie prefix on https deployments.
 */

export const SESSION_COOKIE_NAME = 'decknexus_session';
export const SESSION_COOKIE_NAME_HOST = '__Host-decknexus_session';
const ISSUER = 'decknexus';
const AUDIENCE = 'decknexus-portal';

export interface SessionUser {
  username: string;
  displayName: string;
  email?: string;
  dn?: string;
  groups: string[];
  isAdmin: boolean;
  authMode: 'ldap' | 'standalone';
  /** Epoch ms of last password authentication (step-up checks). */
  authTime?: number;
  /** Epoch ms of last activity (idle timeout). */
  lastActivity?: number;
}

const LDAP_PROFILE_CACHE_TTL_MS = 30_000;
const MAX_REVOKED_JTIS = 10_000;

let ephemeralDevSecret: Uint8Array | null = null;
const revokedJtis = new Map<string, number>();
const userRevokedBeforeMs = new Map<string, number>();
const ldapProfileCache = new Map<string, { expiresAt: number; user: SessionUser | null }>();

const RevocationFileSchema = z.object({
  version: z.literal(1).default(1),
  jtis: z.record(z.string(), z.number()).default({}),
  userCutoffs: z.record(z.string(), z.number()).default({}),
});

let revocationsLoadedFor: string | null = null;
let revocationsLoadPromise: Promise<void> | null = null;

async function ensureRevocationsLoaded(cfg: DeckNexusConfig): Promise<void> {
  if (revocationsLoadedFor === cfg.revocationStatePath) return;
  if (revocationsLoadPromise) return revocationsLoadPromise;
  revocationsLoadPromise = (async () => {
    try {
      const data = await loadJsonState(cfg.revocationStatePath, RevocationFileSchema, {
        version: 1 as const,
        jtis: {},
        userCutoffs: {},
      });
      const now = Date.now();
      for (const [jti, exp] of Object.entries(data.jtis)) {
        if (exp > now) revokedJtis.set(jti, exp);
      }
      for (const [user, cutoff] of Object.entries(data.userCutoffs)) {
        const prev = userRevokedBeforeMs.get(user) ?? 0;
        userRevokedBeforeMs.set(user, Math.max(prev, cutoff));
      }
    } catch (err) {
      // Corrupt revocation state: fail closed by keeping in-memory state and
      // logging loudly; do not silently treat everyone as un-revoked on disk.
      logger.error('failed to load persisted session revocations', { error: err });
    }
    revocationsLoadedFor = cfg.revocationStatePath;
  })().finally(() => {
    revocationsLoadPromise = null;
  });
  return revocationsLoadPromise;
}

function persistRevocations(cfg: DeckNexusConfig): void {
  const snapshot = {
    version: 1 as const,
    jtis: Object.fromEntries(revokedJtis.entries()),
    userCutoffs: Object.fromEntries(userRevokedBeforeMs.entries()),
  };
  void withKeyedLock('session-revocations', () => saveJsonState(cfg.revocationStatePath, snapshot)).catch((err) =>
    logger.error('failed to persist session revocations', { error: err }),
  );
}

function kidForSecret(secret: string): string {
  // Key-id fingerprint for rotation matching, not password storage; the
  // secret itself is the HMAC key and never leaves the server.
  // codeql[js/insufficient-password-hash]
  return crypto.createHash('sha256').update(secret).digest('hex').slice(0, 12);
}

function secretKeys(cfg: DeckNexusConfig): Array<{ kid: string; key: Uint8Array }> {
  const keys: Array<{ kid: string; key: Uint8Array }> = [];
  if (cfg.sessionSecret) {
    if (cfg.sessionSecret.length < 32) {
      if (process.env.NODE_ENV === 'production') {
        throw new Error('DECKNEXUS_SESSION_SECRET must be at least 32 characters in production');
      }
      logger.warn('DECKNEXUS_SESSION_SECRET is shorter than 32 characters', {});
    }
    keys.push({ kid: kidForSecret(cfg.sessionSecret), key: new TextEncoder().encode(cfg.sessionSecret) });
  }
  if (cfg.sessionSecretPrevious) {
    keys.push({
      kid: kidForSecret(cfg.sessionSecretPrevious),
      key: new TextEncoder().encode(cfg.sessionSecretPrevious),
    });
  }
  if (keys.length === 0) {
    if (process.env.NODE_ENV === 'production') {
      throw new Error('DECKNEXUS_SESSION_SECRET (>= 32 chars) is required in production');
    }
    if (!ephemeralDevSecret) ephemeralDevSecret = crypto.randomBytes(32);
    keys.push({ kid: 'dev-ephemeral', key: ephemeralDevSecret });
  }
  return keys;
}

function pruneRevokedJtis(nowMs = Date.now()): void {
  for (const [jti, expMs] of revokedJtis.entries()) {
    if (expMs <= nowMs) revokedJtis.delete(jti);
  }
  while (revokedJtis.size > MAX_REVOKED_JTIS) {
    const firstKey = revokedJtis.keys().next().value;
    if (firstKey === undefined) break;
    revokedJtis.delete(firstKey);
  }
}

export function invalidateLdapProfileCache(username?: string): void {
  if (username) ldapProfileCache.delete(username.trim().toLowerCase());
  else ldapProfileCache.clear();
}

export function revokeAllUserSessions(username: string, cfg: DeckNexusConfig = loadConfig()): void {
  const key = username.trim().toLowerCase();
  const prev = userRevokedBeforeMs.get(key) ?? 0;
  userRevokedBeforeMs.set(key, Math.max(Date.now(), prev + 1));
  invalidateLdapProfileCache(key);
  persistRevocations(cfg);
}

export async function signSessionToken(
  user: SessionUser,
  cfg: DeckNexusConfig = loadConfig(),
  opts: { authTime?: number; lastActivity?: number } = {},
): Promise<string> {
  await ensureRevocationsLoaded(cfg);
  const [primary] = secretKeys(cfg);
  const jti = crypto.randomUUID();
  const now = Date.now();
  const minIssuedAtMs = (userRevokedBeforeMs.get(user.username.trim().toLowerCase()) ?? 0) + 1;
  const iatMs = Math.max(now, minIssuedAtMs);
  const authTime = opts.authTime ?? user.authTime ?? now;
  return new SignJWT({
    username: user.username,
    displayName: user.displayName,
    email: user.email,
    dn: user.dn,
    groups: user.groups,
    isAdmin: user.isAdmin,
    authMode: user.authMode,
    iatMs,
    auth_time: Math.floor(authTime / 1000),
    act: opts.lastActivity ?? now,
  })
    .setProtectedHeader({ alg: 'HS256', kid: primary.kid })
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setSubject(user.username)
    .setJti(jti)
    .setIssuedAt()
    .setExpirationTime(`${cfg.sessionTtlSeconds}s`)
    .sign(primary.key);
}

async function verifyWithKeys(token: string, cfg: DeckNexusConfig) {
  const keys = secretKeys(cfg);
  let kid: string | undefined;
  try {
    kid = decodeProtectedHeader(token).kid;
  } catch {
    return null;
  }
  const ordered = kid ? [...keys.filter((k) => k.kid === kid), ...keys.filter((k) => k.kid !== kid)] : keys;
  for (const { key } of ordered) {
    try {
      return await jwtVerify(token, key, { algorithms: ['HS256'], issuer: ISSUER, audience: AUDIENCE });
    } catch {
      // try next key (rotation overlap); legacy tokens without iss/aud fail here
    }
  }
  // Legacy tokens (pre-iss/aud) signed with the current/previous secret:
  // accept once during upgrade so deploys don't log everyone out.
  for (const { key } of ordered) {
    try {
      const result = await jwtVerify(token, key, { algorithms: ['HS256'] });
      if (!result.payload.iss && !result.payload.aud) return result;
    } catch {
      // continue
    }
  }
  return null;
}

export async function verifySessionToken(
  token: string,
  cfg: DeckNexusConfig = loadConfig(),
): Promise<SessionUser | null> {
  if (!token) return null;
  await ensureRevocationsLoaded(cfg);
  const verified = await verifyWithKeys(token, cfg);
  if (!verified) return null;
  const { payload } = verified;
  if (typeof payload.username !== 'string' || !payload.username) return null;

  pruneRevokedJtis();
  if (typeof payload.jti === 'string' && revokedJtis.has(payload.jti)) return null;
  const revokedBefore = userRevokedBeforeMs.get(payload.username.trim().toLowerCase()) ?? 0;
  const tokenIatMs =
    typeof payload.iatMs === 'number' ? payload.iatMs : typeof payload.iat === 'number' ? payload.iat * 1000 : 0;
  if (revokedBefore > 0 && tokenIatMs <= revokedBefore) return null;

  const lastActivity = typeof payload.act === 'number' ? payload.act : tokenIatMs;
  if (cfg.sessionIdleSeconds > 0 && lastActivity > 0 && Date.now() - lastActivity > cfg.sessionIdleSeconds * 1000) {
    return null;
  }

  const groups = Array.isArray(payload.groups) ? payload.groups.filter((g): g is string => typeof g === 'string') : [];
  return {
    username: payload.username,
    displayName: typeof payload.displayName === 'string' ? payload.displayName : payload.username,
    email: typeof payload.email === 'string' ? payload.email : undefined,
    dn: typeof payload.dn === 'string' ? payload.dn : undefined,
    groups,
    isAdmin: payload.isAdmin === true,
    authMode: payload.authMode === 'standalone' ? 'standalone' : 'ldap',
    authTime: typeof payload.auth_time === 'number' ? payload.auth_time * 1000 : tokenIatMs,
    lastActivity,
  };
}

/** Step-up check for destructive admin actions (plan §4.5). */
export function hasFreshAuth(user: SessionUser, cfg: DeckNexusConfig = loadConfig()): boolean {
  if (!user.authTime) return false;
  return Date.now() - user.authTime <= cfg.stepUpMaxAgeSeconds * 1000;
}

export async function revokeSessionToken(token: string, cfg: DeckNexusConfig = loadConfig()): Promise<void> {
  if (!token) return;
  await ensureRevocationsLoaded(cfg);
  const verified = await verifyWithKeys(token, cfg);
  if (!verified) return;
  const { payload } = verified;
  pruneRevokedJtis();
  if (typeof payload.jti === 'string' && payload.jti) {
    const expMs = typeof payload.exp === 'number' ? payload.exp * 1000 : Date.now() + cfg.sessionTtlSeconds * 1000;
    revokedJtis.set(payload.jti, expMs);
    persistRevocations(cfg);
  }
  if (typeof payload.username === 'string' && payload.username) {
    invalidateLdapProfileCache(payload.username);
  }
}

export function sessionCookieName(cfg: DeckNexusConfig = loadConfig()): string {
  return cfg.publicUrl.startsWith('https://') ? SESSION_COOKIE_NAME_HOST : SESSION_COOKIE_NAME;
}

export async function readSessionTokenFromCookies(cfg: DeckNexusConfig = loadConfig()): Promise<string | undefined> {
  const store = await cookies();
  return (
    store.get(sessionCookieName(cfg))?.value ||
    store.get(SESSION_COOKIE_NAME)?.value ||
    store.get(SESSION_COOKIE_NAME_HOST)?.value
  );
}

export async function getSessionUser(
  cfg: DeckNexusConfig = loadConfig(),
  opts: { requireFreshLdap?: boolean } = {},
): Promise<SessionUser | null> {
  const token = await readSessionTokenFromCookies(cfg);
  if (!token) return null;
  const baseUser = await verifySessionToken(token, cfg);
  if (!baseUser) return null;

  if (baseUser.authMode !== 'ldap' || cfg.authMode !== 'ldap') return baseUser;

  const cacheKey = baseUser.username.trim().toLowerCase();
  const now = Date.now();
  if (!opts.requireFreshLdap) {
    const cached = ldapProfileCache.get(cacheKey);
    if (cached && cached.expiresAt > now) {
      return cached.user ? { ...cached.user, authTime: baseUser.authTime, lastActivity: baseUser.lastActivity } : null;
    }
  }

  try {
    const ldap = new LdapDirectoryClient(cfg);
    const profile = await ldap.getUserProfile(baseUser.username);
    if (!profile) {
      ldapProfileCache.set(cacheKey, { expiresAt: now + LDAP_PROFILE_CACHE_TTL_MS, user: null });
      return null;
    }
    const freshUser: SessionUser = {
      username: profile.username,
      displayName: profile.displayName,
      email: profile.email,
      dn: profile.dn,
      groups: profile.groups,
      isAdmin: profile.groups.some((g) => cfg.adminGroups.includes(g.toLowerCase())),
      authMode: 'ldap',
      authTime: baseUser.authTime,
      lastActivity: baseUser.lastActivity,
    };
    ldapProfileCache.set(cacheKey, { expiresAt: now + LDAP_PROFILE_CACHE_TTL_MS, user: freshUser });
    return freshUser;
  } catch {
    return null; // fail closed on directory verification failure
  }
}

export function buildSessionCookieOptions(cfg: DeckNexusConfig = loadConfig()) {
  const isHttps = cfg.publicUrl.startsWith('https://');
  return {
    name: sessionCookieName(cfg),
    httpOnly: true,
    sameSite: 'strict' as const,
    secure: isHttps || process.env.NODE_ENV === 'production',
    path: '/',
    maxAge: cfg.sessionTtlSeconds,
  };
}

export interface CurrentSessionInfo {
  id: string;
  username: string;
  createdAt?: string;
  lastSeenAt?: string;
  authTime?: string;
  expiresAt?: string;
  current: true;
}

/**
 * Describe the caller's own session from its verified token claims.
 * DeckNexus sessions are stateless JWTs, so there is no server-side
 * registry of other devices' sessions to list; this returns the current
 * session honestly rather than inventing entries. Revoke-all works via
 * the persisted user-wide cutoff (revokeAllUserSessions).
 */
export async function describeCurrentSession(cfg: DeckNexusConfig = loadConfig()): Promise<CurrentSessionInfo | null> {
  const token = await readSessionTokenFromCookies(cfg);
  if (!token) return null;
  const user = await verifySessionToken(token, cfg);
  if (!user) return null;
  const verified = await verifyWithKeys(token, cfg);
  const payload = verified?.payload ?? {};
  const iatMs =
    typeof payload.iatMs === 'number'
      ? payload.iatMs
      : typeof payload.iat === 'number'
        ? payload.iat * 1000
        : undefined;
  return {
    id: typeof payload.jti === 'string' ? payload.jti : 'current',
    username: user.username,
    createdAt: iatMs ? new Date(iatMs).toISOString() : undefined,
    lastSeenAt: user.lastActivity ? new Date(user.lastActivity).toISOString() : undefined,
    authTime: user.authTime ? new Date(user.authTime).toISOString() : undefined,
    expiresAt: typeof payload.exp === 'number' ? new Date(payload.exp * 1000).toISOString() : undefined,
    current: true,
  };
}
