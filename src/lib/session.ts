import crypto from 'node:crypto';
import { cookies } from 'next/headers';
import { SignJWT, jwtVerify } from 'jose';
import { loadConfig, type DeckNexusConfig } from './config';
import { LdapDirectoryClient } from './ldap';

export const SESSION_COOKIE_NAME = 'decknexus_session';

export interface SessionUser {
  username: string;
  displayName: string;
  email?: string;
  dn?: string;
  groups: string[];
  isAdmin: boolean;
  authMode: 'ldap' | 'standalone';
}

const LDAP_PROFILE_CACHE_TTL_MS = 30_000;
const MAX_REVOKED_JTIS = 10_000;

let ephemeralDevSecret: Uint8Array | null = null;
const revokedJtis = new Map<string, number>();
const userRevokedBeforeMs = new Map<string, number>();
const ldapProfileCache = new Map<string, { expiresAt: number; user: SessionUser | null }>();

function getSecretKey(cfg: DeckNexusConfig): Uint8Array {
  if (cfg.sessionSecret && cfg.sessionSecret.length >= 16) {
    return new TextEncoder().encode(cfg.sessionSecret);
  }
  if (process.env.NODE_ENV === 'production') {
    throw new Error('DECKNEXUS_SESSION_SECRET (>= 16 chars) is required in production');
  }
  if (!ephemeralDevSecret) {
    ephemeralDevSecret = crypto.randomBytes(32);
  }
  return ephemeralDevSecret;
}

function pruneRevokedJtis(nowMs = Date.now()): void {
  for (const [jti, expMs] of revokedJtis.entries()) {
    if (expMs <= nowMs) {
      revokedJtis.delete(jti);
    }
  }
  while (revokedJtis.size > MAX_REVOKED_JTIS) {
    const firstKey = revokedJtis.keys().next().value;
    if (firstKey === undefined) break;
    revokedJtis.delete(firstKey);
  }
}

export function invalidateLdapProfileCache(username?: string): void {
  if (username) {
    ldapProfileCache.delete(username.trim().toLowerCase());
  } else {
    ldapProfileCache.clear();
  }
}

export function revokeAllUserSessions(username: string): void {
  const key = username.trim().toLowerCase();
  const prev = userRevokedBeforeMs.get(key) ?? 0;
  const cutoff = Math.max(Date.now(), prev + 1);
  userRevokedBeforeMs.set(key, cutoff);
  invalidateLdapProfileCache(key);
}

export async function signSessionToken(
  user: SessionUser,
  cfg: DeckNexusConfig = loadConfig()
): Promise<string> {
  const key = getSecretKey(cfg);
  const jti = crypto.randomUUID();
  const minIssuedAtMs = (userRevokedBeforeMs.get(user.username.trim().toLowerCase()) ?? 0) + 1;
  const iatMs = Math.max(Date.now(), minIssuedAtMs);
  return new SignJWT({
    username: user.username,
    displayName: user.displayName,
    email: user.email,
    dn: user.dn,
    groups: user.groups,
    isAdmin: user.isAdmin,
    authMode: user.authMode,
    iatMs,
  })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(user.username)
    .setJti(jti)
    .setIssuedAt()
    .setExpirationTime(`${cfg.sessionTtlSeconds}s`)
    .sign(key);
}

export async function verifySessionToken(
  token: string,
  cfg: DeckNexusConfig = loadConfig()
): Promise<SessionUser | null> {
  if (!token) return null;
  try {
    const key = getSecretKey(cfg);
    const { payload } = await jwtVerify(token, key, { algorithms: ['HS256'] });
    if (typeof payload.username !== 'string' || !payload.username) return null;

    pruneRevokedJtis();
    if (typeof payload.jti === 'string' && revokedJtis.has(payload.jti)) {
      return null;
    }
    const revokedBefore = userRevokedBeforeMs.get(payload.username.trim().toLowerCase()) ?? 0;
    const tokenIatMs =
      typeof payload.iatMs === 'number'
        ? payload.iatMs
        : typeof payload.iat === 'number'
          ? payload.iat * 1000
          : 0;
    if (revokedBefore > 0 && tokenIatMs <= revokedBefore) {
      return null;
    }

    const groups = Array.isArray(payload.groups)
      ? payload.groups.filter((g): g is string => typeof g === 'string')
      : [];
    return {
      username: payload.username,
      displayName: typeof payload.displayName === 'string' ? payload.displayName : payload.username,
      email: typeof payload.email === 'string' ? payload.email : undefined,
      dn: typeof payload.dn === 'string' ? payload.dn : undefined,
      groups,
      isAdmin: payload.isAdmin === true,
      authMode: payload.authMode === 'standalone' ? 'standalone' : 'ldap',
    };
  } catch {
    return null;
  }
}

export async function revokeSessionToken(
  token: string,
  cfg: DeckNexusConfig = loadConfig()
): Promise<void> {
  if (!token) return;
  try {
    const key = getSecretKey(cfg);
    const { payload } = await jwtVerify(token, key, { algorithms: ['HS256'] });
    pruneRevokedJtis();
    if (typeof payload.jti === 'string' && payload.jti) {
      const expMs =
        typeof payload.exp === 'number'
          ? payload.exp * 1000
          : Date.now() + cfg.sessionTtlSeconds * 1000;
      revokedJtis.set(payload.jti, expMs);
    }
    if (typeof payload.username === 'string' && payload.username) {
      invalidateLdapProfileCache(payload.username);
    }
  } catch {
    // Ignore invalid/expired tokens during logout
  }
}

export async function getSessionUser(
  cfg: DeckNexusConfig = loadConfig(),
  opts: { requireFreshLdap?: boolean } = {}
): Promise<SessionUser | null> {
  const store = await cookies();
  const token = store.get(SESSION_COOKIE_NAME)?.value;
  if (!token) return null;
  const baseUser = await verifySessionToken(token, cfg);
  if (!baseUser) return null;

  if (baseUser.authMode !== 'ldap' || cfg.authMode !== 'ldap') {
    return baseUser;
  }

  const cacheKey = baseUser.username.trim().toLowerCase();
  const now = Date.now();
  if (!opts.requireFreshLdap) {
    const cached = ldapProfileCache.get(cacheKey);
    if (cached && cached.expiresAt > now) {
      return cached.user;
    }
  }

  try {
    const ldap = new LdapDirectoryClient(cfg);
    const profile = await ldap.getUserProfile(baseUser.username);
    if (!profile) {
      ldapProfileCache.set(cacheKey, { expiresAt: now + LDAP_PROFILE_CACHE_TTL_MS, user: null });
      return null;
    }
    const isAdmin = profile.groups.some((g) => cfg.adminGroups.includes(g.toLowerCase()));
    const freshUser: SessionUser = {
      username: profile.username,
      displayName: profile.displayName,
      email: profile.email,
      dn: profile.dn,
      groups: profile.groups,
      isAdmin,
      authMode: 'ldap',
    };
    ldapProfileCache.set(cacheKey, { expiresAt: now + LDAP_PROFILE_CACHE_TTL_MS, user: freshUser });
    return freshUser;
  } catch {
    // Fail closed when live directory verification fails on an LDAP session
    return null;
  }
}

export function buildSessionCookieOptions(cfg: DeckNexusConfig = loadConfig()) {
  const isHttps = cfg.publicUrl.startsWith('https://');
  return {
    name: SESSION_COOKIE_NAME,
    httpOnly: true,
    sameSite: 'strict' as const,
    secure: isHttps || process.env.NODE_ENV === 'production',
    path: '/',
    maxAge: cfg.sessionTtlSeconds,
  };
}
