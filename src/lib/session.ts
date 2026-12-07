import crypto from 'node:crypto';
import { cookies } from 'next/headers';
import { SignJWT, jwtVerify } from 'jose';
import { loadConfig, type DeckNexusConfig } from './config';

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

let ephemeralDevSecret: Uint8Array | null = null;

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

export async function signSessionToken(
  user: SessionUser,
  cfg: DeckNexusConfig = loadConfig()
): Promise<string> {
  const key = getSecretKey(cfg);
  return new SignJWT({
    username: user.username,
    displayName: user.displayName,
    email: user.email,
    dn: user.dn,
    groups: user.groups,
    isAdmin: user.isAdmin,
    authMode: user.authMode,
  })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(user.username)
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

export async function getSessionUser(cfg: DeckNexusConfig = loadConfig()): Promise<SessionUser | null> {
  const store = await cookies();
  const token = store.get(SESSION_COOKIE_NAME)?.value;
  if (!token) return null;
  return verifySessionToken(token, cfg);
}

export function buildSessionCookieOptions(cfg: DeckNexusConfig = loadConfig()) {
  const isHttps = cfg.publicUrl.startsWith('https://');
  return {
    name: SESSION_COOKIE_NAME,
    httpOnly: true,
    sameSite: 'lax' as const,
    secure: isHttps || process.env.NODE_ENV === 'production',
    path: '/',
    maxAge: cfg.sessionTtlSeconds,
  };
}
