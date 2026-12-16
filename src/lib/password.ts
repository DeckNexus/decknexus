import crypto from 'node:crypto';

/**
 * Password hashing + screening (WS1 §4.5).
 *
 * Hashing uses Node's built-in scrypt (memory-hard KDF, no native
 * dependency in the standalone bundle) with a self-describing format:
 *   scrypt$N$r$p$saltB64$hashB64
 * The plan named argon2id; scrypt is the no-new-native-dep equivalent and
 * the format prefix leaves room to add argon2id verification later.
 * Legacy plaintext standalone passwords are still accepted (plan Q3) with
 * a warning at the call site.
 */

const SCRYPT_N = 131072; // OWASP scrypt recommendation (N=2^17, r=8, p=1)
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_LEN = 64;

export function hashPassword(plaintext: string): string {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(plaintext, salt, KEY_LEN, {
    N: 131072, // 2^17, OWASP; literal so static analysis sees the cost
    r: 8,
    p: 1,
    maxmem: 256 * 1024 * 1024,
  });
  return ['scrypt', SCRYPT_N, SCRYPT_R, SCRYPT_P, salt.toString('base64'), hash.toString('base64')].join('$');
}

export function isHashedPassword(stored: string): boolean {
  return stored.startsWith('scrypt$');
}

function timingSafeEqualStr(a: string, b: string): boolean {
  // Constant-time compare without hashing the candidate: pad both sides to
  // a fixed length so timingSafeEqual never throws on length mismatch, and
  // require exact length equality for a match.
  const len = Math.max(a.length, b.length, 64);
  const aBuf = Buffer.alloc(len);
  const bBuf = Buffer.alloc(len);
  aBuf.write(a);
  bBuf.write(b);
  return a.length === b.length && crypto.timingSafeEqual(aBuf, bBuf);
}

export interface VerifyResult {
  ok: boolean;
  /** Stored value was legacy plaintext (caller should warn). */
  legacyPlaintext: boolean;
}

export function verifyStoredPassword(candidate: string, stored: string): VerifyResult {
  if (!stored) return { ok: false, legacyPlaintext: false };
  if (!isHashedPassword(stored)) {
    return { ok: timingSafeEqualStr(candidate, stored), legacyPlaintext: true };
  }
  const parts = stored.split('$');
  if (parts.length !== 6) return { ok: false, legacyPlaintext: false };
  const [, nRaw, rRaw, pRaw, saltB64, hashB64] = parts;
  const N = Number.parseInt(nRaw, 10);
  const r = Number.parseInt(rRaw, 10);
  const p = Number.parseInt(pRaw, 10);
  // Params come from the stored string (operator-controlled); bound them so a
  // corrupt/hostile stored value cannot force unbounded KDF work. Older
  // hashes (e.g. N=16384) still verify: params are read from the string.
  if (
    ![N, r, p].every((v) => Number.isFinite(v) && v > 0) ||
    N > 1_048_576 ||
    (N & (N - 1)) !== 0 ||
    r > 32 ||
    p > 16
  ) {
    return { ok: false, legacyPlaintext: false };
  }
  try {
    const salt = Buffer.from(saltB64, 'base64');
    const expected = Buffer.from(hashB64, 'base64');
    const actual = crypto.scryptSync(candidate, salt, expected.length, {
      N,
      r,
      p,
      maxmem: 256 * 1024 * 1024,
    });
    return {
      ok: actual.length === expected.length && crypto.timingSafeEqual(actual, expected),
      legacyPlaintext: false,
    };
  } catch {
    return { ok: false, legacyPlaintext: false };
  }
}

/** Burn equivalent KDF time for unknown accounts (enumeration defense). */
export function dummyPasswordVerify(candidate: string): void {
  try {
    crypto.scryptSync(candidate || 'x', Buffer.alloc(16, 7), KEY_LEN, {
      N: 131072,
      r: 8,
      p: 1,
      maxmem: 256 * 1024 * 1024,
    });
  } catch {
    // ignore
  }
}

const COMMON_PASSWORDS = new Set([
  'password',
  'password1',
  'password123',
  '12345678',
  '123456789',
  '1234567890',
  'qwerty123',
  'letmein123',
  'admin123',
  'changeme',
  'welcome1',
  'iloveyou',
  'football',
  'baseball',
  'sunshine',
  'princess',
  'dragon123',
  'monkey123',
  'shadow123',
  'superman',
  'trustno1',
  'starwars',
  'whatever',
  'freedom1',
  'computer',
  'internet',
  'samsung1',
  'pokemon123',
  'naruto123',
  'lol12345',
  'password1234',
  'admin1234',
  'root1234',
  'decknexus',
  'axonwall',
  'headscale',
  'tailscale',
  'correcthorsebatterystaple',
]);

/**
 * Local breached/common-password screening (no external service; plan
 * §4.5 "if feasible without external service"). Returns an error message
 * or null when acceptable.
 */
export function screenNewPassword(newPassword: string, username?: string): string | null {
  if (newPassword.length < 12) return 'New password must be at least 12 characters';
  if (newPassword.length > 256) return 'New password must be at most 256 characters';
  const lower = newPassword.toLowerCase();
  if (COMMON_PASSWORDS.has(lower)) {
    return 'New password is too common; choose a less predictable password';
  }
  if (username && lower.includes(username.toLowerCase()) && username.length >= 3) {
    return 'New password must not contain your username';
  }
  if (/^(.)\1+$/.test(newPassword)) return 'New password is too predictable';
  if (/^(?:0123456789|1234567890|abcdefghij|qwertyuiop)/i.test(newPassword)) {
    return 'New password is too predictable';
  }
  return null;
}
