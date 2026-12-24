import crypto from 'node:crypto';
import { z } from 'zod';
import { type DeckNexusConfig, loadConfig } from './config';
import { loadJsonState, saveJsonState, withKeyedLock } from './state-file';

/**
 * TOTP MFA (Plan II). RFC 6238 SHA-1, 6 digits, 30s period, ±1 step
 * window, replay-rejected via last-used counter. The TOTP secret is
 * encrypted at rest (AES-256-GCM, key derived from the session secret);
 * recovery codes are shown once and stored only as SHA-256 hashes.
 * State lives in cfg.mfaStatePath via the shared state-file primitives
 * (atomic, fsynced, fail-closed on corruption).
 */

const MfaUserSchema = z.object({
  /** AES-256-GCM ciphertext: iv.tag.data, base64url parts. */
  secretEnc: z.string().min(1),
  enabled: z.boolean(),
  pendingExpiresAt: z.string().optional(),
  recoveryCodeHashes: z.array(z.string().regex(/^[a-f0-9]{64}$/)).max(32).default([]),
  lastTotpCounter: z.number().int().nonnegative().default(0),
  createdAt: z.string(),
  enabledAt: z.string().optional(),
});
type MfaUser = z.infer<typeof MfaUserSchema>;

const MfaFileSchema = z.object({
  version: z.literal(1).default(1),
  users: z.record(z.string(), MfaUserSchema).default({}),
});
type MfaFile = z.infer<typeof MfaFileSchema>;

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(raw: string): Buffer {
  const clean = raw.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of clean) {
    value = (value << 5) | BASE32_ALPHABET.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

/** RFC 6238 TOTP for a base32 secret at a given time (ms). */
export function totpCode(secretBase32: string, atMs = Date.now(), periodSeconds = 30): string {
  const counter = Math.floor(atMs / 1000 / periodSeconds);
  return hotpCode(secretBase32, counter);
}

export function hotpCode(secretBase32: string, counter: number): string {
  const key = base32Decode(secretBase32);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const digest = crypto.createHmac('sha1', key).update(msg).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, '0');
}

function encryptionKey(cfg: DeckNexusConfig): Buffer {
  if (!cfg.sessionSecret || cfg.sessionSecret.length < 32) {
    throw new Error('MFA requires DECKNEXUS_SESSION_SECRET (>= 32 chars) to encrypt TOTP secrets at rest');
  }
  return crypto.createHash('sha256').update('decknexus-mfa-v1:').update(cfg.sessionSecret).digest();
}

function encryptSecret(cfg: DeckNexusConfig, secretBase32: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey(cfg), iv);
  const data = Buffer.concat([cipher.update(secretBase32, 'utf8'), cipher.final()]);
  return [iv, cipher.getAuthTag(), data].map((b) => b.toString('base64url')).join('.');
}

function decryptSecret(cfg: DeckNexusConfig, enc: string): string {
  const [ivB64, tagB64, dataB64] = enc.split('.');
  const decipher = crypto.createDecipheriv('aes-256-gcm', encryptionKey(cfg), Buffer.from(ivB64, 'base64url'));
  decipher.setAuthTag(Buffer.from(tagB64, 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(dataB64, 'base64url')), decipher.final()]).toString('utf8');
}

function hashRecoveryCode(code: string): string {
  return crypto.createHash('sha256').update(code.replace(/[^a-zA-Z0-9]/g, '').toUpperCase()).digest('hex');
}

function generateRecoveryCodes(count = 10): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i++) {
    const raw = base32Encode(crypto.randomBytes(10)).slice(0, 16);
    codes.push(`${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}-${raw.slice(12, 16)}`);
  }
  return codes;
}

async function loadMfaFile(cfg: DeckNexusConfig): Promise<MfaFile> {
  return loadJsonState(cfg.mfaStatePath, MfaFileSchema, { version: 1 as const, users: {} });
}

function keyFor(username: string): string {
  return username.trim().toLowerCase();
}

export interface MfaStatus {
  enabled: boolean;
  recoveryCodesRemaining: number;
}

export async function getMfaStatus(
  username: string,
  cfg: DeckNexusConfig = loadConfig(),
): Promise<MfaStatus> {
  const file = await loadMfaFile(cfg);
  const rec = file.users[keyFor(username)];
  if (!rec?.enabled) return { enabled: false, recoveryCodesRemaining: 0 };
  return { enabled: true, recoveryCodesRemaining: rec.recoveryCodeHashes.length };
}

export async function isMfaEnabled(username: string, cfg: DeckNexusConfig = loadConfig()): Promise<boolean> {
  return (await getMfaStatus(username, cfg)).enabled;
}

/**
 * Begin enrollment: mint a pending secret (10-minute window). Throws if
 * MFA is already enabled (disable first — re-enrollment must not silently
 * replace a live second factor).
 */
export async function beginMfaEnrollment(
  username: string,
  cfg: DeckNexusConfig = loadConfig(),
): Promise<{ secret: string; otpauthUrl: string }> {
  return withKeyedLock('mfa-state', async () => {
    const file = await loadMfaFile(cfg);
    const key = keyFor(username);
    if (file.users[key]?.enabled) {
      throw new Error('MFA is already enabled for this account; disable it before re-enrolling');
    }
    const secret = base32Encode(crypto.randomBytes(20));
    file.users[key] = {
      secretEnc: encryptSecret(cfg, secret),
      enabled: false,
      pendingExpiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
      recoveryCodeHashes: [],
      lastTotpCounter: 0,
      createdAt: new Date().toISOString(),
    };
    await saveJsonState(cfg.mfaStatePath, file);
    const issuer = encodeURIComponent(cfg.portalName || 'DeckNexus');
    const label = encodeURIComponent(`${cfg.portalName || 'DeckNexus'}:${username}`);
    const otpauthUrl = `otpauth://totp/${label}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;
    return { secret, otpauthUrl };
  });
}

function matchTotpCounter(secretBase32: string, code: string, atMs = Date.now()): number | null {
  const clean = code.replace(/\s/g, '');
  if (!/^\d{6}$/.test(clean)) return null;
  const counter = Math.floor(atMs / 1000 / 30);
  for (const delta of [0, -1, 1]) {
    const candidate = hotpCode(secretBase32, counter + delta);
    if (crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(clean))) return counter + delta;
  }
  return null;
}

/**
 * Confirm enrollment with a TOTP code; enables MFA and returns the
 * recovery codes (shown once, stored hashed). Returns null on bad code.
 */
export async function confirmMfaEnrollment(
  username: string,
  code: string,
  cfg: DeckNexusConfig = loadConfig(),
): Promise<{ recoveryCodes: string[] } | null> {
  return withKeyedLock('mfa-state', async () => {
    const file = await loadMfaFile(cfg);
    const key = keyFor(username);
    const rec = file.users[key];
    if (!rec || rec.enabled) return null;
    if (rec.pendingExpiresAt && Date.parse(rec.pendingExpiresAt) <= Date.now()) return null;
    const counter = matchTotpCounter(decryptSecret(cfg, rec.secretEnc), code);
    if (counter === null) return null;
    const recoveryCodes = generateRecoveryCodes();
    rec.enabled = true;
    rec.enabledAt = new Date().toISOString();
    rec.pendingExpiresAt = undefined;
    rec.lastTotpCounter = counter;
    rec.recoveryCodeHashes = recoveryCodes.map(hashRecoveryCode);
    await saveJsonState(cfg.mfaStatePath, file);
    return { recoveryCodes };
  });
}

/**
 * Verify a TOTP or recovery code for an MFA-enabled user. TOTP replay
 * (same or older counter) is rejected; a recovery code is consumed on
 * use. Returns false when MFA is not enabled.
 */
export async function verifyMfaCode(
  username: string,
  code: string,
  cfg: DeckNexusConfig = loadConfig(),
): Promise<boolean> {
  if (!code) return false;
  return withKeyedLock('mfa-state', async () => {
    const file = await loadMfaFile(cfg);
    const key = keyFor(username);
    const rec = file.users[key];
    if (!rec?.enabled) return false;
    const counter = matchTotpCounter(decryptSecret(cfg, rec.secretEnc), code);
    if (counter !== null) {
      if (counter <= rec.lastTotpCounter) return false;
      rec.lastTotpCounter = counter;
      await saveJsonState(cfg.mfaStatePath, file);
      return true;
    }
    const wanted = hashRecoveryCode(code);
    const idx = rec.recoveryCodeHashes.findIndex(
      (h) => h.length === wanted.length && crypto.timingSafeEqual(Buffer.from(h), Buffer.from(wanted)),
    );
    if (idx < 0) return false;
    rec.recoveryCodeHashes.splice(idx, 1);
    await saveJsonState(cfg.mfaStatePath, file);
    return true;
  });
}

/** Disable MFA after verifying a TOTP/recovery code. False = bad code. */
export async function disableMfa(
  username: string,
  code: string,
  cfg: DeckNexusConfig = loadConfig(),
): Promise<boolean> {
  const ok = await verifyMfaCode(username, code, cfg);
  if (!ok) return false;
  return withKeyedLock('mfa-state', async () => {
    const file = await loadMfaFile(cfg);
    delete file.users[keyFor(username)];
    await saveJsonState(cfg.mfaStatePath, file);
    return true;
  });
}
