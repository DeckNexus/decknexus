import crypto from 'node:crypto';

/**
 * Identity sanitizers shared by Headscale / WatchTalk / policy code
 * (WS1 §4.5 tag-safe encoding, WS2 §5.2 extraction).
 */

export function sanitizeHeadscaleUsername(raw: string): string {
  const norm = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, '-')
    .replace(/^-+|-+$/g, '');
  if (!norm || norm.length > 63) {
    throw new Error('Invalid Headscale username');
  }
  return norm;
}

/**
 * Injective encoding of a username into the Headscale tag alphabet
 * [a-z0-9-]. Plain [a-z0-9] passes through, '-' doubles to '--', and any
 * other character becomes '-<hex>-'. So `alice.smith` -> `alice-2e-smith`
 * while a literal `alice-2e-smith` -> `alice--2e--smith`: no collisions,
 * and plain names like `jvl` are unchanged (existing release tags keep
 * working). Over-long encodings get a deterministic hash suffix instead of
 * silent truncation.
 */
export function encodeTagSafeName(raw: string, maxLen = 54): string {
  const norm = sanitizeHeadscaleUsername(raw);
  let encoded = '';
  for (const ch of norm) {
    if (/[a-z0-9]/.test(ch)) encoded += ch;
    else if (ch === '-') encoded += '--';
    else encoded += `-${ch.charCodeAt(0).toString(16)}-`;
  }
  if (encoded.length <= maxLen) return encoded;
  const hash = crypto.createHash('sha256').update(norm).digest('hex').slice(0, 10);
  return `${encoded.slice(0, maxLen - hash.length - 1)}-${hash}`;
}

export function userReleaseTagFor(username: string): string {
  // 'tag:user-' is 9 chars; Headscale tags cap at 63.
  return `tag:user-${encodeTagSafeName(username, 54)}`;
}

const VALID_TAG_RE = /^tag:[a-z0-9-]+$/;
export function isValidHeadscaleTag(tag: string): boolean {
  return tag.length <= 63 && VALID_TAG_RE.test(tag);
}

/**
 * WatchTalk tenant id. Rejects over-long ids instead of truncating them
 * into collisions (plan §4.5).
 */
export function sanitizeWatchUserId(raw: string): string {
  const norm = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, '-')
    .replace(/^-+|-+$/g, '');
  if (!norm || norm === 'owner') {
    throw new Error('Invalid WatchTalk user_id');
  }
  if (norm.length > 63) {
    throw new Error('WatchTalk user_id exceeds 63 characters');
  }
  return norm;
}

/**
 * Lossy identity key shared by Headscale usernames and WatchTalk tenant
 * ids: `alice.smith`, `alice-smith` and `alice_smith` all map to the
 * same downstream identity. Account creation/invite must reject a new
 * username whose key collides with a *different* existing username
 * (Plan II P1-4) instead of silently sharing devices/tenants.
 */
export function identityCollisionKey(raw: string): string {
  // Fold every separator variant to '-': downstream systems (Headscale
  // user normalization, WatchTalk tenant ids, tag encoding inputs) do
  // not reliably distinguish '.', '_' and '-', so alice.smith /
  // alice_smith / alice-smith must be treated as one identity here.
  return sanitizeHeadscaleUsername(raw)
    .replace(/[._]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '');
}

/** Existing username (different from `candidate`) sharing its downstream
 * identity key, or null. Unparseable existing names are ignored. */
export function findIdentityCollision(candidate: string, existingUsernames: Iterable<string>): string | null {
  const key = identityCollisionKey(candidate);
  const self = candidate.trim().toLowerCase();
  for (const existing of existingUsernames) {
    if (existing.trim().toLowerCase() === self) continue;
    try {
      if (identityCollisionKey(existing) === key) return existing;
    } catch {
      // Existing name has no downstream identity; cannot collide.
    }
  }
  return null;
}
