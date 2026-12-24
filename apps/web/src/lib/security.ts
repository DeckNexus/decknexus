import crypto from 'node:crypto';
import { logger } from './logger';
import { incCounter } from './metrics';

export { type CsrfCheckResult, type CsrfConfigInput, getAllowedOrigins, verifyCsrfOrigin } from './csrf';

export interface RateLimitCheckResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

/**
 * Bounded sliding-window rate limiter (WS1 §4.5). `reserve()` records the
 * attempt atomically before credential verification so a parallel burst
 * cannot all pass the check before any failure lands; callers `release()`
 * (or `reset()`) on success where the policy is failure-only counting.
 */
export class SlidingWindowRateLimiter {
  private readonly windowMs: number;
  private readonly maxAttempts: number;
  private readonly maxKeys: number;
  private readonly buckets = new Map<string, number[]>();

  constructor(opts: { windowMs: number; maxAttempts: number; maxKeys?: number }) {
    this.windowMs = opts.windowMs;
    this.maxAttempts = opts.maxAttempts;
    this.maxKeys = opts.maxKeys ?? 10_000;
  }

  private prune(key: string, now: number): number[] {
    const cutoff = now - this.windowMs;
    const entries = (this.buckets.get(key) || []).filter((ts) => ts > cutoff);
    if (entries.length === 0) this.buckets.delete(key);
    else this.buckets.set(key, entries);
    return entries;
  }

  check(key: string, now = Date.now()): RateLimitCheckResult {
    const entries = this.prune(key, now);
    if (entries.length >= this.maxAttempts) {
      const oldest = entries[0] ?? now;
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds: Math.ceil(Math.max(1000, oldest + this.windowMs - now) / 1000),
      };
    }
    return { allowed: true, remaining: Math.max(0, this.maxAttempts - entries.length), retryAfterSeconds: 0 };
  }

  /** Atomically check + record. Returns allowed=false without recording when full. */
  reserve(key: string, now = Date.now()): RateLimitCheckResult {
    const check = this.check(key, now);
    if (!check.allowed) {
      incCounter('decknexus_rate_limit_trips_total');
      return check;
    }
    this.recordFailure(key, now);
    return { allowed: true, remaining: Math.max(0, check.remaining - 1), retryAfterSeconds: 0 };
  }

  recordFailure(key: string, now = Date.now()): RateLimitCheckResult {
    if (!this.buckets.has(key) && this.buckets.size >= this.maxKeys) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey !== undefined) this.buckets.delete(oldestKey);
    }
    const entries = this.prune(key, now);
    entries.push(now);
    this.buckets.set(key, entries);
    return this.check(key, now);
  }

  /** Undo one reserved/recorded attempt (success path). */
  release(key: string): void {
    const entries = this.buckets.get(key);
    if (!entries || entries.length === 0) return;
    entries.pop();
    if (entries.length === 0) this.buckets.delete(key);
    else this.buckets.set(key, entries);
  }

  reset(key: string): void {
    this.buckets.delete(key);
  }

  count(key: string, now = Date.now()): number {
    return this.prune(key, now).length;
  }
}

export const loginAccountLimiter = new SlidingWindowRateLimiter({ windowMs: 60_000, maxAttempts: 8 });
export const loginIpLimiter = new SlidingWindowRateLimiter({ windowMs: 60_000, maxAttempts: 25 });
/** Global per-account bucket: distributed guessing against one account. */
export const loginGlobalAccountLimiter = new SlidingWindowRateLimiter({ windowMs: 300_000, maxAttempts: 20 });
export const credentialMutationLimiter = new SlidingWindowRateLimiter({ windowMs: 60_000, maxAttempts: 6 });
/** Per-user authenticated mutation quota (pairing, rotation, group create…). */
export const mutationLimiter = new SlidingWindowRateLimiter({ windowMs: 60_000, maxAttempts: 20 });
export const pairingLimiter = new SlidingWindowRateLimiter({ windowMs: 300_000, maxAttempts: 10 });
export const keyRotationLimiter = new SlidingWindowRateLimiter({ windowMs: 300_000, maxAttempts: 5 });
export const groupCreateLimiter = new SlidingWindowRateLimiter({ windowMs: 3600_000, maxAttempts: 10 });
export const reusableKeyLimiter = new SlidingWindowRateLimiter({ windowMs: 3600_000, maxAttempts: 20 });

/** Progressive delay (ms) based on recent failures for an account. */
export function progressiveDelayMs(failureCount: number): number {
  if (failureCount <= 2) return 0;
  return Math.min(5000, 250 * 2 ** (failureCount - 3));
}

function ipInCidr(ip: string, cidr: string): boolean {
  const [base, bitsRaw] = cidr.split('/');
  if (!base) return false;
  if (bitsRaw === undefined) return ip === base;
  const bits = Number.parseInt(bitsRaw, 10);
  const toNum = (v: string): number | null => {
    const parts = v.split('.');
    if (parts.length !== 4) return null;
    let n = 0;
    for (const p of parts) {
      const octet = Number.parseInt(p, 10);
      if (!Number.isFinite(octet) || octet < 0 || octet > 255) return null;
      n = n * 256 + octet;
    }
    return n >>> 0;
  };
  const ipNum = toNum(ip);
  const baseNum = toNum(base);
  if (ipNum === null || baseNum === null || bits < 0 || bits > 32) return false;
  if (bits === 0) return true;
  const mask = (0xffffffff << (32 - bits)) >>> 0;
  return (ipNum & mask) === (baseNum & mask);
}

export function isTrustedProxy(peerIp: string, trustedProxies: string[]): boolean {
  return trustedProxies.some((entry) => ipInCidr(peerIp, entry.trim()));
}

/**
 * Client IP for rate limiting / audit (WS1 §4.5, Plan II P1-1).
 *
 * Next.js route handlers don't expose the socket peer, so the reverse
 * proxy asserts it via `x-decknexus-peer-ip` — but that header is
 * client-spoofable when the origin is reachable directly, so it is
 * honored ONLY when authenticated:
 *   - the proxy presents the configured shared secret
 *     (`x-decknexus-proxy-secret` == DECKNEXUS_PROXY_SHARED_SECRET), or
 *   - the operator explicitly opted in with the literal entry `header`
 *     in DECKNEXUS_TRUSTED_PROXIES (single-proxy deployment where the
 *     origin is unreachable except through that proxy).
 * Forwarding headers (cf-connecting-ip / x-forwarded-for) are honored
 * only for an authenticated peer that is also a configured trusted
 * proxy (or under the `header` opt-in). Unauthenticated requests get
 * the constant '127.0.0.1' bucket — never a client-chosen value.
 */
export interface ClientIpConfig {
  trustedProxies: string[];
  proxySharedSecret?: string;
}

function timingSafeEqualStr(a: string, b: string): boolean {
  const aBuf = Buffer.from(a);
  const bBuf = Buffer.from(b);
  if (aBuf.length !== bBuf.length) {
    // Still burn a compare so length mismatch is not a fast oracle.
    crypto.timingSafeEqual(aBuf, aBuf);
    return false;
  }
  return crypto.timingSafeEqual(aBuf, bBuf);
}

/**
 * The proxy-asserted peer IP, but only when the assertion is
 * authenticated (shared secret match or explicit `header` opt-in).
 * Returns null for unauthenticated/absent assertions — callers making
 * trust decisions (e.g. metrics loopback) must use this, never the raw
 * header.
 */
export function verifiedPeerIp(req: Request, cfg: ClientIpConfig | string[] = []): string | null {
  const trustedProxies = Array.isArray(cfg) ? cfg : cfg.trustedProxies;
  const secret = Array.isArray(cfg) ? '' : (cfg.proxySharedSecret ?? '');
  const peer = req.headers.get('x-decknexus-peer-ip')?.trim().slice(0, 64);
  if (!peer) return null;
  if (trustedProxies.includes('header')) return peer;
  if (secret) {
    const presented = req.headers.get('x-decknexus-proxy-secret')?.trim() ?? '';
    if (presented && timingSafeEqualStr(presented, secret)) return peer;
  }
  return null;
}

export function extractClientIp(req: Request, cfg: ClientIpConfig | string[] = []): string {
  const trustedProxies = Array.isArray(cfg) ? cfg : cfg.trustedProxies;
  const peer = verifiedPeerIp(req, cfg);
  const trustForwarding =
    trustedProxies.includes('header') || (peer ? isTrustedProxy(peer, trustedProxies) : false);
  if (trustForwarding) {
    const cfIp = req.headers.get('cf-connecting-ip')?.trim();
    if (cfIp) return cfIp.slice(0, 64);
    const forwarded = req.headers.get('x-forwarded-for');
    if (forwarded) {
      const first = forwarded.split(',')[0]?.trim();
      if (first) return first.slice(0, 64);
    }
  }
  return peer || '127.0.0.1';
}

const INTERNAL_ERROR_RE =
  /(Headscale API error|Eluvix API error|WatchTalk API error|ECONNREFUSED|ENOTFOUND|ETIMEDOUT|fetch failed|https?:\/\/)/i;

export function sanitizePublicError(
  err: unknown,
  fallback: string,
  opts: { allowSafeValidation?: boolean } = {},
): string {
  logger.error(fallback, { error: err });
  if (opts.allowSafeValidation && err instanceof Error) {
    const msg = err.message.trim();
    if (msg && msg.length <= 200 && !INTERNAL_ERROR_RE.test(msg)) return msg;
  }
  return fallback;
}
