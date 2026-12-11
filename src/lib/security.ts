import { incCounter } from './metrics';
import { logger } from './logger';

export { getAllowedOrigins, verifyCsrfOrigin, type CsrfCheckResult, type CsrfConfigInput } from './csrf';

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
 * Client IP for rate limiting / audit (WS1 §4.5). Forwarding headers are
 * honored ONLY when the direct peer is a configured trusted proxy.
 * Next.js route handlers don't expose the socket peer, so the peer is
 * taken from `x-decknexus-peer-ip` when the reverse proxy sets it;
 * otherwise forwarding headers are trusted only if the operator listed
 * the literal entry `header` in DECKNEXUS_TRUSTED_PROXIES (documented
 * opt-in for single-proxy deployments where the origin is unreachable
 * except through that proxy). Default: ignore forwarding headers.
 */
export function extractClientIp(
  req: Request,
  trustedProxies: string[] = []
): string {
  const peer = req.headers.get('x-decknexus-peer-ip')?.trim().slice(0, 64);
  const trustHeaders =
    trustedProxies.includes('header') || (peer ? isTrustedProxy(peer, trustedProxies) : false);
  if (trustHeaders) {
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
  opts: { allowSafeValidation?: boolean } = {}
): string {
  logger.error(fallback, { error: err });
  if (opts.allowSafeValidation && err instanceof Error) {
    const msg = err.message.trim();
    if (msg && msg.length <= 200 && !INTERNAL_ERROR_RE.test(msg)) return msg;
  }
  return fallback;
}
