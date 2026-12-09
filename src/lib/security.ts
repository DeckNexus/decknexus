export { getAllowedOrigins, verifyCsrfOrigin, type CsrfCheckResult, type CsrfConfigInput } from './csrf';

export interface RateLimitCheckResult {
  allowed: boolean;
  remaining: number;
  retryAfterSeconds: number;
}

/**
 * Bounded sliding-window rate limiter keyed by IP / account tuple.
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
    if (entries.length === 0) {
      this.buckets.delete(key);
    } else {
      this.buckets.set(key, entries);
    }
    return entries;
  }

  check(key: string, now = Date.now()): RateLimitCheckResult {
    const entries = this.prune(key, now);
    if (entries.length >= this.maxAttempts) {
      const oldest = entries[0] ?? now;
      const retryAfterMs = Math.max(1000, oldest + this.windowMs - now);
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds: Math.ceil(retryAfterMs / 1000),
      };
    }
    return {
      allowed: true,
      remaining: Math.max(0, this.maxAttempts - entries.length),
      retryAfterSeconds: 0,
    };
  }

  recordFailure(key: string, now = Date.now()): RateLimitCheckResult {
    if (!this.buckets.has(key) && this.buckets.size >= this.maxKeys) {
      const oldestKey = this.buckets.keys().next().value;
      if (oldestKey !== undefined) {
        this.buckets.delete(oldestKey);
      }
    }
    const entries = this.prune(key, now);
    entries.push(now);
    this.buckets.set(key, entries);
    return this.check(key, now);
  }

  reset(key: string): void {
    this.buckets.delete(key);
  }
}

export const loginAccountLimiter = new SlidingWindowRateLimiter({
  windowMs: 60_000,
  maxAttempts: 8,
});

export const loginIpLimiter = new SlidingWindowRateLimiter({
  windowMs: 60_000,
  maxAttempts: 25,
});

export const credentialMutationLimiter = new SlidingWindowRateLimiter({
  windowMs: 60_000,
  maxAttempts: 6,
});

export function extractClientIp(req: Request): string {
  const cfIp = req.headers.get('cf-connecting-ip')?.trim();
  if (cfIp) return cfIp.slice(0, 64);
  const forwarded = req.headers.get('x-forwarded-for');
  if (forwarded) {
    const first = forwarded.split(',')[0]?.trim();
    if (first) return first.slice(0, 64);
  }
  return '127.0.0.1';
}

const INTERNAL_ERROR_RE =
  /(Headscale API error|Eluvix API error|WatchTalk API error|ECONNREFUSED|ENOTFOUND|ETIMEDOUT|fetch failed|https?:\/\/)/i;

export function sanitizePublicError(
  err: unknown,
  fallback: string,
  opts: { allowSafeValidation?: boolean } = {}
): string {
  console.error('[decknexus]', fallback, err);
  if (opts.allowSafeValidation && err instanceof Error) {
    const msg = err.message.trim();
    if (msg && msg.length <= 160 && !INTERNAL_ERROR_RE.test(msg)) {
      return msg;
    }
  }
  return fallback;
}
