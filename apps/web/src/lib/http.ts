import { logger } from './logger';
import { recordUpstreamAttempt } from './metrics';

/**
 * Shared upstream HTTP helper (WS2 §5.2): timeouts, response-size caps,
 * redirect refusal, typed errors, retry-with-jitter for idempotent GETs
 * only, secure-URL validation, and a short-TTL cache (§5.5).
 */

export class UpstreamError extends Error {
  readonly service: string;
  readonly status: number;
  readonly retryable: boolean;
  constructor(service: string, status: number, message: string, retryable = false) {
    super(`${service} API error (${status}): ${message}`);
    this.name = 'UpstreamError';
    this.service = service;
    this.status = status;
    this.retryable = retryable;
  }
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

/** https-or-loopback check for admin API base URLs (mirrors the LDAP rule). */
export function assertSecureUrl(rawUrl: string, label: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid ${label}: not a valid URL`);
  }
  if (parsed.protocol === 'https:' || parsed.protocol === 'wss:') return parsed;
  if ((parsed.protocol === 'http:' || parsed.protocol === 'ws:') && LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    return parsed;
  }
  throw new Error(`Refusing cleartext ${parsed.protocol}// connection to non-loopback host for ${label}; use https://`);
}

export interface UpstreamRequestOptions {
  service: string;
  baseUrl: string;
  path: string;
  init?: RequestInit;
  authHeader?: string;
  timeoutMs?: number;
  maxResponseBytes?: number;
  /** GET retries on retryable failures; ignored for non-GET. Default 2. */
  retries?: number;
  fetchImpl?: typeof fetch;
}

const DEFAULT_TIMEOUT_MS = 8_000;
const DEFAULT_MAX_BYTES = 2 * 1024 * 1024;

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function readBodyCapped(res: Response, maxBytes: number, service: string): Promise<string> {
  const declared = Number(res.headers.get('content-length') || '0');
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new UpstreamError(service, 502, `response exceeds ${maxBytes} bytes`);
  }
  if (!res.body) return res.text();
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new UpstreamError(service, 502, `response exceeds ${maxBytes} bytes`);
      }
      chunks.push(value);
    }
  }
  return Buffer.concat(chunks).toString('utf8');
}

function extractErrorMessage(parsed: unknown, text: string, status: number): string {
  if (parsed && typeof parsed === 'object') {
    const obj = parsed as Record<string, unknown>;
    if (typeof obj.message === 'string') return obj.message;
    if (typeof obj.error === 'string') return obj.error;
    if (obj.error && typeof obj.error === 'object') return JSON.stringify(obj.error);
  }
  return text.slice(0, 500) || `HTTP ${status}`;
}

export async function upstreamJson<T>(opts: UpstreamRequestOptions): Promise<T> {
  const method = (opts.init?.method ?? 'GET').toUpperCase();
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = opts.maxResponseBytes ?? DEFAULT_MAX_BYTES;
  const maxAttempts = method === 'GET' ? 1 + Math.max(0, opts.retries ?? 2) : 1;
  const fetchImpl = opts.fetchImpl ?? fetch;
  const url = `${opts.baseUrl.replace(/\/+$/, '')}${opts.path}`;

  let lastError: unknown = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    const started = Date.now();
    // Every attempt (incl. timeout/network, which previously recorded
    // no latency) lands in the upstream counters/summary exactly once;
    // service labels are lowercased in recordUpstreamAttempt so alerts
    // match service="headscale"|"ldap"|"watchtalk"|"eluvix".
    let recorded = false;
    const record = (errorStatus?: string) => {
      if (recorded) return;
      recorded = true;
      recordUpstreamAttempt({ service: opts.service, method, latencyMs: Date.now() - started, errorStatus });
    };
    try {
      const res = await fetchImpl(url, {
        ...opts.init,
        method,
        headers: {
          ...(opts.authHeader ? { Authorization: opts.authHeader } : {}),
          'Content-Type': 'application/json',
          ...(opts.init?.headers || {}),
        },
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
        cache: 'no-store',
      } as RequestInit);
      if (res.status === 204) {
        record();
        return undefined as T;
      }
      const text = await readBodyCapped(res, maxBytes, opts.service);
      let parsed: unknown = {};
      if (text) {
        try {
          parsed = JSON.parse(text);
        } catch {
          parsed = { raw: text };
        }
      }
      if (!res.ok) {
        const retryable = res.status === 429 || res.status >= 500;
        record(String(res.status));
        throw new UpstreamError(opts.service, res.status, extractErrorMessage(parsed, text, res.status), retryable);
      }
      record();
      return parsed as T;
    } catch (err) {
      lastError = err;
      const isTimeout = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
      const retryable =
        isTimeout || (err instanceof UpstreamError && err.retryable) || (err instanceof TypeError && method === 'GET');
      if (isTimeout) {
        record('timeout');
        lastError = new UpstreamError(opts.service, 504, `request timed out after ${timeoutMs}ms`, true);
      } else if (err instanceof TypeError) {
        record('network');
        lastError = new UpstreamError(opts.service, 502, 'network error reaching upstream', method === 'GET');
      } else if (err instanceof UpstreamError) {
        // e.g. oversized response body from readBodyCapped.
        record(String(err.status));
      } else {
        record('error');
      }
      if (!retryable || attempt >= maxAttempts) throw lastError;
      const backoff = Math.min(1000, 100 * 2 ** (attempt - 1)) + Math.random() * 100;
      logger.warn('upstream retry', {
        service: opts.service,
        method,
        // Query strings can carry secrets (node registration key); log
        // the path component only.
        path: opts.path.split('?')[0],
        attempt,
        error: lastError,
      });
      await sleep(backoff);
    }
  }
  throw lastError instanceof Error ? lastError : new UpstreamError(opts.service, 502, 'request failed');
}

/** Short-TTL in-memory cache for full-fleet list calls (plan §5.5). */
export class TtlCache<T> {
  private entry: { expiresAt: number; value: T } | null = null;
  private inflight: Promise<T> | null = null;
  constructor(private readonly ttlMs: number) {}

  async get(loader: () => Promise<T>): Promise<T> {
    const now = Date.now();
    if (this.entry && this.entry.expiresAt > now) return this.entry.value;
    if (this.inflight) return this.inflight;
    this.inflight = loader()
      .then((value) => {
        this.entry = { expiresAt: Date.now() + this.ttlMs, value };
        return value;
      })
      .finally(() => {
        this.inflight = null;
      });
    return this.inflight;
  }

  invalidate(): void {
    this.entry = null;
  }
}
