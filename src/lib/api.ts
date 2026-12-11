import { NextResponse } from 'next/server';
import type { z } from 'zod';
import { isStateLoadError } from './state-file';
import { UpstreamError } from './http';
import { logger, requestIdFrom } from './logger';

/**
 * Shared API-route helpers (WS1 §4.6): capped strict JSON body parsing,
 * uniform error responses with Cache-Control: no-store.
 */

export const NO_STORE = { 'Cache-Control': 'no-store' } as const;

export function jsonOk(body: unknown, status = 200, extraHeaders: Record<string, string> = {}): NextResponse {
  return NextResponse.json(body, { status, headers: { ...NO_STORE, ...extraHeaders } });
}

export function jsonError(
  error: string,
  status: number,
  extra: Record<string, unknown> = {},
  extraHeaders: Record<string, string> = {}
): NextResponse {
  return NextResponse.json(
    { error, ...extra },
    { status, headers: { ...NO_STORE, ...extraHeaders } }
  );
}

export type ParseBodyResult<T> =
  | { ok: true; data: T }
  | { ok: false; response: NextResponse };

/**
 * Parse a JSON request body with a byte cap and a (strict) zod schema.
 * Empty body is treated as {} when allowEmpty is set (action-style POSTs).
 */
export async function parseJsonBody<S extends z.ZodTypeAny>(
  req: Request,
  schema: S,
  opts: { maxBytes?: number; allowEmpty?: boolean; invalidMessage?: string } = {}
): Promise<ParseBodyResult<z.output<S>>> {
  const maxBytes = opts.maxBytes ?? 16_384;
  const declared = Number(req.headers.get('content-length') || '0');
  if (Number.isFinite(declared) && declared > maxBytes) {
    return { ok: false, response: jsonError('Request body too large', 413) };
  }
  let text: string;
  try {
    text = await req.text();
  } catch {
    return { ok: false, response: jsonError('Invalid JSON body', 400) };
  }
  if (new TextEncoder().encode(text).byteLength > maxBytes) {
    return { ok: false, response: jsonError('Request body too large', 413) };
  }
  let body: unknown;
  if (!text.trim()) {
    if (!opts.allowEmpty) {
      return { ok: false, response: jsonError('Invalid JSON body', 400) };
    }
    body = {};
  } else {
    try {
      body = JSON.parse(text);
    } catch {
      return { ok: false, response: jsonError('Invalid JSON body', 400) };
    }
  }
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    return {
      ok: false,
      response: jsonError(
        opts.invalidMessage || parsed.error.issues[0]?.message || 'Invalid request body',
        400
      ),
    };
  }
  return { ok: true, data: parsed.data };
}

/**
 * Map a thrown error to a safe response: degraded state -> 503 naming the
 * file class, upstream failure -> 502, everything else -> fallback status.
 * Internal detail goes to the structured log, not the client.
 */
export function errorResponse(
  err: unknown,
  fallback: string,
  opts: { status?: number; req?: Request; allowSafeValidation?: boolean } = {}
): NextResponse {
  const requestId = opts.req ? requestIdFrom(opts.req) : undefined;
  logger.error(fallback, { requestId, error: err });
  if (isStateLoadError(err)) {
    return jsonError(
      'DeckNexus state is degraded; refusing to proceed. Contact an administrator.',
      503,
      { code: 'state_degraded', ...(requestId ? { requestId } : {}) }
    );
  }
  if (err instanceof UpstreamError) {
    return jsonError(fallback, 502, {
      code: 'upstream_error',
      ...(requestId ? { requestId } : {}),
    });
  }
  if (opts.allowSafeValidation && err instanceof Error) {
    const msg = err.message.trim();
    if (msg && msg.length <= 200 && !/(https?:\/\/|ECONN|ENOTFOUND|fetch failed)/i.test(msg)) {
      return jsonError(msg, opts.status ?? 400, requestId ? { requestId } : {});
    }
  }
  return jsonError(fallback, opts.status ?? 500, requestId ? { requestId } : {});
}
