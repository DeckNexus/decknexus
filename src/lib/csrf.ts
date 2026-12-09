export interface CsrfConfigInput {
  publicUrl?: string;
}

export type CsrfCheckResult =
  | { ok: true }
  | { ok: false; status: number; error: string };

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function getOriginFromHeader(raw: string | null): string | null {
  if (!raw) return null;
  try {
    return new URL(raw).origin;
  } catch {
    return null;
  }
}

export function getAllowedOrigins(cfg?: CsrfConfigInput): Set<string> {
  const rawUrl = (
    cfg?.publicUrl ||
    process.env.DECKNEXUS_PUBLIC_URL ||
    process.env.VOXNEXUS_PUBLIC_URL ||
    'http://localhost:3100'
  ).replace(/\/+$/, '');

  const allowed = new Set<string>();
  try {
    const parsed = new URL(rawUrl);
    allowed.add(parsed.origin);
    if (rawUrl === 'http://localhost:3100') {
      allowed.add('http://127.0.0.1:3100');
    }
  } catch {
    allowed.add('http://localhost:3100');
    allowed.add('http://127.0.0.1:3100');
  }
  return allowed;
}

/**
 * Verifies same-origin guarantees and Content-Type for mutating API requests.
 * Keeps zero Node.js built-in imports so Next.js Edge Middleware can run it safely.
 */
export function verifyCsrfOrigin(
  req: Request,
  cfg?: CsrfConfigInput
): CsrfCheckResult {
  const method = req.method.toUpperCase();
  if (SAFE_METHODS.has(method)) {
    return { ok: true };
  }

  const secFetchSite = req.headers.get('sec-fetch-site')?.trim().toLowerCase();
  if (secFetchSite && secFetchSite !== 'same-origin') {
    return { ok: false, status: 403, error: 'Cross-origin request blocked' };
  }

  const reqOrigin =
    getOriginFromHeader(req.headers.get('origin')) ||
    getOriginFromHeader(req.headers.get('referer'));
  if (!reqOrigin) {
    return { ok: false, status: 403, error: 'Missing Origin header' };
  }

  const allowedOrigins = getAllowedOrigins(cfg);
  if (!allowedOrigins.has(reqOrigin)) {
    return { ok: false, status: 403, error: 'Origin mismatch' };
  }

  if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
    const contentLength = Number(req.headers.get('content-length') || '0');
    const contentType = req.headers.get('content-type')?.trim().toLowerCase() || '';
    const hasBody = (Number.isFinite(contentLength) && contentLength > 0) || contentType.length > 0;
    if (hasBody && !contentType.startsWith('application/json')) {
      return { ok: false, status: 415, error: 'Content-Type must be application/json' };
    }
  }

  return { ok: true };
}
