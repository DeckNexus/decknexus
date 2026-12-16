import { NextResponse } from 'next/server';
import { verifyCsrfOrigin } from '@/lib/csrf';

/**
 * Edge middleware (WS1 §4.6): CSRF on /api mutations, Cache-Control:
 * no-store on all /api responses, nonce-based CSP + HSTS (https) on pages,
 * request-id propagation. Zero Node built-ins (Edge-safe).
 */
export function middleware(req: Request) {
  const url = new URL(req.url);
  const isApi = url.pathname.startsWith('/api/');
  const requestId =
    req.headers.get('x-request-id')?.trim() ||
    `req-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;

  if (isApi) {
    const check = verifyCsrfOrigin(req);
    if (!check.ok) {
      return NextResponse.json(
        { error: check.error },
        { status: check.status, headers: { 'Cache-Control': 'no-store', 'x-request-id': requestId } },
      );
    }
    const res = NextResponse.next();
    res.headers.set('Cache-Control', 'no-store');
    res.headers.set('x-request-id', requestId);
    return res;
  }

  const nonce = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))));
  const publicUrl = process.env.DECKNEXUS_PUBLIC_URL || process.env.VOXNEXUS_PUBLIC_URL || '';
  const isHttps = publicUrl.startsWith('https://') || url.protocol === 'https:';
  const csp = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join('; ');

  const requestHeaders = new Headers(req.headers);
  requestHeaders.set('x-nonce', nonce);
  requestHeaders.set('Content-Security-Policy', csp);
  requestHeaders.set('x-request-id', requestId);
  const res = NextResponse.next({ request: { headers: requestHeaders } });
  res.headers.set('Content-Security-Policy', csp);
  res.headers.set('x-request-id', requestId);
  if (isHttps) {
    res.headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  return res;
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
