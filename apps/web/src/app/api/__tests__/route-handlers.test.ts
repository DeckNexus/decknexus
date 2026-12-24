/**
 * Route-handler starter tests (Plan II Slice C): the handlers that can
 * be exercised without LDAP/Headscale. Session and policy-dirty reads
 * are mocked; config is the real loader with throwaway env.
 */
import { beforeAll, describe, expect, it, vi } from 'vitest';

const mockState = vi.hoisted(() => ({
  user: null as null | { username: string; isAdmin: boolean },
}));

vi.mock('@/lib/session', () => ({
  getSessionUser: async () => mockState.user,
  buildSessionCookieOptions: () => ({ name: 'decknexus_session' }),
  signSessionToken: async () => 'token',
}));

vi.mock('@/lib/policy', () => ({
  readPolicyDirty: async () => false,
}));

beforeAll(() => {
  process.env.DECKNEXUS_AUTH_MODE = 'standalone';
  process.env.DECKNEXUS_STANDALONE_ADMIN_USER = 'admin';
  process.env.DECKNEXUS_STANDALONE_ADMIN_PASSWORD = 'route-test-password';
  process.env.DECKNEXUS_SESSION_SECRET = 'route-test-session-secret-at-least-32-chars';
  process.env.DECKNEXUS_PUBLIC_URL = 'http://127.0.0.1:3100';
});

describe('route: GET /api/health', () => {
  it('reports ok with a version and no-store caching', async () => {
    const { GET } = await import('@/app/api/health/route');
    const res = await GET();
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toContain('no-store');
    const body = await res.json();
    expect(body.status).toBe('ok');
    expect(body.service).toBe('decknexus');
    expect(typeof body.version).toBe('string');
    expect(body.version.length).toBeGreaterThan(0);
  });
});

describe('route: GET /api/config/public', () => {
  it('exposes only the public surface, no secrets or internal URLs', async () => {
    const { GET } = await import('@/app/api/config/public/route');
    const res = await GET();
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toContain('no-store');
    const body = await res.json();
    expect(body.authMode).toBe('standalone');
    expect(Object.keys(body).sort()).toEqual(['authMode', 'features', 'portalName']);
    const serialized = JSON.stringify(body);
    expect(serialized).not.toContain('route-test-session-secret');
    expect(serialized).not.toContain('route-test-password');
  });
});

describe('route: GET /api/metrics', () => {
  it('forbids unauthenticated non-loopback callers', async () => {
    mockState.user = null;
    const { GET } = await import('@/app/api/metrics/route');
    const res = await GET(new Request('http://127.0.0.1:3100/api/metrics'));
    expect(res.status).toBe(403);
  });

  it('serves Prometheus text to an admin session', async () => {
    mockState.user = { username: 'admin', isAdmin: true };
    const { GET } = await import('@/app/api/metrics/route');
    const res = await GET(new Request('http://127.0.0.1:3100/api/metrics'));
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/plain');
    const body = await res.text();
    expect(body).toContain('decknexus_policy_dirty 0');
    expect(body).toContain('decknexus_build_info');
    mockState.user = null;
  });

  it('forbids a non-admin session', async () => {
    mockState.user = { username: 'bob', isAdmin: false };
    const { GET } = await import('@/app/api/metrics/route');
    const res = await GET(new Request('http://127.0.0.1:3100/api/metrics'));
    expect(res.status).toBe(403);
    mockState.user = null;
  });
});

describe('route: GET /api/auth/me', () => {
  it('returns 401 without a session', async () => {
    mockState.user = null;
    const { GET } = await import('@/app/api/auth/me/route');
    const res = await GET();
    expect(res.status).toBe(401);
    expect(res.headers.get('cache-control')).toContain('no-store');
  });
});
