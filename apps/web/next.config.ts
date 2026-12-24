import path from 'node:path';
import type { NextConfig } from 'next';

// CSP (nonce-based) and HSTS are set per-request in src/middleware.ts.
const SECURITY_HEADERS = [
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
];

const nextConfig: NextConfig = {
  output: 'standalone',
  // Monorepo: trace from the repo root so the standalone bundle layout
  // (apps/web/server.js + hoisted node_modules) is deterministic for
  // the Dockerfile, release tarball, and smoke test.
  outputFileTracingRoot: path.join(__dirname, '../..'),
  poweredByHeader: false,
  reactStrictMode: true,
  env: {
    DECKNEXUS_BUILD_VERSION: process.env.DECKNEXUS_BUILD_VERSION || process.env.npm_package_version || '0.3.1',
    DECKNEXUS_BUILD_COMMIT: process.env.DECKNEXUS_BUILD_COMMIT || '',
  },
  async headers() {
    return [{ source: '/:path*', headers: SECURITY_HEADERS }];
  },
};

export default nextConfig;
