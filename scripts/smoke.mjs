#!/usr/bin/env node
/**
 * smoke.mjs — boot the built Next.js standalone bundle and exercise it.
 *
 * Checks: GET /api/health, GET /login renders, standalone-auth login
 * (wrong password rejected, right password sets a session cookie), and
 * GET /api/auth/me with that cookie. Run after `pnpm build`.
 *
 * Uses only Node built-ins and throwaway random credentials; state files
 * go to a temp dir. Exits non-zero on the first failed check.
 */
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { cpSync, existsSync, mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
// Monorepo layout: `pnpm build` (apps/web) emits the standalone bundle at
// apps/web/.next/standalone with the server nested at apps/web/server.js
// (outputFileTracingRoot is the repo root). The release tarball and
// Docker image keep that nested layout (pnpm symlinks in the bundle are
// depth-relative, so flattening breaks module resolution); point
// DECKNEXUS_SMOKE_DIR at an unpacked tarball root to smoke-test it.
const SMOKE_DIR = process.env.DECKNEXUS_SMOKE_DIR;
const STANDALONE_DIR = SMOKE_DIR ? path.resolve(SMOKE_DIR) : path.join(REPO_ROOT, 'apps', 'web', '.next', 'standalone');
const SERVER_DIR = path.join(STANDALONE_DIR, 'apps', 'web');
const SERVER_JS = path.join(SERVER_DIR, 'server.js');

if (!existsSync(SERVER_JS)) {
  console.error(`smoke: ${SERVER_JS} not found — run \`pnpm build\` first`);
  process.exit(1);
}

// The standalone bundle expects static assets beside the server (the
// release tarball and Dockerfile arrange this; a bare `pnpm build` does not).
const staticSrc = path.join(REPO_ROOT, 'apps', 'web', '.next', 'static');
const staticDst = path.join(SERVER_DIR, '.next', 'static');
if (existsSync(staticSrc) && !existsSync(staticDst)) {
  cpSync(staticSrc, staticDst, { recursive: true });
}

/** @returns {Promise<number>} an ephemeral free TCP port */
function freePort() {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

const port = await freePort();
const base = `http://127.0.0.1:${port}`;
const adminUser = 'smoke-admin';
const adminPassword = randomBytes(18).toString('hex');
const stateDir = mkdtempSync(path.join(tmpdir(), 'decknexus-smoke-'));

const child = spawn(process.execPath, [SERVER_JS], {
  cwd: SERVER_DIR,
  env: {
    ...process.env,
    NODE_ENV: 'production',
    HOSTNAME: '127.0.0.1',
    PORT: String(port),
    DECKNEXUS_PUBLIC_URL: base,
    DECKNEXUS_AUTH_MODE: 'standalone',
    DECKNEXUS_STANDALONE_ADMIN_USER: adminUser,
    DECKNEXUS_STANDALONE_ADMIN_PASSWORD: adminPassword,
    DECKNEXUS_SESSION_SECRET: randomBytes(32).toString('hex'),
    DECKNEXUS_GROUP_RULES_PATH: path.join(stateDir, 'group-rules.json'),
    DECKNEXUS_DEVICE_STATE_PATH: path.join(stateDir, 'device-quarantine.json'),
    DECKNEXUS_HEADSCALE_POLICY_PATH: path.join(stateDir, 'acl.hujson'),
  },
  stdio: ['ignore', 'pipe', 'pipe'],
});
let serverLog = '';
child.stdout.on('data', (d) => {
  serverLog += d;
});
child.stderr.on('data', (d) => {
  serverLog += d;
});

/** @param {string} name @param {boolean} ok @param {string} [detail] */
function check(name, ok, detail = '') {
  console.log(`${ok ? 'ok' : 'FAIL'} - ${name}${detail ? ` (${detail})` : ''}`);
  if (!ok) throw new Error(`smoke check failed: ${name}`);
}

try {
  // Wait for the server to answer /api/health (up to ~30s).
  /** @type {{ status?: string } | null} */
  let health = null;
  for (let i = 0; i < 60; i++) {
    if (child.exitCode !== null) break;
    try {
      const res = await fetch(`${base}/api/health`);
      if (res.ok) {
        health = /** @type {{ status?: string }} */ (await res.json());
        break;
      }
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  check('GET /api/health', health?.status === 'ok', JSON.stringify(health));

  const loginPage = await fetch(`${base}/login`);
  const loginHtml = await loginPage.text();
  check('GET /login renders', loginPage.ok && /decknexus/i.test(loginHtml), `status ${loginPage.status}`);

  const badLogin = await fetch(`${base}/api/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: base },
    body: JSON.stringify({ username: adminUser, password: 'wrong-password' }),
  });
  check('standalone login rejects wrong password', badLogin.status === 401, `status ${badLogin.status}`);

  const goodLogin = await fetch(`${base}/api/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin: base },
    body: JSON.stringify({ username: adminUser, password: adminPassword }),
  });
  const setCookie = goodLogin.headers.get('set-cookie') ?? '';
  check('standalone login succeeds', goodLogin.ok, `status ${goodLogin.status}`);
  check('session cookie set (HttpOnly)', /httponly/i.test(setCookie));

  const cookiePair = setCookie.split(';')[0];
  const me = await fetch(`${base}/api/auth/me`, { headers: { cookie: cookiePair } });
  const meBody = me.ok ? await me.json() : null;
  check(
    'GET /api/auth/me with session cookie',
    me.ok && JSON.stringify(meBody).includes(adminUser),
    `status ${me.status}`,
  );

  console.log('smoke: all checks passed');
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  console.error('--- server log ---');
  console.error(serverLog.slice(-4000));
  process.exitCode = 1;
} finally {
  child.kill('SIGTERM');
  setTimeout(() => child.kill('SIGKILL'), 3000).unref();
  rmSync(stateDir, { recursive: true, force: true });
}
