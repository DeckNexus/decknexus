#!/usr/bin/env node
/**
 * scenario.mjs — API scenario for the integration harness.
 *
 * Assumes run.sh has booted Headscale + slapd (seeded) and the portal,
 * and exported:
 *   DECKNEXUS_INTEGRATION_BASE        portal base URL
 *   DECKNEXUS_INTEGRATION_HEADSCALE   Headscale API base URL
 *   DECKNEXUS_INTEGRATION_API_KEY     Headscale API key
 *
 * Flow: health/readiness -> LDAP login (wrong + right) -> /api/auth/me
 * -> groups from LDAP -> create group -> policy pushed to Headscale
 * (asserted via the Headscale API) -> pre-auth key mint -> register a
 * node directly with Headscale -> quarantine it through the portal
 * (step-up) -> route-approval guard (unadvertised prefix must be
 * rejected; a real tailscale client is required to advertise a route,
 * so positive approval is out of scope for this smoke harness).
 */
import { randomBytes } from 'node:crypto';

const base = process.env.DECKNEXUS_INTEGRATION_BASE || 'http://127.0.0.1:3100';
const headscale = process.env.DECKNEXUS_INTEGRATION_HEADSCALE || 'http://127.0.0.1:8080';
const apiKey = process.env.DECKNEXUS_INTEGRATION_API_KEY || '';
const alicePassword = 'alice-integration-password';

let failures = 0;
/** @param {string} name @param {boolean} ok @param {string} [detail] */
function check(name, ok, detail = '') {
  console.log(`${ok ? 'ok' : 'FAIL'} - ${name}${detail ? ` (${detail})` : ''}`);
  if (!ok) failures += 1;
}

/** @param {string} path @param {RequestInit} [init] @param {string} [cookie] */
async function portal(path, init = {}, cookie = '') {
  const headers = /** @type {Record<string, string>} */ ({
    'content-type': 'application/json',
    origin: base,
    ...(init.headers || {}),
  });
  if (cookie) headers.cookie = cookie;
  return fetch(`${base}${path}`, { ...init, headers });
}

/** @param {string} path @param {RequestInit} [init] */
async function hs(path, init = {}) {
  return fetch(`${headscale}${path}`, {
    ...init,
    headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json', ...(init.headers || {}) },
  });
}

// Health + readiness (both real dependencies must report ok).
const health = await portal('/api/health');
check('GET /api/health', health.ok, `status ${health.status}`);
const readiness = await portal('/api/health/readiness');
const readinessBody = /** @type {any} */ (await readiness.json().catch(() => ({})));
check(
  'GET /api/health/readiness ready (headscale + ldap ok)',
  readiness.ok && readinessBody.status === 'ready',
  `status ${readiness.status} body ${JSON.stringify(readinessBody).slice(0, 300)}`,
);

// LDAP login: wrong password rejected, right password accepted.
const badLogin = await portal('/api/auth/login', {
  method: 'POST',
  body: JSON.stringify({ username: 'alice', password: 'wrong-password' }),
});
check('LDAP login rejects wrong password', badLogin.status === 401, `status ${badLogin.status}`);

const login = await portal('/api/auth/login', {
  method: 'POST',
  body: JSON.stringify({ username: 'alice', password: alicePassword }),
});
const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
check('LDAP login succeeds for alice', login.ok && cookie.length > 0, `status ${login.status}`);

const me = await portal('/api/auth/me', {}, cookie);
const meBody = /** @type {any} */ (await me.json().catch(() => ({})));
check(
  'GET /api/auth/me: alice is admin via decknexus-admins',
  me.ok && meBody.user?.username === 'alice' && meBody.user?.isAdmin === true,
  JSON.stringify(meBody.user || {}).slice(0, 200),
);

// Groups come from the seeded directory.
const groups = await portal('/api/groups', {}, cookie);
const groupsBody = /** @type {any} */ (await groups.json().catch(() => ({})));
const groupNames = (groupsBody.groups || []).map((/** @type {any} */ g) => g.cn);
check(
  'GET /api/groups lists seeded LDAP groups',
  groups.ok && groupNames.includes('decknexus-admins') && groupNames.includes('decknexus-users'),
  groupNames.join(','),
);

// Create a group; policy sync must push it to Headscale.
const create = await portal(
  '/api/groups',
  { method: 'POST', body: JSON.stringify({ cn: 'integration-lab', description: 'harness group' }) },
  cookie,
);
const createBody = /** @type {any} */ (await create.json().catch(() => ({})));
check(
  'POST /api/groups creates group with policySync ok',
  create.status === 201 && createBody.policySync === 'ok',
  `status ${create.status} body ${JSON.stringify(createBody).slice(0, 300)}`,
);

const policyRes = await hs('/api/v1/policy');
const policyBody = /** @type {any} */ (await policyRes.json().catch(() => ({})));
check(
  'Headscale policy contains the synced groups',
  policyRes.ok && typeof policyBody.policy === 'string' && policyBody.policy.includes('decknexus-admins'),
  `status ${policyRes.status}`,
);

// Pre-auth key mint through the portal (ensures the Headscale user).
const preauth = await portal(
  '/api/decks/preauth',
  { method: 'POST', body: JSON.stringify({ currentPassword: alicePassword }) },
  cookie,
);
check('POST /api/decks/preauth mints a key', preauth.ok, `status ${preauth.status}`);

// Register a node directly with Headscale so quarantine has a target.
// The register endpoint takes the machine key a tailscale client would
// present; a random hex key stands in for it at smoke level.
await hs('/api/v1/user', { method: 'POST', body: JSON.stringify({ name: 'alice' }) }).catch(() => null);
const machineKey = randomBytes(32).toString('hex');
const register = await hs(`/api/v1/node/register?user=alice&key=${machineKey}`, { method: 'POST' });
const registerBody = /** @type {any} */ (await register.json().catch(() => ({})));
const nodeId = registerBody.node?.id ? String(registerBody.node.id) : '';
check('Headscale node registered for alice', register.ok && nodeId.length > 0, `status ${register.status}`);

if (nodeId) {
  // Quarantine through the portal (admin + step-up password).
  const quarantine = await portal(
    `/api/decks/${nodeId}`,
    { method: 'PATCH', body: JSON.stringify({ action: 'quarantine', currentPassword: alicePassword }) },
    cookie,
  );
  check('PATCH /api/decks/:id quarantine', quarantine.ok, `status ${quarantine.status}`);

  const nodesRes = await hs('/api/v1/node');
  const nodesBody = /** @type {any} */ (await nodesRes.json().catch(() => ({})));
  const node = (nodesBody.nodes || []).find((/** @type {any} */ n) => String(n.id) === nodeId);
  const tags = [...(node?.forcedTags || []), ...(node?.validTags || [])];
  check('node carries tag:quarantined in Headscale', tags.includes('tag:quarantined'), tags.join(','));

  // Route approval guard: approving a prefix the node never advertised
  // must fail loudly, not silently record an approval.
  const approve = await portal(
    '/api/routes',
    {
      method: 'POST',
      body: JSON.stringify({ nodeId, prefix: '10.99.0.0/24', action: 'approve' }),
    },
    cookie,
  );
  check('POST /api/routes rejects unadvertised prefix', !approve.ok, `status ${approve.status}`);

  const routes = await portal('/api/routes', {}, cookie);
  check('GET /api/routes responds', routes.ok, `status ${routes.status}`);
}

if (failures > 0) {
  console.error(`integration scenario: ${failures} check(s) failed`);
  process.exit(1);
}
console.log('integration scenario: all checks passed');
