import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadConfig } from '../config';
import {
  createAccessRequest,
  decideAccessRequest,
  deleteKeyLabel,
  getNotificationPrefs,
  listAccessRequests,
  listKeyLabels,
  listNotifications,
  markNotificationsRead,
  pushNotification,
  setKeyLabel,
  setNotificationPrefs,
} from '../inbox';

async function testCfg() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'decknexus-inbox-'));
  return loadConfig({ DECKNEXUS_STATE_DIR: dir });
}

describe('inbox access requests (Plan II §4.3)', () => {
  it('stores requests, dedupes pending, and records decisions', async () => {
    const cfg = await testCfg();
    const first = await createAccessRequest({ username: 'alice', prefix: '10.0.0.0/24', reason: 'lab' }, cfg);
    expect(first.duplicate).toBe(false);
    const again = await createAccessRequest({ username: 'alice', prefix: '10.0.0.0/24' }, cfg);
    expect(again.duplicate).toBe(true);
    expect(again.request.id).toBe(first.request.id);

    const decided = await decideAccessRequest(
      first.request.id,
      { status: 'approved', decidedBy: 'admin', grantedGroup: 'ops' },
      cfg,
    );
    expect(decided?.status).toBe('approved');
    expect(decided?.grantedGroup).toBe('ops');
    // Second decision is a no-op.
    expect(await decideAccessRequest(first.request.id, { status: 'denied', decidedBy: 'admin' }, cfg)).toBeNull();
    expect(await listAccessRequests(cfg, { status: 'pending' })).toHaveLength(0);
  });

  it('notifications honor prefs and mark-read', async () => {
    const cfg = await testCfg();
    expect(await pushNotification({ username: 'bob', kind: 'access.approved', title: 'ok' }, cfg)).toBe(true);
    const prefs = await getNotificationPrefs('bob', cfg);
    await setNotificationPrefs('bob', { ...prefs, accessDecisions: false }, cfg);
    expect(await pushNotification({ username: 'bob', kind: 'access.denied', title: 'no' }, cfg)).toBe(false);
    const list = await listNotifications('bob', cfg);
    expect(list).toHaveLength(1);
    expect(await markNotificationsRead('bob', 'all', cfg)).toBe(1);
    expect((await listNotifications('bob', cfg))[0].readAt).toBeTruthy();
  });

  it('key labels are owner-scoped', async () => {
    const cfg = await testCfg();
    await setKeyLabel('42', { label: 'ci runner', purpose: 'deploys', owner: 'alice' }, cfg);
    expect((await listKeyLabels('alice', cfg))['42'].label).toBe('ci runner');
    expect(await listKeyLabels('bob', cfg)).toEqual({});
  });

  it('key labels reject prototype-polluting / non-numeric key ids (CodeQL remote-property-injection)', async () => {
    const cfg = await testCfg();
    for (const bad of ['__proto__', 'constructor', 'prototype', '42x', '', '-1']) {
      await expect(setKeyLabel(bad, { label: 'x', purpose: '', owner: 'alice' }, cfg)).rejects.toThrow(
        /Invalid pre-auth key id/,
      );
      await expect(deleteKeyLabel(bad, cfg)).resolves.toBeUndefined();
    }
    expect(({} as Record<string, unknown>).label).toBeUndefined();
    expect(await listKeyLabels('alice', cfg)).toEqual({});
    await setKeyLabel('7', { label: 'ok', purpose: '', owner: 'alice' }, cfg);
    await deleteKeyLabel('7', cfg);
    expect(await listKeyLabels('alice', cfg)).toEqual({});
  });
});
