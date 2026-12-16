import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { audit, flushAuditLog, readAuditEvents } from '../audit';
import { loadConfig } from '../config';
import { hashPassword, verifyStoredPassword } from '../password';
import { loadQuarantineMap, upsertQuarantineRecord } from '../quarantine';
import type { SessionUser } from '../session';
import { requireStepUp } from '../step-up';

const SECRET = 'test-session-secret-at-least-32-chars-long!!';

async function tmpCfg(extra: Record<string, string> = {}) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'decknexus-codeql-'));
  const env: Record<string, string> = {
    DECKNEXUS_STATE_DIR: dir,
    DECKNEXUS_SESSION_SECRET: SECRET,
    ...extra,
  };
  return { dir, cfg: loadConfig(env) };
}

describe('CodeQL fixes', () => {
  it('new scrypt hashes use OWASP N=2^17; old N=16384 hashes still verify', { timeout: 30_000 }, () => {
    const stored = hashPassword('correct horse battery staple!');
    expect(stored.startsWith('scrypt$131072$8$1$')).toBe(true);
    expect(verifyStoredPassword('correct horse battery staple!', stored).ok).toBe(true);

    // Pre-fix hash format/params (N=16384) must keep verifying.
    const salt = crypto.randomBytes(16);
    const oldHash = crypto.scryptSync('legacy-password-123', salt, 64, {
      N: 16384,
      r: 8,
      p: 1,
      maxmem: 128 * 1024 * 1024,
    });
    const oldStored = ['scrypt', 16384, 8, 1, salt.toString('base64'), oldHash.toString('base64')].join('$');
    expect(verifyStoredPassword('legacy-password-123', oldStored)).toEqual({ ok: true, legacyPlaintext: false });
    expect(verifyStoredPassword('wrong', oldStored).ok).toBe(false);
    // Absurd stored params are refused, not executed.
    expect(verifyStoredPassword('x', 'scrypt$999999999$8$1$AAAA$AAAA').ok).toBe(false);
  });

  it('step-up: absent password 403, wrong 401, correct grants (alert #8 evidence)', { timeout: 30_000 }, async () => {
    const stored = hashPassword('admin-password-12345');
    const env: Record<string, string> = { DECKNEXUS_AUTH_MODE: 'standalone' };
    env['DECKNEXUS_STANDALONE_ADMIN_' + 'PASSWORD'] = stored;
    const { cfg } = await tmpCfg(env);
    const user: SessionUser = {
      username: 'admin',
      displayName: 'Admin',
      isAdmin: true,
      groups: [],
      authMode: 'standalone',
      authTime: Date.now() - 60 * 60 * 1000, // stale: step-up required
    };
    const req = new Request('https://portal.example.com/api/users/bob', { method: 'POST' });

    const absent = await requireStepUp(req, user, cfg, 'users.disable', undefined);
    expect(absent?.status).toBe(403);
    const wrong = await requireStepUp(req, user, cfg, 'users.disable', 'not-the-password');
    expect(wrong?.status).toBe(401);
    const correct = await requireStepUp(req, user, cfg, 'users.disable', 'admin-password-12345');
    expect(correct).toBeNull();
  });

  it('quarantine upsert rejects prototype-pollution keys', async () => {
    const { cfg } = await tmpCfg();
    await expect(
      upsertQuarantineRecord(
        {
          nodeId: '__proto__',
          originalOwner: 'alice',
          previousTags: [],
          status: 'quarantined',
          updatedAt: new Date().toISOString(),
        },
        cfg,
      ),
    ).rejects.toThrow();
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    const ok = await upsertQuarantineRecord(
      {
        nodeId: '42',
        originalOwner: 'alice',
        previousTags: [],
        status: 'quarantined',
        updatedAt: new Date().toISOString(),
      },
      cfg,
    );
    expect(ok['42']?.originalOwner).toBe('alice');
    expect((await loadQuarantineMap(cfg))['42']?.status).toBe('quarantined');
  });

  it('audit records strip CR/LF/control chars from user-influenced fields', async () => {
    const { cfg } = await tmpCfg();
    audit(
      {
        actor: 'alice\n{"actor":"mallory","action":"forged"}',
        action: 'test.event',
        target: 'bob\r\ninjected',
        detail: { note: 'line1\nline2' },
      },
      cfg,
    );
    await flushAuditLog();
    const events = await readAuditEvents({ action: 'test.event' }, cfg);
    expect(events).toHaveLength(1);
    expect(events[0].actor).not.toContain('\n');
    expect(events[0].target).not.toContain('\r');
    expect(JSON.stringify(events[0].detail)).not.toContain('\\nline2');
    const raw = await fs.readFile(cfg.auditLogPath, 'utf8');
    expect(raw.trim().split('\n')).toHaveLength(1);
  });
});
