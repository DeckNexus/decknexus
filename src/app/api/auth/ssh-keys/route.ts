import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { LdapDirectoryClient, sshKeyFingerprint } from '@/lib/ldap';
import { credentialMutationLimiter, extractClientIp } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

const SshKeysUpdateSchema = z
  .object({
    currentPassword: z.string().min(1).max(256),
    keys: z.array(z.string().max(4096)).max(20),
  })
  .strict();

export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  if (user.authMode !== 'ldap') return jsonError('SSH key management requires LDAP authentication mode.', 400);
  try {
    const keys = await new LdapDirectoryClient(cfg).getUserSshKeys(user.username);
    return jsonOk({
      keys,
      fingerprints: keys.map((k) => {
        try {
          return sshKeyFingerprint(k);
        } catch {
          return '';
        }
      }),
    });
  } catch (err) {
    return errorResponse(err, 'Failed to load SSH keys', { status: 502 });
  }
}

export async function PUT(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!cfg.allowSshKeyManagement) {
    return jsonError('Self-service SSH key management is disabled by administrator policy.', 403);
  }
  if (user.authMode !== 'ldap') return jsonError('SSH key management requires LDAP authentication mode.', 400);
  const parsed = await parseJsonBody(req, SshKeysUpdateSchema, {
    maxBytes: 65_536,
    invalidMessage: 'Current password and { keys: string[] } (max 20) are required.',
  });
  if (!parsed.ok) return parsed.response;

  const ip = extractClientIp(req, cfg.trustedProxies);
  const limitKey = `ssh:${ip}:${user.username.toLowerCase()}`;
  const res = credentialMutationLimiter.reserve(limitKey);
  if (!res.allowed) {
    return jsonError(
      'Too many SSH key update attempts. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(res.retryAfterSeconds) },
    );
  }

  try {
    const saved = await new LdapDirectoryClient(cfg).setUserSshKeys(
      user.username,
      parsed.data.keys,
      parsed.data.currentPassword,
    );
    credentialMutationLimiter.reset(limitKey);
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'auth.ssh_keys_update', detail: { count: saved.length } },
      cfg,
    );
    return jsonOk({ ok: true, keys: saved, fingerprints: saved.map((k) => sshKeyFingerprint(k)) });
  } catch (err) {
    auditFromRequest(req, ip, { actor: user.username, action: 'auth.ssh_keys_update', outcome: 'failure' }, cfg);
    const rawMsg = err instanceof Error ? err.message : '';
    if (rawMsg.includes('verification failed')) return jsonError('Current password verification failed', 401);
    const isValidation = /SSH|key|Invalid|Maximum|empty|exceeds|User entry not found|algorithm|RSA|curve/i.test(rawMsg);
    return errorResponse(err, 'Failed to update SSH keys', {
      status: isValidation ? 400 : 502,
      req,
      allowSafeValidation: isValidation,
    });
  }
}
