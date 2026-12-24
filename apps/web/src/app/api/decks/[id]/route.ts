import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient, type HeadscaleNode, sanitizeHeadscaleUsername } from '@/lib/headscale';
import { LdapDirectoryClient } from '@/lib/ldap';
import { notify } from '@/lib/notifications';
import { loadGroupAccessRules, PolicySyncError, syncPolicyToHeadscale } from '@/lib/policy';
import {
  effectiveNodeOwner,
  isNodeQuarantined,
  loadQuarantineMap,
  type QuarantineRecord,
  removeQuarantineRecord,
  upsertQuarantineRecord,
  userReleaseTag,
} from '@/lib/quarantine';
import { extractClientIp } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { requireStepUp } from '@/lib/step-up';

const PatchSchema = z
  .object({
    action: z.enum(['rename', 'expire', 'quarantine', 'unquarantine', 'block']),
    name: z.string().trim().min(1).max(63).optional(),
    currentPassword: z.string().min(1).max(256).optional(),
    password: z.string().min(1).max(256).optional(),
    totp: z.string().trim().min(1).max(32).optional(),
  })
  .strict();

const DeleteSchema = z
  .object({
    currentPassword: z.string().min(1).max(256).optional(),
    password: z.string().min(1).max(256).optional(),
    totp: z.string().trim().min(1).max(32).optional(),
  })
  .strict();

async function findAccessibleNode(
  hs: HeadscaleClient,
  nodeId: string,
  username: string,
  isAdmin: boolean,
  qMap: Record<string, QuarantineRecord>,
): Promise<{ node: HeadscaleNode; record?: QuarantineRecord; owner: string } | null> {
  const nodes = await hs.listNodes();
  const found = nodes.find((n) => n.id === nodeId);
  if (!found) return null;
  const record = qMap[nodeId];
  const owner = effectiveNodeOwner(found, record);
  if (!isAdmin && owner !== sanitizeHeadscaleUsername(username)) return null;
  return { node: found, record, owner };
}

export async function PATCH(req: Request, context: { params: Promise<{ id: string }> }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  const { id } = await context.params;
  const parsed = await parseJsonBody(req, PatchSchema, {
    maxBytes: 4096,
    invalidMessage: 'Invalid device update request',
  });
  if (!parsed.ok) return parsed.response;
  const ip = extractClientIp(req, cfg);
  const action = parsed.data.action;

  if (['quarantine', 'unquarantine', 'block'].includes(action) && !user.isAdmin) {
    return jsonError('Only administrators can quarantine, release, or block devices.', 403);
  }
  if (action === 'block' || action === 'quarantine') {
    const stepUp = await requireStepUp(
      req,
      user,
      cfg,
      `device.${action}`,
      parsed.data.currentPassword ?? parsed.data.password,
      parsed.data.totp,
    );
    if (stepUp) return stepUp;
  }

  try {
    const hs = new HeadscaleClient(cfg);
    const qMap = await loadQuarantineMap(cfg); // fail-closed
    const access = await findAccessibleNode(hs, id, user.username, user.isAdmin, qMap);
    if (!access) return jsonError('Device not found or access denied', 404);
    const { node, record, owner } = access;

    if (!user.isAdmin && isNodeQuarantined(node, record)) {
      return jsonError('Quarantined devices are locked until released by an administrator.', 403);
    }

    if (action === 'rename') {
      if (!parsed.data.name) return jsonError('New device name is required', 400);
      await hs.renameNode(id, parsed.data.name);
    } else if (action === 'expire') {
      await hs.expireNode(id);
    } else {
      const existingTags = Array.from(new Set([...node.forcedTags, ...node.validTags]));
      const nonQuarantineTags = existingTags.filter((t) => t !== 'tag:quarantined' && !t.startsWith('tag:user-'));

      if (action === 'quarantine' || action === 'block') {
        // Apply enforcement first, then record; verify-after-write.
        await hs.setNodeTags(id, [...nonQuarantineTags, 'tag:quarantined']);
        if (action === 'block') await hs.expireNode(id);
        if (owner && owner !== 'tagged-devices') {
          await upsertQuarantineRecord(
            {
              nodeId: id,
              originalOwner: owner,
              previousTags: nonQuarantineTags,
              status: action === 'block' ? 'blocked' : 'quarantined',
              updatedAt: new Date().toISOString(),
            },
            cfg,
          );
        }
        const verifyNodes = await hs.listNodes();
        const verifyNode = verifyNodes.find((n) => n.id === id);
        const verified = verifyNode
          ? [...verifyNode.forcedTags, ...verifyNode.validTags].includes('tag:quarantined')
          : false;
        if (!verified) {
          auditFromRequest(
            req,
            ip,
            {
              actor: user.username,
              action: `device.${action}`,
              target: id,
              outcome: 'failure',
              detail: { reason: 'verify_after_write_failed' },
            },
            cfg,
          );
          return jsonError('Quarantine could not be verified on the node; check Headscale state.', 502, {
            code: 'quarantine_unverified',
          });
        }
      } else if (action === 'unquarantine') {
        const previousTags = (record?.previousTags || nonQuarantineTags).filter(
          (t) => t !== 'tag:quarantined' && !t.startsWith('tag:user-'),
        );
        if (previousTags.length > 0) {
          await hs.setNodeTags(id, previousTags);
          await removeQuarantineRecord(id, cfg);
        } else {
          if (!owner || owner === 'tagged-devices') {
            return jsonError(
              'Original device owner unknown; re-authenticate the device using tailscale up --force-reauth.',
              409,
            );
          }
          const rules = await loadGroupAccessRules(cfg); // fail-closed, before any push
          const groups = cfg.authMode === 'ldap' ? await new LdapDirectoryClient(cfg).listGroups() : [];
          await upsertQuarantineRecord(
            {
              nodeId: id,
              originalOwner: owner,
              previousTags: [],
              status: 'released',
              updatedAt: new Date().toISOString(),
            },
            cfg,
          );
          try {
            await syncPolicyToHeadscale(groups, rules, cfg, { actor: user.username });
          } catch (err) {
            if (err instanceof PolicySyncError) {
              return jsonError(
                'Device released locally but Headscale policy sync failed; access may not be restored until sync succeeds.',
                502,
                { code: 'policy_sync_failed', policyDirty: true },
              );
            }
            throw err;
          }
          await hs.setNodeTags(id, [userReleaseTag(owner)]);
        }
      }
    }
    auditFromRequest(req, ip, { actor: user.username, action: `device.${action}`, target: id, detail: { owner } }, cfg);
    if (action === 'quarantine' || action === 'block') {
      void notify(action === 'block' ? 'device.blocked' : 'device.quarantined', {
        username: owner,
        nodeId: id,
        nodeName: node.givenName || node.name,
        actor: user.username,
      });
    }
    return jsonOk({ ok: true });
  } catch (err) {
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: `device.${action}`, target: id, outcome: 'failure' },
      cfg,
    );
    return errorResponse(err, 'Device update failed', { status: 502, req });
  }
}

export async function DELETE(req: Request, context: { params: Promise<{ id: string }> }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  const { id } = await context.params;
  const parsed = await parseJsonBody(req, DeleteSchema, { maxBytes: 4096, allowEmpty: true });
  if (!parsed.ok) return parsed.response;
  const ip = extractClientIp(req, cfg);

  if (user.isAdmin) {
    const stepUp = await requireStepUp(
      req,
      user,
      cfg,
      'device.delete',
      parsed.data.currentPassword ?? parsed.data.password,
      parsed.data.totp,
    );
    if (stepUp) return stepUp;
  }

  try {
    const hs = new HeadscaleClient(cfg);
    const qMap = await loadQuarantineMap(cfg);
    const access = await findAccessibleNode(hs, id, user.username, user.isAdmin, qMap);
    if (!access) return jsonError('Device not found or access denied', 404);
    if (!user.isAdmin && isNodeQuarantined(access.node, access.record)) {
      return jsonError('Quarantined devices cannot be deleted by non-administrators.', 403);
    }
    await hs.deleteNode(id);
    await removeQuarantineRecord(id, cfg);
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'device.delete', target: id, detail: { owner: access.owner } },
      cfg,
    );
    return jsonOk({ ok: true });
  } catch (err) {
    auditFromRequest(req, ip, { actor: user.username, action: 'device.delete', target: id, outcome: 'failure' }, cfg);
    return errorResponse(err, 'Device delete failed', { status: 502, req });
  }
}
