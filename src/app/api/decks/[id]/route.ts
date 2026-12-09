import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient, sanitizeHeadscaleUsername, type HeadscaleNode } from '@/lib/headscale';
import { LdapDirectoryClient } from '@/lib/ldap';
import { loadGroupAccessRules, syncPolicyToHeadscale } from '@/lib/policy';
import {
  effectiveNodeOwner,
  isNodeQuarantined,
  loadQuarantineMap,
  removeQuarantineRecord,
  upsertQuarantineRecord,
  userReleaseTag,
  type QuarantineRecord,
} from '@/lib/quarantine';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

const PatchSchema = z.object({
  action: z.enum(['rename', 'expire', 'quarantine', 'unquarantine', 'block']),
  name: z.string().trim().min(1).max(63).optional(),
});

async function findAccessibleNode(
  hs: HeadscaleClient,
  nodeId: string,
  username: string,
  isAdmin: boolean,
  qMap: Record<string, QuarantineRecord>
): Promise<{ node: HeadscaleNode; record?: QuarantineRecord; owner: string } | null> {
  const nodes = await hs.listNodes();
  const found = nodes.find((n) => n.id === nodeId);
  if (!found) return null;
  const record = qMap[nodeId];
  const owner = effectiveNodeOwner(found, record);
  if (!isAdmin && owner !== sanitizeHeadscaleUsername(username)) {
    return null;
  }
  return { node: found, record, owner };
}

export async function PATCH(req: Request, context: { params: Promise<{ id: string }> }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const { id } = await context.params;
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }
  const parsed = PatchSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: 'Invalid device update request' }, { status: 400 });
  }

  if (
    ['quarantine', 'unquarantine', 'block'].includes(parsed.data.action) &&
    !user.isAdmin
  ) {
    return NextResponse.json(
      { error: 'Only administrators can quarantine, release, or block devices.' },
      { status: 403 }
    );
  }

  try {
    const hs = new HeadscaleClient(cfg);
    const qMap = await loadQuarantineMap(cfg).catch(() => ({} as Record<string, QuarantineRecord>));
    const access = await findAccessibleNode(hs, id, user.username, user.isAdmin, qMap);
    if (!access) {
      return NextResponse.json({ error: 'Device not found or access denied' }, { status: 404 });
    }
    const { node, record, owner } = access;

    if (!user.isAdmin && isNodeQuarantined(node, record)) {
      return NextResponse.json(
        { error: 'Quarantined devices are locked until released by an administrator.' },
        { status: 403 }
      );
    }

    if (parsed.data.action === 'rename') {
      if (!parsed.data.name) {
        return NextResponse.json({ error: 'New device name is required' }, { status: 400 });
      }
      await hs.renameNode(id, parsed.data.name);
    } else if (parsed.data.action === 'expire') {
      await hs.expireNode(id);
    } else {
      const existingTags = Array.from(new Set([...node.forcedTags, ...node.validTags]));
      const nonQuarantineTags = existingTags.filter(
        (t) => t !== 'tag:quarantined' && !t.startsWith('tag:user-')
      );

      if (parsed.data.action === 'quarantine' || parsed.data.action === 'block') {
        if (owner && owner !== 'tagged-devices') {
          await upsertQuarantineRecord(
            {
              nodeId: id,
              originalOwner: owner,
              previousTags: nonQuarantineTags,
              status: parsed.data.action === 'block' ? 'blocked' : 'quarantined',
              updatedAt: new Date().toISOString(),
            },
            cfg
          );
        }
        await hs.setNodeTags(id, [...nonQuarantineTags, 'tag:quarantined']);
        if (parsed.data.action === 'block') {
          await hs.expireNode(id);
        }
      } else if (parsed.data.action === 'unquarantine') {
        const previousTags = (record?.previousTags || nonQuarantineTags).filter(
          (t) => t !== 'tag:quarantined' && !t.startsWith('tag:user-')
        );
        if (previousTags.length > 0) {
          await hs.setNodeTags(id, previousTags);
          await removeQuarantineRecord(id, cfg);
        } else {
          if (!owner || owner === 'tagged-devices') {
            return NextResponse.json(
              {
                error:
                  'Original device owner unknown; re-authenticate the device using tailscale up --force-reauth.',
              },
              { status: 409 }
            );
          }
          await upsertQuarantineRecord(
            {
              nodeId: id,
              originalOwner: owner,
              previousTags: [],
              status: 'released',
              updatedAt: new Date().toISOString(),
            },
            cfg
          );
          const rules = await loadGroupAccessRules(cfg).catch(() => []);
          const groups =
            cfg.authMode === 'ldap'
              ? await new LdapDirectoryClient(cfg).listGroups()
              : [];
          await syncPolicyToHeadscale(groups, rules, cfg);
          await hs.setNodeTags(id, [userReleaseTag(owner)]);
        }
      }
    }
    return NextResponse.json({ ok: true });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Device update failed') },
      { status: 502 }
    );
  }
}

export async function DELETE(_req: Request, context: { params: Promise<{ id: string }> }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const { id } = await context.params;
  try {
    const hs = new HeadscaleClient(cfg);
    const qMap = await loadQuarantineMap(cfg).catch(() => ({} as Record<string, QuarantineRecord>));
    const access = await findAccessibleNode(hs, id, user.username, user.isAdmin, qMap);
    if (!access) {
      return NextResponse.json({ error: 'Device not found or access denied' }, { status: 404 });
    }
    if (!user.isAdmin && isNodeQuarantined(access.node, access.record)) {
      return NextResponse.json(
        { error: 'Quarantined devices cannot be deleted by non-administrators.' },
        { status: 403 }
      );
    }
    await hs.deleteNode(id);
    await removeQuarantineRecord(id, cfg).catch(() => undefined);
    return NextResponse.json({ ok: true });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Device delete failed') },
      { status: 502 }
    );
  }
}
