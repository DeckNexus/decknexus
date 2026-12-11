import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { notify } from '@/lib/notifications';
import {
  effectiveNodeOwner,
  loadQuarantineMap,
  removeQuarantineRecord,
  upsertQuarantineRecord,
} from '@/lib/quarantine';
import { extractClientIp, sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { auditEvent, mapAuditOutcome } from '@/lib/audit';

const BulkSchema = z.object({
  action: z.enum(['quarantine', 'revoke', 'expire']),
  ids: z.array(z.string().regex(/^\d+$/)).min(1).max(100),
});

/**
 * §7.5 bulk device actions (admin). Semantics mirror PATCH/DELETE
 * /api/decks/[id]: quarantine records original owner + tags
 * tag:quarantined; revoke deletes the node; expire forces re-auth.
 * Per-id results are reported; one failure does not stop the batch.
 */
export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (!user.isAdmin) {
    return NextResponse.json({ error: 'Only administrators can run bulk device actions.' }, { status: 403 });
  }

  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 });
  }
  const parsed = BulkSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: 'action (quarantine|revoke|expire) and 1..100 numeric ids are required' },
      { status: 400 }
    );
  }
  const { action } = parsed.data;
  const ids = Array.from(new Set(parsed.data.ids));
  const ip = extractClientIp(req);

  try {
    const hs = new HeadscaleClient(cfg);
    const [nodes, qMap] = await Promise.all([hs.listNodes(), loadQuarantineMap(cfg)]);
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const results: Array<{ id: string; ok: boolean; error?: string }> = [];

    for (const id of ids) {
      const node = byId.get(id);
      if (!node) {
        results.push({ id, ok: false, error: 'Device not found' });
        continue;
      }
      try {
        if (action === 'expire') {
          await hs.expireNode(id);
        } else if (action === 'revoke') {
          await hs.deleteNode(id);
          await removeQuarantineRecord(id, cfg).catch(() => undefined);
        } else {
          const owner = effectiveNodeOwner(node, qMap[id]);
          const existingTags = Array.from(new Set([...node.forcedTags, ...node.validTags]));
          const nonQuarantineTags = existingTags.filter(
            (t) => t !== 'tag:quarantined' && !t.startsWith('tag:user-')
          );
          if (owner && owner !== 'tagged-devices') {
            await upsertQuarantineRecord(
              {
                nodeId: id,
                originalOwner: owner,
                previousTags: nonQuarantineTags,
                status: 'quarantined',
                updatedAt: new Date().toISOString(),
              },
              cfg
            );
          }
          await hs.setNodeTags(id, [...nonQuarantineTags, 'tag:quarantined']);
        }
        results.push({ id, ok: true });
      } catch (err) {
        results.push({
          id,
          ok: false,
          error: sanitizePublicError(err, 'Bulk action failed for device'),
        });
      }
    }

    const succeeded = results.filter((r) => r.ok).length;
    auditEvent(
      {
        actor: user.username,
        action: `device.bulk_${action}`,
        target: ids.join(','),
        sourceIp: ip,
        ...mapAuditOutcome(succeeded === ids.length ? 'ok' : succeeded === 0 ? 'error' : 'partial'),
      },
      cfg
    );
    void notify('device.bulk_action', {
      actor: user.username,
      action,
      ids,
      succeeded,
      failed: ids.length - succeeded,
    });
    if (action === 'quarantine' && succeeded > 0) {
      void notify('device.quarantined', {
        actor: user.username,
        ids: results.filter((r) => r.ok).map((r) => r.id),
        bulk: true,
      });
    }
    return NextResponse.json(
      { ok: succeeded === ids.length, action, succeeded, failed: ids.length - succeeded, results },
      { headers: { 'Cache-Control': 'no-store' } }
    );
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Bulk device action failed') },
      { status: 502 }
    );
  }
}
