import { NextResponse } from 'next/server';
import { z } from 'zod';
import { parseJsonBody } from '@/lib/api';
import { auditEvent, mapAuditOutcome } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { notify } from '@/lib/notifications';
import { syncAfterMutation } from '@/lib/policy-response';
import {
  effectiveNodeOwner,
  loadQuarantineMap,
  removeQuarantineRecord,
  upsertQuarantineRecord,
} from '@/lib/quarantine';
import { extractClientIp, sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { requireStepUp } from '@/lib/step-up';

const BulkSchema = z
  .object({
    action: z.enum(['quarantine', 'revoke', 'expire']),
    ids: z.array(z.string().regex(/^\d+$/)).min(1).max(100),
    currentPassword: z.string().min(1).max(256).optional(),
    password: z.string().min(1).max(256).optional(),
    totp: z.string().trim().min(1).max(32).optional(),
  })
  .strict();

/**
 * §7.5 bulk device actions (admin + step-up, Plan II P1-5). Semantics
 * mirror PATCH/DELETE /api/decks/[id]: quarantine applies enforcement
 * (tag) first, then records state, then verify-after-write against live
 * node tags; revoke deletes then verifies absence; expire then verifies
 * expiry. Per-id results are reported; one failure does not stop the
 * batch. A policy sync follows successful quarantines so release-tag
 * ownership stays current, surfaced as policySync in the response.
 */
export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });
  if (!user.isAdmin) {
    return NextResponse.json({ error: 'Only administrators can run bulk device actions.' }, { status: 403 });
  }

  const parsed = await parseJsonBody(req, BulkSchema, {
    maxBytes: 16_384,
    invalidMessage: 'action (quarantine|revoke|expire) and 1..100 numeric ids are required',
  });
  if (!parsed.ok) return parsed.response;
  const { action } = parsed.data;
  const ids = Array.from(new Set(parsed.data.ids));
  const ip = extractClientIp(req, cfg);

  const stepUp = await requireStepUp(
    req,
    user,
    cfg,
    `device.bulk_${action}`,
    parsed.data.currentPassword ?? parsed.data.password,
    parsed.data.totp,
  );
  if (stepUp) return stepUp;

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
          const verify = (await hs.listNodes()).find((n) => n.id === id);
          const expired = verify ? !verify.expiry || Date.parse(verify.expiry) <= Date.now() + 60_000 : false;
          if (!expired) throw new Error('Expire could not be verified on the node');
        } else if (action === 'revoke') {
          await hs.deleteNode(id);
          const verify = (await hs.listNodes()).find((n) => n.id === id);
          if (verify) throw new Error('Delete could not be verified; node still present');
          await removeQuarantineRecord(id, cfg).catch(() => undefined);
        } else {
          const owner = effectiveNodeOwner(node, qMap[id]);
          const existingTags = Array.from(new Set([...node.forcedTags, ...node.validTags]));
          const nonQuarantineTags = existingTags.filter((t) => t !== 'tag:quarantined' && !t.startsWith('tag:user-'));
          // Enforcement first, then record, then verify (mirrors single).
          await hs.setNodeTags(id, [...nonQuarantineTags, 'tag:quarantined']);
          if (owner && owner !== 'tagged-devices') {
            await upsertQuarantineRecord(
              {
                nodeId: id,
                originalOwner: owner,
                previousTags: nonQuarantineTags,
                status: 'quarantined',
                updatedAt: new Date().toISOString(),
              },
              cfg,
            );
          }
          const verifyNode = (await hs.listNodes()).find((n) => n.id === id);
          const verified = verifyNode
            ? [...verifyNode.forcedTags, ...verifyNode.validTags].includes('tag:quarantined')
            : false;
          if (!verified) throw new Error('Quarantine could not be verified on the node');
        }
        results.push({ id, ok: true });
      } catch (err) {
        results.push({
          id,
          ok: false,
          error: sanitizePublicError(err, 'Bulk action failed for device', { allowSafeValidation: true }),
        });
      }
    }

    const succeeded = results.filter((r) => r.ok).length;
    let policySync: string | undefined;
    let policyWarnings: string[] = [];
    if (action === 'quarantine' && succeeded > 0) {
      const sync = await syncAfterMutation(cfg, user.username);
      policySync = sync.policySync;
      policyWarnings = sync.warnings;
      if (sync.errorResponse) policySync = 'failed';
    }
    auditEvent(
      {
        actor: user.username,
        action: `device.bulk_${action}`,
        target: ids.join(','),
        sourceIp: ip,
        detail: { succeeded, failed: ids.length - succeeded, ...(policySync ? { policySync } : {}) },
        ...mapAuditOutcome(succeeded === ids.length ? 'ok' : succeeded === 0 ? 'error' : 'partial'),
      },
      cfg,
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
      {
        ok: succeeded === ids.length,
        action,
        succeeded,
        failed: ids.length - succeeded,
        results,
        ...(policySync ? { policySync, policyDirty: policySync === 'failed', warnings: policyWarnings } : {}),
      },
      { headers: { 'Cache-Control': 'no-store' } },
    );
  } catch (err) {
    return NextResponse.json({ error: sanitizePublicError(err, 'Bulk device action failed') }, { status: 502 });
  }
}
