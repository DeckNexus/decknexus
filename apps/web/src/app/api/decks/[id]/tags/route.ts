import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { extractClientIp, mutationLimiter } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

export const dynamic = 'force-dynamic';

const Schema = z.object({ tags: z.array(z.string().regex(/^tag:[a-z0-9-]+$/)).max(16) }).strict();

/** Device tag edit (Plan II §4.5, new Slice B route): admin-only,
 *  quarantine tag is managed by the quarantine flow, not here. */
export async function POST(req: Request, context: { params: Promise<{ id: string }> }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!user.isAdmin) return jsonError('Only administrators can edit device tags.', 403);
  const { id } = await context.params;
  if (!/^\d+$/.test(id)) return jsonError('Invalid device ID', 400);
  const parsed = await parseJsonBody(req, Schema, { maxBytes: 4096, invalidMessage: 'tags are required' });
  if (!parsed.ok) return parsed.response;
  if (parsed.data.tags.includes('tag:quarantined')) {
    return jsonError('tag:quarantined is managed by the quarantine flow.', 400);
  }
  const mut = mutationLimiter.reserve(`mut:${user.username.toLowerCase()}`);
  if (!mut.allowed) {
    return jsonError(
      'Too many requests. Please wait before trying again.',
      429,
      {},
      { 'Retry-After': String(mut.retryAfterSeconds) },
    );
  }
  const ip = extractClientIp(req, cfg.trustedProxies);
  try {
    const hs = new HeadscaleClient(cfg);
    const node = (await hs.listNodes()).find((n) => n.id === id);
    if (!node) return jsonError('Device not found', 404);
    const keepQuarantine = [...node.forcedTags, ...node.validTags].includes('tag:quarantined');
    const next = [...parsed.data.tags, ...(keepQuarantine ? ['tag:quarantined'] : [])];
    await hs.setNodeTags(id, next);
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'device.tags_update', target: id, detail: { tags: next } },
      cfg,
    );
    return jsonOk({ ok: true, tags: next });
  } catch (err) {
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'device.tags_update', target: id, outcome: 'failure' },
      cfg,
    );
    return errorResponse(err, 'Failed to update device tags', { status: 502, req, allowSafeValidation: true });
  }
}
