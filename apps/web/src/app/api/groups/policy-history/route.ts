import fs from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { errorResponse, jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { auditFromRequest } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { extractClientIp, mutationLimiter } from '@/lib/security';
import { getSessionUser } from '@/lib/session';
import { requireStepUp } from '@/lib/step-up';

export const dynamic = 'force-dynamic';

/**
 * Policy history/diff/rollback (Plan II §4.8, new Slice B route) over
 * the snapshots syncPolicyToHeadscale already writes to
 * cfg.policySnapshotDir before every push.
 * GET: snapshot list; GET ?name=<file>: line diff vs live policy.
 * POST {name}: rollback = push snapshot text to Headscale (admin +
 * step-up). The next policy sync/reconciler will overwrite it from
 * saved rules — the response says so explicitly.
 */
const NAME_RE = /^policy-[0-9T:.Z-]+\.hujson$/;

async function listSnapshots(dir: string): Promise<Array<{ name: string; createdAt: string; size: number }>> {
  let entries: string[];
  try {
    entries = await fs.readdir(dir);
  } catch {
    return [];
  }
  const out = [];
  for (const name of entries
    .filter((e) => NAME_RE.test(e))
    .sort()
    .reverse()) {
    const stat = await fs.stat(path.join(dir, name)).catch(() => null);
    out.push({ name, createdAt: stat ? stat.mtime.toISOString() : '', size: stat?.size ?? 0 });
  }
  return out;
}

function lineDiff(before: string, after: string): { added: string[]; removed: string[] } {
  const beforeLines = new Set(
    before
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean),
  );
  const afterLines = new Set(
    after
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean),
  );
  return {
    added: [...afterLines].filter((l) => !beforeLines.has(l)).slice(0, 200),
    removed: [...beforeLines].filter((l) => !afterLines.has(l)).slice(0, 200),
  };
}

export async function GET(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  if (!user.isAdmin) return jsonError('Only administrators can view policy history.', 403);
  const name = new URL(req.url).searchParams.get('name');
  try {
    const snapshots = await listSnapshots(cfg.policySnapshotDir);
    if (!name) return jsonOk({ snapshots });
    if (!NAME_RE.test(name)) return jsonError('Invalid snapshot name', 400);
    const snapshotText = await fs.readFile(path.join(cfg.policySnapshotDir, name), 'utf8');
    let live = '';
    let liveError = '';
    try {
      live = await new HeadscaleClient(cfg).getPolicy();
    } catch (err) {
      liveError = err instanceof Error ? err.message : 'live policy unavailable';
    }
    return jsonOk({
      name,
      snapshot: snapshotText.slice(0, 100_000),
      diff: liveError ? null : lineDiff(snapshotText, live),
      ...(liveError ? { liveError } : {}),
    });
  } catch (err) {
    return errorResponse(err, 'Failed to read policy history', { status: 502, req });
  }
}

const RollbackSchema = z
  .object({
    name: z.string().regex(NAME_RE),
    currentPassword: z.string().min(1).max(256).optional(),
    code: z.string().trim().min(6).max(16).optional(),
  })
  .strict();

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  if (!user.isAdmin) return jsonError('Only administrators can roll back policy.', 403);
  const parsed = await parseJsonBody(req, RollbackSchema, { maxBytes: 4096, invalidMessage: 'name is required' });
  if (!parsed.ok) return parsed.response;
  const stepUp = await requireStepUp(req, user, cfg, 'policy.rollback', parsed.data.currentPassword);
  if (stepUp) return stepUp;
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
    const snapshotText = await fs.readFile(path.join(cfg.policySnapshotDir, parsed.data.name), 'utf8');
    await new HeadscaleClient(cfg).setPolicy(snapshotText);
    auditFromRequest(req, ip, { actor: user.username, action: 'policy.rollback', target: parsed.data.name }, cfg);
    return jsonOk({
      ok: true,
      warning:
        'Live policy rolled back. Saved group rules are unchanged, so the next policy sync or reconciler pass will overwrite this rollback — adjust rules to make it stick.',
    });
  } catch (err) {
    auditFromRequest(
      req,
      ip,
      { actor: user.username, action: 'policy.rollback', target: parsed.data.name, outcome: 'failure' },
      cfg,
    );
    return errorResponse(err, 'Policy rollback failed', { status: 502, req, allowSafeValidation: true });
  }
}
