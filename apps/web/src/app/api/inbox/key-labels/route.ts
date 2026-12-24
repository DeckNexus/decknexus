import { z } from 'zod';
import { jsonError, jsonOk, parseJsonBody } from '@/lib/api';
import { loadConfig } from '@/lib/config';
import { deleteKeyLabel, listKeyLabels, setKeyLabel } from '@/lib/inbox';
import { getSessionUser } from '@/lib/session';

export const dynamic = 'force-dynamic';

/** Pre-auth key labels/purpose (Plan II §4.5): Headscale has no label
 *  field, so DeckNexus stores label+purpose by key id, scoped to owner. */
export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return jsonError('Unauthorized', 401);
  return jsonOk({ labels: await listKeyLabels(user.username, cfg) });
}

const Schema = z
  .object({
    keyId: z
      .string()
      .trim()
      .regex(/^\d{1,20}$/, 'keyId must be a numeric Headscale pre-auth key id'),
    label: z.string().trim().max(120).default(''),
    purpose: z.string().trim().max(300).default(''),
  })
  .strict();

export async function POST(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  const parsed = await parseJsonBody(req, Schema, { maxBytes: 4096, invalidMessage: 'keyId is required' });
  if (!parsed.ok) return parsed.response;
  const record = await setKeyLabel(
    parsed.data.keyId,
    { label: parsed.data.label, purpose: parsed.data.purpose, owner: user.username },
    cfg,
  );
  return jsonOk({ ok: true, label: record });
}

export async function DELETE(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return jsonError('Unauthorized', 401);
  const keyId = new URL(req.url).searchParams.get('keyId') || '';
  if (!/^\d{1,20}$/.test(keyId)) return jsonError('keyId must be a numeric Headscale pre-auth key id', 400);
  const labels = await listKeyLabels(user.username, cfg);
  if (!labels[keyId] && !user.isAdmin) return jsonError('Label not found', 404);
  await deleteKeyLabel(keyId, cfg);
  return jsonOk({ ok: true });
}
