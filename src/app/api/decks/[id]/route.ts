import { NextResponse } from 'next/server';
import { z } from 'zod';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient, sanitizeHeadscaleUsername } from '@/lib/headscale';
import { getSessionUser } from '@/lib/session';

const PatchSchema = z.object({
  action: z.enum(['rename', 'expire', 'quarantine', 'unquarantine', 'block']),
  name: z.string().trim().min(1).max(63).optional(),
});

async function assertNodeAccess(hs: HeadscaleClient, nodeId: string, username: string, isAdmin: boolean) {
  const nodes = await hs.listNodes(isAdmin ? undefined : username);
  const found = nodes.find((n) => n.id === nodeId);
  if (!found) return null;
  if (!isAdmin && found.user.toLowerCase() !== sanitizeHeadscaleUsername(username)) {
    return null;
  }
  return found;
}

export async function PATCH(req: Request, context: { params: Promise<{ id: string }> }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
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
    const node = await assertNodeAccess(hs, id, user.username, user.isAdmin);
    if (!node) {
      return NextResponse.json({ error: 'Device not found or access denied' }, { status: 404 });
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
      if (parsed.data.action === 'quarantine') {
        await hs.setNodeTags(id, [...existingTags, 'tag:quarantined']);
      } else if (parsed.data.action === 'unquarantine') {
        await hs.setNodeTags(
          id,
          existingTags.filter((t) => t !== 'tag:quarantined')
        );
      } else if (parsed.data.action === 'block') {
        await hs.setNodeTags(id, [...existingTags, 'tag:quarantined']);
        await hs.expireNode(id);
      }
    }
    return NextResponse.json({ ok: true });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Device update failed' },
      { status: 502 }
    );
  }
}

export async function DELETE(_req: Request, context: { params: Promise<{ id: string }> }) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const { id } = await context.params;
  try {
    const hs = new HeadscaleClient(cfg);
    const node = await assertNodeAccess(hs, id, user.username, user.isAdmin);
    if (!node) {
      return NextResponse.json({ error: 'Device not found or access denied' }, { status: 404 });
    }
    await hs.deleteNode(id);
    return NextResponse.json({ ok: true });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : 'Device delete failed' },
      { status: 502 }
    );
  }
}
