import { NextResponse } from 'next/server';
import { auditEvent, mapAuditOutcome } from '@/lib/audit';
import { loadConfig } from '@/lib/config';
import { HeadscaleClient } from '@/lib/headscale';
import { HeadscaleRoutesClient } from '@/lib/routes';
import { extractClientIp, sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

/**
 * §6.2/§7.5 revoke an outstanding pre-auth key.
 * Contract: DELETE /api/decks/preauth/revoke?id=<keyId>[&user=<username>]
 * (new route dir; the existing preauth/route.ts is Slice A/B territory).
 * Owners revoke their own keys; admins may pass ?user= for someone else's.
 * The key must appear in that user's outstanding list — ids alone are not
 * trusted, which keeps this IDOR-safe.
 */
export async function DELETE(req: Request) {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg, { requireFreshLdap: true });
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const url = new URL(req.url);
  const id = url.searchParams.get('id') || '';
  if (!/^\d+$/.test(id)) {
    return NextResponse.json({ error: 'Numeric key id query parameter is required' }, { status: 400 });
  }
  const targetUser = url.searchParams.get('user') || user.username;
  if (targetUser.toLowerCase() !== user.username.toLowerCase() && !user.isAdmin) {
    return NextResponse.json({ error: "Only administrators can revoke other users' keys." }, { status: 403 });
  }

  try {
    const hs = new HeadscaleClient(cfg);
    const keys = await hs.listPreAuthKeys(targetUser);
    const key = keys.find((k) => k.id === id);
    if (!key) {
      return NextResponse.json({ error: 'Pre-auth key not found for that user' }, { status: 404 });
    }
    const hsUsers = await hs.listUsers().catch(() => []);
    const owner = hsUsers.find((u) => u.name.toLowerCase() === targetUser.toLowerCase());
    const client = new HeadscaleRoutesClient(cfg);
    await client.expirePreAuthKey({ id, key: key.key || undefined, userId: owner?.id || undefined });
    auditEvent(
      {
        actor: user.username,
        action: 'preauth.revoke',
        target: `${targetUser}:${id}`,
        sourceIp: extractClientIp(req, cfg),
        ...mapAuditOutcome('ok'),
      },
      cfg,
    );
    return NextResponse.json({ ok: true, id, user: targetUser }, { headers: { 'Cache-Control': 'no-store' } });
  } catch (err) {
    return NextResponse.json(
      { error: sanitizePublicError(err, 'Failed to revoke pre-auth key in Headscale') },
      { status: 502 },
    );
  }
}
