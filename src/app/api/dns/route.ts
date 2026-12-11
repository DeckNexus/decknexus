import { NextResponse } from 'next/server';
import { loadConfig } from '@/lib/config';
import { dnsClientSnippets, loadDnsConfigFromCfg, magicDnsName } from '@/lib/dns';
import { HeadscaleClient, sanitizeHeadscaleUsername } from '@/lib/headscale';
import { HeadscaleRoutesClient, parseNodeRoutes, summarizeExitNodes } from '@/lib/routes';
import { sanitizePublicError } from '@/lib/security';
import { getSessionUser } from '@/lib/session';

/** §7.3 DNS / MagicDNS visibility from portal config (§11 Q5). */
export async function GET() {
  const cfg = loadConfig();
  const user = await getSessionUser(cfg);
  if (!user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });

  const dns = loadDnsConfigFromCfg(cfg);
  let devices: Array<{
    id: string;
    name: string;
    magicDnsName: string | null;
    ipAddresses: string[];
    online: boolean;
  }> = [];
  let exitNodes: Array<{
    nodeId: string;
    nodeName: string;
    magicDnsName: string | null;
    online: boolean;
    command: string;
  }> = [];
  let degraded: string[] = [];

  if (cfg.headscaleApiKey) {
    try {
      const hs = new HeadscaleClient(cfg);
      const nodes = await hs.listNodes();
      const me = sanitizeHeadscaleUsername(user.username);
      devices = nodes
        .filter((n) => user.isAdmin || n.user.toLowerCase() === me)
        .map((n) => ({
          id: n.id,
          name: n.givenName || n.name,
          magicDnsName: magicDnsName(n.givenName || n.name, dns),
          ipAddresses: n.ipAddresses,
          online: n.online,
        }));
      const routesClient = new HeadscaleRoutesClient(cfg);
      const raw = await routesClient.listRawNodes();
      exitNodes = summarizeExitNodes(parseNodeRoutes(raw))
        .filter((e) => e.approved)
        .map((e) => ({
          nodeId: e.nodeId,
          nodeName: e.nodeName,
          magicDnsName: magicDnsName(e.nodeName, dns),
          online: e.online,
          command: `tailscale set --exit-node=${magicDnsName(e.nodeName, dns) || e.nodeName}`,
        }));
    } catch (err) {
      degraded = ['headscale'];
      void sanitizePublicError(err, 'DNS device lookup degraded');
    }
  } else {
    degraded = ['headscale-not-configured'];
  }

  return NextResponse.json(
    { dns, devices, exitNodes, snippets: dnsClientSnippets(dns), degraded },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}
