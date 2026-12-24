import { type DeckNexusConfig, loadConfig } from './config';
import { upstreamJson } from './http';
import type { CompiledHeadscalePolicy } from './policy';
import { withKeyedLock } from './state-file';

/**
 * Subnet-route / exit-node surface (Plan I §7.1) + ACL simulator (§7.4).
 *
 * Slice A owns src/lib/headscale.ts, so this module wraps the Headscale API
 * directly instead of extending HeadscaleClient. Headscale v0.29 shape
 * (verified against upstream docs/OpenAPI types, 2026-12-11):
 *   - Routes are a property of the node: availableRoutes (advertised),
 *     approvedRoutes (operator-approved), subnetRoutes (intersection,
 *     actually serving). Exit nodes advertise 0.0.0.0/0 + ::/0 — unlike
 *     HeadscaleClient.listRoutes(), nothing is dropped here.
 *   - Approval is POST /api/v1/node/{nodeId}/approve_routes with body
 *     { routes: string[] } and is a FULL REPLACEMENT of approvedRoutes:
 *     callers must send the union they want kept, never just the delta.
 *   - Pre-auth key expiry is POST /api/v1/preauthkey/expire; on 0.28+ the
 *     stable key `id` identifies the key (user/key sent too for compat).
 */

export const EXIT_NODE_PREFIXES = ['0.0.0.0/0', '::/0'] as const;

export interface NodeRouteEntry {
  nodeId: string;
  nodeName: string;
  owner: string;
  online: boolean;
  prefix: string;
  isExitNode: boolean;
  advertised: boolean;
  approved: boolean;
  serving: boolean;
  /** Advertised but not yet approved — the admin pending queue. */
  pending: boolean;
}

export interface ExitNodeEntry {
  nodeId: string;
  nodeName: string;
  owner: string;
  online: boolean;
  prefixes: string[];
  approved: boolean;
  serving: boolean;
}

export interface RawHeadscaleNode {
  id?: string | number;
  name?: string;
  givenName?: string;
  given_name?: string;
  user?: { name?: string } | string;
  online?: boolean;
  availableRoutes?: string[];
  approvedRoutes?: string[];
  subnetRoutes?: string[];
  [key: string]: unknown;
}

function nodeOwner(n: RawHeadscaleNode): string {
  return typeof n.user === 'string' ? n.user : String(n.user?.name ?? '');
}

function nodeLabel(n: RawHeadscaleNode): string {
  return String(n.givenName ?? n.given_name ?? n.name ?? n.id ?? '');
}

/** Pure parser: raw /api/v1/node payload → route entries (exit prefixes kept). */
export function parseNodeRoutes(nodes: RawHeadscaleNode[]): NodeRouteEntry[] {
  const out: NodeRouteEntry[] = [];
  for (const n of nodes) {
    const nodeId = String(n.id ?? '');
    if (!nodeId) continue;
    const available = new Set((n.availableRoutes || []).map(String));
    const approved = new Set((n.approvedRoutes || []).map(String));
    const serving = new Set((n.subnetRoutes || []).map(String));
    const all = new Set([...available, ...approved, ...serving]);
    for (const prefix of all) {
      if (!prefix) continue;
      out.push({
        nodeId,
        nodeName: nodeLabel(n),
        owner: nodeOwner(n),
        online: Boolean(n.online),
        prefix,
        isExitNode: (EXIT_NODE_PREFIXES as readonly string[]).includes(prefix),
        advertised: available.has(prefix),
        approved: approved.has(prefix),
        serving: serving.has(prefix),
        pending: available.has(prefix) && !approved.has(prefix),
      });
    }
  }
  return out.sort(
    (a, b) =>
      Number(b.pending) - Number(a.pending) || a.nodeName.localeCompare(b.nodeName) || a.prefix.localeCompare(b.prefix),
  );
}

export function summarizeExitNodes(entries: NodeRouteEntry[]): ExitNodeEntry[] {
  const byNode = new Map<string, ExitNodeEntry>();
  for (const e of entries) {
    if (!e.isExitNode) continue;
    const existing = byNode.get(e.nodeId);
    if (existing) {
      existing.prefixes.push(e.prefix);
      existing.approved = existing.approved || e.approved;
      existing.serving = existing.serving || e.serving;
    } else {
      byNode.set(e.nodeId, {
        nodeId: e.nodeId,
        nodeName: e.nodeName,
        owner: e.owner,
        online: e.online,
        prefixes: [e.prefix],
        approved: e.approved,
        serving: e.serving,
      });
    }
  }
  return Array.from(byNode.values()).sort((a, b) => a.nodeName.localeCompare(b.nodeName));
}

/**
 * Compute the full approvedRoutes replacement set for an approve/reject of
 * one prefix. Approving/rejecting one exit prefix applies to the pair when
 * the node advertises both (Headscale treats them as one exit node).
 */
export function computeApprovedRoutes(node: RawHeadscaleNode, prefix: string, action: 'approve' | 'reject'): string[] {
  const available = new Set((node.availableRoutes || []).map(String));
  const approved = new Set((node.approvedRoutes || []).map(String));
  const targets = [prefix];
  if ((EXIT_NODE_PREFIXES as readonly string[]).includes(prefix)) {
    for (const p of EXIT_NODE_PREFIXES) {
      if (p !== prefix && available.has(p)) targets.push(p);
    }
  }
  if (action === 'approve') {
    for (const t of targets) approved.add(t);
  } else {
    for (const t of targets) approved.delete(t);
  }
  return Array.from(approved).sort();
}

export class HeadscaleRoutesClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly fetchFn: typeof fetch;

  constructor(cfg: DeckNexusConfig = loadConfig(), fetchFn: typeof fetch = fetch) {
    this.baseUrl = cfg.headscaleApiUrl.replace(/\/+$/, '');
    this.apiKey = cfg.headscaleApiKey;
    this.timeoutMs = cfg.upstreamTimeoutMs;
    this.fetchFn = fetchFn;
  }

  /** Shared upstream helper: size cap, configured timeout, typed errors. */
  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    if (!this.apiKey) {
      throw new Error('Headscale API key is not configured (DECKNEXUS_HEADSCALE_API_KEY)');
    }
    return upstreamJson<T>({
      service: 'Headscale',
      baseUrl: this.baseUrl,
      path,
      init,
      authHeader: `Bearer ${this.apiKey}`,
      timeoutMs: this.timeoutMs,
      fetchImpl: this.fetchFn,
    });
  }

  async listRawNodes(): Promise<RawHeadscaleNode[]> {
    const data = await this.request<{ nodes?: RawHeadscaleNode[] }>('/api/v1/node');
    return data.nodes || [];
  }

  async listRoutes(): Promise<{ routes: NodeRouteEntry[]; pending: NodeRouteEntry[]; exitNodes: ExitNodeEntry[] }> {
    const routes = parseNodeRoutes(await this.listRawNodes());
    return {
      routes,
      pending: routes.filter((r) => r.pending),
      exitNodes: summarizeExitNodes(routes),
    };
  }

  /** Full-replacement approvedRoutes write. Throws loudly on upstream rejection. */
  async setApprovedRoutes(nodeId: string, routes: string[]): Promise<void> {
    if (!/^\d+$/.test(nodeId)) throw new Error('Invalid node ID');
    await this.request(`/api/v1/node/${nodeId}/approve_routes`, {
      method: 'POST',
      body: JSON.stringify({ routes }),
    });
  }

  async approveOrRejectRoute(
    nodeId: string,
    prefix: string,
    action: 'approve' | 'reject',
  ): Promise<{ nodeId: string; prefix: string; action: string; approvedRoutes: string[] }> {
    if (!/^\d+$/.test(nodeId)) throw new Error('Invalid node ID');
    // Approval is read-modify-write over the full approvedRoutes set;
    // serialize per node so concurrent approve/reject cannot clobber.
    return withKeyedLock(`route-approval:${nodeId}`, () => this.approveOrRejectRouteLocked(nodeId, prefix, action));
  }

  private async approveOrRejectRouteLocked(
    nodeId: string,
    prefix: string,
    action: 'approve' | 'reject',
  ): Promise<{ nodeId: string; prefix: string; action: string; approvedRoutes: string[] }> {
    const nodes = await this.listRawNodes();
    const node = nodes.find((n) => String(n.id ?? '') === nodeId);
    if (!node) throw new Error(`Node ${nodeId} not found in Headscale`);
    const available = new Set((node.availableRoutes || []).map(String));
    const approved = new Set((node.approvedRoutes || []).map(String));
    if (action === 'approve' && !available.has(prefix)) {
      throw new Error(`Node ${nodeId} does not advertise ${prefix}; refusing to approve a route it did not offer`);
    }
    if (action === 'reject' && !approved.has(prefix) && !available.has(prefix)) {
      throw new Error(`Node ${nodeId} neither advertises nor is approved for ${prefix}`);
    }
    const next = computeApprovedRoutes(node, prefix, action);
    await this.setApprovedRoutes(nodeId, next);
    return { nodeId, prefix, action, approvedRoutes: next };
  }

  /** Expire (revoke) a pre-auth key. 0.28+ keys off the stable key id. */
  async expirePreAuthKey(opts: { id: string; key?: string; userId?: string }): Promise<void> {
    if (!/^\d+$/.test(opts.id)) throw new Error('Invalid pre-auth key ID');
    await this.request('/api/v1/preauthkey/expire', {
      method: 'POST',
      body: JSON.stringify({
        id: opts.id,
        ...(opts.key ? { key: opts.key } : {}),
        ...(opts.userId ? { user: { id: opts.userId } } : {}),
      }),
    });
  }
}

// ---------------------------------------------------------------------------
// ACL simulator (§7.4): evaluate a compiled policy read-only.
// ---------------------------------------------------------------------------

function parseIp(ip: string): { version: 4 | 6; value: bigint } | null {
  const clean = ip.trim().toLowerCase();
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(clean)) {
    const parts = clean.split('.').map(Number);
    if (parts.some((p) => p > 255)) return null;
    let value = 0n;
    for (const p of parts) value = (value << 8n) | BigInt(p);
    return { version: 4, value };
  }
  if (clean.includes(':')) {
    const [head, tail] = clean.split('::');
    const headParts = head ? head.split(':').filter(Boolean) : [];
    const tailParts = tail ? tail.split(':').filter(Boolean) : [];
    if (clean.split('::').length > 2) return null;
    const missing = 8 - headParts.length - tailParts.length;
    if (missing < 0 || (!clean.includes('::') && headParts.length !== 8)) return null;
    const groups = [...headParts, ...Array(missing).fill('0'), ...tailParts];
    if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
    let value = 0n;
    for (const g of groups) value = (value << 16n) | BigInt(parseInt(g, 16));
    return { version: 6, value };
  }
  return null;
}

/** True when `ip` (bare address) falls inside `cidr` (address or CIDR). */
export function ipInCidr(ip: string, cidr: string): boolean {
  const addr = parseIp(ip);
  if (!addr) return false;
  const [baseRaw, prefixRaw] = cidr.trim().split('/');
  const base = parseIp(baseRaw);
  if (!base || base.version !== addr.version) return false;
  const bits = addr.version === 4 ? 32 : 128;
  const prefix = prefixRaw === undefined ? bits : Number(prefixRaw);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > bits) return false;
  if (prefix === 0) return true;
  const shift = BigInt(bits - prefix);
  return addr.value >> shift === base.value >> shift;
}

function portMatches(spec: string, port: number): boolean {
  if (spec === '*') return true;
  const [lo, hi] = spec.split('-').map(Number);
  if (!Number.isFinite(lo)) return false;
  return hi === undefined || !Number.isFinite(hi) ? port === lo : port >= lo && port <= hi;
}

export interface SimulateInput {
  username: string;
  isAdmin: boolean;
  /** Tags on the source node, when simulating by nodeId. */
  nodeTags?: string[];
  /** Destination: IP, CIDR, tag:…, autogroup:self, or *. */
  destination: string;
  port: number;
  /** Destination node owner/tags/IPs when destination resolves to a node. */
  destinationOwner?: string;
  destinationTags?: string[];
  destinationIps?: string[];
}

export interface SimulateResult {
  decision: 'allow' | 'deny';
  matchedRuleIndex: number | null;
  matchedSrc: string | null;
  matchedDst: string | null;
  explanation: string;
}

function srcMatches(src: string, policy: CompiledHeadscalePolicy, input: SimulateInput): boolean {
  const user = input.username.trim().toLowerCase();
  if (src === '*') return true;
  if (src === 'autogroup:member') return true;
  if (src === 'autogroup:admin') return input.isAdmin;
  if (src === `${user}@` || src === user) return true;
  if (src.startsWith('group:')) {
    const members = policy.groups[src] || [];
    return members.some((m) => m.toLowerCase() === `${user}@` || m.toLowerCase() === user);
  }
  if (src.startsWith('tag:')) {
    return (input.nodeTags || []).some((t) => t.toLowerCase() === src.toLowerCase());
  }
  return false;
}

function dstMatches(dst: string, input: SimulateInput): boolean {
  // dst is "<target>:<portspec>"; target itself may contain colons
  // (IPv6 CIDR, tag:…, autogroup:…). Split off the last colon segment
  // only when it looks like a port spec.
  // Bracketed IPv6 dst: [fd00::/8]:443 / [::1]:*
  const bracketed = /^\[(.+)\]:([^:]+)$/.exec(dst);
  if (bracketed) {
    if (!portMatches(bracketed[2], input.port)) return false;
    const destIp = input.destination.trim().includes('/')
      ? input.destination.trim().split('/')[0]
      : input.destination.trim();
    if (parseIp(destIp) && ipInCidr(destIp, bracketed[1])) return true;
    return (input.destinationIps || []).some((ip) => ipInCidr(ip, bracketed[1]));
  }
  const lastColon = dst.lastIndexOf(':');
  let target = dst;
  let portSpec = '*';
  if (lastColon > 0) {
    const tail = dst.slice(lastColon + 1);
    if (tail === '*' || /^\d{1,5}(?:-\d{1,5})?$/.test(tail)) {
      target = dst.slice(0, lastColon);
      portSpec = tail;
    }
  }
  if (!portMatches(portSpec, input.port)) return false;

  const dest = input.destination.trim();
  if (target === '*') return true;
  if (target === 'autogroup:self') {
    return Boolean(
      input.destinationOwner && input.destinationOwner.toLowerCase() === input.username.trim().toLowerCase(),
    );
  }
  if (target.startsWith('tag:')) {
    if (dest.toLowerCase() === target.toLowerCase()) return true;
    return (input.destinationTags || []).some((t) => t.toLowerCase() === target.toLowerCase());
  }
  if (target.startsWith('autogroup:')) return dest.toLowerCase() === target.toLowerCase();
  if (target.endsWith('@')) {
    // User destination: matches when the destination node belongs to them,
    // or the caller literally asked about that user.
    return (
      dest.toLowerCase() === target.toLowerCase() ||
      (input.destinationOwner || '').toLowerCase() === target.slice(0, -1).toLowerCase()
    );
  }
  // CIDR / bare IP target.
  const destIp = dest.includes('/') ? dest.split('/')[0] : dest;
  if (parseIp(destIp) && ipInCidr(destIp, target)) return true;
  // Destination node IPs inside the target CIDR.
  return (input.destinationIps || []).some((ip) => ipInCidr(ip, target));
}

/** Evaluate compiled ACLs in order; first accept wins, otherwise deny. */
export function simulateAcl(policy: CompiledHeadscalePolicy, input: SimulateInput): SimulateResult {
  for (let i = 0; i < policy.acls.length; i++) {
    const rule = policy.acls[i];
    const matchedSrc = rule.src.find((s) => srcMatches(s, policy, input));
    if (!matchedSrc) continue;
    const matchedDst = rule.dst.find((d) => dstMatches(d, input));
    if (!matchedDst) continue;
    return {
      decision: 'allow',
      matchedRuleIndex: i,
      matchedSrc,
      matchedDst,
      explanation: `Rule ${i} accepts src ${matchedSrc} → dst ${matchedDst} (port ${input.port}).`,
    };
  }
  return {
    decision: 'deny',
    matchedRuleIndex: null,
    matchedSrc: null,
    matchedDst: null,
    explanation: `No accept rule matches ${input.username} → ${input.destination}:${input.port}; Headscale default-denies.`,
  };
}
