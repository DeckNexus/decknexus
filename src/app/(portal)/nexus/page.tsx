'use client';

/**
 * The Nexus (Plan I §6.5): subnet routes advertised by Axonwall routers,
 * split into granted (via your LDAP groups) and restricted, with a
 * granted/restricted filter, router health, per-subnet usage hints, and
 * a "Request access" affordance on restricted networks. The DNS panel
 * (§7.3) sits at the bottom.
 */

import { useMemo, useState } from 'react';
import { Globe2, Lock, Router, Search, Send, ShieldCheck, Terminal, Unlock } from 'lucide-react';
import {
  ApiError,
  Badge,
  CopyButton,
  EmptyState,
  ErrorBanner,
  PageHeader,
  SkeletonRows,
  apiFetch,
  btnGhost,
  btnPrimary,
  btnSmall,
  inputCls,
  labelCls,
  panelCls,
  useApi,
  useConfirm,
  useToast,
} from '@/components/ui';
import { DnsPanel } from '@/components/DnsPanel';

interface NetworkEntry {
  prefix: string;
  nodeName: string;
  enabled: boolean;
  granted: boolean;
  grantedBy: string[];
  ports: string[];
  /** Optional fields the API may grow (parallel slice) — all defensive. */
  restricted?: boolean;
  routerOnline?: boolean;
  online?: boolean;
  owner?: string;
}

interface NexusResponse {
  networks?: NetworkEntry[];
  userGroups?: string[];
}

type Filter = 'all' | 'granted' | 'restricted';

function isGranted(net: NetworkEntry): boolean {
  if (typeof net.granted === 'boolean') return net.granted;
  return net.restricted !== true;
}

function routerOnline(net: NetworkEntry): boolean | null {
  if (typeof net.routerOnline === 'boolean') return net.routerOnline;
  if (typeof net.online === 'boolean') return net.online;
  return null;
}

/** A concrete example host inside an IPv4 prefix (network+1), or the
 *  address itself for a /32. Null for IPv6 / unparseable prefixes. */
function exampleHost(prefix: string): string | null {
  const [addr, lenRaw] = prefix.split('/');
  const octets = addr.split('.').map((o) => Number(o));
  if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
    return null;
  }
  const len = lenRaw === undefined ? 32 : Number(lenRaw);
  if (!Number.isInteger(len) || len < 0 || len > 32) return null;
  if (len >= 31) return addr;
  const value = octets.reduce((acc, o) => acc * 256 + o, 0);
  const host = value + 1;
  return [24, 16, 8, 0].map((shift) => Math.floor(host / 2 ** shift) % 256).join('.');
}

function NetworkCard({
  net,
  requested,
  requesting,
  onRequest,
}: {
  net: NetworkEntry;
  requested: boolean;
  requesting: boolean;
  onRequest: (net: NetworkEntry) => void;
}) {
  const granted = isGranted(net);
  const online = routerOnline(net);
  const grantedBy = Array.isArray(net.grantedBy) ? net.grantedBy : [];
  const ports = Array.isArray(net.ports) ? net.ports : [];
  const host = exampleHost(net.prefix);
  const usage = host
    ? `tailscale ping ${host}\nssh <user>@${host}`
    : `tailscale ping <host in ${net.prefix}>\nssh <user>@<host in ${net.prefix}>`;

  return (
    <article
      className={`rounded-xl p-5 border space-y-3 ${
        granted
          ? 'bg-emerald-950/15 border-emerald-500/35'
          : 'bg-[#0a0f1d]/90 border-slate-800'
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 font-mono text-base font-bold text-slate-100 break-all">
          <Globe2 className="h-4 w-4 shrink-0 text-cyan-400" aria-hidden />
          {net.prefix}
        </h2>
        {granted ? (
          <Badge tone="ok">
            <Unlock className="h-3 w-3" aria-hidden /> GRANTED
          </Badge>
        ) : (
          <Badge tone="muted">
            <Lock className="h-3 w-3" aria-hidden /> RESTRICTED
          </Badge>
        )}
      </div>

      <dl className="space-y-1.5 text-sm text-slate-300">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <dt className="font-mono text-xs uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <Router className="h-3.5 w-3.5 text-cyan-400" aria-hidden /> Router
          </dt>
          <dd className="font-mono text-slate-100">{net.nodeName || 'unknown'}</dd>
          {online !== null &&
            (online ? <Badge tone="ok">online</Badge> : <Badge tone="bad">offline</Badge>)}
          {typeof net.owner === 'string' && net.owner && (
            <dd className="text-slate-300">
              owner <span className="font-mono text-slate-100">{net.owner}</span>
            </dd>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <dt className="font-mono text-xs uppercase tracking-wider text-slate-300">Route</dt>
          <dd>
            {net.enabled ? (
              <Badge tone="ok">enabled</Badge>
            ) : (
              <Badge tone="warn">pending approval</Badge>
            )}
          </dd>
        </div>
        {granted && grantedBy.length > 0 && (
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <dt className="font-mono text-xs uppercase tracking-wider text-slate-300">
              Granted via
            </dt>
            <dd className="font-mono text-emerald-200">{grantedBy.join(', ')}</dd>
          </div>
        )}
        {granted && ports.length > 0 && (
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <dt className="font-mono text-xs uppercase tracking-wider text-slate-300">Ports</dt>
            <dd className="font-mono text-slate-100">{ports.join(', ')}</dd>
          </div>
        )}
      </dl>

      {granted ? (
        <div className="space-y-1.5">
          <p className="text-xs font-mono uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
            <Terminal className="h-3.5 w-3.5 text-emerald-400" aria-hidden /> Try it
          </p>
          <div className="flex items-start justify-between gap-2 rounded-lg bg-slate-950 border border-slate-800 px-3 py-2">
            <pre className="text-xs font-mono text-emerald-200 whitespace-pre-wrap break-all">
              {usage}
            </pre>
            <CopyButton text={usage} label={`Copy usage example for ${net.prefix}`} />
          </div>
          <p className="text-xs text-slate-300">
            Example host in this subnet — substitute a real host. Make sure your client accepts
            routes (<code className="font-mono text-slate-100">tailscale set --accept-routes=true</code>).
          </p>
          {!net.enabled && (
            <p className="text-xs text-amber-200">
              Access is granted, but the route is still pending approval, so traffic will not
              flow yet.
            </p>
          )}
        </div>
      ) : (
        <div className="space-y-2">
          <p className="text-sm text-slate-300">
            You are not in a group with access to this network. Request access and an admin can
            add you to the right group.
          </p>
          <button
            type="button"
            disabled={requested || requesting}
            onClick={() => onRequest(net)}
            className={requested ? btnGhost : btnPrimary}
          >
            <Send className="h-4 w-4" aria-hidden />
            {requested ? 'Access requested' : requesting ? 'Requesting…' : 'Request access'}
          </button>
        </div>
      )}
    </article>
  );
}

export default function NexusPage() {
  const { data, loading, error, reload } = useApi<NexusResponse>('/api/nexus');
  const toast = useToast();
  const confirm = useConfirm();
  const [filter, setFilter] = useState<Filter>('all');
  const [search, setSearch] = useState('');
  const [requested, setRequested] = useState<ReadonlySet<string>>(new Set());
  const [requestingKey, setRequestingKey] = useState('');

  const networks = useMemo(() => data?.networks ?? [], [data]);
  const groups = data?.userGroups ?? [];
  const grantedCount = networks.filter(isGranted).length;
  const restrictedCount = networks.length - grantedCount;

  const visible = useMemo(() => {
    const q = search.trim().toLowerCase();
    return networks.filter((net) => {
      if (filter === 'granted' && !isGranted(net)) return false;
      if (filter === 'restricted' && isGranted(net)) return false;
      if (!q) return true;
      const haystack = [
        net.prefix,
        net.nodeName,
        typeof net.owner === 'string' ? net.owner : '',
        ...(Array.isArray(net.grantedBy) ? net.grantedBy : []),
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [networks, filter, search]);

  async function requestAccess(net: NetworkEntry) {
    const key = `${net.nodeName}-${net.prefix}`;
    const ok = await confirm({
      title: `Request access to ${net.prefix}?`,
      body: `An admin will be asked to grant your account access to ${net.prefix} via router ${net.nodeName || 'unknown'}.`,
      confirmLabel: 'Request access',
      danger: false,
    });
    if (!ok) return;
    setRequestingKey(key);
    try {
      await apiFetch('/api/nexus/request-access', {
        method: 'POST',
        body: JSON.stringify({ prefix: net.prefix, nodeName: net.nodeName }),
      });
      setRequested((prev) => new Set(prev).add(key));
      toast('success', `Access requested for ${net.prefix} — an admin will review it.`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        toast(
          'info',
          'Request endpoint unavailable — ask an admin to add you to a group with access to this network.',
        );
      } else {
        toast('error', err instanceof Error ? err.message : 'Failed to request access');
      }
    } finally {
      setRequestingKey('');
    }
  }

  const filterButtons: { value: Filter; label: string; count: number }[] = [
    { value: 'all', label: 'All', count: networks.length },
    { value: 'granted', label: 'Granted', count: grantedCount },
    { value: 'restricted', label: 'Restricted', count: restrictedCount },
  ];

  return (
    <div className="space-y-6">
      <PageHeader title="THE NEXUS">
        Simultaneous multi-network access behind Axonwall firewalls, governed by your LDAP group
        memberships and Headscale ACLs.
      </PageHeader>

      <section aria-label="Your groups" className={panelCls}>
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-mono text-slate-300 mr-1 flex items-center gap-1.5">
            <ShieldCheck className="h-4 w-4 text-cyan-400" aria-hidden /> Your LDAP groups:
          </span>
          {loading && !data ? (
            <span className="text-sm font-mono text-slate-300">Loading…</span>
          ) : groups.length === 0 ? (
            <span className="text-sm font-mono text-slate-300">
              None assigned — ask an admin to add you to a group to unlock networks below.
            </span>
          ) : (
            groups.map((g) => (
              <span
                key={g}
                className="px-2.5 py-1 rounded-full text-xs font-mono bg-violet-500/15 text-violet-200 border border-violet-500/35"
              >
                group:{g}
              </span>
            ))
          )}
        </div>
      </section>

      <ErrorBanner message={error} onRetry={() => void reload()} />

      {loading && !data ? (
        <div className={panelCls}>
          <SkeletonRows rows={4} label="Loading networks" />
        </div>
      ) : data && networks.length === 0 ? (
        <EmptyState>
          No subnet routes are currently advertised by Axonwall routers on this Headscale mesh.
          Once a router advertises a route, it will appear here.
        </EmptyState>
      ) : data ? (
        <>
          <div className="flex flex-wrap items-end gap-3">
            <div role="group" aria-label="Filter networks by access" className="flex flex-wrap gap-2">
              {filterButtons.map((btn) => (
                <button
                  key={btn.value}
                  type="button"
                  aria-pressed={filter === btn.value}
                  onClick={() => setFilter(btn.value)}
                  className={
                    btnSmall +
                    ' min-h-11 px-3.5 ' +
                    (filter === btn.value
                      ? 'bg-cyan-500/20 border-cyan-400/60 text-cyan-200'
                      : 'bg-slate-900 border-slate-700 text-slate-200 hover:border-cyan-400/50')
                  }
                >
                  {btn.label} ({btn.count})
                </button>
              ))}
            </div>
            <div className="flex-1 min-w-[200px]">
              <label htmlFor="nexus-search" className={labelCls}>
                Search networks
              </label>
              <div className="relative">
                <Search
                  className="h-4 w-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                  aria-hidden
                />
                <input
                  id="nexus-search"
                  type="search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Prefix, router, group…"
                  className={`${inputCls} pl-9`}
                />
              </div>
            </div>
          </div>

          <p aria-live="polite" className="text-sm font-mono text-slate-300">
            Showing {visible.length} of {networks.length} network{networks.length === 1 ? '' : 's'}
            {search.trim() ? ` matching “${search.trim()}”` : ''}.
          </p>

          {visible.length === 0 ? (
            search.trim() ? (
              <EmptyState>
                <p>No networks match “{search.trim()}”.</p>
                <button
                  type="button"
                  onClick={() => setSearch('')}
                  className={`${btnGhost} mt-3`}
                >
                  Clear search
                </button>
              </EmptyState>
            ) : filter === 'granted' ? (
              <EmptyState>
                <p>
                  None of the {networks.length} advertised network
                  {networks.length === 1 ? ' is' : 's are'} granted to your groups yet. You can
                  request access from a restricted network.
                </p>
                <button
                  type="button"
                  onClick={() => setFilter('restricted')}
                  className={`${btnGhost} mt-3`}
                >
                  View restricted networks
                </button>
              </EmptyState>
            ) : (
              <EmptyState>
                <p>Every advertised network is already granted to you — nothing is restricted.</p>
                <button type="button" onClick={() => setFilter('all')} className={`${btnGhost} mt-3`}>
                  View all networks
                </button>
              </EmptyState>
            )
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {visible.map((net) => {
                const key = `${net.nodeName}-${net.prefix}`;
                return (
                  <NetworkCard
                    key={key}
                    net={net}
                    requested={requested.has(key)}
                    requesting={requestingKey === key}
                    onRequest={(n) => void requestAccess(n)}
                  />
                );
              })}
            </div>
          )}
        </>
      ) : null}

      <DnsPanel />
    </div>
  );
}
