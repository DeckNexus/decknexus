'use client';

import { Check, RefreshCw, Route as RouteIcon, X } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import {
  ApiError,
  apiFetch,
  Badge,
  btnGhost,
  btnSmall,
  CopyButton,
  EmptyState,
  ErrorBanner,
  PageHeader,
  panelCls,
  SkeletonRows,
  useConfirm,
  useToast,
} from '@/components/ui';

interface RouteEntry {
  nodeId: string;
  nodeName: string;
  owner: string;
  prefix: string;
  online?: boolean;
}

interface RoutesData {
  pending: RouteEntry[];
  exitNodes: RouteEntry[];
  approved: RouteEntry[] | null;
  isAdmin: boolean;
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function str(v: unknown): string {
  return typeof v === 'string' || typeof v === 'number' ? String(v) : '';
}

function normalizeList(v: unknown): RouteEntry[] {
  if (!Array.isArray(v)) return [];
  return v
    .map((item) => {
      const r = asRecord(item);
      return {
        nodeId: str(r.nodeId ?? r.id),
        nodeName: str(r.nodeName ?? r.name ?? r.hostname) || str(r.nodeId ?? r.id) || 'Unknown node',
        owner: str(r.owner ?? r.user ?? r.username),
        prefix: str(r.prefix ?? r.route ?? r.cidr),
        online: typeof r.online === 'boolean' ? r.online : undefined,
      };
    })
    .filter((r) => r.nodeName || r.prefix);
}

function isExitPrefix(prefix: string): boolean {
  return prefix === '0.0.0.0/0' || prefix === '::/0';
}

export default function RoutesPage() {
  const toast = useToast();
  const confirm = useConfirm();
  const [data, setData] = useState<RoutesData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [unavailable, setUnavailable] = useState(false);
  const [busy, setBusy] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const raw = asRecord(await apiFetch('/api/routes'));
      setData({
        pending: normalizeList(raw.pending),
        exitNodes: normalizeList(raw.exitNodes ?? raw.exit_nodes),
        approved: Array.isArray(raw.routes) ? normalizeList(raw.routes) : null,
        isAdmin: raw.isAdmin === true,
      });
      setError('');
      setUnavailable(false);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        setUnavailable(true);
        setError('');
        setData(null);
      } else {
        setUnavailable(false);
        setError(err instanceof Error ? err.message : 'Failed to load routes');
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function decide(entry: RouteEntry, action: 'approve' | 'reject') {
    const exit = isExitPrefix(entry.prefix);
    const ok = await confirm({
      title: action === 'approve' ? 'Approve route?' : 'Reject route?',
      body:
        action === 'approve'
          ? `Approve ${entry.prefix || 'this route'} on ${entry.nodeName}${exit ? ' — this makes it an exit node for the tailnet' : ''}? Traffic for that prefix will flow through this node.`
          : `Reject ${entry.prefix || 'this route'} on ${entry.nodeName}? The node will not be able to serve that prefix until it is requested and approved again.`,
      confirmLabel: action === 'approve' ? 'Approve' : 'Reject',
      danger: action === 'reject',
    });
    if (!ok) return;
    const key = `${entry.nodeId}:${entry.prefix}:${action}`;
    setBusy(key);
    try {
      await apiFetch('/api/routes', {
        method: 'POST',
        body: JSON.stringify({ nodeId: entry.nodeId, prefix: entry.prefix, action }),
      });
      toast('success', `${action === 'approve' ? 'Approved' : 'Rejected'} ${entry.prefix} on ${entry.nodeName}`);
      await load();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : `Failed to ${action} route`);
    } finally {
      setBusy('');
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Routes"
        actions={
          <button type="button" onClick={() => void load()} disabled={loading} className={btnGhost}>
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden />
            Refresh
          </button>
        }
      >
        {data?.isAdmin
          ? 'Approve subnet routes and exit nodes requested by tailnet devices, and see which exit nodes are available to use.'
          : 'Exit nodes available to use, plus routes advertised by your own devices. Route approval is handled by administrators.'}
      </PageHeader>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}

      {loading && !data && !unavailable ? (
        <div className={panelCls}>
          <SkeletonRows label="Loading routes" />
        </div>
      ) : unavailable ? (
        <EmptyState>
          <RouteIcon className="mx-auto mb-3 h-8 w-8 text-slate-300" aria-hidden />
          <p className="text-slate-300">Route approval API unavailable yet.</p>
          <p className="mt-1 text-slate-300">
            Pending subnet routes and exit nodes will appear here once the backend endpoint lands.
          </p>
          <button type="button" onClick={() => void load()} className={`${btnGhost} mt-4`}>
            <RefreshCw className="h-4 w-4" aria-hidden /> Check again
          </button>
        </EmptyState>
      ) : data ? (
        <>
          <section aria-labelledby="routes-pending-heading" className={panelCls}>
            <h2 id="routes-pending-heading" className="font-mono text-base font-bold text-slate-100">
              {data.isAdmin ? 'Pending approvals' : 'Your pending routes'}{' '}
              <span className="text-slate-300">({data.pending.length})</span>
            </h2>
            {data.pending.length === 0 ? (
              <p className="mt-3 text-sm text-slate-300">
                {data.isAdmin
                  ? 'Nothing waiting — no subnet routes or exit nodes need approval right now.'
                  : 'None of your devices have routes awaiting approval.'}
              </p>
            ) : (
              <div className="mt-4 overflow-x-auto">
                <table className="w-full min-w-[640px] text-left text-sm">
                  <caption className="sr-only">Subnet routes and exit nodes awaiting approval</caption>
                  <thead>
                    <tr className="border-b border-slate-800 font-mono text-xs uppercase tracking-wider text-slate-300">
                      <th scope="col" className="py-2 pr-4">
                        Node
                      </th>
                      <th scope="col" className="py-2 pr-4">
                        Owner
                      </th>
                      <th scope="col" className="py-2 pr-4">
                        Prefix
                      </th>
                      <th scope="col" className="py-2 pr-4">
                        Type
                      </th>
                      {data.isAdmin && (
                        <th scope="col" className="py-2 text-right">
                          Decision
                        </th>
                      )}
                    </tr>
                  </thead>
                  <tbody>
                    {data.pending.map((entry) => {
                      const approveKey = `${entry.nodeId}:${entry.prefix}:approve`;
                      const rejectKey = `${entry.nodeId}:${entry.prefix}:reject`;
                      const rowBusy = busy === approveKey || busy === rejectKey;
                      return (
                        <tr key={`${entry.nodeId}-${entry.prefix}`} className="border-b border-slate-800/60">
                          <td className="py-3 pr-4 font-mono text-slate-100">{entry.nodeName}</td>
                          <td className="py-3 pr-4 text-slate-300">{entry.owner || '—'}</td>
                          <td className="py-3 pr-4 font-mono text-slate-200">{entry.prefix || '—'}</td>
                          <td className="py-3 pr-4">
                            {isExitPrefix(entry.prefix) ? (
                              <Badge tone="warn">exit node</Badge>
                            ) : (
                              <Badge tone="info">subnet route</Badge>
                            )}
                          </td>
                          {data.isAdmin && (
                            <td className="py-3">
                              <div className="flex justify-end gap-2">
                                <button
                                  type="button"
                                  disabled={rowBusy || !entry.nodeId}
                                  onClick={() => void decide(entry, 'approve')}
                                  className={`${btnSmall} border-emerald-500/40 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20`}
                                >
                                  <Check className="h-3.5 w-3.5" aria-hidden />
                                  {busy === approveKey ? 'Approving…' : 'Approve'}
                                </button>
                                <button
                                  type="button"
                                  disabled={rowBusy || !entry.nodeId}
                                  onClick={() => void decide(entry, 'reject')}
                                  className={`${btnSmall} border-rose-500/40 bg-rose-500/10 text-rose-200 hover:bg-rose-500/20`}
                                >
                                  <X className="h-3.5 w-3.5" aria-hidden />
                                  {busy === rejectKey ? 'Rejecting…' : 'Reject'}
                                </button>
                              </div>
                            </td>
                          )}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section aria-labelledby="routes-exit-heading" className={panelCls}>
            <h2 id="routes-exit-heading" className="font-mono text-base font-bold text-slate-100">
              Exit nodes <span className="text-slate-300">({data.exitNodes.length})</span>
            </h2>
            {data.exitNodes.length === 0 ? (
              <p className="mt-3 text-sm text-slate-300">
                No exit nodes are available. A device advertising{' '}
                <code className="font-mono text-slate-200">0.0.0.0/0</code> will show up here once approved.
              </p>
            ) : (
              <ul className="mt-4 space-y-3">
                {data.exitNodes.map((node) => {
                  const snippet = `tailscale set --exit-node=${node.nodeName}`;
                  return (
                    <li
                      key={node.nodeId || node.nodeName}
                      className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-800 bg-slate-950/60 px-4 py-3"
                    >
                      <div className="min-w-0 flex-1">
                        <p className="flex flex-wrap items-center gap-2 font-mono text-sm text-slate-100">
                          {node.nodeName}
                          {node.online === true && <Badge tone="ok">online</Badge>}
                          {node.online === false && <Badge tone="bad">offline</Badge>}
                          {node.online === undefined && <Badge tone="muted">unknown</Badge>}
                        </p>
                        <p className="mt-0.5 text-xs text-slate-300">
                          Owner: {node.owner || '—'}
                          {node.prefix ? ` · ${node.prefix}` : ''}
                        </p>
                      </div>
                      <div className="flex items-center gap-2">
                        <code className="break-all rounded bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-cyan-200">
                          {snippet}
                        </code>
                        <CopyButton text={snippet} label={`Copy exit-node command for ${node.nodeName}`} />
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>

          {data.approved !== null && (
            <section aria-labelledby="routes-approved-heading" className={panelCls}>
              <h2 id="routes-approved-heading" className="font-mono text-base font-bold text-slate-100">
                Approved routes <span className="text-slate-300">({data.approved.length})</span>
              </h2>
              {data.approved.length === 0 ? (
                <p className="mt-3 text-sm text-slate-300">No routes have been approved yet.</p>
              ) : (
                <div className="mt-4 overflow-x-auto">
                  <table className="w-full min-w-[560px] text-left text-sm">
                    <caption className="sr-only">Approved subnet routes and exit nodes</caption>
                    <thead>
                      <tr className="border-b border-slate-800 font-mono text-xs uppercase tracking-wider text-slate-300">
                        <th scope="col" className="py-2 pr-4">
                          Node
                        </th>
                        <th scope="col" className="py-2 pr-4">
                          Owner
                        </th>
                        <th scope="col" className="py-2 pr-4">
                          Prefix
                        </th>
                        <th scope="col" className="py-2">
                          Type
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.approved.map((entry) => (
                        <tr key={`${entry.nodeId}-${entry.prefix}`} className="border-b border-slate-800/60">
                          <td className="py-3 pr-4 font-mono text-slate-100">{entry.nodeName}</td>
                          <td className="py-3 pr-4 text-slate-300">{entry.owner || '—'}</td>
                          <td className="py-3 pr-4 font-mono text-slate-200">{entry.prefix || '—'}</td>
                          <td className="py-3">
                            {isExitPrefix(entry.prefix) ? (
                              <Badge tone="warn">exit node</Badge>
                            ) : (
                              <Badge tone="info">subnet route</Badge>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}
        </>
      ) : null}
    </div>
  );
}
