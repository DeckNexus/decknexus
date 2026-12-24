'use client';

import { Download, RefreshCw, ScrollText, Search } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ApiError,
  apiFetch,
  Badge,
  btnGhost,
  btnSmall,
  EmptyState,
  ErrorBanner,
  Field,
  formatDate,
  inputCls,
  PageHeader,
  panelCls,
  relativeTime,
  SkeletonRows,
} from '@/components/ui';

interface AuditEvent {
  ts: string;
  actor: string;
  action: string;
  target: string;
  ip: string;
  outcome: string;
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function str(v: unknown): string {
  return typeof v === 'string' || typeof v === 'number' ? String(v) : '';
}

function normalizeEvents(v: unknown): AuditEvent[] {
  if (!Array.isArray(v)) return [];
  return v.map((item) => {
    const r = asRecord(item);
    return {
      ts: str(r.ts ?? r.timestamp ?? r.time ?? r.createdAt),
      actor: str(r.actor ?? r.user ?? r.username),
      action: str(r.action ?? r.event ?? r.type),
      target: str(r.target ?? r.resource ?? r.subject),
      ip: str(r.ip ?? r.ipAddress ?? r.remoteAddr),
      outcome: str(r.outcome ?? r.result ?? r.status),
    };
  });
}

function outcomeTone(outcome: string): 'ok' | 'warn' | 'bad' | 'info' | 'muted' {
  const o = outcome.toLowerCase();
  if (!o) return 'muted';
  if (/(success|ok|allow|granted|approved|completed)/.test(o)) return 'ok';
  if (/(fail|denied|deny|error|reject|blocked|unauthorized|forbidden)/.test(o)) return 'bad';
  if (/(warn|pending|partial|degraded)/.test(o)) return 'warn';
  return 'info';
}

export default function AuditPage() {
  const [events, setEvents] = useState<AuditEvent[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [unavailable, setUnavailable] = useState(false);
  const [query, setQuery] = useState('');
  const [outcome, setOutcome] = useState('all');
  const [fromDate, setFromDate] = useState('');
  const [toDate, setToDate] = useState('');
  const [limit, setLimit] = useState(1000);
  const [page, setPage] = useState(0);
  const PAGE_SIZE = 50;

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const raw = asRecord(await apiFetch(`/api/audit?limit=${limit}`));
      setEvents(normalizeEvents(raw.events ?? raw.items ?? raw.entries));
      setError('');
      setUnavailable(false);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        setUnavailable(true);
        setError('');
        setEvents(null);
      } else {
        setUnavailable(false);
        setError(err instanceof Error ? err.message : 'Failed to load audit log');
      }
    } finally {
      setLoading(false);
    }
  }, [limit]);

  useEffect(() => {
    void load();
  }, [load]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: filter changes are intentional page-reset triggers
  useEffect(() => setPage(0), [query, outcome, fromDate, toDate]);

  const filtered = useMemo(() => {
    if (!events) return [];
    const q = query.trim().toLowerCase();
    return events.filter((e) => {
      if (q && ![e.actor, e.action, e.target].some((f) => f.toLowerCase().includes(q))) return false;
      if (outcome !== 'all' && e.outcome.toLowerCase() !== outcome) return false;
      if (fromDate && e.ts < fromDate) return false;
      if (toDate && e.ts > `${toDate}T23:59:59.999Z`) return false;
      return true;
    });
  }, [events, query, outcome, fromDate, toDate]);
  const pageCount = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const pageEvents = filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);

  function exportEvents(format: 'csv' | 'json') {
    const content =
      format === 'json'
        ? JSON.stringify(filtered, null, 2)
        : [
            'ts,actor,action,target,ip,outcome',
            ...filtered.map((e) =>
              [e.ts, e.actor, e.action, e.target, e.ip, e.outcome]
                .map((c) => `"${String(c).replace(/"/g, '""')}"`)
                .join(','),
            ),
          ].join('\n');
    const url = URL.createObjectURL(new Blob([content], { type: format === 'json' ? 'application/json' : 'text/csv' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `decknexus-audit.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Audit log"
        actions={
          <button type="button" onClick={() => void load()} disabled={loading} className={btnGhost}>
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden />
            Refresh
          </button>
        }
      >
        Who did what in the portal — sign-ins, approvals, account changes, and policy edits, newest first.
      </PageHeader>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}

      {loading && !events && !unavailable ? (
        <div className={panelCls}>
          <SkeletonRows label="Loading audit log" />
        </div>
      ) : unavailable ? (
        <EmptyState>
          <ScrollText className="mx-auto mb-3 h-8 w-8 text-muted" aria-hidden />
          <p className="text-muted">Audit log API unavailable yet.</p>
          <p className="mt-1 text-muted">Recorded portal events will appear here once the backend endpoint lands.</p>
          <button type="button" onClick={() => void load()} className={`${btnGhost} mt-4`}>
            <RefreshCw className="h-4 w-4" aria-hidden /> Check again
          </button>
        </EmptyState>
      ) : events ? (
        <section aria-labelledby="audit-list-heading" className={panelCls}>
          <div className="flex flex-wrap items-end justify-between gap-3">
            <h2 id="audit-list-heading" className="font-mono text-base font-bold text-ink">
              Events{' '}
              <span className="text-muted">
                ({filtered.length}
                {query.trim() ? ` of ${events.length}` : ''})
              </span>
            </h2>
            <div className="w-full max-w-xs">
              <Field id="audit-filter" label="Filter by actor, action, or target">
                <div className="relative">
                  <Search
                    className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted"
                    aria-hidden
                  />
                  <input
                    id="audit-filter"
                    type="search"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="e.g. alice, route.approve…"
                    className={`${inputCls} pl-9`}
                  />
                </div>
              </Field>
            </div>
          </div>
          <div className="mt-3 flex flex-wrap items-end gap-3">
            <Field id="audit-outcome" label="Outcome">
              <select
                id="audit-outcome"
                value={outcome}
                onChange={(e) => setOutcome(e.target.value)}
                className={inputCls + ' !w-auto'}
              >
                <option value="all">All outcomes</option>
                <option value="success">success</option>
                <option value="failure">failure</option>
                <option value="denied">denied</option>
              </select>
            </Field>
            <Field id="audit-from" label="From date">
              <input
                id="audit-from"
                type="date"
                value={fromDate}
                onChange={(e) => setFromDate(e.target.value)}
                className={inputCls + ' !w-auto'}
              />
            </Field>
            <Field id="audit-to" label="To date">
              <input
                id="audit-to"
                type="date"
                value={toDate}
                onChange={(e) => setToDate(e.target.value)}
                className={inputCls + ' !w-auto'}
              />
            </Field>
            <Field id="audit-limit" label="Fetch up to">
              <select
                id="audit-limit"
                value={limit}
                onChange={(e) => setLimit(Number(e.target.value))}
                className={inputCls + ' !w-auto'}
              >
                <option value={200}>200 events</option>
                <option value={1000}>1,000 events</option>
                <option value={5000}>5,000 events</option>
              </select>
            </Field>
            <button
              type="button"
              onClick={() => exportEvents('csv')}
              className={btnSmall + ' bg-panel-2 border-border-strong text-ink'}
            >
              <Download className="h-3.5 w-3.5" aria-hidden /> Export CSV
            </button>
            <button
              type="button"
              onClick={() => exportEvents('json')}
              className={btnSmall + ' bg-panel-2 border-border-strong text-ink'}
            >
              <Download className="h-3.5 w-3.5" aria-hidden /> Export JSON
            </button>
          </div>

          {events.length === 0 ? (
            <p className="mt-4 text-sm text-muted">No audit events recorded yet.</p>
          ) : filtered.length === 0 ? (
            <p className="mt-4 text-sm text-muted">No events match “{query.trim()}”.</p>
          ) : (
            <>
              <div className="mt-4 space-y-3 sm:hidden">
                {pageEvents.map((event) => (
                  <article
                    key={`${event.ts}-${event.actor}-${event.action}-${event.target || ''}-${event.outcome}`}
                    className="rounded-lg border border-border bg-panel-2/60 p-4 space-y-1"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-sm text-ink">{event.action || '—'}</span>
                      {event.outcome && <Badge tone={outcomeTone(event.outcome)}>{event.outcome}</Badge>}
                    </div>
                    <p className="text-xs font-mono text-muted">
                      {event.actor || '—'} → {event.target || '—'}
                    </p>
                    <p className="text-xs text-muted">
                      {formatDate(event.ts)} ({relativeTime(event.ts)}){event.ip ? ` • ${event.ip}` : ''}
                    </p>
                  </article>
                ))}
              </div>
              <div className="mt-4 overflow-x-auto hidden sm:block">
                <table className="w-full min-w-[760px] text-left text-sm">
                  <caption className="sr-only">Portal audit events, newest first</caption>
                  <thead>
                    <tr className="border-b border-border font-mono text-xs uppercase tracking-wider text-muted">
                      <th scope="col" className="py-2 pr-4">
                        Time
                      </th>
                      <th scope="col" className="py-2 pr-4">
                        Actor
                      </th>
                      <th scope="col" className="py-2 pr-4">
                        Action
                      </th>
                      <th scope="col" className="py-2 pr-4">
                        Target
                      </th>
                      <th scope="col" className="py-2 pr-4">
                        IP
                      </th>
                      <th scope="col" className="py-2">
                        Outcome
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {pageEvents.map((event) => (
                      <tr
                        key={`${event.ts}-${event.actor}-${event.action}-${event.target || ''}-${event.outcome}`}
                        className="border-b border-border/60 align-top"
                      >
                        <td className="whitespace-nowrap py-3 pr-4 text-muted">
                          <span className="block">{formatDate(event.ts)}</span>
                          <span className="block text-xs text-muted">{relativeTime(event.ts)}</span>
                        </td>
                        <td className="py-3 pr-4 font-mono text-ink">{event.actor || '—'}</td>
                        <td className="py-3 pr-4 font-mono text-ink">{event.action || '—'}</td>
                        <td className="break-all py-3 pr-4 text-muted">{event.target || '—'}</td>
                        <td className="whitespace-nowrap py-3 pr-4 font-mono text-muted">{event.ip || '—'}</td>
                        <td className="py-3">
                          {event.outcome ? (
                            <Badge tone={outcomeTone(event.outcome)}>{event.outcome}</Badge>
                          ) : (
                            <span className="text-muted">—</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {pageCount > 1 && (
                <div className="mt-3 flex items-center justify-between text-xs font-mono text-muted">
                  <span>
                    Page {page + 1} of {pageCount} ({filtered.length} events)
                  </span>
                  <span className="flex gap-2">
                    <button
                      type="button"
                      disabled={page === 0}
                      onClick={() => setPage(page - 1)}
                      className={btnSmall + ' bg-panel-2 border-border-strong text-ink'}
                    >
                      Previous
                    </button>
                    <button
                      type="button"
                      disabled={page >= pageCount - 1}
                      onClick={() => setPage(page + 1)}
                      className={btnSmall + ' bg-panel-2 border-border-strong text-ink'}
                    >
                      Next
                    </button>
                  </span>
                </div>
              )}
            </>
          )}
        </section>
      ) : null}
    </div>
  );
}
