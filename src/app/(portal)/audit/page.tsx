'use client';

import { RefreshCw, ScrollText, Search } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ApiError,
  apiFetch,
  Badge,
  btnGhost,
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

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const raw = asRecord(await apiFetch('/api/audit?limit=200'));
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
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const filtered = useMemo(() => {
    if (!events) return [];
    const q = query.trim().toLowerCase();
    if (!q) return events;
    return events.filter((e) => [e.actor, e.action, e.target].some((f) => f.toLowerCase().includes(q)));
  }, [events, query]);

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
          <ScrollText className="mx-auto mb-3 h-8 w-8 text-slate-300" aria-hidden />
          <p className="text-slate-300">Audit log API unavailable yet.</p>
          <p className="mt-1 text-slate-300">
            Recorded portal events will appear here once the backend endpoint lands.
          </p>
          <button type="button" onClick={() => void load()} className={`${btnGhost} mt-4`}>
            <RefreshCw className="h-4 w-4" aria-hidden /> Check again
          </button>
        </EmptyState>
      ) : events ? (
        <section aria-labelledby="audit-list-heading" className={panelCls}>
          <div className="flex flex-wrap items-end justify-between gap-3">
            <h2 id="audit-list-heading" className="font-mono text-base font-bold text-slate-100">
              Events{' '}
              <span className="text-slate-300">
                ({filtered.length}
                {query.trim() ? ` of ${events.length}` : ''})
              </span>
            </h2>
            <div className="w-full max-w-xs">
              <Field id="audit-filter" label="Filter by actor, action, or target">
                <div className="relative">
                  <Search
                    className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-300"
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

          {events.length === 0 ? (
            <p className="mt-4 text-sm text-slate-300">No audit events recorded yet.</p>
          ) : filtered.length === 0 ? (
            <p className="mt-4 text-sm text-slate-300">No events match “{query.trim()}”.</p>
          ) : (
            <div className="mt-4 overflow-x-auto">
              <table className="w-full min-w-[760px] text-left text-sm">
                <caption className="sr-only">Portal audit events, newest first</caption>
                <thead>
                  <tr className="border-b border-slate-800 font-mono text-xs uppercase tracking-wider text-slate-300">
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
                  {filtered.map((event) => (
                    <tr
                      key={`${event.ts}-${event.actor}-${event.action}-${event.target || ''}-${event.outcome}`}
                      className="border-b border-slate-800/60 align-top"
                    >
                      <td className="whitespace-nowrap py-3 pr-4 text-slate-300">
                        <span className="block">{formatDate(event.ts)}</span>
                        <span className="block text-xs text-slate-300">{relativeTime(event.ts)}</span>
                      </td>
                      <td className="py-3 pr-4 font-mono text-slate-100">{event.actor || '—'}</td>
                      <td className="py-3 pr-4 font-mono text-slate-200">{event.action || '—'}</td>
                      <td className="break-all py-3 pr-4 text-slate-300">{event.target || '—'}</td>
                      <td className="whitespace-nowrap py-3 pr-4 font-mono text-slate-300">{event.ip || '—'}</td>
                      <td className="py-3">
                        {event.outcome ? (
                          <Badge tone={outcomeTone(event.outcome)}>{event.outcome}</Badge>
                        ) : (
                          <span className="text-slate-300">—</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : null}
    </div>
  );
}
