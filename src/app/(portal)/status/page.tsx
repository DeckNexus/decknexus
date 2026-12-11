'use client';

import { Activity, RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import {
  Badge,
  btnGhost,
  EmptyState,
  ErrorBanner,
  PageHeader,
  panelCls,
  SkeletonRows,
  usePolling,
} from '@/components/ui';

type Rec = Record<string, unknown>;

interface Dependency {
  name: string;
  ok: boolean | null;
  latencyMs: number | null;
  version: string;
  detail: string;
}

interface StatusData {
  source: string;
  status: string;
  ok: boolean | null;
  version: string;
  commit: string;
  timestamp: string;
  dependencies: Dependency[];
  config: Array<[string, string]>;
}

function asRecord(v: unknown): Rec {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Rec) : {};
}

function str(v: unknown): string {
  return typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean' ? String(v) : '';
}

function displayValue(v: unknown): string {
  if (Array.isArray(v)) return v.map(displayValue).filter(Boolean).join(', ');
  if (v && typeof v === 'object') {
    return Object.entries(v as Rec)
      .map(([k, val]) => `${k}: ${displayValue(val)}`)
      .join(' · ');
  }
  return str(v);
}

/** Flatten a config object one level (features.* etc.) into label/value rows. */
function flattenConfig(v: unknown, prefix = ''): Array<[string, string]> {
  const rows: Array<[string, string]> = [];
  for (const [key, val] of Object.entries(asRecord(v))) {
    const label = prefix ? `${prefix}.${key}` : key;
    if (val && typeof val === 'object' && !Array.isArray(val)) {
      rows.push(...flattenConfig(val, label));
    } else {
      const text = displayValue(val);
      if (text) rows.push([label, text]);
    }
  }
  return rows;
}

function dependencyOk(r: Rec): boolean | null {
  if (typeof r.ok === 'boolean') return r.ok;
  if (typeof r.healthy === 'boolean') return r.healthy;
  if (typeof r.up === 'boolean') return r.up;
  const s = str(r.status ?? r.state).toLowerCase();
  if (!s) return null;
  if (/(ok|up|healthy|ready|connected|pass)/.test(s)) return true;
  if (/(down|fail|error|unhealthy|degraded|unreachable|timeout)/.test(s)) return false;
  return null;
}

function normalizeDependency(name: string, v: unknown): Dependency {
  if (typeof v === 'boolean') return { name, ok: v, latencyMs: null, version: '', detail: '' };
  if (typeof v === 'string') {
    return { name, ok: dependencyOk({ status: v }), latencyMs: null, version: '', detail: v };
  }
  const r = asRecord(v);
  const latency = r.latencyMs ?? r.latency ?? r.durationMs ?? r.responseTimeMs;
  const known = new Set([
    'ok',
    'healthy',
    'up',
    'status',
    'state',
    'latencyMs',
    'latency',
    'durationMs',
    'responseTimeMs',
    'version',
    'error',
    'message',
    'detail',
  ]);
  const extras = Object.entries(r)
    .filter(([k]) => !known.has(k))
    .map(([k, val]) => `${k}: ${displayValue(val)}`)
    .filter((s) => !s.endsWith(': '));
  const detail = [str(r.error ?? r.message ?? r.detail), ...extras].filter(Boolean).join(' · ');
  return {
    name,
    ok: dependencyOk(r),
    latencyMs: typeof latency === 'number' ? latency : null,
    version: str(r.version),
    detail,
  };
}

function normalizeStatus(raw: Rec, source: string): StatusData {
  const depsRaw = asRecord(raw.checks ?? raw.dependencies ?? raw.services ?? raw.deps);
  const dependencies = Object.entries(depsRaw).map(([name, v]) => normalizeDependency(name, v));
  const statusText = str(raw.status ?? raw.state);
  let ok: boolean | null = null;
  if (typeof raw.ok === 'boolean') ok = raw.ok;
  else if (typeof raw.ready === 'boolean') ok = raw.ready;
  else if (statusText) ok = dependencyOk({ status: statusText });
  if (ok === null && dependencies.length > 0) {
    ok = dependencies.every((d) => d.ok !== false);
  }
  const configRows = flattenConfig(raw.config);
  // Surface a few top-level summary fields alongside config when present.
  for (const key of ['authMode', 'service', 'uptime', 'uptimeSeconds', 'environment', 'nodeEnv']) {
    const text = displayValue(raw[key]);
    if (text && !configRows.some(([k]) => k === key)) configRows.push([key, text]);
  }
  return {
    source,
    status: statusText || (ok === true ? 'ok' : ok === false ? 'degraded' : 'unknown'),
    ok,
    version: str(raw.version),
    commit: str(raw.commit ?? raw.revision ?? raw.build),
    timestamp: str(raw.timestamp ?? raw.time ?? raw.checkedAt),
    dependencies,
    config: configRows,
  };
}

async function fetchJson(path: string): Promise<{ status: number; body: Rec | null }> {
  const res = await fetch(path, { headers: { Accept: 'application/json' } });
  const body = (await res.json().catch(() => null)) as Rec | null;
  return { status: res.status, body: body && typeof body === 'object' ? body : null };
}

export default function StatusPage() {
  const [data, setData] = useState<StatusData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [lastChecked, setLastChecked] = useState<Date | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      // Readiness may legitimately answer 503 with a JSON body when a
      // dependency is down — render that body instead of treating it as a
      // fetch failure. Only a missing endpoint (404) falls back to /health.
      let result: { status: number; body: Rec | null } | null = null;
      let source = '/api/health/readiness';
      try {
        result = await fetchJson('/api/health/readiness');
      } catch {
        result = null;
      }
      if (!result || result.status === 404 || !result.body) {
        source = '/api/health';
        result = await fetchJson('/api/health');
      }
      if (!result.body) {
        throw new Error(`Status endpoint returned ${result.status} with no readable body`);
      }
      setData(normalizeStatus(result.body, source));
      setError('');
      setLastChecked(new Date());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load status');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  usePolling(autoRefresh, 30_000, () => void load());

  const degraded =
    data !== null &&
    (data.ok === false || data.dependencies.some((d) => d.ok === false) || /degrad|down|fail/i.test(data.status));

  return (
    <div className="space-y-6">
      <PageHeader
        title="Status"
        actions={
          <>
            <label
              htmlFor="status-auto-refresh"
              className="flex min-h-11 cursor-pointer items-center gap-2 text-xs font-mono text-slate-300"
            >
              <input
                id="status-auto-refresh"
                type="checkbox"
                checked={autoRefresh}
                onChange={(e) => setAutoRefresh(e.target.checked)}
                className="h-4 w-4 accent-cyan-400"
              />
              Auto-refresh (30s)
            </label>
            <button type="button" onClick={() => void load()} disabled={loading} className={btnGhost}>
              <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden />
              Refresh
            </button>
          </>
        }
      >
        Portal readiness: dependency health and latency, build version, and the effective configuration summary.
      </PageHeader>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}

      {loading && !data ? (
        <div className={panelCls}>
          <SkeletonRows label="Loading status" />
        </div>
      ) : !data ? (
        <EmptyState>
          <Activity className="mx-auto mb-3 h-8 w-8 text-slate-300" aria-hidden />
          <p className="text-slate-300">Status is unavailable right now.</p>
          <p className="mt-1 text-slate-300">Neither the readiness nor the health endpoint answered.</p>
        </EmptyState>
      ) : (
        <>
          <section
            aria-labelledby="status-overall-heading"
            className={`${panelCls} ${degraded ? 'border-amber-500/50 shadow-[0_0_30px_rgba(245,158,11,0.12)]' : ''}`}
          >
            <div className="flex flex-wrap items-center gap-3">
              <h2 id="status-overall-heading" className="font-mono text-base font-bold text-slate-100">
                Overall
              </h2>
              {data.ok === true && !degraded ? (
                <Badge tone="ok">{data.status}</Badge>
              ) : degraded ? (
                <Badge tone="warn">{data.status === 'ok' ? 'degraded' : data.status}</Badge>
              ) : (
                <Badge tone="muted">{data.status}</Badge>
              )}
              {data.version && <span className="font-mono text-sm text-slate-300">version {data.version}</span>}
              {data.commit && <span className="font-mono text-xs text-slate-300">commit {data.commit}</span>}
            </div>
            {degraded && (
              <p role="alert" className="mt-3 text-sm text-amber-200">
                One or more dependencies are reporting problems — the portal may be running with reduced functionality.
              </p>
            )}
            <p className="mt-3 text-xs font-mono text-slate-300">
              Source: {data.source}
              {lastChecked ? ` · checked ${lastChecked.toLocaleTimeString()}` : ''}
              {data.timestamp ? ` · server time ${data.timestamp}` : ''}
              {autoRefresh ? ' · auto-refreshing every 30s' : ''}
            </p>
          </section>

          <section aria-labelledby="status-deps-heading" className={panelCls}>
            <h2 id="status-deps-heading" className="font-mono text-base font-bold text-slate-100">
              Dependencies
            </h2>
            {data.dependencies.length === 0 ? (
              <p className="mt-3 text-sm text-slate-300">
                This endpoint does not report per-dependency checks yet — only the overall status above is available.
              </p>
            ) : (
              <div className="mt-4 overflow-x-auto">
                <table className="w-full min-w-[560px] text-left text-sm">
                  <caption className="sr-only">Dependency readiness checks</caption>
                  <thead>
                    <tr className="border-b border-slate-800 font-mono text-xs uppercase tracking-wider text-slate-300">
                      <th scope="col" className="py-2 pr-4">
                        Dependency
                      </th>
                      <th scope="col" className="py-2 pr-4">
                        State
                      </th>
                      <th scope="col" className="py-2 pr-4">
                        Latency
                      </th>
                      <th scope="col" className="py-2 pr-4">
                        Version
                      </th>
                      <th scope="col" className="py-2">
                        Detail
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.dependencies.map((dep) => (
                      <tr
                        key={dep.name}
                        className={`border-b border-slate-800/60 align-top ${dep.ok === false ? 'bg-rose-500/5' : ''}`}
                      >
                        <td className="py-3 pr-4 font-mono text-slate-100">{dep.name}</td>
                        <td className="py-3 pr-4">
                          {dep.ok === true ? (
                            <Badge tone="ok">ok</Badge>
                          ) : dep.ok === false ? (
                            <Badge tone="bad">down</Badge>
                          ) : (
                            <Badge tone="muted">unknown</Badge>
                          )}
                        </td>
                        <td className="py-3 pr-4 font-mono text-slate-200">
                          {dep.latencyMs !== null ? `${Math.round(dep.latencyMs)} ms` : '—'}
                        </td>
                        <td className="py-3 pr-4 font-mono text-slate-300">{dep.version || '—'}</td>
                        <td className={`break-all py-3 ${dep.ok === false ? 'text-rose-200' : 'text-slate-300'}`}>
                          {dep.detail || '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {data.config.length > 0 && (
            <section aria-labelledby="status-config-heading" className={panelCls}>
              <h2 id="status-config-heading" className="font-mono text-base font-bold text-slate-100">
                Configuration summary
              </h2>
              <dl className="mt-4 grid gap-x-8 gap-y-3 sm:grid-cols-2">
                {data.config.map(([key, value]) => (
                  <div
                    key={key}
                    className="flex flex-wrap items-baseline justify-between gap-2 border-b border-slate-800/60 pb-2"
                  >
                    <dt className="font-mono text-xs uppercase tracking-wider text-slate-300">{key}</dt>
                    <dd className="break-all font-mono text-sm text-slate-100">{value}</dd>
                  </div>
                ))}
              </dl>
            </section>
          )}
        </>
      )}
    </div>
  );
}
