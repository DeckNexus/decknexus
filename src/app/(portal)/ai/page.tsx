'use client';

import { useEffect, useRef, useState } from 'react';
import { Download, Eraser, RefreshCw, Sparkles } from 'lucide-react';
import {
  apiFetch,
  Badge,
  btnGhost,
  btnPrimary,
  EmptyState,
  ErrorBanner,
  panelCls,
  PageHeader,
  SkeletonRows,
  useApi,
  useConfirm,
  useToast,
} from '@/components/ui';

interface AiState {
  eluvixUserId: string;
  tier: string;
  memoryOn: boolean;
  tiers: string[];
  keySetOnWatchTalk: boolean;
  keys: Array<{ id: string; label: string; keyPrefix: string; maxDailySpendUsd?: number }>;
  gateway?: {
    reachable: boolean;
    modelCount: number;
    chosenModel?: string;
    localZeroCost?: boolean;
  } | null;
}

const TIER_DESCRIPTIONS: Record<string, string> = {
  auto: 'Let Switchyard pick per request — balances speed, quality, and cost automatically.',
  'eluvix/fast-local':
    'Local models only: fastest replies and zero per-token cost, best for quick questions.',
  'eluvix/code-specialist':
    'Routed to code-tuned models: stronger at writing and debugging code, moderate cost.',
  'eluvix/heavy-reasoning':
    'Larger reasoning models for hard multi-step problems: slower and pricier per request.',
  'eluvix/frontier-verified':
    'Top frontier models with verification passes: highest quality, highest cost and latency.',
};

export default function AiSettingsPage() {
  const toast = useToast();
  const confirm = useConfirm();
  const { data: state, loading, error, reload } = useApi<AiState>('/api/ai');

  // Local edits, seeded from the server — never from invented defaults.
  const [tier, setTier] = useState<string | null>(null);
  const [memoryOn, setMemoryOn] = useState<boolean | null>(null);
  const [saveBusy, setSaveBusy] = useState(false);
  const [rotateBusy, setRotateBusy] = useState(false);
  const [exportBusy, setExportBusy] = useState(false);
  const [clearBusy, setClearBusy] = useState(false);
  const lastSynced = useRef<string | null>(null);

  useEffect(() => {
    if (!state) return;
    const serverKey = `${state.tier}|${state.memoryOn}`;
    if (lastSynced.current !== serverKey) {
      lastSynced.current = serverKey;
      setTier(state.tier);
      setMemoryOn(state.memoryOn);
    }
  }, [state]);

  const dirty =
    state !== null && tier !== null && memoryOn !== null &&
    (tier !== state.tier || memoryOn !== state.memoryOn);

  async function savePrefs() {
    if (tier === null || memoryOn === null) return;
    setSaveBusy(true);
    try {
      await apiFetch('/api/ai', {
        method: 'PUT',
        body: JSON.stringify({ tier, memoryOn }),
      });
      toast('success', 'Saved Switchyard tier & sovereign memory preference.');
      await reload();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Save failed');
    } finally {
      setSaveBusy(false);
    }
  }

  async function rotateKey() {
    const ok = await confirm({
      title: 'Rotate your Eluvix key?',
      body: 'A new scoped key is minted and pushed to WatchTalk. The old key stops working, so anything else using it will need the new one.',
      confirmLabel: 'Rotate key',
    });
    if (!ok) return;
    setRotateBusy(true);
    try {
      const d = await apiFetch<{ keyPrefix?: string }>('/api/ai', { method: 'POST' });
      toast(
        'success',
        d.keyPrefix
          ? `Rotated scoped Eluvix key (${d.keyPrefix}…) and pushed to WatchTalk.`
          : 'Rotated scoped Eluvix key and pushed to WatchTalk.',
      );
      await reload();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Rotate failed');
    } finally {
      setRotateBusy(false);
    }
  }

  async function exportMemory() {
    setExportBusy(true);
    try {
      // Defensive: export endpoint may not exist on older servers (404).
      const data = await apiFetch<unknown>('/api/ai/memory/export');
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'eluvix-memory-export.json';
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast('success', 'Memory export downloaded as JSON.');
    } catch (err) {
      toast(
        'error',
        err instanceof Error
          ? `Memory export failed: ${err.message}`
          : 'Memory export is not available on this server yet.',
      );
    } finally {
      setExportBusy(false);
    }
  }

  async function clearMemory() {
    const ok = await confirm({
      title: 'Clear all synced memory?',
      body: 'This permanently deletes your episodic summaries and thread context stored in Eluvix under your user key. This cannot be undone — consider exporting first.',
      confirmLabel: 'Clear memory',
      typeToConfirm: 'CLEAR',
    });
    if (!ok) return;
    setClearBusy(true);
    try {
      // Defensive: clear endpoint may not exist on older servers (404).
      await apiFetch('/api/ai/memory', {
        method: 'POST',
        body: JSON.stringify({ action: 'clear' }),
      });
      toast('success', 'Synced memory cleared.');
      await reload();
    } catch (err) {
      toast(
        'error',
        err instanceof Error
          ? `Memory clear failed: ${err.message}`
          : 'Memory clear is not available on this server yet.',
      );
    } finally {
      setClearBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="ELUVIX SOVEREIGN AI & MEMORY">
        Every user receives an isolated <span className="font-mono text-cyan-300">elx_</span> API key
        scoped to{' '}
        <span className="font-mono text-slate-200">
          {state ? state.eluvixUserId : 'your directory identity'}
        </span>{' '}
        for private memory and Switchyard tier routing.
      </PageHeader>

      {error && <ErrorBanner message={error} onRetry={() => void reload()} />}

      {loading && !state ? (
        <div className={panelCls}>
          <SkeletonRows rows={5} label="Loading AI settings" />
        </div>
      ) : !state ? (
        <EmptyState>
          Couldn&apos;t load your AI settings — use Retry above. Nothing is shown here rather than
          guessing your tier or memory preference.
        </EmptyState>
      ) : (
        <>
          <div className="grid md:grid-cols-2 gap-5 items-start">
            <section className={panelCls + ' border-cyan-500/25 space-y-4'} aria-label="Routing and memory preferences">
              <h2 className="font-mono text-sm font-semibold text-cyan-300">
                Default Switchyard Policy
              </h2>

              <fieldset className="space-y-2">
                <legend className="text-xs font-mono uppercase tracking-wider text-slate-300 mb-1.5">
                  Routing Tier
                </legend>
                {(state.tiers.length > 0 ? state.tiers : [state.tier]).map((t) => {
                  const id = `ai-tier-${t.replace(/[^a-z0-9]+/gi, '-')}`;
                  return (
                    <div
                      key={t}
                      className={`rounded-lg border p-3 ${
                        tier === t ? 'border-cyan-400/60 bg-cyan-500/5' : 'border-slate-800 bg-slate-950/60'
                      }`}
                    >
                      <label htmlFor={id} className="flex items-start gap-2.5 cursor-pointer">
                        <input
                          id={id}
                          type="radio"
                          name="ai-tier"
                          value={t}
                          checked={tier === t}
                          onChange={() => setTier(t)}
                          className="mt-0.5 shrink-0 accent-cyan-400"
                        />
                        <span>
                          <span className="block font-mono text-sm text-slate-100">{t}</span>
                          <span className="block text-xs text-slate-300 mt-0.5">
                            {TIER_DESCRIPTIONS[t] ?? 'Server-provided routing tier.'}
                          </span>
                        </span>
                      </label>
                    </div>
                  );
                })}
              </fieldset>

              <div className="space-y-2 pt-1">
                <label htmlFor="ai-memory-on" className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    id="ai-memory-on"
                    type="checkbox"
                    checked={memoryOn ?? state.memoryOn}
                    onChange={(e) => setMemoryOn(e.target.checked)}
                    className="mt-0.5 shrink-0 rounded border-slate-600 bg-slate-950 accent-cyan-400"
                  />
                  <span className="text-sm font-mono text-slate-200">
                    Sync episodic memory &amp; thread summaries to Eluvix
                  </span>
                </label>
                <p className="text-xs text-slate-300 leading-relaxed">
                  What is stored: episodic summaries and thread context from your WatchTalk / AI
                  conversations, scoped to your personal Eluvix user key — not shared with other
                  users. Turning this off stops new syncing; use Export or Clear below to take a
                  copy or delete what is already stored.
                </p>
                <div className="flex flex-wrap gap-2">
                  <button type="button" disabled={exportBusy} onClick={exportMemory} className={btnGhost}>
                    <Download className="h-4 w-4" aria-hidden />
                    {exportBusy ? 'Exporting…' : 'Export memory'}
                  </button>
                  <button
                    type="button"
                    disabled={clearBusy}
                    onClick={clearMemory}
                    className={btnGhost + ' hover:border-rose-400/50 text-rose-300'}
                  >
                    <Eraser className="h-4 w-4" aria-hidden />
                    {clearBusy ? 'Clearing…' : 'Clear memory'}
                  </button>
                </div>
              </div>

              <button
                type="button"
                disabled={saveBusy || !dirty}
                onClick={savePrefs}
                className={btnPrimary}
              >
                {saveBusy ? 'Saving…' : dirty ? 'Save Preferences' : 'Saved'}
              </button>
            </section>

            <section className={panelCls + ' space-y-4'} aria-label="Scoped key and gateway">
              <div className="flex items-center justify-between gap-2">
                <h2 className="font-mono text-sm font-semibold text-slate-200">
                  Scoped Key &amp; Gateway
                </h2>
                <button type="button" disabled={rotateBusy} onClick={rotateKey} className={btnGhost}>
                  <RefreshCw className="h-3.5 w-3.5" aria-hidden />
                  {rotateBusy ? 'Rotating…' : 'Rotate Key'}
                </button>
              </div>

              <div className="flex flex-wrap gap-2">
                {state.keySetOnWatchTalk ? (
                  <Badge tone="ok">WatchTalk key linked</Badge>
                ) : (
                  <Badge tone="warn">WatchTalk key not linked yet</Badge>
                )}
                {state.gateway == null ? (
                  <Badge tone="muted">Gateway status unknown</Badge>
                ) : state.gateway.reachable ? (
                  <Badge tone="ok">
                    Gateway live — {state.gateway.modelCount} models
                    {state.gateway.chosenModel ? ` • ${state.gateway.chosenModel}` : ''}
                  </Badge>
                ) : (
                  <Badge tone="bad">Gateway unreachable</Badge>
                )}
                {state.gateway?.localZeroCost && <Badge tone="info">Local zero-cost route</Badge>}
              </div>
              {state.gateway == null && (
                <p className="text-xs text-slate-300">
                  The server didn&apos;t report gateway status, so we can&apos;t say whether the
                  Eluvix gateway is reachable right now.
                </p>
              )}
              {state.gateway != null && !state.gateway.reachable && (
                <p className="text-xs text-slate-300">
                  The Eluvix gateway did not respond. AI requests from your watch may fail until it
                  is back.
                </p>
              )}

              <div>
                <h3 className="text-xs font-mono uppercase tracking-wider text-slate-300 mb-2">
                  Active Keys ({state.keys.length})
                </h3>
                {state.keys.length === 0 ? (
                  <p className="text-sm font-mono text-slate-300">
                    No active keys reported. Pair a watch or rotate the key to provision one.
                  </p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs font-mono">
                      <caption className="sr-only">Your scoped Eluvix API keys</caption>
                      <thead>
                        <tr className="border-b border-slate-800 text-slate-300">
                          <th scope="col" className="py-2 pr-3 font-medium">Label</th>
                          <th scope="col" className="py-2 pr-3 font-medium">Prefix</th>
                          <th scope="col" className="py-2 font-medium">Daily spend cap</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/80">
                        {state.keys.map((k) => (
                          <tr key={k.id}>
                            <td className="py-2 pr-3 text-slate-200">{k.label || '—'}</td>
                            <td className="py-2 pr-3 text-cyan-300">{k.keyPrefix}…</td>
                            <td className="py-2 text-slate-300">
                              {k.maxDailySpendUsd != null
                                ? `$${k.maxDailySpendUsd.toFixed(2)} / day`
                                : 'No cap reported'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              <p className="text-xs text-slate-300 flex items-center gap-1.5">
                <Sparkles className="h-3.5 w-3.5 text-violet-400" aria-hidden />
                Keys are scoped to {state.eluvixUserId}; only prefixes are ever shown here.
              </p>
            </section>
          </div>
        </>
      )}
    </div>
  );
}
