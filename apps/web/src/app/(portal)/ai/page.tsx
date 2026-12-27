'use client';

import { Check, Copy, ExternalLink, KeyRound, RefreshCw, ShieldAlert, Sparkles } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import {
  apiFetch,
  Badge,
  btnGhost,
  btnPrimary,
  btnSmall,
  CopyButton,
  EmptyState,
  ErrorBanner,
  Field,
  formatDate,
  inputCls,
  PageHeader,
  panelCls,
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
  keys: Array<{
    id: string;
    label: string;
    keyPrefix: string;
    role?: string;
    scopes?: string[];
    maxDailySpendUsd?: number;
    createdAt?: string;
  }>;
  adminConfigured?: boolean;
  degraded?: string[];
  gateway?: {
    reachable: boolean;
    modelCount: number;
    chosenModel?: string;
    localZeroCost?: boolean;
  } | null;
  brainAccess?: boolean;
  brainGroup?: string;
  brainConfigured?: boolean;
  brainPublicUrl?: string;
}

const TIER_DESCRIPTIONS: Record<string, string> = {
  auto: 'Let Switchyard pick per request — balances speed, quality, and cost automatically.',
  'eluvix/fast-local': 'Local models only: fastest replies and zero per-token cost, best for quick questions.',
  'eluvix/code-specialist': 'Routed to code-tuned models: stronger at writing and debugging code, moderate cost.',
  'eluvix/heavy-reasoning': 'Larger reasoning models for hard multi-step problems: slower and pricier per request.',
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
  const agentKeys = useApi<{
    adminConfigured: boolean;
    keys: Array<{
      id: string;
      label: string;
      keyPrefix: string;
      role: string;
      scopes: string[];
      maxDailySpendUsd: number | null;
      spentTodayUsd: number | null;
      createdAt: string | null;
      expiresAt: string | null;
    }>;
    models: string[];
    degraded?: string[];
  }>('/api/ai/keys');
  const [mintLabel, setMintLabel] = useState('');
  const [mintScopes, setMintScopes] = useState<string[]>(['chat']);
  const [mintCap, setMintCap] = useState('');
  const [mintDays, setMintDays] = useState('30');
  const [mintBusy, setMintBusy] = useState(false);
  const [mintedSecret, setMintedSecret] = useState('');

  async function mintAgentKey() {
    setMintBusy(true);
    try {
      const result = await apiFetch<{ key: string; expiryHonored: boolean }>('/api/ai/keys', {
        method: 'POST',
        body: JSON.stringify({
          label: mintLabel.trim(),
          scopes: mintScopes,
          ...(mintCap ? { maxDailySpendUsd: Number(mintCap) } : {}),
          ...(mintDays ? { expiresInDays: Number(mintDays) } : {}),
        }),
      });
      setMintedSecret(result.key);
      toast(
        'success',
        result.expiryHonored
          ? 'Agent key minted — copy it now, it is shown once.'
          : 'Agent key minted (shown once). Note: Eluvix did not confirm an expiry on this key.',
      );
      setMintLabel('');
      await agentKeys.reload();
      await reload();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Mint failed');
    } finally {
      setMintBusy(false);
    }
  }

  async function revokeAgentKey(id: string, label: string) {
    const ok = await confirm({
      title: `Revoke agent key “${label}”?`,
      body: 'Anything using this key stops working immediately. Other keys are unaffected.',
      confirmLabel: 'Revoke key',
    });
    if (!ok) return;
    try {
      await apiFetch(`/api/ai/keys?id=${encodeURIComponent(id)}`, { method: 'DELETE' });
      toast('success', 'Agent key revoked');
      await agentKeys.reload();
      await reload();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Revoke failed');
    }
  }
  const [brainTokenBusy, setBrainTokenBusy] = useState(false);
  const [brainToken, setBrainToken] = useState<{
    token: string;
    tenantId: string;
    rolePreset: string;
    brainUrl: string;
  } | null>(null);
  const [copiedBrainToken, setCopiedBrainToken] = useState(false);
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
    state !== null && tier !== null && memoryOn !== null && (tier !== state.tier || memoryOn !== state.memoryOn);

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

  async function mintBrainToken() {
    setBrainTokenBusy(true);
    setCopiedBrainToken(false);
    try {
      const res = await apiFetch<{
        token: string;
        tenantId: string;
        rolePreset: string;
        brainUrl: string;
      }>('/api/ai/brain-token', { method: 'POST' });
      setBrainToken(res);
      toast('success', `Minted Brain login token for ${res.tenantId}. Copy it now — it is shown once.`);
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to mint Brain token');
    } finally {
      setBrainTokenBusy(false);
    }
  }

  async function copyBrainToken() {
    if (!brainToken) return;
    try {
      await navigator.clipboard.writeText(brainToken.token);
      setCopiedBrainToken(true);
      toast('success', 'Copied Brain token to clipboard.');
      setTimeout(() => setCopiedBrainToken(false), 2500);
    } catch {
      toast('error', 'Clipboard write failed — select and copy the token manually.');
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="ELUVIX SOVEREIGN AI & MEMORY">
        Every user receives an isolated <span className="font-mono text-accent">elx_</span> API key scoped to{' '}
        <span className="font-mono text-ink">{state ? state.eluvixUserId : 'your directory identity'}</span> for private
        memory and Switchyard tier routing.
      </PageHeader>

      {error && <ErrorBanner message={error} onRetry={() => void reload()} />}
      {state && state.adminConfigured === false && (
        <p role="alert" className="rounded-lg border border-warn/50 bg-warn/10 px-4 py-3 text-sm text-warn">
          Eluvix admin key is not configured on the server — key management and gateway status are unavailable. Tier and
          memory preferences below still save to WatchTalk.
        </p>
      )}
      {state?.degraded && state.degraded.length > 0 && (
        <p role="alert" className="rounded-lg border border-warn/50 bg-warn/10 px-4 py-3 text-sm text-warn">
          Degraded: {state.degraded.join(', ')} unreachable — some values below may be stale or missing.
        </p>
      )}

      {loading && !state ? (
        <div className={panelCls}>
          <SkeletonRows rows={5} label="Loading AI settings" />
        </div>
      ) : !state ? (
        <EmptyState>
          Couldn&apos;t load your AI settings — use Retry above. Nothing is shown here rather than guessing your tier or
          memory preference.
        </EmptyState>
      ) : (
        <>
          <section className={panelCls + ' border-emerald-500/30 space-y-4'} aria-label="Eluvix Sovereign Brain access">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="font-mono text-sm font-semibold text-emerald-300 flex items-center gap-2">
                  <KeyRound className="h-4 w-4" aria-hidden />
                  Eluvix Sovereign Brain ({state.brainPublicUrl || 'https://brain.eluvix.com'})
                </h2>
                <p className="text-xs text-slate-300 mt-1">
                  Mint a personal <span className="font-mono text-cyan-300">elx_brain_</span> bearer token to sign into
                  your isolated Brain cockpit. Access is gated by Kaus LDAP group{' '}
                  <span className="font-mono text-slate-100">{state.brainGroup || 'eluvix-brain'}</span>.
                </p>
              </div>
              {state.brainAccess && (
                <div className="flex items-center gap-2">
                  <a
                    href={state.brainPublicUrl || 'https://brain.eluvix.com'}
                    target="_blank"
                    rel="noreferrer"
                    className={btnGhost}
                  >
                    <ExternalLink className="h-3.5 w-3.5" aria-hidden />
                    Open Brain
                  </a>
                  <button
                    type="button"
                    disabled={brainTokenBusy || state.brainConfigured === false}
                    onClick={mintBrainToken}
                    className={btnPrimary}
                  >
                    <KeyRound className="h-3.5 w-3.5" aria-hidden />
                    {brainTokenBusy ? 'Minting…' : 'Mint Brain Token'}
                  </button>
                </div>
              )}
            </div>

            {!state.brainAccess ? (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 flex items-start gap-2.5 text-xs text-amber-200">
                <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5 text-amber-400" aria-hidden />
                <div>
                  <span className="font-semibold">Access restricted:</span> Your directory account is not a member of
                  the <span className="font-mono">{state.brainGroup || 'eluvix-brain'}</span> LDAP group. Ask an
                  administrator to add you to <span className="font-mono">{state.brainGroup || 'eluvix-brain'}</span>{' '}
                  and refresh.
                </div>
              </div>
            ) : brainToken ? (
              <div className="rounded-lg border border-emerald-500/40 bg-slate-950/80 p-3 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-mono text-emerald-300">
                    Tenant: <strong className="text-slate-100">{brainToken.tenantId}</strong> • Role:{' '}
                    <strong className="text-slate-100">{brainToken.rolePreset}</strong> (shown once)
                  </span>
                  <button type="button" onClick={copyBrainToken} className={btnGhost}>
                    {copiedBrainToken ? (
                      <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden />
                    ) : (
                      <Copy className="h-3.5 w-3.5" aria-hidden />
                    )}
                    {copiedBrainToken ? 'Copied' : 'Copy Token'}
                  </button>
                </div>
                <code className="block w-full break-all rounded bg-slate-900 border border-slate-800 px-3 py-2 text-xs font-mono text-cyan-200 select-all">
                  {brainToken.token}
                </code>
                <p className="text-[11px] text-slate-400">
                  Paste this token into &ldquo;Bootstrap / Device Bearer Token&rdquo; at{' '}
                  <a
                    href={brainToken.brainUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="text-cyan-300 underline"
                  >
                    {brainToken.brainUrl}
                  </a>
                  .
                </p>
              </div>
            ) : null}
          </section>

          <div className="grid md:grid-cols-2 gap-5 items-start">
            <section className={panelCls + ' border-accent/25 space-y-4'} aria-label="Routing and memory preferences">
              <h2 className="font-mono text-sm font-semibold text-accent">Default Switchyard Policy</h2>

              <fieldset className="space-y-2">
                <legend className="text-xs font-mono uppercase tracking-wider text-muted mb-1.5">Routing Tier</legend>
                {(state.tiers.length > 0 ? state.tiers : [state.tier]).map((t) => {
                  const id = `ai-tier-${t.replace(/[^a-z0-9]+/gi, '-')}`;
                  return (
                    <div
                      key={t}
                      className={`rounded-lg border p-3 ${
                        tier === t ? 'border-accent/60 bg-accent/5' : 'border-border bg-obsidian/60'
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
                          className="mt-0.5 shrink-0 accent-accent"
                        />
                        <span>
                          <span className="block font-mono text-sm text-ink">{t}</span>
                          <span className="block text-xs text-muted mt-0.5">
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
                    className="mt-0.5 shrink-0 rounded border-border-strong bg-obsidian accent-accent"
                  />
                  <span className="text-sm text-ink">Sync episodic memory &amp; thread summaries to Eluvix</span>
                </label>
                <p className="text-xs text-muted leading-relaxed">
                  What is stored: episodic summaries and thread context from your WatchTalk / AI conversations, scoped
                  to your personal Eluvix user key — not shared with other users. Turning this off stops new syncing.
                  Export/clear of already-stored memory is not available: the Eluvix admin API DeckNexus uses has no
                  memory export or deletion endpoint yet.
                </p>
              </div>

              <button type="button" disabled={saveBusy || !dirty} onClick={savePrefs} className={btnPrimary}>
                {saveBusy ? 'Saving…' : dirty ? 'Save Preferences' : 'Saved'}
              </button>
            </section>

            <section className={panelCls + ' space-y-4'} aria-label="Scoped key and gateway">
              <div className="flex items-center justify-between gap-2">
                <h2 className="font-mono text-sm font-semibold text-ink">Scoped Key &amp; Gateway</h2>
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
                <p className="text-xs text-muted">
                  The server didn&apos;t report gateway status, so we can&apos;t say whether the Eluvix gateway is
                  reachable right now.
                </p>
              )}
              {state.gateway != null && !state.gateway.reachable && (
                <p className="text-xs text-muted">
                  The Eluvix gateway did not respond. AI requests from your watch may fail until it is back.
                </p>
              )}

              <div>
                <h3 className="text-xs font-mono uppercase tracking-wider text-muted mb-2">
                  Active Keys ({state.keys.length})
                </h3>
                {(agentKeys.data?.keys ?? state.keys).length === 0 ? (
                  <p className="text-sm text-muted">
                    No active keys reported. Pair a watch, rotate the key, or mint an agent key below.
                  </p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs font-mono">
                      <caption className="sr-only">Your scoped Eluvix API keys</caption>
                      <thead>
                        <tr className="border-b border-border text-muted">
                          <th scope="col" className="py-2 pr-3 font-medium">
                            Label
                          </th>
                          <th scope="col" className="py-2 pr-3 font-medium">
                            Prefix
                          </th>
                          <th scope="col" className="py-2 pr-3 font-medium">
                            Scopes / role
                          </th>
                          <th scope="col" className="py-2 pr-3 font-medium">
                            Spend today / cap
                          </th>
                          <th scope="col" className="py-2 pr-3 font-medium">
                            Created
                          </th>
                          <th scope="col" className="py-2 font-medium">
                            Action
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border/80">
                        {(agentKeys.data?.keys ?? state.keys).map((k) => {
                          const spent = 'spentTodayUsd' in k ? k.spentTodayUsd : null;
                          const expiresAt = 'expiresAt' in k ? k.expiresAt : null;
                          return (
                            <tr key={k.id}>
                              <td className="py-2 pr-3 text-ink">{k.label || '—'}</td>
                              <td className="py-2 pr-3 text-accent">{k.keyPrefix ? `${k.keyPrefix}…` : '—'}</td>
                              <td className="py-2 pr-3 text-muted">
                                {(k.scopes || []).join(', ') || '—'} / {k.role || 'operator'}
                              </td>
                              <td className="py-2 pr-3 text-muted">
                                {spent != null ? `$${spent.toFixed(2)}` : 'not reported'}
                                {' / '}
                                {k.maxDailySpendUsd != null ? `$${k.maxDailySpendUsd.toFixed(2)}` : 'no cap'}
                                {expiresAt ? ` • expires ${formatDate(expiresAt)}` : ''}
                              </td>
                              <td className="py-2 pr-3 text-muted">{k.createdAt ? formatDate(k.createdAt) : '—'}</td>
                              <td className="py-2">
                                <button
                                  type="button"
                                  onClick={() => void revokeAgentKey(k.id, k.label || k.id)}
                                  className={btnSmall + ' bg-bad/10 hover:bg-bad/25 text-bad border-bad/30'}
                                >
                                  Revoke
                                </button>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              <p className="text-xs text-muted flex items-center gap-1.5">
                <Sparkles className="h-3.5 w-3.5 text-info" aria-hidden />
                Keys are scoped to {state.eluvixUserId}; only prefixes are ever shown here.
              </p>

              {agentKeys.data && agentKeys.data.models.length > 0 && (
                <div>
                  <h3 className="text-xs font-mono uppercase tracking-wider text-muted mb-2">
                    Models ({agentKeys.data.models.length})
                  </h3>
                  <ul className="flex flex-wrap gap-1.5">
                    {agentKeys.data.models.slice(0, 40).map((m) => (
                      <li key={m}>
                        <Badge tone="muted">{m}</Badge>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <div className="border-t border-border pt-4 space-y-3">
                <h3 className="text-xs font-mono uppercase tracking-wider text-muted">Mint agent key</h3>
                <div className="grid grid-cols-2 gap-3">
                  <Field id="mint-label" label="Name">
                    <input
                      id="mint-label"
                      value={mintLabel}
                      onChange={(e) => setMintLabel(e.target.value)}
                      placeholder="e.g. secretary-agent"
                      className={inputCls}
                    />
                  </Field>
                  <Field id="mint-cap" label="Daily cap USD (optional)">
                    <input
                      id="mint-cap"
                      type="number"
                      min="0"
                      step="0.5"
                      value={mintCap}
                      onChange={(e) => setMintCap(e.target.value)}
                      placeholder="default"
                      className={inputCls}
                    />
                  </Field>
                  <Field id="mint-days" label="Expires in days">
                    <input
                      id="mint-days"
                      type="number"
                      min="1"
                      max="365"
                      value={mintDays}
                      onChange={(e) => setMintDays(e.target.value)}
                      className={inputCls}
                    />
                  </Field>
                </div>
                <fieldset className="flex flex-wrap gap-x-5 gap-y-2">
                  <legend className="text-xs font-mono uppercase tracking-wider text-muted mb-1">Scopes</legend>
                  {['chat', 'audio', 'memory', 'tools'].map((scope) => (
                    <label key={scope} className="flex items-center gap-2 text-sm text-ink cursor-pointer min-h-11">
                      <input
                        type="checkbox"
                        checked={mintScopes.includes(scope)}
                        onChange={(e) =>
                          setMintScopes((prev) =>
                            e.target.checked ? [...prev, scope] : prev.filter((x) => x !== scope),
                          )
                        }
                        className="h-4 w-4"
                      />
                      {scope}
                    </label>
                  ))}
                </fieldset>
                <button
                  type="button"
                  disabled={mintBusy || !mintLabel.trim() || mintScopes.length === 0 || state.adminConfigured === false}
                  onClick={mintAgentKey}
                  className={btnPrimary}
                >
                  {mintBusy ? 'Minting…' : 'Mint scoped agent key'}
                </button>
                {mintedSecret && (
                  <div className="rounded-lg bg-obsidian border border-accent/30 p-3 space-y-2">
                    <p className="text-xs font-mono text-warn">Shown once — copy it now.</p>
                    <div className="flex items-center gap-2">
                      <code className="text-xs text-accent-ink break-all flex-1">{mintedSecret}</code>
                      <CopyButton text={mintedSecret} label="Copy agent key" />
                    </div>
                    <button type="button" className={btnGhost} onClick={() => setMintedSecret('')}>
                      Done, hide key
                    </button>
                  </div>
                )}
              </div>
            </section>
          </div>
        </>
      )}
    </div>
  );
}
