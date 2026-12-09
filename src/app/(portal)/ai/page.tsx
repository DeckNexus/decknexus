'use client';

import { useEffect, useState } from 'react';
import { Sparkles, RefreshCw, CheckCircle2 } from 'lucide-react';

interface AiState {
  eluvixUserId: string;
  tier: string;
  memoryOn: boolean;
  tiers: string[];
  keySetOnWatchTalk: boolean;
  keys: Array<{ id: string; label: string; keyPrefix: string; maxDailySpendUsd?: number }>;
  gateway?: { reachable: boolean; modelCount: number; chosenModel?: string; localZeroCost?: boolean } | null;
}

export default function AiSettingsPage() {
  const [state, setState] = useState<AiState | null>(null);
  const [tier, setTier] = useState('auto');
  const [memoryOn, setMemoryOn] = useState(true);
  const [statusMsg, setStatusMsg] = useState('');

  async function load() {
    const res = await fetch('/api/ai');
    if (res.ok) {
      const data: AiState = await res.json();
      setState(data);
      setTier(data.tier);
      setMemoryOn(data.memoryOn);
    }
  }

  useEffect(() => {
    load().catch(() => undefined);
  }, []);

  async function savePrefs() {
    setStatusMsg('');
    const res = await fetch('/api/ai', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tier, memoryOn }),
    });
    const d = await res.json();
    setStatusMsg(res.ok ? 'Saved Switchyard tier & sovereign memory preference.' : d.error || 'Save failed');
    if (res.ok) await load();
  }

  async function rotateKey() {
    setStatusMsg('');
    const res = await fetch('/api/ai', { method: 'POST' });
    const d = await res.json();
    setStatusMsg(res.ok ? `Rotated scoped Eluvix key (${d.keyPrefix}...) and pushed to WatchTalk.` : d.error || 'Rotate failed');
    if (res.ok) await load();
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-mono font-bold text-cyan-300 flex items-center gap-2.5">
          <Sparkles className="h-6 w-6 text-violet-400" />
          ELUVIX SOVEREIGN AI &amp; MEMORY
        </h1>
        <p className="text-sm text-slate-400 mt-1">
          Every user receives an isolated <span className="font-mono text-cyan-300">elx_</span> API key scoped to <span className="font-mono">{state?.eluvixUserId || 'ldap:user'}</span> for private memory and Switchyard tier routing.
        </p>
      </div>

      {statusMsg && (
        <div className="p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          {statusMsg}
        </div>
      )}

      <div className="grid md:grid-cols-2 gap-5">
        <div className="rounded-2xl bg-[#0c111d] border border-cyan-500/25 p-5 space-y-4">
          <h2 className="font-mono text-sm font-semibold text-cyan-300">Default Switchyard Policy</h2>
          <div className="space-y-1.5">
            <label className="block text-xs font-mono uppercase text-slate-400">Routing Tier</label>
            <select
              value={tier}
              onChange={(e) => setTier(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 font-mono text-sm text-slate-100"
            >
              {(state?.tiers || ['auto', 'eluvix/fast-local', 'eluvix/code-specialist', 'eluvix/heavy-reasoning', 'eluvix/frontier-verified']).map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          </div>
          <label className="flex items-center gap-2.5 text-sm font-mono text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={memoryOn}
              onChange={(e) => setMemoryOn(e.target.checked)}
              className="rounded border-slate-600 bg-slate-950"
            />
            Sync episodic memory &amp; thread summaries to Eluvix
          </label>
          <button
            type="button"
            onClick={savePrefs}
            className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-mono text-xs font-bold cursor-pointer"
          >
            Save Preferences
          </button>
        </div>

        <div className="rounded-2xl bg-[#0c111d] border border-slate-800 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="font-mono text-sm font-semibold text-slate-200">Scoped Key &amp; Gateway</h2>
            <button
              type="button"
              onClick={rotateKey}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 hover:border-violet-400/50 font-mono text-xs text-violet-300 cursor-pointer"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Rotate Key
            </button>
          </div>
          <div className="text-xs font-mono text-slate-400 space-y-1.5">
            <div>WatchTalk Key Linked: <span className="text-slate-200">{state?.keySetOnWatchTalk ? 'Yes' : 'Not yet'}</span></div>
            <div>
              Gateway:{' '}
              <span className={state?.gateway?.reachable ? 'text-emerald-300' : 'text-slate-400'}>
                {state?.gateway?.reachable
                  ? `Live (${state.gateway.modelCount} models • ${state.gateway.chosenModel || 'local'})`
                  : 'Standby / Unconfigured'}
              </span>
            </div>
            <div>Active Keys: <span className="text-slate-200">{state?.keys.length ?? 0}</span></div>
          </div>
        </div>
      </div>
    </div>
  );
}
