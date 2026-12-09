'use client';

import { useEffect, useState } from 'react';
import { Watch, Plus, Trash2, Smartphone, KeyRound, Copy, Check } from 'lucide-react';

interface WatchDevice {
  device_id: string;
  label: string;
  platform: string;
  device_model: string;
  created_at: string;
  last_seen_at?: string | null;
}

interface TenantView {
  user_id: string;
  suspended: boolean;
  eluvix_tier: string;
  eluvix_key_set: boolean;
  devices: WatchDevice[];
}

interface PairingResult {
  pairing: { code: string; expires_at: string; ttl_seconds: number; user_id: string };
  gatewayHost: string;
  tailnetWsUrl: string;
  wanWsUrl: string;
  eluvixKeyMinted?: { id: string; keyPrefix: string };
  qrDataUrl: string;
}

export default function WatchesPage() {
  const [tenant, setTenant] = useState<TenantView | null>(null);
  const [pairing, setPairing] = useState<PairingResult | null>(null);
  const [phoneCmd, setPhoneCmd] = useState<string | null>(null);
  const [deviceLabel, setDeviceLabel] = useState('Wear OS Watch');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);

  async function refresh() {
    const res = await fetch('/api/watches');
    const data = await res.json();
    if (!res.ok) setError(data.error || 'Failed to load watches');
    else setTenant(data.tenant);
  }

  useEffect(() => {
    refresh().catch(() => setError('WatchTalk server unavailable'));
  }, []);

  async function mintPairing() {
    setBusy(true);
    setError('');
    try {
      const res = await fetch('/api/watches', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceLabel }),
      });
      const data = await res.json();
      if (!res.ok) setError(data.error || 'Failed to generate pairing code');
      else setPairing(data);
    } finally {
      setBusy(false);
    }
  }

  async function revokeDevice(id: string) {
    setError('');
    const res = await fetch(`/api/watches/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      setError(d.error || 'Failed to revoke watch');
      return;
    }
    await refresh();
  }

  async function mintPhoneKey() {
    setError('');
    const res = await fetch('/api/watches/phone-key', { method: 'POST' });
    const data = await res.json();
    if (!res.ok) setError(data.error || 'Headscale key minting failed');
    else setPhoneCmd(data.command);
  }

  async function copyText(text: string) {
    await navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-mono font-bold text-cyan-300 flex items-center gap-2.5">
            <Watch className="h-6 w-6 text-cyan-400" />
            WATCHTALK &amp; WEARABLES
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Generate a single-use 6-character code to provision Headscale Mesh and Axonwall WAN Edge onto your Wear OS watch.
          </p>
        </div>
        <button
          type="button"
          onClick={mintPhoneKey}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-mono bg-slate-900 border border-slate-700 hover:border-cyan-400/50 text-slate-200 cursor-pointer"
        >
          <Smartphone className="h-4 w-4 text-violet-400" />
          Mint Phone Headscale Key
        </button>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/40 text-xs font-mono text-rose-200">
          {error}
        </div>
      )}

      {phoneCmd && (
        <div className="rounded-xl bg-[#0c111d] border border-violet-500/30 p-4 space-y-2">
          <div className="text-xs font-mono uppercase tracking-wider text-violet-300">
            Companion Phone Headscale Command (30 min TTL)
          </div>
          <div className="flex items-center justify-between gap-2 p-2.5 rounded bg-slate-950 border border-slate-800 font-mono text-xs text-cyan-200 overflow-x-auto">
            <span>{phoneCmd}</span>
            <button type="button" onClick={() => copyText(phoneCmd)} className="shrink-0 text-slate-400 hover:text-white cursor-pointer">
              {copied ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
            </button>
          </div>
        </div>
      )}

      <div className="rounded-2xl bg-[#0c111d] border border-cyan-500/25 p-5 space-y-4">
        <div className="flex flex-wrap items-end gap-3">
          <div className="flex-1 min-w-[200px]">
            <label className="block text-xs font-mono uppercase tracking-wider text-slate-400 mb-1">
              Device Label
            </label>
            <input
              type="text"
              value={deviceLabel}
              onChange={(e) => setDeviceLabel(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm font-mono text-slate-100"
            />
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={mintPairing}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-mono text-sm font-bold cursor-pointer"
          >
            <Plus className="h-4 w-4" />
            {busy ? 'Generating...' : 'Pair New Watch'}
          </button>
        </div>

        {pairing && (
          <div className="grid md:grid-cols-[220px_1fr] gap-5 pt-4 border-t border-slate-800 items-center">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src={pairing.qrDataUrl} alt="Watch pairing QR" className="rounded-xl border border-cyan-500/30 w-[220px] h-[220px]" />
            <div className="space-y-3 font-mono">
              <div>
                <div className="text-xs text-slate-400 uppercase">Step 1 on Watch: Settings → Pair Watch → Pair with Code</div>
                <div className="text-3xl font-bold tracking-widest text-cyan-300 mt-1">{pairing.pairing.code}</div>
              </div>
              <div className="grid sm:grid-cols-2 gap-2 text-xs">
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-slate-500">Gateway Host</div>
                  <div className="text-slate-200 truncate">{pairing.gatewayHost}</div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-slate-500">Expires</div>
                  <div className="text-slate-200">{pairing.pairing.ttl_seconds}s</div>
                </div>
              </div>
              {pairing.eluvixKeyMinted && (
                <div className="text-xs text-emerald-300 flex items-center gap-1.5">
                  <KeyRound className="h-3.5 w-3.5" />
                  Provisioned scoped Eluvix key ({pairing.eluvixKeyMinted.keyPrefix}...)
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      <div className="rounded-2xl bg-[#0c111d] border border-slate-800 overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
          <span className="font-mono text-sm font-semibold text-slate-200">Paired Devices</span>
          <span className="text-xs font-mono text-slate-400">{tenant?.devices.length ?? 0} total</span>
        </div>
        <div className="divide-y divide-slate-800/80">
          {!tenant?.devices.length ? (
            <div className="p-6 text-sm font-mono text-slate-500 text-center">
              No watches paired yet. Click &ldquo;Pair New Watch&rdquo; above to get started.
            </div>
          ) : (
            tenant.devices.map((dev) => (
              <div key={dev.device_id} className="px-5 py-3.5 flex items-center justify-between gap-4">
                <div>
                  <div className="font-mono text-sm text-slate-100">{dev.label}</div>
                  <div className="text-xs font-mono text-slate-500">
                    {dev.platform || 'watch'} {dev.device_model ? `• ${dev.device_model}` : ''} • {dev.device_id}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => revokeDevice(dev.device_id)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono text-rose-300 bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 cursor-pointer"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Revoke
                </button>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
