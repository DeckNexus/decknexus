'use client';

import { useCallback, useEffect, useState } from 'react';
import { Copy, Check, KeyRound, Plus, RefreshCw, Trash2, Wifi, WifiOff } from 'lucide-react';
import type { HeadscaleNode } from '@/lib/headscale';

interface PreAuthResult {
  command: string;
  qrDataUrl: string;
  preAuthKey: { key: string; expiration?: string };
}

export default function DecksPage() {
  const [nodes, setNodes] = useState<HeadscaleNode[]>([]);
  const [headscaleUrl, setHeadscaleUrl] = useState('');
  const [maxDevices, setMaxDevices] = useState(10);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [mkey, setMkey] = useState('');
  const [registering, setRegistering] = useState(false);

  const [preAuth, setPreAuth] = useState<PreAuthResult | null>(null);
  const [generatingKey, setGeneratingKey] = useState(false);
  const [copied, setCopied] = useState(false);

  const loadDecks = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await fetch('/api/decks');
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load decks');
      setNodes(data.nodes || []);
      setHeadscaleUrl(data.headscalePublicUrl || '');
      setMaxDevices(data.maxDevicesPerUser || 10);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load decks');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadDecks();
  }, [loadDecks]);

  async function generatePreAuthKey() {
    setGeneratingKey(true);
    setError('');
    try {
      const res = await fetch('/api/decks/preauth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reusable: false, ephemeral: false, ttlMinutes: 60 }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to create pre-auth key');
      setPreAuth(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create pre-auth key');
    } finally {
      setGeneratingKey(false);
    }
  }

  async function registerByKey(e: React.FormEvent) {
    e.preventDefault();
    if (!mkey.trim()) return;
    setRegistering(true);
    setError('');
    try {
      const res = await fetch('/api/decks/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ key: mkey.trim() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Registration failed');
      setMkey('');
      await loadDecks();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed');
    } finally {
      setRegistering(false);
    }
  }

  async function deleteDeck(id: string) {
    setError('');
    const res = await fetch(`/api/decks/${id}`, { method: 'DELETE' });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      setError(data.error || 'Failed to remove device');
      return;
    }
    await loadDecks();
  }

  function copyCommand() {
    if (!preAuth?.command) return;
    navigator.clipboard.writeText(preAuth.command).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="font-mono text-2xl font-bold text-cyan-300">MY DECKS</h1>
          <p className="text-sm text-slate-400">
            Register laptops, phones, and workstations onto{' '}
            <span className="font-mono text-cyan-200">{headscaleUrl || 'your Headscale mesh'}</span>.
          </p>
        </div>
        <button
          type="button"
          onClick={loadDecks}
          className="flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-mono bg-slate-900 border border-slate-700 hover:border-cyan-400/50 text-slate-200 cursor-pointer"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-rose-500/10 border border-rose-500/40 text-xs font-mono text-rose-200">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <section className="rounded-xl bg-[#0a0f1d]/90 border border-cyan-500/25 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="font-mono text-sm font-semibold text-cyan-200 flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-cyan-400" />
              1-Click Pre-Auth Key
            </h2>
            <span className="text-[11px] font-mono text-slate-500">Single-use • 60m TTL</span>
          </div>
          <p className="text-xs text-slate-400">
            Generate an ephemeral registration command and QR code to join a new device without
            exposing your password.
          </p>
          <button
            type="button"
            onClick={generatePreAuthKey}
            disabled={generatingKey}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-mono text-xs font-bold cursor-pointer"
          >
            <Plus className="h-4 w-4" />
            {generatingKey ? 'Minting Key...' : 'Generate Registration Command'}
          </button>

          {preAuth && (
            <div className="rounded-lg bg-slate-950/90 border border-cyan-500/30 p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <code className="text-xs text-cyan-200 break-all">{preAuth.command}</code>
                <button
                  type="button"
                  onClick={copyCommand}
                  className="shrink-0 p-2 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 cursor-pointer"
                  title="Copy command"
                >
                  {copied ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
                </button>
              </div>
              {preAuth.qrDataUrl && (
                <div className="flex justify-center pt-1">
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img
                    src={preAuth.qrDataUrl}
                    alt="Device registration QR code"
                    className="rounded-lg border border-cyan-500/30"
                    width={180}
                    height={180}
                  />
                </div>
              )}
            </div>
          )}
        </section>

        <section className="rounded-xl bg-[#0a0f1d]/90 border border-violet-500/25 p-5 space-y-4">
          <h2 className="font-mono text-sm font-semibold text-violet-200">
            Register via Machine Key (mkey)
          </h2>
          <p className="text-xs text-slate-400">
            Already ran <code className="text-violet-300">tailscale up --login-server=...</code>?
            Paste the <code className="text-violet-300">mkey:...</code> token or full registration
            command below.
          </p>
          <form onSubmit={registerByKey} className="space-y-3">
            <textarea
              rows={3}
              value={mkey}
              onChange={(e) => setMkey(e.target.value)}
              placeholder="mkey:0123456789abcdef... or headscale nodes register --key mkey:..."
              className="w-full p-3 rounded-lg bg-slate-950/90 border border-slate-700 focus:border-violet-400 focus:outline-none text-xs font-mono text-slate-100"
            />
            <button
              type="submit"
              disabled={registering || !mkey.trim()}
              className="px-4 py-2 rounded-lg bg-violet-500 hover:bg-violet-400 disabled:opacity-50 text-slate-950 font-mono text-xs font-bold cursor-pointer"
            >
              {registering ? 'Registering...' : 'Bind Device to Account'}
            </button>
          </form>
        </section>
      </div>

      <section className="rounded-xl bg-[#0a0f1d]/90 border border-slate-800 overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
          <h2 className="font-mono text-sm font-semibold text-slate-200">
            Registered Devices ({nodes.length} / {maxDevices})
          </h2>
        </div>
        {loading ? (
          <div className="p-8 text-center text-xs font-mono text-slate-500">Scanning mesh...</div>
        ) : nodes.length === 0 ? (
          <div className="p-8 text-center text-xs font-mono text-slate-500">
            No devices registered yet. Generate a Pre-Auth Key above to connect your first deck.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-900/70 text-slate-400 uppercase text-[11px]">
                <tr>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Device</th>
                  <th className="px-4 py-3">Mesh IPs</th>
                  <th className="px-4 py-3">Tags</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {nodes.map((node) => (
                  <tr key={node.id} className="hover:bg-slate-900/40">
                    <td className="px-4 py-3">
                      {node.online ? (
                        <span className="inline-flex items-center gap-1.5 text-emerald-400">
                          <Wifi className="h-3.5 w-3.5" /> Online
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-slate-500">
                          <WifiOff className="h-3.5 w-3.5" /> Offline
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3 font-semibold text-slate-100">{node.givenName || node.name}</td>
                    <td className="px-4 py-3 text-cyan-300">{node.ipAddresses.join(', ') || '—'}</td>
                    <td className="px-4 py-3 text-violet-300">
                      {node.validTags.length > 0 ? node.validTags.join(', ') : '—'}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        type="button"
                        onClick={() => deleteDeck(node.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-500/10 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30 cursor-pointer"
                      >
                        <Trash2 className="h-3 w-3" />
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
