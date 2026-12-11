'use client';

import { useEffect, useRef, useState } from 'react';
import { KeyRound, Pencil, Plus, Smartphone, Trash2, Watch } from 'lucide-react';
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
  formatCountdown,
  formatDate,
  inputCls,
  panelCls,
  PageHeader,
  relativeTime,
  SkeletonRows,
  useApi,
  useConfirm,
  useCountdown,
  usePolling,
  useToast,
} from '@/components/ui';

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

function isOnline(dev: WatchDevice): boolean {
  if (!dev.last_seen_at) return false;
  const t = Date.parse(dev.last_seen_at);
  return !Number.isNaN(t) && Date.now() - t <= 5 * 60_000;
}

export default function WatchesPage() {
  const toast = useToast();
  const confirm = useConfirm();
  const { data, loading, error, reload } = useApi<{ tenant: TenantView }>('/api/watches');
  const tenant = data?.tenant ?? null;

  const [pairing, setPairing] = useState<PairingResult | null>(null);
  const [phoneCmd, setPhoneCmd] = useState<string | null>(null);
  const [deviceLabel, setDeviceLabel] = useState('Wear OS Watch');
  const [mintBusy, setMintBusy] = useState(false);
  const [phoneBusy, setPhoneBusy] = useState(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [draftLabel, setDraftLabel] = useState('');
  const [renameBusy, setRenameBusy] = useState(false);

  const countdown = useCountdown(pairing?.pairing.expires_at);
  const pairingExpired = countdown === 0;
  // Device count at mint time; an increase while polling means the watch paired.
  const baselineCount = useRef<number | null>(null);

  usePolling(Boolean(pairing) && !pairingExpired, 5000, () => {
    void reload();
  });

  useEffect(() => {
    if (!pairing || baselineCount.current === null || !tenant) return;
    if (tenant.devices.length > baselineCount.current) {
      baselineCount.current = null;
      setPairing(null);
      toast('success', 'Watch paired successfully — it now appears in your paired devices.');
    }
  }, [pairing, tenant, toast]);

  async function mintPairing() {
    setMintBusy(true);
    try {
      const result = await apiFetch<PairingResult>('/api/watches', {
        method: 'POST',
        body: JSON.stringify({ deviceLabel: deviceLabel.trim() || 'Wear OS Watch' }),
      });
      baselineCount.current = tenant?.devices.length ?? 0;
      setPairing(result);
      toast('success', 'Pairing code generated — enter it on your watch before it expires.');
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to generate pairing code');
    } finally {
      setMintBusy(false);
    }
  }

  async function mintPhoneKey() {
    setPhoneBusy(true);
    try {
      const result = await apiFetch<{ command: string }>('/api/watches/phone-key', { method: 'POST' });
      setPhoneCmd(result.command);
      toast('success', 'Phone Headscale key minted — run the command before it expires.');
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Headscale key minting failed');
    } finally {
      setPhoneBusy(false);
    }
  }

  async function revokeDevice(dev: WatchDevice) {
    const ok = await confirm({
      title: `Revoke “${dev.label || dev.device_id}”?`,
      body: 'This watch will lose its WatchTalk pairing and will need a new pairing code to reconnect.',
      confirmLabel: 'Revoke watch',
    });
    if (!ok) return;
    setRevokingId(dev.device_id);
    try {
      await apiFetch(`/api/watches/${encodeURIComponent(dev.device_id)}`, { method: 'DELETE' });
      toast('success', `Revoked ${dev.label || dev.device_id}.`);
      await reload();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to revoke watch');
    } finally {
      setRevokingId(null);
    }
  }

  async function saveRename(dev: WatchDevice) {
    const label = draftLabel.trim();
    if (!label) {
      toast('error', 'Label cannot be empty.');
      return;
    }
    setRenameBusy(true);
    try {
      // Defensive: rename endpoint may not exist on older servers (404).
      await apiFetch(`/api/watches/${encodeURIComponent(dev.device_id)}`, {
        method: 'PATCH',
        body: JSON.stringify({ label }),
      });
      toast('success', `Renamed watch to “${label}”.`);
      setEditingId(null);
      await reload();
    } catch (err) {
      // Keep the inline editor open so the typed label isn't lost.
      toast(
        'error',
        err instanceof Error
          ? `Rename failed: ${err.message}`
          : 'Rename failed — this server may not support renaming yet.',
      );
    } finally {
      setRenameBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="WATCHTALK & WEARABLES"
        actions={
          <button type="button" onClick={mintPhoneKey} disabled={phoneBusy} className={btnGhost}>
            <Smartphone className="h-4 w-4 text-violet-400" aria-hidden />
            {phoneBusy ? 'Minting…' : 'Mint Phone Headscale Key'}
          </button>
        }
      >
        Generate a single-use 6-character code to provision Headscale Mesh and Axonwall WAN Edge onto
        your Wear OS watch.
      </PageHeader>

      {tenant && (
        <div className="flex flex-wrap items-center gap-2" aria-label="Tenant status">
          {tenant.suspended ? (
            <Badge tone="bad">Tenant suspended</Badge>
          ) : (
            <Badge tone="ok">Tenant active</Badge>
          )}
          <Badge tone="info">Eluvix tier: {tenant.eluvix_tier || 'not reported'}</Badge>
          {tenant.eluvix_key_set ? (
            <Badge tone="ok">Eluvix key linked</Badge>
          ) : (
            <Badge tone="warn">Eluvix key not linked yet</Badge>
          )}
          <span className="text-xs font-mono text-slate-300">{tenant.user_id}</span>
        </div>
      )}

      {error && <ErrorBanner message={error} onRetry={() => void reload()} />}

      {phoneCmd && (
        <div className="rounded-xl bg-[#0a0f1d]/90 border border-violet-500/30 p-4 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="text-xs font-mono uppercase tracking-wider text-violet-300">
              Companion Phone Headscale Command (30 min TTL)
            </div>
            <button
              type="button"
              onClick={() => setPhoneCmd(null)}
              className={btnSmall + ' bg-slate-900 border-slate-700 text-slate-300'}
            >
              Dismiss
            </button>
          </div>
          <div className="flex items-center gap-2 p-2.5 rounded bg-slate-950 border border-slate-800 font-mono text-xs text-cyan-200">
            <span className="flex-1 overflow-x-auto whitespace-nowrap">{phoneCmd}</span>
            <CopyButton text={phoneCmd} label="Copy phone Headscale command" />
          </div>
        </div>
      )}

      <div className={panelCls + ' border-cyan-500/25 space-y-4'}>
        <div className="flex flex-wrap items-end gap-3">
          <div className="flex-1 min-w-[200px]">
            <Field id="watch-device-label" label="Device Label">
              <input
                id="watch-device-label"
                type="text"
                value={deviceLabel}
                onChange={(e) => setDeviceLabel(e.target.value)}
                className={inputCls}
              />
            </Field>
          </div>
          <button type="button" disabled={mintBusy || !tenant} onClick={mintPairing} className={btnPrimary}>
            <Plus className="h-4 w-4" aria-hidden />
            {mintBusy ? 'Generating…' : 'Pair New Watch'}
          </button>
        </div>

        {pairing && (
          <div className="grid md:grid-cols-[220px_1fr] gap-5 pt-4 border-t border-slate-800 items-center">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src={pairing.qrDataUrl}
              alt="Watch pairing QR code"
              className="rounded-xl border border-cyan-500/30 w-[220px] h-[220px]"
            />
            <div className="space-y-3 font-mono">
              <div>
                <div className="text-xs text-slate-300 uppercase">
                  Step 1 on Watch: Settings → Pair Watch → Pair with Code
                </div>
                <div className="flex items-center gap-3 mt-1">
                  <span className="text-3xl font-bold tracking-widest text-cyan-300">
                    {pairing.pairing.code}
                  </span>
                  <CopyButton text={pairing.pairing.code} label="Copy pairing code" />
                  {countdown !== null &&
                    (pairingExpired ? (
                      <Badge tone="bad">Code expired — mint a new one</Badge>
                    ) : (
                      <Badge tone={countdown < 60 ? 'warn' : 'info'}>
                        Expires in {formatCountdown(countdown)}
                      </Badge>
                    ))}
                </div>
                {!pairingExpired && (
                  <p className="text-xs text-slate-300 mt-1" aria-live="polite">
                    Waiting for your watch to pair — this page checks every 5 seconds.
                  </p>
                )}
              </div>
              <div className="grid sm:grid-cols-2 gap-2 text-xs">
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-slate-300">Gateway Host</div>
                  <div className="flex items-center gap-1 text-slate-200">
                    <span className="flex-1 truncate">{pairing.gatewayHost}</span>
                    <CopyButton text={pairing.gatewayHost} label="Copy gateway host" />
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-slate-300">Expires</div>
                  <div className="text-slate-200">
                    {countdown !== null ? formatCountdown(countdown) : `${pairing.pairing.ttl_seconds}s`}
                    <span className="text-slate-300"> ({formatDate(pairing.pairing.expires_at)})</span>
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-slate-300">Tailnet WebSocket</div>
                  <div className="flex items-center gap-1 text-slate-200">
                    <span className="flex-1 truncate">{pairing.tailnetWsUrl}</span>
                    <CopyButton text={pairing.tailnetWsUrl} label="Copy tailnet WebSocket URL" />
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-slate-300">WAN WebSocket</div>
                  <div className="flex items-center gap-1 text-slate-200">
                    <span className="flex-1 truncate">{pairing.wanWsUrl}</span>
                    <CopyButton text={pairing.wanWsUrl} label="Copy WAN WebSocket URL" />
                  </div>
                </div>
              </div>
              {pairing.eluvixKeyMinted && (
                <div className="text-xs text-emerald-300 flex items-center gap-1.5">
                  <KeyRound className="h-3.5 w-3.5" aria-hidden />
                  Provisioned scoped Eluvix key ({pairing.eluvixKeyMinted.keyPrefix}…)
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      <section className="rounded-xl bg-[#0a0f1d]/90 border border-slate-800 overflow-hidden" aria-label="Paired devices">
        <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
          <span className="font-mono text-sm font-semibold text-slate-200 flex items-center gap-2">
            <Watch className="h-4 w-4 text-cyan-400" aria-hidden /> Paired Devices
          </span>
          <span className="text-xs font-mono text-slate-300">
            {tenant ? `${tenant.devices.length} total` : '—'}
          </span>
        </div>

        {loading && !tenant ? (
          <SkeletonRows rows={3} label="Loading paired watches" />
        ) : !tenant ? (
          <div className="p-6 text-sm font-mono text-slate-300 text-center">
            Couldn&apos;t load your watches — use Retry above. This doesn&apos;t mean you have none
            paired.
          </div>
        ) : tenant.devices.length === 0 ? (
          <div className="p-4">
            <EmptyState>
              No watches paired yet. Click &ldquo;Pair New Watch&rdquo; above to get started.
            </EmptyState>
          </div>
        ) : (
          <ul className="divide-y divide-slate-800/80">
            {tenant.devices.map((dev) => {
              const online = isOnline(dev);
              const editing = editingId === dev.device_id;
              return (
                <li key={dev.device_id} className="px-5 py-3.5 flex flex-wrap items-center justify-between gap-4">
                  <div className="min-w-0 flex-1">
                    {editing ? (
                      <div className="flex flex-wrap items-end gap-2">
                        <div className="min-w-[180px]">
                          <Field id={`rename-${dev.device_id}`} label="Watch label">
                            <input
                              id={`rename-${dev.device_id}`}
                              type="text"
                              value={draftLabel}
                              autoFocus
                              onChange={(e) => setDraftLabel(e.target.value)}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter') void saveRename(dev);
                                if (e.key === 'Escape') setEditingId(null);
                              }}
                              className={inputCls}
                            />
                          </Field>
                        </div>
                        <button
                          type="button"
                          disabled={renameBusy}
                          onClick={() => void saveRename(dev)}
                          className={btnPrimary}
                        >
                          {renameBusy ? 'Saving…' : 'Save'}
                        </button>
                        <button
                          type="button"
                          disabled={renameBusy}
                          onClick={() => setEditingId(null)}
                          className={btnGhost}
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-sm text-slate-100">{dev.label || dev.device_id}</span>
                        {online ? (
                          <Badge tone="ok">Online</Badge>
                        ) : dev.last_seen_at ? (
                          <Badge tone="muted">Offline</Badge>
                        ) : (
                          <Badge tone="muted">Never seen</Badge>
                        )}
                        <button
                          type="button"
                          aria-label={`Rename ${dev.label || dev.device_id}`}
                          onClick={() => {
                            setEditingId(dev.device_id);
                            setDraftLabel(dev.label || '');
                          }}
                          className={btnSmall + ' bg-slate-900 border-slate-700 text-slate-300'}
                        >
                          <Pencil className="h-3.5 w-3.5" aria-hidden /> Rename
                        </button>
                      </div>
                    )}
                    <div className="text-xs font-mono text-slate-300 mt-1">
                      {dev.platform || 'watch'}
                      {dev.device_model ? ` • ${dev.device_model}` : ''} • {dev.device_id}
                    </div>
                    <div className="text-xs font-mono text-slate-300">
                      Paired{' '}
                      <span className="text-slate-300" title={formatDate(dev.created_at)}>
                        {relativeTime(dev.created_at)}
                      </span>{' '}
                      • Last seen{' '}
                      <span className="text-slate-300" title={formatDate(dev.last_seen_at)}>
                        {relativeTime(dev.last_seen_at)}
                      </span>
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={revokingId === dev.device_id}
                    onClick={() => void revokeDevice(dev)}
                    className="inline-flex items-center gap-1.5 px-3 py-2 min-h-11 rounded-lg text-xs font-mono text-rose-300 bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 disabled:opacity-50 cursor-pointer focus-visible:outline-2 focus-visible:outline-rose-300"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden />
                    {revokingId === dev.device_id ? 'Revoking…' : 'Revoke'}
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
