'use client';

/**
 * My Decks / fleet view — Plan I §6.1 (device drawer), §6.2 (pre-auth key
 * management), §6.3 (confirm/toast/states), §6.6 (a11y/mobile cards),
 * §7.5 (search/filter/sort/pagination/bulk/stale/CSV).
 */

import {
  Ban,
  ChevronDown,
  ChevronRight,
  Download,
  KeyRound,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Wifi,
  WifiOff,
} from 'lucide-react';
import { Fragment, useEffect, useMemo, useState } from 'react';
import { QrCode } from '@/components/QrCode';
import {
  apiFetch,
  Badge,
  btnGhost,
  btnPrimary,
  btnSmall,
  CopyButton,
  EmptyState,
  ErrorBanner,
  expiryInfo,
  Field,
  formatCountdown,
  formatDate,
  inputCls,
  PageHeader,
  panelCls,
  relativeTime,
  SkeletonRows,
  useApi,
  useConfirm,
  useCountdown,
  useToast,
} from '@/components/ui';
import type { HeadscaleNode, HeadscalePreAuthKey } from '@/lib/headscale';

type Node = HeadscaleNode & {
  advertisedRoutes?: string[];
  approvedRoutes?: string[];
  routes?: Array<{ prefix: string; enabled?: boolean; advertised?: boolean }>;
};
interface DecksData {
  nodes: Node[];
  preAuthKeys?: Array<Partial<HeadscalePreAuthKey> & { id: string }>;
  headscalePublicUrl: string;
  maxDevicesPerUser: number;
  isAdmin: boolean;
  magicDnsSuffix?: string;
}
interface PreAuthResult {
  command: string;
  qrDataUrl: string;
  preAuthKey: { key?: string; expiration?: string };
}

const PAGE_SIZE = 25;
const TTL_OPTIONS = [
  { label: '15 minutes', minutes: 15 },
  { label: '1 hour', minutes: 60 },
  { label: '24 hours', minutes: 60 * 24 },
  { label: '7 days (admin)', minutes: 60 * 24 * 7 },
  { label: '30 days (admin)', minutes: 60 * 24 * 30 },
];

function tagsOf(n: Node): string[] {
  return Array.from(new Set([...(n.forcedTags || []), ...(n.validTags || [])]));
}
function isQuarantined(n: Node): boolean {
  return tagsOf(n).includes('tag:quarantined');
}
function routesOf(n: Node): { advertised: string[]; approved: string[] } {
  if (n.advertisedRoutes || n.approvedRoutes)
    return { advertised: n.advertisedRoutes || [], approved: n.approvedRoutes || [] };
  if (n.routes)
    return {
      advertised: n.routes.filter((r) => r.advertised !== false).map((r) => r.prefix),
      approved: n.routes.filter((r) => r.enabled).map((r) => r.prefix),
    };
  return { advertised: [], approved: [] };
}

export default function DecksPage() {
  const toast = useToast();
  const confirm = useConfirm();
  const [showAll, setShowAll] = useState(false);
  const { data, loading, error, reload } = useApi<DecksData>(showAll ? '/api/decks?all=1' : '/api/decks');
  const dns = useApi<{ magicDnsSuffix?: string }>('/api/dns');
  const nodes = useMemo(() => data?.nodes || [], [data]);
  const isAdmin = Boolean(data?.isAdmin);
  const suffix = data?.magicDnsSuffix || dns.data?.magicDnsSuffix || '';

  // fleet tooling state
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<'all' | 'online' | 'offline' | 'quarantined' | 'stale30' | 'stale90'>('all');
  const [sort, setSort] = useState<'name' | 'lastSeen' | 'expiry' | 'owner'>('name');
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [expanded, setExpanded] = useState<string | null>(null);

  // enrollment state
  const [mkey, setMkey] = useState('');
  const [registering, setRegistering] = useState(false);
  const [preAuth, setPreAuth] = useState<PreAuthResult | null>(null);
  const [generatingKey, setGeneratingKey] = useState(false);
  const [ttl, setTtl] = useState(60);
  const [ephemeral, setEphemeral] = useState(false);
  const [reusable, setReusable] = useState(false);
  const [aclTags, setAclTags] = useState('');
  const [acceptRoutes, setAcceptRoutes] = useState(true);
  const [acceptDns, setAcceptDns] = useState(true);
  const [keyLabel, setKeyLabel] = useState('');
  const [keyPurpose, setKeyPurpose] = useState('');
  const [bulkCount, setBulkCount] = useState(1);
  const [bulkKeys, setBulkKeys] = useState<Array<{ id: string; key: string; command: string; expiration?: string }>>(
    [],
  );
  const keyLabels = useApi<{ labels: Record<string, { label: string; purpose: string }> }>('/api/inbox/key-labels');

  const PRESETS: Record<string, { label: string; apply: () => void }> = {
    axonwall: {
      label: 'Axonwall router',
      apply: () => {
        setTtl(60 * 24);
        setEphemeral(false);
        setReusable(false);
        setAclTags(isAdmin ? 'tag:axonwall-router' : '');
        setAcceptRoutes(false);
        setAcceptDns(false);
        setKeyLabel('Axonwall router');
        setKeyPurpose('Subnet router / exit node enrollment');
      },
    },
    server: {
      label: 'Server',
      apply: () => {
        setTtl(isAdmin ? 60 * 24 * 7 : 60);
        setEphemeral(false);
        setReusable(false);
        setAclTags(isAdmin ? 'tag:server' : '');
        setAcceptRoutes(true);
        setAcceptDns(true);
        setKeyLabel('Server');
        setKeyPurpose('Always-on server enrollment');
      },
    },
    ci: {
      label: 'CI runner',
      apply: () => {
        setTtl(60);
        setEphemeral(true);
        setReusable(isAdmin);
        setAclTags(isAdmin ? 'tag:ci' : '');
        setAcceptRoutes(true);
        setAcceptDns(false);
        setKeyLabel('CI runner');
        setKeyPurpose('Ephemeral CI job enrollment');
      },
    },
    phone: {
      label: 'Phone / watch',
      apply: () => {
        setTtl(60);
        setEphemeral(false);
        setReusable(false);
        setAclTags('');
        setAcceptRoutes(true);
        setAcceptDns(true);
        setKeyLabel('Phone / watch');
        setKeyPurpose('Mobile device — use authkey + login server in the app');
      },
    },
  };
  const countdown = useCountdown(preAuth?.preAuthKey?.expiration);

  // biome-ignore lint/correctness/useExhaustiveDependencies: deps are intentional triggers to reset pagination
  useEffect(() => setPage(0), [query, filter, showAll]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const staleMs = filter === 'stale30' ? 30 : filter === 'stale90' ? 90 : 0;
    const list = nodes.filter((n) => {
      if (filter === 'online' && !n.online) return false;
      if (filter === 'offline' && n.online) return false;
      if (filter === 'quarantined' && !isQuarantined(n)) return false;
      if (staleMs) {
        const t = n.lastSeen ? Date.parse(n.lastSeen) : 0;
        if (n.online || Date.now() - t < staleMs * 86_400_000) return false;
      }
      if (!q) return true;
      return [n.givenName, n.name, n.user, ...n.ipAddresses, ...tagsOf(n)].join(' ').toLowerCase().includes(q);
    });
    const by = {
      name: (a: Node, b: Node) => (a.givenName || a.name).localeCompare(b.givenName || b.name),
      owner: (a: Node, b: Node) => (a.user || '').localeCompare(b.user || ''),
      lastSeen: (a: Node, b: Node) => Date.parse(b.lastSeen || '') - Date.parse(a.lastSeen || ''),
      expiry: (a: Node, b: Node) => (Date.parse(a.expiry || '') || Infinity) - (Date.parse(b.expiry || '') || Infinity),
    }[sort];
    return [...list].sort(by);
  }, [nodes, query, filter, sort]);

  const pageCount = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  const pageNodes = filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);
  const staleCount = nodes.filter(
    (n) => !n.online && Date.now() - (n.lastSeen ? Date.parse(n.lastSeen) : 0) > 30 * 86_400_000,
  ).length;

  async function act(fn: () => Promise<unknown>, success: string) {
    try {
      await fn();
      toast('success', success);
      await reload();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Action failed');
    }
  }

  async function nodeAction(node: Node, action: 'quarantine' | 'unquarantine' | 'block' | 'expire') {
    const name = node.givenName || node.name;
    if (action === 'block') {
      if (
        !(await confirm({
          title: `Block ${name}?`,
          body: 'The device key is expired and the node quarantined. It must re-authenticate to return.',
          confirmLabel: 'Block device',
          typeToConfirm: 'BLOCK',
        }))
      )
        return;
    } else if (action === 'expire') {
      if (
        !(await confirm({
          title: `Expire key for ${name}?`,
          body: 'Forces re-authentication on next connection.',
          confirmLabel: 'Expire key',
        }))
      )
        return;
    } else if (action === 'quarantine') {
      if (
        !(await confirm({
          title: `Quarantine ${name}?`,
          body: 'Access is suspended until an admin releases the device.',
          confirmLabel: 'Quarantine',
        }))
      )
        return;
    }
    await act(
      () => apiFetch(`/api/decks/${node.id}`, { method: 'PATCH', body: JSON.stringify({ action }) }),
      `${name}: ${action} done`,
    );
  }

  async function deleteDeck(node: Node) {
    const name = node.givenName || node.name;
    if (
      !(await confirm({
        title: `Revoke ${name}?`,
        body: 'The device is removed from the mesh permanently. This cannot be undone.',
        confirmLabel: 'Revoke device',
        typeToConfirm: 'REVOKE',
      }))
    )
      return;
    await act(() => apiFetch(`/api/decks/${node.id}`, { method: 'DELETE' }), `${name} revoked`);
  }

  async function renameDeck(node: Node, name: string) {
    await act(
      () => apiFetch(`/api/decks/${node.id}`, { method: 'PATCH', body: JSON.stringify({ action: 'rename', name }) }),
      `Renamed to ${name}`,
    );
  }

  async function bulk(action: 'quarantine' | 'revoke' | 'expire') {
    const ids = [...selected];
    if (!ids.length) return;
    if (
      !(await confirm({
        title: `${action} ${ids.length} device(s)?`,
        confirmLabel: `${action} ${ids.length}`,
        typeToConfirm: action === 'revoke' ? 'REVOKE' : undefined,
      }))
    )
      return;
    await act(async () => {
      try {
        await apiFetch('/api/decks/bulk', { method: 'POST', body: JSON.stringify({ action, ids }) });
      } catch (err) {
        // Bulk endpoint may not exist yet — fall back to per-device calls.
        if ((err as { status?: number }).status !== 404) throw err;
        for (const id of ids) {
          if (action === 'revoke') await apiFetch(`/api/decks/${id}`, { method: 'DELETE' });
          else await apiFetch(`/api/decks/${id}`, { method: 'PATCH', body: JSON.stringify({ action }) });
        }
      }
      setSelected(new Set());
    }, `${action} applied to ${ids.length} device(s)`);
  }

  function exportCsv() {
    const rows = [
      ['id', 'name', 'owner', 'online', 'ips', 'tags', 'lastSeen', 'expiry', 'createdAt'],
      ...filtered.map((n) => [
        n.id,
        n.givenName || n.name,
        n.user || '',
        String(n.online),
        n.ipAddresses.join(' '),
        tagsOf(n).join(' '),
        n.lastSeen || '',
        n.expiry || '',
        n.createdAt || '',
      ]),
    ];
    const csv = rows.map((r) => r.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(',')).join('\n');
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'decknexus-devices.csv';
    a.click();
    URL.revokeObjectURL(url);
  }

  async function mintOne() {
    const tags = aclTags
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean);
    return apiFetch<PreAuthResult & { preAuthKey: { id?: string; key?: string; expiration?: string } }>(
      '/api/decks/preauth',
      {
        method: 'POST',
        body: JSON.stringify({
          reusable: isAdmin && reusable,
          ephemeral,
          ttlMinutes: ttl,
          ...(tags.length ? { aclTags: tags } : {}),
        }),
      },
    );
  }

  async function saveLabel(keyId?: string) {
    if (!keyId || (!keyLabel.trim() && !keyPurpose.trim())) return;
    await apiFetch('/api/inbox/key-labels', {
      method: 'POST',
      body: JSON.stringify({ keyId, label: keyLabel.trim(), purpose: keyPurpose.trim() }),
    }).catch(() => undefined);
    void keyLabels.reload();
  }

  async function generatePreAuthKey() {
    setGeneratingKey(true);
    try {
      if (bulkCount > 1) {
        const minted: typeof bulkKeys = [];
        for (let i = 0; i < bulkCount; i++) {
          const result = await mintOne();
          minted.push({
            id: result.preAuthKey.id || String(i + 1),
            key: result.preAuthKey.key || '',
            command: result.command + (acceptRoutes ? ' --accept-routes' : '') + (acceptDns ? ' --accept-dns' : ''),
            expiration: result.preAuthKey.expiration,
          });
          await saveLabel(result.preAuthKey.id);
        }
        setBulkKeys(minted);
        setPreAuth(null);
        toast('success', `${minted.length} pre-auth keys minted — download the CSV now, keys are shown once`);
      } else {
        const result = await mintOne();
        setPreAuth(result);
        setBulkKeys([]);
        await saveLabel(result.preAuthKey.id);
        toast('success', 'Pre-auth key minted — shown once, copy it now');
      }
      void reload();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to create pre-auth key');
    } finally {
      setGeneratingKey(false);
    }
  }

  function downloadBulkCsv() {
    const rows = [
      ['id', 'label', 'authkey', 'command', 'expiration'],
      ...bulkKeys.map((k) => [k.id, keyLabel, k.key, k.command, k.expiration || '']),
    ];
    const csv = rows.map((r) => r.map((c) => `"${String(c).replace(/"/g, '""')}"`).join(',')).join('\n');
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'decknexus-preauth-keys.csv';
    a.click();
    URL.revokeObjectURL(url);
  }

  const command = preAuth
    ? preAuth.command + (acceptRoutes ? ' --accept-routes' : '') + (acceptDns ? ' --accept-dns' : '')
    : '';

  async function revokeKey(id: string) {
    if (
      !(await confirm({
        title: 'Revoke this pre-auth key?',
        body: 'Unused keys stop working immediately.',
        confirmLabel: 'Revoke key',
      }))
    )
      return;
    await act(
      () => apiFetch(`/api/decks/preauth/revoke?id=${encodeURIComponent(id)}`, { method: 'DELETE' }),
      'Pre-auth key revoked',
    );
  }

  async function registerByKey(e: React.FormEvent) {
    e.preventDefault();
    if (!mkey.trim()) return;
    setRegistering(true);
    try {
      await apiFetch('/api/decks/register', { method: 'POST', body: JSON.stringify({ key: mkey.trim() }) });
      setMkey('');
      toast('success', 'Device bound to your account');
      await reload();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Registration failed');
    } finally {
      setRegistering(false);
    }
  }

  const outstanding = (data?.preAuthKeys || []).filter((k) => !k.used);

  return (
    <div className="space-y-6">
      <PageHeader
        title={showAll ? 'ALL MESH DEVICES' : 'MY DECKS'}
        actions={
          <>
            {isAdmin && (
              <button type="button" onClick={() => setShowAll((p) => !p)} aria-pressed={showAll} className={btnGhost}>
                {showAll ? 'Viewing: All Fleet Devices' : 'View All Mesh Devices'}
              </button>
            )}
            <button type="button" onClick={() => void reload()} className={btnGhost}>
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden /> Refresh
            </button>
          </>
        }
      >
        Register laptops, phones, and workstations onto{' '}
        <span className="font-mono text-accent-ink">{data?.headscalePublicUrl || 'your Headscale mesh'}</span>.
      </PageHeader>

      <ErrorBanner message={error} onRetry={() => void reload()} />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <section className={panelCls + ' border-accent/25 space-y-4'} aria-labelledby="preauth-h">
          <h2 id="preauth-h" className="font-mono text-sm font-semibold text-accent-ink flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-accent" aria-hidden /> Pre-Auth Key
          </h2>
          <Field id="preset" label="Enrollment preset">
            <select
              id="preset"
              defaultValue=""
              onChange={(e) => {
                const preset = PRESETS[e.target.value];
                if (preset) preset.apply();
              }}
              className={inputCls}
            >
              <option value="">Custom…</option>
              {Object.entries(PRESETS).map(([value, preset]) => (
                <option key={value} value={value}>
                  {preset.label}
                </option>
              ))}
            </select>
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field id="key-label" label="Key label">
              <input
                id="key-label"
                value={keyLabel}
                onChange={(e) => setKeyLabel(e.target.value)}
                placeholder="e.g. office router"
                className={inputCls}
              />
            </Field>
            <Field id="key-purpose" label="Purpose">
              <input
                id="key-purpose"
                value={keyPurpose}
                onChange={(e) => setKeyPurpose(e.target.value)}
                placeholder="What is this key for?"
                className={inputCls}
              />
            </Field>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <Field id="ttl" label="Lifetime">
              <select id="ttl" value={ttl} onChange={(e) => setTtl(Number(e.target.value))} className={inputCls}>
                {TTL_OPTIONS.filter((o) => isAdmin || o.minutes <= 60).map((o) => (
                  <option key={o.minutes} value={o.minutes}>
                    {o.label}
                  </option>
                ))}
              </select>
            </Field>
            <Field id="acl-tags" label="ACL tags (optional)" hint="Comma-separated, e.g. tag:ci">
              <input
                id="acl-tags"
                value={aclTags}
                onChange={(e) => setAclTags(e.target.value)}
                placeholder="tag:ci"
                className={inputCls}
              />
            </Field>
          </div>
          <div className="flex flex-wrap gap-x-5 gap-y-2 text-sm text-ink">
            <label className="flex items-center gap-2 cursor-pointer min-h-11">
              <input
                type="checkbox"
                checked={ephemeral}
                onChange={(e) => setEphemeral(e.target.checked)}
                className="h-4 w-4"
              />
              Ephemeral (CI/containers)
            </label>
            {isAdmin && (
              <label className="flex items-center gap-2 cursor-pointer min-h-11">
                <input
                  type="checkbox"
                  checked={reusable}
                  onChange={(e) => setReusable(e.target.checked)}
                  className="h-4 w-4"
                />
                Reusable (admin)
              </label>
            )}
            <label className="flex items-center gap-2 cursor-pointer min-h-11">
              <input
                type="checkbox"
                checked={acceptRoutes}
                onChange={(e) => setAcceptRoutes(e.target.checked)}
                className="h-4 w-4"
              />
              --accept-routes
            </label>
            <label className="flex items-center gap-2 cursor-pointer min-h-11">
              <input
                type="checkbox"
                checked={acceptDns}
                onChange={(e) => setAcceptDns(e.target.checked)}
                className="h-4 w-4"
              />
              --accept-dns
            </label>
          </div>
          <div className="flex flex-wrap items-end gap-3">
            <button type="button" onClick={generatePreAuthKey} disabled={generatingKey} className={btnPrimary}>
              <Plus className="h-4 w-4" aria-hidden />
              {generatingKey
                ? 'Minting Key…'
                : bulkCount > 1
                  ? `Mint ${bulkCount} keys`
                  : 'Generate Registration Command'}
            </button>
            <Field id="bulk-count" label="Bulk count">
              <input
                id="bulk-count"
                type="number"
                min={1}
                max={25}
                value={bulkCount}
                onChange={(e) => setBulkCount(Math.min(25, Math.max(1, Number(e.target.value) || 1)))}
                className={inputCls + ' !w-24'}
              />
            </Field>
          </div>
          {bulkKeys.length > 0 && (
            <div className="rounded-lg bg-obsidian/90 border border-accent/30 p-4 space-y-2">
              <p className="text-sm text-ink">
                {bulkKeys.length} keys minted. They are shown once — download the CSV before leaving this page.
              </p>
              <button type="button" onClick={downloadBulkCsv} className={btnGhost}>
                <Download className="h-4 w-4" aria-hidden /> Download keys CSV
              </button>
              <ul className="text-xs font-mono text-muted space-y-1">
                {bulkKeys.map((k) => (
                  <li key={k.id} className="flex items-center gap-2">
                    <span className="truncate flex-1">
                      #{k.id} {k.key.slice(0, 16)}…
                    </span>
                    <CopyButton text={k.key} label={`Copy auth key ${k.id} only`} />
                  </li>
                ))}
              </ul>
            </div>
          )}
          {preAuth && (
            <div className="rounded-lg bg-obsidian/90 border border-accent/30 p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <code className="text-xs text-accent-ink break-all">{command}</code>
                <CopyButton text={command} label="Copy registration command" />
              </div>
              {countdown !== null && (
                <p className="text-xs font-mono text-muted" aria-live="polite">
                  Key{' '}
                  {countdown > 0 ? (
                    <>
                      expires in <span className="text-warn">{formatCountdown(countdown)}</span>
                    </>
                  ) : (
                    <span className="text-bad">expired — mint a new one</span>
                  )}
                </p>
              )}
              {preAuth.preAuthKey.key && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-mono text-muted truncate">
                      Auth key only: <span className="text-accent-ink">{preAuth.preAuthKey.key.slice(0, 24)}…</span>
                    </span>
                    <CopyButton text={preAuth.preAuthKey.key} label="Copy auth key only" />
                  </div>
                  {data?.headscalePublicUrl && (
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-mono text-muted truncate">
                        Login server: <span className="text-accent-ink">{data.headscalePublicUrl}</span>
                      </span>
                      <CopyButton text={data.headscalePublicUrl} label="Copy login server" />
                    </div>
                  )}
                  <p className="text-xs text-muted">
                    On phones: paste login server + auth key separately in the Tailscale app.
                  </p>
                </div>
              )}
              <div className="flex justify-center pt-1">
                <QrCode text={command} label="Device registration QR code (encodes the command above)" />
              </div>
            </div>
          )}
          {outstanding.length > 0 && (
            <div className="pt-2 border-t border-border">
              <h3 className="text-xs font-mono uppercase tracking-wider text-muted mb-2">
                Outstanding keys ({outstanding.length})
              </h3>
              <ul className="space-y-1.5">
                {outstanding.map((k) => (
                  <li key={k.id} className="flex flex-wrap items-center gap-2 text-xs font-mono text-muted">
                    <span className="text-ink">#{k.id}</span>
                    {keyLabels.data?.labels[k.id]?.label && (
                      <span className="text-accent-ink">{keyLabels.data.labels[k.id].label}</span>
                    )}
                    {keyLabels.data?.labels[k.id]?.purpose && (
                      <span className="text-faint">({keyLabels.data.labels[k.id].purpose})</span>
                    )}
                    {k.reusable && <Badge tone="info">reusable</Badge>}
                    {k.ephemeral && <Badge tone="muted">ephemeral</Badge>}
                    {(k.aclTags || []).map((t) => (
                      <Badge key={t} tone="muted">
                        {t}
                      </Badge>
                    ))}
                    <span>created {relativeTime(k.createdAt)}</span>
                    <span className={expiryInfo(k.expiration).level === 'bad' ? 'text-bad' : ''}>
                      {expiryInfo(k.expiration).label}
                    </span>
                    <button
                      type="button"
                      onClick={() => revokeKey(k.id)}
                      className={btnSmall + ' ml-auto bg-bad/10 hover:bg-bad/25 text-bad border-bad/30'}
                    >
                      Revoke
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>

        <section className={panelCls + ' border-info/25 space-y-4'} aria-labelledby="mkey-h">
          <h2 id="mkey-h" className="font-mono text-sm font-semibold text-info">
            Register via Machine Key (mkey)
          </h2>
          <p className="text-sm text-muted">
            Already ran <code className="text-info">tailscale up --login-server=…</code>? Paste the{' '}
            <code className="text-info">mkey:…</code> token or full registration command.
          </p>
          <form onSubmit={registerByKey} className="space-y-3">
            <Field id="mkey" label="Machine key">
              <textarea
                id="mkey"
                rows={3}
                value={mkey}
                onChange={(e) => setMkey(e.target.value)}
                placeholder="mkey:0123456789abcdef…"
                className={inputCls}
              />
            </Field>
            <button
              type="submit"
              disabled={registering || !mkey.trim()}
              className={btnPrimary + ' bg-info hover:bg-info'}
            >
              {registering ? 'Registering…' : 'Bind Device to Account'}
            </button>
          </form>
          {staleCount > 0 && (
            <p className="text-xs font-mono text-warn">
              {staleCount} device(s) offline &gt;30 days —{' '}
              <button type="button" className="underline cursor-pointer" onClick={() => setFilter('stale30')}>
                review stale devices
              </button>
            </p>
          )}
        </section>
      </div>

      <section className="rounded-xl bg-panel/90 border border-border overflow-hidden" aria-labelledby="devices-h">
        <div className="px-5 py-3.5 border-b border-border flex flex-wrap items-center gap-3">
          <h2 id="devices-h" className="font-mono text-sm font-semibold text-ink">
            {showAll
              ? `Fleet Devices (${filtered.length} of ${nodes.length})`
              : `Registered Devices (${nodes.length} / ${data?.maxDevicesPerUser ?? '—'})`}
          </h2>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <label className="sr-only" htmlFor="device-search">
              Search devices
            </label>
            <input
              id="device-search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search name, owner, IP, tag…"
              className={inputCls + ' !w-52 !py-1.5 !min-h-11 text-xs'}
            />
            <label className="sr-only" htmlFor="device-filter">
              Filter devices
            </label>
            <select
              id="device-filter"
              value={filter}
              onChange={(e) => setFilter(e.target.value as typeof filter)}
              className={inputCls + ' !w-auto !py-1.5 !min-h-11 text-xs'}
            >
              <option value="all">All</option>
              <option value="online">Online</option>
              <option value="offline">Offline</option>
              <option value="quarantined">Quarantined</option>
              <option value="stale30">Stale &gt;30d</option>
              <option value="stale90">Stale &gt;90d</option>
            </select>
            <label className="sr-only" htmlFor="device-sort">
              Sort devices
            </label>
            <select
              id="device-sort"
              value={sort}
              onChange={(e) => setSort(e.target.value as typeof sort)}
              className={inputCls + ' !w-auto !py-1.5 !min-h-11 text-xs'}
            >
              <option value="name">Sort: name</option>
              <option value="lastSeen">Sort: last seen</option>
              <option value="expiry">Sort: expiry</option>
              <option value="owner">Sort: owner</option>
            </select>
            <button
              type="button"
              onClick={exportCsv}
              className={btnSmall + ' bg-panel-2 border-border-strong text-ink'}
            >
              <Download className="h-3.5 w-3.5" aria-hidden /> CSV
            </button>
          </div>
        </div>

        {selected.size > 0 && (
          <div className="px-5 py-2.5 bg-info/10 border-b border-info/30 flex flex-wrap items-center gap-2 text-xs font-mono text-info">
            <span>{selected.size} selected</span>
            {isAdmin && (
              <button
                type="button"
                onClick={() => bulk('quarantine')}
                className={btnSmall + ' bg-warn/15 text-warn border-warn/35'}
              >
                Bulk quarantine
              </button>
            )}
            <button
              type="button"
              onClick={() => bulk('expire')}
              className={btnSmall + ' bg-panel-2 text-ink border-border-strong'}
            >
              Bulk expire
            </button>
            <button
              type="button"
              onClick={() => bulk('revoke')}
              className={btnSmall + ' bg-bad/15 text-bad border-bad/35'}
            >
              Bulk revoke
            </button>
            <button
              type="button"
              onClick={() => setSelected(new Set())}
              className={btnSmall + ' bg-transparent text-muted border-border-strong'}
            >
              Clear
            </button>
          </div>
        )}

        {loading && !data ? (
          <SkeletonRows label="Scanning mesh" />
        ) : filtered.length === 0 ? (
          <div className="p-8">
            <EmptyState>
              {nodes.length === 0
                ? 'No devices registered yet. Generate a pre-auth key above, or run the onboarding wizard on the Dashboard.'
                : 'No devices match the current search/filter.'}
            </EmptyState>
          </div>
        ) : (
          <>
            {/* Desktop table */}
            <div className="overflow-x-auto hidden sm:block">
              <table className="w-full text-left text-xs font-mono">
                <caption className="sr-only">{showAll ? 'All mesh devices' : 'Your registered devices'}</caption>
                <thead className="bg-panel-2/70 text-muted uppercase text-[11px]">
                  <tr>
                    <th scope="col" className="px-4 py-3">
                      <span className="sr-only">Select</span>
                    </th>
                    <th scope="col" className="px-4 py-3">
                      Status
                    </th>
                    <th scope="col" className="px-4 py-3">
                      Device
                    </th>
                    {showAll && (
                      <th scope="col" className="px-4 py-3">
                        Owner
                      </th>
                    )}
                    <th scope="col" className="px-4 py-3">
                      Mesh IPs
                    </th>
                    <th scope="col" className="px-4 py-3">
                      Last seen
                    </th>
                    <th scope="col" className="px-4 py-3">
                      Key expiry
                    </th>
                    <th scope="col" className="px-4 py-3 text-right">
                      Actions
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/80">
                  {pageNodes.map((node) => (
                    <Fragment key={node.id}>
                      <DeviceRow
                        node={node}
                        showAll={showAll}
                        isAdmin={isAdmin}
                        selected={selected.has(node.id)}
                        expanded={expanded === node.id}
                        onSelect={(v) =>
                          setSelected((prev) => {
                            const next = new Set(prev);
                            if (v) next.add(node.id);
                            else next.delete(node.id);
                            return next;
                          })
                        }
                        onToggle={() => setExpanded(expanded === node.id ? null : node.id)}
                        onAction={nodeAction}
                        onDelete={deleteDeck}
                      />
                      {expanded === node.id && (
                        <tr>
                          <td colSpan={showAll ? 8 : 7} className="px-4 py-4 bg-obsidian/60">
                            <DeviceDrawer
                              node={node}
                              suffix={suffix}
                              isAdmin={isAdmin}
                              onRename={renameDeck}
                              onExpire={() => nodeAction(node, 'expire')}
                              onChanged={() => void reload()}
                            />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
            {/* Mobile cards (§6.6) */}
            <div className="sm:hidden divide-y divide-border/80">
              {pageNodes.map((node) => (
                <div key={node.id} className="p-4 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-ink">{node.givenName || node.name}</span>
                    <StatusBadges node={node} />
                  </div>
                  <div className="text-xs font-mono text-muted">
                    {node.ipAddresses.join(', ') || 'no IPs'} • seen {relativeTime(node.lastSeen)} •{' '}
                    {expiryInfo(node.expiry).label}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    <button
                      type="button"
                      onClick={() => setExpanded(expanded === node.id ? null : node.id)}
                      className={btnSmall + ' bg-panel-2 border-border-strong text-ink'}
                      aria-expanded={expanded === node.id}
                    >
                      Details
                    </button>
                    <RowActions node={node} isAdmin={isAdmin} onAction={nodeAction} onDelete={deleteDeck} />
                  </div>
                  {expanded === node.id && (
                    <DeviceDrawer
                      node={node}
                      suffix={suffix}
                      isAdmin={isAdmin}
                      onRename={renameDeck}
                      onExpire={() => nodeAction(node, 'expire')}
                      onChanged={() => void reload()}
                    />
                  )}
                </div>
              ))}
            </div>
            {pageCount > 1 && (
              <div className="px-5 py-3 border-t border-border flex items-center justify-between text-xs font-mono text-muted">
                <span>
                  Page {page + 1} of {pageCount}
                </span>
                <div className="flex gap-2">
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
                </div>
              </div>
            )}
          </>
        )}
      </section>
    </div>
  );
}

function StatusBadges({ node }: { node: Node }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      {node.online ? (
        <span className="inline-flex items-center gap-1.5 text-ok text-xs font-mono">
          <Wifi className="h-3.5 w-3.5" aria-hidden /> Online
        </span>
      ) : (
        <span className="inline-flex items-center gap-1.5 text-faint text-xs font-mono">
          <WifiOff className="h-3.5 w-3.5" aria-hidden /> Offline
        </span>
      )}
      {isQuarantined(node) && <Badge tone="warn">QUARANTINED</Badge>}
      {(node.approvedRoutes || []).some((r) => r === '0.0.0.0/0' || r === '::/0') && (
        <Badge tone="info">EXIT NODE</Badge>
      )}
      {typeof window !== 'undefined' && localStorage.getItem('decknexus:this-device-node') === node.id && (
        <Badge tone="ok">THIS DEVICE</Badge>
      )}
    </span>
  );
}

function RowActions({
  node,
  isAdmin,
  onAction,
  onDelete,
}: {
  node: Node;
  isAdmin: boolean;
  onAction: (n: Node, a: 'quarantine' | 'unquarantine' | 'block' | 'expire') => void;
  onDelete: (n: Node) => void;
}) {
  return (
    <>
      {isAdmin &&
        (isQuarantined(node) ? (
          <button
            type="button"
            onClick={() => onAction(node, 'unquarantine')}
            className={btnSmall + ' bg-ok/15 hover:bg-ok/30 text-ok border-ok/35'}
          >
            <ShieldCheck className="h-3 w-3" aria-hidden /> Release
          </button>
        ) : (
          <button
            type="button"
            onClick={() => onAction(node, 'quarantine')}
            className={btnSmall + ' bg-warn/15 hover:bg-warn/30 text-warn border-warn/35'}
          >
            <ShieldAlert className="h-3 w-3" aria-hidden /> Quarantine
          </button>
        ))}
      {isAdmin && (
        <button
          type="button"
          onClick={() => onAction(node, 'block')}
          className={btnSmall + ' bg-warn/15 hover:bg-warn/30 text-warn border-warn/35'}
        >
          <Ban className="h-3 w-3" aria-hidden /> Block
        </button>
      )}
      <button
        type="button"
        onClick={() => onDelete(node)}
        className={btnSmall + ' bg-bad/10 hover:bg-bad/25 text-bad border-bad/30'}
      >
        <Trash2 className="h-3 w-3" aria-hidden /> Revoke
      </button>
    </>
  );
}

function DeviceRow(props: {
  node: Node;
  showAll: boolean;
  isAdmin: boolean;
  selected: boolean;
  expanded: boolean;
  onSelect: (v: boolean) => void;
  onToggle: () => void;
  onAction: (n: Node, a: 'quarantine' | 'unquarantine' | 'block' | 'expire') => void;
  onDelete: (n: Node) => void;
}) {
  const { node } = props;
  const exp = expiryInfo(node.expiry);
  return (
    <tr className="hover:bg-panel-2/40">
      <td className="px-4 py-3">
        <input
          type="checkbox"
          checked={props.selected}
          onChange={(e) => props.onSelect(e.target.checked)}
          aria-label={`Select ${node.givenName || node.name} for bulk actions`}
          className="h-4 w-4"
        />
      </td>
      <td className="px-4 py-3">
        <StatusBadges node={node} />
      </td>
      <td className="px-4 py-3">
        <button
          type="button"
          onClick={props.onToggle}
          aria-expanded={props.expanded}
          className="inline-flex items-center gap-1 font-semibold text-ink hover:text-accent cursor-pointer min-h-11"
        >
          {props.expanded ? (
            <ChevronDown className="h-3.5 w-3.5" aria-hidden />
          ) : (
            <ChevronRight className="h-3.5 w-3.5" aria-hidden />
          )}
          {node.givenName || node.name}
        </button>
        {tagsOf(node).length > 0 && <div className="text-info">{tagsOf(node).join(', ')}</div>}
      </td>
      {props.showAll && <td className="px-4 py-3 text-muted">{node.user || '—'}</td>}
      <td className="px-4 py-3 text-accent">{node.ipAddresses.join(', ') || '—'}</td>
      <td className="px-4 py-3 text-muted">{node.online ? 'now' : relativeTime(node.lastSeen)}</td>
      <td
        className={`px-4 py-3 ${exp.level === 'bad' ? 'text-bad' : exp.level === 'warn' ? 'text-warn' : 'text-muted'}`}
      >
        {exp.label}
      </td>
      <td className="px-4 py-3 text-right">
        <div className="inline-flex flex-wrap justify-end gap-1.5">
          <RowActions node={node} isAdmin={props.isAdmin} onAction={props.onAction} onDelete={props.onDelete} />
        </div>
      </td>
    </tr>
  );
}

function DeviceDrawer({
  node,
  suffix,
  isAdmin,
  onRename,
  onExpire,
  onChanged,
}: {
  node: Node;
  suffix: string;
  isAdmin?: boolean;
  onRename: (n: Node, name: string) => Promise<void>;
  onExpire: () => void;
  onChanged?: () => void;
}) {
  const toast = useToast();
  const [name, setName] = useState(node.givenName || node.name);
  const [tags, setTags] = useState(
    tagsOf(node)
      .filter((t) => t !== 'tag:quarantined')
      .join(', '),
  );
  const [busy, setBusy] = useState('');
  const hostname = suffix ? `${node.givenName || node.name}.${suffix.replace(/^\./, '')}` : node.givenName || node.name;
  const routes = routesOf(node);
  const exp = expiryInfo(node.expiry);
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
      <dl className="space-y-2">
        <div className="flex items-center gap-2">
          <dt className="text-faint w-28 shrink-0">MagicDNS</dt>
          <dd className="text-accent-ink break-all">{hostname}</dd>
          <CopyButton text={hostname} label={`Copy hostname ${hostname}`} />
        </div>
        {node.ipAddresses.map((ip) => (
          <div key={ip} className="flex items-center gap-2">
            <dt className="text-faint w-28 shrink-0">Mesh IP</dt>
            <dd className="text-accent-ink">{ip}</dd>
            <CopyButton text={ip} label={`Copy IP ${ip}`} />
          </div>
        ))}
        <div className="flex gap-2">
          <dt className="text-faint w-28 shrink-0">Owner</dt>
          <dd className="text-ink">{node.user || '—'}</dd>
        </div>
        <div className="flex gap-2">
          <dt className="text-faint w-28 shrink-0">Created</dt>
          <dd className="text-ink">{formatDate(node.createdAt)}</dd>
        </div>
        <div className="flex gap-2">
          <dt className="text-faint w-28 shrink-0">Last seen</dt>
          <dd className="text-ink">
            {node.online ? 'online now' : `${relativeTime(node.lastSeen)} (${formatDate(node.lastSeen)})`}
          </dd>
        </div>
        <div className="flex gap-2">
          <dt className="text-faint w-28 shrink-0">Key expiry</dt>
          <dd className={exp.level === 'bad' ? 'text-bad' : exp.level === 'warn' ? 'text-warn' : 'text-ink'}>
            {exp.label}
            {node.expiry ? ` (${formatDate(node.expiry)})` : ''}
          </dd>
        </div>
        <div className="flex gap-2">
          <dt className="text-faint w-28 shrink-0">Tags</dt>
          <dd className="text-info">{tagsOf(node).join(', ') || '—'}</dd>
        </div>
        <div className="flex gap-2">
          <dt className="text-faint w-28 shrink-0">OS</dt>
          <dd className="text-ink">{[node.os, node.osVersion].filter(Boolean).join(' ') || 'not reported'}</dd>
        </div>
        <div className="flex gap-2">
          <dt className="text-faint w-28 shrink-0">Client</dt>
          <dd className="text-ink">{node.clientVersion || 'not reported'}</dd>
        </div>
        <div className="flex gap-2">
          <dt className="text-faint w-28 shrink-0">Hostname</dt>
          <dd className="text-ink break-all">{node.hostname || node.name || '—'}</dd>
        </div>
        <div className="flex gap-2">
          <dt className="text-faint w-28 shrink-0">Endpoint</dt>
          <dd className="text-ink break-all">{(node.endpoints || []).join(', ') || 'not reported'}</dd>
        </div>
      </dl>
      <div className="space-y-3">
        <div>
          <div className="text-faint mb-1">Advertised routes</div>
          <div className="text-ink">{routes.advertised.join(', ') || 'none reported'}</div>
          <div className="text-faint mt-2 mb-1">Approved routes</div>
          <div className="text-ok">{routes.approved.join(', ') || 'none'}</div>
        </div>
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (name.trim() && name.trim() !== (node.givenName || node.name)) void onRename(node, name.trim());
          }}
        >
          <div className="flex-1 min-w-[160px]">
            <label htmlFor={`rename-${node.id}`} className="block text-faint mb-1">
              Rename device
            </label>
            <input
              id={`rename-${node.id}`}
              value={name}
              onChange={(e) => setName(e.target.value)}
              className={inputCls + ' !py-1.5 !min-h-11 text-xs'}
            />
          </div>
          <button type="submit" className={btnSmall + ' bg-accent/20 text-accent-ink border-accent/40'}>
            Rename
          </button>
          <button type="button" onClick={onExpire} className={btnSmall + ' bg-warn/15 text-warn border-warn/35'}>
            Expire key / force re-auth
          </button>
          <button
            type="button"
            disabled={Boolean(busy)}
            onClick={async () => {
              setBusy('expiry');
              try {
                await apiFetch(`/api/decks/${node.id}/key-expiry`, {
                  method: 'POST',
                  body: JSON.stringify({ disable: true }),
                });
                toast('success', 'Key expiry disabled for this device');
                onChanged?.();
              } catch (err) {
                toast('error', err instanceof Error ? err.message : 'Failed to disable key expiry');
              } finally {
                setBusy('');
              }
            }}
            className={btnSmall + ' bg-panel-2 text-ink border-border-strong'}
          >
            Disable key expiry
          </button>
        </form>
        {isAdmin && (
          <form
            className="flex flex-wrap items-end gap-2"
            onSubmit={async (e) => {
              e.preventDefault();
              setBusy('tags');
              try {
                const list = tags
                  .split(',')
                  .map((t) => t.trim())
                  .filter(Boolean);
                await apiFetch(`/api/decks/${node.id}/tags`, {
                  method: 'POST',
                  body: JSON.stringify({ tags: list }),
                });
                toast('success', 'Device tags updated');
                onChanged?.();
              } catch (err) {
                toast('error', err instanceof Error ? err.message : 'Failed to update tags');
              } finally {
                setBusy('');
              }
            }}
          >
            <div className="flex-1 min-w-[160px]">
              <label htmlFor={`tags-${node.id}`} className="block text-faint mb-1">
                Edit tags (admin, comma-separated)
              </label>
              <input
                id={`tags-${node.id}`}
                value={tags}
                onChange={(e) => setTags(e.target.value)}
                placeholder="tag:server, tag:ci"
                className={inputCls + ' !py-1.5 !min-h-11 text-xs'}
              />
            </div>
            <button
              type="submit"
              disabled={Boolean(busy)}
              className={btnSmall + ' bg-info/15 text-info border-info/35'}
            >
              Save tags
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
