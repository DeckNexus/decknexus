'use client';

/**
 * Unified Approvals/Inbox (Plan II §4.3): stored access requests with
 * one-click approve (= add to granting group) / deny, pending route
 * approvals, expiring keys, quarantined devices, degraded deps, and
 * in-portal notifications with per-user preferences.
 */

import { Bell, Check, Inbox, RefreshCw, X } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';
import {
  apiFetch,
  Badge,
  btnGhost,
  btnPrimary,
  btnSmall,
  Dialog,
  EmptyState,
  ErrorBanner,
  Field,
  inputCls,
  PageHeader,
  panelCls,
  relativeTime,
  SkeletonRows,
  useApi,
  useToast,
} from '@/components/ui';

interface QueueItem {
  id: string;
  type: string;
  title: string;
  requester: string;
  evidence: Record<string, unknown>;
  createdAt: string | null;
  actions: {
    approve?: { method: string; path: string; body: Record<string, unknown> };
    deny?: { method: string; path: string; body: Record<string, unknown> };
  };
  href?: string;
}
interface Notification {
  id: string;
  kind: string;
  title: string;
  body?: string;
  href?: string;
  createdAt: string;
  readAt?: string;
}
interface InboxData {
  queue: QueueItem[];
  notifications: Notification[];
  counts: { pending: number; unread: number };
  isAdmin: boolean;
}
interface Prefs {
  accessDecisions: boolean;
  deviceAlerts: boolean;
  keyExpiry: boolean;
  adminQueue: boolean;
}

const TYPE_LABEL: Record<string, { label: string; tone: 'ok' | 'warn' | 'bad' | 'info' | 'muted' }> = {
  'access-request': { label: 'ACCESS REQUEST', tone: 'info' },
  'route-approval': { label: 'ROUTE APPROVAL', tone: 'info' },
  'expiring-key': { label: 'EXPIRING KEY', tone: 'warn' },
  'quarantined-device': { label: 'QUARANTINED', tone: 'bad' },
  'degraded-dependency': { label: 'DEGRADED', tone: 'warn' },
};

export default function InboxPage() {
  const toast = useToast();
  const { data, loading, error, reload } = useApi<InboxData>('/api/inbox');
  const prefsApi = useApi<{ prefs: Prefs }>('/api/inbox/prefs');
  const [busy, setBusy] = useState('');
  const [deciding, setDeciding] = useState<{ item: QueueItem; action: 'approve' | 'deny' } | null>(null);
  const [groupCn, setGroupCn] = useState('');
  const [denyReason, setDenyReason] = useState('');

  async function act(item: QueueItem, action: 'approve' | 'deny', extra: Record<string, unknown> = {}) {
    const spec = item.actions[action];
    if (!spec) return;
    setBusy(item.id + action);
    try {
      await apiFetch(spec.path, { method: spec.method, body: JSON.stringify({ ...spec.body, ...extra }) });
      toast('success', `${action === 'approve' ? 'Approved' : 'Denied'}: ${item.title}`);
      setDeciding(null);
      setGroupCn('');
      setDenyReason('');
      await reload();
    } catch (err) {
      const candidates = (err as { candidates?: string[] }).candidates;
      toast('error', err instanceof Error ? err.message : 'Action failed');
      if (candidates?.length) setDeciding({ item, action });
    } finally {
      setBusy('');
    }
  }

  function startDecide(item: QueueItem, action: 'approve' | 'deny') {
    if (item.type === 'access-request') {
      const groups = (item.evidence.grantingGroups as string[] | undefined) || [];
      if (action === 'approve' && groups.length === 1) {
        void act(item, action, { groupCn: groups[0] });
        return;
      }
      setGroupCn(groups[0] || '');
      setDeciding({ item, action });
      return;
    }
    void act(item, action);
  }

  async function markRead(ids: string[] | 'all') {
    try {
      await apiFetch('/api/inbox/notifications/read', { method: 'POST', body: JSON.stringify({ ids }) });
      await reload();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to mark read');
    }
  }

  async function savePrefs(prefs: Prefs) {
    try {
      await apiFetch('/api/inbox/prefs', { method: 'PUT', body: JSON.stringify(prefs) });
      toast('success', 'Notification preferences saved');
      await prefsApi.reload();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to save preferences');
    }
  }

  const queue = data?.queue || [];
  const notifications = data?.notifications || [];
  const prefs = prefsApi.data?.prefs;

  return (
    <div className="space-y-6">
      <PageHeader
        title="APPROVALS & INBOX"
        actions={
          <button type="button" onClick={() => void reload()} className={btnGhost}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden /> Refresh
          </button>
        }
      >
        {data?.isAdmin
          ? 'One queue: access requests, route approvals, expiring keys, quarantined devices, degraded dependencies.'
          : 'Your pending requests, device alerts, and notifications.'}
      </PageHeader>
      <ErrorBanner message={error} onRetry={() => void reload()} />

      {loading && !data ? (
        <div className={panelCls}>
          <SkeletonRows label="Loading inbox" />
        </div>
      ) : (
        <>
          <section aria-labelledby="queue-h" className="space-y-3">
            <h2 id="queue-h" className="font-mono text-sm font-semibold text-ink flex items-center gap-2">
              <Inbox className="h-4 w-4 text-accent" aria-hidden /> Queue ({queue.length})
            </h2>
            {queue.length === 0 ? (
              <EmptyState>Queue is clear — nothing awaiting a decision.</EmptyState>
            ) : (
              queue.map((item) => {
                const meta = TYPE_LABEL[item.type] || { label: item.type, tone: 'muted' as const };
                const reason = typeof item.evidence.reason === 'string' ? item.evidence.reason : '';
                const groups = (item.evidence.grantingGroups as string[] | undefined) || [];
                return (
                  <article key={item.id} className={panelCls + ' space-y-2'}>
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone={meta.tone}>{meta.label}</Badge>
                      <h3 className="font-mono text-sm font-semibold text-ink">{item.title}</h3>
                      <span className="text-xs font-mono text-faint">
                        from {item.requester}
                        {item.createdAt ? ` • ${relativeTime(item.createdAt)}` : ''}
                      </span>
                    </div>
                    {reason && <p className="text-sm text-muted">“{reason}”</p>}
                    {item.type === 'access-request' && groups.length > 0 && (
                      <p className="text-xs font-mono text-faint">
                        Approving adds {item.requester} to {groups.join(' or ')}.
                      </p>
                    )}
                    <div className="flex flex-wrap gap-2">
                      {item.actions.approve && (
                        <button
                          type="button"
                          disabled={Boolean(busy)}
                          onClick={() => startDecide(item, 'approve')}
                          className={btnPrimary}
                        >
                          <Check className="h-4 w-4" aria-hidden /> Approve
                        </button>
                      )}
                      {item.actions.deny && (
                        <button
                          type="button"
                          disabled={Boolean(busy)}
                          onClick={() => startDecide(item, 'deny')}
                          className={btnGhost}
                        >
                          <X className="h-4 w-4" aria-hidden /> Deny
                        </button>
                      )}
                      {item.href && (
                        <Link href={item.href} className={btnGhost}>
                          Open
                        </Link>
                      )}
                    </div>
                  </article>
                );
              })
            )}
          </section>

          <section aria-labelledby="notif-h" className="space-y-3">
            <div className="flex flex-wrap items-center gap-3">
              <h2 id="notif-h" className="font-mono text-sm font-semibold text-ink flex items-center gap-2">
                <Bell className="h-4 w-4 text-accent" aria-hidden /> Notifications
                {data && data.counts.unread > 0 && <Badge tone="info">{data.counts.unread} unread</Badge>}
              </h2>
              {notifications.some((n) => !n.readAt) && (
                <button
                  type="button"
                  className={btnSmall + ' bg-panel-2 border-border-strong text-ink'}
                  onClick={() => void markRead('all')}
                >
                  Mark all read
                </button>
              )}
            </div>
            {notifications.length === 0 ? (
              <EmptyState>No notifications yet.</EmptyState>
            ) : (
              <ul className="space-y-2">
                {notifications.map((n) => (
                  <li
                    key={n.id}
                    className={panelCls + ' !p-4 flex flex-wrap items-start gap-3 ' + (n.readAt ? 'opacity-70' : '')}
                  >
                    <div className="flex-1 min-w-[200px]">
                      <p className="text-sm text-ink">{n.title}</p>
                      {n.body && <p className="text-sm text-muted">{n.body}</p>}
                      <p className="text-xs font-mono text-faint">{relativeTime(n.createdAt)}</p>
                    </div>
                    {n.href && (
                      <Link href={n.href} className={btnSmall + ' bg-panel-2 border-border-strong text-ink'}>
                        Open
                      </Link>
                    )}
                    {!n.readAt && (
                      <button
                        type="button"
                        className={btnSmall + ' bg-accent/15 border-accent/40 text-accent-ink'}
                        onClick={() => void markRead([n.id])}
                      >
                        Mark read
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>

          {prefs && (
            <section aria-labelledby="prefs-h" className={panelCls + ' space-y-3'}>
              <h2 id="prefs-h" className="font-mono text-sm font-semibold text-ink">
                Notification preferences
              </h2>
              {(
                [
                  ['accessDecisions', 'Access request decisions'],
                  ['deviceAlerts', 'Device quarantine alerts'],
                  ['keyExpiry', 'Key expiry warnings'],
                  ['adminQueue', 'New items in the admin queue'],
                ] as Array<[keyof Prefs, string]>
              ).map(([key, label]) => (
                <label key={key} className="flex items-center gap-2 text-sm text-ink cursor-pointer min-h-11">
                  <input
                    type="checkbox"
                    checked={prefs[key]}
                    onChange={(e) => void savePrefs({ ...prefs, [key]: e.target.checked })}
                    className="h-4 w-4"
                  />
                  {label}
                </label>
              ))}
            </section>
          )}
        </>
      )}

      <Dialog open={Boolean(deciding)} onClose={() => setDeciding(null)} label="Decide access request">
        {deciding && (
          <>
            <h2 className="font-mono text-base font-bold text-ink">
              {deciding.action === 'approve' ? 'Approve' : 'Deny'}: {deciding.item.title}
            </h2>
            {deciding.action === 'approve' ? (
              <Field
                id="decide-group"
                label="Granting group"
                hint="The requester is added to this group; policy syncs immediately."
              >
                <input
                  id="decide-group"
                  value={groupCn}
                  onChange={(e) => setGroupCn(e.target.value)}
                  className={inputCls}
                  placeholder="group name"
                  list="granting-groups"
                />
                <datalist id="granting-groups">
                  {((deciding.item.evidence.grantingGroups as string[] | undefined) || []).map((g) => (
                    <option key={g} value={g} />
                  ))}
                </datalist>
              </Field>
            ) : (
              <Field id="decide-reason" label="Reason (optional, sent to requester)">
                <textarea
                  id="decide-reason"
                  rows={3}
                  maxLength={500}
                  value={denyReason}
                  onChange={(e) => setDenyReason(e.target.value)}
                  className={inputCls}
                />
              </Field>
            )}
            <div className="flex justify-end gap-2">
              <button type="button" className={btnGhost} onClick={() => setDeciding(null)}>
                Cancel
              </button>
              <button
                type="button"
                className={btnPrimary}
                disabled={Boolean(busy) || (deciding.action === 'approve' && !groupCn.trim())}
                onClick={() =>
                  void act(
                    deciding.item,
                    deciding.action,
                    deciding.action === 'approve'
                      ? { groupCn: groupCn.trim() }
                      : { reason: denyReason.trim() || undefined },
                  )
                }
              >
                {deciding.action === 'approve' ? 'Approve & add to group' : 'Deny request'}
              </button>
            </div>
          </>
        )}
      </Dialog>
    </div>
  );
}
