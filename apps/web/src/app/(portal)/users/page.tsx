'use client';

import { Ban, CheckCircle2, KeyRound, RefreshCw, Search, UserPlus, Users as UsersIcon } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ApiError,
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
  relativeTime,
  SkeletonRows,
  useConfirm,
  useToast,
} from '@/components/ui';

interface PortalUser {
  username: string;
  email: string;
  displayName: string;
  groups: string[];
  deviceCount: number | null;
  lastSeen: string;
  disabled: boolean;
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function str(v: unknown): string {
  return typeof v === 'string' || typeof v === 'number' ? String(v) : '';
}

/** Pull a human message / shareable link out of a defensive action response. */
function resultInfo(raw: unknown): { message: string; link: string } {
  const r = asRecord(raw);
  const message = str(r.message ?? r.detail ?? r.status);
  const link = str(r.inviteUrl ?? r.inviteLink ?? r.resetUrl ?? r.resetLink ?? r.url ?? r.link);
  return { message, link };
}

function normalizeUsers(v: unknown): PortalUser[] {
  if (!Array.isArray(v)) return [];
  return v
    .map((item) => {
      const r = asRecord(item);
      const username = str(r.username ?? r.user ?? r.name);
      return {
        username,
        email: str(r.email),
        displayName: str(r.displayName ?? r.display_name) || username,
        groups: Array.isArray(r.groups) ? r.groups.map(str).filter(Boolean) : [],
        deviceCount:
          typeof r.deviceCount === 'number' ? r.deviceCount : typeof r.devices === 'number' ? r.devices : null,
        lastSeen: str(r.lastSeen ?? r.last_seen ?? r.lastSeenAt),
        disabled: r.disabled === true || r.enabled === false,
      };
    })
    .filter((u) => u.username);
}

export default function UsersPage() {
  const toast = useToast();
  const confirm = useConfirm();
  const [users, setUsers] = useState<PortalUser[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [unavailable, setUnavailable] = useState(false);
  const [query, setQuery] = useState('');
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteUsername, setInviteUsername] = useState('');
  const [inviting, setInviting] = useState(false);
  const [busy, setBusy] = useState('');
  const [shareLink, setShareLink] = useState<{ label: string; link: string } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const raw = asRecord(await apiFetch('/api/users'));
      setUsers(normalizeUsers(raw.users ?? raw.items));
      setError('');
      setUnavailable(false);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        setUnavailable(true);
        setError('');
        setUsers(null);
      } else {
        setUnavailable(false);
        setError(err instanceof Error ? err.message : 'Failed to load users');
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!users) return [];
    if (!q) return users;
    return users.filter((u) =>
      [u.username, u.displayName, u.email, ...u.groups].some((f) => f.toLowerCase().includes(q)),
    );
  }, [users, query]);

  async function invite(e: React.FormEvent) {
    e.preventDefault();
    const email = inviteEmail.trim();
    const username = inviteUsername.trim();
    if (!username) return;
    setInviting(true);
    setShareLink(null);
    try {
      const raw = await apiFetch('/api/users/invite', {
        method: 'POST',
        body: JSON.stringify({ username, ...(email ? { email } : {}) }),
      });
      const { message, link } = resultInfo(raw);
      toast('success', message || `Invite created for ${username}`);
      if (link) setShareLink({ label: `Invite link for ${username}`, link });
      setInviteEmail('');
      setInviteUsername('');
      await load();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to send invite');
    } finally {
      setInviting(false);
    }
  }

  async function userAction(user: PortalUser, action: 'disable' | 'enable' | 'reset-password') {
    const prompts = {
      disable: {
        title: `Disable ${user.username}?`,
        body: 'They will no longer be able to sign in to the portal. Their devices and groups are kept, and you can re-enable the account later.',
        confirmLabel: 'Disable user',
        danger: true,
      },
      enable: {
        title: `Enable ${user.username}?`,
        body: 'They will be able to sign in to the portal again.',
        confirmLabel: 'Enable user',
        danger: false,
      },
      'reset-password': {
        title: `Reset password for ${user.username}?`,
        body: 'A password-reset link or temporary credential will be issued for this account, depending on how the directory is configured.',
        confirmLabel: 'Reset password',
        danger: true,
      },
    } as const;
    const ok = await confirm(prompts[action]);
    if (!ok) return;
    const key = `${user.username}:${action}`;
    setBusy(key);
    setShareLink(null);
    try {
      const raw = await apiFetch(`/api/users/${encodeURIComponent(user.username)}`, {
        method: 'POST',
        body: JSON.stringify({ action }),
      });
      const { message, link } = resultInfo(raw);
      const fallback =
        action === 'disable'
          ? `Disabled ${user.username}`
          : action === 'enable'
            ? `Enabled ${user.username}`
            : `Password reset issued for ${user.username}`;
      toast('success', message || fallback);
      if (link) setShareLink({ label: `Reset link for ${user.username}`, link });
      await load();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : `Failed to ${action} ${user.username}`);
    } finally {
      setBusy('');
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Users"
        actions={
          <button type="button" onClick={() => void load()} disabled={loading} className={btnGhost}>
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} aria-hidden />
            Refresh
          </button>
        }
      >
        Directory accounts, their groups and devices. Invite new people by link, disable accounts, or issue a password
        reset.
      </PageHeader>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}

      {loading && !users && !unavailable ? (
        <div className={panelCls}>
          <SkeletonRows label="Loading users" />
        </div>
      ) : unavailable ? (
        <EmptyState>
          <UsersIcon className="mx-auto mb-3 h-8 w-8 text-slate-300" aria-hidden />
          <p className="text-slate-300">User administration API unavailable yet.</p>
          <p className="mt-1 text-slate-300">
            Accounts, invites, and resets will appear here once the backend endpoint lands.
          </p>
          <button type="button" onClick={() => void load()} className={`${btnGhost} mt-4`}>
            <RefreshCw className="h-4 w-4" aria-hidden /> Check again
          </button>
        </EmptyState>
      ) : users ? (
        <>
          <section aria-labelledby="users-invite-heading" className={panelCls}>
            <h2 id="users-invite-heading" className="font-mono text-base font-bold text-slate-100">
              Invite by link
            </h2>
            <p className="mt-1 text-sm text-slate-300">
              Create a single-use invite link for a new username. It is delivered via the configured webhook (if any)
              and shown here once to share directly.
            </p>
            <form onSubmit={invite} className="mt-4 flex flex-wrap items-end gap-3">
              <div className="min-w-48 flex-1">
                <Field id="invite-username" label="Username">
                  <input
                    id="invite-username"
                    type="text"
                    required
                    autoComplete="off"
                    value={inviteUsername}
                    onChange={(e) => setInviteUsername(e.target.value)}
                    placeholder="newuser"
                    className={inputCls}
                  />
                </Field>
              </div>
              <div className="min-w-64 flex-1">
                <Field id="invite-email" label="Email address (optional)">
                  <input
                    id="invite-email"
                    type="email"
                    autoComplete="email"
                    value={inviteEmail}
                    onChange={(e) => setInviteEmail(e.target.value)}
                    placeholder="person@example.com"
                    className={inputCls}
                  />
                </Field>
              </div>
              <button type="submit" disabled={inviting} className={btnPrimary}>
                <UserPlus className="h-4 w-4" aria-hidden />
                {inviting ? 'Creating…' : 'Create invite'}
              </button>
            </form>
            {shareLink && (
              <div className="mt-4 flex flex-wrap items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2.5">
                <span className="text-xs font-mono text-cyan-200">{shareLink.label}:</span>
                <code className="min-w-0 flex-1 break-all font-mono text-xs text-slate-100">{shareLink.link}</code>
                <CopyButton text={shareLink.link} label={`Copy ${shareLink.label}`} />
              </div>
            )}
          </section>

          <section aria-labelledby="users-list-heading" className={panelCls}>
            <div className="flex flex-wrap items-end justify-between gap-3">
              <h2 id="users-list-heading" className="font-mono text-base font-bold text-slate-100">
                Accounts{' '}
                <span className="text-slate-300">
                  ({filtered.length}
                  {query.trim() ? ` of ${users.length}` : ''})
                </span>
              </h2>
              <div className="w-full max-w-xs">
                <Field id="users-search" label="Search users">
                  <div className="relative">
                    <Search
                      className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-300"
                      aria-hidden
                    />
                    <input
                      id="users-search"
                      type="search"
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      placeholder="Username, email, group…"
                      className={`${inputCls} pl-9`}
                    />
                  </div>
                </Field>
              </div>
            </div>

            {users.length === 0 ? (
              <p className="mt-4 text-sm text-slate-300">No user accounts found in the directory yet.</p>
            ) : filtered.length === 0 ? (
              <p className="mt-4 text-sm text-slate-300">No users match “{query.trim()}”.</p>
            ) : (
              <div className="mt-4 overflow-x-auto">
                <table className="w-full min-w-[820px] text-left text-sm">
                  <caption className="sr-only">Portal user accounts</caption>
                  <thead>
                    <tr className="border-b border-slate-800 font-mono text-xs uppercase tracking-wider text-slate-300">
                      <th scope="col" className="py-2 pr-4">
                        User
                      </th>
                      <th scope="col" className="py-2 pr-4">
                        Groups
                      </th>
                      <th scope="col" className="py-2 pr-4">
                        Devices
                      </th>
                      <th scope="col" className="py-2 pr-4">
                        Last seen
                      </th>
                      <th scope="col" className="py-2 pr-4">
                        Status
                      </th>
                      <th scope="col" className="py-2 text-right">
                        Actions
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {filtered.map((user) => {
                      const rowBusy = busy.startsWith(`${user.username}:`);
                      return (
                        <tr key={user.username} className="border-b border-slate-800/60 align-top">
                          <td className="py-3 pr-4">
                            <p className="font-mono text-slate-100">{user.username}</p>
                            {user.displayName !== user.username && (
                              <p className="text-xs text-slate-300">{user.displayName}</p>
                            )}
                            {user.email && <p className="text-xs text-slate-300">{user.email}</p>}
                          </td>
                          <td className="py-3 pr-4">
                            {user.groups.length ? (
                              <span className="flex flex-wrap gap-1">
                                {user.groups.map((g) => (
                                  <Badge key={g} tone="muted">
                                    {g}
                                  </Badge>
                                ))}
                              </span>
                            ) : (
                              <span className="text-slate-300">—</span>
                            )}
                          </td>
                          <td className="py-3 pr-4 font-mono text-slate-200">{user.deviceCount ?? '—'}</td>
                          <td className="py-3 pr-4 text-slate-300" title={formatDate(user.lastSeen)}>
                            {relativeTime(user.lastSeen)}
                          </td>
                          <td className="py-3 pr-4">
                            {user.disabled ? <Badge tone="bad">disabled</Badge> : <Badge tone="ok">active</Badge>}
                          </td>
                          <td className="py-3">
                            <div className="flex flex-wrap justify-end gap-2">
                              {user.disabled ? (
                                <button
                                  type="button"
                                  disabled={rowBusy}
                                  onClick={() => void userAction(user, 'enable')}
                                  className={`${btnSmall} border-emerald-500/40 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20`}
                                >
                                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden />
                                  {busy === `${user.username}:enable` ? 'Enabling…' : 'Enable'}
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  disabled={rowBusy}
                                  onClick={() => void userAction(user, 'disable')}
                                  className={`${btnSmall} border-rose-500/40 bg-rose-500/10 text-rose-200 hover:bg-rose-500/20`}
                                >
                                  <Ban className="h-3.5 w-3.5" aria-hidden />
                                  {busy === `${user.username}:disable` ? 'Disabling…' : 'Disable'}
                                </button>
                              )}
                              <button
                                type="button"
                                disabled={rowBusy}
                                onClick={() => void userAction(user, 'reset-password')}
                                className={`${btnSmall} border-slate-700 bg-slate-900 text-slate-200 hover:border-cyan-400/50`}
                              >
                                <KeyRound className="h-3.5 w-3.5" aria-hidden />
                                {busy === `${user.username}:reset-password` ? 'Resetting…' : 'Reset password'}
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      ) : null}
    </div>
  );
}
