'use client';

import { Ban, CheckCircle2, KeyRound, RefreshCw, Search, UserPlus, Users as UsersIcon } from 'lucide-react';
import { Fragment, useCallback, useEffect, useMemo, useState } from 'react';
import {
  ApiError,
  apiFetch,
  Badge,
  btnGhost,
  btnPrimary,
  btnSmall,
  CopyButton,
  Dialog,
  EmptyState,
  ErrorBanner,
  Field,
  formatDate,
  inputCls,
  PageHeader,
  panelCls,
  relativeTime,
  SkeletonRows,
  useApi,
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
  const [inviteGroups, setInviteGroups] = useState<string[]>([]);
  const [inviteExpiryHours, setInviteExpiryHours] = useState('72');
  const [groupEditFor, setGroupEditFor] = useState<PortalUser | null>(null);
  const [groupEditSelection, setGroupEditSelection] = useState<string[]>([]);
  const [expandedUser, setExpandedUser] = useState<string | null>(null);
  const groupsApi = useApi<{ groups: Array<{ cn: string }> }>('/api/groups');
  const invitesApi = useApi<{
    invites: Array<{
      username: string;
      email?: string;
      groups: string[];
      createdBy?: string;
      createdAt: string;
      expiresAt: string;
    }>;
  }>('/api/users/invites');
  const allDecks = useApi<{
    nodes: Array<{ id: string; givenName: string; name: string; user: string; online: boolean; ipAddresses: string[] }>;
  }>(expandedUser ? '/api/decks?all=1' : null);
  const allGroups = (groupsApi.data?.groups || []).map((g) => g.cn);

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
        body: JSON.stringify({
          username,
          ...(email ? { email } : {}),
          ...(inviteGroups.length ? { groups: inviteGroups } : {}),
          expiryHours: Number(inviteExpiryHours),
        }),
      });
      const { message, link } = resultInfo(raw);
      toast('success', message || `Invite created for ${username}`);
      if (link) setShareLink({ label: `Invite link for ${username}`, link });
      setInviteEmail('');
      setInviteUsername('');
      setInviteGroups([]);
      await load();
      await invitesApi.reload();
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
          <UsersIcon className="mx-auto mb-3 h-8 w-8 text-muted" aria-hidden />
          <p className="text-muted">User administration API unavailable yet.</p>
          <p className="mt-1 text-muted">
            Accounts, invites, and resets will appear here once the backend endpoint lands.
          </p>
          <button type="button" onClick={() => void load()} className={`${btnGhost} mt-4`}>
            <RefreshCw className="h-4 w-4" aria-hidden /> Check again
          </button>
        </EmptyState>
      ) : users ? (
        <>
          <section aria-labelledby="users-invite-heading" className={panelCls}>
            <h2 id="users-invite-heading" className="font-mono text-base font-bold text-ink">
              Invite by link
            </h2>
            <p className="mt-1 text-sm text-muted">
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
              <div>
                <Field id="invite-expiry" label="Link expiry">
                  <select
                    id="invite-expiry"
                    value={inviteExpiryHours}
                    onChange={(e) => setInviteExpiryHours(e.target.value)}
                    className={inputCls}
                  >
                    <option value="24">24 hours</option>
                    <option value="72">72 hours</option>
                    <option value="168">7 days</option>
                    <option value="720">30 days</option>
                  </select>
                </Field>
              </div>
              <button type="submit" disabled={inviting} className={btnPrimary}>
                <UserPlus className="h-4 w-4" aria-hidden />
                {inviting ? 'Creating…' : 'Create invite'}
              </button>
            </form>
            {allGroups.length > 0 && (
              <fieldset className="mt-3">
                <legend className="text-xs font-mono uppercase tracking-wider text-muted mb-1">
                  Pre-assign groups (applied on accept)
                </legend>
                <div className="flex flex-wrap gap-x-5 gap-y-1">
                  {allGroups.map((cn) => (
                    <label key={cn} className="flex items-center gap-2 text-sm text-ink cursor-pointer min-h-11">
                      <input
                        type="checkbox"
                        checked={inviteGroups.includes(cn)}
                        onChange={(e) =>
                          setInviteGroups((prev) => (e.target.checked ? [...prev, cn] : prev.filter((x) => x !== cn)))
                        }
                        className="h-4 w-4"
                      />
                      {cn}
                    </label>
                  ))}
                </div>
              </fieldset>
            )}
            {shareLink && (
              <div className="mt-4 flex flex-wrap items-center gap-2 rounded-lg border border-accent/40 bg-accent/10 px-3.5 py-2.5">
                <span className="text-xs font-mono text-accent-ink">{shareLink.label}:</span>
                <code className="min-w-0 flex-1 break-all font-mono text-xs text-ink">{shareLink.link}</code>
                <CopyButton text={shareLink.link} label={`Copy ${shareLink.label}`} />
              </div>
            )}
          </section>

          {invitesApi.data && invitesApi.data.invites.length > 0 && (
            <section aria-labelledby="pending-invites-heading" className={panelCls}>
              <h2 id="pending-invites-heading" className="font-mono text-base font-bold text-ink">
                Pending invites ({invitesApi.data.invites.length})
              </h2>
              <ul className="mt-3 space-y-2">
                {invitesApi.data.invites.map((inv) => (
                  <li key={`${inv.username}:${inv.createdAt}`} className="flex flex-wrap items-center gap-2 text-sm">
                    <span className="font-mono text-ink">{inv.username}</span>
                    {inv.email && <span className="text-muted">{inv.email}</span>}
                    {inv.groups.map((g) => (
                      <Badge key={g} tone="muted">
                        {g}
                      </Badge>
                    ))}
                    <span className="text-xs font-mono text-faint">
                      invited by {inv.createdBy || '—'} • expires {formatDate(inv.expiresAt)}
                    </span>
                    <button
                      type="button"
                      className={`${btnSmall} ml-auto border-bad/40 bg-bad/10 text-bad hover:bg-bad/20`}
                      onClick={async () => {
                        try {
                          await apiFetch('/api/users/invites', {
                            method: 'DELETE',
                            body: JSON.stringify({ username: inv.username, createdAt: inv.createdAt }),
                          });
                          toast('success', `Invite for ${inv.username} revoked`);
                          await invitesApi.reload();
                        } catch (err) {
                          toast('error', err instanceof Error ? err.message : 'Revoke failed');
                        }
                      }}
                    >
                      Revoke
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          )}

          <section aria-labelledby="users-list-heading" className={panelCls}>
            <div className="flex flex-wrap items-end justify-between gap-3">
              <h2 id="users-list-heading" className="font-mono text-base font-bold text-ink">
                Accounts{' '}
                <span className="text-muted">
                  ({filtered.length}
                  {query.trim() ? ` of ${users.length}` : ''})
                </span>
              </h2>
              <div className="w-full max-w-xs">
                <Field id="users-search" label="Search users">
                  <div className="relative">
                    <Search
                      className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted"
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
              <p className="mt-4 text-sm text-muted">No user accounts found in the directory yet.</p>
            ) : filtered.length === 0 ? (
              <p className="mt-4 text-sm text-muted">No users match “{query.trim()}”.</p>
            ) : (
              <>
                <div className="mt-4 space-y-3 sm:hidden">
                  {filtered.map((user) => (
                    <article
                      key={user.username}
                      className="rounded-lg border border-border bg-panel-2/60 p-4 space-y-2"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-ink">{user.username}</span>
                        {user.disabled ? <Badge tone="bad">disabled</Badge> : <Badge tone="ok">active</Badge>}
                      </div>
                      {user.email && <p className="text-xs text-muted">{user.email}</p>}
                      <p className="text-xs font-mono text-muted">
                        {user.groups.join(', ') || 'no groups'} • {user.deviceCount ?? '—'} devices • seen{' '}
                        {relativeTime(user.lastSeen)}
                      </p>
                      <div className="flex flex-wrap gap-2">
                        <button
                          type="button"
                          className={`${btnSmall} border-border-strong bg-panel-2 text-ink`}
                          onClick={() => {
                            setGroupEditFor(user);
                            setGroupEditSelection(user.groups);
                          }}
                        >
                          Edit groups
                        </button>
                        <button
                          type="button"
                          className={`${btnSmall} border-border-strong bg-panel-2 text-ink`}
                          onClick={() => setExpandedUser(expandedUser === user.username ? null : user.username)}
                        >
                          Devices
                        </button>
                      </div>
                      {expandedUser === user.username && (
                        <UserDevices username={user.username} nodes={allDecks.data?.nodes} />
                      )}
                    </article>
                  ))}
                </div>
                <div className="mt-4 overflow-x-auto hidden sm:block">
                  <table className="w-full min-w-[820px] text-left text-sm">
                    <caption className="sr-only">Portal user accounts</caption>
                    <thead>
                      <tr className="border-b border-border font-mono text-xs uppercase tracking-wider text-muted">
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
                          <Fragment key={user.username}>
                            <tr className="border-b border-border/60 align-top">
                              <td className="py-3 pr-4">
                                <p className="font-mono text-ink">{user.username}</p>
                                {user.displayName !== user.username && (
                                  <p className="text-xs text-muted">{user.displayName}</p>
                                )}
                                {user.email && <p className="text-xs text-muted">{user.email}</p>}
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
                                  <span className="text-muted">—</span>
                                )}
                              </td>
                              <td className="py-3 pr-4 font-mono text-ink">{user.deviceCount ?? '—'}</td>
                              <td className="py-3 pr-4 text-muted" title={formatDate(user.lastSeen)}>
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
                                      className={`${btnSmall} border-ok/40 bg-ok/10 text-ok hover:bg-ok/20`}
                                    >
                                      <CheckCircle2 className="h-3.5 w-3.5" aria-hidden />
                                      {busy === `${user.username}:enable` ? 'Enabling…' : 'Enable'}
                                    </button>
                                  ) : (
                                    <button
                                      type="button"
                                      disabled={rowBusy}
                                      onClick={() => void userAction(user, 'disable')}
                                      className={`${btnSmall} border-bad/40 bg-bad/10 text-bad hover:bg-bad/20`}
                                    >
                                      <Ban className="h-3.5 w-3.5" aria-hidden />
                                      {busy === `${user.username}:disable` ? 'Disabling…' : 'Disable'}
                                    </button>
                                  )}
                                  <button
                                    type="button"
                                    className={`${btnSmall} border-border-strong bg-panel-2 text-ink hover:border-accent/50`}
                                    onClick={() => {
                                      setGroupEditFor(user);
                                      setGroupEditSelection(user.groups);
                                    }}
                                  >
                                    Edit groups
                                  </button>
                                  <button
                                    type="button"
                                    className={`${btnSmall} border-border-strong bg-panel-2 text-ink hover:border-accent/50`}
                                    aria-expanded={expandedUser === user.username}
                                    onClick={() =>
                                      setExpandedUser(expandedUser === user.username ? null : user.username)
                                    }
                                  >
                                    Devices
                                  </button>
                                  <button
                                    type="button"
                                    disabled={rowBusy}
                                    onClick={() => void userAction(user, 'reset-password')}
                                    className={`${btnSmall} border-border-strong bg-panel-2 text-ink hover:border-accent/50`}
                                  >
                                    <KeyRound className="h-3.5 w-3.5" aria-hidden />
                                    {busy === `${user.username}:reset-password` ? 'Resetting…' : 'Reset password'}
                                  </button>
                                </div>
                              </td>
                            </tr>
                            {expandedUser === user.username && (
                              <tr key={`${user.username}-devices`} className="border-b border-border/60">
                                <td colSpan={6} className="py-3">
                                  <UserDevices username={user.username} nodes={allDecks.data?.nodes} />
                                </td>
                              </tr>
                            )}
                          </Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </section>
        </>
      ) : null}
      <Dialog open={Boolean(groupEditFor)} onClose={() => setGroupEditFor(null)} label="Edit user groups">
        {groupEditFor && (
          <>
            <h2 className="font-mono text-base font-bold text-ink">Groups for {groupEditFor.username}</h2>
            <div className="space-y-1 max-h-[50dvh] overflow-y-auto">
              {allGroups.map((cn) => (
                <label key={cn} className="flex items-center gap-2 text-sm text-ink cursor-pointer min-h-11">
                  <input
                    type="checkbox"
                    checked={groupEditSelection.includes(cn)}
                    onChange={(e) =>
                      setGroupEditSelection((prev) => (e.target.checked ? [...prev, cn] : prev.filter((x) => x !== cn)))
                    }
                    className="h-4 w-4"
                  />
                  {cn}
                </label>
              ))}
              {allGroups.length === 0 && <p className="text-sm text-muted">No groups found.</p>}
            </div>
            <div className="flex justify-end gap-2">
              <button type="button" className={btnGhost} onClick={() => setGroupEditFor(null)}>
                Cancel
              </button>
              <button
                type="button"
                className={btnPrimary}
                onClick={async () => {
                  const target = groupEditFor;
                  const add = groupEditSelection.filter((g) => !target.groups.includes(g));
                  const remove = target.groups.filter((g) => !groupEditSelection.includes(g));
                  try {
                    for (const cn of add) {
                      await apiFetch(`/api/groups/${encodeURIComponent(cn)}/members`, {
                        method: 'POST',
                        body: JSON.stringify({ username: target.username }),
                      });
                    }
                    for (const cn of remove) {
                      await apiFetch(`/api/groups/${encodeURIComponent(cn)}/members`, {
                        method: 'DELETE',
                        body: JSON.stringify({ username: target.username }),
                      });
                    }
                    toast('success', `Groups updated for ${target.username}`);
                    setGroupEditFor(null);
                    await load();
                  } catch (err) {
                    toast('error', err instanceof Error ? err.message : 'Group update failed');
                    await load();
                  }
                }}
              >
                Save groups
              </button>
            </div>
          </>
        )}
      </Dialog>
    </div>
  );
}

function UserDevices({
  username,
  nodes,
}: {
  username: string;
  nodes?: Array<{ id: string; givenName: string; name: string; user: string; online: boolean; ipAddresses: string[] }>;
}) {
  if (!nodes) return <p className="text-sm text-muted">Loading devices…</p>;
  const mine = nodes.filter((n) => n.user.toLowerCase() === username.toLowerCase());
  if (mine.length === 0) return <p className="text-sm text-muted">No devices for {username}.</p>;
  return (
    <ul className="space-y-1.5 text-xs font-mono">
      {mine.map((n) => (
        <li key={n.id} className="flex flex-wrap items-center gap-2">
          <span className="text-ink">{n.givenName || n.name}</span>
          {n.online ? <Badge tone="ok">online</Badge> : <Badge tone="muted">offline</Badge>}
          <span className="text-muted">{n.ipAddresses.join(', ')}</span>
        </li>
      ))}
    </ul>
  );
}
