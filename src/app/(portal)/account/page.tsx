'use client';

import { useCallback, useEffect, useState } from 'react';
import { Eye, EyeOff, KeyRound, Lock, Plus, Shield, Trash2 } from 'lucide-react';
import type { SessionUser } from '@/lib/session';
import {
  ApiError,
  apiFetch,
  Badge,
  btnPrimary,
  CopyButton,
  EmptyState,
  ErrorBanner,
  Field,
  formatDate,
  inputCls,
  panelCls,
  PageHeader,
  relativeTime,
  SkeletonRows,
  useApi,
  useConfirm,
  useToast,
} from '@/components/ui';

interface MeResponse {
  user: SessionUser;
  config: {
    features: {
      allowSignup: boolean;
      allowPasswordReset: boolean;
      allowPasswordChange: boolean;
      allowSshKeyManagement: boolean;
    };
  };
}

interface SessionInfo {
  id: string;
  createdAt?: string;
  lastSeenAt?: string;
  ip?: string;
  userAgent?: string;
  current?: boolean;
}

/* ---------------- SSH key helpers ---------------- */

function parseSshKeyDisplay(key: string): { keyType: string; preview: string; comment: string } {
  const parts = key.trim().split(/\s+/);
  const keyType = parts[0] || 'ssh';
  const keyData = parts[1] || '';
  const comment = parts.slice(2).join(' ');
  const preview =
    keyData.length > 28 ? `${keyData.slice(0, 16)}...${keyData.slice(-10)}` : keyData;
  return { keyType, preview, comment };
}

/** OpenSSH-style SHA256 fingerprint: digest of the base64-decoded key blob. */
async function sshFingerprint(key: string): Promise<string> {
  const blob = key.trim().split(/\s+/)[1];
  if (!blob) throw new Error('no key blob');
  const binary = atob(blob);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  if (!crypto?.subtle) throw new Error('crypto unavailable');
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  let out = '';
  for (const b of new Uint8Array(digest)) out += String.fromCharCode(b);
  return `SHA256:${btoa(out).replace(/=+$/, '')}`;
}

function SshKeyRow({
  sshKey,
  canRemove,
  removing,
  onRemove,
}: {
  sshKey: string;
  canRemove: boolean;
  removing: boolean;
  onRemove: () => void;
}) {
  const parsed = parseSshKeyDisplay(sshKey);
  const [fingerprint, setFingerprint] = useState<string | null>(null);
  const [fingerprintFailed, setFingerprintFailed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    sshFingerprint(sshKey)
      .then((fp) => {
        if (!cancelled) setFingerprint(fp);
      })
      .catch(() => {
        if (!cancelled) setFingerprintFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, [sshKey]);

  return (
    <li className="flex items-start justify-between gap-3 rounded-lg bg-slate-950/80 border border-slate-800 px-3 py-2.5 text-xs font-mono">
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex items-center gap-2 flex-wrap">
          <Badge tone="info">{parsed.keyType}</Badge>
          {parsed.comment && <span className="text-slate-200 truncate">{parsed.comment}</span>}
        </div>
        <div className="text-slate-300 truncate">{parsed.preview}</div>
        {fingerprint ? (
          <div className="flex items-center gap-1 text-slate-300">
            <span className="break-all">{fingerprint}</span>
            <CopyButton text={fingerprint} label={`Copy fingerprint for ${parsed.comment || parsed.keyType} key`} />
          </div>
        ) : fingerprintFailed ? (
          <div className="text-slate-300">Fingerprint unavailable — couldn&apos;t parse this key.</div>
        ) : (
          <div className="text-slate-300">Computing fingerprint…</div>
        )}
      </div>
      {canRemove && (
        <button
          type="button"
          disabled={removing}
          onClick={onRemove}
          aria-label={`Remove SSH key ${parsed.comment || parsed.keyType}`}
          className="shrink-0 inline-flex items-center justify-center min-h-11 min-w-11 p-1.5 rounded-md text-slate-300 hover:text-rose-300 hover:bg-rose-500/10 border border-transparent hover:border-rose-500/30 disabled:opacity-50 cursor-pointer focus-visible:outline-2 focus-visible:outline-rose-300"
        >
          <Trash2 className="h-4 w-4" aria-hidden />
        </button>
      )}
    </li>
  );
}

/* ---------------- Password strength ---------------- */

function passwordStrength(pw: string): { score: number; label: string } {
  if (!pw) return { score: 0, label: '' };
  let score = 0;
  if (pw.length >= 12) score++;
  if (pw.length >= 16) score++;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(pw)).length;
  if (classes >= 3) score++;
  if (classes === 4 && pw.length >= 20) score++;
  const label = ['Too weak', 'Weak', 'Fair', 'Good', 'Strong'][score];
  return { score, label };
}

function PasswordField({
  id,
  label,
  value,
  onChange,
  autoComplete,
  hint,
  error,
}: {
  id: string;
  label: string;
  value: string;
  onChange: (v: string) => void;
  autoComplete: string;
  hint?: string;
  error?: string;
}) {
  const [show, setShow] = useState(false);
  return (
    <Field id={id} label={label} hint={hint} error={error}>
      <div className="relative">
        <input
          id={id}
          type={show ? 'text' : 'password'}
          required
          value={value}
          onChange={(e) => onChange(e.target.value)}
          autoComplete={autoComplete}
          className={inputCls + ' pr-12'}
        />
        <button
          type="button"
          aria-label={show ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`}
          aria-pressed={show}
          onClick={() => setShow((s) => !s)}
          className="absolute right-1 top-1/2 -translate-y-1/2 inline-flex items-center justify-center min-h-9 min-w-9 p-1.5 rounded text-slate-300 hover:text-slate-100 cursor-pointer focus-visible:outline-2 focus-visible:outline-cyan-300"
        >
          {show ? <EyeOff className="h-4 w-4" aria-hidden /> : <Eye className="h-4 w-4" aria-hidden />}
        </button>
      </div>
    </Field>
  );
}

/* ---------------- Page ---------------- */

export default function AccountPage() {
  const toast = useToast();
  const confirm = useConfirm();
  const { data, loading, error, reload } = useApi<MeResponse>('/api/auth/me');
  const isLdap = data?.user.authMode === 'ldap';
  const sshApi = useApi<{ keys: string[] }>(isLdap ? '/api/auth/ssh-keys' : null);

  const [sshKeys, setSshKeys] = useState<string[]>([]);
  const [sshSaving, setSshSaving] = useState(false);
  const [newSshKey, setNewSshKey] = useState('');
  const [sshPassword, setSshPassword] = useState('');

  useEffect(() => {
    if (sshApi.data) setSshKeys(Array.isArray(sshApi.data.keys) ? sshApi.data.keys : []);
  }, [sshApi.data]);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordBusy, setPasswordBusy] = useState(false);

  // Sessions are defensive: endpoint may not exist yet (404 → quiet note).
  const [sessions, setSessions] = useState<SessionInfo[] | null>(null);
  const [sessionsState, setSessionsState] = useState<'loading' | 'ok' | 'unavailable' | 'error'>(
    'loading',
  );
  const [sessionsError, setSessionsError] = useState('');
  const [revokeAllBusy, setRevokeAllBusy] = useState(false);

  const loadSessions = useCallback(async () => {
    setSessionsState('loading');
    try {
      const d = await apiFetch<{ sessions: SessionInfo[] }>('/api/auth/sessions');
      setSessions(Array.isArray(d.sessions) ? d.sessions : []);
      setSessionsState('ok');
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        setSessionsState('unavailable');
      } else {
        setSessionsError(err instanceof Error ? err.message : 'Failed to load sessions');
        setSessionsState('error');
      }
    }
  }, []);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  async function revokeAllSessions() {
    const ok = await confirm({
      title: 'Revoke all sessions?',
      body: 'Every signed-in session for your account will be signed out, including this one. You will need to sign in again.',
      confirmLabel: 'Revoke all sessions',
    });
    if (!ok) return;
    setRevokeAllBusy(true);
    try {
      await apiFetch('/api/auth/sessions/revoke-all', { method: 'POST' });
      toast('success', 'All sessions revoked — sign in again to continue.');
      window.location.assign('/login');
    } catch (err) {
      toast(
        'error',
        err instanceof Error
          ? `Revoke failed: ${err.message}`
          : 'Session revocation is not available on this server yet.',
      );
    } finally {
      setRevokeAllBusy(false);
    }
  }

  async function persistSshKeys(nextKeys: string[], successMsg: string): Promise<boolean> {
    if (!sshPassword) {
      toast('error', 'Enter your current LDAP password to authorize SSH key changes.');
      document.getElementById('ssh-password')?.focus();
      return false;
    }
    setSshSaving(true);
    try {
      const out = await apiFetch<{ keys?: string[] }>('/api/auth/ssh-keys', {
        method: 'PUT',
        body: JSON.stringify({ currentPassword: sshPassword, keys: nextKeys }),
      });
      setSshKeys(Array.isArray(out.keys) ? out.keys : nextKeys);
      setSshPassword('');
      toast('success', successMsg);
      return true;
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to update SSH keys');
      return false;
    } finally {
      setSshSaving(false);
    }
  }

  async function onAddSshKey(e: React.FormEvent) {
    e.preventDefault();
    const candidate = newSshKey.trim();
    if (!candidate) return;
    if (sshKeys.some((k) => k.trim() === candidate)) {
      toast('error', 'That SSH key is already stored.');
      return;
    }
    if (await persistSshKeys([...sshKeys, candidate], 'SSH key added in OpenLDAP.')) {
      setNewSshKey('');
    }
  }

  async function onRemoveSshKey(index: number) {
    const parsed = parseSshKeyDisplay(sshKeys[index] ?? '');
    if (!sshPassword) {
      toast('error', 'Enter your current LDAP password below to authorize removing a key.');
      document.getElementById('ssh-password')?.focus();
      return;
    }
    const ok = await confirm({
      title: `Remove SSH key${parsed.comment ? ` “${parsed.comment}”` : ''}?`,
      body: 'Anything authenticating with this key will lose access once the change propagates.',
      confirmLabel: 'Remove key',
    });
    if (!ok) return;
    await persistSshKeys(
      sshKeys.filter((_, idx) => idx !== index),
      'SSH key removed from OpenLDAP.',
    );
  }

  const strength = passwordStrength(newPassword);
  const mismatch =
    confirmPassword.length > 0 && confirmPassword !== newPassword
      ? 'Passwords do not match.'
      : undefined;
  const tooShort =
    newPassword.length > 0 && newPassword.length < 12
      ? 'New password must be at least 12 characters.'
      : undefined;

  async function onChangePassword(e: React.FormEvent) {
    e.preventDefault();
    if (mismatch || tooShort) return;
    setPasswordBusy(true);
    try {
      await apiFetch('/api/auth/password', {
        method: 'POST',
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      toast('success', 'Password updated in OpenLDAP.');
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Password update failed');
    } finally {
      setPasswordBusy(false);
    }
  }

  return (
    <div className="space-y-6 max-w-2xl">
      <PageHeader title="ACCOUNT & IDENTITY">
        Your directory profile and administrator-enforced security policies.
      </PageHeader>

      {error && <ErrorBanner message={error} onRetry={() => void reload()} />}

      {loading && !data ? (
        <div className={panelCls}>
          <SkeletonRows rows={5} label="Loading your account" />
        </div>
      ) : !data ? (
        <EmptyState>
          Couldn&apos;t load your account — use Retry above. Your identity, password, and SSH key
          controls will appear once the server responds.
        </EmptyState>
      ) : (
        <>
          <section className={panelCls + ' space-y-3 text-sm font-mono'} aria-label="Directory identity">
            <div className="flex items-center gap-2 text-sm text-cyan-200 font-semibold">
              <Shield className="h-4 w-4 text-cyan-400" aria-hidden />
              Directory Identity
              {data.user.isAdmin && <Badge tone="warn">Admin</Badge>}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
              <div>
                <div className="text-xs text-slate-300">Username</div>
                <div className="text-slate-100">{data.user.username}</div>
              </div>
              <div>
                <div className="text-xs text-slate-300">Display name</div>
                <div className="text-slate-100">{data.user.displayName || '—'}</div>
              </div>
              <div>
                <div className="text-xs text-slate-300">Email</div>
                <div className="text-slate-100 break-all">{data.user.email || 'Not provided'}</div>
              </div>
              <div>
                <div className="text-xs text-slate-300">Auth backend</div>
                <div className="text-slate-100 uppercase">{data.user.authMode}</div>
              </div>
              <div className="sm:col-span-2">
                <div className="text-xs text-slate-300 mb-1">Groups</div>
                {data.user.groups.length > 0 ? (
                  <div className="flex flex-wrap gap-1.5">
                    {data.user.groups.map((g) => (
                      <Badge key={g} tone="info">
                        {g}
                      </Badge>
                    ))}
                  </div>
                ) : (
                  <div className="text-slate-300">No groups</div>
                )}
              </div>
              {data.user.dn && (
                <div className="sm:col-span-2">
                  <div className="text-xs text-slate-300">LDAP DN</div>
                  <div className="flex items-center gap-1">
                    <span className="text-violet-300 break-all flex-1">{data.user.dn}</span>
                    <CopyButton text={data.user.dn} label="Copy LDAP DN" />
                  </div>
                </div>
              )}
            </div>
          </section>

          <section className={panelCls + ' space-y-4'} aria-label="Password management">
            <div className="flex items-center gap-2 font-mono text-sm font-semibold text-slate-200">
              <Lock className="h-4 w-4 text-violet-400" aria-hidden />
              Password Management
            </div>

            {!data.config.features.allowPasswordChange ? (
              <p className="text-sm font-mono text-slate-300 bg-slate-950/80 border border-slate-800 rounded-lg p-3.5">
                Self-service password changes and resets are disabled by administrator policy.
                Contact your Axonwall administrator to rotate credentials.
              </p>
            ) : (
              <form onSubmit={onChangePassword} className="space-y-3">
                <PasswordField
                  id="password-current"
                  label="Current password"
                  value={currentPassword}
                  onChange={setCurrentPassword}
                  autoComplete="current-password"
                />
                <div>
                  <PasswordField
                    id="password-new"
                    label="New password"
                    value={newPassword}
                    onChange={setNewPassword}
                    autoComplete="new-password"
                    hint="Minimum 12 characters; longer with mixed character types is stronger."
                    error={tooShort}
                  />
                  {newPassword && (
                    <div className="mt-2" aria-live="polite">
                      <div
                        className="h-1.5 rounded bg-slate-800 overflow-hidden"
                        role="meter"
                        aria-label="Password strength"
                        aria-valuemin={0}
                        aria-valuemax={4}
                        aria-valuenow={strength.score}
                        aria-valuetext={strength.label}
                      >
                        <div
                          className={`h-full transition-all ${
                            strength.score <= 1
                              ? 'bg-rose-500'
                              : strength.score === 2
                                ? 'bg-amber-400'
                                : 'bg-emerald-400'
                          }`}
                          style={{ width: `${(strength.score / 4) * 100}%` }}
                        />
                      </div>
                      <p className="text-xs font-mono text-slate-300 mt-1">
                        Strength: {strength.label}
                      </p>
                    </div>
                  )}
                </div>
                <PasswordField
                  id="password-confirm"
                  label="Confirm new password"
                  value={confirmPassword}
                  onChange={setConfirmPassword}
                  autoComplete="new-password"
                  error={mismatch}
                />
                <button
                  type="submit"
                  disabled={passwordBusy || Boolean(mismatch) || Boolean(tooShort) || !currentPassword || !newPassword}
                  className={btnPrimary}
                >
                  {passwordBusy ? 'Updating…' : 'Update Password'}
                </button>
              </form>
            )}
          </section>

          <section className={panelCls + ' space-y-4'} aria-label="SSH public keys">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-mono text-sm font-semibold text-slate-200">
                <KeyRound className="h-4 w-4 text-cyan-400" aria-hidden />
                SSH Public Keys (OpenLDAP)
              </div>
              {isLdap && sshApi.data && (
                <span className="text-[11px] font-mono text-slate-300">{sshKeys.length} / 20 keys</span>
              )}
            </div>

            {!isLdap ? (
              <p className="text-sm font-mono text-slate-300 bg-slate-950/80 border border-slate-800 rounded-lg p-3.5">
                LDAP SSH key management requires LDAP authentication mode.
              </p>
            ) : (
              <div className="space-y-4">
                {!data.config.features.allowSshKeyManagement && (
                  <p className="text-sm font-mono text-slate-300 bg-slate-950/80 border border-slate-800 rounded-lg p-3.5">
                    Self-service SSH key updates are disabled by administrator policy. Existing
                    directory keys are shown read-only below.
                  </p>
                )}
                {sshApi.error && (
                  <ErrorBanner message={sshApi.error} onRetry={() => void sshApi.reload()} />
                )}

                {sshApi.loading && !sshApi.data ? (
                  <SkeletonRows rows={2} label="Loading SSH public keys" />
                ) : !sshApi.data ? (
                  <p className="text-sm font-mono text-slate-300">
                    Couldn&apos;t load your SSH keys — use Retry above.
                  </p>
                ) : sshKeys.length === 0 ? (
                  <p className="text-sm font-mono text-slate-300 bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5">
                    No SSH public keys stored in OpenLDAP yet.
                  </p>
                ) : (
                  <ul className="space-y-2">
                    {sshKeys.map((key, idx) => (
                      <SshKeyRow
                        key={`${idx}-${key}`}
                        sshKey={key}
                        canRemove={data.config.features.allowSshKeyManagement}
                        removing={sshSaving}
                        onRemove={() => void onRemoveSshKey(idx)}
                      />
                    ))}
                  </ul>
                )}

                {data.config.features.allowSshKeyManagement && (
                  <form onSubmit={onAddSshKey} className="space-y-3 pt-1">
                    <Field
                      id="ssh-password"
                      label="Current LDAP password"
                      hint="Required to authorize adding or removing SSH keys."
                    >
                      <input
                        id="ssh-password"
                        type="password"
                        value={sshPassword}
                        onChange={(e) => setSshPassword(e.target.value)}
                        disabled={sshSaving}
                        autoComplete="current-password"
                        className={inputCls}
                      />
                    </Field>
                    <Field id="ssh-new-key" label="Add SSH public key">
                      <textarea
                        id="ssh-new-key"
                        rows={3}
                        value={newSshKey}
                        onChange={(e) => setNewSshKey(e.target.value)}
                        disabled={sshSaving}
                        placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... user@host"
                        className={inputCls}
                      />
                    </Field>
                    <button
                      type="submit"
                      disabled={sshSaving || !newSshKey.trim() || !sshPassword}
                      className={btnPrimary}
                    >
                      <Plus className="h-3.5 w-3.5" aria-hidden />
                      {sshSaving ? 'Saving…' : 'Add SSH Key'}
                    </button>
                  </form>
                )}
              </div>
            )}
          </section>

          <section className={panelCls + ' space-y-4'} aria-label="Active sessions">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-mono text-sm font-semibold text-slate-200">
                <Shield className="h-4 w-4 text-cyan-400" aria-hidden />
                Active Sessions
              </div>
              {sessionsState === 'ok' && sessions !== null && sessions.length > 0 && (
                <button
                  type="button"
                  disabled={revokeAllBusy}
                  onClick={() => void revokeAllSessions()}
                  className="inline-flex items-center gap-1.5 px-3 py-2 min-h-11 rounded-lg text-xs font-mono text-rose-300 bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 disabled:opacity-50 cursor-pointer focus-visible:outline-2 focus-visible:outline-rose-300"
                >
                  {revokeAllBusy ? 'Revoking…' : 'Revoke all sessions'}
                </button>
              )}
            </div>

            {sessionsState === 'loading' ? (
              <SkeletonRows rows={2} label="Loading sessions" />
            ) : sessionsState === 'unavailable' ? (
              <p className="text-sm font-mono text-slate-300">
                Session list unavailable — this server doesn&apos;t expose active sessions yet.
              </p>
            ) : sessionsState === 'error' ? (
              <ErrorBanner message={sessionsError} onRetry={() => void loadSessions()} />
            ) : !sessions || sessions.length === 0 ? (
              <p className="text-sm font-mono text-slate-300">No active sessions reported.</p>
            ) : (
              <ul className="space-y-2">
                {sessions.map((s) => (
                  <li
                    key={s.id}
                    className="rounded-lg bg-slate-950/80 border border-slate-800 px-3 py-2.5 text-xs font-mono space-y-1"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-slate-200 break-all">{s.id}</span>
                      {s.current && <Badge tone="ok">This session</Badge>}
                      {s.ip && <span className="text-slate-300">{s.ip}</span>}
                    </div>
                    <div className="text-slate-300">
                      {s.createdAt && (
                        <>
                          Started{' '}
                          <span className="text-slate-300" title={formatDate(s.createdAt)}>
                            {relativeTime(s.createdAt)}
                          </span>
                        </>
                      )}
                      {s.createdAt && s.lastSeenAt && ' • '}
                      {s.lastSeenAt && (
                        <>
                          Last seen{' '}
                          <span className="text-slate-300" title={formatDate(s.lastSeenAt)}>
                            {relativeTime(s.lastSeenAt)}
                          </span>
                        </>
                      )}
                    </div>
                    {s.userAgent && (
                      <div className="text-slate-300 truncate" title={s.userAgent}>
                        {s.userAgent}
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>
        </>
      )}
    </div>
  );
}
