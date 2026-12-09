'use client';

import { useEffect, useState } from 'react';
import { Shield, Lock, CheckCircle2, KeyRound, Plus, Trash2 } from 'lucide-react';
import type { SessionUser } from '@/lib/session';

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

function parseSshKeyDisplay(key: string): { keyType: string; preview: string; comment: string } {
  const parts = key.trim().split(/\s+/);
  const keyType = parts[0] || 'ssh';
  const keyData = parts[1] || '';
  const comment = parts.slice(2).join(' ');
  const preview =
    keyData.length > 28
      ? `${keyData.slice(0, 16)}...${keyData.slice(-10)}`
      : keyData;
  return { keyType, preview, comment };
}

export default function AccountPage() {
  const [data, setData] = useState<MeResponse | null>(null);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');
  const [sshKeys, setSshKeys] = useState<string[]>([]);
  const [sshLoading, setSshLoading] = useState(false);
  const [sshSaving, setSshSaving] = useState(false);
  const [newSshKey, setNewSshKey] = useState('');
  const [sshPassword, setSshPassword] = useState('');
  const [sshStatus, setSshStatus] = useState('');
  const [sshError, setSshError] = useState('');

  useEffect(() => {
    fetch('/api/auth/me')
      .then((r) => r.json())
      .then((d: MeResponse) => {
        setData(d);
        if (d?.user?.authMode === 'ldap') {
          setSshLoading(true);
          fetch('/api/auth/ssh-keys')
            .then(async (res) => {
              const out = await res.json().catch(() => ({}));
              if (!res.ok) {
                throw new Error(out.error || 'Failed to load SSH keys');
              }
              setSshKeys(Array.isArray(out.keys) ? out.keys : []);
            })
            .catch((err: unknown) => {
              setSshError(err instanceof Error ? err.message : 'Failed to load SSH keys');
            })
            .finally(() => setSshLoading(false));
        }
      })
      .catch(() => undefined);
  }, []);

  async function persistSshKeys(nextKeys: string[]): Promise<boolean> {
    if (!sshPassword) {
      setSshError('Enter your current LDAP password to authorize SSH key changes.');
      return false;
    }
    setSshSaving(true);
    setSshStatus('');
    setSshError('');
    try {
      const res = await fetch('/api/auth/ssh-keys', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ currentPassword: sshPassword, keys: nextKeys }),
      });
      const out = await res.json().catch(() => ({}));
      if (!res.ok) {
        setSshError(out.error || 'Failed to update SSH keys');
        return false;
      }
      setSshKeys(Array.isArray(out.keys) ? out.keys : nextKeys);
      setSshPassword('');
      setSshStatus('SSH keys updated in OpenLDAP.');
      return true;
    } catch {
      setSshError('Failed to update SSH keys');
      return false;
    } finally {
      setSshSaving(false);
    }
  }

  async function onAddSshKey(e: React.FormEvent) {
    e.preventDefault();
    const candidate = newSshKey.trim();
    if (!candidate) return;
    const ok = await persistSshKeys([...sshKeys, candidate]);
    if (ok) {
      setNewSshKey('');
    }
  }

  async function onRemoveSshKey(index: number) {
    const nextKeys = sshKeys.filter((_, idx) => idx !== index);
    await persistSshKeys(nextKeys);
  }

  async function onChangePassword(e: React.FormEvent) {
    e.preventDefault();
    setStatus('');
    setError('');
    const res = await fetch('/api/auth/password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ currentPassword, newPassword }),
    });
    const out = await res.json().catch(() => ({}));
    if (!res.ok) {
      setError(out.error || 'Password update failed');
      return;
    }
    setCurrentPassword('');
    setNewPassword('');
    setStatus('Password updated in OpenLDAP.');
  }

  return (
    <div className="space-y-6 max-w-2xl">
      <div>
        <h1 className="font-mono text-2xl font-bold text-cyan-300">ACCOUNT & IDENTITY</h1>
        <p className="text-sm text-slate-400">
          Your directory profile and administrator-enforced security policies.
        </p>
      </div>

      {data && (
        <>
          <section className="rounded-xl bg-[#0a0f1d]/90 border border-slate-800 p-5 space-y-3 text-xs font-mono">
            <div className="flex items-center gap-2 text-sm text-cyan-200 font-semibold">
              <Shield className="h-4 w-4 text-cyan-400" />
              Directory Identity
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
              <div>
                <div className="text-slate-500">Username</div>
                <div className="text-slate-100">{data.user.username}</div>
              </div>
              <div>
                <div className="text-slate-500">Auth Backend</div>
                <div className="text-slate-100 uppercase">{data.user.authMode}</div>
              </div>
              {data.user.dn && (
                <div className="sm:col-span-2">
                  <div className="text-slate-500">LDAP DN</div>
                  <div className="text-violet-300 break-all">{data.user.dn}</div>
                </div>
              )}
            </div>
          </section>

          <section className="rounded-xl bg-[#0a0f1d]/90 border border-slate-800 p-5 space-y-4">
            <div className="flex items-center gap-2 font-mono text-sm font-semibold text-slate-200">
              <Lock className="h-4 w-4 text-violet-400" />
              Password Management
            </div>

            {!data.config.features.allowPasswordChange ? (
              <p className="text-xs font-mono text-slate-400 bg-slate-950/80 border border-slate-800 rounded-lg p-3.5">
                Self-service password changes and resets are disabled by administrator policy.
                Contact your Axonwall administrator to rotate credentials.
              </p>
            ) : (
              <form onSubmit={onChangePassword} className="space-y-3">
                {error && (
                  <div className="p-3 rounded bg-rose-500/10 border border-rose-500/40 text-xs font-mono text-rose-200">
                    {error}
                  </div>
                )}
                {status && (
                  <div className="p-3 rounded bg-emerald-500/10 border border-emerald-500/40 text-xs font-mono text-emerald-200 flex items-center gap-2">
                    <CheckCircle2 className="h-4 w-4" /> {status}
                  </div>
                )}
                <input
                  type="password"
                  required
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  placeholder="Current password"
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                />
                <input
                  type="password"
                  required
                  minLength={12}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="New password (min 12 chars)"
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                />
                <button
                  type="submit"
                  className="px-4 py-2 rounded-lg bg-violet-500 hover:bg-violet-400 text-slate-950 font-mono text-xs font-bold cursor-pointer"
                >
                  Update Password
                </button>
              </form>
            )}
          </section>

          <section className="rounded-xl bg-[#0a0f1d]/90 border border-slate-800 p-5 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-mono text-sm font-semibold text-slate-200">
                <KeyRound className="h-4 w-4 text-cyan-400" />
                SSH Public Keys (OpenLDAP)
              </div>
              {data.user.authMode === 'ldap' && (
                <span className="text-[11px] font-mono text-slate-400">
                  {sshKeys.length} / 20 keys
                </span>
              )}
            </div>

            {data.user.authMode !== 'ldap' ? (
              <p className="text-xs font-mono text-slate-400 bg-slate-950/80 border border-slate-800 rounded-lg p-3.5">
                LDAP SSH key management requires LDAP authentication mode.
              </p>
            ) : (
              <div className="space-y-4">
                {!data.config.features.allowSshKeyManagement && (
                  <p className="text-xs font-mono text-slate-400 bg-slate-950/80 border border-slate-800 rounded-lg p-3.5">
                    Self-service SSH key updates are disabled by administrator policy. Existing
                    directory keys are shown read-only below.
                  </p>
                )}
                {sshError && (
                  <div className="p-3 rounded bg-rose-500/10 border border-rose-500/40 text-xs font-mono text-rose-200">
                    {sshError}
                  </div>
                )}
                {sshStatus && (
                  <div className="p-3 rounded bg-emerald-500/10 border border-emerald-500/40 text-xs font-mono text-emerald-200 flex items-center gap-2">
                    <CheckCircle2 className="h-4 w-4 shrink-0" /> {sshStatus}
                  </div>
                )}

                {sshLoading ? (
                  <div className="text-xs font-mono text-slate-400">Loading SSH public keys...</div>
                ) : sshKeys.length === 0 ? (
                  <div className="text-xs font-mono text-slate-500 bg-slate-950/60 border border-slate-800/80 rounded-lg p-3.5">
                    No SSH public keys stored in OpenLDAP yet.
                  </div>
                ) : (
                  <ul className="space-y-2">
                    {sshKeys.map((key, idx) => {
                      const parsed = parseSshKeyDisplay(key);
                      return (
                        <li
                          key={key}
                          className="flex items-center justify-between gap-3 rounded-lg bg-slate-950/80 border border-slate-800 px-3 py-2.5 text-xs font-mono"
                        >
                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-[10px]">
                                {parsed.keyType}
                              </span>
                              {parsed.comment && (
                                <span className="text-slate-200 truncate">{parsed.comment}</span>
                              )}
                            </div>
                            <div className="text-slate-400 truncate">{parsed.preview}</div>
                          </div>
                          {data.config.features.allowSshKeyManagement && (
                            <button
                              type="button"
                              disabled={sshSaving}
                              onClick={() => onRemoveSshKey(idx)}
                              aria-label={`Remove SSH key ${parsed.comment || idx + 1}`}
                              className="p-1.5 rounded-md text-slate-400 hover:text-rose-300 hover:bg-rose-500/10 border border-transparent hover:border-rose-500/30 transition-colors disabled:opacity-50 cursor-pointer"
                            >
                              <Trash2 className="h-4 w-4" />
                            </button>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                )}

                {data.config.features.allowSshKeyManagement && (
                  <form onSubmit={onAddSshKey} className="space-y-2.5 pt-1">
                    <label className="block text-xs font-mono text-slate-300">
                      Add SSH Public Key
                    </label>
                    <input
                      type="password"
                      required
                      value={sshPassword}
                      onChange={(e) => setSshPassword(e.target.value)}
                      disabled={sshSaving}
                      placeholder="Current LDAP password (required to authorize key changes)"
                      className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-cyan-500"
                    />
                    <textarea
                      rows={3}
                      value={newSshKey}
                      onChange={(e) => setNewSshKey(e.target.value)}
                      disabled={sshSaving}
                      placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... user@host"
                      className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-cyan-500"
                    />
                    <button
                      type="submit"
                      disabled={sshSaving || !newSshKey.trim() || !sshPassword}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-mono text-xs font-bold cursor-pointer"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      {sshSaving ? 'Saving...' : 'Add SSH Key'}
                    </button>
                  </form>
                )}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
