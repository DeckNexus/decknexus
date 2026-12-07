'use client';

import { useEffect, useState } from 'react';
import { Shield, Lock, CheckCircle2 } from 'lucide-react';
import type { SessionUser } from '@/lib/session';

interface MeResponse {
  user: SessionUser;
  config: {
    features: {
      allowSignup: boolean;
      allowPasswordReset: boolean;
      allowPasswordChange: boolean;
    };
  };
}

export default function AccountPage() {
  const [data, setData] = useState<MeResponse | null>(null);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    fetch('/api/auth/me')
      .then((r) => r.json())
      .then((d) => setData(d))
      .catch(() => undefined);
  }, []);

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
        </>
      )}
    </div>
  );
}
