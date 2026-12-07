'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Terminal, Lock, ShieldAlert, ArrowRight } from 'lucide-react';

interface PublicConfig {
  portalName: string;
  headscalePublicUrl: string;
  authMode: 'ldap' | 'standalone';
  features: {
    allowSignup: boolean;
    allowPasswordReset: boolean;
    allowPasswordChange: boolean;
  };
}

export default function LoginPage() {
  const router = useRouter();
  const [config, setConfig] = useState<PublicConfig | null>(null);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    fetch('/api/config/public')
      .then((r) => r.json())
      .then((d) => setConfig(d))
      .catch(() => undefined);
  }, []);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || 'Authentication failed');
      } else {
        router.push('/decks');
        router.refresh();
      }
    } catch {
      setError('Network error contacting DeckNexus');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center p-4">
      <div className="w-full max-w-md rounded-2xl bg-[#0a0f1d]/95 border border-cyan-500/30 shadow-[0_0_50px_rgba(34,211,238,0.12)] p-7 space-y-6">
        <div className="space-y-2 text-center">
          <div className="mx-auto h-12 w-12 rounded-xl bg-gradient-to-br from-cyan-400/20 to-violet-500/25 border border-cyan-400/50 flex items-center justify-center">
            <Terminal className="h-6 w-6 text-cyan-300" />
          </div>
          <h1 className="font-mono text-2xl font-bold tracking-wider text-cyan-300">
            DECK<span className="text-violet-400">NEXUS</span>
          </h1>
          <p className="text-xs font-mono text-slate-400">
            {config?.authMode === 'standalone'
              ? 'Standalone Headscale Mesh Portal'
              : 'Axonwall Directory & Headscale Mesh Portal'}
          </p>
        </div>

        {error && (
          <div className="flex items-start gap-2.5 p-3 rounded-lg bg-rose-500/10 border border-rose-500/40 text-xs text-rose-200">
            <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5 text-rose-400" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={onSubmit} className="space-y-4">
          <div className="space-y-1.5">
            <label className="block text-xs font-mono uppercase tracking-wider text-slate-400">
              Username
            </label>
            <input
              type="text"
              required
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="operator"
              className="w-full px-3.5 py-2.5 rounded-lg bg-slate-950/90 border border-slate-700 focus:border-cyan-400 focus:outline-none text-sm font-mono text-slate-100"
            />
          </div>

          <div className="space-y-1.5">
            <label className="block text-xs font-mono uppercase tracking-wider text-slate-400">
              Password
            </label>
            <input
              type="password"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••••••"
              className="w-full px-3.5 py-2.5 rounded-lg bg-slate-950/90 border border-slate-700 focus:border-cyan-400 focus:outline-none text-sm font-mono text-slate-100"
            />
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg bg-gradient-to-r from-cyan-500 to-violet-500 hover:from-cyan-400 hover:to-violet-400 disabled:opacity-50 text-slate-950 font-mono text-sm font-bold transition-all cursor-pointer"
          >
            {loading ? 'Authenticating...' : 'Jack In'}
            <ArrowRight className="h-4 w-4" />
          </button>
        </form>

        <div className="pt-3 border-t border-slate-800/80 text-[11px] font-mono text-slate-500 flex items-center justify-between">
          <span className="flex items-center gap-1.5">
            <Lock className="h-3.5 w-3.5 text-cyan-400/70" />
            {config?.features.allowSignup ? 'Signup enabled' : 'Invite / Admin-provisioned'}
          </span>
          <span>
            {config?.features.allowPasswordReset ? 'Reset enabled' : 'Resets restricted'}
          </span>
        </div>
      </div>
    </div>
  );
}
