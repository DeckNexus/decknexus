'use client';

import { Terminal } from 'lucide-react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { btnPrimary, Field, inputCls } from '@/components/ui';

/** Password-reset completion page: target of resetUrl (/password-reset?token=…). */

/** Token from URL fragment so it never hits server logs; query-string
 *  fallback for links issued before Plan II. Scrubbed from address bar. */
function tokenFromUrl(): { token: string; username: string } {
  const fragment = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  const query = new URLSearchParams(window.location.search);
  const token = fragment.get('token') || query.get('token') || '';
  const username = fragment.get('username') || query.get('username') || '';
  if (token) window.history.replaceState(null, '', window.location.pathname);
  return { token, username };
}

export default function PasswordResetPage() {
  const router = useRouter();
  const [token, setToken] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setToken(tokenFromUrl().token);
  }, []);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    if (!token) {
      setError('This reset link is missing its token. Request a new reset link from the sign-in page.');
      return;
    }
    if (password !== confirm) {
      setError('Passwords do not match');
      return;
    }
    setBusy(true);
    try {
      const res = await fetch('/api/auth/password-reset/complete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, newPassword: password }),
      });
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok) {
        setError(typeof data.error === 'string' ? data.error : 'Password reset failed');
        return;
      }
      const username = typeof data.username === 'string' ? data.username : '';
      router.push(username ? `/login?username=${encodeURIComponent(username)}` : '/login');
    } catch {
      setError('Network error contacting DeckNexus');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center p-4">
      <div className="w-full max-w-md rounded-2xl bg-panel/95 border border-accent/30 p-7 space-y-5">
        <div className="space-y-2 text-center">
          <div className="mx-auto h-12 w-12 rounded-xl bg-gradient-to-br from-accent/20 to-info/25 border border-accent/50 flex items-center justify-center">
            <Terminal className="h-6 w-6 text-accent" aria-hidden />
          </div>
          <h1 className="font-mono text-xl font-bold tracking-wider text-accent">Reset password</h1>
          <p className="text-xs font-mono text-muted">
            Choose a new password. The reset link is single-use and existing sessions are revoked.
          </p>
        </div>
        {error && (
          <p role="alert" className="rounded-lg border border-bad/40 bg-bad/10 px-3 py-2 text-sm text-bad">
            {error}
          </p>
        )}
        <form onSubmit={onSubmit} className="space-y-4">
          <Field id="reset-password" label="New password (at least 12 characters)">
            <input
              id="reset-password"
              type="password"
              required
              minLength={12}
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className={inputCls}
            />
          </Field>
          <Field id="reset-password-confirm" label="Confirm new password">
            <input
              id="reset-password-confirm"
              type="password"
              required
              minLength={12}
              autoComplete="new-password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              className={inputCls}
            />
          </Field>
          <button type="submit" disabled={busy} className={`${btnPrimary} w-full`}>
            {busy ? 'Resetting…' : 'Reset password'}
          </button>
        </form>
        <p className="text-center text-xs font-mono text-muted">
          Remembered it?{' '}
          <Link href="/login" className="text-accent underline">
            Sign in
          </Link>
        </p>
      </div>
    </div>
  );
}
