'use client';

import { Terminal } from 'lucide-react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { btnPrimary, Field, inputCls } from '@/components/ui';

/** Invite accept page: target of inviteUrl (/invite?token=…). */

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

export default function InvitePage() {
  const router = useRouter();
  const [token, setToken] = useState('');
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const { token: t, username: u } = tokenFromUrl();
    setToken(t);
    if (u) setUsername(u);
  }, []);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    if (!token) {
      setError('This invite link is missing its token. Ask an administrator to re-invite you.');
      return;
    }
    if (password !== confirm) {
      setError('Passwords do not match');
      return;
    }
    setBusy(true);
    try {
      const res = await fetch('/api/users/invite/accept', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          token,
          password,
          ...(displayName.trim() ? { displayName: displayName.trim() } : {}),
        }),
      });
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok) {
        setError(typeof data.error === 'string' ? data.error : 'Invite acceptance failed');
        return;
      }
      const created = typeof data.username === 'string' ? data.username : username;
      router.push(`/login?username=${encodeURIComponent(created)}`);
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
          <h1 className="font-mono text-xl font-bold tracking-wider text-accent">Accept invite</h1>
          <p className="text-xs font-mono text-muted">
            Choose a password to create your DeckNexus account. The invite link is single-use.
          </p>
        </div>
        {error && (
          <p role="alert" className="rounded-lg border border-bad/40 bg-bad/10 px-3 py-2 text-sm text-bad">
            {error}
          </p>
        )}
        <form onSubmit={onSubmit} className="space-y-4">
          {username && (
            <Field id="invite-username" label="Username (from invite)">
              <input id="invite-username" value={username} readOnly className={inputCls} />
            </Field>
          )}
          <Field id="invite-display-name" label="Display name (optional)">
            <input
              id="invite-display-name"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              autoComplete="name"
              className={inputCls}
            />
          </Field>
          <Field id="invite-password" label="Password (at least 12 characters)">
            <input
              id="invite-password"
              type="password"
              required
              minLength={12}
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className={inputCls}
            />
          </Field>
          <Field id="invite-password-confirm" label="Confirm password">
            <input
              id="invite-password-confirm"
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
            {busy ? 'Creating account…' : 'Create account'}
          </button>
        </form>
        <p className="text-center text-xs font-mono text-muted">
          Already have an account?{' '}
          <Link href="/login" className="text-accent underline">
            Sign in
          </Link>
        </p>
      </div>
    </div>
  );
}
