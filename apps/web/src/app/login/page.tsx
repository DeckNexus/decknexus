'use client';

import { ArrowLeft, ArrowRight, CheckCircle2, Eye, EyeOff, Lock, ShieldAlert, Terminal } from 'lucide-react';
import { useRouter } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';
import { btnGhost, btnPrimary, Field, inputCls } from '@/components/ui';

interface PublicConfig {
  portalName?: string;
  authMode?: string;
  features?: {
    allowSignup?: boolean;
    allowPasswordReset?: boolean;
    allowPasswordChange?: boolean;
  };
}

type Mode = 'signin' | 'signup' | 'reset';

/** Only same-origin absolute paths are honoured as post-login targets. */
function safeNext(raw: string | null): string {
  if (!raw) return '/';
  if (!raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/\\')) return '/';
  return raw;
}

async function postJson(path: string, body: Record<string, string>) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  return { res, data };
}

function serverMessage(data: Record<string, unknown>, fallback: string): string {
  if (typeof data.error === 'string' && data.error) return data.error;
  if (typeof data.message === 'string' && data.message) return data.message;
  return fallback;
}

export default function LoginPage() {
  const router = useRouter();
  const [config, setConfig] = useState<PublicConfig | null>(null);
  const [mode, setMode] = useState<Mode>('signin');
  const [next, setNext] = useState('/');
  const [inviteToken, setInviteToken] = useState('');

  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [secret, setSecret] = useState('');
  const [secretConfirm, setSecretConfirm] = useState('');
  const [resetId, setResetId] = useState('');
  const [showSecret, setShowSecret] = useState(false);
  // MFA second step: set when login answers 401 code=mfa_required; the
  // username/password above are resent with {totp} to complete sign-in.
  const [mfaStep, setMfaStep] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  const mfaInputRef = useRef<HTMLInputElement | null>(null);

  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [loading, setLoading] = useState(false);

  // Query params are read from window so this page needs no Suspense
  // boundary for useSearchParams.
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    setNext(safeNext(params.get('next')));
    const invite = params.get('invite') || '';
    if (invite) {
      setInviteToken(invite);
      setMode('signup');
    }
    const prefillUser = params.get('username');
    const prefillEmail = params.get('email');
    if (prefillUser) setUsername(prefillUser);
    if (prefillEmail) setEmail(prefillEmail);
  }, []);

  useEffect(() => {
    fetch('/api/config/public')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => setConfig(d as PublicConfig | null))
      .catch(() => undefined);
  }, []);

  const allowSignup = Boolean(config?.features?.allowSignup) || Boolean(inviteToken);
  const allowReset = Boolean(config?.features?.allowPasswordReset);

  // If config arrives and the current mode turns out to be disabled
  // (and no invite justifies it), fall back to sign-in.
  useEffect(() => {
    if (!config) return;
    if (mode === 'signup' && !allowSignup) setMode('signin');
    if (mode === 'reset' && !allowReset) setMode('signin');
  }, [config, mode, allowSignup, allowReset]);

  // Move focus to the code field when the MFA step appears.
  useEffect(() => {
    if (mfaStep) mfaInputRef.current?.focus();
  }, [mfaStep]);

  function switchMode(nextMode: Mode) {
    setMode(nextMode);
    setError('');
    setNotice('');
    setShowSecret(false);
    setMfaStep(false);
    setMfaCode('');
  }

  /** Abandon the MFA step: drop the code and the retained password. */
  function cancelMfa() {
    setMfaStep(false);
    setMfaCode('');
    setSecret('');
    setError('');
    setNotice('');
  }

  /**
   * One login attempt. Without `totp`, an MFA-enabled account answers
   * 401 {code:'mfa_required', mfaRequired:true} (no session cookie) and
   * we advance to the code step; with `totp` (TOTP or recovery code)
   * the same endpoint completes sign-in, or 401 {code:'mfa_failed'}.
   */
  async function attemptSignIn(totp?: string) {
    setError('');
    setNotice('');
    setLoading(true);
    try {
      const body: Record<string, string> = { username, password: secret };
      if (totp) body.totp = totp;
      const { res, data } = await postJson('/api/auth/login', body);
      if (!res.ok) {
        if (res.status === 401 && (data.code === 'mfa_required' || data.mfaRequired === true)) {
          setMfaCode('');
          setMfaStep(true);
          setNotice('Password accepted — enter your authenticator or recovery code to finish signing in.');
          return;
        }
        if (data.code === 'mfa_failed') {
          // Stay on the code step; a presented code must not be replayed.
          setMfaCode('');
          setError(serverMessage(data, 'Invalid MFA code'));
          return;
        }
        setError(serverMessage(data, 'Authentication failed'));
        return;
      }
      setMfaStep(false);
      setMfaCode('');
      router.push(next);
      router.refresh();
    } catch {
      setError('Network error contacting DeckNexus');
    } finally {
      setLoading(false);
    }
  }

  async function onSignIn(e: React.FormEvent) {
    e.preventDefault();
    await attemptSignIn();
  }

  async function onMfaSignIn(e: React.FormEvent) {
    e.preventDefault();
    const totp = mfaCode.trim();
    if (!totp) return;
    await attemptSignIn(totp);
  }

  async function onSignUp(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setNotice('');
    if (secret !== secretConfirm) {
      setError('Passwords do not match');
      return;
    }
    setLoading(true);
    try {
      const password = secret;
      const body: Record<string, string> = { username, password };
      if (email.trim()) body.email = email.trim();
      if (inviteToken) body.inviteToken = inviteToken;
      const { res, data } = await postJson('/api/auth/signup', body);
      if (!res.ok) {
        setError(serverMessage(data, 'Account creation failed'));
        return;
      }
      // Some backends sign the new user in immediately.
      if (data.user) {
        router.push(next);
        router.refresh();
        return;
      }
      setSecret('');
      setSecretConfirm('');
      setMode('signin');
      setNotice(serverMessage(data, 'Account created — you can now sign in.'));
    } catch {
      setError('Network error contacting DeckNexus');
    } finally {
      setLoading(false);
    }
  }

  async function onReset(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setNotice('');
    const identifier = resetId.trim();
    if (!identifier) return;
    setLoading(true);
    try {
      const body: Record<string, string> = identifier.includes('@') ? { email: identifier } : { username: identifier };
      const { res, data } = await postJson('/api/auth/password-reset', body);
      if (!res.ok) {
        setError(serverMessage(data, 'Password reset request failed'));
        return;
      }
      setNotice(serverMessage(data, 'If an account matches, password-reset instructions have been sent.'));
    } catch {
      setError('Network error contacting DeckNexus');
    } finally {
      setLoading(false);
    }
  }

  const portalName = config?.portalName?.trim();
  const subtitle =
    portalName && portalName.toLowerCase() !== 'decknexus'
      ? portalName
      : config?.authMode === 'standalone'
        ? 'Standalone Headscale Mesh Portal'
        : 'Axonwall Directory & Headscale Mesh Portal';

  const tabs: Array<{ id: Mode; label: string; show: boolean }> = [
    { id: 'signin', label: 'Sign in', show: true },
    { id: 'signup', label: 'Create account', show: allowSignup },
    { id: 'reset', label: 'Reset password', show: allowReset },
  ];

  const secretField = (id: string, label: string, autoComplete: string, value: string, set: (v: string) => void) => (
    <Field id={id} label={label}>
      <div className="relative">
        <input
          id={id}
          type={showSecret ? 'text' : 'password'}
          required
          autoComplete={autoComplete}
          value={value}
          onChange={(e) => set(e.target.value)}
          placeholder="••••••••••••"
          className={`${inputCls} pr-12`}
        />
        <button
          type="button"
          onClick={() => setShowSecret((s) => !s)}
          aria-label={showSecret ? 'Hide password' : 'Show password'}
          aria-pressed={showSecret}
          className="absolute right-1 top-1/2 flex min-h-11 min-w-11 -translate-y-1/2 items-center justify-center rounded-lg text-muted hover:text-accent focus-visible:outline-2 focus-visible:outline-accent cursor-pointer"
        >
          {showSecret ? <EyeOff className="h-4 w-4" aria-hidden /> : <Eye className="h-4 w-4" aria-hidden />}
        </button>
      </div>
    </Field>
  );

  return (
    <div className="min-h-screen flex items-center justify-center p-4">
      <div className="w-full max-w-md rounded-2xl bg-panel/95 border border-accent/30 shadow-[0_0_50px_rgba(0,255,136,0.12)] p-7 space-y-6">
        <div className="space-y-2 text-center">
          <div className="mx-auto h-12 w-12 rounded-xl bg-gradient-to-br from-accent/20 to-info/25 border border-accent/50 flex items-center justify-center">
            <Terminal className="h-6 w-6 text-accent" aria-hidden />
          </div>
          <h1 className="font-mono text-2xl font-bold tracking-wider text-accent">
            DECK<span className="text-info">NEXUS</span>
          </h1>
          <p className="text-xs font-mono text-muted">{subtitle}</p>
        </div>

        {(allowSignup || allowReset) && !mfaStep && (
          <div
            role="tablist"
            aria-label="Account access"
            className="flex rounded-lg border border-border-strong bg-obsidian/80 p-1"
          >
            {tabs
              .filter((t) => t.show)
              .map((t) => (
                <button
                  key={t.id}
                  type="button"
                  role="tab"
                  aria-selected={mode === t.id}
                  onClick={() => switchMode(t.id)}
                  className={`min-h-11 flex-1 rounded-md px-2 font-mono text-xs font-bold cursor-pointer focus-visible:outline-2 focus-visible:outline-accent ${
                    mode === t.id ? 'bg-accent text-obsidian' : 'text-muted hover:text-accent'
                  }`}
                >
                  {t.label}
                </button>
              ))}
          </div>
        )}

        {inviteToken && mode === 'signup' && (
          <p
            role="status"
            className="p-3 rounded-lg bg-accent/10 border border-accent/40 text-xs font-mono text-accent-ink"
          >
            You have been invited — create your account to join the mesh.
          </p>
        )}

        {error && (
          <div
            role="alert"
            className="flex items-start gap-2.5 p-3 rounded-lg bg-bad/10 border border-bad/40 text-xs text-bad"
          >
            <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5 text-bad" aria-hidden />
            <span>{error}</span>
          </div>
        )}

        {notice && (
          <div
            role="status"
            className="flex items-start gap-2.5 p-3 rounded-lg bg-ok/10 border border-ok/40 text-xs text-ok"
          >
            <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5 text-ok" aria-hidden />
            <span>{notice}</span>
          </div>
        )}

        {mode === 'signin' && mfaStep && (
          <form onSubmit={onMfaSignIn} aria-busy={loading} className="space-y-4">
            <div className="space-y-1 text-center">
              <h2 className="font-mono text-sm font-bold tracking-wider text-accent">Two-factor authentication</h2>
              <p className="text-xs text-muted">
                Enter the 6-digit code from your authenticator app, or a single-use recovery code, for{' '}
                <span className="font-mono text-accent-ink">{username}</span>.
              </p>
            </div>
            <Field id="login-mfa-code" label="Authenticator or recovery code">
              <input
                id="login-mfa-code"
                ref={mfaInputRef}
                type="text"
                required
                autoComplete="one-time-code"
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder="123456 or XXXX-XXXX-XXXX-XXXX"
                className={inputCls}
              />
            </Field>
            <button
              type="submit"
              disabled={loading || mfaCode.trim().length < 6}
              className={`${btnPrimary} w-full bg-gradient-to-r from-accent to-info hover:from-accent hover:to-info text-sm`}
            >
              {loading ? 'Verifying…' : 'Verify & sign in'}
              <ArrowRight className="h-4 w-4" aria-hidden />
            </button>
            <button type="button" onClick={cancelMfa} disabled={loading} className={`${btnGhost} w-full`}>
              <ArrowLeft className="h-4 w-4" aria-hidden />
              Back to sign in
            </button>
          </form>
        )}

        {mode === 'signin' && !mfaStep && (
          <form onSubmit={onSignIn} aria-busy={loading} className="space-y-4">
            <Field id="login-username" label="Username">
              <input
                id="login-username"
                type="text"
                required
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="operator"
                className={inputCls}
              />
            </Field>
            {secretField('login-password', 'Password', 'current-password', secret, setSecret)}
            <button
              type="submit"
              disabled={loading}
              className={`${btnPrimary} w-full bg-gradient-to-r from-accent to-info hover:from-accent hover:to-info text-sm`}
            >
              {loading ? 'Authenticating…' : 'Jack In'}
              <ArrowRight className="h-4 w-4" aria-hidden />
            </button>
          </form>
        )}

        {mode === 'signup' && (
          <form onSubmit={onSignUp} aria-busy={loading} className="space-y-4">
            <Field id="signup-username" label="Username">
              <input
                id="signup-username"
                type="text"
                required
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="operator"
                className={inputCls}
              />
            </Field>
            <Field id="signup-email" label="Email (optional)">
              <input
                id="signup-email"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="person@example.com"
                className={inputCls}
              />
            </Field>
            {secretField('signup-password', 'Password', 'new-password', secret, setSecret)}
            <Field id="signup-password-confirm" label="Confirm password">
              <input
                id="signup-password-confirm"
                type={showSecret ? 'text' : 'password'}
                required
                autoComplete="new-password"
                value={secretConfirm}
                onChange={(e) => setSecretConfirm(e.target.value)}
                placeholder="••••••••••••"
                className={inputCls}
              />
            </Field>
            <button
              type="submit"
              disabled={loading}
              className={`${btnPrimary} w-full bg-gradient-to-r from-accent to-info hover:from-accent hover:to-info text-sm`}
            >
              {loading ? 'Creating account…' : 'Create account'}
              <ArrowRight className="h-4 w-4" aria-hidden />
            </button>
          </form>
        )}

        {mode === 'reset' && (
          <form onSubmit={onReset} aria-busy={loading} className="space-y-4">
            <p className="text-sm text-muted">
              Enter your username or email and we will send password-reset instructions if an account matches.
            </p>
            <Field id="reset-identifier" label="Username or email">
              <input
                id="reset-identifier"
                type="text"
                required
                autoComplete="username"
                value={resetId}
                onChange={(e) => setResetId(e.target.value)}
                placeholder="operator or person@example.com"
                className={inputCls}
              />
            </Field>
            <button
              type="submit"
              disabled={loading}
              className={`${btnPrimary} w-full bg-gradient-to-r from-accent to-info hover:from-accent hover:to-info text-sm`}
            >
              {loading ? 'Sending…' : 'Send reset instructions'}
              <ArrowRight className="h-4 w-4" aria-hidden />
            </button>
          </form>
        )}

        <div className="pt-3 border-t border-border/80 text-[11px] font-mono text-muted flex items-center justify-between gap-2">
          <span className="flex items-center gap-1.5">
            <Lock className="h-3.5 w-3.5 text-accent/70" aria-hidden />
            {inviteToken ? 'Invite accepted' : allowSignup ? 'Signup enabled' : 'Invite / Admin-provisioned'}
          </span>
          <span>{allowReset ? 'Reset enabled' : 'Resets restricted'}</span>
        </div>
      </div>
    </div>
  );
}
