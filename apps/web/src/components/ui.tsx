'use client';

/**
 * Shared portal UI kit (Plan I §6.3/§6.6): apiFetch with 401 redirect,
 * useApi data hook, toasts, confirm dialog (type-to-confirm), skeletons,
 * error/empty states, copy button, time helpers, form primitives.
 * Pages should use these instead of re-implementing fetch/state boilerplate.
 */

import { AlertTriangle, Check, Copy, RefreshCw, X } from 'lucide-react';
import { createContext, type ReactNode, useCallback, useContext, useEffect, useRef, useState } from 'react';

/* ---------------- apiFetch / useApi ---------------- */

export class ApiError extends Error {
  status: number;
  code?: string;
  constructor(message: string, status: number, code?: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/**
 * Ask the mounted StepUpProvider to re-authenticate (§4.5). `mfaEnabled`
 * comes from the 403 step_up_required body (lib/step-up.ts) and decides
 * whether the dialog offers an authenticator-code path at all.
 */
function requestStepUp(mfaEnabled = false): Promise<boolean> {
  return new Promise((resolve) => {
    if (typeof window === 'undefined') return resolve(false);
    let settled = false;
    const done = (v: boolean) => {
      if (!settled) {
        settled = true;
        resolve(v);
      }
    };
    window.dispatchEvent(new CustomEvent('decknexus:step-up', { detail: { resolve: done, mfaEnabled } }));
    // No provider mounted (shouldn't happen in the portal): don't hang.
    setTimeout(() => done(false), 120_000);
  });
}

/** Fetch JSON; throws ApiError with the server's `error` message. On 401
 *  (session expired mid-use) redirects to /login?next=<current path>. */
export async function apiFetch<T = Record<string, unknown>>(
  path: string,
  init: RequestInit = {},
  retriedAfterStepUp = false,
): Promise<T> {
  const headers: Record<string, string> = { ...(init.headers as Record<string, string>) };
  if (init.body && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
  let res: Response;
  try {
    res = await fetch(path, { ...init, headers });
  } catch {
    throw new ApiError('Network error contacting DeckNexus', 0);
  }
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (res.status === 401 && typeof window !== 'undefined' && !window.location.pathname.startsWith('/login')) {
    const next = encodeURIComponent(window.location.pathname + window.location.search);
    window.location.assign(`/login?next=${next}`);
    throw new ApiError('Session expired — redirecting to login', 401);
  }
  if (!res.ok) {
    const code = typeof data.code === 'string' ? data.code : undefined;
    if (res.status === 403 && code === 'step_up_required' && !retriedAfterStepUp && path !== '/api/auth/step-up') {
      const ok = await requestStepUp(data.mfaEnabled === true);
      if (ok) return apiFetch<T>(path, init, true);
    }
    throw new ApiError(
      typeof data.error === 'string' ? data.error : `Request failed (${res.status})`,
      res.status,
      code,
    );
  }
  return data as T;
}

export interface UseApi<T> {
  data: T | null;
  loading: boolean;
  error: string;
  reload: () => Promise<void>;
}

/** Load JSON from `path` (null = disabled). Keeps prior data on reload so
 *  refresh doesn't blank the page; `error` is set instead of throwing. */
export function useApi<T>(path: string | null): UseApi<T> {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(Boolean(path));
  const [error, setError] = useState('');
  const seq = useRef(0);

  const reload = useCallback(async () => {
    if (!path) return;
    const mine = ++seq.current;
    setLoading(true);
    try {
      const d = await apiFetch<T>(path);
      if (seq.current !== mine) return;
      setData(d);
      setError('');
    } catch (err) {
      if (seq.current !== mine) return;
      setError(err instanceof Error ? err.message : 'Failed to load');
    } finally {
      if (seq.current === mine) setLoading(false);
    }
  }, [path]);

  useEffect(() => {
    void reload();
  }, [reload]);

  return { data, loading, error, reload };
}

/** Poll `fn` every `ms` while `active`; stops on unmount. */
export function usePolling(active: boolean, ms: number, fn: () => void) {
  const ref = useRef(fn);
  ref.current = fn;
  useEffect(() => {
    if (!active) return;
    const t = setInterval(() => ref.current(), ms);
    return () => clearInterval(t);
  }, [active, ms]);
}

/** Seconds remaining until `iso` (null if none); ticks every second. */
export function useCountdown(iso?: string | null): number | null {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!iso) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [iso]);
  if (!iso) return null;
  const target = Date.parse(iso);
  if (Number.isNaN(target)) return null;
  return Math.max(0, Math.floor((target - now) / 1000));
}

export function formatCountdown(totalSeconds: number): string {
  if (totalSeconds <= 0) return 'expired';
  const d = Math.floor(totalSeconds / 86400);
  const h = Math.floor((totalSeconds % 86400) / 3600);
  const m = Math.floor((totalSeconds % 3600) / 60);
  const s = totalSeconds % 60;
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

export function relativeTime(iso?: string | null): string {
  if (!iso) return 'never';
  const t = Date.parse(iso);
  if (Number.isNaN(t) || t <= 0) return 'never';
  const diff = Date.now() - t;
  if (diff < 60_000) return 'just now';
  const mins = Math.floor(diff / 60_000);
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;
  return new Date(t).toLocaleDateString();
}

export function formatDate(iso?: string | null): string {
  if (!iso) return '—';
  const t = Date.parse(iso);
  return Number.isNaN(t) ? '—' : new Date(t).toLocaleString();
}

/** Key-expiry presentation: label + severity for warning states. */
export function expiryInfo(iso?: string | null): { label: string; level: 'ok' | 'warn' | 'bad' | 'none' } {
  if (!iso) return { label: 'no expiry', level: 'none' };
  const t = Date.parse(iso);
  if (Number.isNaN(t) || t <= 0) return { label: 'no expiry', level: 'none' };
  const days = (t - Date.now()) / 86_400_000;
  if (days <= 0) return { label: 'expired', level: 'bad' };
  if (days < 1) return { label: `expires in ${Math.max(1, Math.floor(days * 24))}h`, level: 'bad' };
  if (days <= 7) return { label: `expires in ${Math.ceil(days)}d`, level: 'warn' };
  return { label: `expires in ${Math.ceil(days)}d`, level: 'ok' };
}

/* ---------------- Toasts ---------------- */

interface Toast {
  id: number;
  kind: 'success' | 'error' | 'info';
  message: string;
}
const ToastCtx = createContext<(kind: Toast['kind'], message: string) => void>(() => undefined);
export const useToast = () => useContext(ToastCtx);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const push = useCallback((kind: Toast['kind'], message: string) => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev.slice(-4), { id, kind, message }]);
    // Plan II §4.12: error toasts persist until dismissed.
    if (kind !== 'error') {
      setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 5000);
    }
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div
        aria-live="polite"
        className="fixed bottom-24 md:bottom-4 right-4 z-50 space-y-2 max-w-sm w-[calc(100vw-2rem)]"
      >
        {toasts.map((t) => (
          <div
            key={t.id}
            role={t.kind === 'error' ? 'alert' : 'status'}
            className={`flex items-start gap-2 rounded-lg border px-3.5 py-2.5 text-xs font-mono shadow-lg bg-panel/95 ${
              t.kind === 'error'
                ? 'border-bad/50 text-bad'
                : t.kind === 'success'
                  ? 'border-ok/50 text-ok'
                  : 'border-accent/50 text-accent-ink'
            }`}
          >
            <span className="flex-1">{t.message}</span>
            <button
              type="button"
              aria-label="Dismiss notification"
              onClick={() => setToasts((prev) => prev.filter((x) => x.id !== t.id))}
              className="shrink-0 inline-flex items-center justify-center min-h-11 min-w-11 -my-2 -mr-2 text-faint hover:text-ink cursor-pointer"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

/* ---------------- Dialog focus trap / restore / Escape (§4.12) ---------------- */

/** While `open`, trap Tab inside the referenced container, close on
 *  Escape, and restore focus to the element focused before opening. */
export function useDialogTrap(open: boolean, onClose: () => void) {
  const ref = useRef<HTMLDivElement | null>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  useEffect(() => {
    if (!open) return;
    const previouslyFocused = document.activeElement as HTMLElement | null;
    const container = ref.current;
    const focusables = () =>
      container
        ? Array.from(
            container.querySelectorAll<HTMLElement>(
              'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
            ),
          ).filter((el) => el.offsetParent !== null || el === document.activeElement)
        : [];
    const first = focusables()[0];
    if (first && !container?.contains(document.activeElement)) first.focus();
    function onKey(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        e.preventDefault();
        closeRef.current();
        return;
      }
      if (e.key !== 'Tab') return;
      const items = focusables();
      if (items.length === 0) return;
      const firstEl = items[0];
      const lastEl = items[items.length - 1];
      if (e.shiftKey && document.activeElement === firstEl) {
        e.preventDefault();
        lastEl.focus();
      } else if (!e.shiftKey && document.activeElement === lastEl) {
        e.preventDefault();
        firstEl.focus();
      }
    }
    document.addEventListener('keydown', onKey, true);
    return () => {
      document.removeEventListener('keydown', onKey, true);
      previouslyFocused?.focus?.();
    };
  }, [open]);
  return ref;
}

/** Modal shell with focus trap, focus restore and Escape-to-close. */
export function Dialog({
  open,
  onClose,
  label,
  children,
  wide,
}: {
  open: boolean;
  onClose: () => void;
  label: string;
  children: ReactNode;
  wide?: boolean;
}) {
  const ref = useDialogTrap(open, onClose);
  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center bg-black/70 p-0 sm:p-4"
      role="presentation"
    >
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-label={label}
        className={`w-full ${wide ? 'max-w-2xl' : 'max-w-md'} max-h-[92dvh] overflow-y-auto rounded-t-2xl sm:rounded-2xl bg-panel border border-border p-6 space-y-4`}
      >
        {children}
      </div>
    </div>
  );
}

/** Unsaved-changes guard: beforeunload + in-app link interception. */
export function useUnsavedGuard(dirty: boolean) {
  useEffect(() => {
    if (!dirty) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
    };
    const onClick = (e: MouseEvent) => {
      const anchor = (e.target as HTMLElement).closest?.('a[href]') as HTMLAnchorElement | null;
      if (!anchor) return;
      const href = anchor.getAttribute('href') || '';
      if (!href.startsWith('/') || href === window.location.pathname) return;
      if (!window.confirm('You have unsaved changes. Leave without saving?')) {
        e.preventDefault();
        e.stopPropagation();
      }
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    document.addEventListener('click', onClick, true);
    return () => {
      window.removeEventListener('beforeunload', onBeforeUnload);
      document.removeEventListener('click', onClick, true);
    };
  }, [dirty]);
}

/* ---------------- Confirm dialog ---------------- */

export interface ConfirmOptions {
  title: string;
  body?: string;
  confirmLabel?: string;
  /** When set, user must type this exact text to enable confirm. */
  typeToConfirm?: string;
  danger?: boolean;
}
const ConfirmCtx = createContext<(opts: ConfirmOptions) => Promise<boolean>>(async () => false);
export const useConfirm = () => useContext(ConfirmCtx);

export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<{ opts: ConfirmOptions; resolve: (v: boolean) => void } | null>(null);
  const [typed, setTyped] = useState('');
  const confirm = useCallback((opts: ConfirmOptions) => {
    setTyped('');
    return new Promise<boolean>((resolve) => setState({ opts, resolve }));
  }, []);
  const close = (v: boolean) => {
    state?.resolve(v);
    setState(null);
  };
  const need = state?.opts.typeToConfirm;
  const ready = !need || typed === need;
  const trapRef = useDialogTrap(Boolean(state), () => close(false));
  return (
    <ConfirmCtx.Provider value={confirm}>
      <StepUpProvider>{children}</StepUpProvider>
      {state && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="presentation">
          <div
            ref={trapRef}
            role="alertdialog"
            aria-modal="true"
            aria-label={state.opts.title}
            className="w-full max-w-md rounded-2xl bg-panel border border-bad/40 p-6 space-y-4 shadow-[0_0_50px_rgba(251,113,133,0.15)]"
          >
            <h2 className="font-mono text-base font-bold text-ink flex items-center gap-2">
              <AlertTriangle className="h-5 w-5 text-bad" aria-hidden />
              {state.opts.title}
            </h2>
            {state.opts.body && <p className="text-sm text-muted">{state.opts.body}</p>}
            {need && (
              <div className="space-y-1.5">
                <label htmlFor="confirm-type" className="block text-xs font-mono text-faint">
                  Type <span className="text-bad font-bold">{need}</span> to confirm
                </label>
                <input
                  id="confirm-type"
                  // biome-ignore lint/a11y/noAutofocus: modal dialog must move focus into itself
                  autoFocus
                  value={typed}
                  onChange={(e) => setTyped(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && ready) close(true);
                    if (e.key === 'Escape') close(false);
                  }}
                  className="w-full px-3 py-2.5 min-h-11 rounded-lg bg-obsidian border border-border-strong focus:border-bad focus:outline-none text-sm text-ink"
                />
              </div>
            )}
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => close(false)} className={btnGhost}>
                Cancel
              </button>
              <button
                type="button"
                disabled={!ready}
                // biome-ignore lint/a11y/noAutofocus: modal dialog must move focus into itself
                autoFocus={!need}
                onClick={() => close(true)}
                className={state.opts.danger === false ? btnPrimary : btnDanger}
              >
                {state.opts.confirmLabel || 'Confirm'}
              </button>
            </div>
          </div>
        </div>
      )}
    </ConfirmCtx.Provider>
  );
}

/* ---------------- Step-up re-auth dialog (§4.5) ---------------- */

export function StepUpProvider({ children }: { children: ReactNode }) {
  const [pending, setPending] = useState<{ resolve: (v: boolean) => void; mfaEnabled: boolean } | null>(null);
  const [password, setPassword] = useState('');
  const [mode, setMode] = useState<'password' | 'totp'>('password');
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const handler = (e: Event) => {
      const detail = (e as CustomEvent<{ resolve: (v: boolean) => void; mfaEnabled?: boolean }>).detail;
      setPassword('');
      setCode('');
      setMode('password');
      setError('');
      setPending({ resolve: detail.resolve, mfaEnabled: detail.mfaEnabled === true });
    };
    window.addEventListener('decknexus:step-up', handler);
    return () => window.removeEventListener('decknexus:step-up', handler);
  }, []);

  function close(v: boolean) {
    pending?.resolve(v);
    setPending(null);
    setPassword('');
    setCode('');
  }
  const trapRef = useDialogTrap(Boolean(pending), () => close(false));

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError('');
    try {
      const res = await fetch('/api/auth/step-up', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        // Backend contract (api/auth/step-up): {currentPassword} | {totp},
        // where totp is a TOTP or single-use recovery code.
        body: JSON.stringify(mode === 'totp' ? { totp: code.trim() } : { currentPassword: password }),
      });
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok) {
        setError(typeof data.error === 'string' ? data.error : 'Verification failed');
        // A presented TOTP/recovery code must not be replayed as-is.
        if (mode === 'totp') setCode('');
        return;
      }
      close(true);
    } catch {
      setError('Network error contacting DeckNexus');
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      {children}
      {pending && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="presentation">
          <div
            ref={trapRef}
            role="alertdialog"
            aria-modal="true"
            aria-label="Confirm your identity"
            className="w-full max-w-md rounded-2xl bg-panel border border-warn/40 p-6 space-y-4"
          >
            <h2 className="font-mono text-base font-bold text-ink">Confirm your identity</h2>
            <p className="text-sm text-muted">
              This action requires recent authentication. Re-enter your current password
              {pending.mfaEnabled ? ', or use an authenticator or recovery code' : ''}.
            </p>
            {error && (
              <p role="alert" className="rounded-lg border border-bad/40 bg-bad/10 px-3 py-2 text-sm text-bad">
                {error}
              </p>
            )}
            <form onSubmit={submit} className="space-y-4">
              {mode === 'password' ? (
                <div className="space-y-1.5">
                  <label htmlFor="step-up-password" className="block text-xs font-mono text-muted">
                    Current password
                  </label>
                  <input
                    id="step-up-password"
                    type="password"
                    required
                    // biome-ignore lint/a11y/noAutofocus: modal dialog must move focus into itself
                    autoFocus
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full px-3 py-2.5 min-h-11 rounded-lg bg-obsidian border border-border-strong focus:border-warn focus:outline-none text-sm text-ink"
                  />
                </div>
              ) : (
                <div className="space-y-1.5">
                  <label htmlFor="step-up-code" className="block text-xs font-mono text-muted">
                    Authenticator or recovery code
                  </label>
                  <input
                    id="step-up-code"
                    type="text"
                    required
                    // biome-ignore lint/a11y/noAutofocus: modal dialog must move focus into itself
                    autoFocus
                    autoComplete="one-time-code"
                    placeholder="123456 or XXXX-XXXX-XXXX-XXXX"
                    value={code}
                    onChange={(e) => setCode(e.target.value)}
                    className="w-full px-3 py-2.5 min-h-11 rounded-lg bg-obsidian border border-border-strong focus:border-warn focus:outline-none text-sm font-mono text-ink placeholder:text-faint"
                  />
                </div>
              )}
              {pending.mfaEnabled && (
                <button
                  type="button"
                  className="text-xs font-mono text-accent underline cursor-pointer min-h-11"
                  onClick={() => {
                    setMode(mode === 'password' ? 'totp' : 'password');
                    setError('');
                  }}
                >
                  {mode === 'password' ? 'Use an authenticator code instead' : 'Use your password instead'}
                </button>
              )}
              <div className="flex justify-end gap-2">
                <button type="button" onClick={() => close(false)} className={btnGhost}>
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busy || (mode === 'password' ? !password : code.trim().length < 6)}
                  className={btnPrimary}
                >
                  {busy ? 'Verifying…' : 'Confirm'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </>
  );
}

/* ---------------- Shared classes / primitives ---------------- */

export const btnPrimary =
  'inline-flex items-center justify-center gap-2 px-4 py-2 min-h-11 rounded-lg bg-accent hover:bg-accent-strong disabled:opacity-50 text-obsidian font-mono text-xs font-bold cursor-pointer focus-visible:outline-2 focus-visible:outline-accent';
export const btnGhost =
  'inline-flex items-center justify-center gap-2 px-3 py-2 min-h-11 rounded-lg text-xs font-mono bg-panel-2 border border-border-strong hover:border-accent/50 text-ink disabled:opacity-50 cursor-pointer focus-visible:outline-2 focus-visible:outline-accent';
export const btnDanger =
  'inline-flex items-center justify-center gap-2 px-4 py-2 min-h-11 rounded-lg bg-bad hover:bg-bad/85 disabled:opacity-50 text-obsidian font-mono text-xs font-bold cursor-pointer focus-visible:outline-2 focus-visible:outline-bad';
export const btnSmall =
  'inline-flex items-center gap-1 px-2.5 py-1.5 min-h-11 rounded text-xs font-mono border cursor-pointer disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-accent';
export const inputCls =
  'w-full px-3 py-2.5 min-h-11 rounded-lg bg-obsidian border border-border-strong focus:border-accent focus:outline-none text-sm font-mono text-ink placeholder:text-faint';
export const panelCls = 'rounded-xl bg-panel/90 border border-border p-5';
export const labelCls = 'block text-xs font-mono uppercase tracking-wider text-muted mb-1.5';

export function PageHeader({ title, children, actions }: { title: string; children?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div>
        <h1 className="font-mono text-2xl font-bold text-accent">{title}</h1>
        {children && <p className="text-sm text-muted mt-1 max-w-2xl">{children}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  if (!message) return null;
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center gap-3 p-3.5 rounded-lg bg-bad/10 border border-bad/40 text-sm text-bad"
    >
      <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden />
      <span className="flex-1">{message}</span>
      {onRetry && (
        <button type="button" onClick={onRetry} className={btnSmall + ' bg-panel-2 border-bad/40 text-bad'}>
          <RefreshCw className="h-3.5 w-3.5" /> Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({ children }: { children: ReactNode }) {
  return (
    <div className="rounded-xl bg-panel/90 border border-border p-8 text-center text-sm text-muted">{children}</div>
  );
}

export function SkeletonRows({ rows = 4, label = 'Loading' }: { rows?: number; label?: string }) {
  return (
    <div role="status" aria-label={label} className="space-y-2 p-5">
      {Array.from({ length: rows }).map((_, i) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: static skeleton placeholders, never reordered
        <div key={i} className="h-10 rounded-lg bg-raised/60 animate-pulse" aria-hidden />
      ))}
      <span className="sr-only">{label}…</span>
    </div>
  );
}

export function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  const toast = useToast();
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      onClick={() => {
        navigator.clipboard
          .writeText(text)
          .then(() => {
            setCopied(true);
            setTimeout(() => setCopied(false), 2000);
          })
          .catch(() => toast('error', 'Copy failed — clipboard unavailable'));
      }}
      className="shrink-0 inline-flex items-center justify-center min-h-11 min-w-11 p-1.5 rounded bg-raised hover:bg-raised text-accent cursor-pointer focus-visible:outline-2 focus-visible:outline-accent"
    >
      {copied ? <Check className="h-4 w-4 text-ok" /> : <Copy className="h-4 w-4" />}
    </button>
  );
}

export function Badge({ tone, children }: { tone: 'ok' | 'warn' | 'bad' | 'info' | 'muted'; children: ReactNode }) {
  const tones = {
    ok: 'bg-ok/20 text-ok border-ok/40',
    warn: 'bg-warn/20 text-warn border-warn/40',
    bad: 'bg-bad/20 text-bad border-bad/40',
    info: 'bg-accent/15 text-accent border-accent/35',
    muted: 'bg-raised text-muted border-border-strong',
  } as const;
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono border ${tones[tone]}`}>
      {children}
    </span>
  );
}

/** Labelled form field with associated label (§6.6). */
export function Field({
  id,
  label,
  hint,
  error,
  children,
}: {
  id: string;
  label: string;
  hint?: string;
  error?: string;
  children: ReactNode;
}) {
  return (
    <div>
      <label htmlFor={id} className={labelCls}>
        {label}
      </label>
      {children}
      {hint && !error && <p className="text-xs text-faint mt-1">{hint}</p>}
      {error && (
        <p role="alert" className="text-xs font-mono text-bad mt-1">
          {error}
        </p>
      )}
    </div>
  );
}
