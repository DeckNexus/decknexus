'use client';

/**
 * Account extras (Plan II §4.14): profile edit, MFA enrollment against
 * the Slice A contract, login history, notification prefs.
 * MFA contract: GET /api/account/mfa -> {enabled, recoveryCodesRemaining}
 * POST /api/account/mfa/enroll -> {secret, otpauthUrl}
 * POST /api/account/mfa/verify {code} -> {enabled:true, recoveryCodes}
 * DELETE /api/account/mfa {code}
 */
import { Download, ShieldCheck } from 'lucide-react';
import { useEffect, useState } from 'react';
import { QrCode } from './QrCode';
import {
  apiFetch,
  Badge,
  btnGhost,
  btnPrimary,
  CopyButton,
  ErrorBanner,
  Field,
  formatDate,
  inputCls,
  panelCls,
  relativeTime,
  useApi,
  useConfirm,
  useToast,
} from './ui';

interface Profile {
  username: string;
  displayName: string;
  email: string;
  editable: boolean;
  loginHistory: Array<{ ts: string; outcome: string; ip?: string }>;
}
interface Prefs {
  accessDecisions: boolean;
  deviceAlerts: boolean;
  keyExpiry: boolean;
  adminQueue: boolean;
}

export function AccountExtras() {
  const toast = useToast();
  const confirm = useConfirm();
  const profile = useApi<Profile>('/api/account/profile');
  const mfa = useApi<{ enabled: boolean; recoveryCodesRemaining?: number }>('/api/account/mfa');
  const prefsApi = useApi<{ prefs: Prefs }>('/api/inbox/prefs');

  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [profileBusy, setProfileBusy] = useState(false);
  useEffect(() => {
    if (profile.data) {
      setDisplayName(profile.data.displayName);
      setEmail(profile.data.email);
    }
  }, [profile.data]);

  const [enroll, setEnroll] = useState<{ secret: string; otpauthUrl: string } | null>(null);
  const [code, setCode] = useState('');
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [mfaBusy, setMfaBusy] = useState(false);
  const [disableCode, setDisableCode] = useState('');

  async function saveProfile(e: React.FormEvent) {
    e.preventDefault();
    setProfileBusy(true);
    try {
      await apiFetch('/api/account/profile', {
        method: 'PUT',
        body: JSON.stringify({ displayName: displayName.trim(), email: email.trim() }),
      });
      toast('success', 'Profile updated');
      await profile.reload();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Profile update failed');
    } finally {
      setProfileBusy(false);
    }
  }

  async function startEnroll() {
    setMfaBusy(true);
    try {
      const d = await apiFetch<{ secret: string; otpauthUrl: string }>('/api/account/mfa/enroll', { method: 'POST' });
      setEnroll(d);
      setRecoveryCodes([]);
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'MFA enrollment unavailable');
    } finally {
      setMfaBusy(false);
    }
  }

  async function verifyEnroll() {
    setMfaBusy(true);
    try {
      const d = await apiFetch<{ enabled: boolean; recoveryCodes: string[] }>('/api/account/mfa/verify', {
        method: 'POST',
        body: JSON.stringify({ code: code.trim() }),
      });
      setRecoveryCodes(d.recoveryCodes || []);
      setEnroll(null);
      setCode('');
      toast('success', 'MFA enabled — save your recovery codes now, they are shown once.');
      await mfa.reload();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Code verification failed');
    } finally {
      setMfaBusy(false);
    }
  }

  async function disableMfa() {
    const ok = await confirm({
      title: 'Disable MFA?',
      body: 'Your account will go back to password-only sign-in and step-up. Recovery codes stop working.',
      confirmLabel: 'Disable MFA',
    });
    if (!ok) return;
    setMfaBusy(true);
    try {
      await apiFetch('/api/account/mfa', { method: 'DELETE', body: JSON.stringify({ code: disableCode.trim() }) });
      setDisableCode('');
      setRecoveryCodes([]);
      toast('success', 'MFA disabled');
      await mfa.reload();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to disable MFA');
    } finally {
      setMfaBusy(false);
    }
  }

  function downloadRecoveryCodes() {
    const url = URL.createObjectURL(
      new Blob([`DeckNexus recovery codes\n${recoveryCodes.join('\n')}\n`], { type: 'text/plain' }),
    );
    const a = document.createElement('a');
    a.href = url;
    a.download = 'decknexus-recovery-codes.txt';
    a.click();
    URL.revokeObjectURL(url);
  }

  const prefs = prefsApi.data?.prefs;

  return (
    <>
      <section className={panelCls + ' space-y-4'} aria-label="Profile">
        <h2 className="font-mono text-sm font-semibold text-ink">Profile</h2>
        {profile.error && <ErrorBanner message={profile.error} onRetry={() => void profile.reload()} />}
        {profile.data && !profile.data.editable && (
          <p className="text-sm text-muted">
            Profile editing requires LDAP mode; standalone profile is operator-managed.
          </p>
        )}
        <form onSubmit={saveProfile} className="space-y-3">
          <Field id="profile-display-name" label="Display name">
            <input
              id="profile-display-name"
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              disabled={!profile.data?.editable}
              className={inputCls}
            />
          </Field>
          <Field id="profile-email" label="Email">
            <input
              id="profile-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              disabled={!profile.data?.editable}
              className={inputCls}
            />
          </Field>
          <button
            type="submit"
            disabled={profileBusy || !profile.data?.editable || !displayName.trim()}
            className={btnPrimary}
          >
            {profileBusy ? 'Saving…' : 'Save profile'}
          </button>
        </form>
        {profile.data && profile.data.loginHistory.length > 0 && (
          <div>
            <h3 className="text-xs font-mono uppercase tracking-wider text-muted mb-2">Recent sign-in activity</h3>
            <ul className="space-y-1.5 text-xs font-mono">
              {profile.data.loginHistory.map((h) => (
                <li key={`${h.ts}-${h.outcome}`} className="flex flex-wrap items-center gap-2">
                  <Badge tone={h.outcome === 'success' ? 'ok' : 'bad'}>{h.outcome}</Badge>
                  <span className="text-muted" title={formatDate(h.ts)}>
                    {relativeTime(h.ts)} ({formatDate(h.ts)})
                  </span>
                  {h.ip && <span className="text-faint">{h.ip}</span>}
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      <section className={panelCls + ' space-y-4'} aria-label="Multi-factor authentication">
        <div className="flex items-center gap-2 font-mono text-sm font-semibold text-ink">
          <ShieldCheck className="h-4 w-4 text-accent" aria-hidden />
          Multi-Factor Authentication (TOTP)
          {mfa.data && (mfa.data.enabled ? <Badge tone="ok">enabled</Badge> : <Badge tone="muted">not enrolled</Badge>)}
        </div>
        {mfa.error && (
          <p className="text-sm text-muted">
            MFA status unavailable ({mfa.error}). Enrollment controls appear once the MFA API responds.
          </p>
        )}
        {mfa.data?.enabled && (
          <>
            <p className="text-sm text-muted">
              Recovery codes remaining: {mfa.data.recoveryCodesRemaining ?? 'unknown'}. Step-up prompts accept an
              authenticator code as an alternative to your password.
            </p>
            <div className="flex flex-wrap items-end gap-3">
              <Field id="mfa-disable-code" label="Authenticator or recovery code">
                <input
                  id="mfa-disable-code"
                  value={disableCode}
                  onChange={(e) => setDisableCode(e.target.value)}
                  autoComplete="one-time-code"
                  inputMode="numeric"
                  className={inputCls + ' !w-48'}
                />
              </Field>
              <button
                type="button"
                disabled={mfaBusy || disableCode.trim().length < 6}
                onClick={disableMfa}
                className={btnGhost}
              >
                Disable MFA
              </button>
            </div>
          </>
        )}
        {mfa.data && !mfa.data.enabled && !enroll && recoveryCodes.length === 0 && (
          <>
            <p className="text-sm text-muted">
              Add a time-based one-time code from an authenticator app. You will get single-use recovery codes.
            </p>
            <button type="button" disabled={mfaBusy} onClick={startEnroll} className={btnPrimary}>
              {mfaBusy ? 'Starting…' : 'Enroll authenticator'}
            </button>
          </>
        )}
        {enroll && (
          <div className="space-y-3">
            <p className="text-sm text-ink">Scan with your authenticator app, or enter the secret manually:</p>
            <QrCode text={enroll.otpauthUrl} label="MFA enrollment QR code" />
            <div className="flex items-center gap-2">
              <code className="text-xs font-mono text-accent-ink break-all flex-1">{enroll.secret}</code>
              <CopyButton text={enroll.secret} label="Copy MFA secret" />
            </div>
            <div className="flex flex-wrap items-end gap-3">
              <Field id="mfa-verify-code" label="6-digit code from the app">
                <input
                  id="mfa-verify-code"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  autoComplete="one-time-code"
                  inputMode="numeric"
                  pattern="[0-9 ]*"
                  placeholder="123456"
                  className={inputCls + ' !w-40'}
                />
              </Field>
              <button
                type="button"
                disabled={mfaBusy || code.trim().length < 6}
                onClick={verifyEnroll}
                className={btnPrimary}
              >
                {mfaBusy ? 'Verifying…' : 'Verify & enable'}
              </button>
              <button type="button" className={btnGhost} onClick={() => setEnroll(null)}>
                Cancel
              </button>
            </div>
          </div>
        )}
        {recoveryCodes.length > 0 && (
          <div className="rounded-lg bg-obsidian border border-warn/40 p-4 space-y-3">
            <p className="text-sm text-warn font-semibold">Recovery codes — shown once. Store them somewhere safe.</p>
            <ul className="grid grid-cols-2 gap-1.5 font-mono text-sm text-ink">
              {recoveryCodes.map((c) => (
                <li key={c}>{c}</li>
              ))}
            </ul>
            <div className="flex flex-wrap gap-2">
              <CopyButton text={recoveryCodes.join('\n')} label="Copy recovery codes" />
              <button type="button" onClick={downloadRecoveryCodes} className={btnGhost}>
                <Download className="h-4 w-4" aria-hidden /> Download codes
              </button>
              <button type="button" onClick={() => setRecoveryCodes([])} className={btnGhost}>
                Done, hide codes
              </button>
            </div>
          </div>
        )}
      </section>

      {prefs && (
        <section className={panelCls + ' space-y-3'} aria-label="Notification preferences">
          <h2 className="font-mono text-sm font-semibold text-ink">Notification preferences</h2>
          {(
            [
              ['accessDecisions', 'Access request decisions'],
              ['deviceAlerts', 'Device quarantine alerts'],
              ['keyExpiry', 'Key expiry warnings'],
              ['adminQueue', 'New items in the admin queue'],
            ] as Array<[keyof Prefs, string]>
          ).map(([key, label]) => (
            <label key={key} className="flex items-center gap-2 text-sm text-ink cursor-pointer min-h-11">
              <input
                type="checkbox"
                checked={prefs[key]}
                onChange={async (e) => {
                  try {
                    await apiFetch('/api/inbox/prefs', {
                      method: 'PUT',
                      body: JSON.stringify({ ...prefs, [key]: e.target.checked }),
                    });
                    toast('success', 'Notification preferences saved');
                    await prefsApi.reload();
                  } catch (err) {
                    toast('error', err instanceof Error ? err.message : 'Failed to save preferences');
                  }
                }}
                className="h-4 w-4"
              />
              {label}
            </label>
          ))}
        </section>
      )}
    </>
  );
}
