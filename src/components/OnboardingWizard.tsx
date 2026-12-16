'use client';

/** Guided onboarding (§7.2): pick OS → install → run command/scan QR →
 *  poll /api/decks until the new node appears online. */

import { CheckCircle2, KeyRound, Loader2 } from 'lucide-react';
import { useRef, useState } from 'react';
import {
  apiFetch,
  btnPrimary,
  CopyButton,
  Field,
  formatCountdown,
  inputCls,
  panelCls,
  useCountdown,
  usePolling,
  useToast,
} from './ui';

const OS_GUIDE: Record<string, { label: string; install: string; href: string }> = {
  linux: {
    label: 'Linux',
    install: 'curl -fsSL https://tailscale.com/install.sh | sh',
    href: 'https://tailscale.com/download/linux',
  },
  macos: {
    label: 'macOS',
    install:
      'Install Tailscale from the Mac App Store or tailscale.com/download/mac, then run the command in Terminal.',
    href: 'https://tailscale.com/download/mac',
  },
  windows: {
    label: 'Windows',
    install:
      'Install Tailscale from tailscale.com/download/windows, then run the command in PowerShell (as Administrator).',
    href: 'https://tailscale.com/download/windows',
  },
  ios: {
    label: 'iOS',
    install:
      'Install Tailscale from the App Store, then scan the QR code or paste the auth key in the app (Settings → Alternate coordination server).',
    href: 'https://tailscale.com/download/ios',
  },
  android: {
    label: 'Android',
    install: 'Install Tailscale from Google Play, then scan the QR code or paste the auth key in the app.',
    href: 'https://tailscale.com/download/android',
  },
};

interface Minted {
  command: string;
  qrDataUrl: string;
  preAuthKey: { expiration?: string };
}

export function OnboardingWizard({ onJoined }: { onJoined?: () => void }) {
  const toast = useToast();
  const [os, setOs] = useState('linux');
  const [step, setStep] = useState(1);
  const [minted, setMinted] = useState<Minted | null>(null);
  const [minting, setMinting] = useState(false);
  const [joinedName, setJoinedName] = useState('');
  const baseline = useRef<Set<string> | null>(null);
  const countdown = useCountdown(minted?.preAuthKey?.expiration);
  const guide = OS_GUIDE[os];

  usePolling(step === 3 && !joinedName, 4000, () => {
    void (async () => {
      try {
        const d = await apiFetch<{ nodes: Array<{ id: string; givenName: string; name: string; online: boolean }> }>(
          '/api/decks',
        );
        const fresh = d.nodes.filter((n) => baseline.current && !baseline.current.has(n.id));
        const online = fresh.find((n) => n.online) || fresh[0];
        if (online) {
          setJoinedName(online.givenName || online.name);
          toast('success', `${online.givenName || online.name} joined the mesh`);
          onJoined?.();
        }
      } catch {
        /* keep polling */
      }
    })();
  });

  async function mint() {
    setMinting(true);
    try {
      const before = await apiFetch<{ nodes: Array<{ id: string }> }>('/api/decks').catch(() => ({ nodes: [] }));
      baseline.current = new Set(before.nodes.map((n) => n.id));
      const result = await apiFetch<Minted>('/api/decks/preauth', {
        method: 'POST',
        body: JSON.stringify({ reusable: false, ephemeral: false, ttlMinutes: 60 }),
      });
      setMinted(result);
      setStep(3);
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to mint key');
    } finally {
      setMinting(false);
    }
  }

  const command = minted ? `${minted.command} --accept-routes --accept-dns` : '';

  return (
    <section className={panelCls + ' border-cyan-500/25 space-y-4'} aria-labelledby="onboard-h">
      <h2 id="onboard-h" className="font-mono text-sm font-semibold text-cyan-200">
        Connect a device — guided setup
      </h2>
      <ol className="flex flex-wrap gap-2 text-xs font-mono" aria-label="Setup progress">
        {['Pick OS', 'Install Tailscale', 'Join the mesh'].map((label, i) => (
          <li
            key={label}
            aria-current={step === i + 1 ? 'step' : undefined}
            className={`px-2.5 py-1 rounded-full border ${step >= i + 1 ? 'border-cyan-400/50 text-cyan-200 bg-cyan-500/10' : 'border-slate-700 text-slate-400'}`}
          >
            {i + 1}. {label}
          </li>
        ))}
      </ol>

      {step === 1 && (
        <div className="space-y-3">
          <Field id="onboard-os" label="Device operating system">
            <select
              id="onboard-os"
              value={os}
              onChange={(e) => setOs(e.target.value)}
              className={inputCls + ' max-w-xs'}
            >
              {Object.entries(OS_GUIDE).map(([value, g]) => (
                <option key={value} value={value}>
                  {g.label}
                </option>
              ))}
            </select>
          </Field>
          <button type="button" className={btnPrimary} onClick={() => setStep(2)}>
            Continue
          </button>
        </div>
      )}

      {step === 2 && (
        <div className="space-y-3 text-sm text-slate-200">
          <p>
            Install the Tailscale client on your {guide.label} device:{' '}
            <a href={guide.href} target="_blank" rel="noreferrer" className="text-cyan-300 underline">
              tailscale.com/download
            </a>
          </p>
          <div className="flex items-center gap-2 rounded-lg bg-slate-950 border border-slate-800 p-3">
            <code className="text-xs text-cyan-200 break-all flex-1">{guide.install}</code>
            <CopyButton text={guide.install} label="Copy install instructions" />
          </div>
          <button type="button" className={btnPrimary} disabled={minting} onClick={mint}>
            <KeyRound className="h-4 w-4" aria-hidden />
            {minting ? 'Minting key…' : 'Mint join key & continue'}
          </button>
        </div>
      )}

      {step === 3 && minted && (
        <div className="space-y-3">
          {joinedName ? (
            <p role="status" className="flex items-center gap-2 text-emerald-300 font-mono text-sm">
              <CheckCircle2 className="h-5 w-5" aria-hidden />
              {joinedName} is on the mesh. Setup complete — see it under My Decks.
            </p>
          ) : (
            <>
              <p className="text-sm text-slate-200">
                Run this on the device (or scan the QR), then keep this page open — we&apos;ll detect the join
                automatically.
              </p>
              <div className="flex items-center gap-2 rounded-lg bg-slate-950 border border-cyan-500/30 p-3">
                <code className="text-xs text-cyan-200 break-all flex-1">{command}</code>
                <CopyButton text={command} label="Copy join command" />
              </div>
              {minted.qrDataUrl && (
                // eslint-disable-next-line @next/next/no-img-element
                <img
                  src={minted.qrDataUrl}
                  alt="Join QR code"
                  width={180}
                  height={180}
                  className="rounded-lg border border-cyan-500/30"
                />
              )}
              <p className="flex items-center gap-2 text-xs font-mono text-slate-300" aria-live="polite">
                <Loader2 className="h-4 w-4 animate-spin text-cyan-300" aria-hidden />
                Waiting for device to join…
                {countdown !== null && countdown > 0 && <span>key expires in {formatCountdown(countdown)}</span>}
                {countdown === 0 && <span className="text-rose-300">key expired — go back and mint a new one</span>}
              </p>
            </>
          )}
        </div>
      )}
    </section>
  );
}
