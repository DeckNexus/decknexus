'use client';

/**
 * Guided onboarding v2 (Plan II §4.4): OS auto-detect → options
 * (hostname/tag/exit-node) → install → join (desktop command + QR that
 * encodes exactly that command; mobile authkey alone + login server
 * separately) → post-join verification → "you can now reach X" payoff.
 * Back navigation on every step; reachable for second-device users via
 * the Dashboard "Connect a device" toggle and My Decks.
 */

import { ArrowLeft, CheckCircle2, KeyRound, Loader2 } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { QrCode } from './QrCode';
import {
  apiFetch,
  Badge,
  btnGhost,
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

const OS_GUIDE: Record<string, { label: string; install: string; href: string; mobile?: boolean }> = {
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
      'Install Tailscale from the App Store. In the app: Settings → Alternate coordination server → paste the login server, then sign in with the auth key below.',
    href: 'https://tailscale.com/download/ios',
    mobile: true,
  },
  android: {
    label: 'Android',
    install:
      'Install Tailscale from Google Play. In the app: Settings → Alternate coordination server → paste the login server, then sign in with the auth key below.',
    href: 'https://tailscale.com/download/android',
    mobile: true,
  },
};

function detectOs(): string {
  if (typeof navigator === 'undefined') return 'linux';
  const ua = navigator.userAgent;
  if (/iPhone|iPad|iPod/i.test(ua)) return 'ios';
  if (/Android/i.test(ua)) return 'android';
  if (/Macintosh|Mac OS X/i.test(ua)) return 'macos';
  if (/Windows/i.test(ua)) return 'windows';
  return 'linux';
}

interface Minted {
  command: string;
  qrDataUrl: string;
  preAuthKey: { key?: string; expiration?: string };
}
interface JoinedNode {
  id: string;
  givenName: string;
  name: string;
  online: boolean;
  ipAddresses: string[];
}

const STEPS = ['Pick OS', 'Options', 'Install Tailscale', 'Join the mesh', 'Verify'];

export function OnboardingWizard({ onJoined, isAdmin }: { onJoined?: () => void; isAdmin?: boolean }) {
  const toast = useToast();
  const [os, setOs] = useState('linux');
  const [step, setStep] = useState(1);
  const [hostname, setHostname] = useState('');
  const [tag, setTag] = useState('');
  const [exitNode, setExitNode] = useState(false);
  const [acceptRoutes, setAcceptRoutes] = useState(true);
  const [acceptDns, setAcceptDns] = useState(true);
  const [minted, setMinted] = useState<Minted | null>(null);
  const [minting, setMinting] = useState(false);
  const [joined, setJoined] = useState<JoinedNode | null>(null);
  const [dnsSuffix, setDnsSuffix] = useState<string | null>(null);
  const [reachable, setReachable] = useState<Array<{ prefix: string; nodeName?: string }>>([]);
  const baseline = useRef<Set<string> | null>(null);
  const countdown = useCountdown(minted?.preAuthKey?.expiration);
  const guide = OS_GUIDE[os];

  useEffect(() => {
    setOs(detectOs());
  }, []);

  usePolling(step === 4 && !joined, 4000, () => {
    void (async () => {
      try {
        const d = await apiFetch<{ nodes: JoinedNode[] }>('/api/decks');
        const fresh = d.nodes.filter((n) => baseline.current && !baseline.current.has(n.id));
        const online = fresh.find((n) => n.online) || fresh[0];
        if (online) {
          setJoined(online);
          try {
            localStorage.setItem('decknexus:this-device-node', online.id);
          } catch {
            /* private mode */
          }
          toast('success', `${online.givenName || online.name} joined the mesh`);
          onJoined?.();
          setStep(5);
          // Post-join verification extras: MagicDNS suffix + reachable networks.
          apiFetch<{ magicDnsSuffix?: string }>('/api/dns')
            .then((dns) => setDnsSuffix(dns.magicDnsSuffix || ''))
            .catch(() => setDnsSuffix(''));
          apiFetch<{ networks: Array<{ prefix: string; nodeName?: string; granted: boolean }> }>('/api/nexus')
            .then((n) => setReachable(n.networks.filter((x) => x.granted)))
            .catch(() => setReachable([]));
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
      const tags = isAdmin && tag.trim() ? [tag.trim()] : [];
      const result = await apiFetch<Minted>('/api/decks/preauth', {
        method: 'POST',
        body: JSON.stringify({
          reusable: false,
          ephemeral: false,
          ttlMinutes: 60,
          ...(tags.length ? { aclTags: tags } : {}),
        }),
      });
      setMinted(result);
      setStep(4);
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to mint key');
    } finally {
      setMinting(false);
    }
  }

  const authKey = minted?.preAuthKey?.key || '';
  const loginServer = minted ? (minted.command.match(/--login-server[= ](\S+)/)?.[1] ?? '') : '';
  const command = minted
    ? minted.command +
      (acceptRoutes ? ' --accept-routes' : '') +
      (acceptDns ? ' --accept-dns' : '') +
      (hostname.trim()
        ? ` --hostname=${hostname
            .trim()
            .toLowerCase()
            .replace(/[^a-z0-9-]/g, '-')}`
        : '') +
      (exitNode ? ' --advertise-exit-node' : '')
    : '';

  return (
    <section className={panelCls + ' border-accent/25 space-y-4'} aria-labelledby="onboard-h">
      <h2 id="onboard-h" className="font-mono text-sm font-semibold text-accent-ink">
        Connect a device — guided setup
      </h2>
      <ol className="flex flex-wrap gap-2 text-xs font-mono" aria-label="Setup progress">
        {STEPS.map((label, i) => (
          <li
            key={label}
            aria-current={step === i + 1 ? 'step' : undefined}
            className={`px-2.5 py-1 rounded-full border ${step >= i + 1 ? 'border-accent/50 text-accent-ink bg-accent/10' : 'border-border-strong text-faint'}`}
          >
            {i + 1}. {label}
          </li>
        ))}
      </ol>

      {step > 1 && step < 5 && (
        <button type="button" className={btnGhost} onClick={() => setStep(step - 1)}>
          <ArrowLeft className="h-4 w-4" aria-hidden /> Back
        </button>
      )}

      {step === 1 && (
        <div className="space-y-3">
          <Field
            id="onboard-os"
            label="Device operating system"
            hint="Auto-detected from this browser — change it if you are setting up a different device."
          >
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
        <div className="space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field id="onboard-hostname" label="Hostname (optional)" hint="Name this device will use on the mesh.">
              <input
                id="onboard-hostname"
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                placeholder="my-laptop"
                className={inputCls}
              />
            </Field>
            {isAdmin && (
              <Field
                id="onboard-tag"
                label="ACL tag (admin, optional)"
                hint="e.g. tag:server — tagged devices are owned by the tag."
              >
                <input
                  id="onboard-tag"
                  value={tag}
                  onChange={(e) => setTag(e.target.value)}
                  placeholder="tag:server"
                  className={inputCls}
                />
              </Field>
            )}
          </div>
          <div className="flex flex-wrap gap-x-5 gap-y-2 text-sm text-ink">
            <label className="flex items-center gap-2 cursor-pointer min-h-11">
              <input
                type="checkbox"
                checked={acceptRoutes}
                onChange={(e) => setAcceptRoutes(e.target.checked)}
                className="h-4 w-4"
              />
              Accept subnet routes (--accept-routes)
            </label>
            <label className="flex items-center gap-2 cursor-pointer min-h-11">
              <input
                type="checkbox"
                checked={acceptDns}
                onChange={(e) => setAcceptDns(e.target.checked)}
                className="h-4 w-4"
              />
              Accept MagicDNS (--accept-dns)
            </label>
            {!guide.mobile && (
              <label className="flex items-center gap-2 cursor-pointer min-h-11">
                <input
                  type="checkbox"
                  checked={exitNode}
                  onChange={(e) => setExitNode(e.target.checked)}
                  className="h-4 w-4"
                />
                Offer as exit node (--advertise-exit-node, needs admin approval)
              </label>
            )}
          </div>
          <button type="button" className={btnPrimary} onClick={() => setStep(3)}>
            Continue
          </button>
        </div>
      )}

      {step === 3 && (
        <div className="space-y-3 text-sm text-ink">
          <p>
            Install the Tailscale client on your {guide.label} device:{' '}
            <a href={guide.href} target="_blank" rel="noreferrer" className="text-accent underline">
              tailscale.com/download
            </a>
          </p>
          <div className="flex items-center gap-2 rounded-lg bg-obsidian border border-border p-3">
            <code className="text-xs text-accent-ink break-all flex-1">{guide.install}</code>
            <CopyButton text={guide.install} label="Copy install instructions" />
          </div>
          <button type="button" className={btnPrimary} disabled={minting} onClick={mint}>
            <KeyRound className="h-4 w-4" aria-hidden />
            {minting ? 'Minting key…' : 'Mint join key & continue'}
          </button>
        </div>
      )}

      {step === 4 && minted && (
        <div className="space-y-3">
          {guide.mobile ? (
            <>
              <p className="text-sm text-ink">
                On your {guide.label} device, set the alternate coordination server, then sign in with the auth key.
                Each value copies on its own — no shell command needed.
              </p>
              <Field id="onboard-login-server" label="Login server">
                <div className="flex items-center gap-2 rounded-lg bg-obsidian border border-accent/30 p-3">
                  <code className="text-xs text-accent-ink break-all flex-1">{loginServer}</code>
                  <CopyButton text={loginServer} label="Copy login server" />
                </div>
              </Field>
              <Field id="onboard-authkey" label="Auth key">
                <div className="flex items-center gap-2 rounded-lg bg-obsidian border border-accent/30 p-3">
                  <code className="text-xs text-accent-ink break-all flex-1">{authKey}</code>
                  <CopyButton text={authKey} label="Copy auth key only" />
                </div>
              </Field>
              <QrCode text={authKey} label="Auth key QR code" />
            </>
          ) : (
            <>
              <p className="text-sm text-ink">
                Run this on the device (or scan the QR — it encodes exactly this command), then keep this page open —
                we&apos;ll detect the join automatically.
              </p>
              <div className="flex items-center gap-2 rounded-lg bg-obsidian border border-accent/30 p-3">
                <code className="text-xs text-accent-ink break-all flex-1">{command}</code>
                <CopyButton text={command} label="Copy join command" />
              </div>
              <QrCode text={command} label="Join command QR code" />
            </>
          )}
          <p className="flex items-center gap-2 text-xs font-mono text-muted" aria-live="polite">
            <Loader2 className="h-4 w-4 animate-spin text-accent" aria-hidden />
            Waiting for device to join…
            {countdown !== null && countdown > 0 && <span>key expires in {formatCountdown(countdown)}</span>}
            {countdown === 0 && <span className="text-bad">key expired — go back and mint a new one</span>}
          </p>
        </div>
      )}

      {step === 5 && joined && (
        <div className="space-y-3">
          <p role="status" className="flex items-center gap-2 text-ok font-mono text-sm">
            <CheckCircle2 className="h-5 w-5" aria-hidden />
            {joined.givenName || joined.name} is on the mesh.
          </p>
          <ul className="space-y-1.5 text-sm text-ink">
            <li>
              Node online:{' '}
              {joined.online ? <Badge tone="ok">online</Badge> : <Badge tone="warn">registered, not online yet</Badge>}
              {joined.ipAddresses.length > 0 && (
                <span className="font-mono text-accent-ink"> {joined.ipAddresses.join(', ')}</span>
              )}
            </li>
            <li>
              MagicDNS:{' '}
              {dnsSuffix === null ? (
                'checking…'
              ) : dnsSuffix ? (
                <>
                  <Badge tone="ok">configured</Badge>{' '}
                  <span className="font-mono text-accent-ink">
                    {joined.givenName || joined.name}.{dnsSuffix.replace(/^\./, '')}
                  </span>
                </>
              ) : (
                <Badge tone="warn">no MagicDNS suffix reported — check DNS settings</Badge>
              )}
            </li>
          </ul>
          {reachable.length > 0 ? (
            <p className="text-sm text-ink">
              You can now reach{' '}
              {reachable.slice(0, 5).map((n, i) => (
                <span key={n.prefix}>
                  {i > 0 && ', '}
                  <span className="font-mono text-accent-ink">{n.prefix}</span>
                  {n.nodeName ? ` via ${n.nodeName}` : ''}
                </span>
              ))}
              {reachable.length > 5 ? ` and ${reachable.length - 5} more` : ''} — see{' '}
              <Link href="/nexus" className="text-accent underline">
                The Nexus
              </Link>
              .
            </p>
          ) : (
            <p className="text-sm text-ink">
              No subnet networks are granted to your groups yet — request access in{' '}
              <Link href="/nexus" className="text-accent underline">
                The Nexus
              </Link>
              .
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            <Link href="/decks" className={btnPrimary}>
              View my decks
            </Link>
            <button
              type="button"
              className={btnGhost}
              onClick={() => {
                setJoined(null);
                setMinted(null);
                setStep(1);
              }}
            >
              Connect another device
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
