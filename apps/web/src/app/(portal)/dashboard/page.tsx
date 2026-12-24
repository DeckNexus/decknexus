'use client';

/** Dashboard home (§7.2): replaces the / → /decks redirect. */

import { Activity, Cpu, Globe2, Route, Sparkles, Watch } from 'lucide-react';
import Link from 'next/link';
import { useState } from 'react';
import { OnboardingWizard } from '@/components/OnboardingWizard';
import { Badge, btnGhost, ErrorBanner, expiryInfo, PageHeader, panelCls, SkeletonRows, useApi } from '@/components/ui';
import type { HeadscaleNode } from '@/lib/headscale';

interface DecksData {
  nodes: HeadscaleNode[];
  isAdmin: boolean;
  maxDevicesPerUser: number;
}

function StatCard({
  href,
  icon: Icon,
  title,
  value,
  detail,
  tone,
}: {
  href: string;
  icon: typeof Cpu;
  title: string;
  value: string;
  detail: string;
  tone?: 'warn' | 'bad';
}) {
  return (
    <Link
      href={href}
      className={
        panelCls +
        ' block hover:border-accent/50 transition-colors focus-visible:outline-2 focus-visible:outline-accent'
      }
    >
      <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-muted">
        <Icon className="h-4 w-4 text-accent" aria-hidden /> {title}
      </div>
      <div
        className={`mt-2 font-mono text-3xl font-bold ${tone === 'bad' ? 'text-bad' : tone === 'warn' ? 'text-warn' : 'text-ink'}`}
      >
        {value}
      </div>
      <div className="mt-1 text-xs font-mono text-faint">{detail}</div>
    </Link>
  );
}

export default function DashboardPage() {
  const decks = useApi<DecksData>('/api/decks');
  const nexus = useApi<{ networks: Array<{ granted: boolean }> }>('/api/nexus');
  const watches = useApi<{ tenant?: { devices?: unknown[] } }>('/api/watches');
  const ai = useApi<{ gateway?: { reachable: boolean; modelCount: number } | null; tier?: string }>('/api/ai');
  const routes = useApi<{ pending?: unknown[] }>(decks.data?.isAdmin ? '/api/routes' : null);
  const [showWizard, setShowWizard] = useState(false);

  const nodes = decks.data?.nodes || [];
  const online = nodes.filter((n) => n.online).length;
  const expiring = nodes.filter((n) => ['warn', 'bad'].includes(expiryInfo(n.expiry).level));
  const granted = (nexus.data?.networks || []).filter((n) => n.granted).length;
  const watchCount = watches.data?.tenant?.devices?.length;
  const pending = routes.data?.pending?.length;

  return (
    <div className="space-y-6">
      <PageHeader
        title="DASHBOARD"
        actions={
          <button
            type="button"
            className={btnGhost}
            onClick={() => setShowWizard((p) => !p)}
            aria-expanded={showWizard}
          >
            {showWizard ? 'Hide setup wizard' : 'Connect a device'}
          </button>
        }
      >
        Your mesh at a glance — devices, network access, wearables, and gateway.
      </PageHeader>

      <ErrorBanner message={decks.error} onRetry={() => void decks.reload()} />

      {decks.loading && !decks.data ? (
        <SkeletonRows label="Loading dashboard" />
      ) : (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
            <StatCard
              href="/decks"
              icon={Cpu}
              title="Devices online"
              value={`${online} / ${nodes.length}`}
              detail={decks.data ? `of ${decks.data.maxDevicesPerUser} allowed` : ''}
            />
            <StatCard
              href="/decks"
              icon={Activity}
              title="Keys expiring soon"
              value={String(expiring.length)}
              detail={
                expiring.length
                  ? expiring
                      .map((n) => n.givenName || n.name)
                      .slice(0, 3)
                      .join(', ')
                  : 'all keys healthy'
              }
              tone={
                expiring.some((n) => expiryInfo(n.expiry).level === 'bad')
                  ? 'bad'
                  : expiring.length
                    ? 'warn'
                    : undefined
              }
            />
            <StatCard
              href="/nexus"
              icon={Globe2}
              title="Networks granted"
              value={nexus.data ? String(granted) : '—'}
              detail={nexus.error ? 'Nexus unavailable' : 'subnet routes you can reach'}
            />
            <StatCard
              href="/watches"
              icon={Watch}
              title="Watches paired"
              value={watchCount === undefined ? '—' : String(watchCount)}
              detail={watches.error ? 'WatchTalk unavailable' : 'Wear OS devices'}
            />
            <StatCard
              href="/ai"
              icon={Sparkles}
              title="Eluvix gateway"
              value={ai.data?.gateway ? (ai.data.gateway.reachable ? 'Live' : 'Down') : '—'}
              detail={
                ai.error
                  ? 'AI page unavailable'
                  : ai.data?.gateway?.reachable
                    ? `${ai.data.gateway.modelCount} models • tier ${ai.data.tier || 'auto'}`
                    : 'standby / unconfigured'
              }
              tone={ai.data?.gateway && !ai.data.gateway.reachable ? 'warn' : undefined}
            />
            {decks.data?.isAdmin && (
              <StatCard
                href="/routes"
                icon={Route}
                title="Pending approvals"
                value={pending === undefined ? '—' : String(pending)}
                detail={routes.error ? 'routes API unavailable' : 'subnet routes awaiting review'}
                tone={pending ? 'warn' : undefined}
              />
            )}
          </div>

          {nodes.length === 0 && !decks.error && (
            <p role="status" className="text-sm text-accent-ink">
              <Badge tone="info">FIRST RUN</Badge> No devices yet — run the guided setup below to join your first deck.
            </p>
          )}
          {(showWizard || nodes.length === 0) && (
            <OnboardingWizard isAdmin={Boolean(decks.data?.isAdmin)} onJoined={() => void decks.reload()} />
          )}
        </>
      )}
    </div>
  );
}
