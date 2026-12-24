'use client';

import {
  Activity,
  Cpu,
  Globe2,
  Home,
  Inbox,
  LogOut,
  MoreHorizontal,
  Route,
  ScrollText,
  Search,
  Shield,
  Sparkles,
  Terminal,
  TriangleAlert,
  UserCog,
  Users,
  Watch,
} from 'lucide-react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import type { SessionUser } from '@/lib/session';
import { CommandPalette } from './CommandPalette';
import { ConfirmProvider, ToastProvider, useDialogTrap } from './ui';

const NAV = [
  { href: '/dashboard', label: 'Dashboard', icon: Home, desc: 'Overview & Setup' },
  { href: '/decks', label: 'My Decks', icon: Cpu, desc: 'Devices & Keys' },
  { href: '/nexus', label: 'The Nexus', icon: Globe2, desc: 'Network Access' },
  { href: '/watches', label: 'WatchTalk', icon: Watch, desc: 'Watches & Voice' },
  { href: '/ai', label: 'Sovereign AI', icon: Sparkles, desc: 'Eluvix & Memory' },
  { href: '/groups', label: 'Groups & ACLs', icon: Users, desc: 'LDAP & Firewall' },
  { href: '/routes', label: 'Routes', icon: Route, desc: 'Exit Nodes & Routes' },
  { href: '/account', label: 'Account', icon: Shield, desc: 'Identity & Policy' },
  { href: '/inbox', label: 'Approvals & Inbox', icon: Inbox, desc: 'Queue & Notifications' },
];

/** Mobile bottom nav: 4 primary + More sheet (Plan II §4.7). */
const MOBILE_PRIMARY = ['/dashboard', '/decks', '/nexus', '/inbox'];

const ADMIN_NAV = [
  { href: '/users', label: 'Users', icon: UserCog, desc: 'Directory Admin' },
  { href: '/audit', label: 'Audit Log', icon: ScrollText, desc: 'Who Did What' },
  { href: '/status', label: 'Status', icon: Activity, desc: 'Dependencies & Health' },
];

/** Degraded banner (§7.5): polls readiness; silent when endpoint absent/ok. */
function DegradedBanner() {
  const [degraded, setDegraded] = useState<string[]>([]);
  useEffect(() => {
    let cancelled = false;
    async function check() {
      for (const path of ['/api/health/readiness', '/api/health']) {
        try {
          const res = await fetch(path);
          if (!res.ok && res.status !== 503) continue;
          const d = await res.json().catch(() => null);
          if (!d || cancelled) return;
          const checks = (d.checks || d.dependencies || {}) as Record<string, { ok?: boolean; status?: string }>;
          const down = Object.entries(checks)
            .filter(
              ([, v]) =>
                v && (v.ok === false || v.status === 'down' || v.status === 'error' || v.status === 'degraded'),
            )
            .map(([k]) => k);
          if (down.length === 0 && (d.status === 'degraded' || d.ok === false)) down.push('a dependency');
          setDegraded(down);
          return;
        } catch {
          /* endpoint not built yet — stay silent */
        }
      }
    }
    void check();
    const t = setInterval(check, 60_000);
    return () => {
      cancelled = true;
      clearInterval(t);
    };
  }, []);
  if (degraded.length === 0) return null;
  return (
    <div
      role="alert"
      className="mb-5 flex flex-wrap items-center gap-2 rounded-lg border border-warn/50 bg-warn/10 px-4 py-3 text-sm text-warn"
    >
      <TriangleAlert className="h-4 w-4 shrink-0" aria-hidden />
      <span>
        Degraded: {degraded.join(', ')} unreachable — some portal functions may fail. See{' '}
        <Link href="/status" className="underline hover:text-warn">
          Status
        </Link>
        .
      </span>
    </div>
  );
}

export function PortalShell({
  user,
  headscaleUrl,
  children,
}: {
  user: SessionUser;
  headscaleUrl: string;
  children: React.ReactNode;
}) {
  const pathname = usePathname();
  const router = useRouter();
  const nav = user.isAdmin ? [...NAV, ...ADMIN_NAV] : NAV;
  const [counts, setCounts] = useState({ pending: 0, unread: 0 });
  const [moreOpen, setMoreOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const moreTrapRef = useDialogTrap(moreOpen, () => setMoreOpen(false));
  const inboxBadge = counts.pending + counts.unread;

  // biome-ignore lint/correctness/useExhaustiveDependencies: pathname is an intentional refresh trigger
  useEffect(() => {
    let cancelled = false;
    async function check() {
      try {
        const res = await fetch('/api/inbox/counts');
        if (!res.ok || cancelled) return;
        const d = (await res.json()) as { pending?: number; unread?: number };
        if (!cancelled) setCounts({ pending: d.pending || 0, unread: d.unread || 0 });
      } catch {
        /* badge is best-effort */
      }
    }
    void check();
    const t = setInterval(check, 30_000);
    return () => {
      cancelled = true;
      clearInterval(t);
    };
  }, [pathname]);

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    }
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  async function handleLogout() {
    await fetch('/api/auth/logout', { method: 'POST' }).catch(() => undefined);
    router.push('/login');
    router.refresh();
  }

  const isActive = (href: string) => pathname === href || pathname.startsWith(`${href}/`);

  return (
    <ToastProvider>
      <ConfirmProvider>
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:bg-accent focus:text-obsidian focus:px-4 focus:py-2 focus:font-mono focus:text-sm"
        >
          Skip to content
        </a>
        <div className="min-h-screen flex flex-col md:flex-row">
          <aside className="hidden md:flex w-64 shrink-0 border-r border-accent/20 bg-panel/90 backdrop-blur-md flex-col">
            <div className="p-5 border-b border-accent/20">
              <div className="flex items-center gap-2.5">
                <div className="h-9 w-9 rounded-lg bg-gradient-to-br from-accent/20 to-info/20 border border-accent/50 flex items-center justify-center shadow-[0_0_15px_rgba(0,255,136,0.2)]">
                  <Terminal className="h-5 w-5 text-accent" aria-hidden />
                </div>
                <div className="min-w-0">
                  <div className="font-mono text-base font-bold tracking-wider text-accent">
                    DECK<span className="text-info">NEXUS</span>
                  </div>
                  <div className="text-xs font-mono text-faint truncate max-w-[160px]">
                    {headscaleUrl.replace(/^https?:\/\//, '')}
                  </div>
                </div>
              </div>
            </div>
            <div className="p-3 pb-0">
              <button
                type="button"
                onClick={() => setPaletteOpen(true)}
                className="w-full flex items-center gap-2 px-3 py-2.5 min-h-11 rounded-lg border border-border bg-panel-2 text-sm text-faint hover:border-accent/50 cursor-pointer"
              >
                <Search className="h-4 w-4" aria-hidden /> Search…
                <kbd className="ml-auto text-[11px] font-mono border border-border-strong rounded px-1">Ctrl K</kbd>
              </button>
            </div>
            <nav aria-label="Portal" className="flex-1 p-3 space-y-1 overflow-y-auto">
              {nav.map((item) => {
                const active = isActive(item.href);
                const Icon = item.icon;
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    aria-current={active ? 'page' : undefined}
                    className={`flex items-center gap-3 px-3 py-2.5 min-h-11 rounded-lg border transition-all focus-visible:outline-2 focus-visible:outline-accent ${
                      active
                        ? 'bg-accent/10 border-accent/40 text-accent-ink shadow-[0_0_12px_rgba(0,255,136,0.12)]'
                        : 'border-transparent text-muted hover:text-ink hover:bg-raised/50'
                    }`}
                  >
                    <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-accent' : 'text-faint'}`} aria-hidden />
                    <div className="flex-1 min-w-0">
                      <div className="text-sm font-medium leading-tight">{item.label}</div>
                      <div className="text-xs text-faint">{item.desc}</div>
                    </div>
                    {item.href === '/inbox' && inboxBadge > 0 && (
                      <span
                        role="status"
                        aria-label={`${inboxBadge} pending or unread`}
                        className="shrink-0 min-w-6 text-center px-1.5 py-0.5 rounded-full bg-accent text-obsidian text-[11px] font-mono font-bold"
                      >
                        {inboxBadge}
                      </span>
                    )}
                  </Link>
                );
              })}
            </nav>
            <div className="p-4 border-t border-accent/20 space-y-3">
              <div className="rounded-lg bg-panel-2/80 border border-border p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-ink truncate">{user.displayName}</span>
                  <span
                    className={`text-[11px] font-mono px-1.5 py-0.5 rounded uppercase ${
                      user.isAdmin
                        ? 'bg-info/20 text-info border border-info/40'
                        : 'bg-accent/15 text-accent border border-accent/30'
                    }`}
                  >
                    {user.isAdmin ? 'Admin' : 'Operator'}
                  </span>
                </div>
                <div className="text-xs font-mono text-faint mt-1 truncate">
                  @{user.username} • {user.groups.length} group{user.groups.length === 1 ? '' : 's'}
                </div>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                className="w-full flex items-center justify-center gap-2 px-3 py-2 min-h-11 rounded-lg text-xs font-mono text-ink bg-panel-2 hover:bg-bad/15 hover:text-bad border border-border hover:border-bad/40 transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-accent"
              >
                <LogOut className="h-3.5 w-3.5" aria-hidden />
                Disconnect Session
              </button>
            </div>
          </aside>

          <header className="md:hidden sticky top-0 z-40 flex items-center justify-between gap-3 px-4 py-3 border-b border-accent/20 bg-panel/95 backdrop-blur-md">
            <div className="font-mono text-base font-bold tracking-wider text-accent">
              DECK<span className="text-info">NEXUS</span>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setPaletteOpen(true)}
                aria-label="Search"
                className="inline-flex items-center justify-center min-h-11 min-w-11 rounded-lg text-ink bg-panel-2 border border-border cursor-pointer"
              >
                <Search className="h-4 w-4" aria-hidden />
              </button>
              <span className="text-xs font-mono text-muted truncate max-w-[140px]">@{user.username}</span>
              <button
                type="button"
                onClick={handleLogout}
                aria-label="Disconnect session"
                className="inline-flex items-center justify-center min-h-11 min-w-11 rounded-lg text-ink bg-panel-2 border border-border cursor-pointer"
              >
                <LogOut className="h-4 w-4" aria-hidden />
              </button>
            </div>
          </header>

          <main id="main-content" className="flex-1 p-5 md:p-8 pb-24 md:pb-8 max-w-6xl w-full mx-auto min-w-0">
            <DegradedBanner />
            {children}
          </main>

          <nav
            aria-label="Portal"
            className="md:hidden fixed bottom-0 inset-x-0 z-40 bg-panel/95 backdrop-blur-md border-t border-accent/20"
          >
            <div className="flex">
              {nav
                .filter((item) => MOBILE_PRIMARY.includes(item.href))
                .map((item) => {
                  const active = isActive(item.href);
                  const Icon = item.icon;
                  return (
                    <Link
                      key={item.href}
                      href={item.href}
                      aria-current={active ? 'page' : undefined}
                      className={`relative flex flex-col items-center gap-0.5 px-2 py-2 min-h-14 flex-1 justify-center text-[11px] font-mono ${
                        active ? 'text-accent' : 'text-faint'
                      }`}
                    >
                      <Icon className="h-5 w-5" aria-hidden />
                      {item.href === '/inbox' ? 'Inbox' : item.label.replace('My ', '')}
                      {item.href === '/inbox' && inboxBadge > 0 && (
                        <span
                          role="status"
                          aria-label={`${inboxBadge} pending or unread`}
                          className="absolute top-1 right-[calc(50%-22px)] min-w-5 text-center px-1 rounded-full bg-accent text-obsidian text-[10px] font-bold"
                        >
                          {inboxBadge}
                        </span>
                      )}
                    </Link>
                  );
                })}
              <button
                type="button"
                onClick={() => setMoreOpen(true)}
                aria-haspopup="dialog"
                className="flex flex-col items-center gap-0.5 px-2 py-2 min-h-14 flex-1 justify-center text-[11px] font-mono text-faint cursor-pointer"
              >
                <MoreHorizontal className="h-5 w-5" aria-hidden />
                More
              </button>
            </div>
          </nav>

          {moreOpen && (
            <div className="md:hidden fixed inset-0 z-50 bg-black/70" role="presentation">
              <div
                ref={moreTrapRef}
                role="dialog"
                aria-modal="true"
                aria-label="More navigation"
                className="absolute inset-x-0 bottom-0 rounded-t-2xl bg-panel border-t border-border p-4 pb-8 space-y-1 max-h-[85dvh] overflow-y-auto"
              >
                <h2 className="font-mono text-sm font-semibold text-ink px-2 pb-2">More</h2>
                {nav
                  .filter((item) => !MOBILE_PRIMARY.includes(item.href))
                  .map((item) => {
                    const active = isActive(item.href);
                    const Icon = item.icon;
                    return (
                      <Link
                        key={item.href}
                        href={item.href}
                        aria-current={active ? 'page' : undefined}
                        onClick={() => setMoreOpen(false)}
                        className={`flex items-center gap-3 px-3 py-2.5 min-h-11 rounded-lg border ${
                          active ? 'bg-accent/10 border-accent/40 text-accent-ink' : 'border-transparent text-muted'
                        }`}
                      >
                        <Icon className="h-4 w-4 shrink-0" aria-hidden />
                        <span>
                          <span className="block text-sm font-medium leading-tight">{item.label}</span>
                          <span className="block text-xs text-faint">{item.desc}</span>
                        </span>
                      </Link>
                    );
                  })}
              </div>
            </div>
          )}

          <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
        </div>
      </ConfirmProvider>
    </ToastProvider>
  );
}
