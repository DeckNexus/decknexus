'use client';

import {
  Activity,
  Cpu,
  Globe2,
  Home,
  LogOut,
  Route,
  ScrollText,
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
import { ConfirmProvider, ToastProvider } from './ui';

const NAV = [
  { href: '/dashboard', label: 'Dashboard', icon: Home, desc: 'Overview & Setup' },
  { href: '/decks', label: 'My Decks', icon: Cpu, desc: 'Devices & Keys' },
  { href: '/nexus', label: 'The Nexus', icon: Globe2, desc: 'Network Access' },
  { href: '/watches', label: 'WatchTalk', icon: Watch, desc: 'Watches & Voice' },
  { href: '/ai', label: 'Sovereign AI', icon: Sparkles, desc: 'Eluvix & Memory' },
  { href: '/groups', label: 'Groups & ACLs', icon: Users, desc: 'LDAP & Firewall' },
  { href: '/routes', label: 'Routes', icon: Route, desc: 'Exit Nodes & Routes' },
  { href: '/account', label: 'Account', icon: Shield, desc: 'Identity & Policy' },
];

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
      className="mb-5 flex flex-wrap items-center gap-2 rounded-lg border border-amber-500/50 bg-amber-500/10 px-4 py-3 text-sm font-mono text-amber-200"
    >
      <TriangleAlert className="h-4 w-4 shrink-0" aria-hidden />
      <span>
        Degraded: {degraded.join(', ')} unreachable — some portal functions may fail. See{' '}
        <Link href="/status" className="underline hover:text-amber-100">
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
          className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:bg-cyan-500 focus:text-slate-950 focus:px-4 focus:py-2 focus:font-mono focus:text-sm"
        >
          Skip to content
        </a>
        <div className="min-h-screen flex flex-col md:flex-row">
          <aside className="hidden md:flex w-64 shrink-0 border-r border-cyan-500/20 bg-[#080c17]/90 backdrop-blur-md flex-col">
            <div className="p-5 border-b border-cyan-500/20">
              <div className="flex items-center gap-2.5">
                <div className="h-9 w-9 rounded-lg bg-gradient-to-br from-cyan-400/20 to-violet-500/20 border border-cyan-400/50 flex items-center justify-center shadow-[0_0_15px_rgba(34,211,238,0.2)]">
                  <Terminal className="h-5 w-5 text-cyan-300" aria-hidden />
                </div>
                <div className="min-w-0">
                  <div className="font-mono text-base font-bold tracking-wider text-cyan-300">
                    DECK<span className="text-violet-400">NEXUS</span>
                  </div>
                  <div className="text-xs font-mono text-slate-400 truncate max-w-[160px]">
                    {headscaleUrl.replace(/^https?:\/\//, '')}
                  </div>
                </div>
              </div>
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
                    className={`flex items-center gap-3 px-3 py-2.5 min-h-11 rounded-lg border transition-all focus-visible:outline-2 focus-visible:outline-cyan-300 ${
                      active
                        ? 'bg-cyan-500/10 border-cyan-400/40 text-cyan-200 shadow-[0_0_12px_rgba(34,211,238,0.12)]'
                        : 'border-transparent text-slate-300 hover:text-slate-100 hover:bg-slate-800/50'
                    }`}
                  >
                    <Icon className={`h-4 w-4 shrink-0 ${active ? 'text-cyan-300' : 'text-slate-400'}`} aria-hidden />
                    <div>
                      <div className="text-sm font-medium leading-tight">{item.label}</div>
                      <div className="text-xs text-slate-400">{item.desc}</div>
                    </div>
                  </Link>
                );
              })}
            </nav>
            <div className="p-4 border-t border-cyan-500/20 space-y-3">
              <div className="rounded-lg bg-slate-900/80 border border-slate-800 p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-slate-200 truncate">{user.displayName}</span>
                  <span
                    className={`text-[11px] font-mono px-1.5 py-0.5 rounded uppercase ${
                      user.isAdmin
                        ? 'bg-violet-500/20 text-violet-300 border border-violet-500/40'
                        : 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    }`}
                  >
                    {user.isAdmin ? 'Admin' : 'Operator'}
                  </span>
                </div>
                <div className="text-xs font-mono text-slate-400 mt-1 truncate">
                  @{user.username} • {user.groups.length} group{user.groups.length === 1 ? '' : 's'}
                </div>
              </div>
              <button
                type="button"
                onClick={handleLogout}
                className="w-full flex items-center justify-center gap-2 px-3 py-2 min-h-11 rounded-lg text-xs font-mono text-slate-200 bg-slate-900 hover:bg-rose-500/15 hover:text-rose-300 border border-slate-800 hover:border-rose-500/40 transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-cyan-300"
              >
                <LogOut className="h-3.5 w-3.5" aria-hidden />
                Disconnect Session
              </button>
            </div>
          </aside>

          <header className="md:hidden sticky top-0 z-40 flex items-center justify-between gap-3 px-4 py-3 border-b border-cyan-500/20 bg-[#080c17]/95 backdrop-blur-md">
            <div className="font-mono text-base font-bold tracking-wider text-cyan-300">
              DECK<span className="text-violet-400">NEXUS</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-xs font-mono text-slate-300 truncate max-w-[140px]">@{user.username}</span>
              <button
                type="button"
                onClick={handleLogout}
                aria-label="Disconnect session"
                className="inline-flex items-center justify-center min-h-11 min-w-11 rounded-lg text-slate-200 bg-slate-900 border border-slate-800 cursor-pointer"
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
            className="md:hidden fixed bottom-0 inset-x-0 z-40 bg-[#080c17]/95 backdrop-blur-md border-t border-cyan-500/20 overflow-x-auto"
          >
            <div className="flex">
              {nav.map((item) => {
                const active = isActive(item.href);
                const Icon = item.icon;
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    aria-current={active ? 'page' : undefined}
                    className={`flex flex-col items-center gap-0.5 px-3 py-2 min-h-14 min-w-16 flex-1 justify-center text-[11px] font-mono ${
                      active ? 'text-cyan-300' : 'text-slate-400'
                    }`}
                  >
                    <Icon className="h-5 w-5" aria-hidden />
                    {item.label.replace(' & ACLs', '').replace('Sovereign ', '')}
                  </Link>
                );
              })}
            </div>
          </nav>
        </div>
      </ConfirmProvider>
    </ToastProvider>
  );
}
