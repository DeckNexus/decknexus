'use client';

import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { Cpu, Globe2, Shield, Users, LogOut, Terminal, Watch, Sparkles } from 'lucide-react';
import type { SessionUser } from '@/lib/session';

const NAV = [
  { href: '/decks', label: 'My Decks', icon: Cpu, desc: 'Devices & Keys' },
  { href: '/nexus', label: 'The Nexus', icon: Globe2, desc: 'Network Access' },
  { href: '/watches', label: 'WatchTalk', icon: Watch, desc: 'Watches & Voice' },
  { href: '/ai', label: 'Sovereign AI', icon: Sparkles, desc: 'Eluvix & Memory' },
  { href: '/groups', label: 'Groups & ACLs', icon: Users, desc: 'LDAP & Firewall' },
  { href: '/account', label: 'Account', icon: Shield, desc: 'Identity & Policy' },
];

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

  async function handleLogout() {
    await fetch('/api/auth/logout', { method: 'POST' });
    router.push('/login');
    router.refresh();
  }

  return (
    <div className="min-h-screen flex flex-col md:flex-row">
      <aside className="w-full md:w-64 border-b md:border-b-0 md:border-r border-cyan-500/20 bg-[#080c17]/90 backdrop-blur-md flex flex-col">
        <div className="p-5 border-b border-cyan-500/20">
          <div className="flex items-center gap-2.5">
            <div className="h-9 w-9 rounded-lg bg-gradient-to-br from-cyan-400/20 to-violet-500/20 border border-cyan-400/50 flex items-center justify-center shadow-[0_0_15px_rgba(34,211,238,0.2)]">
              <Terminal className="h-5 w-5 text-cyan-300" />
            </div>
            <div>
              <div className="font-mono text-base font-bold tracking-wider text-cyan-300">
                DECK<span className="text-violet-400">NEXUS</span>
              </div>
              <div className="text-[11px] font-mono text-slate-400 truncate max-w-[160px]">
                {headscaleUrl.replace(/^https?:\/\//, '')}
              </div>
            </div>
          </div>
        </div>

        <nav className="flex-1 p-3 space-y-1">
          {NAV.map((item) => {
            const active = pathname === item.href || pathname.startsWith(`${item.href}/`);
            const Icon = item.icon;
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`flex items-center gap-3 px-3 py-2.5 rounded-lg border transition-all ${
                  active
                    ? 'bg-cyan-500/10 border-cyan-400/40 text-cyan-200 shadow-[0_0_12px_rgba(34,211,238,0.12)]'
                    : 'border-transparent text-slate-400 hover:text-slate-100 hover:bg-slate-800/50'
                }`}
              >
                <Icon className={`h-4 w-4 ${active ? 'text-cyan-300' : 'text-slate-500'}`} />
                <div>
                  <div className="text-sm font-medium leading-tight">{item.label}</div>
                  <div className="text-[11px] text-slate-500">{item.desc}</div>
                </div>
              </Link>
            );
          })}
        </nav>

        <div className="p-4 border-t border-cyan-500/20 space-y-3">
          <div className="rounded-lg bg-slate-900/80 border border-slate-800 p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-xs font-semibold text-slate-200 truncate">
                {user.displayName}
              </span>
              <span
                className={`text-[10px] font-mono px-1.5 py-0.5 rounded uppercase ${
                  user.isAdmin
                    ? 'bg-violet-500/20 text-violet-300 border border-violet-500/40'
                    : 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                }`}
              >
                {user.isAdmin ? 'Admin' : 'Operator'}
              </span>
            </div>
            <div className="text-[11px] font-mono text-slate-500 mt-1 truncate">
              @{user.username} • {user.groups.length} group{user.groups.length === 1 ? '' : 's'}
            </div>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-xs font-mono text-slate-300 bg-slate-900 hover:bg-rose-500/15 hover:text-rose-300 border border-slate-800 hover:border-rose-500/40 transition-colors cursor-pointer"
          >
            <LogOut className="h-3.5 w-3.5" />
            Disconnect Session
          </button>
        </div>
      </aside>

      <main className="flex-1 p-5 md:p-8 max-w-6xl w-full mx-auto">{children}</main>
    </div>
  );
}
