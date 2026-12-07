'use client';

import { useEffect, useState } from 'react';
import { Globe2, Lock, Unlock, ShieldCheck } from 'lucide-react';

interface NetworkEntry {
  prefix: string;
  nodeName: string;
  enabled: boolean;
  granted: boolean;
  grantedBy: string[];
  ports: string[];
}

export default function NexusPage() {
  const [networks, setNetworks] = useState<NetworkEntry[]>([]);
  const [groups, setGroups] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    fetch('/api/nexus')
      .then((r) => r.json())
      .then((d) => {
        if (d.error) throw new Error(d.error);
        setNetworks(d.networks || []);
        setGroups(d.userGroups || []);
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load Nexus'))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-mono text-2xl font-bold text-cyan-300">THE NEXUS</h1>
        <p className="text-sm text-slate-400">
          Simultaneous multi-network access behind Axonwall firewalls governed by your LDAP group
          memberships and Headscale ACLs.
        </p>
      </div>

      <div className="rounded-xl bg-[#0a0f1d]/90 border border-cyan-500/20 p-4 flex flex-wrap items-center gap-2">
        <span className="text-xs font-mono text-slate-400 mr-1 flex items-center gap-1.5">
          <ShieldCheck className="h-4 w-4 text-cyan-400" /> Active LDAP Groups:
        </span>
        {groups.length === 0 ? (
          <span className="text-xs font-mono text-slate-500">None assigned</span>
        ) : (
          groups.map((g) => (
            <span
              key={g}
              className="px-2.5 py-0.5 rounded-full text-xs font-mono bg-violet-500/15 text-violet-300 border border-violet-500/35"
            >
              group:{g}
            </span>
          ))
        )}
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-rose-500/10 border border-rose-500/40 text-xs font-mono text-rose-200">
          {error}
        </div>
      )}

      {loading ? (
        <div className="p-10 text-center text-xs font-mono text-slate-500">Mapping subnets...</div>
      ) : networks.length === 0 ? (
        <div className="rounded-xl bg-[#0a0f1d]/90 border border-slate-800 p-8 text-center text-xs font-mono text-slate-400">
          No subnet routes are currently advertised by Axonwall routers on this Headscale mesh.
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {networks.map((net) => (
            <div
              key={`${net.nodeName}-${net.prefix}`}
              className={`rounded-xl p-5 border space-y-3 ${
                net.granted
                  ? 'bg-emerald-950/15 border-emerald-500/35'
                  : 'bg-[#0a0f1d]/80 border-slate-800 opacity-75'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-mono text-base font-bold text-slate-100">
                  <Globe2 className="h-4 w-4 text-cyan-400" />
                  {net.prefix}
                </div>
                {net.granted ? (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono bg-emerald-500/20 text-emerald-300 border border-emerald-500/40">
                    <Unlock className="h-3 w-3" /> GRANTED
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-400 border border-slate-700">
                    <Lock className="h-3 w-3" /> RESTRICTED
                  </span>
                )}
              </div>
              <div className="text-xs font-mono text-slate-400">
                Router: <span className="text-slate-200">{net.nodeName || 'unknown'}</span> •{' '}
                {net.enabled ? 'Route Active' : 'Pending Approval'}
              </div>
              {net.granted && (
                <div className="text-[11px] font-mono text-emerald-300/90">
                  Via: {net.grantedBy.join(', ')} • Ports: {net.ports.join(', ')}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
