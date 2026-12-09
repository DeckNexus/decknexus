'use client';

import { useCallback, useEffect, useState } from 'react';
import { Users, Plus, UserPlus, UserMinus, Shield } from 'lucide-react';
import type { LdapGroupRecord } from '@/lib/ldap';
import type { GroupAccessRule } from '@/lib/policy';

export default function GroupsPage() {
  const [groups, setGroups] = useState<LdapGroupRecord[]>([]);
  const [rules, setRules] = useState<GroupAccessRule[]>([]);
  const [canCreate, setCanCreate] = useState(false);
  const [canManage, setCanManage] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [newGroupCn, setNewGroupCn] = useState('');
  const [newGroupDesc, setNewGroupDesc] = useState('');
  const [memberInputs, setMemberInputs] = useState<Record<string, string>>({});
  const [cidrInputs, setCidrInputs] = useState<Record<string, string>>({});

  const loadGroups = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await fetch('/api/groups');
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load groups');
      setGroups(data.groups || []);
      setRules(data.rules || []);
      setCanCreate(Boolean(data.canCreateGroup));
      setCanManage(Boolean(data.canManageGroups));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load groups');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadGroups();
  }, [loadGroups]);

  async function createGroup(e: React.FormEvent) {
    e.preventDefault();
    if (!newGroupCn.trim()) return;
    setError('');
    const res = await fetch('/api/groups', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cn: newGroupCn.trim(), description: newGroupDesc.trim() || undefined }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setError(data.error || 'Failed to create group');
      return;
    }
    setNewGroupCn('');
    setNewGroupDesc('');
    await loadGroups();
  }

  async function mutateMember(cn: string, username: string, method: 'POST' | 'DELETE') {
    setError('');
    const res = await fetch(`/api/groups/${encodeURIComponent(cn)}/members`, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setError(data.error || 'Failed to update membership');
      return;
    }
    setMemberInputs((prev) => ({ ...prev, [cn]: '' }));
    await loadGroups();
  }

  async function saveAccessCidrs(cn: string) {
    setError('');
    const raw = cidrInputs[cn] || '';
    const destinations = raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const res = await fetch(`/api/groups/${encodeURIComponent(cn)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ destinations, ports: ['*'] }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      setError(data.error || 'Failed to sync firewall access rules');
      return;
    }
    await loadGroups();
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-mono text-2xl font-bold text-cyan-300">GROUPS & FIREWALL ACLS</h1>
        <p className="text-sm text-slate-400">
          Manage Axonwall OpenLDAP groups and map each group to private subnets behind your
          firewalls. Changes push directly to Headscale ACL policy.
        </p>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-rose-500/10 border border-rose-500/40 text-xs font-mono text-rose-200">
          {error}
        </div>
      )}

      {canCreate && (
        <form
          onSubmit={createGroup}
          className="rounded-xl bg-[#0a0f1d]/90 border border-cyan-500/25 p-5 flex flex-wrap items-end gap-3"
        >
          <div className="flex-1 min-w-[180px] space-y-1">
            <label className="block text-[11px] font-mono uppercase text-slate-400">
              New LDAP Group (cn)
            </label>
            <input
              type="text"
              required
              value={newGroupCn}
              onChange={(e) => setNewGroupCn(e.target.value)}
              placeholder="ops-oltorf"
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
            />
          </div>
          <div className="flex-1 min-w-[220px] space-y-1">
            <label className="block text-[11px] font-mono uppercase text-slate-400">
              Description
            </label>
            <input
              type="text"
              value={newGroupDesc}
              onChange={(e) => setNewGroupDesc(e.target.value)}
              placeholder="Oltorf data center operators"
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
            />
          </div>
          <button
            type="submit"
            className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-mono text-xs font-bold cursor-pointer"
          >
            <Plus className="h-4 w-4" /> Create Group
          </button>
        </form>
      )}

      {loading ? (
        <div className="p-10 text-center text-xs font-mono text-slate-500">Querying OpenLDAP...</div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {groups.map((g) => {
            const rule = rules.find((r) => r.groupCn.toLowerCase() === g.cn.toLowerCase());
            const currentCidrInput =
              cidrInputs[g.cn] !== undefined ? cidrInputs[g.cn] : (rule?.destinations || []).join(', ');
            return (
              <div
                key={g.cn}
                className="rounded-xl bg-[#0a0f1d]/90 border border-slate-800 p-5 space-y-4"
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="font-mono text-base font-bold text-cyan-200 flex items-center gap-2">
                      <Users className="h-4 w-4 text-violet-400" />
                      {g.cn}
                    </div>
                    {g.description && <p className="text-xs text-slate-400 mt-0.5">{g.description}</p>}
                  </div>
                  {g.gidNumber && (
                    <span className="text-[11px] font-mono text-slate-500">GID {g.gidNumber}</span>
                  )}
                </div>

                <div className="space-y-2">
                  <div className="text-[11px] font-mono uppercase text-slate-400">
                    Members ({g.members.length})
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {g.members.length === 0 ? (
                      <span className="text-xs font-mono text-slate-500">No members</span>
                    ) : (
                      g.members.map((m) => (
                        <span
                          key={m}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-mono bg-slate-900 border border-slate-700 text-slate-200"
                        >
                          {m}
                          {canManage && (
                            <button
                              type="button"
                              onClick={() => mutateMember(g.cn, m, 'DELETE')}
                              className="text-rose-400 hover:text-rose-300 cursor-pointer"
                              title={`Remove ${m}`}
                            >
                              <UserMinus className="h-3 w-3" />
                            </button>
                          )}
                        </span>
                      ))
                    )}
                  </div>
                  {canManage && (
                    <div className="flex gap-2 pt-1">
                      <input
                        type="text"
                        value={memberInputs[g.cn] || ''}
                        onChange={(e) =>
                          setMemberInputs((prev) => ({ ...prev, [g.cn]: e.target.value }))
                        }
                        placeholder="Add LDAP username..."
                        className="flex-1 px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100"
                      />
                      <button
                        type="button"
                        onClick={() => {
                          const u = (memberInputs[g.cn] || '').trim();
                          if (u) mutateMember(g.cn, u, 'POST');
                        }}
                        className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-violet-500/20 hover:bg-violet-500/35 text-violet-200 border border-violet-500/40 text-xs font-mono cursor-pointer"
                      >
                        <UserPlus className="h-3.5 w-3.5" /> Add
                      </button>
                    </div>
                  )}
                </div>

                <div className="pt-3 border-t border-slate-800 space-y-2">
                  <div className="text-[11px] font-mono uppercase text-slate-400 flex items-center gap-1.5">
                    <Shield className="h-3.5 w-3.5 text-emerald-400" />
                    Authorized Subnets / Tags (Headscale ACL)
                  </div>
                  <div className="flex gap-2">
                    <input
                      type="text"
                      disabled={!canManage}
                      value={currentCidrInput}
                      onChange={(e) =>
                        setCidrInputs((prev) => ({ ...prev, [g.cn]: e.target.value }))
                      }
                      placeholder="10.11.5.0/24, 10.80.0.0/24"
                      className="flex-1 px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 disabled:opacity-60 text-xs font-mono text-emerald-200"
                    />
                    {canManage && (
                      <button
                        type="button"
                        onClick={() => saveAccessCidrs(g.cn)}
                        className="px-3 py-1.5 rounded bg-emerald-500/20 hover:bg-emerald-500/35 text-emerald-200 border border-emerald-500/40 text-xs font-mono cursor-pointer"
                      >
                        Sync ACL
                      </button>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
