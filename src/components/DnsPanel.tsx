'use client';

/**
 * DNS / MagicDNS visibility panel (Plan I §7.3), shown at the bottom of
 * the Nexus page. Backed by GET /api/dns (parallel slice): if that
 * endpoint is missing or errors, render a muted "unavailable" panel
 * rather than an alarming error — DNS details are informational.
 */

import { Globe, Network, Search, Server } from 'lucide-react';
import { Badge, CopyButton, SkeletonRows, panelCls, useApi } from '@/components/ui';

interface SplitDnsEntry {
  domain: string;
  nameservers: string[];
}

interface DnsResponse {
  magicDnsSuffix?: string;
  nameservers?: unknown;
  splitDns?: unknown;
  searchDomains?: unknown;
}

/** Coerce an unknown API value into a list of display strings. Accepts
 *  plain strings and objects carrying an address/ip/name field. */
function toStringList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const item of value) {
    if (typeof item === 'string' && item.trim()) {
      out.push(item.trim());
    } else if (item && typeof item === 'object') {
      const rec = item as Record<string, unknown>;
      const candidate = rec.address ?? rec.ip ?? rec.name ?? rec.nameserver;
      if (typeof candidate === 'string' && candidate.trim()) out.push(candidate.trim());
    }
  }
  return out;
}

/** splitDns arrives either as Record<domain, nameservers[]> or as an
 *  array of {domain, nameservers} — normalize both to entries. */
function toSplitDns(value: unknown): SplitDnsEntry[] {
  if (Array.isArray(value)) {
    const out: SplitDnsEntry[] = [];
    for (const item of value) {
      if (item && typeof item === 'object') {
        const rec = item as Record<string, unknown>;
        const domain = typeof rec.domain === 'string' ? rec.domain : '';
        if (domain) out.push({ domain, nameservers: toStringList(rec.nameservers) });
      }
    }
    return out;
  }
  if (value && typeof value === 'object') {
    return Object.entries(value as Record<string, unknown>)
      .filter(([domain]) => domain.trim().length > 0)
      .map(([domain, nameservers]) => ({ domain, nameservers: toStringList(nameservers) }));
  }
  return [];
}

function CopyRow({ value, label }: { value: string; label: string }) {
  return (
    <li className="flex items-center justify-between gap-2 rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5">
      <code className="text-sm font-mono text-slate-100 break-all">{value}</code>
      <CopyButton text={value} label={label} />
    </li>
  );
}

function Snippet({ command, description }: { command: string; description: string }) {
  return (
    <li className="space-y-1">
      <div className="flex items-center justify-between gap-2 rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5">
        <code className="text-sm font-mono text-emerald-200 break-all">{command}</code>
        <CopyButton text={command} label={`Copy command: ${command}`} />
      </div>
      <p className="text-xs text-slate-300">{description}</p>
    </li>
  );
}

export function DnsPanel() {
  const { data, loading, error } = useApi<DnsResponse>('/api/dns');

  if (loading && !data) {
    return (
      <section aria-label="DNS and MagicDNS" className={panelCls}>
        <h2 className="font-mono text-base font-bold text-cyan-200 flex items-center gap-2">
          <Globe className="h-4 w-4 text-cyan-400" aria-hidden /> DNS &amp; MagicDNS
        </h2>
        <SkeletonRows rows={3} label="Loading DNS details" />
      </section>
    );
  }

  if (error || !data) {
    return (
      <section aria-label="DNS and MagicDNS" className={panelCls}>
        <h2 className="font-mono text-base font-bold text-slate-200 flex items-center gap-2">
          <Globe className="h-4 w-4 text-slate-400" aria-hidden /> DNS &amp; MagicDNS
        </h2>
        <p className="text-sm text-slate-300 mt-2">
          DNS details unavailable right now. Your devices still resolve names using the DNS
          configuration pushed by Headscale — this panel is informational only.
        </p>
      </section>
    );
  }

  const suffix = typeof data.magicDnsSuffix === 'string' ? data.magicDnsSuffix.trim() : '';
  const nameservers = toStringList(data.nameservers);
  const splitDns = toSplitDns(data.splitDns);
  const searchDomains = toStringList(data.searchDomains);

  return (
    <section aria-label="DNS and MagicDNS" className={`${panelCls} space-y-5`}>
      <div>
        <h2 className="font-mono text-base font-bold text-cyan-200 flex items-center gap-2">
          <Globe className="h-4 w-4 text-cyan-400" aria-hidden /> DNS &amp; MagicDNS
        </h2>
        <p className="text-sm text-slate-300 mt-1">
          Name resolution pushed to your devices by Headscale. Accept it on each client so
          MagicDNS names and split-DNS domains resolve.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        <div className="space-y-4">
          <div>
            <h3 className="text-xs font-mono uppercase tracking-wider text-slate-300 mb-1.5 flex items-center gap-1.5">
              <Network className="h-3.5 w-3.5 text-cyan-400" aria-hidden /> MagicDNS suffix
            </h3>
            {suffix ? (
              <>
                <ul>
                  <CopyRow value={suffix} label={`Copy MagicDNS suffix ${suffix}`} />
                </ul>
                <p className="text-xs text-slate-300 mt-1.5">
                  Devices are reachable as{' '}
                  <code className="font-mono text-slate-100">&lt;device&gt;.{suffix}</code>.
                </p>
              </>
            ) : (
              <p className="text-sm text-slate-300">No MagicDNS suffix configured.</p>
            )}
          </div>

          <div>
            <h3 className="text-xs font-mono uppercase tracking-wider text-slate-300 mb-1.5 flex items-center gap-1.5">
              <Search className="h-3.5 w-3.5 text-cyan-400" aria-hidden /> Search domains
            </h3>
            {searchDomains.length > 0 ? (
              <ul className="flex flex-wrap gap-1.5">
                {searchDomains.map((domain) => (
                  <li key={domain} className="inline-flex items-center gap-1">
                    <Badge tone="info">{domain}</Badge>
                    <CopyButton text={domain} label={`Copy search domain ${domain}`} />
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-slate-300">No search domains configured.</p>
            )}
          </div>

          <div>
            <h3 className="text-xs font-mono uppercase tracking-wider text-slate-300 mb-1.5">
              Client setup
            </h3>
            <ul className="space-y-3">
              <Snippet
                command="tailscale set --accept-dns=true"
                description="Accept MagicDNS and the nameservers below on this device."
              />
              <Snippet
                command="tailscale set --exit-node=<router-name>"
                description="Route internet traffic through an exit node — replace <router-name> with an available exit node's name, or use --exit-node= to clear it."
              />
            </ul>
          </div>
        </div>

        <div className="space-y-4">
          <div>
            <h3 className="text-xs font-mono uppercase tracking-wider text-slate-300 mb-1.5 flex items-center gap-1.5">
              <Server className="h-3.5 w-3.5 text-cyan-400" aria-hidden /> Global nameservers
            </h3>
            {nameservers.length > 0 ? (
              <ul className="space-y-1.5">
                {nameservers.map((ns) => (
                  <CopyRow key={ns} value={ns} label={`Copy nameserver ${ns}`} />
                ))}
              </ul>
            ) : (
              <p className="text-sm text-slate-300">
                No global nameservers pushed — clients keep their local DNS for public names.
              </p>
            )}
          </div>

          <div>
            <h3 className="text-xs font-mono uppercase tracking-wider text-slate-300 mb-1.5">
              Split DNS
            </h3>
            {splitDns.length > 0 ? (
              <div className="overflow-x-auto rounded-lg border border-slate-800">
                <table className="w-full text-left text-sm">
                  <caption className="sr-only">
                    Split DNS: domains resolved by dedicated nameservers
                  </caption>
                  <thead>
                    <tr className="bg-slate-900 text-xs font-mono uppercase tracking-wider text-slate-300">
                      <th scope="col" className="px-3 py-2 font-medium">
                        Domain
                      </th>
                      <th scope="col" className="px-3 py-2 font-medium">
                        Nameservers
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {splitDns.map((entry) => (
                      <tr key={entry.domain} className="border-t border-slate-800 align-top">
                        <th
                          scope="row"
                          className="px-3 py-2 font-mono font-normal text-slate-100 break-all"
                        >
                          {entry.domain}
                        </th>
                        <td className="px-3 py-2">
                          {entry.nameservers.length > 0 ? (
                            <ul className="space-y-1">
                              {entry.nameservers.map((ns) => (
                                <li key={ns} className="flex items-center justify-between gap-2">
                                  <code className="font-mono text-slate-100 break-all">{ns}</code>
                                  <CopyButton
                                    text={ns}
                                    label={`Copy nameserver ${ns} for ${entry.domain}`}
                                  />
                                </li>
                              ))}
                            </ul>
                          ) : (
                            <span className="text-slate-300">—</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-sm text-slate-300">No split-DNS domains configured.</p>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
