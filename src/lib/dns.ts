/**
 * DNS / MagicDNS visibility (Plan I §7.3, §11 Q5: portal config is the
 * source of truth, read-only display).
 *
 * Values are validated/parsed by src/lib/config.ts; loadDnsConfigFromCfg
 * is the production path, loadDnsConfig(env) remains for tests:
 *   DECKNEXUS_MAGICDNS_SUFFIX       e.g. "tailnet.example.com" (no leading dot)
 *   DECKNEXUS_DNS_NAMESERVERS       comma-separated global nameserver IPs
 *   DECKNEXUS_DNS_SPLIT             split-DNS: "corp.example.com=10.0.0.53,10.0.0.54;lab.example.com=10.1.0.53"
 *   DECKNEXUS_DNS_SEARCH_DOMAINS    comma-separated search domains
 */

export interface SplitDnsEntry {
  domain: string;
  nameservers: string[];
}

export interface DnsConfig {
  magicDnsSuffix: string | null;
  nameservers: string[];
  splitDns: SplitDnsEntry[];
  searchDomains: string[];
  configured: boolean;
}

const HOSTNAME_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

function isValidIp(value: string): boolean {
  if (IPV4_RE.test(value)) {
    return value.split('.').every((o) => Number(o) >= 0 && Number(o) <= 255);
  }
  // Loose IPv6 check: hex groups + colons, at least one colon. Full
  // validation happens in the resolver; this only rejects obvious junk.
  return /^[0-9a-fA-F:]+$/.test(value) && value.includes(':');
}

function parseList(raw: string | undefined): string[] {
  return (raw || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function loadDnsConfig(env: Record<string, string | undefined> = process.env): DnsConfig {
  const suffixRaw = (env.DECKNEXUS_MAGICDNS_SUFFIX || '')
    .trim()
    .toLowerCase()
    .replace(/^\.+|\.+$/g, '');
  const magicDnsSuffix = suffixRaw && HOSTNAME_RE.test(suffixRaw) ? suffixRaw : null;

  const nameservers = parseList(env.DECKNEXUS_DNS_NAMESERVERS).filter(isValidIp);
  const searchDomains = parseList(env.DECKNEXUS_DNS_SEARCH_DOMAINS)
    .map((d) => d.toLowerCase().replace(/^\.+|\.+$/g, ''))
    .filter((d) => HOSTNAME_RE.test(d));

  const splitDns: SplitDnsEntry[] = [];
  for (const part of (env.DECKNEXUS_DNS_SPLIT || '').split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const domain = part
      .slice(0, eq)
      .trim()
      .toLowerCase()
      .replace(/^\.+|\.+$/g, '');
    if (!HOSTNAME_RE.test(domain)) continue;
    const servers = parseList(part.slice(eq + 1)).filter(isValidIp);
    if (servers.length > 0) splitDns.push({ domain, nameservers: servers });
  }

  return {
    magicDnsSuffix,
    nameservers,
    splitDns,
    searchDomains,
    configured: Boolean(magicDnsSuffix || nameservers.length || splitDns.length || searchDomains.length),
  };
}

/** Full MagicDNS name for a device, or null when no suffix is configured. */
export function magicDnsName(deviceName: string, cfg: DnsConfig): string | null {
  if (!cfg.magicDnsSuffix) return null;
  const label = deviceName
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 63);
  if (!label) return null;
  return `${label}.${cfg.magicDnsSuffix}`;
}

/** Copy-paste client snippets shown on the DNS panel. */
export function dnsClientSnippets(cfg: DnsConfig): Array<{ label: string; command: string }> {
  const snippets = [
    { label: 'Accept MagicDNS + split DNS', command: 'tailscale set --accept-dns=true' },
    { label: 'Accept subnet routes', command: 'tailscale set --accept-routes=true' },
  ];
  if (cfg.magicDnsSuffix) {
    snippets.push({
      label: 'Check MagicDNS resolution',
      command: `tailscale dns status # suffix: ${cfg.magicDnsSuffix}`,
    });
  }
  return snippets;
}

import type { DeckNexusConfig } from './config';

/** Production path: DNS settings from validated portal config. */
export function loadDnsConfigFromCfg(cfg: DeckNexusConfig): DnsConfig {
  return loadDnsConfig({
    DECKNEXUS_MAGICDNS_SUFFIX: cfg.magicDnsSuffix,
    DECKNEXUS_DNS_NAMESERVERS: cfg.dnsNameservers.join(','),
    DECKNEXUS_DNS_SPLIT: cfg.dnsSplit,
    DECKNEXUS_DNS_SEARCH_DOMAINS: cfg.dnsSearchDomains.join(','),
  });
}
