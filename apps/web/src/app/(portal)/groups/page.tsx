'use client';

/**
 * Groups & firewall ACLs (Plan I §6.4, §7.5): searchable LDAP group
 * cards with member management (LDAP typeahead, confirm-on-remove), a
 * structured destination+port ACL editor with inline CIDR/port
 * validation, compiled-policy preview/diff, sync with confirm, and
 * type-to-confirm group deletion.
 *
 * The PUT contract is unchanged — {destinations: [...unique],
 * ports: [...unique]} — so rows are flattened to the unique destination
 * set × unique port set on sync.
 */

import { Eye, Plus, Search, Shield, Trash2, UserMinus, UserPlus, Users, X } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ApiError,
  apiFetch,
  Badge,
  btnGhost,
  btnPrimary,
  btnSmall,
  EmptyState,
  ErrorBanner,
  Field,
  inputCls,
  labelCls,
  PageHeader,
  panelCls,
  SkeletonRows,
  useApi,
  useConfirm,
  useToast,
  useUnsavedGuard,
} from '@/components/ui';

/* ---------------- Types (defensive, mirrors the API contract) ---------------- */

interface GroupRecord {
  cn: string;
  description?: string;
  gidNumber?: number | string;
  members: string[];
}

interface GroupRule {
  groupCn: string;
  destinations: string[];
  ports: string[];
}

interface GroupsResponse {
  groups?: GroupRecord[];
  rules?: GroupRule[];
  canCreateGroup?: boolean;
  canManageGroups?: boolean;
}

interface MutationResponse {
  warnings?: string[] | string;
  message?: string;
}

interface PolicyDiffResponse {
  compiled?: unknown;
  hash?: string;
  warnings?: string[];
  diff?: {
    addedGroups?: string[];
    removedGroups?: string[];
    addedAcls?: string[];
    removedAcls?: string[];
    foreignSections?: string[];
    currentParseable?: boolean;
  };
  policyDirty?: unknown;
  policySync?: string;
}

interface AclRow {
  id: number;
  destination: string;
  ports: string;
}

/* ---------------- Validation (§6.4) ---------------- */

function isValidIpv4(addr: string): boolean {
  const parts = addr.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    return Number(part) <= 255;
  });
}

function isValidIpv6(addr: string): boolean {
  if (!addr.includes(':') || addr.includes('%')) return false;
  const halves = addr.split('::');
  if (halves.length > 2) return false;
  const compressed = halves.length === 2;

  const countGroups = (segment: string): number | null => {
    if (segment === '') return 0;
    const groups = segment.split(':');
    let count = 0;
    for (let i = 0; i < groups.length; i += 1) {
      const group = groups[i];
      if (group.includes('.')) {
        // Embedded IPv4 is only legal as the final group and counts as two.
        if (i !== groups.length - 1 || !isValidIpv4(group)) return null;
        count += 2;
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
        count += 1;
      }
    }
    return count;
  };

  if (!compressed) return countGroups(addr) === 8;
  const head = countGroups(halves[0]);
  const tail = countGroups(halves[1]);
  if (head === null || tail === null) return false;
  // "::" must stand for at least one all-zero group.
  return head + tail < 8;
}

/** Returns an error message, or '' when the destination is valid.
 *  Accepts: *, tag:<name>, autogroup:<name>, group:<name>, and IPv4/IPv6
 *  addresses with an optional in-bounds CIDR prefix. */
function destinationError(raw: string): string {
  const value = raw.trim();
  if (!value) return 'Destination is required — remove the row if it is not needed.';
  if (value === '*') return '';
  if (/^tag:[a-zA-Z0-9][a-zA-Z0-9_-]*$/.test(value)) return '';
  if (/^autogroup:[a-z][a-z0-9-]*$/.test(value)) return '';
  if (/^group:[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(value)) return '';
  if (/^(tag|autogroup|group):/.test(value)) {
    return 'Use tag:<name>, autogroup:<name>, or group:<name> with a valid name.';
  }

  const slash = value.lastIndexOf('/');
  const addr = slash === -1 ? value : value.slice(0, slash);
  const prefixRaw = slash === -1 ? null : value.slice(slash + 1);
  const isV6 = addr.includes(':');
  const addrOk = isV6 ? isValidIpv6(addr) : isValidIpv4(addr);
  if (!addrOk) {
    return 'Enter a valid IPv4/IPv6 address or CIDR (e.g. 10.11.5.0/24, fd00::/64), tag:<name>, autogroup:<name>, or *.';
  }
  if (prefixRaw !== null) {
    if (!/^\d{1,3}$/.test(prefixRaw)) return 'CIDR prefix must be a whole number.';
    const prefix = Number(prefixRaw);
    const max = isV6 ? 128 : 32;
    if (prefix > max) return `CIDR prefix for ${isV6 ? 'IPv6' : 'IPv4'} must be between 0 and ${max}.`;
  }
  return '';
}

/** Returns an error message, or '' when the comma-separated port list is
 *  valid. Each entry: *, a port 1–65535, or a range lo-hi with lo <= hi. */
function portsError(raw: string): string {
  const entries = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (entries.length === 0) return 'At least one port is required (use * for all ports).';
  for (const entry of entries) {
    if (entry === '*') continue;
    const range = /^(\d{1,5})-(\d{1,5})$/.exec(entry);
    if (range) {
      const lo = Number(range[1]);
      const hi = Number(range[2]);
      if (lo < 1 || hi > 65535) return `Port range “${entry}” must stay within 1–65535.`;
      if (lo > hi) return `Port range “${entry}” starts after it ends.`;
      continue;
    }
    if (/^\d{1,5}$/.test(entry)) {
      const port = Number(entry);
      if (port < 1 || port > 65535) return `Port “${entry}” must be between 1 and 65535.`;
      continue;
    }
    return `“${entry}” is not a valid port — use *, a port like 443, or a range like 8000-8010.`;
  }
  return '';
}

function parsePorts(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function rowsFromRule(rule: GroupRule | undefined, startId: number): AclRow[] {
  if (!rule || rule.destinations.length === 0) return [];
  const ports = rule.ports.length > 0 ? rule.ports.join(', ') : '*';
  return rule.destinations.map((destination, i) => ({
    id: startId + i,
    destination,
    ports,
  }));
}

function unique(values: string[]): string[] {
  return [...new Set(values)];
}

/** Surface a response `warnings` field (string or string[]) as toasts. */
function toastWarnings(toast: ReturnType<typeof useToast>, data: MutationResponse | null | undefined) {
  if (!data?.warnings) return;
  const warnings = Array.isArray(data.warnings) ? data.warnings : [data.warnings];
  for (const warning of warnings) {
    if (typeof warning === 'string' && warning.trim()) toast('info', warning);
  }
}

function idSlug(cn: string): string {
  return cn.replace(/[^a-zA-Z0-9_-]/g, '-');
}

/* ---------------- Member typeahead ---------------- */

interface UserSuggestion {
  username: string;
  displayName?: string;
  email?: string;
}

function MemberAdder({
  cn,
  members,
  busy,
  onAdd,
}: {
  cn: string;
  members: string[];
  busy: boolean;
  onAdd: (username: string) => Promise<boolean>;
}) {
  const [value, setValue] = useState('');
  const [suggestions, setSuggestions] = useState<UserSuggestion[]>([]);
  const [open, setOpen] = useState(false);
  const [highlight, setHighlight] = useState(-1);
  const [typeaheadDown, setTypeaheadDown] = useState(false);
  const seq = useRef(0);
  const inputId = `add-member-${idSlug(cn)}`;
  const listId = `${inputId}-suggestions`;

  useEffect(() => {
    const q = value.trim();
    if (typeaheadDown || q.length < 1) {
      setSuggestions([]);
      setOpen(false);
      return;
    }
    const mine = ++seq.current;
    const timer = setTimeout(() => {
      apiFetch<{ users?: UserSuggestion[] }>(`/api/users?q=${encodeURIComponent(q)}`)
        .then((data) => {
          if (seq.current !== mine) return;
          const users = (data.users ?? []).filter(
            (u) =>
              typeof u.username === 'string' &&
              u.username &&
              !members.some((m) => m.toLowerCase() === u.username.toLowerCase()),
          );
          setSuggestions(users.slice(0, 8));
          setHighlight(users.length > 0 ? 0 : -1);
          setOpen(users.length > 0);
        })
        .catch((err: unknown) => {
          if (seq.current !== mine) return;
          // Graceful degradation: no typeahead endpoint (404) or any
          // failure just means free-text entry, which always works.
          if (err instanceof ApiError && err.status === 404) setTypeaheadDown(true);
          setSuggestions([]);
          setOpen(false);
        });
    }, 300);
    return () => clearTimeout(timer);
  }, [value, members, typeaheadDown]);

  async function submit() {
    const username = value.trim();
    if (!username || busy) return;
    setOpen(false);
    if (await onAdd(username)) setValue('');
  }

  function pick(suggestion: UserSuggestion) {
    setValue(suggestion.username);
    setOpen(false);
    setHighlight(-1);
  }

  return (
    <div className="space-y-1.5">
      <label htmlFor={inputId} className={labelCls}>
        Add member to {cn}
      </label>
      <div className="flex gap-2">
        <div className="relative flex-1">
          <input
            id={inputId}
            type="text"
            role="combobox"
            aria-expanded={open}
            aria-controls={listId}
            aria-activedescendant={open && highlight >= 0 ? `${listId}-option-${highlight}` : undefined}
            autoComplete="off"
            value={value}
            disabled={busy}
            onChange={(e) => setValue(e.target.value)}
            onFocus={() => {
              if (suggestions.length > 0) setOpen(true);
            }}
            onBlur={() => setTimeout(() => setOpen(false), 150)}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown' && suggestions.length > 0) {
                e.preventDefault();
                setOpen(true);
                setHighlight((h) => Math.min(h + 1, suggestions.length - 1));
              } else if (e.key === 'ArrowUp' && suggestions.length > 0) {
                e.preventDefault();
                setHighlight((h) => Math.max(h - 1, 0));
              } else if (e.key === 'Enter') {
                e.preventDefault();
                if (open && highlight >= 0 && suggestions[highlight]) {
                  pick(suggestions[highlight]);
                } else {
                  void submit();
                }
              } else if (e.key === 'Escape') {
                setOpen(false);
              }
            }}
            placeholder="LDAP username…"
            className={inputCls}
          />
          {open && suggestions.length > 0 && (
            <div
              id={listId}
              role="listbox"
              aria-label={`User suggestions for ${cn}`}
              className="absolute z-20 mt-1 w-full max-h-64 overflow-auto rounded-lg border border-border-strong bg-panel shadow-lg"
            >
              {suggestions.map((suggestion, i) => (
                <button
                  key={suggestion.username}
                  id={`${listId}-option-${i}`}
                  role="option"
                  aria-selected={i === highlight}
                  type="button"
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => pick(suggestion)}
                  onMouseEnter={() => setHighlight(i)}
                  className={`flex w-full min-h-11 flex-wrap items-center gap-x-2 px-3 py-2 text-left text-sm cursor-pointer ${
                    i === highlight ? 'bg-accent/15 text-accent-ink' : 'text-ink'
                  }`}
                >
                  <span>{suggestion.username}</span>
                  {(suggestion.displayName || suggestion.email) && (
                    <span className="text-xs text-muted">{suggestion.displayName || suggestion.email}</span>
                  )}
                </button>
              ))}
            </div>
          )}
        </div>
        <button type="button" disabled={busy || !value.trim()} onClick={() => void submit()} className={btnPrimary}>
          <UserPlus className="h-4 w-4" aria-hidden /> Add
        </button>
      </div>
      {typeaheadDown && (
        <p className="text-xs text-muted">User lookup unavailable — type the exact LDAP username and press Add.</p>
      )}
    </div>
  );
}

/* ---------------- Group card with ACL editor ---------------- */

function GroupCard({
  group,
  rule,
  canManage,
  onChanged,
}: {
  group: GroupRecord;
  rule: GroupRule | undefined;
  canManage: boolean;
  onChanged: () => Promise<void>;
}) {
  const toast = useToast();
  const confirm = useConfirm();
  const nextId = useRef(1000);
  const [rows, setRows] = useState<AclRow[]>(() => rowsFromRule(rule, 0));
  const [dirty, setDirty] = useState(false);
  const [busy, setBusy] = useState('');
  const [preview, setPreview] = useState<PolicyDiffResponse | null>(null);
  const [previewError, setPreviewError] = useState('');
  const [previewOpen, setPreviewOpen] = useState(false);
  useUnsavedGuard(dirty);

  // Re-seed rows when the server rule changes underneath us (e.g. after
  // a sync or another admin's edit) — but never clobber unsaved edits.
  const ruleSignature = rule ? JSON.stringify([rule.destinations, rule.ports]) : '';
  const seenSignature = useRef(ruleSignature);
  useEffect(() => {
    if (ruleSignature !== seenSignature.current) {
      seenSignature.current = ruleSignature;
      if (!dirty) setRows(rowsFromRule(rule, nextId.current));
    }
    // rule identity changes every render; signature is the real dep.
  }, [ruleSignature, dirty, rule]);

  const rowErrors = rows.map((row) => ({
    destination: destinationError(row.destination),
    ports: portsError(row.ports),
  }));
  const aclValid = rowErrors.every((e) => !e.destination && !e.ports);
  const slug = idSlug(group.cn);

  function updateRow(id: number, patch: Partial<AclRow>) {
    setDirty(true);
    setRows((prev) => prev.map((row) => (row.id === id ? { ...row, ...patch } : row)));
  }

  function addRow() {
    setDirty(true);
    nextId.current += 1;
    setRows((prev) => [...prev, { id: nextId.current, destination: '', ports: '*' }]);
  }

  function removeRow(id: number) {
    setDirty(true);
    setRows((prev) => prev.filter((row) => row.id !== id));
  }

  async function addMember(username: string): Promise<boolean> {
    setBusy('member');
    try {
      const data = await apiFetch<MutationResponse>(`/api/groups/${encodeURIComponent(group.cn)}/members`, {
        method: 'POST',
        body: JSON.stringify({ username }),
      });
      toast('success', `Added ${username} to ${group.cn}.`);
      toastWarnings(toast, data);
      await onChanged();
      return true;
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to add member');
      return false;
    } finally {
      setBusy('');
    }
  }

  async function removeMember(username: string) {
    const ok = await confirm({
      title: `Remove ${username} from ${group.cn}?`,
      body: `${username} will immediately lose any network access granted through ${group.cn}.`,
      confirmLabel: 'Remove member',
    });
    if (!ok) return;
    setBusy('member');
    try {
      const data = await apiFetch<MutationResponse>(`/api/groups/${encodeURIComponent(group.cn)}/members`, {
        method: 'DELETE',
        body: JSON.stringify({ username }),
      });
      toast('success', `Removed ${username} from ${group.cn}.`);
      toastWarnings(toast, data);
      await onChanged();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to remove member');
    } finally {
      setBusy('');
    }
  }

  async function loadPreview() {
    setPreviewOpen(true);
    setPreviewError('');
    setBusy('preview');
    try {
      const data = await apiFetch<PolicyDiffResponse>('/api/groups/policy-diff');
      setPreview(data);
    } catch (err) {
      setPreview(null);
      setPreviewError(
        err instanceof ApiError && err.status === 404
          ? 'Policy preview endpoint unavailable — sync will still apply the rows above.'
          : err instanceof Error
            ? err.message
            : 'Failed to load policy preview',
      );
    } finally {
      setBusy('');
    }
  }

  async function syncAcl() {
    if (!aclValid) return;
    const destinations = unique(rows.map((row) => row.destination.trim()).filter(Boolean));
    const ports = unique(rows.flatMap((row) => parsePorts(row.ports)));
    const ok = await confirm({
      title: `Sync ACL for ${group.cn}?`,
      body:
        destinations.length === 0
          ? `This clears all destinations for ${group.cn} in the Headscale policy. Members lose access granted through this group.`
          : `Push to Headscale policy: ${destinations.join(', ')} on ports ${ports.join(', ')}. This takes effect immediately.`,
      confirmLabel: 'Sync ACL',
      danger: false,
    });
    if (!ok) return;
    setBusy('sync');
    try {
      const data = await apiFetch<MutationResponse>(`/api/groups/${encodeURIComponent(group.cn)}`, {
        method: 'PUT',
        body: JSON.stringify({ destinations, ports }),
      });
      toast('success', `ACL synced for ${group.cn}.`);
      toastWarnings(toast, data);
      setDirty(false);
      setPreview(null);
      setPreviewOpen(false);
      await onChanged();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to sync firewall access rules');
    } finally {
      setBusy('');
    }
  }

  async function deleteGroup() {
    const ok = await confirm({
      title: `Delete group ${group.cn}?`,
      body: `This deletes the LDAP group ${group.cn} and its ACL rule. Members lose access granted through it. This cannot be undone.`,
      confirmLabel: 'Delete group',
      typeToConfirm: group.cn,
    });
    if (!ok) return;
    setBusy('delete');
    try {
      const data = await apiFetch<MutationResponse>(`/api/groups/${encodeURIComponent(group.cn)}`, {
        method: 'DELETE',
      });
      toast('success', `Deleted group ${group.cn}.`);
      toastWarnings(toast, data);
      await onChanged();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to delete group');
    } finally {
      setBusy('');
    }
  }

  const previewSections: { label: string; text: string }[] = [];
  if (preview) {
    const d = preview.diff || {};
    const lines = [
      `Policy sync: ${preview.policySync || 'unknown'}${preview.policyDirty ? ' (dirty — reconciler pending)' : ''}`,
      preview.hash ? `Compiled hash: ${preview.hash}` : '',
      d.currentParseable === false ? 'Live Headscale policy could not be parsed; diff treats it as empty.' : '',
      ...(d.addedGroups?.length ? [`+ groups: ${d.addedGroups.join(', ')}`] : []),
      ...(d.removedGroups?.length ? [`- groups: ${d.removedGroups.join(', ')}`] : []),
      ...(d.addedAcls?.length ? d.addedAcls.map((a) => `+ acl ${a}`) : []),
      ...(d.removedAcls?.length ? d.removedAcls.map((a) => `- acl ${a}`) : []),
      ...(d.foreignSections?.length
        ? [`Foreign policy sections (not managed by DeckNexus): ${d.foreignSections.join(', ')}`]
        : []),
      ...(preview.warnings || []).map((w) => `warning: ${w}`),
    ].filter(Boolean);
    previewSections.push({
      label: 'Compiled (from saved rules) vs live Headscale policy — unsaved row edits are not included',
      text: lines.length > 1 ? lines.join('\n') : `${lines[0] || ''}\nNo differences.`,
    });
    if (preview.compiled) {
      previewSections.push({ label: 'Compiled policy', text: JSON.stringify(preview.compiled, null, 2) });
    }
  }

  return (
    <article className={`${panelCls} space-y-4`}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="font-mono text-base font-bold text-accent-ink flex items-center gap-2 break-all">
            <Users className="h-4 w-4 shrink-0 text-info" aria-hidden />
            {group.cn}
          </h2>
          {group.description && <p className="text-sm text-muted mt-0.5">{group.description}</p>}
          {dirty && <Badge tone="warn">UNSAVED CHANGES</Badge>}
        </div>
        <div className="flex items-center gap-2">
          {group.gidNumber !== undefined && group.gidNumber !== '' && <Badge tone="muted">GID {group.gidNumber}</Badge>}
          {canManage && (
            <button
              type="button"
              disabled={busy !== ''}
              onClick={() => void deleteGroup()}
              className={`${btnSmall} min-h-11 bg-bad/10 border-bad/40 text-bad hover:bg-bad/20`}
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden /> Delete group
            </button>
          )}
        </div>
      </div>

      <section aria-label={`Members of ${group.cn}`} className="space-y-2">
        <h3 className="text-xs font-mono uppercase tracking-wider text-muted">Members ({group.members.length})</h3>
        {group.members.length === 0 ? (
          <p className="text-sm text-muted">No members yet.</p>
        ) : (
          <ul className="flex flex-wrap gap-1.5">
            {group.members.map((member) => (
              <li
                key={member}
                className="inline-flex items-center gap-1 pl-2.5 pr-1 py-1 rounded-full text-xs font-mono bg-panel-2 border border-border-strong text-ink"
              >
                {member}
                {canManage && (
                  <button
                    type="button"
                    disabled={busy !== ''}
                    onClick={() => void removeMember(member)}
                    aria-label={`Remove ${member} from ${group.cn}`}
                    title={`Remove ${member}`}
                    className="inline-flex items-center justify-center min-h-11 min-w-11 rounded-full text-bad hover:bg-bad/15 hover:text-bad disabled:opacity-50 cursor-pointer focus-visible:outline-2 focus-visible:outline-bad"
                  >
                    <UserMinus className="h-3.5 w-3.5" aria-hidden />
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
        {canManage && <MemberAdder cn={group.cn} members={group.members} busy={busy !== ''} onAdd={addMember} />}
      </section>

      <section aria-label={`Authorized destinations for ${group.cn}`} className="pt-3 border-t border-border space-y-3">
        <h3 className="text-xs font-mono uppercase tracking-wider text-muted flex items-center gap-1.5">
          <Shield className="h-3.5 w-3.5 text-ok" aria-hidden />
          Authorized destinations / tags (Headscale ACL)
          {dirty && <Badge tone="warn">unsaved changes</Badge>}
        </h3>

        {rows.length === 0 ? (
          <p className="text-sm text-muted">
            No destinations — this group grants no network access.
            {canManage ? ' Add a row to grant access.' : ''}
          </p>
        ) : (
          <ul className="space-y-3">
            {rows.map((row, index) => {
              const errors = rowErrors[index];
              const destId = `acl-${slug}-${row.id}-destination`;
              const portsId = `acl-${slug}-${row.id}-ports`;
              return (
                <li key={row.id} className="space-y-1.5">
                  <div className="flex flex-wrap items-end gap-2">
                    <div className="flex-[2] min-w-[180px]">
                      <label htmlFor={destId} className={labelCls}>
                        Destination {index + 1}
                      </label>
                      <input
                        id={destId}
                        type="text"
                        disabled={!canManage || busy !== ''}
                        value={row.destination}
                        onChange={(e) => updateRow(row.id, { destination: e.target.value })}
                        placeholder="10.11.5.0/24, tag:server, autogroup:member, *"
                        aria-invalid={Boolean(errors.destination)}
                        aria-describedby={errors.destination ? `${destId}-error` : undefined}
                        className={`${inputCls} ${errors.destination ? 'border-bad/70' : ''}`}
                      />
                    </div>
                    <div className="flex-1 min-w-[130px]">
                      <label htmlFor={portsId} className={labelCls}>
                        Ports
                      </label>
                      <input
                        id={portsId}
                        type="text"
                        disabled={!canManage || busy !== ''}
                        value={row.ports}
                        onChange={(e) => updateRow(row.id, { ports: e.target.value })}
                        placeholder="*, 443, 8000-8010"
                        aria-invalid={Boolean(errors.ports)}
                        aria-describedby={errors.ports ? `${portsId}-error` : undefined}
                        className={`${inputCls} ${errors.ports ? 'border-bad/70' : ''}`}
                      />
                    </div>
                    {canManage && (
                      <button
                        type="button"
                        disabled={busy !== ''}
                        onClick={() => removeRow(row.id)}
                        aria-label={`Remove destination row ${index + 1} (${row.destination || 'empty'}) from ${group.cn}`}
                        className={`${btnSmall} min-h-11 bg-panel-2 border-border-strong text-bad hover:border-bad/60`}
                      >
                        <X className="h-3.5 w-3.5" aria-hidden /> Remove
                      </button>
                    )}
                  </div>
                  {errors.destination && (
                    <p id={`${destId}-error`} role="alert" className="text-xs font-mono text-bad">
                      {errors.destination}
                    </p>
                  )}
                  {errors.ports && (
                    <p id={`${portsId}-error`} role="alert" className="text-xs font-mono text-bad">
                      {errors.ports}
                    </p>
                  )}
                </li>
              );
            })}
          </ul>
        )}

        {canManage && (
          <>
            <p className="text-xs text-muted">
              Sync sends the unique destinations × unique ports across all rows to the Headscale policy.
            </p>
            <div className="flex flex-wrap gap-2">
              <button type="button" disabled={busy !== ''} onClick={addRow} className={btnGhost}>
                <Plus className="h-4 w-4" aria-hidden /> Add destination
              </button>
              <button
                type="button"
                disabled={busy !== ''}
                aria-expanded={previewOpen}
                onClick={() => (previewOpen ? setPreviewOpen(false) : void loadPreview())}
                className={btnGhost}
              >
                <Eye className="h-4 w-4" aria-hidden />
                {busy === 'preview' ? 'Loading preview…' : previewOpen ? 'Hide preview' : 'Preview policy'}
              </button>
              <button
                type="button"
                disabled={busy !== '' || !aclValid}
                onClick={() => void syncAcl()}
                className={btnPrimary}
              >
                <Shield className="h-4 w-4" aria-hidden />
                {busy === 'sync' ? 'Syncing…' : 'Sync ACL'}
              </button>
            </div>
            {!aclValid && (
              <p role="alert" className="text-xs font-mono text-bad">
                Fix the highlighted destination/port errors before syncing.
              </p>
            )}
          </>
        )}

        {previewOpen && (
          <div className="space-y-3 rounded-lg border border-border-strong bg-obsidian p-3">
            <div className="flex items-center justify-between gap-2">
              <h4 className="text-xs font-mono uppercase tracking-wider text-muted">Policy preview</h4>
              <button
                type="button"
                onClick={() => setPreviewOpen(false)}
                aria-label="Close policy preview"
                className="inline-flex items-center justify-center min-h-11 min-w-11 rounded text-muted hover:text-ink cursor-pointer focus-visible:outline-2 focus-visible:outline-accent"
              >
                <X className="h-4 w-4" aria-hidden />
              </button>
            </div>
            {busy === 'preview' ? (
              <SkeletonRows rows={3} label="Loading policy preview" />
            ) : previewError ? (
              <p className="text-sm text-muted">{previewError}</p>
            ) : (
              previewSections.map((section) => (
                <div key={section.label} className="space-y-1">
                  <h5 className="text-xs font-mono text-accent">{section.label}</h5>
                  <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded bg-panel border border-border p-3 text-xs font-mono text-ink">
                    {section.text}
                  </pre>
                </div>
              ))
            )}
          </div>
        )}
      </section>
    </article>
  );
}

/* ---------------- Page ---------------- */

interface SimulateResult {
  decision?: string;
  matchedRuleIndex?: number | null;
  matchedSrc?: string;
  matchedDst?: string;
  explanation?: string;
  [key: string]: unknown;
}

/** ACL simulator panel (§6.4): POST /api/groups/simulate. */
function AclSimulator() {
  const toast = useToast();
  const [username, setUsername] = useState('');
  const [destination, setDestination] = useState('');
  const [port, setPort] = useState('22');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<SimulateResult | null>(null);

  async function run(e: React.FormEvent) {
    e.preventDefault();
    const portNum = Number.parseInt(port, 10);
    if (!username.trim() || !destination.trim() || !Number.isFinite(portNum)) return;
    setBusy(true);
    setResult(null);
    try {
      const data = await apiFetch<SimulateResult>('/api/groups/simulate', {
        method: 'POST',
        body: JSON.stringify({ username: username.trim(), destination: destination.trim(), port: portNum }),
      });
      setResult(data);
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Simulation failed');
    } finally {
      setBusy(false);
    }
  }

  const allowed = result?.decision === 'allow' || result?.decision === 'allowed';
  return (
    <section aria-labelledby="acl-sim-heading" className={panelCls}>
      <h2 id="acl-sim-heading" className="font-mono text-base font-bold text-accent-ink">
        Test access (ACL simulator)
      </h2>
      <p className="mt-1 text-sm text-muted">
        Evaluate the compiled policy read-only: can this user reach that destination on that port? Nothing is pushed to
        Headscale.
      </p>
      <form onSubmit={(e) => void run(e)} className="mt-4 flex flex-wrap items-end gap-3">
        <div className="min-w-40 flex-1">
          <Field id="sim-username" label="Username">
            <input
              id="sim-username"
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="alice"
              className={inputCls}
            />
          </Field>
        </div>
        <div className="min-w-52 flex-1">
          <Field id="sim-destination" label="Destination (IP, CIDR, tag:, node:id)">
            <input
              id="sim-destination"
              required
              value={destination}
              onChange={(e) => setDestination(e.target.value)}
              placeholder="10.0.0.0/24"
              className={inputCls}
            />
          </Field>
        </div>
        <div className="w-28">
          <Field id="sim-port" label="Port">
            <input
              id="sim-port"
              required
              type="number"
              min={1}
              max={65535}
              value={port}
              onChange={(e) => setPort(e.target.value)}
              className={inputCls}
            />
          </Field>
        </div>
        <button type="submit" disabled={busy} className={btnPrimary}>
          {busy ? 'Simulating…' : 'Simulate'}
        </button>
      </form>
      {result && (
        <div
          role="status"
          className={`mt-4 rounded-lg border px-3.5 py-2.5 text-sm ${allowed ? 'border-ok/40 bg-ok/10 text-ok' : 'border-bad/40 bg-bad/10 text-bad'}`}
        >
          <span className="font-bold uppercase">{String(result.decision || 'unknown')}</span>
          {result.explanation ? <span> — {result.explanation}</span> : null}
          {(result.matchedSrc || result.matchedDst) && (
            <span className="block text-xs mt-1">
              {result.matchedRuleIndex != null ? `rule #${result.matchedRuleIndex} · ` : ''}
              {result.matchedSrc || ''} → {result.matchedDst || ''}
            </span>
          )}
        </div>
      )}
    </section>
  );
}

/* ---------------- Policy history / diff / rollback (§4.8) ---------------- */

function PolicyHistory() {
  const toast = useToast();
  const confirm = useConfirm();
  const { data, loading, error, reload } = useApi<{
    snapshots: Array<{ name: string; createdAt: string; size: number }>;
  }>('/api/groups/policy-history');
  const [diff, setDiff] = useState<{ name: string; added: string[]; removed: string[] } | null>(null);
  const [busy, setBusy] = useState('');

  async function showDiff(name: string) {
    setBusy(name);
    try {
      const d = await apiFetch<{ diff: { added: string[]; removed: string[] } | null; liveError?: string }>(
        `/api/groups/policy-history?name=${encodeURIComponent(name)}`,
      );
      if (!d.diff) {
        toast('error', d.liveError || 'Live policy unavailable for diff');
        return;
      }
      setDiff({ name, ...d.diff });
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to load diff');
    } finally {
      setBusy('');
    }
  }

  async function rollback(name: string) {
    const ok = await confirm({
      title: `Roll back live policy to ${name}?`,
      body: 'The snapshot is pushed to Headscale immediately. Saved group rules do not change, so the next sync/reconciler pass will overwrite the rollback unless you also adjust rules.',
      confirmLabel: 'Roll back policy',
      typeToConfirm: 'ROLLBACK',
    });
    if (!ok) return;
    setBusy(name);
    try {
      const d = await apiFetch<{ warning?: string }>('/api/groups/policy-history', {
        method: 'POST',
        body: JSON.stringify({ name }),
      });
      toast('success', d.warning || 'Policy rolled back');
      await reload();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Rollback failed');
    } finally {
      setBusy('');
    }
  }

  if (error) return null; // non-admins / endpoint absent: history is admin-only
  return (
    <section className={panelCls + ' space-y-3'} aria-labelledby="policy-history-h">
      <h2 id="policy-history-h" className="font-mono text-base font-bold text-accent-ink">
        Policy history
      </h2>
      <p className="text-sm text-muted">
        A snapshot of the live Headscale policy is saved before every sync push. Diff a snapshot against the live
        policy, or roll back to it.
      </p>
      {loading && !data ? (
        <SkeletonRows rows={2} label="Loading policy history" />
      ) : !data || data.snapshots.length === 0 ? (
        <p className="text-sm text-muted">No snapshots yet — one is written before the next policy push.</p>
      ) : (
        <ul className="space-y-2">
          {data.snapshots.map((snap) => (
            <li key={snap.name} className="flex flex-wrap items-center gap-2 text-xs font-mono text-muted">
              <span className="text-ink">{snap.name}</span>
              <span>{snap.createdAt ? new Date(snap.createdAt).toLocaleString() : ''}</span>
              <span>{snap.size} bytes</span>
              <span className="ml-auto flex gap-2">
                <button
                  type="button"
                  disabled={Boolean(busy)}
                  onClick={() => void showDiff(snap.name)}
                  className={btnSmall + ' bg-panel-2 border-border-strong text-ink'}
                >
                  Diff vs live
                </button>
                <button
                  type="button"
                  disabled={Boolean(busy)}
                  onClick={() => void rollback(snap.name)}
                  className={btnSmall + ' bg-warn/15 border-warn/35 text-warn'}
                >
                  Roll back
                </button>
              </span>
            </li>
          ))}
        </ul>
      )}
      {diff && (
        <div className="rounded-lg bg-obsidian border border-border p-3 space-y-2">
          <h3 className="text-xs font-mono uppercase tracking-wider text-muted">
            {diff.name} → live policy (lines added/removed since snapshot)
          </h3>
          {diff.added.length === 0 && diff.removed.length === 0 ? (
            <p className="text-sm text-ok">No differences.</p>
          ) : (
            <pre className="text-xs font-mono whitespace-pre-wrap break-all max-h-64 overflow-y-auto">
              {diff.added.map((l) => `+ ${l}`).join('\n')}
              {diff.added.length > 0 && diff.removed.length > 0 ? '\n' : ''}
              {diff.removed.map((l) => `- ${l}`).join('\n')}
            </pre>
          )}
        </div>
      )}
    </section>
  );
}

/* ---------------- Effective-access matrix (§4.8) ---------------- */

function AccessMatrix({ groups, rules }: { groups: GroupRecord[]; rules: GroupRule[] }) {
  const destinations = useMemo(() => Array.from(new Set(rules.flatMap((r) => r.destinations))).sort(), [rules]);
  const users = useMemo(() => Array.from(new Set(groups.flatMap((g) => g.members))).sort(), [groups]);
  if (destinations.length === 0 || users.length === 0) return null;
  const grants = (user: string, dest: string) =>
    rules.some(
      (r) =>
        (r.destinations.includes(dest) || r.destinations.includes('*')) &&
        groups.some(
          (g) =>
            g.cn.toLowerCase() === r.groupCn.toLowerCase() &&
            g.members.some((m) => m.toLowerCase() === user.toLowerCase()),
        ),
    );
  return (
    <section className={panelCls + ' space-y-3 overflow-x-auto'} aria-labelledby="access-matrix-h">
      <h2 id="access-matrix-h" className="font-mono text-base font-bold text-accent-ink">
        Effective-access matrix
      </h2>
      <p className="text-sm text-muted">Who can reach what, from group membership × group rules.</p>
      <table className="text-left text-xs font-mono border-collapse">
        <caption className="sr-only">User by network effective access</caption>
        <thead>
          <tr>
            <th scope="col" className="px-2 py-1.5 text-muted">
              User
            </th>
            {destinations.map((d) => (
              <th key={d} scope="col" className="px-2 py-1.5 text-muted">
                {d}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {users.map((user) => (
            <tr key={user} className="border-t border-border/60">
              <th scope="row" className="px-2 py-1.5 text-ink font-medium">
                {user}
              </th>
              {destinations.map((d) => (
                <td key={d} className="px-2 py-1.5">
                  {grants(user, d) ? (
                    <span className="text-ok">
                      ✓<span className="sr-only">granted {d}</span>
                    </span>
                  ) : (
                    <span className="text-faint">
                      —<span className="sr-only">no access {d}</span>
                    </span>
                  )}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

export default function GroupsPage() {
  const { data, loading, error, reload } = useApi<GroupsResponse>('/api/groups');
  const toast = useToast();
  const [search, setSearch] = useState('');
  const [newCn, setNewCn] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [cnError, setCnError] = useState('');
  const [creating, setCreating] = useState(false);

  const groups = useMemo(() => data?.groups ?? [], [data]);
  const rules = useMemo(() => data?.rules ?? [], [data]);
  const canCreate = Boolean(data?.canCreateGroup);
  const canManage = Boolean(data?.canManageGroups);

  const ruleFor = (cn: string) => rules.find((r) => r.groupCn.toLowerCase() === cn.toLowerCase());

  const visible = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return groups;
    return groups.filter((group) => {
      const rule = rules.find((r) => r.groupCn.toLowerCase() === group.cn.toLowerCase());
      const haystack = [group.cn, group.description ?? '', ...group.members, ...(rule?.destinations ?? [])]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [groups, rules, search]);

  async function createGroup(e: React.FormEvent) {
    e.preventDefault();
    const cn = newCn.trim();
    if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(cn)) {
      setCnError(
        'Group name must start with a letter or digit and use only letters, digits, dots, underscores, or hyphens.',
      );
      return;
    }
    if (groups.some((g) => g.cn.toLowerCase() === cn.toLowerCase())) {
      setCnError(`A group named ${cn} already exists.`);
      return;
    }
    setCnError('');
    setCreating(true);
    try {
      const created = await apiFetch<MutationResponse>('/api/groups', {
        method: 'POST',
        body: JSON.stringify({ cn, description: newDesc.trim() || undefined }),
      });
      toast('success', `Created group ${cn}.`);
      toastWarnings(toast, created);
      setNewCn('');
      setNewDesc('');
      await reload();
    } catch (err) {
      toast('error', err instanceof Error ? err.message : 'Failed to create group');
    } finally {
      setCreating(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title="GROUPS & FIREWALL ACLS">
        Manage Axonwall OpenLDAP groups and map each group to private subnets behind your firewalls. Changes push
        directly to Headscale ACL policy.
      </PageHeader>

      <ErrorBanner message={error} onRetry={() => void reload()} />

      <AclSimulator />

      <PolicyHistory />

      <AccessMatrix groups={groups} rules={rules} />

      {canCreate && (
        <form onSubmit={(e) => void createGroup(e)} className={`${panelCls} border-accent/25`}>
          <h2 className="font-mono text-base font-bold text-accent-ink mb-3">Create group</h2>
          <div className="flex flex-wrap items-end gap-3">
            <div className="flex-1 min-w-[180px]">
              <Field id="new-group-cn" label="New LDAP group (cn)" hint="e.g. ops-oltorf" error={cnError || undefined}>
                <input
                  id="new-group-cn"
                  type="text"
                  required
                  value={newCn}
                  disabled={creating}
                  onChange={(e) => {
                    setNewCn(e.target.value);
                    if (cnError) setCnError('');
                  }}
                  placeholder="ops-oltorf"
                  aria-invalid={Boolean(cnError)}
                  className={inputCls}
                />
              </Field>
            </div>
            <div className="flex-1 min-w-[220px]">
              <Field id="new-group-description" label="Description (optional)">
                <input
                  id="new-group-description"
                  type="text"
                  value={newDesc}
                  disabled={creating}
                  onChange={(e) => setNewDesc(e.target.value)}
                  placeholder="Oltorf data center operators"
                  className={inputCls}
                />
              </Field>
            </div>
            <button type="submit" disabled={creating || !newCn.trim()} className={btnPrimary}>
              <Plus className="h-4 w-4" aria-hidden />
              {creating ? 'Creating…' : 'Create group'}
            </button>
          </div>
        </form>
      )}

      <div className="max-w-md">
        <label htmlFor="groups-search" className={labelCls}>
          Search groups
        </label>
        <div className="relative">
          <Search
            className="h-4 w-4 text-faint absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden
          />
          <input
            id="groups-search"
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Group, description, member, destination…"
            className={`${inputCls} pl-9`}
          />
        </div>
      </div>

      {loading && !data ? (
        <div className={panelCls}>
          <SkeletonRows rows={5} label="Loading groups" />
        </div>
      ) : data && groups.length === 0 ? (
        <EmptyState>
          No LDAP groups found.
          {canCreate
            ? ' Create the first group above, then add members and destinations.'
            : ' Ask an admin to create a group and add you to it.'}
        </EmptyState>
      ) : data ? (
        <>
          <p aria-live="polite" className="text-sm text-muted">
            Showing {visible.length} of {groups.length} group{groups.length === 1 ? '' : 's'}
            {search.trim() ? ` matching “${search.trim()}”` : ''}.
          </p>
          {visible.length === 0 ? (
            <EmptyState>
              <p>No groups match “{search.trim()}”.</p>
              <button type="button" onClick={() => setSearch('')} className={`${btnGhost} mt-3`}>
                Clear search
              </button>
            </EmptyState>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-start">
              {visible.map((group) => (
                <GroupCard
                  key={group.cn}
                  group={group}
                  rule={ruleFor(group.cn)}
                  canManage={canManage}
                  onChanged={reload}
                />
              ))}
            </div>
          )}
        </>
      ) : null}
    </div>
  );
}
