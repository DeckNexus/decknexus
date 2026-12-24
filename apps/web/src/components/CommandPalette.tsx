'use client';

/** Global search / command palette (Plan II §4.11): Ctrl/Cmd+K,
 *  devices/users/groups/networks, arrow-key + Enter navigation,
 *  focus trap + restore + Escape via useDialogTrap. */
import { Search } from 'lucide-react';
import { useRouter } from 'next/navigation';
import { useCallback, useEffect, useRef, useState } from 'react';
import { apiFetch, Badge, inputCls, useDialogTrap } from './ui';

interface Result {
  type: string;
  title: string;
  detail: string;
  href: string;
}

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const router = useRouter();
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<Result[]>([]);
  const [active, setActive] = useState(0);
  const [loading, setLoading] = useState(false);
  const trapRef = useDialogTrap(open, onClose);
  const seq = useRef(0);

  useEffect(() => {
    if (open) {
      setQuery('');
      setResults([]);
      setActive(0);
    }
  }, [open]);

  const search = useCallback(async (q: string) => {
    const mine = ++seq.current;
    if (q.trim().length < 2) {
      setResults([]);
      return;
    }
    setLoading(true);
    try {
      const data = await apiFetch<{ results: Result[] }>(`/api/search?q=${encodeURIComponent(q.trim())}`);
      if (seq.current !== mine) return;
      setResults(data.results);
      setActive(0);
    } catch {
      if (seq.current === mine) setResults([]);
    } finally {
      if (seq.current === mine) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const t = setTimeout(() => void search(query), 200);
    return () => clearTimeout(t);
  }, [query, search]);

  if (!open) return null;
  const go = (r: Result) => {
    onClose();
    router.push(r.href);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 p-4 pt-[10dvh]" role="presentation">
      <div
        ref={trapRef}
        role="dialog"
        aria-modal="true"
        aria-label="Global search"
        className="w-full max-w-xl rounded-2xl bg-panel border border-border p-4 space-y-3"
      >
        <div className="relative">
          <Search
            className="h-4 w-4 text-faint absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden
          />
          <input
            // biome-ignore lint/a11y/noAutofocus: palette must take focus when opened
            autoFocus
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') {
                e.preventDefault();
                setActive((a) => Math.min(a + 1, results.length - 1));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setActive((a) => Math.max(a - 1, 0));
              } else if (e.key === 'Enter' && results[active]) {
                e.preventDefault();
                go(results[active]);
              }
            }}
            placeholder="Search devices, users, groups, networks…"
            aria-label="Search devices, users, groups, networks"
            className={inputCls + ' pl-9'}
          />
        </div>
        {loading && <p className="text-sm text-muted">Searching…</p>}
        {!loading && query.trim().length >= 2 && results.length === 0 && (
          <p className="text-sm text-muted">No matches for “{query.trim()}”.</p>
        )}
        <ul className="max-h-[50dvh] overflow-y-auto space-y-1" aria-label="Search results">
          {results.map((r, i) => (
            <li key={`${r.type}:${r.title}:${r.detail}`}>
              <button
                type="button"
                onClick={() => go(r)}
                onMouseEnter={() => setActive(i)}
                className={`w-full text-left flex items-center gap-3 px-3 py-2.5 min-h-11 rounded-lg cursor-pointer ${
                  i === active ? 'bg-accent/10 border border-accent/40' : 'border border-transparent'
                }`}
              >
                <Badge tone="info">{r.type}</Badge>
                <span className="min-w-0">
                  <span className="block font-mono text-sm text-ink truncate">{r.title}</span>
                  <span className="block text-xs text-faint truncate">{r.detail}</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
        <p className="text-xs font-mono text-faint">↑↓ navigate • Enter open • Esc close</p>
      </div>
    </div>
  );
}
