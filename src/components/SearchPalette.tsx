import { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useNavigate } from 'react-router-dom';
import { BookOpen, CornerDownLeft, FlaskConical, Gamepad2, Search, Target } from 'lucide-react';
import { lessons, moduleById, problems } from '@/content';
import { LABS } from '@/widgets/registry';
import { cn } from '@/lib/util';
import { useUI } from '@/store/ui';

interface Item {
  kind: 'Lesson' | 'Problem' | 'Lab' | 'Page';
  title: string;
  sub: string;
  to: string;
  haystack: string;
}

const PAGES: Item[] = [
  { kind: 'Page', title: 'CTF Arena', sub: 'Capture-the-flag challenges', to: '/ctf', haystack: 'ctf capture the flag challenges hacking crypto web forensics reversing linux osint daily' },
  { kind: 'Page', title: 'Job Market Radar', sub: 'Where security jobs are going', to: '/jobs', haystack: 'jobs market careers hiring trends ai security soc pentest grc postings radar' },
  { kind: 'Page', title: 'Alert Triage Desk', sub: 'Work a SOC shift beside an AI assistant', to: '/interview/triage', haystack: 'alert triage soc siem analyst ai assistant escalate false positive shift' },
  { kind: 'Page', title: 'Spot the Vuln', sub: 'Timed secure code review', to: '/interview/spot-the-vuln', haystack: 'spot the vuln code review appsec sql injection xss vulnerability' },
  { kind: 'Page', title: 'Incident Tabletop', sub: 'Make the calls in a live incident', to: '/interview/tabletop', haystack: 'incident tabletop ransomware bec response scenario exercise' },
  { kind: 'Page', title: 'Port & Protocol Sprint', sub: 'Ports, event IDs and protocol facts', to: '/interview/ports', haystack: 'ports protocols event ids logon types sprint network windows' },
  { kind: 'Page', title: 'Keyspace Napkin Math', sub: 'Cracking times, entropy and log volumes', to: '/interview/keyspace', haystack: 'keyspace napkin math estimation brute force entropy password cracking log volume' },
  { kind: 'Page', title: 'Mock Interview', sub: 'Timed questions in the style of your role', to: '/interview/mock', haystack: 'mock interview timed practice soc appsec pentest grc security engineer' },
  { kind: 'Page', title: 'Flashcards', sub: 'Spaced-repetition review', to: '/flashcards', haystack: 'flashcards review memory ports event ids' },
  { kind: 'Page', title: 'Settings', sub: 'Theme, sound, data', to: '/settings', haystack: 'settings theme dark light sound export import compiler' },
  { kind: 'Page', title: 'Profile & Badges', sub: 'Stats and achievements', to: '/profile', haystack: 'profile achievements badges stats level' },
];

function score(item: Item, terms: string[]): number {
  let s = 0;
  const title = item.title.toLowerCase();
  for (const t of terms) {
    if (title.startsWith(t)) s += 6;
    else if (title.includes(t)) s += 4;
    else if (item.haystack.includes(t)) s += 1;
    else return 0;
  }
  return s;
}

export function SearchPalette() {
  const open = useUI((s) => s.searchOpen);
  const setOpen = useUI((s) => s.setSearchOpen);
  const navigate = useNavigate();
  const [q, setQ] = useState('');
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const index = useMemo<Item[]>(
    () => [
      ...lessons.map((l) => ({ kind: 'Lesson' as const, title: l.title, sub: moduleById[l.moduleId]?.title ?? '', to: `/lesson/${l.id}`, haystack: `${l.title} ${l.summary} ${l.tags.join(' ')}`.toLowerCase() })),
      ...LABS.map((l) => ({ kind: 'Lab' as const, title: l.title, sub: l.category, to: `/labs/${l.id}`, haystack: `${l.title} ${l.description} ${l.category}`.toLowerCase() })),
      ...problems.map((p) => ({ kind: 'Problem' as const, title: p.title, sub: p.tags.slice(0, 3).join(' · '), to: `/practice/${p.id}`, haystack: `${p.title} ${p.tags.join(' ')} ${p.topic}`.toLowerCase() })),
      ...PAGES,
    ],
    [],
  );

  const results = useMemo(() => {
    const terms = q.toLowerCase().split(/\s+/).filter(Boolean);
    if (!terms.length) return index.filter((i) => i.kind === 'Lesson').slice(0, 8);
    return index
      .map((i) => ({ i, s: score(i, terms) }))
      .filter((x) => x.s > 0)
      .sort((a, b) => b.s - a.s)
      .slice(0, 12)
      .map((x) => x.i);
  }, [q, index]);

  useEffect(() => {
    if (open) {
      setQ('');
      setActive(0);
      setTimeout(() => inputRef.current?.focus(), 10);
    }
  }, [open]);
  useEffect(() => setActive(0), [q]);

  if (!open) return null;
  const go = (item: Item | undefined) => {
    if (!item) return;
    setOpen(false);
    navigate(item.to);
  };
  const icon = { Lesson: BookOpen, Problem: Target, Lab: FlaskConical, Page: Gamepad2 };

  return createPortal(
    <div className="fixed inset-0 z-[70] flex items-start justify-center p-6 pt-[12vh]" onKeyDown={(e) => e.key === 'Escape' && setOpen(false)}>
      <div className="absolute inset-0 bg-black/50 backdrop-blur-sm" onClick={() => setOpen(false)} />
      <div className="animate-pop card relative w-full max-w-xl overflow-hidden p-0">
        <div className="flex items-center gap-3 border-b border-line px-4">
          <Search className="h-5 w-5 text-faint" />
          <input
            ref={inputRef}
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') {
                e.preventDefault();
                setActive((a) => Math.min(results.length - 1, a + 1));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setActive((a) => Math.max(0, a - 1));
              } else if (e.key === 'Enter') go(results[active]);
            }}
            placeholder="Search lessons, labs, problems…"
            className="h-14 flex-1 bg-transparent text-base text-ink outline-none placeholder:text-faint"
          />
        </div>
        <div className="max-h-[50vh] overflow-y-auto p-2">
          {results.length === 0 && <div className="px-3 py-8 text-center text-sm text-muted">Nothing found for “{q}”.</div>}
          {results.map((r, i) => {
            const Cmp = icon[r.kind];
            return (
              <button
                key={r.kind + r.to}
                type="button"
                onMouseEnter={() => setActive(i)}
                onClick={() => go(r)}
                className={cn('flex w-full items-center gap-3 rounded-xl px-3 py-2.5 text-left', i === active ? 'bg-surface-2' : '')}
              >
                <Cmp className="h-4.5 w-4.5 shrink-0 text-brand-ink" />
                <div className="min-w-0 flex-1">
                  <div className="truncate text-sm font-semibold text-ink">{r.title}</div>
                  <div className="truncate text-xs text-muted">{r.sub}</div>
                </div>
                <span className="text-[11px] font-semibold text-faint">{r.kind}</span>
                {i === active && <CornerDownLeft className="h-4 w-4 text-faint" />}
              </button>
            );
          })}
        </div>
      </div>
    </div>,
    document.body,
  );
}
