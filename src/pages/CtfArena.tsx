import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { CalendarCheck, CircleCheck, Flag, Trophy } from 'lucide-react';
import { Mascot, SpeechBubble } from '@/components/Mascot';
import { Badge, Card, DifficultyBadge, NewBadge, PageHeader, ProgressBar, Segmented } from '@/components/ui';
import { ctfChallenges } from '@/content';
import { CTF_CATEGORIES } from '@/content/curriculum';
import { Icon } from '@/content/icons';
import { newestAdded } from '@/content/releases';
import type { Problem } from '@/content/types';
import { dayKey, hash } from '@/lib/util';
import { cn } from '@/lib/util';
import { useProgress } from '@/store/progress';

/** Today's featured challenge: the same for everyone on a given day, preferring unsolved ones. */
export function dailyChallenge(solved: (id: string) => boolean, day = dayKey()): Problem | undefined {
  if (!ctfChallenges.length) return undefined;
  const pool = ctfChallenges.filter((c) => !solved(c.id));
  const list = pool.length ? pool : ctfChallenges;
  return list[hash(`ctf:${day}`) % list.length];
}

export function CtfArena() {
  const records = useProgress((s) => s.problems);
  const [category, setCategory] = useState<string>('all');
  const solved = (id: string) => records[id]?.status === 'solved';
  const newest = newestAdded(ctfChallenges);
  const earned = ctfChallenges.filter((c) => solved(c.id)).reduce((n, c) => n + (c.points ?? 0), 0);
  const total = ctfChallenges.reduce((n, c) => n + (c.points ?? 0), 0);
  const daily = useMemo(() => dailyChallenge((id) => records[id]?.status === 'solved'), [records]);
  const list = ctfChallenges.filter((c) => category === 'all' || c.topic === category).sort((a, b) => (a.points ?? 0) - (b.points ?? 0));

  return (
    <div>
      <PageHeader
        title="CTF Arena"
        subtitle="Capture-the-flag puzzles: crack the cipher, dig through the logs, read the code, escalate in the shell, and submit the flag. Every target lives inside the app, so hack away."
        icon={<Flag className="h-7 w-7" />}
      />

      <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_360px]">
        <Card className="p-6">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
              <div className="text-sm text-muted">Your score</div>
              <div className="font-display text-4xl font-bold text-gradient">
                {earned.toLocaleString('en-US')}
                <span className="text-xl text-muted"> / {total.toLocaleString('en-US')} pts</span>
              </div>
            </div>
            <div className="text-sm text-muted">
              <Trophy className="mr-1 inline h-4 w-4 text-amber-500" />
              {ctfChallenges.filter((c) => solved(c.id)).length} of {ctfChallenges.length} flags captured
            </div>
          </div>
          <ProgressBar value={total ? earned / total : 0} className="mt-4" />
        </Card>
        {daily && (
          <Link to={`/ctf/${daily.id}`} className="card group flex items-center gap-4 p-5 transition-all hover:-translate-y-0.5 hover:border-line-strong">
            <div className="grid h-12 w-12 shrink-0 place-items-center rounded-2xl bg-brand-gradient text-white">
              <CalendarCheck className="h-6 w-6" />
            </div>
            <div className="min-w-0">
              <div className="text-xs font-bold tracking-widest text-brand-ink uppercase">Daily flag</div>
              <div className="truncate font-display font-bold text-ink">{daily.title}</div>
              <div className="text-xs text-muted">
                {CTF_CATEGORIES.find((c) => c.id === daily.topic)?.title} · {daily.points} pts {solved(daily.id) && '· captured ✓'}
              </div>
            </div>
          </Link>
        )}
      </div>

      <div className="mt-6 overflow-x-auto pb-1">
        <Segmented
          value={category}
          onChange={setCategory}
          options={[{ value: 'all', label: 'All' }, ...CTF_CATEGORIES.map((c) => ({ value: c.id, label: c.title }))]}
        />
      </div>

      <div className="mt-4 grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {list.map((c) => {
          const cat = CTF_CATEGORIES.find((x) => x.id === c.topic);
          const done = solved(c.id);
          return (
            <Link
              key={c.id}
              to={`/ctf/${c.id}`}
              className={cn('card group flex flex-col gap-2 p-4 transition-all hover:-translate-y-0.5 hover:border-line-strong', done && 'border-emerald-400/40')}
            >
              <div className="flex items-center gap-2">
                <div className={cn('grid h-9 w-9 shrink-0 place-items-center rounded-xl', done ? 'bg-emerald-500/15 text-good' : 'bg-surface-2 text-brand-ink')}>
                  {done ? <CircleCheck className="h-5 w-5" /> : <Icon name={cat?.icon ?? 'Flag'} className="h-5 w-5" />}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="truncate font-semibold text-ink">{c.title}</div>
                  <div className="text-xs text-muted">{cat?.title}</div>
                </div>
                <Badge tone={done ? 'good' : 'brand'}>{c.points} pts</Badge>
              </div>
              <div className="flex items-center gap-2">
                <DifficultyBadge level={c.difficulty} />
                {newest && c.added === newest && <NewBadge />}
              </div>
            </Link>
          );
        })}
      </div>

      <div className="mt-8 flex items-start gap-3">
        <Mascot size={64} mood="happy" />
        <SpeechBubble>
          Out in the real world, only ever test systems you own or have written permission to test. The legal practice sites (picoCTF, OverTheWire, PortSwigger’s Web Security
          Academy, Hack The Box, TryHackMe) are great next steps when you want more.
        </SpeechBubble>
      </div>
    </div>
  );
}
