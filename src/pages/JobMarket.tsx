import { Link } from 'react-router-dom';
import { ArrowRight, Bot, ExternalLink, Minus, Shuffle, Sparkles, TrendingDown, TrendingUp, TriangleAlert } from 'lucide-react';
import { Mascot, SpeechBubble } from '@/components/Mascot';
import { Badge, Card, PageHeader, SectionTitle } from '@/components/ui';
import { ROLE_FOCUS } from '@/content/curriculum';
import { MARKET, sourceById, type RoleOutlook, type Trend } from '@/content/market';
import { openExternal } from '@/lib/platform';
import { cn } from '@/lib/util';
import { useProgress } from '@/store/progress';

const TREND: Record<Trend, { label: string; icon: typeof TrendingUp; cls: string }> = {
  growing: { label: 'Growing', icon: TrendingUp, cls: 'bg-emerald-500/15 text-good-ink' },
  steady: { label: 'Steady', icon: Minus, cls: 'bg-sky-500/15 text-sky-700 dark:text-sky-300' },
  mixed: { label: 'Mixed', icon: Shuffle, cls: 'bg-amber-500/15 text-amber-700 dark:text-amber-300' },
  shrinking: { label: 'Fewer postings', icon: TrendingDown, cls: 'bg-rose-500/15 text-bad-ink' },
};

const AI_IMPACT: Record<RoleOutlook['aiImpact'], string> = { high: 'AI is changing this work a lot', medium: 'AI is changing parts of this work', low: 'AI changes little here so far' };

function formatDate(iso: string) {
  const [y, m, d] = iso.split('-').map(Number);
  return new Date(y, (m ?? 1) - 1, d ?? 1).toLocaleDateString('en-US', { year: 'numeric', month: 'long', ...(d ? { day: 'numeric' } : {}) });
}

function SourceTag({ id }: { id?: string }) {
  const src = id ? sourceById[id] : undefined;
  if (!src) return null;
  return (
    <button type="button" onClick={() => openExternal(src.url)} className="ml-1 inline-flex items-center gap-0.5 rounded-md bg-surface-2 px-1.5 text-[11px] font-semibold text-muted hover:text-ink" title={src.label}>
      {src.publisher} <ExternalLink className="h-3 w-3" />
    </button>
  );
}

function RoleCard({ o, mine }: { o: RoleOutlook; mine?: boolean }) {
  const t = TREND[o.trend];
  const TrendIcon = t.icon;
  return (
    <Card className={cn('flex flex-col gap-3 p-5', mine && 'ring-2 ring-brand/50')}>
      <div className="flex flex-wrap items-center gap-2">
        <div className="font-display text-lg font-bold text-ink">{ROLE_FOCUS[o.role].label}</div>
        {mine && <Badge tone="brand">Your target</Badge>}
        <span className={cn('ml-auto inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-bold', t.cls)}>
          <TrendIcon className="h-3.5 w-3.5" /> {t.label}
        </span>
      </div>
      <p className="font-semibold text-ink-soft">{o.headline}</p>
      <ul className="list-disc space-y-1 pl-5 text-sm text-ink-soft">
        {o.evidence.map((e) => (
          <li key={e.text}>
            {e.text}
            <SourceTag id={e.source} />
          </li>
        ))}
      </ul>
      <div className="flex items-start gap-2 rounded-xl border border-indigo-400/30 bg-indigo-500/[0.06] px-3 py-2 text-sm">
        <Bot className="mt-0.5 h-4 w-4 shrink-0 text-indigo-500" />
        <div>
          <span className="font-semibold text-ink">{AI_IMPACT[o.aiImpact]}.</span> <span className="text-ink-soft">{o.aiNote}</span>
        </div>
      </div>
      <div>
        <div className="mb-1 text-xs font-bold tracking-wide text-muted uppercase">Skills rising</div>
        <div className="flex flex-wrap gap-1.5">
          {o.skillsRising.map((s) => (
            <span key={s} className="rounded-full border border-line px-2.5 py-0.5 text-xs font-semibold text-ink-soft">
              {s}
            </span>
          ))}
        </div>
      </div>
      <p className="text-sm text-ink">
        <b>What to do:</b> {o.advice}
      </p>
    </Card>
  );
}

export function JobMarket() {
  const role = useProgress((s) => s.profile.role);
  const mine = MARKET.roles.find((r) => r.role === role);
  const others = MARKET.roles.filter((r) => r !== mine);

  return (
    <div>
      <PageHeader
        eyebrow="Root Access"
        title="Job Market Radar"
        subtitle={`Where security jobs are heading, role by role, with the evidence. Snapshot as of ${formatDate(MARKET.asOf)}, refreshed with every CyberSecurify release.`}
        icon={<TrendingUp className="h-7 w-7" />}
      />

      <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_340px]">
        <Card className="p-6">
          <SectionTitle>The big picture</SectionTitle>
          <ul className="space-y-2 text-ink-soft">
            {MARKET.summary.map((s) => (
              <li key={s} className="flex items-start gap-2">
                <Sparkles className="mt-1 h-4 w-4 shrink-0 text-brand-ink" />
                <span>{s}</span>
              </li>
            ))}
          </ul>
          <Link to="/lesson/where-jobs-are-going" className="mt-4 inline-flex items-center gap-1 text-sm font-semibold text-brand-ink hover:underline">
            Read the lesson: where the jobs are going <ArrowRight className="h-4 w-4" />
          </Link>
        </Card>
        <div className="flex items-start gap-3 self-start">
          <Mascot size={64} mood="think" />
          <SpeechBubble>Fewer postings means more competition, not no jobs. The people who get hired show proof: projects, write-ups and skills that match where the work is going.</SpeechBubble>
        </div>
      </div>

      <div className="mt-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
        {MARKET.stats.map((s) => (
          <Card key={s.label} className="p-4">
            {/* Declines read as warnings, not as brand-coloured good news. */}
              <div className={cn('font-display text-3xl font-bold', /^[−-]/.test(s.value) ? 'text-bad-ink' : 'text-gradient')}>{s.value}</div>
            <div className="mt-1 text-sm text-ink-soft">{s.label}</div>
            <div className="mt-2">
              <SourceTag id={s.source} />
            </div>
          </Card>
        ))}
      </div>

      <div className="mt-8 space-y-4">
        {mine && <RoleCard o={mine} mine />}
        <div className="grid gap-4 md:grid-cols-2">
          {others.map((o) => (
            <RoleCard key={o.role} o={o} />
          ))}
        </div>
      </div>

      <div className="mt-8 grid gap-6 lg:grid-cols-2">
        <Card className="p-6">
          <SectionTitle>How to read this</SectionTitle>
          <ul className="space-y-2 text-sm text-ink-soft">
            {MARKET.caveats.map((c) => (
              <li key={c} className="flex items-start gap-2">
                <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-500" />
                <span>{c}</span>
              </li>
            ))}
          </ul>
        </Card>
        <Card className="p-6">
          <SectionTitle>Sources</SectionTitle>
          <ul className="space-y-3 text-sm">
            {MARKET.sources.map((s) => (
              <li key={s.id}>
                <button type="button" onClick={() => openExternal(s.url)} className="text-left font-semibold text-ink hover:text-brand-ink">
                  {s.label} <ExternalLink className="inline h-3.5 w-3.5" />
                </button>
                <div className="text-xs text-muted">
                  {s.publisher} · {formatDate(s.date)}
                </div>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </div>
  );
}
