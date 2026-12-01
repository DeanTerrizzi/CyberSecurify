import { useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, ArrowRight, CircleCheck, CircleMinus, CircleX, Clock, Play, RotateCcw, Siren } from 'lucide-react';
import { Markdown } from '@/components/Markdown';
import { Mascot } from '@/components/Mascot';
import { Badge, Button, Card, PageHeader } from '@/components/ui';
import { clampScore, END, SCENARIOS, type Scenario, type TabletopChoice } from '@/lib/drills/tabletop';
import { celebrate, playSound } from '@/lib/fx';
import { cn } from '@/lib/util';
import { useProgress } from '@/store/progress';

interface Taken {
  stepId: string;
  choice: TabletopChoice;
}

export function Tabletop() {
  const record = useProgress((s) => s.recordTabletop);
  const stats = useProgress((s) => s.drills.tabletop);
  const [scenario, setScenario] = useState<Scenario | null>(null);
  const [stepId, setStepId] = useState<string>('');
  const [taken, setTaken] = useState<Taken[]>([]);
  const [pending, setPending] = useState<TabletopChoice | null>(null);
  const [done, setDone] = useState(false);

  const points = taken.reduce((n, t) => n + t.choice.points, 0);
  const step = scenario && stepId !== END ? scenario.steps[stepId] : null;

  const begin = (s: Scenario) => {
    setScenario(s);
    setStepId(s.start);
    setTaken([]);
    setPending(null);
    setDone(false);
  };

  const choose = (c: TabletopChoice) => {
    if (pending) return;
    playSound(c.points >= 15 ? 'correct' : c.points > 0 ? 'tick' : 'wrong');
    setPending(c);
    setTaken((t) => [...t, { stepId, choice: c }]);
  };

  const proceed = () => {
    if (!pending || !scenario) return;
    if (pending.next === END) {
      const score = clampScore(taken.reduce((n, t) => n + t.choice.points, 0));
      setDone(true);
      record(score);
      playSound('complete');
      if (score >= 90) celebrate('big');
    } else setStepId(pending.next);
    setPending(null);
  };

  const finalScore = clampScore(points);

  return (
    <div className="mx-auto max-w-4xl">
      <Link to="/interview" className="mb-5 inline-flex items-center gap-1.5 text-sm font-semibold text-muted hover:text-ink">
        <ArrowLeft className="h-4 w-4" /> Interview prep
      </Link>
      <PageHeader
        title="Incident Tabletop"
        subtitle="Companies rehearse incidents with tabletop exercises: a scenario unfolds and the team makes the calls. Here you are the incident lead. Every decision has a consequence."
        icon={<Siren className="h-7 w-7" />}
      />

      {!scenario && (
        <div className="grid gap-4 md:grid-cols-2">
          {SCENARIOS.map((s) => (
            <Card key={s.id} hover className="flex flex-col gap-3 p-6">
              <div className="font-display text-xl font-bold text-ink">{s.title}</div>
              <div className="flex-1 text-sm text-ink-soft">
                <Markdown small>{s.blurb}</Markdown>
              </div>
              <div className="flex items-center justify-between gap-2">
                <Badge>{Object.keys(s.steps).length} decision points</Badge>
                <Button variant="primary" onClick={() => begin(s)}>
                  <Play className="h-4 w-4" /> Start
                </Button>
              </div>
            </Card>
          ))}
          <Card className="flex items-center gap-4 p-5 md:col-span-2">
            <Mascot size={72} mood="think" />
            <div className="text-sm text-ink-soft">
              Best score so far: <b className="text-ink">{stats.best}/100</b> · exercises run: {stats.runs}. There is rarely one perfect answer in a real incident; the points reward the calls experienced responders would make.
            </div>
          </Card>
        </div>
      )}

      {scenario && !done && step && (
        <Card className="p-5 sm:p-7">
          <div className="mb-4 flex flex-wrap items-center gap-3">
            <Badge tone="brand">{scenario.title}</Badge>
            <span className="inline-flex items-center gap-1 text-sm font-semibold text-muted">
              <Clock className="h-4 w-4" /> {step.time}
            </span>
            <span className="ml-auto text-sm font-semibold text-muted tabular">Score {clampScore(points)}</span>
          </div>
          <div className="text-lg text-ink">
            <Markdown>{step.situation}</Markdown>
          </div>
          <div className="mt-5 space-y-2">
            {step.choices.map((c) => {
              const chosen = pending === c;
              return (
                <button
                  key={c.text}
                  type="button"
                  disabled={Boolean(pending)}
                  onClick={() => choose(c)}
                  className={cn(
                    'w-full rounded-2xl border-2 px-4 py-3 text-left text-sm font-semibold transition-colors',
                    !pending && 'border-line bg-surface text-ink hover:border-brand hover:bg-surface-2',
                    pending && chosen && c.points >= 15 && 'border-emerald-400 bg-emerald-500/10 text-good-ink',
                    pending && chosen && c.points > 0 && c.points < 15 && 'border-amber-400 bg-amber-500/10 text-ink',
                    pending && chosen && c.points <= 0 && 'border-rose-400 bg-rose-500/10 text-bad-ink',
                    pending && !chosen && 'border-line text-muted opacity-60',
                  )}
                >
                  <Markdown small>{c.text}</Markdown>
                </button>
              );
            })}
          </div>
          {pending && (
            <div className="animate-rise mt-4 rounded-2xl border border-line bg-surface-2/40 px-4 py-3 text-sm">
              <div className={cn('mb-1 flex items-center gap-2 font-bold', pending.points >= 15 ? 'text-good-ink' : pending.points > 0 ? 'text-ink' : 'text-bad-ink')}>
                {pending.points >= 15 ? <CircleCheck className="h-4 w-4" /> : pending.points > 0 ? <CircleMinus className="h-4 w-4" /> : <CircleX className="h-4 w-4" />}
                {pending.points > 0 ? `+${pending.points}` : pending.points} points
              </div>
              <Markdown small>{pending.outcome}</Markdown>
              <div className="mt-3">
                <Button variant="primary" onClick={proceed}>
                  {pending.next === END ? 'See the debrief' : 'Continue'} <ArrowRight className="h-4 w-4" />
                </Button>
              </div>
            </div>
          )}
        </Card>
      )}

      {scenario && done && (
        <div className="space-y-5">
          <Card className="flex flex-wrap items-center gap-6 p-8">
            <Mascot size={110} mood={finalScore >= 90 ? 'cheer' : 'happy'} />
            <div className="min-w-0 flex-1">
              <div className="text-sm text-muted">{scenario.title}: your score</div>
              <div className="font-display text-5xl font-bold text-gradient">
                {finalScore}
                <span className="text-2xl text-muted">/100</span>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button variant="primary" onClick={() => begin(scenario)}>
                <RotateCcw className="h-4 w-4" /> Replay
              </Button>
              <Button variant="secondary" onClick={() => setScenario(null)}>
                Other scenarios
              </Button>
            </div>
          </Card>
          <Card className="p-6">
            <div className="mb-3 font-display text-lg font-bold text-ink">Debrief</div>
            <ul className="list-disc space-y-1.5 pl-5 text-sm text-ink-soft">
              {scenario.lessons.map((l) => (
                <li key={l}>{l}</li>
              ))}
            </ul>
          </Card>
          <Card className="p-6">
            <div className="mb-3 font-display text-lg font-bold text-ink">Your decisions</div>
            <ol className="space-y-2 text-sm">
              {taken.map((t, i) => (
                <li key={i} className="rounded-xl border border-line px-3 py-2">
                  <div className="text-xs font-semibold text-faint">{scenario.steps[t.stepId]?.time}</div>
                  <div className="font-semibold text-ink">
                    <Markdown small>{t.choice.text}</Markdown>
                  </div>
                  <div className={cn('text-xs font-bold', t.choice.points >= 15 ? 'text-good-ink' : t.choice.points > 0 ? 'text-muted' : 'text-bad-ink')}>
                    {t.choice.points > 0 ? `+${t.choice.points}` : t.choice.points}
                  </div>
                </li>
              ))}
            </ol>
          </Card>
        </div>
      )}
    </div>
  );
}
