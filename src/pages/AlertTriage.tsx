import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, ArrowRight, Bot, CircleCheck, CircleX, Info, Play, Radar, RotateCcw, ShieldAlert } from 'lucide-react';
import { Mascot } from '@/components/Mascot';
import { Badge, Button, Card, PageHeader, ProgressBar, Stat } from '@/components/ui';
import { CALLS, drawShift, scoreShift, SHIFT_SIZE, type TriageCall } from '@/lib/drills/triage';
import { celebrate, playSound } from '@/lib/fx';
import { Random } from '@/lib/random';
import { cn } from '@/lib/util';
import { useProgress } from '@/store/progress';

const SEVERITY_TONE: Record<string, string> = {
  Low: 'bg-slate-500/15 text-muted',
  Medium: 'bg-amber-500/15 text-amber-700 dark:text-amber-300',
  High: 'bg-orange-500/15 text-orange-700 dark:text-orange-300',
  Critical: 'bg-rose-500/15 text-rose-700 dark:text-rose-300',
};

const callLabel = (c: TriageCall) => CALLS.find((x) => x.id === c)!.label;

export function AlertTriage() {
  const record = useProgress((s) => s.recordTriage);
  const stats = useProgress((s) => s.triage);
  const [phase, setPhase] = useState<'ready' | 'play' | 'done'>('ready');
  const [seed, setSeed] = useState(1);
  const [index, setIndex] = useState(0);
  const [picks, setPicks] = useState<TriageCall[]>([]);
  const cases = useMemo(() => drawShift(new Random(seed)), [seed]);
  const c = cases[index];
  const picked = picks[index];
  const score = scoreShift(cases.slice(0, picks.length), picks);

  const start = () => {
    setSeed(Math.floor(Math.random() * 1e9));
    setIndex(0);
    setPicks([]);
    setPhase('play');
  };

  const choose = (call: TriageCall) => {
    if (picked) return;
    playSound(call === c.answer ? 'tick' : 'wrong');
    setPicks((p) => [...p, call]);
  };

  const next = () => {
    if (index + 1 < cases.length) {
      setIndex(index + 1);
      return;
    }
    setPhase('done');
    const final = scoreShift(cases, picks);
    record(final.correct, final.total);
    playSound('complete');
    if (final.correct === final.total) celebrate('big');
  };

  const final = phase === 'done' ? scoreShift(cases, picks) : null;

  return (
    <div className="mx-auto max-w-4xl">
      <Link to="/interview" className="mb-5 inline-flex items-center gap-1.5 text-sm font-semibold text-muted hover:text-ink">
        <ArrowLeft className="h-4 w-4" /> Interview prep
      </Link>
      <PageHeader
        title="Alert Triage Desk"
        subtitle="Work a SOC shift with an AI triage assistant at your side. It is fast, confident and sometimes wrong. Read the evidence, make the call, and learn when to overrule it: the skill the analyst role is shifting toward."
        icon={<Radar className="h-7 w-7" />}
      />

      {phase === 'ready' && (
        <Card className="flex flex-wrap items-center gap-8 p-8">
          <Mascot size={130} mood="think" />
          <div className="min-w-0 flex-1 space-y-3 text-ink-soft">
            <ul className="list-disc space-y-1 pl-5 text-sm">
              <li>{SHIFT_SIZE} alerts per shift: identity, endpoint, network, email and cloud.</li>
              <li>
                For each one, decide: <b>escalate</b> it, close it as <b>benign</b> (real but expected), or close it as a <b>false positive</b> (the detection was wrong).
              </li>
              <li>The AI assistant’s verdict is shown for every alert. It is a simulation, wrong far more often than a good real tool, so you practise checking it.</li>
            </ul>
            <div className="flex flex-wrap gap-2">
              <Badge tone="brand">
                Best shift: {stats.best}/{SHIFT_SIZE}
              </Badge>
              <Badge>Shifts worked: {stats.games}</Badge>
              {stats.perfect > 0 && <Badge tone="good">Perfect shifts: {stats.perfect}</Badge>}
            </div>
            <Button variant="primary" size="lg" onClick={start}>
              <Play className="h-5 w-5" /> Start your shift
            </Button>
          </div>
        </Card>
      )}

      {phase === 'play' && c && (
        <Card className="p-5 sm:p-7">
          <div className="mb-4 flex items-center gap-4">
            <Badge tone="brand">
              Alert {index + 1} of {cases.length}
            </Badge>
            <ProgressBar value={(index + (picked ? 1 : 0)) / cases.length} className="flex-1" />
            <span className="text-sm font-semibold text-muted tabular">✅ {score.correct}</span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span className={cn('rounded-full px-2.5 py-0.5 text-xs font-bold', SEVERITY_TONE[c.severity])}>{c.severity}</span>
            <span className="text-xs font-bold tracking-widest text-faint uppercase">{c.source}</span>
          </div>
          <h2 className="mt-1 font-display text-xl font-bold text-ink">{c.title}</h2>
          <div className="mt-3 overflow-x-auto rounded-2xl border border-line bg-[var(--cy-code-bg)] px-4 py-3 font-mono text-[12.5px] leading-relaxed whitespace-pre text-ink-soft">
            {c.evidence.join('\n')}
          </div>
          <div className="mt-3 rounded-2xl border border-line bg-surface-2/40 px-4 py-3 text-sm text-ink-soft">
            <div className="mb-1 flex items-center gap-1.5 text-xs font-bold tracking-wide text-muted uppercase">
              <Info className="h-3.5 w-3.5" /> Context
            </div>
            <ul className="list-disc space-y-0.5 pl-5">
              {c.context.map((x) => (
                <li key={x}>{x}</li>
              ))}
            </ul>
          </div>
          <div className="mt-3 flex items-start gap-3 rounded-2xl border border-indigo-400/30 bg-indigo-500/[0.07] px-4 py-3 text-sm">
            <Bot className="mt-0.5 h-5 w-5 shrink-0 text-indigo-500" />
            <div className="min-w-0">
              <div className="font-semibold text-ink">
                AI assistant: {callLabel(c.ai.call)} <span className="font-normal text-muted">({Math.round(c.ai.confidence * 100)}% confident)</span>
              </div>
              <div className="text-ink-soft">{c.ai.reason}</div>
            </div>
          </div>

          <div className="mt-5 grid gap-2 sm:grid-cols-3">
            {CALLS.map((call) => {
              const right = call.id === c.answer;
              const chosen = picked === call.id;
              return (
                <button
                  key={call.id}
                  type="button"
                  disabled={Boolean(picked)}
                  onClick={() => choose(call.id)}
                  className={cn(
                    'rounded-2xl border-2 px-4 py-3 text-left transition-colors',
                    !picked && 'border-line bg-surface hover:border-brand hover:bg-surface-2',
                    picked && right && 'border-emerald-400 bg-emerald-500/10',
                    picked && chosen && !right && 'border-rose-400 bg-rose-500/10',
                    picked && !right && !chosen && 'border-line opacity-60',
                  )}
                >
                  <div className="font-semibold text-ink">{call.label}</div>
                  <div className="text-xs text-muted">{call.sub}</div>
                </button>
              );
            })}
          </div>

          {picked && (
            <div className={cn('animate-rise mt-4 rounded-2xl border px-4 py-3 text-sm', picked === c.answer ? 'border-emerald-400/40 bg-emerald-500/[0.07]' : 'border-rose-400/40 bg-rose-500/[0.06]')}>
              <div className={cn('mb-1 flex flex-wrap items-center gap-2 font-bold', picked === c.answer ? 'text-good-ink' : 'text-bad-ink')}>
                {picked === c.answer ? <CircleCheck className="h-4 w-4" /> : <CircleX className="h-4 w-4" />}
                {picked === c.answer ? 'Good call' : `The right call: ${callLabel(c.answer)}`}
                <span className={cn('rounded-full px-2 py-0.5 text-xs', c.ai.call === c.answer ? 'bg-emerald-500/15 text-good-ink' : 'bg-rose-500/15 text-bad-ink')}>
                  AI was {c.ai.call === c.answer ? 'right' : 'wrong'}
                </span>
              </div>
              <p className="text-ink-soft">{c.explanation}</p>
              <div className="mt-3">
                <Button variant="primary" onClick={next}>
                  {index + 1 < cases.length ? 'Next alert' : 'End shift'} <ArrowRight className="h-4 w-4" />
                </Button>
              </div>
            </div>
          )}
        </Card>
      )}

      {phase === 'done' && final && (
        <div className="space-y-5">
          <Card className="flex flex-wrap items-center gap-6 p-8">
            <Mascot size={110} mood={final.correct === final.total ? 'cheer' : 'happy'} />
            <div className="min-w-0 flex-1">
              <div className="text-sm text-muted">Correct calls</div>
              <div className="font-display text-5xl font-bold text-gradient">
                {final.correct}
                <span className="text-2xl text-muted">/{final.total}</span>
              </div>
              <div className="text-muted">{final.correct === final.total ? 'A perfect shift! 🎉' : `Best shift: ${Math.max(stats.best, final.correct)}/${SHIFT_SIZE}`}</div>
            </div>
            <Button variant="primary" size="lg" onClick={start}>
              <RotateCcw className="h-5 w-5" /> Next shift
            </Button>
          </Card>
          <div className="grid grid-cols-3 gap-3">
            <Stat label="AI was wrong" value={`${final.aiWrong} times`} />
            <Stat label="You overruled it correctly" value={final.goodOverrides} tone="good" />
            <Stat label="You followed it when wrong" value={final.followedWrongAi} tone={final.followedWrongAi ? 'bad' : undefined} />
          </div>
          <Card className="flex items-start gap-3 p-5 text-sm text-ink-soft">
            <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-brand-ink" />
            <p>
              AI tools now draft much of the first-pass triage in many SOCs. That makes the analyst’s judgement more valuable, not less: someone has to notice the confident wrong
              answer. Read <Link to="/lesson/triage-with-ai" className="font-semibold text-brand-ink hover:underline">Triage alongside AI</Link> for the method.
            </p>
          </Card>
        </div>
      )}
    </div>
  );
}
