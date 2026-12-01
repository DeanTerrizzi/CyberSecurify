import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, CircleCheck, CircleX, Play, RotateCcw, Router, Timer } from 'lucide-react';
import { Mascot } from '@/components/Mascot';
import { Badge, Button, Card, PageHeader, ProgressBar, Stat } from '@/components/ui';
import { sprintQuestion, type SprintQuestion } from '@/lib/drills/ports';
import { duration } from '@/lib/format';
import { celebrate, playSound } from '@/lib/fx';
import { useInterval } from '@/lib/hooks';
import { Random } from '@/lib/random';
import { cn } from '@/lib/util';
import { useProgress } from '@/store/progress';

const SPRINT_SECONDS = 90;

interface Result {
  q: SprintQuestion;
  given: string;
  ok: boolean;
}

export function PortSprint() {
  const record = useProgress((s) => s.recordPorts);
  const best = useProgress((s) => s.drills.ports.best);
  const [phase, setPhase] = useState<'ready' | 'play' | 'done'>('ready');
  const [rng, setRng] = useState(() => new Random());
  const [q, setQ] = useState<SprintQuestion | null>(null);
  const [results, setResults] = useState<Result[]>([]);
  const [left, setLeft] = useState(SPRINT_SECONDS);
  const last = results[results.length - 1];

  const start = () => {
    const r = new Random();
    setRng(r);
    setResults([]);
    setLeft(SPRINT_SECONDS);
    setQ(sprintQuestion(r));
    setPhase('play');
  };

  const finish = useCallback(
    (res: Result[]) => {
      setPhase('done');
      const correct = res.filter((r) => r.ok).length;
      record(correct);
      playSound('complete');
      if (correct > best && correct > 0) celebrate('big');
    },
    [record, best],
  );

  useInterval(() => setLeft((l) => Math.max(0, l - 1)), phase === 'play' ? 1000 : null);

  useEffect(() => {
    if (phase === 'play' && left === 0) finish(results);
  }, [left, phase, finish, results]);

  const answer = useCallback(
    (given: string) => {
      if (phase !== 'play' || !q) return;
      const ok = given === q.answer;
      playSound(ok ? 'tick' : 'wrong');
      setResults((rs) => [...rs, { q, given, ok }]);
      setQ(sprintQuestion(rng));
    },
    [phase, q, rng],
  );

  // Number keys 1–4 pick an option on desktop.
  useEffect(() => {
    if (phase !== 'play' || !q) return;
    const onKey = (e: KeyboardEvent) => {
      const i = Number(e.key) - 1;
      if (i >= 0 && i < q.options.length) answer(q.options[i]);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [phase, q, answer]);

  const correct = results.filter((r) => r.ok).length;

  return (
    <div className="mx-auto max-w-4xl">
      <Link to="/interview" className="mb-5 inline-flex items-center gap-1.5 text-sm font-semibold text-muted hover:text-ink">
        <ArrowLeft className="h-4 w-4" /> Interview prep
      </Link>
      <PageHeader
        title="Port & Protocol Sprint"
        subtitle="Default ports, Windows event IDs, logon types and protocol facts at speed. SOC, network and pentest interviews expect these without a lookup, and so do real alerts."
        icon={<Router className="h-7 w-7" />}
      />

      {phase === 'ready' && (
        <Card className="flex flex-wrap items-center gap-8 p-8">
          <Mascot size={130} mood="happy" />
          <div className="min-w-0 flex-1 space-y-3 text-ink-soft">
            <p>You have {SPRINT_SECONDS} seconds. Tap the right answer, or press 1–4 on a keyboard. Wrong answers cost nothing but time.</p>
            <p className="text-sm text-muted">After each answer you’ll see a one-line reminder of why, so even misses teach you something.</p>
            <Badge tone="brand">Best: {best} correct</Badge>
            <div>
              <Button variant="primary" size="lg" onClick={start}>
                <Play className="h-5 w-5" /> Start sprint
              </Button>
            </div>
          </div>
        </Card>
      )}

      {phase === 'play' && q && (
        <Card className="p-6 sm:p-8">
          <div className="mb-5 flex items-center gap-4">
            <Badge tone={left <= 15 ? 'bad' : 'brand'}>
              <Timer className="h-3.5 w-3.5" /> {duration(left)}
            </Badge>
            <ProgressBar value={left / SPRINT_SECONDS} className="flex-1" />
            <span className="text-sm font-semibold text-muted tabular">✅ {correct}</span>
          </div>
          <div className="mb-5 font-display text-xl font-bold text-ink sm:text-2xl">{q.prompt}</div>
          <div className="grid gap-2 sm:grid-cols-2">
            {q.options.map((o, i) => (
              <button
                key={o}
                type="button"
                onClick={() => answer(o)}
                className="flex items-center gap-3 rounded-2xl border-2 border-line bg-surface px-4 py-3 text-left font-semibold text-ink transition-colors hover:border-brand hover:bg-surface-2"
              >
                <span className="keyboard-hint grid h-6 w-6 shrink-0 place-items-center rounded-md bg-surface-2 font-mono text-xs text-muted">{i + 1}</span>
                <span className="min-w-0">{o}</span>
              </button>
            ))}
          </div>
          {last && (
            <div className={cn('animate-rise mt-5 flex items-start gap-2 text-sm', last.ok ? 'text-good-ink' : 'text-muted')}>
              {last.ok ? <CircleCheck className="mt-0.5 h-4 w-4 shrink-0" /> : <CircleX className="mt-0.5 h-4 w-4 shrink-0 text-bad" />}
              <span>{last.q.explanation}</span>
            </div>
          )}
          <div className="mt-6 text-center">
            <Button variant="ghost" size="sm" onClick={() => finish(results)}>
              End sprint
            </Button>
          </div>
        </Card>
      )}

      {phase === 'done' && (
        <div className="space-y-5">
          <Card className="flex flex-wrap items-center gap-6 p-8">
            <Mascot size={110} mood={correct >= best && correct > 0 ? 'cheer' : 'happy'} />
            <div className="min-w-0 flex-1">
              <div className="text-sm text-muted">Correct answers</div>
              <div className="font-display text-5xl font-bold text-gradient">{correct}</div>
              <div className="text-muted">{correct >= best && correct > 0 ? 'New personal best! 🎉' : `Personal best: ${best}`}</div>
            </div>
            <Button variant="primary" size="lg" onClick={start}>
              <RotateCcw className="h-5 w-5" /> Go again
            </Button>
          </Card>
          <div className="grid grid-cols-3 gap-3">
            <Stat label="Answered" value={results.length} />
            <Stat label="Accuracy" value={`${results.length ? Math.round((correct / results.length) * 100) : 0}%`} />
            <Stat label="Per minute" value={Math.round((results.length / SPRINT_SECONDS) * 60)} />
          </div>
          {results.some((r) => !r.ok) && (
            <Card className="p-6">
              <div className="mb-3 font-display text-lg font-bold text-ink">Worth another look</div>
              <div className="space-y-2 text-sm">
                {results
                  .filter((r) => !r.ok)
                  .slice(0, 12)
                  .map((r, i) => (
                    <div key={i} className="rounded-xl border border-line px-3 py-2">
                      <div className="font-semibold text-ink">{r.q.prompt}</div>
                      <div className="text-muted">
                        You: {r.given} · Answer: <b className="text-good-ink">{r.q.answer}</b>
                      </div>
                      <div className="text-xs text-faint">{r.q.explanation}</div>
                    </div>
                  ))}
              </div>
            </Card>
          )}
        </div>
      )}
    </div>
  );
}
