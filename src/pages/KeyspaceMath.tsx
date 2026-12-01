import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, ArrowRight, Calculator, CircleCheck, CircleX, Play, RotateCcw, SkipForward, Timer } from 'lucide-react';
import { Markdown } from '@/components/Markdown';
import { Mascot } from '@/components/Mascot';
import { Badge, Button, Card, PageHeader, ProgressBar, Segmented, Stat } from '@/components/ui';
import { napkinCorrect, napkinQuestion, NAPKIN_TOLERANCE, parseEstimate, sci, type NapkinQuestion } from '@/lib/drills/keyspace';
import { tryEvaluate } from '@/lib/expr';
import { duration } from '@/lib/format';
import { celebrate, playSound } from '@/lib/fx';
import { useInterval } from '@/lib/hooks';
import { Random } from '@/lib/random';
import { cn } from '@/lib/util';
import { useProgress } from '@/store/progress';

const SPRINT_SECONDS = 240;
type Mode = 'sprint' | 'practice';

interface Result {
  q: NapkinQuestion;
  given: number | null;
  ok: boolean;
}

export function KeyspaceMath() {
  const record = useProgress((s) => s.recordNapkin);
  const bestSprint = useProgress((s) => s.napkin.best['sprint'] ?? 0);
  const [mode, setMode] = useState<Mode>('sprint');
  const [phase, setPhase] = useState<'ready' | 'play' | 'done'>('ready');
  const [rng, setRng] = useState(() => new Random());
  const [q, setQ] = useState<NapkinQuestion | null>(null);
  const [input, setInput] = useState('');
  const [invalid, setInvalid] = useState(false);
  const [results, setResults] = useState<Result[]>([]);
  const [left, setLeft] = useState(SPRINT_SECONDS);
  /** Practice mode pauses on each answer to show the working. */
  const [reveal, setReveal] = useState<Result | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const last = results[results.length - 1];

  useEffect(() => {
    if (phase === 'play' && !reveal) inputRef.current?.focus();
  }, [phase, q, reveal]);

  const start = () => {
    const r = new Random();
    setRng(r);
    setResults([]);
    setReveal(null);
    setLeft(SPRINT_SECONDS);
    setQ(napkinQuestion(r));
    setInput('');
    setPhase('play');
  };

  const finish = useCallback(
    (res: Result[]) => {
      setPhase('done');
      const correct = res.filter((r) => r.ok).length;
      const wrong = res.filter((r) => r.given !== null && !r.ok).length;
      record({ mode, score: correct, correct, wrong });
      playSound('complete');
      if (mode === 'sprint' && correct > bestSprint && correct > 0) celebrate('big');
    },
    [record, mode, bestSprint],
  );

  useInterval(() => setLeft((l) => Math.max(0, l - 1)), phase === 'play' && mode === 'sprint' ? 1000 : null);

  useEffect(() => {
    if (phase === 'play' && mode === 'sprint' && left === 0) finish(results);
  }, [left, phase, mode, finish, results]);

  const submit = (skip: boolean) => {
    if (phase !== 'play' || !q || reveal) return;
    const given = skip ? null : parseEstimate(input, tryEvaluate);
    if (!skip && given === null) {
      setInvalid(true);
      return;
    }
    setInvalid(false);
    const ok = given !== null && napkinCorrect(given, q);
    playSound(ok ? 'tick' : skip ? 'click' : 'wrong');
    const res = { q, given, ok };
    setResults((rs) => [...rs, res]);
    setInput('');
    if (mode === 'practice') setReveal(res);
    else setQ(napkinQuestion(rng));
  };

  const nextPractice = () => {
    setReveal(null);
    setQ(napkinQuestion(rng));
  };

  const correct = results.filter((r) => r.ok).length;
  const attempted = results.filter((r) => r.given !== null).length;
  const tolPct = (q: NapkinQuestion) => ((q.tolerance ?? NAPKIN_TOLERANCE) === 0 ? 'exact' : `±${Math.round((q.tolerance ?? NAPKIN_TOLERANCE) * 100)}%`);

  return (
    <div className="mx-auto max-w-4xl">
      <Link to="/interview" className="mb-5 inline-flex items-center gap-1.5 text-sm font-semibold text-muted hover:text-ink">
        <ArrowLeft className="h-4 w-4" /> Interview prep
      </Link>
      <PageHeader
        title="Keyspace Napkin Math"
        subtitle="How long to crack it? How much log storage? How likely is one click? Security decisions run on quick estimates, and interviewers test whether you can make them out loud."
        icon={<Calculator className="h-7 w-7" />}
      />

      {phase === 'ready' && (
        <Card className="flex flex-wrap items-center gap-8 p-8">
          <Mascot size={130} mood="think" />
          <div className="min-w-0 flex-1 space-y-4 text-ink-soft">
            <Segmented
              value={mode}
              onChange={setMode}
              options={[
                { value: 'sprint', label: `Sprint (${SPRINT_SECONDS / 60} min)` },
                { value: 'practice', label: 'Practice (untimed)' },
              ]}
            />
            <p>
              Type an estimate: <span className="font-mono">2e11</span>, <span className="font-mono">26^8</span> and <span className="font-mono">3.2 billion</span> all work. Most answers count
              within ±{Math.round(NAPKIN_TOLERANCE * 100)}%; a few (like subnet sizes) must be exact.
            </p>
            <p className="text-sm text-muted">Tip: work in powers of ten. A day is about 86,400 s (≈ 10⁵), a year about 3.2 × 10⁷ s.</p>
            <Badge tone="brand">Best sprint: {bestSprint} correct</Badge>
            <div>
              <Button variant="primary" size="lg" onClick={start}>
                <Play className="h-5 w-5" /> Start
              </Button>
            </div>
          </div>
        </Card>
      )}

      {phase === 'play' && q && (
        <Card className="p-6 sm:p-8">
          <div className="mb-5 flex items-center gap-4">
            {mode === 'sprint' ? (
              <>
                <Badge tone={left <= 30 ? 'bad' : 'brand'}>
                  <Timer className="h-3.5 w-3.5" /> {duration(left)}
                </Badge>
                <ProgressBar value={left / SPRINT_SECONDS} className="flex-1" />
              </>
            ) : (
              <Badge tone="brand" className="mr-auto">
                Practice · question {results.length + (reveal ? 0 : 1)}
              </Badge>
            )}
            <span className="text-sm font-semibold text-muted tabular">✅ {correct}</span>
          </div>
          <div className="mb-1 text-xs font-bold tracking-widest text-faint uppercase">
            {q.kind} · {tolPct(q)}
          </div>
          <div className="text-lg text-ink">
            <Markdown>{q.text}</Markdown>
          </div>
          {!reveal && (
            <>
              <div className="mt-5 flex items-center gap-3">
                <input
                  ref={inputRef}
                  value={input}
                  onChange={(e) => {
                    setInput(e.target.value);
                    setInvalid(false);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') submit(false);
                    if (e.key === 'Escape') submit(true);
                  }}
                  inputMode="decimal"
                  autoCapitalize="off"
                  autoCorrect="off"
                  spellCheck={false}
                  placeholder="your estimate"
                  className={cn('tabular min-w-0 flex-1 rounded-2xl border bg-surface px-5 py-4 text-center font-mono text-2xl text-ink outline-none focus:border-brand', invalid ? 'border-rose-400' : 'border-line')}
                />
                <span className="hidden shrink-0 text-sm text-muted sm:inline">{q.unit}</span>
                <Button variant="ghost" size="lg" onClick={() => submit(true)} title="Skip (Esc)">
                  <SkipForward className="h-5 w-5" /> Skip
                </Button>
              </div>
              <div className="mt-2 flex justify-between text-xs text-faint">
                <span className="sm:hidden">Unit: {q.unit}</span>
                {invalid && <span className="text-bad-ink">That isn’t a number I can read. Try 2e11, 26^8 or 3.2 billion.</span>}
              </div>
            </>
          )}
          {reveal && (
            <div className={cn('animate-rise mt-5 rounded-2xl border px-4 py-3', reveal.ok ? 'border-emerald-400/40 bg-emerald-500/[0.07]' : 'border-rose-400/40 bg-rose-500/[0.06]')}>
              <div className={cn('mb-1 flex items-center gap-2 font-bold', reveal.ok ? 'text-good-ink' : 'text-bad-ink')}>
                {reveal.ok ? <CircleCheck className="h-4 w-4" /> : <CircleX className="h-4 w-4" />}
                {reveal.given === null ? 'Skipped' : reveal.ok ? 'In the right range' : 'Not quite'} · answer ≈ {sci(reveal.q.answer)} {reveal.q.unit}
              </div>
              <Markdown small>{reveal.q.explanation}</Markdown>
              <div className="mt-3">
                <Button variant="primary" onClick={nextPractice}>
                  Next <ArrowRight className="h-4 w-4" />
                </Button>
              </div>
            </div>
          )}
          {mode === 'sprint' && last && (
            <div className={cn('animate-rise mt-4 flex items-start gap-2 text-sm', last.ok ? 'text-good-ink' : 'text-muted')}>
              {last.ok ? <CircleCheck className="mt-0.5 h-4 w-4 shrink-0" /> : <CircleX className="mt-0.5 h-4 w-4 shrink-0 text-bad" />}
              <span>
                Previous: ≈ <b className="font-mono">{sci(last.q.answer)}</b> {last.q.unit}
              </span>
            </div>
          )}
          <div className="mt-6 text-center">
            <Button variant="ghost" size="sm" onClick={() => finish(results)}>
              {mode === 'sprint' ? 'End sprint' : 'Finish'}
            </Button>
          </div>
        </Card>
      )}

      {phase === 'done' && (
        <div className="space-y-5">
          <Card className="flex flex-wrap items-center gap-6 p-8">
            <Mascot size={110} mood={mode === 'sprint' && correct >= bestSprint && correct > 0 ? 'cheer' : 'happy'} />
            <div className="min-w-0 flex-1">
              <div className="text-sm text-muted">Estimates in range</div>
              <div className="font-display text-5xl font-bold text-gradient">{correct}</div>
              {mode === 'sprint' && <div className="text-muted">{correct >= bestSprint && correct > 0 ? 'New personal best! 🎉' : `Personal best: ${bestSprint}`}</div>}
            </div>
            <Button variant="primary" size="lg" onClick={start}>
              <RotateCcw className="h-5 w-5" /> Go again
            </Button>
          </Card>
          <div className="grid grid-cols-3 gap-3">
            <Stat label="Attempted" value={attempted} />
            <Stat label="Accuracy" value={`${attempted ? Math.round((correct / attempted) * 100) : 0}%`} />
            <Stat label="Skipped" value={results.length - attempted} />
          </div>
          {results.some((r) => !r.ok) && (
            <Card className="p-6">
              <div className="mb-3 font-display text-lg font-bold text-ink">The working for the ones you missed</div>
              <div className="space-y-3 text-sm">
                {results
                  .filter((r) => !r.ok)
                  .slice(0, 8)
                  .map((r, i) => (
                    <div key={i} className="rounded-xl border border-line px-3 py-2">
                      <Markdown small>{r.q.text}</Markdown>
                      <div className="mt-1 text-muted">
                        {r.given !== null ? <>You: <span className="font-mono">{sci(r.given)}</span> · </> : null}
                        Answer: <b className="font-mono text-good-ink">≈ {sci(r.q.answer)}</b> {r.q.unit}
                      </div>
                      <div className="mt-1 text-xs text-faint">
                        <Markdown small>{r.q.explanation}</Markdown>
                      </div>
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
