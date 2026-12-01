import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, ArrowRight, Bug, CircleCheck, CircleX, Flame, Play, RotateCcw, Wrench } from 'lucide-react';
import { Markdown } from '@/components/Markdown';
import { Mascot } from '@/components/Mascot';
import { Badge, Button, Card, PageHeader, ProgressBar, Stat } from '@/components/ui';
import { spotQuestion, type SpotQuestion } from '@/lib/drills/spotvuln';
import { celebrate, playSound } from '@/lib/fx';
import { Random } from '@/lib/random';
import { cn } from '@/lib/util';
import { useProgress } from '@/store/progress';

const ROUND = 8;

interface Answer {
  line: number;
  lineOk: boolean;
  vuln?: string;
  vulnOk?: boolean;
}

function makeRound(seed: number): SpotQuestion[] {
  const r = new Random(seed);
  const seen = new Set<string>();
  const out: SpotQuestion[] = [];
  for (let i = 0; i < ROUND; i++) {
    const q = spotQuestion(r, seen);
    seen.add(q.snippet.id);
    out.push(q);
  }
  return out;
}

const LANG_LABEL: Record<string, string> = { python: 'Python', javascript: 'JavaScript', jsx: 'React (JSX)', c: 'C', go: 'Go', yaml: 'YAML', json: 'JSON' };

export function SpotTheVuln() {
  const record = useProgress((s) => s.recordSpotVuln);
  const stats = useProgress((s) => s.drills.spotVuln);
  const [phase, setPhase] = useState<'ready' | 'play' | 'done'>('ready');
  const [seed, setSeed] = useState(1);
  const [index, setIndex] = useState(0);
  const [answers, setAnswers] = useState<Answer[]>([]);
  const round = useMemo(() => makeRound(seed), [seed]);
  const q = round[index];
  const a = answers[index];

  const score = answers.reduce((n, x) => n + (x.lineOk ? 1 : 0) + (x.vulnOk ? 1 : 0), 0);
  const streaks = useMemo(() => {
    let cur = 0;
    let best = 0;
    for (const x of answers) {
      if (x.vulnOk === undefined) break;
      cur = x.lineOk && x.vulnOk ? cur + 1 : 0;
      best = Math.max(best, cur);
    }
    return { cur, best };
  }, [answers]);

  const start = () => {
    setSeed(Math.floor(Math.random() * 1e9));
    setIndex(0);
    setAnswers([]);
    setPhase('play');
  };

  const pickLine = (line: number) => {
    if (a) return;
    const lineOk = q.snippet.lines.includes(line);
    playSound(lineOk ? 'tick' : 'wrong');
    setAnswers((xs) => [...xs, { line, lineOk }]);
  };

  const pickVuln = (vuln: string) => {
    if (!a || a.vuln) return;
    const vulnOk = vuln === q.snippet.vuln;
    playSound(vulnOk ? 'correct' : 'wrong');
    setAnswers((xs) => xs.map((x, i) => (i === index ? { ...x, vuln, vulnOk } : x)));
  };

  const next = () => {
    if (index + 1 < round.length) {
      setIndex(index + 1);
      return;
    }
    setPhase('done');
    record(score, streaks.best);
    playSound('complete');
    if (score === ROUND * 2) celebrate('big');
  };

  return (
    <div className="mx-auto max-w-4xl">
      <Link to="/interview" className="mb-5 inline-flex items-center gap-1.5 text-sm font-semibold text-muted hover:text-ink">
        <ArrowLeft className="h-4 w-4" /> Interview prep
      </Link>
      <PageHeader
        title="Spot the Vuln"
        subtitle="Secure code review against the clock: find the vulnerable line, name the bug class, learn the fix. AppSec and security-engineering interviews increasingly hand you code like this."
        icon={<Bug className="h-7 w-7" />}
      />

      {phase === 'ready' && (
        <Card className="flex flex-wrap items-center gap-8 p-8">
          <Mascot size={130} mood="think" />
          <div className="min-w-0 flex-1 space-y-3 text-ink-soft">
            <ul className="list-disc space-y-1 pl-5 text-sm">
              <li>{ROUND} snippets per round in Python, JavaScript, C, Go and config files.</li>
              <li>Tap the line where the bug lives (+1), then choose what kind of bug it is (+1).</li>
              <li>Every snippet ends with the fix, so a miss still teaches you the pattern.</li>
            </ul>
            <div className="flex flex-wrap gap-2">
              <Badge tone="brand">
                Best: {stats.best}/{ROUND * 2}
              </Badge>
              <Badge>Best streak: {stats.bestStreak}</Badge>
              <Badge>Rounds: {stats.games}</Badge>
            </div>
            <Button variant="primary" size="lg" onClick={start}>
              <Play className="h-5 w-5" /> Start reviewing
            </Button>
          </div>
        </Card>
      )}

      {phase === 'play' && q && (
        <Card className="p-5 sm:p-7">
          <div className="mb-4 flex items-center gap-4">
            <Badge tone="brand">
              {index + 1} / {round.length}
            </Badge>
            <ProgressBar value={(index + (a?.vuln ? 1 : 0)) / round.length} className="flex-1" />
            <span className="inline-flex items-center gap-1 text-sm font-semibold text-muted tabular">
              <Flame className="h-4 w-4 text-orange-500" /> {streaks.cur} · {score} pts
            </span>
          </div>
          <div className="mb-2 flex flex-wrap items-center gap-2 text-sm">
            <Badge>{LANG_LABEL[q.snippet.lang]}</Badge>
            <span className="font-semibold text-ink">{q.snippet.context}</span>
          </div>
          <div className="text-xs text-muted">{!a ? 'Step 1: tap the vulnerable line.' : !a.vuln ? 'Step 2: what kind of bug is it?' : ' '}</div>
          <div className="mt-2 overflow-x-auto rounded-2xl border border-line bg-[var(--cy-code-bg)] py-2 font-mono text-[13px] leading-relaxed">
            {q.snippet.code.map((line, i) => {
              const isTarget = q.snippet.lines.includes(i);
              const chosen = a?.line === i;
              return (
                <button
                  key={i}
                  type="button"
                  disabled={Boolean(a)}
                  onClick={() => pickLine(i)}
                  className={cn(
                    'flex w-full min-w-max items-start gap-3 px-3 text-left whitespace-pre',
                    !a && 'hover:bg-brand/10',
                    a && isTarget && 'bg-emerald-500/15',
                    a && chosen && !a.lineOk && 'bg-rose-500/15',
                  )}
                >
                  <span className="w-6 shrink-0 text-right text-faint select-none">{i + 1}</span>
                  <span className="text-ink-soft">{line || ' '}</span>
                </button>
              );
            })}
          </div>
          {a && (
            <div className={cn('animate-rise mt-3 flex items-center gap-2 text-sm font-semibold', a.lineOk ? 'text-good-ink' : 'text-bad-ink')}>
              {a.lineOk ? <CircleCheck className="h-4 w-4" /> : <CircleX className="h-4 w-4" />}
              {a.lineOk ? 'Right line.' : `Not that one: the highlighted line${q.snippet.lines.length > 1 ? 's are' : ' is'} where the bug lives.`}
            </div>
          )}
          {a && (
            <div className="mt-4 grid gap-2 sm:grid-cols-2">
              {q.options.map((o) => {
                const right = o === q.snippet.vuln;
                const chosen = a.vuln === o;
                return (
                  <button
                    key={o}
                    type="button"
                    disabled={Boolean(a.vuln)}
                    onClick={() => pickVuln(o)}
                    className={cn(
                      'rounded-2xl border-2 px-4 py-3 text-left text-sm font-semibold transition-colors',
                      !a.vuln && 'border-line bg-surface hover:border-brand hover:bg-surface-2',
                      a.vuln && right && 'border-emerald-400 bg-emerald-500/10 text-good-ink',
                      a.vuln && chosen && !right && 'border-rose-400 bg-rose-500/10 text-bad-ink',
                      a.vuln && !right && !chosen && 'border-line opacity-60',
                    )}
                  >
                    {o}
                  </button>
                );
              })}
            </div>
          )}
          {a?.vuln && (
            <div className="animate-rise mt-4 space-y-3 rounded-2xl border border-line bg-surface-2/40 p-4 text-sm">
              <div>
                <div className="mb-1 font-bold text-ink">{q.snippet.vuln}</div>
                <Markdown small>{q.snippet.explanation}</Markdown>
              </div>
              <div className="flex items-start gap-2">
                <Wrench className="mt-0.5 h-4 w-4 shrink-0 text-good" />
                <Markdown small>{`**Fix:** ${q.snippet.fix}`}</Markdown>
              </div>
              <Button variant="primary" onClick={next}>
                {index + 1 < round.length ? 'Next snippet' : 'See results'} <ArrowRight className="h-4 w-4" />
              </Button>
            </div>
          )}
        </Card>
      )}

      {phase === 'done' && (
        <div className="space-y-5">
          <Card className="flex flex-wrap items-center gap-6 p-8">
            <Mascot size={110} mood={score >= ROUND * 2 - 2 ? 'cheer' : 'happy'} />
            <div className="min-w-0 flex-1">
              <div className="text-sm text-muted">Review score</div>
              <div className="font-display text-5xl font-bold text-gradient">
                {score}
                <span className="text-2xl text-muted">/{ROUND * 2}</span>
              </div>
              <div className="text-muted">{score > stats.best ? 'New personal best! 🎉' : `Personal best: ${Math.max(stats.best, score)}`}</div>
            </div>
            <Button variant="primary" size="lg" onClick={start}>
              <RotateCcw className="h-5 w-5" /> Another round
            </Button>
          </Card>
          <div className="grid grid-cols-3 gap-3">
            <Stat label="Lines found" value={`${answers.filter((x) => x.lineOk).length}/${ROUND}`} />
            <Stat label="Classes named" value={`${answers.filter((x) => x.vulnOk).length}/${ROUND}`} />
            <Stat label="Best streak" value={streaks.best} />
          </div>
        </div>
      )}
    </div>
  );
}
