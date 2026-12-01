import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, CircleCheck, CircleX, Eye, Flag, Lightbulb, PartyPopper } from 'lucide-react';
import { BlockView } from '@/components/BlockView';
import { Markdown } from '@/components/Markdown';
import { Badge, Button, Card, DifficultyBadge } from '@/components/ui';
import { ctfById } from '@/content';
import { CTF_CATEGORIES } from '@/content/curriculum';
import { celebrate, playSound } from '@/lib/fx';
import { cn } from '@/lib/util';
import { useProgress } from '@/store/progress';
import { NotFound } from './NotFound';

/** Flags compare exactly, ignoring surrounding whitespace. */
export function flagMatches(given: string, flag: string): boolean {
  return given.trim() === flag;
}

export function CtfChallenge() {
  const { challengeId } = useParams();
  const c = challengeId ? ctfById[challengeId] : undefined;
  const record = useProgress((s) => (challengeId ? s.problems[challengeId] : undefined));
  const attempt = useProgress((s) => s.attemptProblem);
  const takeHint = useProgress((s) => s.takeHint);
  const reveal = useProgress((s) => s.revealProblem);
  const [input, setInput] = useState('');
  const [feedback, setFeedback] = useState<'right' | 'wrong' | 'format' | null>(null);
  const [hintsShown, setHintsShown] = useState(0);
  const [showSolution, setShowSolution] = useState(false);

  if (!c || !c.flag) return <NotFound />;
  const solved = record?.status === 'solved';
  const revealed = record?.status === 'revealed';
  const cat = CTF_CATEGORIES.find((x) => x.id === c.topic);
  const hints = Math.max(hintsShown, record?.hints ?? 0);

  const submit = () => {
    if (solved) return;
    const given = input.trim();
    if (!given) return;
    if (!/^CY\{.*\}$/.test(given)) {
      setFeedback('format');
      return;
    }
    const ok = flagMatches(given, c.flag!);
    attempt(c.id, ok);
    setFeedback(ok ? 'right' : 'wrong');
    playSound(ok ? 'complete' : 'wrong');
    if (ok) celebrate('big');
  };

  return (
    <div className="mx-auto max-w-3xl">
      <Link to="/ctf" className="mb-5 inline-flex items-center gap-1.5 text-sm font-semibold text-muted hover:text-ink">
        <ArrowLeft className="h-4 w-4" /> CTF Arena
      </Link>
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <Badge tone="brand">{cat?.title}</Badge>
        <DifficultyBadge level={c.difficulty} />
        <Badge>{c.points} pts</Badge>
        {solved && (
          <Badge tone="good">
            <CircleCheck className="h-3.5 w-3.5" /> Captured
          </Badge>
        )}
      </div>
      <h1 className="font-display text-3xl font-bold text-ink">{c.title}</h1>

      <div className="mt-4">{(c.promptBlocks ?? []).map((b, i) => <BlockView key={i} block={b} />)}</div>

      <Card className="mt-6 p-5">
        <label htmlFor="flag" className="mb-2 flex items-center gap-2 text-sm font-bold text-ink">
          <Flag className="h-4 w-4 text-brand-ink" /> Submit the flag
        </label>
        <div className="flex flex-col gap-2 sm:flex-row">
          <input
            id="flag"
            value={solved && !input ? c.flag : input}
            disabled={solved}
            onChange={(e) => {
              setInput(e.target.value);
              setFeedback(null);
            }}
            onKeyDown={(e) => e.key === 'Enter' && submit()}
            placeholder="CY{...}"
            autoCapitalize="off"
            autoCorrect="off"
            spellCheck={false}
            className={cn(
              'min-w-0 flex-1 rounded-2xl border bg-surface px-4 py-3 font-mono text-ink outline-none focus:border-brand',
              feedback === 'wrong' || feedback === 'format' ? 'border-rose-400' : solved ? 'border-emerald-400' : 'border-line',
            )}
          />
          <Button variant="primary" onClick={submit} disabled={solved}>
            Submit
          </Button>
        </div>
        {feedback === 'right' && (
          <div className="animate-rise mt-3 flex items-center gap-2 font-semibold text-good-ink">
            <PartyPopper className="h-5 w-5" /> Flag captured! +{record?.xp ?? 0} XP
          </div>
        )}
        {feedback === 'wrong' && (
          <div className="animate-rise mt-3 flex items-center gap-2 text-sm font-semibold text-bad-ink">
            <CircleX className="h-4 w-4" /> Not the flag. Check for stray spaces and capitalisation: flags must match exactly.
          </div>
        )}
        {feedback === 'format' && <div className="mt-3 text-sm font-semibold text-bad-ink">Flags look like CY{'{'}…{'}'}, including the CY and the braces.</div>}

        <div className="mt-4 flex flex-wrap gap-2">
          {c.hints.length > 0 && hints < c.hints.length && !solved && (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                setHintsShown(hints + 1);
                takeHint(c.id);
              }}
            >
              <Lightbulb className="h-4 w-4" /> Hint {hints + 1} of {c.hints.length} (costs some XP)
            </Button>
          )}
          {!solved && !revealed && (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                reveal(c.id);
                setShowSolution(true);
              }}
            >
              <Eye className="h-4 w-4" /> Give up and show the write-up
            </Button>
          )}
          {(solved || revealed) && (
            <Button variant="ghost" size="sm" onClick={() => setShowSolution((v) => !v)}>
              <Eye className="h-4 w-4" /> {showSolution ? 'Hide' : 'Show'} the write-up
            </Button>
          )}
        </div>
        {c.hints.slice(0, hints).map((h, i) => (
          <div key={i} className="animate-rise mt-3 rounded-xl border border-amber-400/30 bg-amber-500/[0.07] px-4 py-3 text-sm">
            <Markdown small>{h}</Markdown>
          </div>
        ))}
      </Card>

      {showSolution && (solved || revealed) && (
        <Card className="animate-rise mt-4 p-5">
          <div className="mb-2 font-display text-lg font-bold text-ink">Write-up</div>
          <Markdown>{c.solution}</Markdown>
          <div className="mt-3 text-sm text-muted">
            Flag: <span className="font-mono text-ink">{c.flag}</span>
          </div>
        </Card>
      )}
    </div>
  );
}
