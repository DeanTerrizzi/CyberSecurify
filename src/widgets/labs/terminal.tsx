import { useEffect, useMemo, useRef, useState } from 'react';
import { CircleCheck, Circle, Lightbulb, RotateCcw, SquareTerminal } from 'lucide-react';
import { Markdown } from '@/components/Markdown';
import { Button } from '@/components/ui';
import { celebrate, playSound } from '@/lib/fx';
import { createShell, SCENARIOS } from '@/lib/shell/scenarios';
import type { Shell } from '@/lib/shell/shell';
import { cn } from '@/lib/util';
import { str, type WidgetProps } from '../common';

interface Line {
  kind: 'cmd' | 'out' | 'err' | 'info';
  text: string;
  prompt?: string;
}

const isTouch = typeof window !== 'undefined' && window.matchMedia?.('(pointer: coarse)').matches === true;
const KEYS = ['Tab', '|', '-', '/', '~', '.', '*', '>', '"', '$', '↑', '↓'];

export function ShellLab(props: WidgetProps) {
  const id = str(props, 'scenario', 'basics');
  const scenario = SCENARIOS[id] ?? SCENARIOS.basics;
  const [shell, setShell] = useState<Shell>(() => createShell(scenario.id));
  const [lines, setLines] = useState<Line[]>([{ kind: 'info', text: 'Type `help` to see the commands this simulated shell knows.' }]);
  const [input, setInput] = useState('');
  const [histIdx, setHistIdx] = useState<number | null>(null);
  const [hints, setHints] = useState(0);
  const [tick, setTick] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const scrollRef = useRef<HTMLDivElement>(null);
  const celebrated = useRef(false);

  const status = useMemo(() => scenario.objectives.map((o) => o.check(shell)), [scenario, shell, tick]); // eslint-disable-line react-hooks/exhaustive-deps
  const allDone = status.every(Boolean);

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight });
  }, [lines]);

  useEffect(() => {
    if (allDone && !celebrated.current && tick > 0) {
      celebrated.current = true;
      playSound('complete');
      celebrate('small');
    }
  }, [allDone, tick]);

  const reset = () => {
    setShell(createShell(scenario.id));
    setLines([{ kind: 'info', text: 'The machine has been reset.' }]);
    setInput('');
    setHistIdx(null);
    celebrated.current = false;
    setTick((t) => t + 1);
  };

  const submit = () => {
    const cmd = input;
    const prompt = shell.prompt;
    const res = shell.run(cmd);
    setInput('');
    setHistIdx(null);
    if (res.stdout.includes('\u001bc')) {
      setLines([]);
    } else {
      setLines((ls) => [
        ...ls,
        { kind: 'cmd', text: cmd, prompt },
        ...(res.stdout ? [{ kind: 'out' as const, text: res.stdout.replace(/\n$/, '') }] : []),
        ...(res.stderr ? [{ kind: 'err' as const, text: res.stderr.replace(/\n$/, '') }] : []),
      ]);
    }
    const before = status.filter(Boolean).length;
    const after = scenario.objectives.filter((o) => o.check(shell)).length;
    if (after > before) playSound('correct');
    setTick((t) => t + 1);
  };

  const complete = () => {
    const options = shell.complete(input);
    if (options.length === 1) {
      const parts = input.split(/\s+/);
      parts[parts.length - 1] = options[0];
      setInput(parts.join(' ') + (options[0].endsWith('/') ? '' : ' '));
    } else if (options.length > 1) {
      setLines((ls) => [...ls, { kind: 'cmd', text: input, prompt: shell.prompt }, { kind: 'out', text: options.join('  ') }]);
    }
  };

  const historyStep = (dir: -1 | 1) => {
    const h = shell.history;
    if (!h.length) return;
    const next = histIdx === null ? (dir === -1 ? h.length - 1 : null) : histIdx + dir;
    if (next === null || next >= h.length) {
      setHistIdx(null);
      setInput('');
    } else {
      const i = Math.max(0, next);
      setHistIdx(i);
      setInput(h[i]);
    }
  };

  const pressKey = (k: string) => {
    if (k === 'Tab') complete();
    else if (k === '↑') historyStep(-1);
    else if (k === '↓') historyStep(1);
    else setInput((v) => v + k);
    inputRef.current?.focus();
  };

  return (
    <div className={cn('grid gap-4', !props.compact && 'xl:grid-cols-[minmax(0,1fr)_300px]')}>
      <div className="min-w-0 space-y-2">
        <div
          ref={scrollRef}
          onClick={() => inputRef.current?.focus()}
          className="h-[340px] overflow-y-auto rounded-2xl border border-line bg-[#04100c] px-4 py-3 font-mono text-[13px] leading-relaxed text-emerald-100 sm:h-[400px]"
        >
          {lines.map((l, i) =>
            l.kind === 'cmd' ? (
              <div key={i} className="break-all whitespace-pre-wrap">
                <span className={l.prompt?.endsWith('#') ? 'text-rose-300' : 'text-emerald-400'}>{l.prompt}</span> <span className="text-white">{l.text}</span>
              </div>
            ) : (
              <div key={i} className={cn('break-all whitespace-pre-wrap', l.kind === 'err' ? 'text-rose-300' : l.kind === 'info' ? 'text-amber-300/80' : 'text-emerald-100/90')}>
                {l.text}
              </div>
            ),
          )}
          <div className="flex items-start gap-2">
            <span className={cn('shrink-0', shell.prompt.endsWith('#') ? 'text-rose-300' : 'text-emerald-400')}>{shell.prompt}</span>
            <input
              ref={inputRef}
              value={input}
              aria-label="Shell command"
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') submit();
                else if (e.key === 'Tab') {
                  e.preventDefault();
                  complete();
                } else if (e.key === 'ArrowUp') {
                  e.preventDefault();
                  historyStep(-1);
                } else if (e.key === 'ArrowDown') {
                  e.preventDefault();
                  historyStep(1);
                } else if (e.key === 'l' && e.ctrlKey) {
                  e.preventDefault();
                  setLines([]);
                }
              }}
              autoCapitalize="off"
              autoCorrect="off"
              autoComplete="off"
              spellCheck={false}
              className="min-w-0 flex-1 bg-transparent text-white caret-emerald-400 outline-none"
            />
          </div>
        </div>
        {isTouch && (
          <div className="flex gap-1 overflow-x-auto pb-1">
            {KEYS.map((k) => (
              <button key={k} type="button" onMouseDown={(e) => e.preventDefault()} onClick={() => pressKey(k)} className="shrink-0 rounded-lg border border-line bg-surface-2 px-3 py-1.5 font-mono text-sm text-ink">
                {k}
              </button>
            ))}
          </div>
        )}
        <div className="flex flex-wrap items-center gap-2 text-xs text-faint">
          <SquareTerminal className="h-3.5 w-3.5" /> A simulated Linux shell that runs inside the app. Nothing you type here touches your real computer.
          <span className="keyboard-hint">Tab completes, ↑ ↓ recall history.</span>
        </div>
      </div>

      <div className="space-y-3">
        <div className="rounded-2xl border border-line bg-surface-2/40 p-4 text-sm">
          <div className="mb-1 font-bold text-ink">{scenario.title}</div>
          <div className="text-ink-soft">
            <Markdown small>{scenario.intro}</Markdown>
          </div>
        </div>
        <div className="rounded-2xl border border-line p-4">
          <div className="mb-2 text-xs font-bold tracking-wide text-muted uppercase">Objectives</div>
          <ul className="space-y-1.5 text-sm">
            {scenario.objectives.map((o, i) => (
              <li key={o.id} className={cn('flex items-start gap-2', status[i] ? 'text-good-ink' : 'text-ink-soft')}>
                {status[i] ? <CircleCheck className="mt-0.5 h-4 w-4 shrink-0" /> : <Circle className="mt-0.5 h-4 w-4 shrink-0 text-faint" />}
                <Markdown small>{o.text}</Markdown>
              </li>
            ))}
          </ul>
          {allDone && <div className="mt-3 rounded-xl bg-emerald-500/10 px-3 py-2 text-sm font-semibold text-good-ink">All objectives complete. Nicely done!</div>}
        </div>
        <div className="flex flex-wrap gap-2">
          {hints < scenario.hints.length && (
            <Button size="sm" variant="ghost" onClick={() => setHints((h) => h + 1)}>
              <Lightbulb className="h-4 w-4" /> Hint {hints + 1}
            </Button>
          )}
          <Button size="sm" variant="ghost" onClick={reset}>
            <RotateCcw className="h-4 w-4" /> Reset machine
          </Button>
        </div>
        {scenario.hints.slice(0, hints).map((h, i) => (
          <div key={i} className="rounded-xl border border-amber-400/30 bg-amber-500/[0.07] px-3 py-2 text-sm">
            <Markdown small>{h}</Markdown>
          </div>
        ))}
      </div>
    </div>
  );
}
