import { useCallback, useEffect, useState } from 'react';
import { Binary, Bug, CircleCheck, CircleX, Cpu, Eye, Lightbulb, LoaderCircle, RotateCcw, ShieldCheck, Terminal, WifiOff } from 'lucide-react';
import type { CodeExercise as Exercise } from '@/content/types';
import {
  compiledAssembly,
  COMPILER_SERVICE,
  DEFAULT_TEST_OPT,
  exerciseFlags,
  judge,
  PASS_MARKER,
  runCompiled,
  withTests,
  type CompiledVerdict,
  type CompileResponse,
} from '@/lib/compiled';
import { celebrate, playSound } from '@/lib/fx';
import { cn } from '@/lib/util';
import { useProgress } from '@/store/progress';
import { CodeEditor } from './CodeEditor';
import { Markdown } from './Markdown';
import { Badge, Button } from './ui';

const draftKey = (id: string) => `cy-code:${id}`;

function loadDraft(id: string, fallback: string) {
  try {
    return localStorage.getItem(draftKey(id)) ?? fallback;
  } catch {
    return fallback;
  }
}

export const langLabel = (lang: Exercise['lang']) => (lang === 'cpp' ? 'C++' : lang === 'c' ? 'C' : 'Python');

/** Ask once before any C or C++ leaves the machine. */
export function CompilerConsentCard({ onAllow, onCancel }: { onAllow: () => void; onCancel: () => void }) {
  return (
    <div className="animate-rise mt-3 rounded-2xl border border-sky-400/40 bg-sky-500/[0.07] p-4">
      <div className="flex items-start gap-3">
        <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-sky-500" />
        <div className="min-w-0 text-sm text-ink-soft">
          <div className="font-semibold text-ink">Run C on {COMPILER_SERVICE}?</div>
          <p className="mt-1">
            C and C++ are compiled and run by Compiler Explorer, a free public service, so your code is sent to godbolt.org each time you run it. It needs an internet
            connection. The programs in these exercises only demonstrate bugs in your own code; nothing is aimed at any other system. Python and the labs always run locally.
            You can change this any time in Settings.
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button size="sm" variant="primary" onClick={onAllow}>
              Allow and run
            </Button>
            <Button size="sm" variant="ghost" onClick={onCancel}>
              Not now
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}

/** Compiler output, program output and (optionally) the generated assembly. */
export function CompiledOutput({ res, running, hideMarker }: { res: CompileResponse | null; running: boolean; hideMarker?: boolean }) {
  if (!res && !running) return null;
  const stdout = res && hideMarker ? res.stdout.split('\n').filter((l) => l !== PASS_MARKER && !l.startsWith('TEST FAILED: ')).join('\n').trim() : res?.stdout.trim();
  return (
    <div className="mt-3 overflow-hidden rounded-2xl border border-line bg-[var(--cy-code-bg)]">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 border-b border-line px-3.5 py-2 text-xs font-semibold text-muted">
        <Terminal className="h-3.5 w-3.5" /> {res?.asm !== undefined ? 'Assembly' : 'Output'}
        {res?.compiler && <span className="font-normal text-faint">· {res.compiler}</span>}
        {res?.flags && <span className="font-mono font-normal text-faint">{res.flags}</span>}
        {res?.execMs !== undefined && <span className="ml-auto font-normal text-faint">{res.execMs} ms</span>}
      </div>
      <pre className="max-h-80 overflow-auto px-4 py-3 font-mono text-[0.8rem] leading-relaxed whitespace-pre text-ink-soft">
        {running && <span className="text-faint">Compiling on Compiler Explorer…</span>}
        {res && !res.ok && (
          <span className="inline-flex items-center gap-1.5 text-bad-ink">
            <WifiOff className="h-3.5 w-3.5" /> {res.error}
          </span>
        )}
        {res?.ok && res.diagnostics && <span className={res.buildOk ? 'text-warn' : 'text-bad-ink'}>{`${res.diagnostics}\n`}</span>}
        {res?.ok && res.asm !== undefined && res.buildOk && res.asm}
        {res?.ok && res.asm === undefined && res.buildOk && (stdout || <span className="text-faint">(no output)</span>)}
        {res?.ok && res.stderr && <span className="text-bad-ink">{`\n${res.stderr}`}</span>}
      </pre>
    </div>
  );
}

function verdictTitle(v: CompiledVerdict) {
  if (v.passed) return 'All tests passed! 🎉';
  switch (v.kind) {
    case 'build':
      return 'Compilation failed';
    case 'test':
      return 'A test failed';
    case 'sanitizer':
      return 'A sanitizer caught a memory or undefined-behaviour bug';
    default:
      return 'The program crashed';
  }
}

export function CompiledExercise({ exercise, onPass, compactHeader }: { exercise: Exercise; onPass?: () => void; compactHeader?: boolean }) {
  const passed = useProgress((s) => Boolean(s.exercises[exercise.id]));
  const passExercise = useProgress((s) => s.passExercise);
  const allowed = useProgress((s) => s.settings.compilerExplorer);
  const setSettings = useProgress((s) => s.setSettings);
  const [code, setCode] = useState(() => loadDraft(exercise.id, exercise.starter));
  const [running, setRunning] = useState<'test' | 'asm' | null>(null);
  const [pending, setPending] = useState<'test' | 'asm' | null>(null);
  const [res, setRes] = useState<CompileResponse | null>(null);
  const [verdict, setVerdict] = useState<CompiledVerdict | null>(null);
  const [showHint, setShowHint] = useState(false);
  const [showSolution, setShowSolution] = useState(false);
  const lang = exercise.lang === 'cpp' ? 'cpp' : 'c';
  const flags = exerciseFlags(exercise.flags);

  useEffect(() => {
    const t = setTimeout(() => {
      try {
        if (code === exercise.starter) localStorage.removeItem(draftKey(exercise.id));
        else localStorage.setItem(draftKey(exercise.id), code);
      } catch {
        /* storage unavailable */
      }
    }, 400);
    return () => clearTimeout(t);
  }, [code, exercise.id, exercise.starter]);

  const perform = useCallback(
    async (action: 'test' | 'asm') => {
      if (running) return;
      setRunning(action);
      setRes(null);
      if (action === 'test') setVerdict(null);
      const out =
        action === 'test'
          ? await runCompiled(withTests(code, exercise.tests, lang), { lang, opt: DEFAULT_TEST_OPT, flags })
          : await compiledAssembly(code, { lang, opt: '-O2' });
      setRunning(null);
      setRes(out);
      if (action !== 'test') return;
      const v = judge(out);
      setVerdict(v);
      if (v.passed) {
        playSound('complete');
        if (!passed) celebrate('small');
        passExercise(exercise.id);
        onPass?.();
      } else if (v.kind !== 'service') {
        playSound('wrong');
      }
    },
    [code, exercise.id, exercise.tests, flags, lang, onPass, passExercise, passed, running],
  );

  const request = (action: 'test' | 'asm') => {
    if (allowed) void perform(action);
    else setPending(action);
  };

  return (
    <div data-cy="exercise" className="my-8 rounded-3xl border border-line bg-surface p-5">
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <div className="grid h-9 w-9 place-items-center rounded-xl bg-gradient-to-br from-sky-500 to-indigo-600 text-white">
          <Cpu className="h-5 w-5" />
        </div>
        <div className="min-w-0 flex-1 basis-[calc(100%-3rem)] sm:basis-auto">
          {!compactHeader && <div className="text-xs font-bold tracking-wide text-brand-ink uppercase">{langLabel(exercise.lang)} exercise</div>}
          <div className="font-display text-lg font-bold text-ink">{exercise.title}</div>
        </div>
        {passed && (
          <Badge tone="good">
            <CircleCheck className="h-3.5 w-3.5" /> Passed
          </Badge>
        )}
        <Badge tone="info">{lang === 'cpp' ? 'C++23' : 'C17'} · Compiler Explorer</Badge>
      </div>
      {exercise.prompt && (
        <div className="mb-4">
          <Markdown small>{exercise.prompt}</Markdown>
        </div>
      )}
      <CodeEditor value={code} onChange={setCode} onRun={() => request('test')} language={lang} />
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button variant="primary" onClick={() => request('test')} disabled={running !== null}>
          {running === 'test' ? <LoaderCircle className="h-4 w-4 animate-spin" /> : <CircleCheck className="h-4 w-4" />} Compile & test
        </Button>
        <Button variant="secondary" onClick={() => request('asm')} disabled={running !== null} title="See the x86-64 assembly the compiler generates at -O2">
          {running === 'asm' ? <LoaderCircle className="h-4 w-4 animate-spin" /> : <Binary className="h-4 w-4" />} Show assembly
        </Button>
        <div className="ml-auto flex flex-wrap gap-1">
          {exercise.hint && (
            <Button size="sm" variant="ghost" onClick={() => setShowHint((v) => !v)}>
              <Lightbulb className="h-4 w-4" /> Hint
            </Button>
          )}
          <Button size="sm" variant="ghost" onClick={() => setCode(exercise.starter)} title="Reset to starter code">
            <RotateCcw className="h-4 w-4" /> Reset
          </Button>
          {exercise.solution && (
            <Button size="sm" variant="ghost" onClick={() => setShowSolution((v) => !v)}>
              <Eye className="h-4 w-4" /> {showSolution ? 'Hide' : 'Solution'}
            </Button>
          )}
        </div>
      </div>
      <div className="mt-1 text-xs text-faint">
        Tests compile with GCC 15 at {DEFAULT_TEST_OPT} {flags.join(' ')}.<span className="keyboard-hint"> Tip: ⌘/Ctrl + Enter compiles and tests.</span>
      </div>

      {pending && (
        <CompilerConsentCard
          onAllow={() => {
            setSettings({ compilerExplorer: true });
            const action = pending;
            setPending(null);
            void perform(action);
          }}
          onCancel={() => setPending(null)}
        />
      )}

      {showHint && exercise.hint && (
        <div className="animate-rise mt-3 rounded-xl border border-amber-400/30 bg-amber-500/[0.07] px-4 py-3">
          <Markdown small>{exercise.hint}</Markdown>
        </div>
      )}

      <CompiledOutput res={res} running={running !== null} hideMarker />

      {verdict && verdict.kind !== 'service' && (
        <div
          className={cn(
            'animate-rise mt-3 flex items-start gap-3 rounded-xl border px-4 py-3',
            verdict.passed ? 'border-emerald-400/40 bg-emerald-500/[0.08]' : 'border-rose-400/40 bg-rose-500/[0.07]',
          )}
        >
          {verdict.passed ? (
            <CircleCheck className="mt-0.5 h-5 w-5 shrink-0 text-good" />
          ) : verdict.kind === 'sanitizer' ? (
            <Bug className="mt-0.5 h-5 w-5 shrink-0 text-bad" />
          ) : (
            <CircleX className="mt-0.5 h-5 w-5 shrink-0 text-bad" />
          )}
          <div className="min-w-0 text-sm">
            <div className={cn('font-bold', verdict.passed ? 'text-good-ink' : 'text-bad-ink')}>{verdictTitle(verdict)}</div>
            {!verdict.passed && verdict.kind !== 'build' && <pre className="mt-1 font-mono text-xs whitespace-pre-wrap text-ink-soft">{verdict.message}</pre>}
          </div>
        </div>
      )}

      {showSolution && exercise.solution && (
        <div className="animate-rise mt-4">
          <div className="mb-2 flex items-center justify-between">
            <span className="text-sm font-semibold text-muted">Reference solution</span>
            <Button size="sm" variant="ghost" onClick={() => setCode(exercise.solution)}>
              Load into editor
            </Button>
          </div>
          <CodeEditor value={exercise.solution} readOnly language={lang} minHeight="80px" />
        </div>
      )}
    </div>
  );
}
