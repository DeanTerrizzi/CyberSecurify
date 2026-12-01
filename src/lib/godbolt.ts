/**
 * Compiles (and optionally runs) C and C++ on Compiler Explorer (https://godbolt.org).
 *
 * Shared by the desktop app (the Electron main process passes its `net.fetch`) and the mobile apps
 * (which call `fetch` directly — godbolt.org allows cross-origin requests). Nothing here touches the
 * DOM or Node APIs. The learner opts in before the first request; see `settings.compilerExplorer`.
 *
 * Security lessons need to switch hardening on and off (sanitizers, stack protector), so requests
 * may carry extra compiler flags — but only flags from a fixed allowlist, so nothing surprising is
 * ever sent.
 */

const API = 'https://godbolt.org/api/compiler';

export type CompiledLang = 'c' | 'cpp';
export type CompilerFamily = 'gcc' | 'clang';
export type OptLevel = '-O0' | '-O1' | '-O2' | '-O3';

export const COMPILERS: Record<CompiledLang, Record<CompilerFamily, { id: string; name: string }>> = {
  c: {
    gcc: { id: 'cg152', name: 'x86-64 GCC 15.2 (C)' },
    clang: { id: 'cclang2010', name: 'x86-64 Clang 20.1 (C)' },
  },
  cpp: {
    gcc: { id: 'g152', name: 'x86-64 GCC 15.2' },
    clang: { id: 'clang2010', name: 'x86-64 Clang 20.1' },
  },
};

/** Language standard and Compiler Explorer language name for each language. */
const LANG = {
  c: { std: '-std=c17', ce: 'c' },
  cpp: { std: '-std=c++23', ce: 'c++' },
} as const;

/**
 * Flags a lesson may switch on or off. Anything else in a request is dropped.
 * Sanitizers make memory bugs visible; the stack-protector and fortify flags show what hardening does.
 */
export const ALLOWED_FLAGS = [
  '-fsanitize=address',
  '-fsanitize=undefined',
  '-fsanitize=address,undefined',
  '-fno-omit-frame-pointer',
  '-fno-stack-protector',
  '-fstack-protector',
  '-fstack-protector-strong',
  '-fstack-protector-all',
  '-D_FORTIFY_SOURCE=2',
  '-D_FORTIFY_SOURCE=3',
  '-ftrivial-auto-var-init=zero',
  '-ftrivial-auto-var-init=pattern',
  '-fwrapv',
  '-ftrapv',
  '-Wall',
  '-Wextra',
  '-Wformat',
  '-Wformat-security',
  '-Wconversion',
  '-Werror',
  '-g',
  '-pthread',
  '-lm',
] as const;
const ALLOWED = new Set<string>(ALLOWED_FLAGS);

const OPT_LEVELS = new Set(['-O0', '-O1', '-O2', '-O3']);
const MAX_SOURCE = 64 * 1024;
const MAX_STDIN = 16 * 1024;
const TIMEOUT_MS = 45_000;

export interface CompileRequest {
  source: string;
  mode: 'run' | 'asm';
  lang?: CompiledLang;
  compiler?: CompilerFamily;
  opt?: OptLevel;
  /** Extra flags; only entries in ALLOWED_FLAGS are used. */
  flags?: string[];
  stdin?: string;
}

export interface CompileResponse {
  /** False when the service could not be reached or rejected the request. */
  ok: boolean;
  error?: string;
  compiler: string;
  buildOk: boolean;
  /** Compiler warnings and errors. */
  diagnostics: string;
  stdout: string;
  stderr: string;
  exitCode: number | null;
  timedOut: boolean;
  execMs?: number;
  asm?: string;
  /** The flags actually used, for display. */
  flags?: string;
}

type FetchLike = (url: string, init: { method: string; headers: Record<string, string>; body: string; signal: AbortSignal }) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

const ANSI = /\u001b\[[0-9;]*[A-Za-z]/g;

function joinLines(lines: unknown): string {
  if (!Array.isArray(lines)) return '';
  return lines
    .map((l) => (l && typeof l === 'object' && 'text' in l ? String((l as { text: unknown }).text ?? '') : ''))
    .join('\n')
    .replace(ANSI, '');
}

export function compileFailure(compiler: string, error: string): CompileResponse {
  return { ok: false, error, compiler, buildOk: false, diagnostics: '', stdout: '', stderr: '', exitCode: null, timedOut: false };
}

/** Keep only allowlisted flags, without duplicates, in a stable order. */
export function sanitizeFlags(flags: unknown): string[] {
  if (!Array.isArray(flags)) return [];
  const out: string[] = [];
  for (const f of flags) if (typeof f === 'string' && ALLOWED.has(f) && !out.includes(f)) out.push(f);
  return out;
}

export function buildArguments(lang: CompiledLang, opt: string, flags: string[], mode: 'run' | 'asm'): string {
  const parts: string[] = [LANG[lang].std, opt, ...flags];
  if (mode === 'run' && lang === 'cpp' && !parts.includes('-pthread')) parts.push('-pthread');
  return parts.join(' ');
}

function requestBody(source: string, lang: CompiledLang, mode: 'run' | 'asm', args: string, stdin: string) {
  return mode === 'run'
    ? {
        source,
        options: {
          userArguments: args,
          executeParameters: { args: [], stdin },
          compilerOptions: { executorRequest: true },
          filters: { execute: true },
          tools: [],
          libraries: [],
        },
        lang: LANG[lang].ce,
        allowStoreCodeDebug: false,
      }
    : {
        source,
        options: {
          userArguments: args,
          compilerOptions: { skipAsm: false, executorRequest: false },
          filters: { binary: false, commentOnly: true, demangle: true, directives: true, execute: false, intel: true, labels: true, libraryCode: false, trim: false },
          tools: [],
          libraries: [],
        },
        lang: LANG[lang].ce,
        allowStoreCodeDebug: false,
      };
}

/** Validate the request, call Compiler Explorer with the given fetch implementation, and normalise the answer. */
export async function compileOnGodbolt(fetchImpl: FetchLike, raw: unknown): Promise<CompileResponse> {
  const req = (raw ?? {}) as Partial<CompileRequest>;
  const lang: CompiledLang = req.lang === 'cpp' ? 'cpp' : 'c';
  const compiler = COMPILERS[lang][req.compiler === 'clang' ? 'clang' : 'gcc'];
  if (typeof req.source !== 'string' || !req.source.trim()) return compileFailure(compiler.name, 'There is no code to compile.');
  if (req.source.length > MAX_SOURCE) return compileFailure(compiler.name, 'That program is too large to send (64 KB limit).');
  const mode = req.mode === 'asm' ? 'asm' : 'run';
  const opt = typeof req.opt === 'string' && OPT_LEVELS.has(req.opt) ? req.opt : '-O2';
  const flags = sanitizeFlags(req.flags);
  const args = buildArguments(lang, opt, flags, mode);
  const stdin = typeof req.stdin === 'string' ? req.stdin.slice(0, MAX_STDIN) : '';

  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<'timeout'>((resolve) => {
    timer = setTimeout(() => {
      controller.abort();
      resolve('timeout');
    }, TIMEOUT_MS);
  });

  try {
    const request = fetchImpl(`${API}/${compiler.id}/compile`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(requestBody(req.source, lang, mode, args, stdin)),
      signal: controller.signal,
    });
    const res = await Promise.race([request, timeout]);
    if (res === 'timeout') return compileFailure(compiler.name, 'Compiler Explorer took too long to respond. Please try again.');
    if (res.status === 429) return compileFailure(compiler.name, 'Compiler Explorer is busy right now (rate limited). Try again in a minute.');
    if (!res.ok) return compileFailure(compiler.name, `Compiler Explorer returned an error (HTTP ${res.status}).`);
    const d = (await res.json()) as Record<string, unknown>;

    if (mode === 'asm') {
      return {
        ok: true,
        compiler: compiler.name,
        buildOk: d.code === 0,
        diagnostics: [joinLines(d.stdout), joinLines(d.stderr)].filter(Boolean).join('\n'),
        stdout: '',
        stderr: '',
        exitCode: null,
        timedOut: Boolean(d.timedOut),
        asm: joinLines(d.asm),
        flags: args,
      };
    }

    const build = (d.buildResult ?? {}) as Record<string, unknown>;
    const buildOk = build.code === 0;
    const execMs = Number(d.execTime);
    return {
      ok: true,
      compiler: compiler.name,
      buildOk,
      diagnostics: [joinLines(build.stdout), joinLines(build.stderr)].filter(Boolean).join('\n'),
      stdout: buildOk ? joinLines(d.stdout) : '',
      stderr: buildOk ? joinLines(d.stderr) : '',
      exitCode: Boolean(d.didExecute) && typeof d.code === 'number' ? d.code : null,
      timedOut: Boolean(d.timedOut),
      execMs: Number.isFinite(execMs) ? execMs : undefined,
      flags: args,
    };
  } catch {
    return compileFailure(compiler.name, controller.signal.aborted ? 'Compiler Explorer took too long to respond. Please try again.' : 'Could not reach Compiler Explorer. Check your internet connection.');
  } finally {
    clearTimeout(timer);
  }
}
