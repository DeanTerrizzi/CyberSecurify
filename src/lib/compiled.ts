/**
 * C and C++ support: code is compiled and run on Compiler Explorer (godbolt.org). The request logic
 * is in ./godbolt.ts (shared by the desktop main process and the mobile apps). Nothing is sent until
 * the learner opts in, which is stored as `settings.compilerExplorer`.
 */
import { compileRemote } from './platform';

export type { CompiledLang, CompileRequest, CompileResponse, CompilerFamily, OptLevel } from './godbolt';
import type { CompiledLang, CompileResponse, CompilerFamily, OptLevel } from './godbolt';
import { DEFAULT_TEST_FLAGS } from './compiled-core';

export { COMPILER_SERVICE, DEFAULT_TEST_FLAGS, DEFAULT_TEST_OPT, judge, PASS_MARKER, sanitizerSummary, withTests, type CompiledVerdict } from './compiled-core';

export interface RunOptions {
  lang?: CompiledLang;
  compiler?: CompilerFamily;
  opt?: OptLevel;
  flags?: string[];
  stdin?: string;
}

export function runCompiled(source: string, opts: RunOptions = {}): Promise<CompileResponse> {
  return compileRemote({ source, mode: 'run', lang: opts.lang ?? 'c', compiler: opts.compiler, opt: opts.opt, flags: opts.flags, stdin: opts.stdin });
}

export function compiledAssembly(source: string, opts: Omit<RunOptions, 'stdin'> = {}): Promise<CompileResponse> {
  return compileRemote({ source, mode: 'asm', lang: opts.lang ?? 'c', compiler: opts.compiler, opt: opts.opt, flags: opts.flags });
}

/** Flags for an exercise: its own `flags` header if present, otherwise the sanitizer defaults. */
export function exerciseFlags(flags: string[] | undefined): string[] {
  return flags && flags.length ? flags : DEFAULT_TEST_FLAGS;
}
