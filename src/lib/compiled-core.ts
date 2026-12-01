/**
 * The pure part of C/C++ support: the test harness and the verdict rules. No app imports, so the
 * exercise checker (scripts/check-exercises.mjs) runs exactly this code under Node.
 */
import type { CompiledLang, CompileResponse, OptLevel } from './godbolt';

export const COMPILER_SERVICE = 'Compiler Explorer (godbolt.org)';
export const PASS_MARKER = 'ALL TESTS PASSED';
const FAIL_PREFIX = 'TEST FAILED: ';

/**
 * Exercise tests run with AddressSanitizer and UndefinedBehaviorSanitizer by default, so a "fix"
 * that still overflows a buffer or overflows a signed integer fails loudly instead of passing by luck.
 */
export const DEFAULT_TEST_FLAGS = ['-g', '-fsanitize=address,undefined', '-fno-omit-frame-pointer'];
export const DEFAULT_TEST_OPT: OptLevel = '-O1';

const C_PRELUDE = `#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CY_CHECK(cond, msg) do { if (!(cond)) { printf("${FAIL_PREFIX}%s\\n", msg); fflush(stdout); exit(1); } } while (0)
#define CY_CLOSE(a, b, tol, msg) CY_CHECK(fabs((double)(a) - (double)(b)) <= (tol), msg)`;

const CPP_PRELUDE = `#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#define CY_CHECK(cond, msg) do { if (!(cond)) { std::printf("${FAIL_PREFIX}%s\\n", msg); std::fflush(stdout); std::exit(1); } } while (0)
#define CY_CLOSE(a, b, tol, msg) CY_CHECK(std::fabs(static_cast<double>(a) - static_cast<double>(b)) <= (tol), msg)`;

/**
 * Append the tests to the learner's code. Tests are plain statements; the harness wraps them in
 * `main()` and prints the pass marker if every check succeeds.
 */
export function withTests(code: string, tests: string, lang: CompiledLang = 'c'): string {
  const prelude = lang === 'cpp' ? CPP_PRELUDE : C_PRELUDE;
  const print = lang === 'cpp' ? 'std::printf' : 'printf';
  return `${code}\n\n/* ---------------- tests ---------------- */\n${prelude}\n\nint main(void) {\n${tests}\n    ${print}("${PASS_MARKER}\\n");\n    return 0;\n}\n`;
}

export interface CompiledVerdict {
  passed: boolean;
  /** 'service' = could not reach Compiler Explorer; 'build' = compile error; 'sanitizer' = ASan/UBSan caught a bug; 'test' = a check failed. */
  kind: 'pass' | 'service' | 'build' | 'runtime' | 'sanitizer' | 'test';
  message: string;
}

const tail = (text: string, lines = 12) => text.split('\n').filter(Boolean).slice(-lines).join('\n');

/** The most useful lines of a sanitizer report: the error, the access, the variable and the summary. */
export function sanitizerSummary(stderr: string): string | null {
  const lines = stderr.split('\n');
  const keep = lines.filter((l) => /ERROR: AddressSanitizer|runtime error:|^(READ|WRITE) of size|overflows this variable|underflows this variable|SUMMARY: (Address|UndefinedBehavior)Sanitizer/.test(l.trim()));
  return keep.length ? keep.map((l) => l.trim()).join('\n') : null;
}

export function judge(res: CompileResponse): CompiledVerdict {
  if (!res.ok) return { passed: false, kind: 'service', message: res.error ?? `${COMPILER_SERVICE} is unavailable.` };
  if (!res.buildOk) return { passed: false, kind: 'build', message: tail(res.diagnostics) || 'The code did not compile.' };
  if (res.timedOut) return { passed: false, kind: 'runtime', message: 'The program timed out. Look for an infinite loop or very large inputs.' };
  const sanitizer = sanitizerSummary(res.stderr);
  if (sanitizer) return { passed: false, kind: 'sanitizer', message: sanitizer };
  const failed = res.stdout.split('\n').find((l) => l.startsWith(FAIL_PREFIX));
  if (failed) return { passed: false, kind: 'test', message: failed.slice(FAIL_PREFIX.length) };
  if (res.exitCode !== 0) return { passed: false, kind: 'runtime', message: `The program exited with code ${res.exitCode}${res.stderr ? `:\n${tail(res.stderr, 6)}` : '.'}` };
  if (!res.stdout.includes(PASS_MARKER)) return { passed: false, kind: 'runtime', message: 'The tests did not finish.' };
  return { passed: true, kind: 'pass', message: 'All tests passed' };
}
