/**
 * Desktop entry point for C and C++: requests go from the main process, so the renderer keeps its
 * strict CSP and never talks to the network itself. The logic lives in src/lib/godbolt.ts, shared
 * with the mobile apps.
 */
import { net } from 'electron';
import { compileOnGodbolt, type CompileResponse } from '../src/lib/godbolt';

export function compileCode(request: unknown): Promise<CompileResponse> {
  return compileOnGodbolt((url, init) => net.fetch(url, init), request);
}
