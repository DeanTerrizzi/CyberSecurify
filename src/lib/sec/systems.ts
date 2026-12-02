/** Models behind the systems labs: a stack frame, a tiny x86 interpreter, AD attack paths and cloud IAM. */
import { inSubnet, parseIPv4 } from './net';

/* --------------------------------- Stack overflow --------------------------------- */

export const WIN_ADDR = 0x401196;
export const BUF_SIZE = 16;

/** Parse input with \xNN escapes into bytes (strcpy also writes a terminating NUL). */
export function parseInputBytes(s: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) {
    const m = s.slice(i).match(/^\\x([0-9a-fA-F]{2})/);
    if (m) {
      out.push(parseInt(m[1], 16));
      i += 3;
    } else out.push(s.charCodeAt(i) & 0xff);
  }
  return out;
}

export interface FrameRegion {
  name: string;
  start: number;
  size: number;
}

export function frameLayout(canary: boolean): FrameRegion[] {
  const regions: FrameRegion[] = [{ name: 'buf[16]', start: 0, size: BUF_SIZE }];
  let off = BUF_SIZE;
  if (canary) {
    regions.push({ name: 'stack canary', start: off, size: 8 });
    off += 8;
  }
  regions.push({ name: 'saved RBP', start: off, size: 8 });
  off += 8;
  regions.push({ name: 'return address', start: off, size: 8 });
  return regions;
}

export interface SmashOutcome {
  written: number;
  overwrote: string[];
  result: 'ok' | 'canary' | 'crash' | 'hijack' | 'aslr' | 'nx';
  message: string;
  newReturn?: number;
}

export function smash(input: string, opts: { canary: boolean; aslr: boolean; nx: boolean }): SmashOutcome {
  const bytes = [...parseInputBytes(input), 0];
  const layout = frameLayout(opts.canary);
  const overwrote = layout.filter((r) => r.name !== 'buf[16]' && bytes.length > r.start).map((r) => r.name);
  const ret = layout.find((r) => r.name === 'return address')!;
  if (bytes.length <= BUF_SIZE) return { written: bytes.length, overwrote, result: 'ok', message: 'Fits in the buffer. The function returns normally.' };
  if (opts.canary) return { written: bytes.length, overwrote, result: 'canary', message: '*** stack smashing detected ***: terminated. The canary changed, so the program aborted before using the corrupted return address.' };
  if (bytes.length <= ret.start) return { written: bytes.length, overwrote, result: 'crash', message: 'Overwrote the saved frame pointer: the program limps on and crashes later. Corrupted, but not controlled.' };
  // Read the (possibly partial) little-endian return address; bytes past the input keep the original value.
  const original = [0x2d, 0x12, 0x40, 0, 0, 0, 0, 0];
  let big = 0n;
  for (let i = 7; i >= 0; i--) {
    const b = ret.start + i < bytes.length ? bytes[ret.start + i] : original[i];
    big = (big << 8n) | BigInt(b);
  }
  // Exact for the comparisons below; the hex string keeps all 64 bits for the message.
  const addr = Number(big);
  const hex = big.toString(16);
  if (big === BigInt(WIN_ADDR)) {
    if (opts.aslr) return { written: bytes.length, overwrote, result: 'aslr', newReturn: addr, message: 'With ASLR (and a position-independent executable), win() is somewhere else this run: the jump lands in unmapped memory and the program crashes.' };
    return { written: bytes.length, overwrote, result: 'hijack', newReturn: addr, message: 'Control flow hijacked: the function "returned" into win(). In a real exploit this is where the attacker’s code or a ROP chain takes over.' };
  }
  if (big >= 0x7ffe00000000n && big < 0x800000000000n) {
    return opts.nx
      ? { written: bytes.length, overwrote, result: 'nx', newReturn: addr, message: 'Jumped to the stack, but NX/DEP marks the stack non-executable: segmentation fault instead of shellcode.' }
      : { written: bytes.length, overwrote, result: 'hijack', newReturn: addr, message: 'Jumped into the buffer on an executable stack: injected shellcode would run. This is why NX exists.' };
  }
  return { written: bytes.length, overwrote, result: 'crash', newReturn: addr, message: `Segmentation fault: the function returned to 0x${hex}, which isn’t valid code. The attacker controls where execution goes, but not yet to anywhere useful.` };
}

/* ------------------------------- Tiny x86 interpreter ------------------------------- */

export interface AsmState {
  regs: Record<string, number>;
  zf: boolean;
  sf: boolean;
  ip: number;
  halted: boolean;
  steps: number;
}

export interface AsmLine {
  label?: string;
  op: string;
  args: string[];
  text: string;
}

export function parseAsm(src: string): AsmLine[] {
  const lines: AsmLine[] = [];
  let pending: string | undefined;
  for (const raw of src.split('\n')) {
    const line = raw.replace(/;.*$/, '').trim();
    if (!line) continue;
    const lm = line.match(/^(\w+):\s*(.*)$/);
    if (lm) {
      pending = lm[1];
      if (!lm[2]) continue;
    }
    const body = lm ? lm[2] : line;
    const [op, ...rest] = body.split(/\s+/);
    const args = rest.join(' ').split(',').map((a) => a.trim()).filter(Boolean);
    lines.push({ label: pending, op: op.toLowerCase(), args, text: raw.replace(/;.*$/, '').trimEnd() });
    pending = undefined;
  }
  return lines;
}

const REGS = ['eax', 'ebx', 'ecx', 'edx', 'esi', 'edi'];

export function initAsm(): AsmState {
  return { regs: Object.fromEntries(REGS.map((r) => [r, 0])), zf: false, sf: false, ip: 0, halted: false, steps: 0 };
}

/** Execute one instruction. `memory` maps labels to byte arrays (e.g. the input). */
export function stepAsm(prog: AsmLine[], st: AsmState, memory: Record<string, number[]>): AsmState {
  if (st.halted || st.ip >= prog.length) return { ...st, halted: true };
  const s: AsmState = { ...st, regs: { ...st.regs }, steps: st.steps + 1 };
  const ins = prog[s.ip];
  const val = (a: string): number => {
    if (a in s.regs) return s.regs[a];
    const mem = a.match(/^byte\s*\[(\w+)\s*\+\s*(\w+)\]$/);
    if (mem) return memory[mem[1]]?.[val(mem[2])] ?? 0;
    return a.startsWith('0x') ? parseInt(a, 16) : Number(a);
  };
  const setFlags = (r: number) => {
    const v = r | 0;
    s.zf = v === 0;
    s.sf = v < 0;
  };
  const jump = (label: string) => {
    const t = prog.findIndex((l) => l.label === label);
    s.ip = t >= 0 ? t : prog.length;
  };
  const [a, b] = ins.args;
  s.ip++;
  switch (ins.op) {
    case 'mov':
    case 'movzx':
      s.regs[a] = val(b) | 0;
      break;
    case 'add':
      s.regs[a] = (s.regs[a] + val(b)) | 0;
      setFlags(s.regs[a]);
      break;
    case 'sub':
      s.regs[a] = (s.regs[a] - val(b)) | 0;
      setFlags(s.regs[a]);
      break;
    case 'xor':
      s.regs[a] = (s.regs[a] ^ val(b)) | 0;
      setFlags(s.regs[a]);
      break;
    case 'and':
      s.regs[a] = s.regs[a] & val(b);
      setFlags(s.regs[a]);
      break;
    case 'or':
      s.regs[a] = s.regs[a] | val(b);
      setFlags(s.regs[a]);
      break;
    case 'inc':
      s.regs[a] = (s.regs[a] + 1) | 0;
      setFlags(s.regs[a]);
      break;
    case 'dec':
      s.regs[a] = (s.regs[a] - 1) | 0;
      setFlags(s.regs[a]);
      break;
    case 'cmp':
      setFlags(val(a) - val(b));
      break;
    case 'test':
      setFlags(val(a) & val(b));
      break;
    case 'jmp':
      jump(a);
      break;
    case 'je':
    case 'jz':
      if (s.zf) jump(a);
      break;
    case 'jne':
    case 'jnz':
      if (!s.zf) jump(a);
      break;
    case 'jl':
      if (s.sf) jump(a);
      break;
    case 'jge':
      if (!s.sf) jump(a);
      break;
    case 'jg':
      if (!s.sf && !s.zf) jump(a);
      break;
    case 'jle':
      if (s.sf || s.zf) jump(a);
      break;
    case 'ret':
      s.halted = true;
      break;
    default:
      throw new Error(`Unsupported instruction: ${ins.op}`);
  }
  return s;
}

export function runAsm(prog: AsmLine[], memory: Record<string, number[]>, limit = 10_000): AsmState {
  let st = initAsm();
  while (!st.halted && st.steps < limit) st = stepAsm(prog, st, memory);
  return st;
}

/* ------------------------------ Active Directory graph ------------------------------ */

export interface AdEdge {
  from: string;
  to: string;
  kind: 'MemberOf' | 'AdminTo' | 'HasSession' | 'CanRDP' | 'ForceChangePassword' | 'GenericAll' | 'Kerberoastable';
  /** The remediation that removes this edge. */
  fix?: string;
}

/** Breadth-first search: the shortest chain of edges from a start node to a target node. */
export function shortestPath(edges: AdEdge[], start: string, target: string): AdEdge[] | null {
  const prev = new Map<string, AdEdge>();
  const seen = new Set([start]);
  const queue = [start];
  while (queue.length) {
    const n = queue.shift()!;
    if (n === target) {
      const path: AdEdge[] = [];
      let cur = target;
      while (cur !== start) {
        const e = prev.get(cur)!;
        path.unshift(e);
        cur = e.from;
      }
      return path;
    }
    for (const e of edges) {
      if (e.from === n && !seen.has(e.to)) {
        seen.add(e.to);
        prev.set(e.to, e);
        queue.push(e.to);
      }
    }
  }
  return null;
}

/* ------------------------------------ Cloud IAM ------------------------------------ */

export interface IamStatement {
  Sid?: string;
  Effect: 'Allow' | 'Deny';
  Action: string | string[];
  Resource: string | string[];
  Condition?: Record<string, Record<string, string | string[] | boolean>>;
}

export interface IamRequest {
  action: string;
  resource: string;
  context: { mfa: boolean; sourceIp: string };
}

/** IAM wildcard match: `*` is any run of characters, `?` one character. Actions are case-insensitive; resource ARNs are case-sensitive. */
const wild = (pattern: string, value: string, ignoreCase = false) => new RegExp(`^${pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`, ignoreCase ? 'i' : '').test(value);
const arr = <T,>(x: T | T[]) => (Array.isArray(x) ? x : [x]);

function conditionHolds(cond: IamStatement['Condition'], ctx: IamRequest['context']): boolean {
  if (!cond) return true;
  return Object.entries(cond).every(([op, kv]) =>
    Object.entries(kv).every(([key, want]) => {
      if (key === 'aws:MultiFactorAuthPresent') return op === 'Bool' ? String(ctx.mfa) === String(want) : true;
      if (key === 'aws:SourceIp') {
        const ip = parseIPv4(ctx.sourceIp);
        const inAny = arr(want as string | string[]).some((c) => {
          const [net, bits] = String(c).split('/');
          const n = parseIPv4(net);
          return ip !== null && n !== null && inSubnet(ip, n, Number(bits ?? 32));
        });
        return op === 'IpAddress' ? inAny : op === 'NotIpAddress' ? !inAny : true;
      }
      return true;
    }),
  );
}

/**
 * AWS's core logic for identity policies: an explicit Deny anywhere wins; otherwise any matching Allow
 * allows; otherwise the request is implicitly denied.
 */
export function evaluateIam(statements: IamStatement[], req: IamRequest): { decision: 'Allow' | 'ExplicitDeny' | 'ImplicitDeny'; by?: IamStatement } {
  const matching = statements.filter((s) => arr(s.Action).some((a) => wild(a, req.action, true)) && arr(s.Resource).some((r) => wild(r, req.resource)) && conditionHolds(s.Condition, req.context));
  const deny = matching.find((s) => s.Effect === 'Deny');
  if (deny) return { decision: 'ExplicitDeny', by: deny };
  const allow = matching.find((s) => s.Effect === 'Allow');
  if (allow) return { decision: 'Allow', by: allow };
  return { decision: 'ImplicitDeny' };
}
