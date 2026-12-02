import { useMemo, useState } from 'react';
import { ArrowRight, RotateCcw, StepForward } from 'lucide-react';
import { Button, Stat, Toggle } from '@/components/ui';
import { evaluateIam, frameLayout, initAsm, parseAsm, parseInputBytes, shortestPath, smash, stepAsm, WIN_ADDR, type AdEdge, type IamStatement } from '@/lib/sec/systems';
import { cn } from '@/lib/util';
import { LabFrame, Note, type WidgetProps } from '../common';
import { Area, Field, Mono } from './kit';

/* ------------------------------------ Stack smash ------------------------------------ */

const REGION_CLS: Record<string, string> = { 'buf[16]': 'bg-sky-500/15', 'stack canary': 'bg-amber-500/20', 'saved RBP': 'bg-violet-500/20', 'return address': 'bg-rose-500/20' };
const WIN_LE = WIN_ADDR.toString(16).padStart(6, '0').match(/../g)!.reverse().map((b) => `\\x${b}`).join('') + '\\x00'.repeat(5);

export function StackSmash(props: WidgetProps) {
  const [input, setInput] = useState('A'.repeat(12));
  const [canary, setCanary] = useState(false);
  const [aslr, setAslr] = useState(false);
  const [nx, setNx] = useState(true);
  const layout = frameLayout(canary);
  const bytes = [...parseInputBytes(input), 0];
  const total = layout.reduce((n, r) => n + r.size, 0);
  const out = smash(input, { canary, aslr, nx });
  const pad = (n: number) => 'A'.repeat(n);
  const retOffset = layout.find((r) => r.name === 'return address')!.start;
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Field label="Input copied with strcpy(buf, input)  (\xNN for raw bytes)" value={input} onChange={setInput} />
          <div className="flex flex-wrap gap-1.5">
            <button type="button" onClick={() => setInput(pad(12))} className="rounded-lg border border-line px-2 py-1 font-mono text-[11px] text-muted">12 × A</button>
            <button type="button" onClick={() => setInput(pad(20))} className="rounded-lg border border-line px-2 py-1 font-mono text-[11px] text-muted">20 × A</button>
            <button type="button" onClick={() => setInput(pad(40))} className="rounded-lg border border-line px-2 py-1 font-mono text-[11px] text-muted">40 × A</button>
            <button type="button" onClick={() => setInput(pad(retOffset) + WIN_LE)} className="rounded-lg border border-line px-2 py-1 font-mono text-[11px] text-muted">
              padding + address of win()
            </button>
          </div>
          <Toggle checked={canary} onChange={setCanary} label="Stack canary" description="A secret value checked before the function returns." />
          <Toggle checked={aslr} onChange={setAslr} label="ASLR + PIE" description="Code addresses are randomised every run." />
          <Toggle checked={nx} onChange={setNx} label="NX / DEP" description="The stack is not executable." />
        </>
      }
      stats={
        <>
          <Stat label="Bytes written" value={`${bytes.length} into 16`} tone={bytes.length > 16 ? 'bad' : 'good'} />
          <Stat label="Outcome" value={{ ok: 'Normal return', canary: 'Aborted', crash: 'Crash', hijack: 'Hijacked!', aslr: 'Crash (ASLR)', nx: 'Crash (NX)' }[out.result]} tone={out.result === 'hijack' ? 'bad' : out.result === 'ok' ? 'good' : undefined} />
        </>
      }
    >
      <div className="text-xs text-muted">The stack frame of vulnerable() — lower addresses on the left; strcpy writes left to right.</div>
      <div className="mt-2 space-y-1.5">
        {layout.map((r) => (
          <div key={r.name} className="flex items-center gap-2">
            <span className="w-28 shrink-0 text-right text-xs font-semibold text-ink-soft">{r.name}</span>
            <div className="flex flex-wrap gap-[2px]">
              {Array.from({ length: r.size }, (_, k) => {
                const i = r.start + k;
                const written = i < bytes.length;
                return (
                  <span key={k} className={cn('grid h-6 w-6 place-items-center rounded font-mono text-[10px]', REGION_CLS[r.name], written && r.name !== 'buf[16]' && 'ring-2 ring-rose-500', written ? 'text-ink' : 'text-faint')}>
                    {written ? bytes[i].toString(16).padStart(2, '0') : '··'}
                  </span>
                );
              })}
            </div>
          </div>
        ))}
      </div>
      {bytes.length > total && <div className="mt-2 text-xs text-bad-ink">…and {bytes.length - total} more bytes beyond this frame.</div>}
      <div className={cn('mt-3 rounded-xl p-3 text-sm', out.result === 'hijack' ? 'bg-rose-500/10 text-ink' : out.result === 'ok' ? 'bg-emerald-500/10 text-ink' : 'bg-amber-500/10 text-ink')}>{out.message}</div>
      <Note>
        A simulation of a classic x86-64 frame (win() at 0x{WIN_ADDR.toString(16)} in a non-PIE binary). Modern compilers enable canaries, NX and PIE by default, which is why real exploits chain several bugs. The
        root fix is a bounded copy, or a memory-safe language.
      </Note>
    </LabFrame>
  );
}

/* ------------------------------------ Heap UAF ------------------------------------ */

const UAF_STEPS = [
  { code: 'struct session *s = malloc(32);', heap: { A: 'session { user: "guest", is_admin: 0 }' }, free: [] as string[], note: 'The allocator hands out chunk A for the session object.' },
  { code: 'logout(s);   // calls free(s)', heap: { A: '(freed)' }, free: ['A'], note: 'Chunk A goes on the free list for its size. The pointer s still holds A’s address: it is now dangling.' },
  { code: 'char *note = malloc(32);  strcpy(note, attacker_input);', heap: { A: 'note: "AAAAAAAAAAAAAAAA\\x01…"' }, free: [], note: 'A new 32-byte allocation reuses chunk A (free lists are last-in, first-out), and the attacker fills it.' },
  { code: 'if (s->is_admin) grant_admin();', heap: { A: 'note bytes, read through s → is_admin = 1' }, free: [], note: 'The old pointer reads the attacker’s bytes as a session: is_admin is now 1.' },
];

export function HeapUaf(props: WidgetProps) {
  const [step, setStep] = useState(0);
  const [nulled, setNulled] = useState(false);
  const cur = UAF_STEPS[step];
  const blocked = nulled && step === 3;
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <div className="flex gap-2">
            <Button variant="primary" onClick={() => setStep((s) => Math.min(3, s + 1))} disabled={step >= 3}>
              Next line <ArrowRight className="h-4 w-4" />
            </Button>
            <Button variant="ghost" onClick={() => setStep(0)}>
              <RotateCcw className="h-4 w-4" /> Reset
            </Button>
          </div>
          <Toggle checked={nulled} onChange={setNulled} label="Set s = NULL after free" description="The use then crashes safely instead of reading attacker data." />
        </>
      }
      stats={<Stat label="Privilege" value={step === 3 ? (blocked ? 'Crash (NULL), no admin' : 'Admin granted!') : 'guest'} tone={step === 3 ? (blocked ? 'good' : 'bad') : undefined} />}
    >
      <Mono label="Program">
        {UAF_STEPS.map((s, i) => `${i === step ? '▶ ' : '  '}${s.code}`).join('\n')}
      </Mono>
      <div className="mt-3 grid gap-2 sm:grid-cols-2">
        <div className="rounded-xl border border-line p-3 text-sm">
          <div className="text-xs font-bold text-muted">Heap chunk A (32 bytes)</div>
          <div className="font-mono text-ink">{blocked ? '(s is NULL: segmentation fault, safely)' : cur.heap.A}</div>
        </div>
        <div className="rounded-xl border border-line p-3 text-sm">
          <div className="text-xs font-bold text-muted">Free list (32-byte chunks)</div>
          <div className="font-mono text-ink">{cur.free.length ? cur.free.join(' → ') : '(empty)'}</div>
        </div>
      </div>
      <p className="mt-3 text-sm text-ink-soft">{cur.note}</p>
      <Note>Use-after-free bugs are among the most exploited vulnerability classes in browsers and kernels. Mitigations make them harder (hardened allocators, memory tagging), but memory-safe languages remove them.</Note>
    </LabFrame>
  );
}

/* ------------------------------------ Asm stepper ------------------------------------ */

const CRACKME = `check_pin:
  mov ecx, 0              ; i = 0
  mov eax, 0              ; total = 0
loop:
  movzx edx, byte [pin+ecx]
  xor edx, 0x2a           ; scramble each byte
  add eax, edx
  inc ecx
  cmp ecx, 4
  jne loop                ; four digits
  cmp eax, 0x64           ; is the total 100?
  jne fail
  mov eax, 1              ; correct PIN
  ret
fail:
  mov eax, 0
  ret`;

export function AsmStepper(props: WidgetProps) {
  const prog = useMemo(() => parseAsm(CRACKME), []);
  const [pin, setPin] = useState('1234');
  const [st, setSt] = useState(initAsm());
  const memory = { pin: [...pin.padEnd(4, '0').slice(0, 4)].map((c) => c.charCodeAt(0)) };
  const step = () => setSt((s) => stepAsm(prog, s, memory));
  const run = () => {
    let s = initAsm();
    while (!s.halted && s.steps < 500) s = stepAsm(prog, s, memory);
    setSt(s);
  };
  const hex = (v: number) => `0x${(v >>> 0).toString(16)}`;
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Field
            label="PIN to test (4 characters)"
            value={pin}
            onChange={(v) => {
              setPin(v.slice(0, 4));
              setSt(initAsm());
            }}
          />
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" onClick={step} disabled={st.halted}>
              <StepForward className="h-4 w-4" /> Step
            </Button>
            <Button variant="secondary" onClick={run}>
              Run to ret
            </Button>
            <Button variant="ghost" onClick={() => setSt(initAsm())}>
              Reset
            </Button>
          </div>
          <p className="text-xs text-muted">Reverse it: each byte is XORed with 0x2a and summed, and the total must equal 0x64 (100). Can you find a PIN without guessing?</p>
        </>
      }
      stats={
        <>
          <Stat label="eax (return value)" value={hex(st.regs.eax)} tone={st.halted ? (st.regs.eax === 1 ? 'good' : 'bad') : undefined} sub={st.halted ? (st.regs.eax === 1 ? 'access granted' : 'wrong PIN') : undefined} />
          <Stat label="Flags" value={`ZF=${st.zf ? 1 : 0} SF=${st.sf ? 1 : 0}`} />
          <Stat label="Instructions run" value={st.steps} />
        </>
      }
    >
      <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_200px]">
        <pre className="overflow-x-auto rounded-xl border border-line bg-[var(--cy-code-bg)] py-2 font-mono text-[12.5px] leading-6">
          {prog.map((l, i) => (
            <div key={i} className={cn('px-3', i === st.ip && !st.halted && 'bg-brand/20')}>
              {l.text}
            </div>
          ))}
        </pre>
        <div className="space-y-1 rounded-xl border border-line p-3 font-mono text-sm">
          {['eax', 'ecx', 'edx'].map((r) => (
            <div key={r} className="flex justify-between">
              <span className="text-muted">{r}</span>
              <span className="text-ink">
                {hex(st.regs[r])} <span className="text-faint">({st.regs[r]})</span>
              </span>
            </div>
          ))}
          <div className="pt-2 text-xs text-muted">pin bytes: {memory.pin.map((b) => hex(b)).join(' ')}</div>
        </div>
      </div>
      <Note>This is how crackmes and real reverse-engineering start: read the comparison, work backwards from the value it wants. Digit characters are bytes 0x30–0x39, so digit ^ 0x2a lands between 0x12 and 0x1f.</Note>
    </LabFrame>
  );
}

/* ------------------------------------ IAM policy ------------------------------------ */

const DEFAULT_POLICY = JSON.stringify(
  {
    Version: '2012-10-17',
    Statement: [
      { Sid: 'ReadReports', Effect: 'Allow', Action: ['s3:GetObject', 's3:ListBucket'], Resource: ['arn:aws:s3:::reports', 'arn:aws:s3:::reports/*'] },
      { Sid: 'NoDeleteWithoutMfa', Effect: 'Deny', Action: 's3:DeleteObject', Resource: '*', Condition: { Bool: { 'aws:MultiFactorAuthPresent': false } } },
      { Sid: 'AdminFromOfficeOnly', Effect: 'Allow', Action: 'ec2:*', Resource: '*', Condition: { IpAddress: { 'aws:SourceIp': '10.0.0.0/8' } } },
    ],
  },
  null,
  2,
);

const REQUESTS = [
  { action: 's3:GetObject', resource: 'arn:aws:s3:::reports/q4.pdf' },
  { action: 's3:PutObject', resource: 'arn:aws:s3:::reports/q4.pdf' },
  { action: 's3:DeleteObject', resource: 'arn:aws:s3:::reports/q4.pdf' },
  { action: 's3:GetObject', resource: 'arn:aws:s3:::payroll/may.csv' },
  { action: 'ec2:TerminateInstances', resource: 'arn:aws:ec2:us-east-1:111122223333:instance/i-0abc' },
  { action: 'iam:CreateUser', resource: '*' },
];

export function IamPolicy(props: WidgetProps) {
  const [text, setText] = useState(DEFAULT_POLICY);
  const [mfa, setMfa] = useState(false);
  const [office, setOffice] = useState(false);
  let statements: IamStatement[] | null = null;
  let error = '';
  try {
    const parsed = JSON.parse(text);
    statements = Array.isArray(parsed.Statement) ? parsed.Statement : [parsed.Statement];
  } catch (e) {
    error = (e as Error).message;
  }
  const ctx = { mfa, sourceIp: office ? '10.20.30.40' : '203.0.113.50' };
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Area label="Identity policy (JSON)" value={text} onChange={setText} rows={14} />
          <Toggle checked={mfa} onChange={setMfa} label="Signed in with MFA" />
          <Toggle checked={office} onChange={setOffice} label="Calling from the office network (10.0.0.0/8)" />
        </>
      }
    >
      {error ? (
        <div className="rounded-xl bg-rose-500/10 p-3 text-sm text-bad-ink">Invalid JSON: {error}</div>
      ) : (
        <div className="space-y-1.5">
          {REQUESTS.map((r) => {
            const d = evaluateIam(statements!, { ...r, context: ctx });
            return (
              <div key={r.action + r.resource} className="flex flex-wrap items-center gap-2 rounded-xl border border-line px-3 py-2 text-sm">
                <span className="font-mono text-xs text-ink">{r.action}</span>
                <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-muted">{r.resource}</span>
                <span className={cn('rounded-full px-2 py-0.5 text-xs font-bold', d.decision === 'Allow' ? 'bg-emerald-500/15 text-good-ink' : d.decision === 'ExplicitDeny' ? 'bg-rose-500/15 text-bad-ink' : 'bg-surface-2 text-muted')}>
                  {d.decision === 'ImplicitDeny' ? 'Implicit deny' : d.decision === 'ExplicitDeny' ? `Denied by ${d.by?.Sid ?? 'a Deny'}` : `Allowed by ${d.by?.Sid ?? 'an Allow'}`}
                </span>
              </div>
            );
          })}
        </div>
      )}
      <Note>
        The core rule of AWS IAM evaluation: an explicit Deny anywhere wins; otherwise an Allow is needed; with no matching statement, the answer is no. (Real accounts add more layers: service control
        policies, permission boundaries, resource policies and session policies.)
      </Note>
    </LabFrame>
  );
}

/* ------------------------------------ AD attack paths ------------------------------------ */

const AD_EDGES: AdEdge[] = [
  { from: 'alice (phished)', to: 'WS01', kind: 'CanRDP' },
  { from: 'WS01', to: 'carol', kind: 'HasSession', fix: 'tiering' },
  { from: 'carol', to: 'Domain Admins', kind: 'MemberOf' },
  { from: 'alice (phished)', to: 'Helpdesk', kind: 'MemberOf' },
  { from: 'Helpdesk', to: 'bob', kind: 'ForceChangePassword', fix: 'delegation' },
  { from: 'bob', to: 'SQL01', kind: 'AdminTo' },
  { from: 'SQL01', to: 'svc_sql', kind: 'HasSession' },
  { from: 'alice (phished)', to: 'svc_sql', kind: 'Kerberoastable', fix: 'gmsa' },
  { from: 'svc_sql', to: 'IT Admins', kind: 'MemberOf', fix: 'svcgroups' },
  { from: 'IT Admins', to: 'Domain Admins', kind: 'GenericAll', fix: 'acl' },
];

const FIXES = [
  { id: 'tiering', label: 'Tier 0 admins never log on to workstations', note: 'Removes carol’s cached credentials from WS01.' },
  { id: 'delegation', label: 'Helpdesk can’t reset privileged-adjacent accounts', note: 'Scopes the password-reset delegation.' },
  { id: 'gmsa', label: 'svc_sql uses a gMSA (long random password)', note: 'A Kerberoasted ticket can no longer be cracked.' },
  { id: 'svcgroups', label: 'Remove svc_sql from IT Admins', note: 'Service accounts get only what the service needs.' },
  { id: 'acl', label: 'Remove IT Admins’ GenericAll on Domain Admins', note: 'Fixes a dangerous permission someone granted years ago.' },
];

export function AdAttackPath(props: WidgetProps) {
  const [fixed, setFixed] = useState<string[]>([]);
  const edges = AD_EDGES.filter((e) => !e.fix || !fixed.includes(e.fix));
  const path = shortestPath(edges, 'alice (phished)', 'Domain Admins');
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <div className="text-xs font-semibold text-muted">Remediations</div>
          {FIXES.map((f) => (
            <Toggle key={f.id} checked={fixed.includes(f.id)} onChange={(v) => setFixed(v ? [...fixed, f.id] : fixed.filter((x) => x !== f.id))} label={f.label} description={f.note} />
          ))}
        </>
      }
      stats={<Stat label="Shortest path to Domain Admins" value={path ? `${path.length} hops` : 'None left'} tone={path ? 'bad' : 'good'} />}
    >
      {path ? (
        <ol className="space-y-1.5">
          {path.map((e, i) => (
            <li key={i} className="flex flex-wrap items-center gap-2 rounded-xl border border-line px-3 py-2 text-sm">
              <span className="font-semibold text-ink">{e.from}</span>
              <span className="rounded bg-rose-500/15 px-1.5 font-mono text-[11px] text-bad-ink">{e.kind}</span>
              <ArrowRight className="h-3.5 w-3.5 text-faint" />
              <span className="font-semibold text-ink">{e.to}</span>
            </li>
          ))}
        </ol>
      ) : (
        <div className="rounded-xl bg-emerald-500/10 p-3 text-sm font-semibold text-good-ink">No path from the phished user to Domain Admins remains.</div>
      )}
      <Mono label="All relationships in this toy domain" className="mt-3">
        {AD_EDGES.map((e) => `${e.from} -[${e.kind}]-> ${e.to}${e.fix && fixed.includes(e.fix) ? '   (removed)' : ''}`).join('\n')}
      </Mono>
      <Note>“Defenders think in lists, attackers think in graphs.” Tools like BloodHound map these relationships in real domains. Fixing the one edge every path shares is worth more than a hundred random fixes.</Note>
    </LabFrame>
  );
}

/* ------------------------------------ Kerberos flow ------------------------------------ */

const KERB = [
  { msg: 'AS-REQ: alice → KDC', detail: 'Alice proves she knows her password by encrypting a timestamp with a key derived from it (pre-authentication).', attack: 'Without pre-authentication, anyone can request this and crack the reply offline: AS-REP roasting.' },
  { msg: 'AS-REP: KDC → alice', detail: 'Returns a Ticket-Granting Ticket (TGT), encrypted with the krbtgt account’s key, plus a session key for Alice.', attack: 'Steal the krbtgt key and you can forge TGTs for anyone: a golden ticket. That is why responders reset krbtgt twice.' },
  { msg: 'TGS-REQ: alice → KDC', detail: 'Alice presents her TGT and asks for a ticket to a service, such as MSSQLSvc/sql01.', attack: 'Any user can ask for a ticket to any service with an SPN.' },
  { msg: 'TGS-REP: KDC → alice', detail: 'Returns a service ticket encrypted with the service account’s key.', attack: 'Kerberoasting: that ticket is encrypted with a key derived from the service account’s password, so weak service passwords crack offline. Defence: long random passwords (gMSA), AES only, and alert on unusual 4769 requests.' },
  { msg: 'AP-REQ: alice → service', detail: 'Alice presents the service ticket; the service decrypts it with its own key and learns who she is (from the PAC).', attack: 'Steal a service account’s key and you can forge tickets to that one service: a silver ticket, which never touches the KDC.' },
];

export function KerberosFlow(props: WidgetProps) {
  const [step, setStep] = useState(0);
  const [attacks, setAttacks] = useState(false);
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <div className="flex gap-2">
            <Button variant="primary" onClick={() => setStep((s) => Math.min(KERB.length, s + 1))} disabled={step >= KERB.length}>
              Next message <ArrowRight className="h-4 w-4" />
            </Button>
            <Button variant="ghost" onClick={() => setStep(0)}>
              Reset
            </Button>
          </div>
          <Toggle checked={attacks} onChange={setAttacks} label="Show the attacks at each step" />
        </>
      }
    >
      <ol className="space-y-2">
        {KERB.slice(0, step).map((k, i) => (
          <li key={i} className="animate-rise rounded-xl border border-line px-3 py-2 text-sm">
            <div className="font-mono text-xs font-bold text-ink">{k.msg}</div>
            <div className="text-ink-soft">{k.detail}</div>
            {attacks && <div className="mt-1 rounded-lg bg-rose-500/10 px-2 py-1 text-xs text-ink">⚔ {k.attack}</div>}
          </li>
        ))}
      </ol>
      <Note>Kerberos never sends passwords over the network: it hands out tickets encrypted with keys derived from them. Most Active Directory attacks abuse how those tickets are requested, cracked or forged.</Note>
    </LabFrame>
  );
}

