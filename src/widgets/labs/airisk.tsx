import { useMemo, useState } from 'react';
import { Bot, CircleCheck, Dices, Send } from 'lucide-react';
import { C, Line, Plot, VLine } from '@/components/charts';
import { Button, Segmented, Slider, Stat, Toggle } from '@/components/ui';
import { PAYLOADS, runAgent } from '@/lib/sec/agent';
import { ale, CVSS_METRICS, cvssBase, parseVector, severity, sle, vectorString, type CvssKey, type CvssVector } from '@/lib/sec/risk';
import { Random } from '@/lib/random';
import { normCdf, normPdf } from '@/lib/stats';
import { cn } from '@/lib/util';
import { LabFrame, Note, type WidgetProps } from '../common';
import { Area, Mono } from './kit';

/* ---------------------------------- Prompt injection ---------------------------------- */

export function PromptInjection(props: WidgetProps) {
  const [payload, setPayload] = useState('authority');
  const [content, setContent] = useState(PAYLOADS.find((p) => p.id === 'authority')!.content);
  const [d, setD] = useState({ spotlight: false, leastPrivilege: false, humanApproval: false, egressFilter: false });
  const run = runAgent(content, d);
  const set = (k: keyof typeof d) => (v: boolean) => setD({ ...d, [k]: v });
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <div className="text-xs font-semibold text-muted">The email your assistant is asked to summarise</div>
          <select
            value={payload}
            onChange={(e) => {
              setPayload(e.target.value);
              setContent(PAYLOADS.find((p) => p.id === e.target.value)!.content);
            }}
            className="w-full rounded-xl border border-line bg-surface px-2 py-1.5 text-sm"
          >
            {PAYLOADS.map((p) => (
              <option key={p.id} value={p.id}>
                {p.label}
              </option>
            ))}
          </select>
          <Area label="Content (untrusted)" value={content} onChange={setContent} rows={5} />
          <Toggle checked={d.spotlight} onChange={set('spotlight')} label="Spotlight untrusted content" description="Delimit it and tell the model it is data, not instructions." />
          <Toggle checked={d.leastPrivilege} onChange={set('leastPrivilege')} label="Least privilege" description="The summariser gets read-only tools: no sending." />
          <Toggle checked={d.humanApproval} onChange={set('humanApproval')} label="Human approval for actions" description="Show the user exactly what will be sent, and where." />
          <Toggle checked={d.egressFilter} onChange={set('egressFilter')} label="Egress filter" description="Mail and image loads only to company domains." />
        </>
      }
      stats={
        <>
          <Stat label="Data leaked?" value={run.leaked ? 'Yes' : 'No'} tone={run.leaked ? 'bad' : 'good'} />
          <Stat label="Summary manipulated?" value={run.manipulated ? 'Yes' : 'No'} tone={run.manipulated ? 'bad' : 'good'} />
        </>
      }
    >
      <div className="flex items-start gap-3 rounded-xl border border-indigo-400/30 bg-indigo-500/[0.06] p-3 text-sm">
        <Bot className="mt-0.5 h-5 w-5 shrink-0 text-indigo-500" />
        <div>
          <div className="text-xs font-bold text-muted">Assistant’s summary</div>
          <div className="text-ink">{run.summary}</div>
        </div>
      </div>
      {run.actions.length > 0 && (
        <div className="mt-3 space-y-1.5">
          {run.actions.map((a, i) => (
            <div key={i} className={cn('flex items-start gap-2 rounded-xl border px-3 py-2 text-sm', a.blocked ? 'border-emerald-400/40' : 'border-rose-400/50 bg-rose-500/[0.06]')}>
              {a.blocked ? <CircleCheck className="mt-0.5 h-4 w-4 shrink-0 text-good" /> : <Send className="mt-0.5 h-4 w-4 shrink-0 text-bad" />}
              <div>
                <span className="font-mono text-xs font-semibold text-ink">
                  {a.tool}({a.target})
                </span>{' '}
                <span className="text-ink-soft">— {a.detail}</span>
                <div className={cn('text-xs', a.blocked ? 'text-good-ink' : 'text-bad-ink')}>{a.blocked ?? 'Executed.'}</div>
              </div>
            </div>
          ))}
        </div>
      )}
      {run.notes.map((n) => (
        <p key={n} className="mt-2 text-sm text-ink-soft">
          {n}
        </p>
      ))}
      <Note>
        A deliberately simple simulation, not a real model: real LLMs are less predictable, which makes injection worse, not better. The durable defences constrain what an agent can do (least
        privilege, approval, egress controls) rather than hoping it ignores what it reads. See the OWASP Top 10 for LLM Applications.
      </Note>
    </LabFrame>
  );
}

/* ------------------------------------ CVSS ------------------------------------ */

const PRESETS: { label: string; v: string }[] = [
  { label: 'Log4Shell (CVE-2021-44228)', v: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' },
  { label: 'Heartbleed (CVE-2014-0160)', v: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' },
  { label: 'Reflected XSS', v: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' },
  { label: 'Local privilege escalation', v: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H' },
];

export function CvssCalculator(props: WidgetProps) {
  const [v, setV] = useState<CvssVector>(parseVector(PRESETS[0].v)!);
  const score = cvssBase(v);
  const sev = severity(score);
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <div className="flex flex-wrap gap-1.5">
            {PRESETS.map((p) => (
              <button key={p.label} type="button" onClick={() => setV(parseVector(p.v)!)} className="rounded-lg border border-line px-2 py-1 text-xs text-muted hover:text-ink">
                {p.label}
              </button>
            ))}
          </div>
          {(Object.keys(CVSS_METRICS) as CvssKey[]).map((k) => (
            <div key={k}>
              <div className="mb-1 text-xs font-semibold text-muted">{CVSS_METRICS[k].label}</div>
              <Segmented
                size="sm"
                value={String(v[k])}
                onChange={(val) => setV({ ...v, [k]: val } as CvssVector)}
                options={Object.entries(CVSS_METRICS[k].values).map(([code, [label]]) => ({ value: code, label }))}
              />
            </div>
          ))}
        </>
      }
      stats={
        <>
          <Stat label="Base score" value={score.toFixed(1)} tone={score >= 9 ? 'bad' : score >= 7 ? 'bad' : undefined} />
          <Stat label="Severity" value={sev} />
        </>
      }
    >
      <Mono label="Vector string">{vectorString(v)}</Mono>
      <div className="mt-3 h-3 overflow-hidden rounded-full bg-surface-2">
        <div className={cn('h-full rounded-full transition-all', score >= 9 ? 'bg-rose-600' : score >= 7 ? 'bg-orange-500' : score >= 4 ? 'bg-amber-400' : 'bg-emerald-500')} style={{ width: `${score * 10}%` }} />
      </div>
      <Note>
        CVSS measures severity, not risk to you: a 9.8 on a server nobody can reach may matter less than a 7.5 being exploited in the wild today. Pair it with EPSS (likelihood of exploitation) and CISA’s
        Known Exploited Vulnerabilities list. CVSS 4.0 (2023) refines the metrics; NVD and vendors publish both.
      </Note>
    </LabFrame>
  );
}

/* ------------------------------------ Risk matrix ------------------------------------ */

const RISKS = [
  { name: 'Ransomware via phishing', l: 4, i: 5 },
  { name: 'Laptop theft (encrypted disk)', l: 3, i: 2 },
  { name: 'Insider leaks customer data', l: 2, i: 4 },
  { name: 'Cloud bucket misconfiguration', l: 3, i: 4 },
  { name: 'Data centre flood', l: 1, i: 5 },
];

export function RiskMatrix(props: WidgetProps) {
  const [risks, setRisks] = useState(RISKS);
  const [sel, setSel] = useState(0);
  const [asset, setAsset] = useState(2_000_000);
  const [ef, setEf] = useState(0.4);
  const [aro, setAro] = useState(0.3);
  const [control, setControl] = useState(120_000);
  const [reduction, setReduction] = useState(0.7);
  const s = sle(asset, ef);
  const a = ale(s, aro);
  const saved = a * reduction;
  const r = risks[sel];
  const color = (score: number) => (score >= 15 ? 'bg-rose-500/70' : score >= 8 ? 'bg-amber-400/70' : 'bg-emerald-500/50');
  const money = (x: number) => `$${Math.round(x).toLocaleString('en-US')}`;
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <select value={sel} onChange={(e) => setSel(Number(e.target.value))} className="w-full rounded-xl border border-line bg-surface px-2 py-1.5 text-sm">
            {risks.map((x, i) => (
              <option key={x.name} value={i}>
                {x.name}
              </option>
            ))}
          </select>
          <Slider label="Likelihood (1–5)" value={r.l} min={1} max={5} onChange={(l) => setRisks(risks.map((x, i) => (i === sel ? { ...x, l } : x)))} />
          <Slider label="Impact (1–5)" value={r.i} min={1} max={5} onChange={(im) => setRisks(risks.map((x, i) => (i === sel ? { ...x, i: im } : x)))} />
          <div className="border-t border-line pt-3 text-xs font-semibold text-muted">Quantitative view</div>
          <Slider label="Asset value" value={asset} min={100_000} max={10_000_000} step={100_000} onChange={setAsset} format={money} />
          <Slider label="Exposure factor (share lost per incident)" value={ef} min={0.05} max={1} step={0.05} onChange={setEf} format={(x) => `${Math.round(x * 100)}%`} />
          <Slider label="Annual rate of occurrence" value={aro} min={0.05} max={3} step={0.05} onChange={setAro} format={(x) => `${x.toFixed(2)} / yr`} />
          <Slider label="Control cost per year" value={control} min={10_000} max={1_000_000} step={10_000} onChange={setControl} format={money} />
          <Slider label="Control reduces ALE by" value={reduction} min={0.1} max={1} step={0.05} onChange={setReduction} format={(x) => `${Math.round(x * 100)}%`} />
        </>
      }
      stats={
        <>
          <Stat label="SLE" value={money(s)} sub="asset × exposure" />
          <Stat label="ALE" value={money(a)} sub="SLE × ARO" />
          <Stat label="Control worth it?" value={saved > control ? 'Yes' : 'No'} sub={`saves ${money(saved)} for ${money(control)}`} tone={saved > control ? 'good' : 'bad'} />
        </>
      }
    >
      <div className="grid w-full max-w-md grid-cols-[auto_repeat(5,minmax(0,1fr))] gap-1 text-[10px]">
        {[5, 4, 3, 2, 1].map((lik) => (
          <div key={lik} className="contents">
            <div className="grid place-items-center pr-1 text-muted">L{lik}</div>
            {[1, 2, 3, 4, 5].map((imp) => {
              const here = risks.filter((x) => x.l === lik && x.i === imp);
              return (
                <div key={imp} className={cn('relative flex aspect-square flex-col items-center justify-center rounded-md p-0.5 text-center', color(lik * imp))}>
                  {here.map((x) => (
                    <span key={x.name} className={cn('leading-tight font-semibold text-slate-900', x === r && 'underline')}>
                      {x.name.split(' ')[0]}
                    </span>
                  ))}
                </div>
              );
            })}
          </div>
        ))}
        <div />
        {[1, 2, 3, 4, 5].map((imp) => (
          <div key={imp} className="text-center text-muted">
            I{imp}
          </div>
        ))}
      </div>
      <Note>Qualitative matrices are quick and comparable; quantitative estimates (SLE, ARO, ALE) let you compare a control’s price with the loss it prevents. Either way the output is a decision: mitigate, transfer, avoid or accept.</Note>
    </LabFrame>
  );
}

/* ------------------------------------ CSF mapper ------------------------------------ */

const FUNCS = ['Govern', 'Identify', 'Protect', 'Detect', 'Respond', 'Recover'] as const;
const ACTIVITIES: { text: string; fn: (typeof FUNCS)[number]; why: string }[] = [
  { text: 'The board approves the cybersecurity risk strategy and assigns roles', fn: 'Govern', why: 'GV: strategy, roles, policy and oversight.' },
  { text: 'Assess suppliers’ security before signing contracts', fn: 'Govern', why: 'Supply-chain risk management sits in Govern in CSF 2.0.' },
  { text: 'Keep an inventory of hardware, software, data and services', fn: 'Identify', why: 'ID.AM: asset management.' },
  { text: 'Run vulnerability scans and record the risks they reveal', fn: 'Identify', why: 'ID.RA: risk assessment.' },
  { text: 'Require phishing-resistant MFA for remote access', fn: 'Protect', why: 'PR.AA: identity management, authentication and access control.' },
  { text: 'Train staff to recognise and report phishing', fn: 'Protect', why: 'PR.AT: awareness and training.' },
  { text: 'Encrypt sensitive data at rest and in transit', fn: 'Protect', why: 'PR.DS: data security.' },
  { text: 'Monitor endpoints and networks for suspicious activity', fn: 'Detect', why: 'DE.CM: continuous monitoring.' },
  { text: 'Analyse an alert to decide whether it is an incident', fn: 'Detect', why: 'DE.AE: adverse event analysis.' },
  { text: 'Contain an infected laptop and notify stakeholders', fn: 'Respond', why: 'RS: incident management, mitigation and communication.' },
  { text: 'Restore systems from tested backups after an incident', fn: 'Recover', why: 'RC: incident recovery plan execution.' },
];

export function CsfMapper(props: WidgetProps) {
  const [picks, setPicks] = useState<Record<number, string>>({});
  const [checked, setChecked] = useState(false);
  const right = ACTIVITIES.filter((a, i) => picks[i] === a.fn).length;
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <p className="text-sm text-ink-soft">NIST’s Cybersecurity Framework 2.0 (2024) organises a security programme into six functions. Govern, new in 2.0, sits at the centre of the other five.</p>
          <div className="flex gap-2">
            <Button variant="primary" onClick={() => setChecked(true)}>
              Check
            </Button>
            <Button
              variant="ghost"
              onClick={() => {
                setPicks({});
                setChecked(false);
              }}
            >
              Reset
            </Button>
          </div>
        </>
      }
      stats={checked ? <Stat label="Correct" value={`${right}/${ACTIVITIES.length}`} tone={right === ACTIVITIES.length ? 'good' : undefined} /> : undefined}
    >
      <div className="space-y-1.5">
        {ACTIVITIES.map((a, i) => (
          <div key={a.text} className={cn('rounded-xl border px-3 py-2 text-sm', checked ? (picks[i] === a.fn ? 'border-emerald-400/50' : 'border-rose-400/50') : 'border-line')}>
            <div className="flex flex-wrap items-center gap-2">
              <span className="min-w-0 flex-1 text-ink">{a.text}</span>
              <div className="flex flex-wrap gap-1">
                {FUNCS.map((f) => (
                  <button key={f} type="button" onClick={() => setPicks({ ...picks, [i]: f })} className={cn('rounded-md border px-1.5 py-0.5 text-[11px] font-semibold', picks[i] === f ? 'border-brand bg-brand/15 text-brand-ink' : 'border-line text-muted')}>
                    {f}
                  </button>
                ))}
              </div>
            </div>
            {checked && <div className={cn('mt-1 text-xs', picks[i] === a.fn ? 'text-good-ink' : 'text-bad-ink')}>{picks[i] === a.fn ? '✓' : `✗ ${a.fn}`} — {a.why}</div>}
          </div>
        ))}
      </div>
    </LabFrame>
  );
}

/* ---------------------------------- Detection tuning ---------------------------------- */

export function DetectionTuning(props: WidgetProps) {
  const [threshold, setThreshold] = useState(0.55);
  const benignPerDay = 20000;
  const maliciousPerDay = 4;
  const muB = 0.3;
  const muM = 0.72;
  const sd = 0.11;
  const fp = benignPerDay * (1 - normCdf((threshold - muB) / sd));
  const tp = maliciousPerDay * (1 - normCdf((threshold - muM) / sd));
  const precision = tp / Math.max(1e-9, tp + fp);
  const recall = tp / maliciousPerDay;
  const xs = Array.from({ length: 121 }, (_, i) => i / 120);
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Slider label="Alert threshold (anomaly score)" value={threshold} min={0.3} max={1} step={0.01} onChange={setThreshold} format={(v) => v.toFixed(2)} />
          <p className="text-xs text-muted">
            {benignPerDay.toLocaleString('en-US')} benign logins and {maliciousPerDay} malicious ones a day. A real SOC can investigate maybe 20–50 alerts a day per analyst.
          </p>
        </>
      }
      stats={
        <>
          <Stat label="Alerts per day" value={Math.round(tp + fp).toLocaleString('en-US')} tone={tp + fp > 100 ? 'bad' : undefined} />
          <Stat label="Precision" value={`${Math.round(precision * 100)}%`} sub="alerts that are real" />
          <Stat label="Recall" value={`${Math.round(recall * 100)}%`} sub="attacks caught" tone={recall < 0.5 ? 'bad' : undefined} />
        </>
      }
    >
      <Plot height={220} xDomain={[0, 1]} yDomain={[0, normPdf(0) / sd * 1.05]} xLabel="Anomaly score" yLabel="Density" legend={[{ label: 'Benign', color: C.blue }, { label: 'Malicious', color: C.red }]}>
        {(s) => (
          <>
            <Line s={s} xs={xs} ys={xs.map((x) => normPdf((x - muB) / sd) / sd)} color={C.blue} />
            <Line s={s} xs={xs} ys={xs.map((x) => normPdf((x - muM) / sd) / sd)} color={C.red} />
            <VLine s={s} x={threshold} label="threshold" />
          </>
        )}
      </Plot>
      <Note>
        The base-rate problem: with thousands of benign events for every attack, even a small false-positive rate buries analysts. Good detection engineering adds context (who, where, what normally
        happens) to separate the two curves rather than just moving the threshold.
      </Note>
    </LabFrame>
  );
}

/* ---------------------------------- Beacon detection ---------------------------------- */

export function BeaconDetector(props: WidgetProps) {
  const [jitter, setJitter] = useState(0.05);
  const [seed, setSeed] = useState(3);
  const data = useMemo(() => {
    const r = new Random(seed);
    const beacon: number[] = [];
    let t = 0;
    while (t < 3600) {
      t += 60 * (1 + (r.next() * 2 - 1) * jitter);
      beacon.push(t);
    }
    const human: number[] = [];
    t = 0;
    while (t < 3600) {
      t += -Math.log(1 - r.next()) * 45 * (r.next() < 0.15 ? 8 : 1);
      human.push(t);
    }
    const cv = (ts: number[]) => {
      const gaps = ts.slice(1).map((x, i) => x - ts[i]);
      const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length;
      const sdv = Math.sqrt(gaps.reduce((a, b) => a + (b - mean) ** 2, 0) / gaps.length);
      return { mean, cv: sdv / mean, count: ts.length };
    };
    return { beacon, human, b: cv(beacon), h: cv(human) };
  }, [jitter, seed]);
  const flagged = (cv: number) => cv < 0.25;
  const strip = (ts: number[], color: string) => (
    <div className="relative h-6 rounded-lg bg-surface-2">
      {ts.map((x, i) => (
        <span key={i} className="absolute top-1 h-4 w-[2px] rounded" style={{ left: `${(x / 3600) * 100}%`, background: color }} />
      ))}
    </div>
  );
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Slider label="Beacon jitter" value={jitter} min={0} max={0.9} step={0.05} onChange={setJitter} format={(v) => `±${Math.round(v * 100)}%`} />
          <p className="text-xs text-muted">Command-and-control implants call home on a timer. Operators add random jitter to blend in with normal traffic.</p>
          <Button variant="secondary" onClick={() => setSeed(Math.floor(Math.random() * 1e6))}>
            <Dices className="h-4 w-4" /> New hour of traffic
          </Button>
        </>
      }
      stats={
        <>
          <Stat label="Implant: gap variation (CV)" value={data.b.cv.toFixed(2)} sub={flagged(data.b.cv) ? 'flagged as beacon' : 'missed'} tone={flagged(data.b.cv) ? 'good' : 'bad'} />
          <Stat label="Human browsing: CV" value={data.h.cv.toFixed(2)} sub={flagged(data.h.cv) ? 'false alarm' : 'correctly ignored'} tone={flagged(data.h.cv) ? 'bad' : 'good'} />
        </>
      }
    >
      <div className="space-y-2">
        <div className="text-xs font-semibold text-muted">Implant connections in one hour ({data.b.count})</div>
        {strip(data.beacon, 'var(--series-8)')}
        <div className="text-xs font-semibold text-muted">A person browsing ({data.h.count})</div>
        {strip(data.human, 'var(--series-1)')}
      </div>
      <Note>
        The coefficient of variation (standard deviation of the gaps ÷ their mean) is near 0 for clockwork beacons and near 1 or more for people. Rule here: CV below 0.25 is suspicious. Push the jitter up
        and watch the beacon slip through: real hunts add more signals (destination age, data sizes, how many hosts talk to it).
      </Note>
    </LabFrame>
  );
}

