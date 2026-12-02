import { useMemo, useState } from 'react';
import { Bars, C, Plot } from '@/components/charts';
import { Segmented, Slider, Stat, Toggle } from '@/components/ui';
import { caesar, chiSquared, crackCaesar, crackVigenere, ENGLISH_FREQ, guessKeyLength, indexOfCoincidence, letterCounts, vigenere } from '@/lib/sec/classical';
import { bitDistance, md5, sha256, toHex } from '@/lib/sec/hash';
import { modPow } from '@/lib/sec/numbers';
import { crackSeconds, estimateStrength, humanTime, SCENARIOS } from '@/lib/sec/password';
import { cn } from '@/lib/util';
import { LabFrame, Note, num, str, type WidgetProps } from '../common';
import { Area, Field, Mono } from './kit';

const SAMPLE =
  'Defenders think in lists. Attackers think in graphs. As long as this is true, attackers win. The best security teams learn to think like both, test their own assumptions, and keep careful notes about everything they find.';

/* ---------------------------------- Cipher cracker ---------------------------------- */

function FreqChart({ text, highlight }: { text: string; highlight?: boolean }) {
  const counts = letterCounts(text);
  const n = Math.max(1, counts.reduce((a, b) => a + b, 0));
  const freq = counts.map((c) => c / n);
  const max = Math.max(0.13, ...freq);
  return (
    <Plot
      height={170}
      xDomain={[0, 26]}
      yDomain={[0, max]}
      xTickValues={[0.5, 4.5, 8.5, 13.5, 18.5, 25.5]}
      xFormat={(v) => String.fromCharCode(65 + Math.floor(v))}
      yFormat={(v) => `${Math.round(v * 100)}%`}
      legend={[
        { label: 'This text', color: highlight ? C.orange : C.blue },
        { label: 'English', color: 'var(--cy-faint)' },
      ]}
    >
      {(s) => (
        <>
          <Bars s={s} bars={ENGLISH_FREQ.map((f, i) => ({ x0: i, x1: i + 1, y: f }))} color="var(--cy-line-strong)" opacity={0.7} />
          <Bars s={s} bars={freq.map((f, i) => ({ x0: i + 0.2, x1: i + 0.8, y: f }))} color={highlight ? C.orange : C.blue} />
        </>
      )}
    </Plot>
  );
}

export function CipherCracker(props: WidgetProps) {
  const [mode, setMode] = useState<'caesar' | 'vigenere'>((str(props, 'mode', 'caesar') as 'caesar') ?? 'caesar');
  const [plain, setPlain] = useState(SAMPLE);
  const [shift, setShift] = useState(7);
  const [key, setKey] = useState('SHELL');
  const cipher = mode === 'caesar' ? caesar(plain, shift) : vigenere(plain, key);
  const cracked = useMemo(() => (mode === 'caesar' ? crackCaesar(cipher) : null), [cipher, mode]);
  const vig = useMemo(() => (mode === 'vigenere' ? { guess: guessKeyLength(cipher), crack: crackVigenere(cipher) } : null), [cipher, mode]);

  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Segmented value={mode} onChange={setMode} options={[{ value: 'caesar', label: 'Caesar' }, { value: 'vigenere', label: 'Vigenère' }]} />
          <Area label="Plaintext" value={plain} onChange={setPlain} rows={5} />
          {mode === 'caesar' ? <Slider label="Shift (the key)" value={shift} min={0} max={25} onChange={setShift} /> : <Field label="Key (letters)" value={key} onChange={(v) => setKey(v.replace(/[^a-zA-Z]/g, '').toUpperCase())} />}
        </>
      }
      stats={
        mode === 'caesar' && cracked ? (
          <>
            <Stat label="Recovered shift" value={cracked.shift} tone={cracked.shift === shift ? 'good' : 'bad'} />
            <Stat label="Keys tried" value="26" sub="all of them" />
          </>
        ) : vig ? (
          <>
            <Stat label="Guessed key length" value={vig.guess.length} tone={vig.guess.length === key.length ? 'good' : undefined} />
            <Stat label="Recovered key" value={<span className="font-mono">{vig.crack.key}</span>} tone={vig.crack.key === key ? 'good' : undefined} />
            <Stat label="IoC of ciphertext" value={indexOfCoincidence(cipher).toFixed(3)} sub="English ≈ 0.066, random ≈ 0.038" />
          </>
        ) : null
      }
    >
      <Mono label="Ciphertext (what an eavesdropper sees)">{cipher}</Mono>
      <div className="mt-3">
        <div className="mb-1 text-xs font-semibold text-muted">Letter frequencies of the ciphertext</div>
        <FreqChart text={cipher} highlight />
      </div>
      {mode === 'caesar' && cracked && (
        <div className="mt-3">
          <div className="mb-1 text-xs font-semibold text-muted">Chi-squared distance from English for each shift (lowest wins)</div>
          <Plot height={140} xDomain={[0, 26]} yDomain={[0, Math.max(...cracked.scores.filter(Number.isFinite)) * 1.05]} xFormat={(v) => String(Math.floor(v))} xTickValues={[0.5, 5.5, 10.5, 15.5, 20.5, 25.5]}>
            {(s) => <Bars s={s} bars={cracked.scores.map((y, i) => ({ x0: i, x1: i + 1, y }))} color={(_, i) => (i === cracked.shift ? C.green : 'var(--cy-line-strong)')} />}
          </Plot>
          <Mono label={`Decrypted with shift ${cracked.shift}`} className="mt-2">
            {cracked.plaintext}
          </Mono>
        </div>
      )}
      {vig && (
        <div className="mt-3">
          <div className="mb-1 text-xs font-semibold text-muted">Average index of coincidence when the text is split into columns of each key length</div>
          <Plot height={140} xDomain={[0.5, vig.guess.iocs.length + 0.5]} yDomain={[0.03, 0.08]} xFormat={(v) => String(Math.round(v))} yFormat={(v) => v.toFixed(3)}>
            {(s) => <Bars s={s} base={0.03} bars={vig.guess.iocs.map((y, i) => ({ x0: i + 0.6, x1: i + 1.4, y }))} color={(_, i) => (i + 1 === vig.guess.length ? C.green : 'var(--cy-line-strong)')} />}
          </Plot>
          <Mono label={`Decrypted with recovered key "${vig.crack.key}"`} className="mt-2">
            {vig.crack.plaintext}
          </Mono>
        </div>
      )}
      <Note>
        {mode === 'caesar'
          ? 'Only 26 keys exist, and the letter frequencies survive encryption unchanged, just shifted. Short messages can fool the statistics: try a one-sentence plaintext.'
          : 'Each column of the ciphertext is a Caesar cipher. The index of coincidence finds the key length; frequency analysis then cracks each column. Shorter texts and longer keys make this harder.'}
      </Note>
    </LabFrame>
  );
}

/* ---------------------------------- Hash avalanche ---------------------------------- */

export function HashAvalanche(props: WidgetProps) {
  const [a, setA] = useState('Pay Alice $100');
  const [b, setB] = useState('Pay Alice $900');
  const [algo, setAlgo] = useState<'sha256' | 'md5'>('sha256');
  const h = algo === 'sha256' ? sha256 : md5;
  const ha = h(a);
  const hb = h(b);
  const bits = ha.length * 8;
  const diff = bitDistance(ha, hb);
  const hexA = toHex(ha);
  const hexB = toHex(hb);

  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Segmented value={algo} onChange={setAlgo} options={[{ value: 'sha256', label: 'SHA-256' }, { value: 'md5', label: 'MD5 (broken)' }]} />
          <Field label="Message A" value={a} onChange={setA} mono={false} />
          <Field label="Message B" value={b} onChange={setB} mono={false} />
        </>
      }
      stats={
        <>
          <Stat label="Output bits that differ" value={`${diff} / ${bits}`} tone={a === b ? undefined : 'brand'} />
          <Stat label="Fraction" value={`${Math.round((diff / bits) * 100)}%`} sub="≈ 50% for a good hash" />
        </>
      }
    >
      <div className="space-y-2 font-mono text-[13px] break-all">
        <div>
          <div className="text-xs font-semibold text-muted">{algo.toUpperCase()}(A)</div>
          {hexA.split('').map((c, i) => (
            <span key={i} className={cn(c !== hexB[i] && 'rounded bg-amber-500/25')}>
              {c}
            </span>
          ))}
        </div>
        <div>
          <div className="text-xs font-semibold text-muted">{algo.toUpperCase()}(B)</div>
          {hexB.split('').map((c, i) => (
            <span key={i} className={cn(c !== hexA[i] && 'rounded bg-amber-500/25')}>
              {c}
            </span>
          ))}
        </div>
      </div>
      <div className="mt-3 grid w-fit gap-[2px]" style={{ gridTemplateColumns: `repeat(${algo === 'sha256' ? 32 : 16}, minmax(0, 1fr))` }} aria-label="Bit differences">
        {Array.from({ length: bits }, (_, i) => {
          const differs = ((ha[i >> 3] ^ hb[i >> 3]) >> (7 - (i & 7))) & 1;
          return <span key={i} className={cn('h-2.5 w-2.5 rounded-[2px]', differs ? 'bg-amber-500' : 'bg-line')} />;
        })}
      </div>
      <Note>
        Change one character and about half the output bits flip, unpredictably: that is the avalanche effect. It is why a hash works as a fingerprint for files and messages. MD5 still avalanches, but
        researchers can now craft different inputs with the same MD5, so it must not be trusted for security.
      </Note>
    </LabFrame>
  );
}

/* --------------------------------- Diffie–Hellman --------------------------------- */

function mix(...colors: [number, number, number][]): string {
  const n = colors.length;
  const c = colors.reduce((acc, x) => acc.map((v, i) => v + x[i] / n) as [number, number, number], [0, 0, 0] as [number, number, number]);
  return `rgb(${c.map((v) => Math.round(v)).join(',')})`;
}
const PAINT = { common: [250, 204, 21] as [number, number, number], alice: [239, 68, 68] as [number, number, number], bob: [37, 99, 235] as [number, number, number], mallory: [22, 163, 74] as [number, number, number] };

function Swatch({ color, label }: { color: string; label: string }) {
  return (
    <div className="flex flex-col items-center gap-1 text-center">
      <span className="h-10 w-10 rounded-full border border-line shadow-inner" style={{ background: color }} />
      <span className="max-w-24 text-[11px] leading-tight text-muted">{label}</span>
    </div>
  );
}

export function DiffieHellman(props: WidgetProps) {
  const p = 23n;
  const g = 5n;
  const [a, setA] = useState(num(props, 'a', 6));
  const [b, setB] = useState(num(props, 'b', 15));
  const [mitm, setMitm] = useState(false);
  const m = 9;
  const A = modPow(g, BigInt(a), p);
  const B = modPow(g, BigInt(b), p);
  const M = modPow(g, BigInt(m), p);
  const aliceKey = modPow(mitm ? M : B, BigInt(a), p);
  const bobKey = modPow(mitm ? M : A, BigInt(b), p);

  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Slider label="Alice’s secret a" value={a} min={1} max={21} onChange={setA} />
          <Slider label="Bob’s secret b" value={b} min={1} max={21} onChange={setB} />
          <Toggle checked={mitm} onChange={setMitm} label="Mallory in the middle" description="Mallory intercepts both public values and substitutes her own." />
        </>
      }
      stats={
        <>
          <Stat label="Alice’s key" value={String(aliceKey)} />
          <Stat label="Bob’s key" value={String(bobKey)} />
          <Stat label="Keys match?" value={aliceKey === bobKey ? 'Yes' : 'No'} tone={aliceKey === bobKey ? 'good' : 'bad'} />
        </>
      }
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="rounded-2xl border border-line p-3">
          <div className="mb-2 text-xs font-bold tracking-wide text-muted uppercase">With paint</div>
          <div className="flex flex-wrap items-end justify-around gap-3">
            <Swatch color={mix(PAINT.common)} label="public common paint" />
            <Swatch color={mix(PAINT.common, PAINT.alice)} label="Alice sends (common + her secret)" />
            <Swatch color={mix(PAINT.common, PAINT.bob)} label="Bob sends (common + his secret)" />
            <Swatch color={mix(PAINT.common, PAINT.alice, mitm ? PAINT.mallory : PAINT.bob)} label={mitm ? 'Alice’s shared colour (with Mallory)' : 'shared colour'} />
            {mitm && <Swatch color={mix(PAINT.common, PAINT.bob, PAINT.mallory)} label="Bob’s shared colour (with Mallory)" />}
          </div>
        </div>
        <div className="rounded-2xl border border-line p-3 font-mono text-[13px] leading-6">
          <div className="mb-2 font-sans text-xs font-bold tracking-wide text-muted uppercase">With numbers (p = 23, g = 5)</div>
          <div>A = 5^{a} mod 23 = {String(A)}</div>
          <div>B = 5^{b} mod 23 = {String(B)}</div>
          {mitm && <div className="text-bad-ink">Mallory swaps both for M = 5^9 mod 23 = {String(M)}</div>}
          <div>Alice: {mitm ? 'M' : 'B'}^{a} mod 23 = {String(aliceKey)}</div>
          <div>Bob: {mitm ? 'M' : 'A'}^{b} mod 23 = {String(bobKey)}</div>
        </div>
      </div>
      <Note>
        Anyone can see the public values, but undoing modular exponentiation (the discrete logarithm) is infeasible at real sizes (2048-bit groups or elliptic curves such as X25519). Diffie–Hellman alone
        doesn’t prove who you are talking to: that is why TLS signs the exchange with the server’s certificate key.
      </Note>
    </LabFrame>
  );
}

/* --------------------------------- Password cracking --------------------------------- */

export function PasswordCracking(props: WidgetProps) {
  const [pw, setPw] = useState<string>(str(props, 'password', 'Summer2024!'));
  const s = estimateStrength(pw);
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Field label="Try a password (it never leaves this screen)" value={pw} onChange={setPw} mono />
          <div className="flex flex-wrap gap-1.5">
            {['password1', 'Summer2024!', 'Tr0ub4dor&3', 'correct horse battery staple', 'vK9#qT2!mZ7@wL4x'].map((x) => (
              <button key={x} type="button" onClick={() => setPw(x)} className="rounded-lg border border-line px-2 py-1 font-mono text-xs text-muted hover:text-ink">
                {x}
              </button>
            ))}
          </div>
        </>
      }
      stats={
        <>
          <Stat label="Estimated guesses" value={s.guesses < 1e6 ? Math.round(s.guesses).toLocaleString('en-US') : `10^${Math.log10(s.guesses).toFixed(1)}`} />
          <Stat label="Strength" value={`${Math.round(s.bits)} bits`} tone={s.bits >= 70 ? 'good' : s.bits < 40 ? 'bad' : undefined} />
          <Stat label="Characters" value={pw.length} sub={`${s.charset} possible symbols`} />
        </>
      }
    >
      <div className="space-y-2">
        {SCENARIOS.map((sc) => {
          const t = crackSeconds(s.guesses, sc.rate);
          const danger = t < 86400 ? 'bad' : t < 3.15e9 ? 'warn' : 'good';
          return (
            <div key={sc.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-line px-3 py-2">
              <div className="min-w-0">
                <div className="text-sm font-semibold text-ink">{sc.label}</div>
                <div className="text-xs text-muted">{sc.note}</div>
              </div>
              <div className={cn('font-mono text-sm font-bold', danger === 'bad' ? 'text-bad-ink' : danger === 'warn' ? 'text-amber-600 dark:text-amber-300' : 'text-good-ink')}>{humanTime(t)}</div>
            </div>
          );
        })}
      </div>
      {s.warnings.length > 0 && (
        <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-ink-soft">
          {s.warnings.map((w) => (
            <li key={w}>{w}</li>
          ))}
        </ul>
      )}
      <Note>
        A rough model: real crackers use huge wordlists and mangling rules, so treat these times as optimistic. The lessons: use a password manager, prefer long random passphrases, store passwords
        with a slow salted hash, and turn on MFA so a cracked password alone isn’t enough.
      </Note>
    </LabFrame>
  );
}

export { chiSquared };
