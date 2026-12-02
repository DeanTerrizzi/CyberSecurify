import { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowRight, FastForward, RotateCcw } from 'lucide-react';
import { Button, Segmented, Stat, Toggle } from '@/components/ui';
import { cbcEncrypt, ecbEncrypt } from '@/lib/sec/aes';
import { fromHex, printable, toHex, utf8Bytes } from '@/lib/sec/encoding';
import { iroot, modPow, rsaKey } from '@/lib/sec/numbers';
import { makeOracle, paddingOracleAttack, vulnerableCookie } from '@/lib/sec/oracle';
import { validateChain, type Cert } from '@/lib/sec/pki';
import { cn } from '@/lib/util';
import { LabFrame, Note, type WidgetProps } from '../common';
import { Field, KeyVal, Mono } from './kit';

/* ----------------------------------- ECB penguin ----------------------------------- */

const SIZE = 96;

/** Draw Shellby in flat colours: big uniform regions are what make ECB's leak visible. */
function drawTurtle(ctx: CanvasRenderingContext2D) {
  ctx.fillStyle = '#f2f8f5';
  ctx.fillRect(0, 0, SIZE, SIZE);
  ctx.fillStyle = '#a7f3d0';
  ctx.beginPath();
  ctx.ellipse(22, 78, 10, 6, -0.3, 0, Math.PI * 2);
  ctx.ellipse(74, 78, 10, 6, 0.3, 0, Math.PI * 2);
  ctx.fill();
  ctx.fillStyle = '#10b981';
  ctx.beginPath();
  ctx.ellipse(48, 56, 38, 42, 0, Math.PI, 0);
  ctx.fill();
  ctx.fillStyle = '#f59e0b';
  ctx.fillRect(8, 52, 80, 9);
  ctx.fillStyle = '#a7f3d0';
  ctx.beginPath();
  ctx.arc(48, 70, 17, 0, Math.PI * 2);
  ctx.fill();
  ctx.fillStyle = '#064e3b';
  ctx.fillRect(41, 64, 5, 6);
  ctx.fillRect(51, 64, 5, 6);
  ctx.fillRect(44, 32, 8, 10);
}

function paint(canvas: HTMLCanvasElement | null, bytes: Uint8Array) {
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  const img = ctx.createImageData(SIZE, SIZE);
  for (let i = 0; i < SIZE * SIZE; i++) {
    img.data[i * 4] = bytes[i * 4];
    img.data[i * 4 + 1] = bytes[i * 4 + 1];
    img.data[i * 4 + 2] = bytes[i * 4 + 2];
    img.data[i * 4 + 3] = 255;
  }
  ctx.putImageData(img, 0, 0);
}

export function EcbPenguin(props: WidgetProps) {
  const original = useRef<HTMLCanvasElement>(null);
  const ecb = useRef<HTMLCanvasElement>(null);
  const cbc = useRef<HTMLCanvasElement>(null);
  const [key, setKey] = useState('5f3c9a1e2b7d48c6a0e1f2d3c4b5a697');
  const keyBytes = /^[0-9a-f]{32}$/i.test(key) ? fromHex(key) : null;

  useEffect(() => {
    if (!keyBytes || !original.current) return;
    const ctx = original.current.getContext('2d')!;
    drawTurtle(ctx);
    const pixels = new Uint8Array(ctx.getImageData(0, 0, SIZE, SIZE).data.buffer.slice(0));
    paint(ecb.current, ecbEncrypt(pixels, keyBytes, false));
    paint(cbc.current, cbcEncrypt(pixels, keyBytes, fromHex('000102030405060708090a0b0c0d0e0f'), false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  const panel = (ref: React.RefObject<HTMLCanvasElement | null>, title: string, sub: string) => (
    <div className="text-center">
      <canvas ref={ref} width={SIZE} height={SIZE} className="mx-auto h-36 w-36 rounded-xl border border-line [image-rendering:pixelated] sm:h-44 sm:w-44" />
      <div className="mt-1 text-sm font-semibold text-ink">{title}</div>
      <div className="text-xs text-muted">{sub}</div>
    </div>
  );

  return (
    <LabFrame compact={props.compact} controls={<Field label="AES-128 key (32 hex digits)" value={key} onChange={setKey} invalid={!keyBytes} />}>
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        {panel(original, 'Original image', 'flat areas of colour')}
        {panel(ecb, 'AES in ECB mode', 'every equal block encrypts the same')}
        {panel(cbc, 'AES in CBC mode', 'chaining hides the patterns')}
      </div>
      <Note>
        This is real AES-128 over the raw pixels. ECB encrypts each 16-byte block on its own, so four identical pixels always become the same ciphertext: the outline survives. Any mode that mixes in
        an IV or counter (CBC, CTR, or better an AEAD such as GCM) makes equal blocks look unrelated. Try a different key: the colours change, the shape never does.
      </Note>
    </LabFrame>
  );
}

/* ---------------------------------- Padding oracle ---------------------------------- */

const COOKIE = 'user=guest;role=user;exp=1767225600';

export function PaddingOracleLab(props: WidgetProps) {
  const setup = useMemo(() => {
    const key = fromHex('8a2f6b0c5d4e3f1a9b8c7d6e5f4a3b2c');
    const iv = fromHex('c0ffee00c0ffee00c0ffee00c0ffee00');
    const { ct } = vulnerableCookie(utf8Bytes(COOKIE), key, iv);
    return { key, iv, ct };
  }, []);
  const [run, setRun] = useState(() => {
    const o = makeOracle(setup.key);
    return { o, atk: paddingOracleAttack(o.oracle, setup.iv, setup.ct) };
  });
  const [state, setState] = useState(() => run.atk.state());
  const reset = () => {
    const o = makeOracle(setup.key);
    const atk = paddingOracleAttack(o.oracle, setup.iv, setup.ct);
    setRun({ o, atk });
    setState(atk.state());
  };
  const stepBytes = (n: number) => {
    let s = state;
    for (let i = 0; i < n && !s.done; i++) s = run.atk.next();
    setState({ ...s });
  };
  const known = state.plain.filter((x) => x !== null).length;
  const blocks = setup.ct.length / 16;

  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" onClick={() => stepBytes(1)} disabled={state.done}>
              Next byte <ArrowRight className="h-4 w-4" />
            </Button>
            <Button variant="secondary" onClick={() => stepBytes(16)} disabled={state.done}>
              Next block
            </Button>
            <Button variant="secondary" onClick={() => stepBytes(1000)} disabled={state.done}>
              <FastForward className="h-4 w-4" /> Decrypt all
            </Button>
            <Button variant="ghost" onClick={reset}>
              <RotateCcw className="h-4 w-4" /> Reset
            </Button>
          </div>
          <p className="text-sm text-ink-soft">
            The server decrypts your cookie and answers only “bad padding” or “OK”. You never see the key. Work backwards from the last byte: try all 256 values until the padding is valid, and the
            byte falls out of the XOR.
          </p>
        </>
      }
      stats={
        <>
          <Stat label="Bytes recovered" value={`${known}/${setup.ct.length}`} />
          <Stat label="Requests to the server" value={run.o.count().toLocaleString('en-US')} sub="at most 256 per byte" />
          <Stat label="Working on" value={state.done ? 'done' : `block ${state.block + 1}, byte ${state.byte + 1}`} />
        </>
      }
    >
      <Mono label="What the attacker sees: IV ‖ ciphertext">{`${toHex(setup.iv)} ‖ ${toHex(setup.ct).match(/.{32}/g)!.join(' ')}`}</Mono>
      <div className="mt-3">
        <div className="mb-1 text-xs font-semibold text-muted">Recovered plaintext, block by block</div>
        <div className="grid gap-1.5">
          {Array.from({ length: blocks }, (_, b) => (
            <div key={b} className="flex flex-wrap gap-[3px] font-mono text-sm">
              {state.plain.slice(b * 16, b * 16 + 16).map((x, i) => (
                <span key={i} className={cn('grid h-7 w-6 place-items-center rounded', x === null ? 'bg-surface-2 text-faint' : x < 17 && b === blocks - 1 ? 'bg-amber-500/20 text-ink' : 'bg-emerald-500/20 text-ink')} title={x === null ? 'unknown' : `0x${x.toString(16).padStart(2, '0')}`}>
                  {x === null ? '·' : x < 32 ? x.toString(16) : printable(Uint8Array.of(x))}
                </span>
              ))}
            </div>
          ))}
        </div>
      </div>
      <Note>
        Amber bytes at the end are PKCS#7 padding. The fix is not a better error message: it’s authenticated encryption (AES-GCM or encrypt-then-MAC), so tampered ciphertext is rejected before
        anything is decrypted.
      </Note>
    </LabFrame>
  );
}

/* ------------------------------------- RSA toy ------------------------------------- */

const PRIMES = [11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n, 43n, 47n, 53n, 59n, 61n, 67n, 71n, 73n, 79n, 83n, 89n, 97n, 101n, 103n, 107n, 109n, 113n, 127n, 131n];

export function RsaToy(props: WidgetProps) {
  const [tab, setTab] = useState<'keys' | 'attacks'>('keys');
  const [p, setP] = useState(61n);
  const [q, setQ] = useState(53n);
  const [e, setE] = useState(17n);
  const [m, setM] = useState('65');
  const key = rsaKey(p, q, e);
  const msg = BigInt(/^\d+$/.test(m) ? m : '0');
  const c = key ? modPow(msg, key.e, key.n) : 0n;
  const back = key ? modPow(c, key.d, key.n) : 0n;
  const sig = key ? modPow(msg, key.d, key.n) : 0n;

  // Attack demos (fixed toy values)
  const n1 = 101n * 113n;
  const factor = (() => {
    for (let f = 2n; f * f <= n1; f++) if (n1 % f === 0n) return [f, n1 / f];
    return [n1, 1n];
  })();
  const bigN = 2n ** 512n + 75n;
  const secret = BigInt('0x' + toHex(utf8Bytes('hi')));
  const cube = modPow(secret, 3n, bigN);
  const recovered = iroot(cube, 3);

  const select = (v: bigint, set: (x: bigint) => void, label: string) => (
    <label className="block text-xs font-semibold text-muted">
      {label}
      <select value={String(v)} onChange={(ev) => set(BigInt(ev.target.value))} className="mt-1 block w-full rounded-xl border border-line bg-surface px-2 py-1.5 font-mono text-sm text-ink">
        {PRIMES.map((x) => (
          <option key={String(x)} value={String(x)}>
            {String(x)}
          </option>
        ))}
      </select>
    </label>
  );

  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Segmented value={tab} onChange={setTab} options={[{ value: 'keys', label: 'Keys & messages' }, { value: 'attacks', label: 'Classic attacks' }]} />
          {tab === 'keys' && (
            <>
              <div className="grid grid-cols-2 gap-2">
                {select(p, setP, 'Prime p')}
                {select(q, setQ, 'Prime q')}
              </div>
              <Segmented value={String(e)} onChange={(v) => setE(BigInt(v))} options={['3', '17', '65537'].map((x) => ({ value: x, label: `e = ${x}` }))} />
              <Field label="Message m (a number smaller than n)" value={m} onChange={setM} invalid={!/^\d+$/.test(m) || (key !== null && msg >= key.n)} />
            </>
          )}
        </>
      }
      stats={
        tab === 'keys' && key ? (
          <>
            <Stat label="n = p × q" value={String(key.n)} />
            <Stat label="Private d" value={String(key.d)} />
            <Stat label="Round trip" value={back === msg ? 'm recovered' : 'm ≥ n!'} tone={back === msg ? 'good' : 'bad'} />
          </>
        ) : undefined
      }
    >
      {tab === 'keys' ? (
        key ? (
          <KeyVal
            rows={[
              ['φ(n) = (p−1)(q−1)', String(key.phi)],
              ['d = e⁻¹ mod φ(n)', String(key.d)],
              ['Encrypt: c = mᵉ mod n', String(c)],
              ['Decrypt: cᵈ mod n', String(back)],
              ['Sign: s = mᵈ mod n', String(sig)],
              ['Verify: sᵉ mod n', String(key ? modPow(sig, key.e, key.n) : 0n)],
            ]}
          />
        ) : (
          <div className="rounded-xl bg-rose-500/10 p-3 text-sm text-bad-ink">That combination doesn’t work: p and q must differ, and e must share no factor with φ(n). Try e = 17 or 65537.</div>
        )
      ) : (
        <div className="space-y-3 text-sm">
          <div className="rounded-xl border border-line p-3">
            <div className="font-bold text-ink">1. Factor a small modulus</div>
            <div className="text-ink-soft">
              n = {String(n1)} factors by trial division in microseconds: {String(factor[0])} × {String(factor[1])}. With p and q, anyone computes d. Real keys use 2048-bit or larger moduli; the largest
              RSA challenge number factored publicly (RSA-250, 829 bits, in 2020) took thousands of core-years.
            </div>
          </div>
          <div className="rounded-xl border border-line p-3">
            <div className="font-bold text-ink">2. Small exponent, no padding</div>
            <div className="text-ink-soft">
              With e = 3 and a short message, m³ is smaller than n, so the “encryption” never wraps around: an ordinary cube root of c gives back m = {String(recovered.root)} (“
              {new TextDecoder().decode(fromHex(recovered.root.toString(16)))}”) {recovered.exact ? 'exactly' : ''}. Proper padding (OAEP) makes every message large and random.
            </div>
          </div>
          <div className="rounded-xl border border-line p-3">
            <div className="font-bold text-ink">3. Shared primes</div>
            <div className="text-ink-soft">
              If two devices with weak randomness generate n₁ = p·q₁ and n₂ = p·q₂, then gcd(n₁, n₂) = p reveals both keys instantly. Researchers have found real devices on the internet with exactly this
              flaw. Good randomness is part of the cryptography.
            </div>
          </div>
          <div className="text-xs text-faint">Cube example: c = {String(cube).slice(0, 24)}… (mod a 512-bit n)</div>
        </div>
      )}
      <Note>Textbook RSA (no padding) is for learning only. Real systems use RSA-OAEP for encryption and RSA-PSS for signatures, or elliptic-curve algorithms.</Note>
    </LabFrame>
  );
}

/* ---------------------------------- TLS 1.3 handshake ---------------------------------- */

const TLS_STEPS: { from: 'c' | 's'; name: string; encrypted: boolean; body: string; note: string }[] = [
  { from: 'c', name: 'ClientHello', encrypted: false, body: 'versions: TLS 1.3 · cipher suites: TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256 · key_share: X25519 public key · SNI: shop.larkspur.example', note: 'The client guesses the key exchange and sends its public key immediately, which is why TLS 1.3 needs only one round trip.' },
  { from: 's', name: 'ServerHello', encrypted: false, body: 'version: TLS 1.3 · cipher: TLS_AES_128_GCM_SHA256 · key_share: X25519 public key', note: 'Both sides now compute the same shared secret with Diffie–Hellman. Everything after this is encrypted.' },
  { from: 's', name: 'EncryptedExtensions', encrypted: true, body: 'ALPN: h2', note: 'Settings the server no longer needs to send in the clear.' },
  { from: 's', name: 'Certificate', encrypted: true, body: 'shop.larkspur.example ← Larkspur Issuing CA 2', note: 'The server’s certificate chain, now hidden from eavesdroppers (in TLS 1.2 it was visible).' },
  { from: 's', name: 'CertificateVerify', encrypted: true, body: 'signature over the whole handshake so far', note: 'Proves the server holds the certificate’s private key, and ties that proof to this exact handshake. This is what stops a man in the middle.' },
  { from: 's', name: 'Finished', encrypted: true, body: 'MAC of the transcript', note: 'Detects any tampering with earlier messages, including downgrade attempts.' },
  { from: 'c', name: 'Finished', encrypted: true, body: 'MAC of the transcript', note: 'The client confirms too. Application data can flow.' },
  { from: 'c', name: 'Application data', encrypted: true, body: 'GET /cart HTTP/2', note: 'Encrypted with keys derived from the shared secret: forward secrecy means stealing the server’s key later can’t decrypt this.' },
];

export function TlsHandshake(props: WidgetProps) {
  const [step, setStep] = useState(0);
  const [badCert, setBadCert] = useState(false);
  const abortAt = badCert ? 4 : -1;
  const shown = TLS_STEPS.slice(0, abortAt >= 0 ? Math.min(step, abortAt + 1) : step);
  const aborted = abortAt >= 0 && step > abortAt;
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <div className="flex gap-2">
            <Button variant="primary" onClick={() => setStep((s) => Math.min(TLS_STEPS.length, s + 1))} disabled={step >= TLS_STEPS.length || aborted}>
              Next message <ArrowRight className="h-4 w-4" />
            </Button>
            <Button variant="ghost" onClick={() => setStep(0)}>
              Reset
            </Button>
          </div>
          <Toggle checked={badCert} onChange={setBadCert} label="Attacker presents their own certificate" description="An interceptor without a certificate the client trusts for this name." />
        </>
      }
      stats={<Stat label="Round trips before data" value={step >= TLS_STEPS.length ? '1' : '…'} sub="TLS 1.2 needed 2" />}
    >
      <div className="space-y-2">
        {shown.map((s, i) => (
          <div key={i} className={cn('animate-rise flex', s.from === 'c' ? 'justify-start' : 'justify-end')}>
            <div className={cn('max-w-[85%] rounded-2xl border px-3 py-2 text-sm', s.from === 'c' ? 'border-sky-400/40 bg-sky-500/10' : 'border-amber-400/40 bg-amber-500/10')}>
              <div className="flex items-center gap-2 font-semibold text-ink">
                {s.from === 'c' ? 'Client →' : '← Server'} {s.name}
                {s.encrypted && <span className="rounded bg-emerald-500/20 px-1.5 text-[10px] font-bold text-good-ink">ENCRYPTED</span>}
              </div>
              <div className="font-mono text-xs text-ink-soft">{s.body}</div>
              <div className="mt-1 text-xs text-muted">{s.note}</div>
            </div>
          </div>
        ))}
        {aborted && <div className="rounded-xl bg-rose-500/10 p-3 text-sm font-semibold text-bad-ink">Client aborts: the certificate doesn’t chain to a trusted root for shop.larkspur.example. No data was sent.</div>}
      </div>
    </LabFrame>
  );
}

/* --------------------------------- Certificate chain --------------------------------- */

export function CertChain(props: WidgetProps) {
  const [host, setHost] = useState('shop.larkspur.example');
  const [expired, setExpired] = useState(false);
  const [missing, setMissing] = useState(false);
  const [untrusted, setUntrusted] = useState(false);
  const [revoked, setRevoked] = useState(false);
  const [tampered, setTampered] = useState(false);
  const today = '2026-12-01';
  const root: Cert = { subject: 'Larkspur Root CA', issuer: 'Larkspur Root CA', notBefore: '2015-01-01', notAfter: '2040-01-01', isCA: true, signatureValid: true };
  const inter: Cert = { subject: 'Larkspur Issuing CA 2', issuer: 'Larkspur Root CA', notBefore: '2024-01-01', notAfter: '2030-01-01', isCA: true, signatureValid: true };
  const leaf: Cert = {
    subject: 'shop.larkspur.example',
    issuer: 'Larkspur Issuing CA 2',
    san: ['shop.larkspur.example', 'www.larkspur.example'],
    notBefore: '2026-09-01',
    notAfter: expired ? '2026-11-15' : '2026-12-31',
    isCA: false,
    revoked,
    signatureValid: !tampered,
  };
  const result = validateChain(missing ? [leaf] : [leaf, inter], untrusted ? [] : [root], host, today);
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Field label="Site you typed" value={host} onChange={setHost} />
          <Toggle checked={expired} onChange={setExpired} label="Leaf certificate expired" />
          <Toggle checked={missing} onChange={setMissing} label="Server forgets the intermediate" />
          <Toggle checked={untrusted} onChange={setUntrusted} label="Root not in the device’s trust store" />
          <Toggle checked={revoked} onChange={setRevoked} label="Certificate revoked" />
          <Toggle checked={tampered} onChange={setTampered} label="Certificate altered after signing" />
        </>
      }
      stats={<Stat label="Browser verdict" value={result.ok ? 'Secure connection' : 'Warning page'} tone={result.ok ? 'good' : 'bad'} />}
    >
      <ol className="space-y-2">
        {result.steps.map((s, i) => (
          <li key={i} className={cn('rounded-xl border px-3 py-2 text-sm', s.ok ? 'border-emerald-400/40 bg-emerald-500/[0.06]' : 'border-rose-400/40 bg-rose-500/[0.06]')}>
            <div className="font-semibold text-ink">{s.cert}</div>
            <div className="text-ink-soft">{s.reason}</div>
          </li>
        ))}
      </ol>
      {!result.ok && <div className="mt-3 rounded-xl bg-rose-500/10 p-3 text-sm font-semibold text-bad-ink">{result.error}</div>}
      <Note>Browsers check names, dates, the chain of signatures up to a trusted root and revocation. Clicking through a warning throws all of that away, which is exactly what interception attacks rely on.</Note>
    </LabFrame>
  );
}
