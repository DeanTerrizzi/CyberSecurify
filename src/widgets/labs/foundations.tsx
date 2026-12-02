import { useMemo, useState } from 'react';
import { ArrowDown, ArrowRight, Plus, Trash2 } from 'lucide-react';
import { Button, Segmented, Slider, Stat, Toggle } from '@/components/ui';
import { entropy, OPERATIONS, printable, runRecipe, toHex, utf8Text, type Operation } from '@/lib/sec/encoding';
import { buildPacket, cidrInfo, classify, formatIPv4, parseIPv4, toBits } from '@/lib/sec/net';
import { cn } from '@/lib/util';
import { LabFrame, Note, num, str, type WidgetProps } from '../common';
import { Area, Field, HexView, KeyVal, LAYER_COLORS, Mono } from './kit';

/* ------------------------------ Encoding workbench ------------------------------ */

export function EncodingWorkbench(props: WidgetProps) {
  const [input, setInput] = useState<string>(str(props, 'input', 'Q1l7ZW5jMGQxbmdfMXNudF9lbmNyeXB0MTBufQ=='));
  const [steps, setSteps] = useState<{ op: Operation; key: string }[]>(() => [{ op: (str(props, 'op', 'from-base64') as Operation) ?? 'from-base64', key: '' }]);
  const res = runRecipe(input, steps);
  const bytes = res.ok ? res.bytes : new Uint8Array();
  const text = utf8Text(bytes);
  const h = entropy(bytes);

  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Area label="Input" value={input} onChange={setInput} rows={3} />
          <div className="space-y-2">
            <div className="text-xs font-semibold text-muted">Recipe (applied top to bottom)</div>
            {steps.map((s, i) => (
              <div key={i} className="flex items-center gap-2">
                <select
                  value={s.op}
                  onChange={(e) => setSteps(steps.map((x, j) => (j === i ? { ...x, op: e.target.value as Operation } : x)))}
                  className="min-w-0 flex-1 rounded-xl border border-line bg-surface px-2 py-1.5 text-sm text-ink"
                >
                  {OPERATIONS.map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.label}
                    </option>
                  ))}
                </select>
                {s.op === 'xor' && <input value={s.key} placeholder="key" onChange={(e) => setSteps(steps.map((x, j) => (j === i ? { ...x, key: e.target.value } : x)))} className="w-20 rounded-xl border border-line bg-surface px-2 py-1.5 font-mono text-sm" />}
                <button type="button" aria-label="Remove step" onClick={() => setSteps(steps.filter((_, j) => j !== i))} className="rounded-lg p-1.5 text-faint hover:text-bad">
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            ))}
            <Button size="sm" variant="secondary" onClick={() => setSteps([...steps, { op: 'to-hex', key: '' }])}>
              <Plus className="h-4 w-4" /> Add step
            </Button>
          </div>
        </>
      }
      stats={
        <>
          <Stat label="Output bytes" value={bytes.length} />
          <Stat label="Entropy" value={`${h.toFixed(2)} bits/byte`} sub={h > 7.5 ? 'looks random or encrypted' : h > 5.5 ? 'compressed or encoded?' : 'structured text'} />
        </>
      }
    >
      {res.ok ? (
        <div className="space-y-3">
          <Mono label="Output as text">{text || ' '}</Mono>
          <Mono label="Output as hex">{toHex(bytes, ' ') || ' '}</Mono>
          {/[^\x20-\x7e\n\r\t]/.test(text) && <Mono label="Printable characters">{printable(bytes)}</Mono>}
        </div>
      ) : (
        <div className="rounded-xl border border-rose-400/40 bg-rose-500/[0.06] p-3 text-sm text-bad-ink">
          Step {res.step + 1} failed: {res.error}. Encoded data has a shape: Base64 uses A–Z, a–z, 0–9, + and /, hex only 0–9 and a–f.
        </div>
      )}
      <Note>Encoding changes how bytes are written, not who can read them. Anyone can reverse Base64, hex or ROT13 without a key: that is why they are never encryption.</Note>
    </LabFrame>
  );
}

/* -------------------------------- Subnet calculator -------------------------------- */

export function SubnetCalculator(props: WidgetProps) {
  const [ip, setIp] = useState<string>(str(props, 'ip', '192.168.10.77'));
  const [prefix, setPrefix] = useState(num(props, 'prefix', 26));
  const [probe, setProbe] = useState('192.168.10.130');
  const addr = parseIPv4(ip);
  const probeAddr = parseIPv4(probe);
  const info = addr !== null ? cidrInfo(addr, prefix) : null;

  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Field label="IPv4 address" value={ip} onChange={setIp} invalid={addr === null} />
          <Slider label="Prefix length" value={prefix} min={8} max={32} onChange={setPrefix} format={(v) => `/${v}`} />
          <Field label="Is this address in the same subnet?" value={probe} onChange={setProbe} invalid={probeAddr === null} />
        </>
      }
      stats={
        info && (
          <>
            <Stat label="Usable hosts" value={info.usable.toLocaleString('en-US')} />
            <Stat label="Total addresses" value={info.total.toLocaleString('en-US')} />
            <Stat label="Address type" value={<span className="text-sm">{classify(addr!)}</span>} />
            <Stat
              label="Probe in subnet?"
              value={probeAddr === null ? '—' : ((probeAddr & info.mask) >>> 0) === info.network ? 'Yes' : 'No'}
              tone={probeAddr !== null && ((probeAddr & info.mask) >>> 0) === info.network ? 'good' : 'bad'}
            />
          </>
        )
      }
    >
      {info ? (
        <div className="space-y-3">
          <KeyVal
            rows={[
              ['Network', `${formatIPv4(info.network)}/${prefix}`],
              ['Subnet mask', formatIPv4(info.mask)],
              ['Wildcard', formatIPv4(info.wildcard)],
              ['First host', formatIPv4(info.firstHost)],
              ['Last host', formatIPv4(info.lastHost)],
              ['Broadcast', formatIPv4(info.broadcast)],
            ]}
          />
          <div className="overflow-x-auto rounded-xl border border-line bg-[var(--cy-code-bg)] p-3 font-mono text-[12px]">
            {[
              ['address', toBits(addr!)],
              ['mask', toBits(info.mask)],
              ['network', toBits(info.network)],
            ].map(([label, bits]) => (
              <div key={label} className="flex gap-3 whitespace-nowrap">
                <span className="w-16 text-faint">{label}</span>
                <span>
                  {bits.split('').map((b, i) => (
                    <span key={i} className={cn(i < prefix ? 'text-brand-ink' : 'text-amber-500', i % 8 === 7 && i < 31 && 'mr-2')}>
                      {b}
                    </span>
                  ))}
                </span>
              </div>
            ))}
          </div>
          <Note>Green bits are the network part (fixed by the prefix); amber bits number the hosts. Each bit you move the prefix doubles or halves the subnet.</Note>
        </div>
      ) : (
        <div className="text-sm text-bad-ink">Type an IPv4 address such as 10.0.4.20.</div>
      )}
    </LabFrame>
  );
}

/* --------------------------------- Packet builder --------------------------------- */

export function PacketBuilder(props: WidgetProps) {
  const [proto, setProto] = useState<'tcp' | 'udp' | 'icmp'>((str(props, 'proto', 'tcp') as 'tcp') ?? 'tcp');
  const [srcIp, setSrc] = useState('10.0.0.2');
  const [dstIp, setDst] = useState('10.0.0.3');
  const [ttl, setTtl] = useState(64);
  const [dstPort, setDstPort] = useState(80);
  const [flags, setFlags] = useState<string[]>(['SYN']);
  const [payload, setPayload] = useState('');
  const [hover, setHover] = useState<string | null>(null);
  const pkt = useMemo(() => buildPacket({ srcIp, dstIp, ttl, proto, srcPort: 49152, dstPort, flags, seq: 1000, payload }), [srcIp, dstIp, ttl, proto, dstPort, flags, payload]);
  const ranges = pkt.fields.map((f) => ({ from: f.offset, to: f.offset + f.length, cls: LAYER_COLORS[f.layer], key: `${f.layer}:${f.name}` }));

  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Segmented value={proto} onChange={setProto} options={[{ value: 'tcp', label: 'TCP' }, { value: 'udp', label: 'UDP' }, { value: 'icmp', label: 'ICMP (ping)' }]} />
          <div className="grid grid-cols-2 gap-2">
            <Field label="Source IP" value={srcIp} onChange={setSrc} invalid={parseIPv4(srcIp) === null} />
            <Field label="Destination IP" value={dstIp} onChange={setDst} invalid={parseIPv4(dstIp) === null} />
          </div>
          <Slider label="TTL" value={ttl} min={1} max={255} onChange={setTtl} />
          {proto !== 'icmp' && <Slider label="Destination port" value={dstPort} min={1} max={65535} onChange={setDstPort} />}
          {proto === 'tcp' && (
            <div className="flex flex-wrap gap-1.5">
              {['SYN', 'ACK', 'FIN', 'RST', 'PSH', 'URG'].map((f) => (
                <button
                  key={f}
                  type="button"
                  aria-pressed={flags.includes(f)}
                  onClick={() => setFlags(flags.includes(f) ? flags.filter((x) => x !== f) : [...flags, f])}
                  className={cn('rounded-lg border px-2.5 py-1 font-mono text-xs font-semibold', flags.includes(f) ? 'border-brand bg-brand/15 text-brand-ink' : 'border-line text-muted')}
                >
                  {f}
                </button>
              ))}
            </div>
          )}
          <Field label="Payload (text)" value={payload} onChange={setPayload} placeholder="e.g. GET / HTTP/1.1" />
        </>
      }
      stats={
        <>
          <Stat label="Frame size" value={`${pkt.bytes.length} bytes`} />
          <Stat label="Headers" value={`${pkt.bytes.length - new TextEncoder().encode(payload).length} bytes`} />
        </>
      }
    >
      <HexView bytes={pkt.bytes} ranges={ranges} active={hover} onHover={setHover} />
      <div className="mt-3 grid gap-1 text-sm sm:grid-cols-2">
        {pkt.fields.map((f) => {
          const key = `${f.layer}:${f.name}`;
          return (
            <div key={key} onMouseEnter={() => setHover(key)} onMouseLeave={() => setHover(null)} className={cn('flex items-center justify-between gap-2 rounded-lg px-2 py-1', LAYER_COLORS[f.layer], hover === key && 'ring-1 ring-brand')}>
              <span className="text-ink-soft">
                <b className="text-ink">{f.layer}</b> {f.name}
              </span>
              <span className="font-mono text-xs text-ink">{f.value}</span>
            </div>
          );
        })}
      </div>
      <Note>These are real bytes with valid checksums: each layer wraps the one inside it (encapsulation). Hover a field to find its bytes.</Note>
    </LabFrame>
  );
}

/* --------------------------------- TCP handshake --------------------------------- */

type Seg = { from: 'client' | 'server'; flags: string; note: string };

const HANDSHAKE: Seg[] = [
  { from: 'client', flags: 'SYN  seq=1000', note: 'The client picks a random initial sequence number and asks to open a connection.' },
  { from: 'server', flags: 'SYN-ACK  seq=5000 ack=1001', note: 'The server acknowledges (ack = client seq + 1) and sends its own sequence number. It now holds a half-open connection.' },
  { from: 'client', flags: 'ACK  ack=5001', note: 'The client acknowledges the server. The connection is ESTABLISHED and data can flow.' },
  { from: 'client', flags: 'PSH-ACK  "GET / HTTP/1.1"', note: 'Application data rides inside TCP segments. Each byte is numbered so lost data can be resent.' },
  { from: 'server', flags: 'ACK + response', note: 'The server acknowledges and replies.' },
  { from: 'client', flags: 'FIN', note: 'Either side can start a graceful close. A RST would tear the connection down immediately.' },
  { from: 'server', flags: 'FIN-ACK', note: 'The server acknowledges and closes its side too.' },
];

export function TcpHandshake(props: WidgetProps) {
  const [step, setStep] = useState(0);
  const [flood, setFlood] = useState(false);
  const backlog = 128;
  const [halfOpen, setHalfOpen] = useState(0);
  const visible = HANDSHAKE.slice(0, step);
  const state = step === 0 ? 'CLOSED' : step === 1 ? 'SYN-SENT' : step < 6 ? 'ESTABLISHED' : step === 6 ? 'FIN-WAIT' : 'CLOSED';

  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <div className="flex gap-2">
            <Button variant="primary" onClick={() => setStep((s) => Math.min(HANDSHAKE.length, s + 1))} disabled={step >= HANDSHAKE.length}>
              Next segment <ArrowRight className="h-4 w-4" />
            </Button>
            <Button variant="ghost" onClick={() => setStep(0)}>
              Reset
            </Button>
          </div>
          <Toggle
            checked={flood}
            onChange={(v) => {
              setFlood(v);
              setHalfOpen(0);
            }}
            label="SYN flood"
            description="An attacker sends SYNs from spoofed addresses and never completes the handshake."
          />
          {flood && (
            <Button variant="secondary" onClick={() => setHalfOpen((h) => Math.min(backlog, h + 32))}>
              Send 32 spoofed SYNs
            </Button>
          )}
        </>
      }
      stats={
        <>
          <Stat label="Client state" value={state} />
          {flood && <Stat label="Half-open slots" value={`${halfOpen}/${backlog}`} tone={halfOpen >= backlog ? 'bad' : undefined} sub={halfOpen >= backlog ? 'new clients are refused' : 'SYN backlog'} />}
        </>
      }
    >
      <div className="grid grid-cols-[1fr_minmax(0,2fr)_1fr] items-start gap-2 text-center text-sm font-bold text-ink">
        <div>Client</div>
        <div />
        <div>Server :80</div>
      </div>
      <div className="mt-2 space-y-2">
        {visible.map((s, i) => (
          <div key={i} className="animate-rise grid grid-cols-[1fr_minmax(0,2fr)_1fr] items-center gap-2">
            <div className="h-px bg-line" />
            <div className={cn('rounded-xl border px-3 py-2 text-center font-mono text-xs', s.from === 'client' ? 'border-sky-400/40 bg-sky-500/10' : 'border-amber-400/40 bg-amber-500/10')}>
              {s.from === 'client' ? '→ ' : '← '}
              {s.flags}
            </div>
            <div className="h-px bg-line" />
          </div>
        ))}
      </div>
      {step > 0 && <p className="mt-3 text-sm text-ink-soft">{HANDSHAKE[step - 1].note}</p>}
      {flood && (
        <Note>
          With SYN cookies the server stops storing half-open connections at all: it encodes the state in its own sequence number and only commits memory when a real ACK comes back.
        </Note>
      )}
    </LabFrame>
  );
}

/* ---------------------------------- DNS resolution ---------------------------------- */

const DNS_STEPS = [
  { who: 'Your laptop → recursive resolver', msg: 'A? shop.larkspur.example', note: 'Your laptop asks its configured resolver (often your router, ISP or a public resolver). Not in cache.' },
  { who: 'Resolver → a root server', msg: 'A? shop.larkspur.example', note: 'The root servers don’t know the answer, but they know who runs .example.' },
  { who: 'Root → resolver', msg: 'Referral: example. NS a.example-servers.net', note: 'A referral, not an answer: "ask the .example servers".' },
  { who: 'Resolver → .example TLD server', msg: 'A? shop.larkspur.example', note: 'The top-level domain servers know which name servers are authoritative for larkspur.example.' },
  { who: 'TLD → resolver', msg: 'Referral: larkspur.example NS ns1.larkspur.example', note: 'Another referral, to the domain’s own name servers.' },
  { who: 'Resolver → ns1.larkspur.example', msg: 'A? shop.larkspur.example', note: 'Finally, the authoritative server.' },
  { who: 'Authoritative → resolver', msg: 'shop.larkspur.example A 203.0.113.80 (TTL 300)', note: 'The answer, with a TTL: the resolver may cache it for 300 seconds.' },
  { who: 'Resolver → your laptop', msg: 'shop.larkspur.example A 203.0.113.80', note: 'Your browser can now open a TCP connection to 203.0.113.80.' },
];

export function DnsResolver(props: WidgetProps) {
  const [step, setStep] = useState(0);
  const [poisoned, setPoisoned] = useState(false);
  const [dnssec, setDnssec] = useState(false);
  const spoofWins = poisoned && !dnssec && step >= 7;

  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <div className="flex gap-2">
            <Button variant="primary" onClick={() => setStep((s) => Math.min(DNS_STEPS.length, s + 1))} disabled={step >= DNS_STEPS.length}>
              Next step <ArrowDown className="h-4 w-4" />
            </Button>
            <Button variant="ghost" onClick={() => setStep(0)}>
              Reset
            </Button>
          </div>
          <Toggle checked={poisoned} onChange={setPoisoned} label="Attacker races a forged answer" description="Cache poisoning: a fake reply for shop.larkspur.example arrives first." />
          <Toggle checked={dnssec} onChange={setDnssec} label="DNSSEC validation" description="Answers are signed; the resolver checks the signature chain from the root." />
        </>
      }
      stats={<Stat label="Final answer" value={step < DNS_STEPS.length ? '…' : spoofWins ? '198.51.100.66 (forged!)' : '203.0.113.80'} tone={step >= DNS_STEPS.length ? (spoofWins ? 'bad' : 'good') : undefined} />}
    >
      <ol className="space-y-2">
        {DNS_STEPS.slice(0, step).map((s, i) => (
          <li key={i} className="animate-rise rounded-xl border border-line px-3 py-2 text-sm">
            <div className="text-xs font-bold text-muted">{s.who}</div>
            <div className="font-mono text-ink">{i === 6 && poisoned ? (dnssec ? `${s.msg}  ✓ signature valid (forgery rejected)` : 'shop.larkspur.example A 198.51.100.66  ← forged reply arrived first') : s.msg}</div>
            <div className="text-xs text-ink-soft">{s.note}</div>
          </li>
        ))}
      </ol>
      <Note>Every later lookup from every user of a poisoned resolver gets the attacker’s address until the TTL expires. Random source ports and query IDs make forging hard; DNSSEC makes it detectable.</Note>
    </LabFrame>
  );
}

/* ------------------------------ Permissions calculator ------------------------------ */

export function PermissionsCalculator(props: WidgetProps) {
  const [mode, setMode] = useState(num(props, 'mode', 0o754));
  const bit = (b: number) => (mode & b) !== 0;
  const toggle = (b: number) => setMode(mode ^ b);
  const octal = mode.toString(8).padStart(4, '0');
  const sym = ['u', 'g', 'o'].map((_, k) => {
    const shift = 6 - 3 * k;
    const special = [0o4000, 0o2000, 0o1000][k];
    const x = bit(1 << shift);
    const s = bit(special);
    return (bit(4 << shift) ? 'r' : '-') + (bit(2 << shift) ? 'w' : '-') + (s ? (k === 2 ? (x ? 't' : 'T') : x ? 's' : 'S') : x ? 'x' : '-');
  });
  const who = ['Owner (u)', 'Group (g)', 'Others (o)'];

  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Field label="Octal mode" value={octal} onChange={(v) => /^[0-7]{1,4}$/.test(v) && setMode(parseInt(v, 8))} />
          <div className="space-y-1">
            {[
              [0o4000, 'SUID: runs as the file’s owner'],
              [0o2000, 'SGID: runs as the group / new files inherit the group'],
              [0o1000, 'Sticky: only owners may delete in a shared directory'],
            ].map(([b, label]) => (
              <label key={b as number} className="flex items-center gap-2 text-sm text-ink-soft">
                <input type="checkbox" checked={bit(b as number)} onChange={() => toggle(b as number)} /> {label as string}
              </label>
            ))}
          </div>
        </>
      }
      stats={
        <>
          <Stat label="chmod" value={<span className="font-mono">{octal}</span>} />
          <Stat label="ls -l shows" value={<span className="font-mono">-{sym.join('')}</span>} />
        </>
      }
    >
      <div className="overflow-x-auto">
        <table className="w-full min-w-[320px] text-center text-sm">
          <thead>
            <tr className="text-xs text-muted">
              <th className="text-left font-semibold">Who</th>
              <th>Read (4)</th>
              <th>Write (2)</th>
              <th>Execute (1)</th>
              <th>Digit</th>
            </tr>
          </thead>
          <tbody>
            {who.map((w, k) => {
              const shift = 6 - 3 * k;
              return (
                <tr key={w} className="border-t border-line">
                  <td className="py-2 text-left font-semibold text-ink">{w}</td>
                  {[4, 2, 1].map((v) => (
                    <td key={v}>
                      <input type="checkbox" aria-label={`${w} ${v}`} checked={bit(v << shift)} onChange={() => toggle(v << shift)} className="h-4 w-4 accent-[var(--cy-brand)]" />
                    </td>
                  ))}
                  <td className="font-mono text-brand-ink">{(mode >> shift) & 7}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {bit(0o002) && <div className="mt-3 rounded-xl bg-amber-500/10 px-3 py-2 text-sm text-ink">⚠ Anyone on the system can modify this file. On a script that root runs, that’s a privilege escalation.</div>}
      {bit(0o4000) && <div className="mt-2 rounded-xl bg-rose-500/10 px-3 py-2 text-sm text-ink">⚠ SUID: if root owns this program, every user runs it with root’s privileges. Audit these with find / -perm -4000.</div>}
      <Note>Each digit is a sum: read 4 + write 2 + execute 1. 755 is rwxr-xr-x (owner can change it, everyone can run it); 600 is rw------- (private).</Note>
    </LabFrame>
  );
}
