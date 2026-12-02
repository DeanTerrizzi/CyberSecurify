import { useEffect, useMemo, useState } from 'react';
import { CircleCheck, CircleX, Dices, LoaderCircle, Plus, Trash2 } from 'lucide-react';
import { C, Line, Plot } from '@/components/charts';
import { CodeEditor } from '@/components/CodeEditor';
import { Button, Segmented, Stat, Toggle } from '@/components/ui';
import { evaluateFirewall, parseIdsRule, scoreIds, simulateSpread, type FwPacket, type FwRule, type TrafficEvent } from '@/lib/sec/defense';
import { Random } from '@/lib/random';
import { runQuery, sqlEngine, type Database, type QueryResult } from '@/lib/sqljs';
import { cn } from '@/lib/util';
import { LabFrame, Note, type WidgetProps } from '../common';
import { Area, Mono } from './kit';

/* ------------------------------------ Firewall ------------------------------------ */

const FW_PACKETS: FwPacket[] = [
  { label: 'Customer → web server (HTTPS)', proto: 'tcp', src: '203.0.113.9', dst: '10.0.1.10', port: 443, shouldPass: true },
  { label: 'Customer → web server (SSH)', proto: 'tcp', src: '203.0.113.9', dst: '10.0.1.10', port: 22, shouldPass: false },
  { label: 'Admin VPN → bastion (SSH)', proto: 'tcp', src: '10.8.0.5', dst: '10.0.2.5', port: 22, shouldPass: true },
  { label: 'Internet → database', proto: 'tcp', src: '198.51.100.7', dst: '10.0.3.20', port: 5432, shouldPass: false },
  { label: 'Web server → database', proto: 'tcp', src: '10.0.1.10', dst: '10.0.3.20', port: 5432, shouldPass: true },
  { label: 'Reply from an update server', proto: 'tcp', src: '192.0.2.80', dst: '10.0.1.10', port: 50544, established: true, shouldPass: true },
  { label: 'Internet ping sweep', proto: 'icmp', src: '198.51.100.7', dst: '10.0.1.10', port: 0, shouldPass: false },
  { label: 'Workstation → internal DNS', proto: 'udp', src: '10.0.4.15', dst: '10.0.2.53', port: 53, shouldPass: true },
];

const START_RULES: FwRule[] = [
  { action: 'allow', proto: 'tcp', src: 'any', dst: '10.0.1.10', port: 'any' },
  { action: 'allow', proto: 'any', src: 'any', dst: '10.0.3.20', port: '5432' },
  { action: 'allow', proto: 'udp', src: '10.0.0.0/8', dst: '10.0.2.53', port: '53' },
];

export function FirewallRules(props: WidgetProps) {
  const [rules, setRules] = useState<FwRule[]>(START_RULES);
  const [defaultAction, setDefault] = useState<'allow' | 'deny'>('allow');
  const [stateful, setStateful] = useState(false);
  const results = FW_PACKETS.map((p) => ({ p, r: evaluateFirewall(rules, p, { defaultAction, stateful }) }));
  const right = results.filter(({ p, r }) => (r.action === 'allow') === p.shouldPass).length;
  const update = (i: number, patch: Partial<FwRule>) => setRules(rules.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  const input = (i: number, k: 'src' | 'dst' | 'port', w: string) => (
    <input value={rules[i][k]} onChange={(e) => update(i, { [k]: e.target.value })} className={cn('rounded-lg border border-line bg-surface px-1.5 py-1 font-mono text-xs', w)} />
  );
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Segmented value={defaultAction} onChange={setDefault} options={[{ value: 'allow', label: 'Default: allow' }, { value: 'deny', label: 'Default: deny' }]} />
          <Toggle checked={stateful} onChange={setStateful} label="Stateful" description="Automatically allow replies to connections that were allowed out." />
          <p className="text-xs text-muted">Rules are checked top to bottom; the first match wins. Goal: every packet handled as intended.</p>
        </>
      }
      stats={<Stat label="Handled correctly" value={`${right}/${FW_PACKETS.length}`} tone={right === FW_PACKETS.length ? 'good' : undefined} />}
    >
      <div className="space-y-1.5 overflow-x-auto">
        {rules.map((r, i) => (
          <div key={i} className="flex min-w-max items-center gap-1.5 text-xs">
            <span className="w-5 text-faint">{i + 1}</span>
            <select value={r.action} onChange={(e) => update(i, { action: e.target.value as FwRule['action'] })} className="rounded-lg border border-line bg-surface px-1 py-1">
              <option value="allow">allow</option>
              <option value="deny">deny</option>
            </select>
            <select value={r.proto} onChange={(e) => update(i, { proto: e.target.value as FwRule['proto'] })} className="rounded-lg border border-line bg-surface px-1 py-1">
              {['any', 'tcp', 'udp', 'icmp'].map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
            {input(i, 'src', 'w-28')}→{input(i, 'dst', 'w-28')}
            port {input(i, 'port', 'w-16')}
            <button type="button" aria-label="Delete rule" onClick={() => setRules(rules.filter((_, j) => j !== i))} className="p-1 text-faint hover:text-bad">
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          </div>
        ))}
        <Button size="sm" variant="secondary" onClick={() => setRules([...rules, { action: 'allow', proto: 'tcp', src: 'any', dst: 'any', port: '443' }])}>
          <Plus className="h-4 w-4" /> Add rule
        </Button>
      </div>
      <div className="mt-4 grid gap-1.5 sm:grid-cols-2">
        {results.map(({ p, r }) => {
          const ok = (r.action === 'allow') === p.shouldPass;
          return (
            <div key={p.label} className={cn('flex items-center gap-2 rounded-xl border px-3 py-2 text-sm', ok ? 'border-emerald-400/40' : 'border-rose-400/50 bg-rose-500/[0.05]')}>
              {ok ? <CircleCheck className="h-4 w-4 shrink-0 text-good" /> : <CircleX className="h-4 w-4 shrink-0 text-bad" />}
              <div className="min-w-0">
                <div className="truncate font-semibold text-ink">{p.label}</div>
                <div className="font-mono text-[11px] text-muted">
                  {p.proto} {p.src} → {p.dst}
                  {p.proto !== 'icmp' ? `:${p.port}` : ''} · {r.action}
                  {r.rule !== null ? ` (rule ${r.rule + 1})` : p.established && stateful ? ' (state table)' : ' (default)'}
                </div>
              </div>
            </div>
          );
        })}
      </div>
      <Note>Professional rule sets end with “deny everything else” and open only what a service needs, to only the sources that need it. Rule order matters: a broad allow above a specific deny makes the deny dead code.</Note>
    </LabFrame>
  );
}

/* ------------------------------------ Port scan ------------------------------------ */

type PortState = 'open' | 'closed' | 'filtered';
const HOSTS: { ip: string; name: string; ports: Record<number, PortState> }[] = [
  { ip: '10.0.5.2', name: 'web server', ports: { 22: 'filtered', 80: 'open', 443: 'open', 3306: 'closed' } },
  { ip: '10.0.5.3', name: 'file server', ports: { 22: 'open', 445: 'open', 3389: 'filtered', 80: 'closed' } },
  { ip: '10.0.5.4', name: 'printer', ports: { 80: 'open', 9100: 'open', 22: 'closed', 443: 'closed' } },
];
const SCAN_PORTS = [22, 80, 443, 445, 3306, 3389, 9100];

const EXCHANGE: Record<'connect' | 'syn', Record<PortState, string>> = {
  connect: { open: 'SYN → SYN-ACK → ACK → RST (full connection; the service may log it)', closed: 'SYN → RST-ACK', filtered: 'SYN → … (no reply; firewall dropped it)' },
  syn: { open: 'SYN → SYN-ACK → RST (half-open: the handshake never completes)', closed: 'SYN → RST-ACK', filtered: 'SYN → … (no reply)' },
};

export function PortScan(props: WidgetProps) {
  const [type, setType] = useState<'connect' | 'syn'>('syn');
  const [host, setHost] = useState(HOSTS[0].ip);
  const h = HOSTS.find((x) => x.ip === host)!;
  const state = (p: number): PortState => h.ports[p] ?? 'closed';
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Segmented value={host} onChange={setHost} options={HOSTS.map((x) => ({ value: x.ip, label: x.name }))} />
          <Segmented value={type} onChange={setType} options={[{ value: 'syn', label: 'SYN scan (-sS)' }, { value: 'connect', label: 'Connect scan (-sT)' }]} />
          <p className="text-xs text-muted">Authorised internal assessment of a lab network. Scanning systems you don’t own or have permission to test can be illegal.</p>
        </>
      }
      stats={
        <>
          <Stat label="Open" value={SCAN_PORTS.filter((p) => state(p) === 'open').length} />
          <Stat label="Filtered" value={SCAN_PORTS.filter((p) => state(p) === 'filtered').length} />
        </>
      }
    >
      <Mono label={`Scan report for ${h.ip} (${h.name})`}>
        {`PORT      STATE     SERVICE\n${SCAN_PORTS.map((p) => `${`${p}/tcp`.padEnd(10)}${state(p).padEnd(10)}${({ 22: 'ssh', 80: 'http', 443: 'https', 445: 'microsoft-ds', 3306: 'mysql', 3389: 'ms-wbt-server', 9100: 'jetdirect' } as Record<number, string>)[p]}`).join('\n')}`}
      </Mono>
      <div className="mt-3 space-y-1 text-sm">
        {(['open', 'closed', 'filtered'] as PortState[]).map((s) => (
          <div key={s} className="flex gap-2">
            <span className="w-16 font-semibold text-ink">{s}</span>
            <span className="font-mono text-xs text-ink-soft">{EXCHANGE[type][s]}</span>
          </div>
        ))}
      </div>
      <Note>
        Closed means the host answered “nothing here” (RST); filtered means silence, usually a firewall. Defenders see scans as many short connection attempts from one source across many ports or hosts.
        A printer exposing port 9100 is a reminder that every device is part of the attack surface.
      </Note>
    </LabFrame>
  );
}

/* ------------------------------------- IDS rules ------------------------------------- */

const TRAFFIC: TrafficEvent[] = [
  { proto: 'tcp', src: '203.0.113.40', sport: 51000, dst: '10.0.1.10', dport: 80, payload: "GET /products?id=1' UNION SELECT username,password FROM users-- HTTP/1.1", malicious: true, desc: 'SQL injection attempt' },
  { proto: 'tcp', src: '203.0.113.40', sport: 51001, dst: '10.0.1.10', dport: 80, payload: 'GET /products?id=1%27%20union%20select%20null,version()-- HTTP/1.1', malicious: true, desc: 'URL-encoded SQL injection' },
  { proto: 'tcp', src: '198.51.100.12', sport: 52000, dst: '10.0.1.10', dport: 80, payload: 'GET /blog/union-strikes-a-deal-select-members-vote HTTP/1.1', malicious: false, desc: 'News article with “union” and “select” in the URL' },
  { proto: 'tcp', src: '198.51.100.13', sport: 52001, dst: '10.0.1.10', dport: 80, payload: 'GET /download?file=../../../../etc/passwd HTTP/1.1', malicious: true, desc: 'Path traversal' },
  { proto: 'tcp', src: '198.51.100.14', sport: 52002, dst: '10.0.1.10', dport: 80, payload: 'GET /help/select-your-plan HTTP/1.1', malicious: false, desc: 'Normal help page' },
  { proto: 'tcp', src: '203.0.113.41', sport: 53000, dst: '10.0.1.10', dport: 80, payload: 'GET / HTTP/1.1\r\nUser-Agent: sqlmap/1.8', malicious: true, desc: 'Automated SQL injection tool' },
  { proto: 'tcp', src: '203.0.113.42', sport: 53001, dst: '10.0.1.10', dport: 443, payload: '[TLS encrypted application data]', malicious: true, desc: 'An attack inside HTTPS (invisible without TLS inspection)' },
  { proto: 'tcp', src: '10.0.4.15', sport: 53002, dst: '10.0.1.10', dport: 80, payload: 'POST /search q=turtle mug', malicious: false, desc: 'Employee searching the shop' },
];

export function IdsRules(props: WidgetProps) {
  const [text, setText] = useState('alert http any any -> any 80 (msg:"Possible SQL injection"; content:"union"; nocase; content:"select"; nocase; sid:1000001;)');
  const parsed = parseIdsRule(text);
  const score = parsed.rule ? scoreIds(parsed.rule, TRAFFIC) : null;
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Area label="Your rule (Suricata syntax, teaching subset)" value={text} onChange={setText} rows={4} />
          <div className="flex flex-wrap gap-1.5">
            {[
              'alert http any any -> any 80 (msg:"Possible SQL injection"; content:"union"; nocase; content:"select"; nocase; sid:1000001;)',
              "alert http any any -> any 80 (msg:\"SQLi quote+union\"; content:\"' union\"; nocase; sid:1000002;)",
              'alert http any any -> any 80 (msg:"Path traversal"; content:"../"; sid:1000003;)',
              'alert http any any -> any any (msg:"sqlmap user agent"; content:"sqlmap"; nocase; sid:1000004;)',
            ].map((r) => (
              <button key={r} type="button" onClick={() => setText(r)} className="rounded-lg border border-line px-2 py-1 text-left font-mono text-[10px] text-muted hover:text-ink">
                {r.match(/msg:"([^"]+)"/)?.[1]}
              </button>
            ))}
          </div>
        </>
      }
      stats={
        score && (
          <>
            <Stat label="True positives" value={score.tp} tone="good" />
            <Stat label="False positives" value={score.fp} tone={score.fp ? 'bad' : undefined} />
            <Stat label="Missed attacks" value={score.fn} tone={score.fn ? 'bad' : undefined} />
          </>
        )
      }
    >
      {parsed.error ? (
        <div className="rounded-xl bg-rose-500/10 p-3 text-sm text-bad-ink">{parsed.error}</div>
      ) : (
        <div className="space-y-1.5">
          {TRAFFIC.map((e, i) => {
            const hit = score!.hits[i];
            const good = hit === e.malicious;
            return (
              <div key={i} className={cn('rounded-xl border px-3 py-2 text-sm', good ? 'border-line' : 'border-rose-400/50 bg-rose-500/[0.05]')}>
                <div className="flex flex-wrap items-center gap-2">
                  <span className={cn('rounded px-1.5 text-[10px] font-bold', hit ? 'bg-amber-500/20 text-ink' : 'bg-surface-2 text-muted')}>{hit ? 'ALERT' : 'quiet'}</span>
                  <span className="font-semibold text-ink">{e.desc}</span>
                  <span className={cn('ml-auto text-xs font-semibold', good ? 'text-good-ink' : 'text-bad-ink')}>{good ? (hit ? 'caught' : 'correctly quiet') : hit ? 'false positive' : 'missed'}</span>
                </div>
                <div className="mt-0.5 font-mono text-[11px] break-all text-muted">
                  :{e.dport} {e.payload}
                </div>
              </div>
            );
          })}
        </div>
      )}
      <Note>Signatures trade precision for recall: tighter content matches cut false positives but miss variations like URL encoding. And no payload rule can see inside encrypted traffic.</Note>
    </LabFrame>
  );
}

/* ----------------------------------- Log hunting (SQL) ----------------------------------- */

function logSetup(): string {
  const rows: string[] = [];
  let t = 0;
  const ts = () => `2026-11-30 0${3 + Math.floor(t / 60)}:${String(t++ % 60).padStart(2, '0')}:00`;
  for (let i = 0; i < 46; i++) rows.push(`INSERT INTO auth VALUES ('${ts()}', '${['root', 'admin', 'deploy', 'test'][i % 4]}', '203.0.113.45', 'FAIL', 'ssh');`);
  rows.push(`INSERT INTO auth VALUES ('${ts()}', 'deploy', '203.0.113.45', 'SUCCESS', 'ssh');`);
  for (const [u, ip, r] of [['alice', '10.0.0.23', 'FAIL'], ['alice', '10.0.0.23', 'SUCCESS'], ['bob', '10.0.0.31', 'SUCCESS'], ['guest', '198.51.100.8', 'FAIL'], ['guest', '198.51.100.8', 'FAIL']]) rows.push(`INSERT INTO auth VALUES ('${ts()}', '${u}', '${ip}', '${r}', 'vpn');`);
  const procs = [
    ['fin-ws-042', 'r.okafor', 'WINWORD.EXE', 'powershell.exe', 'powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA'],
    ['fin-ws-042', 'r.okafor', 'explorer.exe', 'chrome.exe', 'chrome.exe --profile-directory=Default'],
    ['hr-ws-007', 'm.chen', 'explorer.exe', 'excel.exe', 'EXCEL.EXE /dde'],
    ['srv-file-01', 'svc-backup', 'services.exe', 'vssadmin.exe', 'vssadmin.exe delete shadows /all /quiet'],
    ['dev-ws-019', 'k.bose', 'explorer.exe', 'code.exe', 'Code.exe .'],
    ['dev-ws-019', 'k.bose', 'cmd.exe', 'powershell.exe', 'powershell.exe Get-ChildItem'],
  ];
  for (const p of procs) rows.push(`INSERT INTO process VALUES ('${ts()}', '${p[0]}', '${p[1]}', '${p[2]}', '${p[3]}', '${p[4]}');`);
  const tunnel = 'a9f3k2q8z1x7c6v5b4n3m2l1k0j9h8g7f6d5s4a3p2o1i0u9y8t7r6e5w4q3';
  for (let i = 0; i < 12; i++) rows.push(`INSERT INTO dns VALUES ('${ts()}', '10.30.4.77', '${tunnel.slice(i % 7)}${i}.cdn-sync.example', 'TXT');`);
  for (const q of ['www.larkspur.example', 'login.microsoftonline.example', 'updates.vendor-os.example', 'mail.larkspur.example']) rows.push(`INSERT INTO dns VALUES ('${ts()}', '10.30.4.12', '${q}', 'A');`);
  return `CREATE TABLE auth (time TEXT, username TEXT, src_ip TEXT, result TEXT, service TEXT);
CREATE TABLE process (time TEXT, host TEXT, username TEXT, parent TEXT, image TEXT, cmdline TEXT);
CREATE TABLE dns (time TEXT, client TEXT, query TEXT, qtype TEXT);
${rows.join('\n')}`;
}

const HUNTS = [
  { q: 'Which source IP has the most failed logins?', sql: "SELECT src_ip, COUNT(*) AS failures\nFROM auth WHERE result = 'FAIL'\nGROUP BY src_ip ORDER BY failures DESC;" },
  { q: 'Did that IP ever log in successfully, and as whom?', sql: "SELECT time, username, service FROM auth\nWHERE src_ip = '203.0.113.45' AND result = 'SUCCESS';" },
  { q: 'Which Office apps spawned PowerShell?', sql: "SELECT time, host, username, cmdline FROM process\nWHERE image = 'powershell.exe' AND parent IN ('WINWORD.EXE', 'EXCEL.EXE');" },
  { q: 'Which client is making long, unique DNS queries?', sql: 'SELECT client, COUNT(*) AS queries, AVG(LENGTH(query)) AS avg_len\nFROM dns GROUP BY client ORDER BY avg_len DESC;' },
  { q: 'Any sign of ransomware preparation?', sql: "SELECT time, host, cmdline FROM process WHERE cmdline LIKE '%shadows%';" },
];

export function LogHunting(props: WidgetProps) {
  const [db, setDb] = useState<Database | null>(null);
  const [sql, setSql] = useState(HUNTS[0].sql);
  const [res, setRes] = useState<QueryResult | null>(null);
  useEffect(() => {
    let live = true;
    void sqlEngine().then((SQL) => {
      if (!live) return;
      const d = new SQL.Database();
      d.exec(logSetup());
      setDb(d);
      setRes(runQuery(d, HUNTS[0].sql));
    });
    return () => {
      live = false;
    };
  }, []);
  const run = () => db && setRes(runQuery(db, sql));
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <div className="text-xs font-semibold text-muted">Hunting questions</div>
          <div className="space-y-1.5">
            {HUNTS.map((h, i) => (
              <button
                key={h.q}
                type="button"
                onClick={() => {
                  setSql(h.sql);
                  if (db) setRes(runQuery(db, h.sql));
                }}
                className="block w-full rounded-xl border border-line px-3 py-2 text-left text-sm text-ink-soft hover:border-brand hover:text-ink"
              >
                {i + 1}. {h.q}
              </button>
            ))}
          </div>
          <p className="text-xs text-muted">Tables: auth(time, username, src_ip, result, service) · process(time, host, username, parent, image, cmdline) · dns(time, client, query, qtype)</p>
        </>
      }
    >
      <CodeEditor value={sql} onChange={setSql} onRun={run} language="sql" minHeight="110px" maxHeight="220px" />
      <div className="mt-2">
        <Button variant="primary" onClick={run} disabled={!db}>
          {db ? 'Run query' : <LoaderCircle className="h-4 w-4 animate-spin" />}
        </Button>
      </div>
      <div className="mt-3">
        {res &&
          (res.error ? (
            <div className="rounded-xl bg-rose-500/10 p-3 font-mono text-xs text-bad-ink">{res.error}</div>
          ) : (
            <div className="max-h-64 overflow-auto rounded-xl border border-line">
              <table className="w-full text-left font-mono text-xs">
                <thead className="sticky top-0 bg-surface-2">
                  <tr>
                    {res.columns.map((c) => (
                      <th key={c} className="px-2 py-1.5 text-muted">
                        {c}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {res.rows.map((r, i) => (
                    <tr key={i} className="border-t border-line">
                      {r.map((v, j) => (
                        <td key={j} className="px-2 py-1 break-all text-ink">
                          {typeof v === 'number' ? (Number.isInteger(v) ? v : v.toFixed(1)) : String(v)}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}
      </div>
      <Note>A real SQL database in the app, playing the part of a SIEM. Splunk’s SPL, Microsoft’s KQL and Elastic’s ES|QL differ in syntax, but the moves are the same: filter, group, count, sort, pivot.</Note>
    </LabFrame>
  );
}

/* ----------------------------------- ATT&CK mapper ----------------------------------- */

export const TACTICS = [
  { id: 'TA0043', name: 'Reconnaissance' },
  { id: 'TA0042', name: 'Resource Development' },
  { id: 'TA0001', name: 'Initial Access' },
  { id: 'TA0002', name: 'Execution' },
  { id: 'TA0003', name: 'Persistence' },
  { id: 'TA0004', name: 'Privilege Escalation' },
  { id: 'TA0005', name: 'Stealth' },
  { id: 'TA0112', name: 'Defense Impairment' },
  { id: 'TA0006', name: 'Credential Access' },
  { id: 'TA0007', name: 'Discovery' },
  { id: 'TA0008', name: 'Lateral Movement' },
  { id: 'TA0009', name: 'Collection' },
  { id: 'TA0011', name: 'Command and Control' },
  { id: 'TA0010', name: 'Exfiltration' },
  { id: 'TA0040', name: 'Impact' },
];

const STORY: { event: string; tactic: string; technique: string }[] = [
  { event: 'A finance clerk opens a macro-enabled “invoice” from an unknown sender.', tactic: 'Initial Access', technique: 'T1566.001 Phishing: Spearphishing Attachment' },
  { event: 'The macro launches PowerShell with a Base64-encoded command.', tactic: 'Execution', technique: 'T1059.001 Command and Scripting Interpreter: PowerShell' },
  { event: 'A registry Run key makes the implant start at every logon.', tactic: 'Persistence', technique: 'T1547.001 Boot or Logon Autostart Execution: Registry Run Keys' },
  { event: 'The implant beacons to its server over HTTPS every 60 seconds.', tactic: 'Command and Control', technique: 'T1071.001 Application Layer Protocol: Web Protocols' },
  { event: 'The implant is renamed svchost.exe to blend in with Windows processes.', tactic: 'Stealth', technique: 'T1036 Masquerading' },
  { event: 'The attacker reads LSASS memory to steal credentials.', tactic: 'Credential Access', technique: 'T1003.001 OS Credential Dumping: LSASS Memory' },
  { event: 'They list the members of the Domain Admins group.', tactic: 'Discovery', technique: 'T1069.002 Permission Groups Discovery: Domain Groups' },
  { event: 'They RDP into the file server with a stolen admin account.', tactic: 'Lateral Movement', technique: 'T1021.001 Remote Services: Remote Desktop Protocol' },
  { event: 'They stop the EDR agent on the file server.', tactic: 'Defense Impairment', technique: 'T1685 Disable or Modify Tools (new in v19, replacing T1562)' },
  { event: 'Finance folders are zipped and uploaded to a cloud storage site.', tactic: 'Exfiltration', technique: 'T1567.002 Exfiltration Over Web Service: to Cloud Storage' },
  { event: 'Shadow copies are deleted, then files are encrypted.', tactic: 'Impact', technique: 'T1490 Inhibit System Recovery; T1486 Data Encrypted for Impact' },
];

export function AttackMapper(props: WidgetProps) {
  const [picks, setPicks] = useState<Record<number, string>>({});
  const [checked, setChecked] = useState(false);
  const right = STORY.filter((s, i) => picks[i] === s.tactic).length;
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <p className="text-sm text-ink-soft">Map each step of this intrusion to its ATT&CK tactic: the attacker’s goal at that moment. Tactics are the “why”; techniques are the “how”.</p>
          <div className="flex gap-2">
            <Button variant="primary" onClick={() => setChecked(true)}>
              Check my mapping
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
      stats={checked ? <Stat label="Correct" value={`${right}/${STORY.length}`} tone={right === STORY.length ? 'good' : undefined} /> : undefined}
    >
      <div className="space-y-2">
        {STORY.map((s, i) => {
          const ok = picks[i] === s.tactic;
          return (
            <div key={i} className={cn('rounded-xl border px-3 py-2 text-sm', checked ? (ok ? 'border-emerald-400/50' : 'border-rose-400/50') : 'border-line')}>
              <div className="flex flex-wrap items-center gap-2">
                <span className="min-w-0 flex-1 text-ink">
                  {i + 1}. {s.event}
                </span>
                <select value={picks[i] ?? ''} onChange={(e) => setPicks({ ...picks, [i]: e.target.value })} className="rounded-lg border border-line bg-surface px-2 py-1 text-xs">
                  <option value="">Choose a tactic…</option>
                  {TACTICS.map((t) => (
                    <option key={t.id} value={t.name}>
                      {t.name}
                    </option>
                  ))}
                </select>
              </div>
              {checked && (
                <div className={cn('mt-1 text-xs', ok ? 'text-good-ink' : 'text-bad-ink')}>
                  {ok ? '✓' : `✗ ${s.tactic}`} · {s.technique}
                </div>
              )}
            </div>
          );
        })}
      </div>
      <Note>ATT&CK v19 (April 2026) split the old Defense Evasion tactic into Stealth (hiding) and Defense Impairment (breaking defenses). Older reports and tools still use the previous names and IDs.</Note>
    </LabFrame>
  );
}

/* ----------------------------------- Incident timeline ----------------------------------- */

const RAW_EVENTS = [
  { src: 'Email gateway (UTC)', raw: '2026-11-28 14:02:11Z', utc: '2026-11-28 14:02', text: 'Phishing email delivered to r.okafor', phase: 'Initial access' },
  { src: 'EDR (UTC−5, local)', raw: '11/28/2026 09:05:40 AM -05:00', utc: '2026-11-28 14:05', text: 'WINWORD.EXE spawns powershell.exe -enc …', phase: 'Execution' },
  { src: 'Proxy (epoch)', raw: '1795874760', utc: '2026-11-28 14:06', text: 'First HTTPS beacon to 203.0.113.12', phase: 'Command and control' },
  { src: 'Domain controller (UTC)', raw: '2026-11-29T02:15:09Z', utc: '2026-11-29 02:15', text: '4769: service ticket requests for many SPNs from fin-ws-042', phase: 'Credential access' },
  { src: 'File server (UTC−5, local)', raw: '11/30/2026 10:41:00 PM -05:00', utc: '2026-12-01 03:41', text: 'RDP logon as adm-tkeller from fin-ws-042', phase: 'Lateral movement' },
  { src: 'Firewall (UTC)', raw: '2026-12-01T03:58:30Z', utc: '2026-12-01 03:58', text: '120 GB uploaded to a cloud storage provider', phase: 'Exfiltration' },
  { src: 'EDR (UTC−5, local)', raw: '11/30/2026 11:12:02 PM -05:00', utc: '2026-12-01 04:12', text: 'vssadmin delete shadows; mass file renames *.lkd', phase: 'Impact' },
];

export function IncidentTimeline(props: WidgetProps) {
  const [normalized, setNormalized] = useState(false);
  const rows = useMemo(() => (normalized ? [...RAW_EVENTS].sort((a, b) => a.utc.localeCompare(b.utc)) : [...RAW_EVENTS].sort((a, b) => a.raw.localeCompare(b.raw))), [normalized]);
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Toggle checked={normalized} onChange={setNormalized} label="Normalise every timestamp to UTC" description="Convert local times and Unix epoch seconds before sorting." />
          <p className="text-xs text-muted">Unsorted, the logs are ordered by their raw text, which mixes formats and time zones and puts events in an impossible order.</p>
        </>
      }
      stats={
        normalized ? (
          <>
            <Stat label="Dwell time" value="~2.6 days" sub="first email → encryption" />
            <Stat label="Earliest event" value="14:02 UTC, Nov 28" />
          </>
        ) : undefined
      }
    >
      <ol className="space-y-1.5">
        {rows.map((e) => (
          <li key={e.raw} className="grid gap-x-3 rounded-xl border border-line px-3 py-2 text-sm sm:grid-cols-[180px_minmax(0,1fr)]">
            <span className="font-mono text-xs text-muted">{normalized ? `${e.utc} UTC` : e.raw}</span>
            <span className="text-ink">
              {e.text} <span className="text-xs text-faint">({e.src})</span>
              {normalized && <span className="ml-2 rounded bg-brand/15 px-1.5 text-[10px] font-bold text-brand-ink">{e.phase}</span>}
            </span>
          </li>
        ))}
      </ol>
      <Note>Incident responders put every source into one time zone (UTC) before building a timeline. Get it wrong and you blame the wrong event, miss the entry point, or misreport when a breach began.</Note>
    </LabFrame>
  );
}

/* ----------------------------------- Ransomware spread ----------------------------------- */

export function RansomwareSpread(props: WidgetProps) {
  const [seed, setSeed] = useState(7);
  const [segmentation, setSeg] = useState(false);
  const [edr, setEdr] = useState(false);
  const [adminMfa, setMfa] = useState(false);
  const [backups, setBackups] = useState(false);
  const r = useMemo(() => simulateSpread(new Random(seed), { segmentation, edr, adminMfa, backups }), [seed, segmentation, edr, adminMfa, backups]);
  const xs = r.timeline.map((_, i) => i);
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Toggle checked={segmentation} onChange={setSeg} label="Network segmentation" description="Four segments; SMB and RDP blocked between them." />
          <Toggle checked={adminMfa} onChange={setMfa} label="MFA and tiering for admins" description="Stolen admin credentials stop working everywhere." />
          <Toggle checked={edr} onChange={setEdr} label="EDR with automatic isolation" description="Can spot the spread early and isolate infected hosts." />
          <Toggle checked={backups} onChange={setBackups} label="Offline, immutable, tested backups" description="Doesn’t slow the spread, but transforms recovery." />
          <Button variant="secondary" onClick={() => setSeed(Math.floor(Math.random() * 1e6))}>
            <Dices className="h-4 w-4" /> Run again
          </Button>
        </>
      }
      stats={
        <>
          <Stat label="Hosts encrypted" value={`${r.encrypted}/${r.hosts}`} tone={r.encrypted > 30 ? 'bad' : r.encrypted < 10 ? 'good' : undefined} />
          <Stat label="Detected at" value={r.detectedAt === null ? 'never' : `hour ${r.detectedAt}`} />
          <Stat label="Recovery" value={`~${r.recoveryDays} days`} />
        </>
      }
    >
      <Plot height={220} xDomain={[0, xs.length - 1]} yDomain={[0, r.hosts]} xLabel="Hours after the first click" yLabel="Encrypted hosts">
        {(s) => <Line s={s} xs={xs} ys={r.timeline} color={C.red} />}
      </Plot>
      <div className="mt-3 grid w-fit grid-cols-[repeat(15,minmax(0,1fr))] gap-1">
        {Array.from({ length: r.hosts }, (_, i) => {
          const hit = i < r.encrypted;
          return <span key={i} className={cn('h-3 w-3 rounded-[3px]', hit ? 'bg-rose-500' : 'bg-emerald-500/40', i % 15 === 0 && 'ml-0')} title={`segment ${Math.floor(i / 15) + 1}`} />;
        })}
      </div>
      <Note>A toy model with made-up probabilities, so trust the shape, not the numbers. Layered controls each buy time; together they turn a company-wide outage into a contained incident.</Note>
    </LabFrame>
  );
}

/* ----------------------------------- Phishing analyzer ----------------------------------- */

const EMAILS: Record<'phish' | 'legit', { headers: string; body: string; flags: string[] }> = {
  phish: {
    headers: `Return-Path: <bounce@mailer-7.example>
Received: from mailer-7.example (198.51.100.23) by mx.larkspur.example
Authentication-Results: mx.larkspur.example; spf=fail smtp.mailfrom=larkspur-labs.co; dkim=none; dmarc=fail header.from=larkspur-labs.co
From: "IT Support" <it-support@larkspur-labs.co>
Reply-To: helpdesk-reset@mailbox-secure.example
Subject: [URGENT] Your mailbox will be deleted in 2 hours`,
    body: 'Your mailbox has exceeded its quota and will be DELETED today. Verify your account now to avoid losing all email:\n\n[Keep my mailbox] → https://larkspur-mail.example-login.net/owa/verify',
    flags: ['Look-alike sender domain (larkspur-labs.co vs larkspur.example)', 'SPF fails and DMARC fails', 'Reply-To goes to a different domain', 'Urgency and a threat', 'The link’s real domain is not the company’s'],
  },
  legit: {
    headers: `Return-Path: <notifications@hr.larkspur.example>
Received: from mail-out.larkspur.example (10.0.9.25) by mx.larkspur.example
Authentication-Results: mx.larkspur.example; spf=pass smtp.mailfrom=hr.larkspur.example; dkim=pass header.d=larkspur.example; dmarc=pass header.from=larkspur.example
From: "People Team" <people@larkspur.example>
Subject: Benefits enrolment opens Monday`,
    body: 'Hi all, benefits enrolment opens Monday and closes on the 15th. Log in through the HR portal from the intranet home page as usual. Questions? Reply to this email.',
    flags: [],
  },
};

const ALL_FLAGS = [...EMAILS.phish.flags, 'Sent outside business hours', 'Contains an attachment'];

export function PhishingAnalyzer(props: WidgetProps) {
  const [which, setWhich] = useState<'phish' | 'legit'>('phish');
  const [picked, setPicked] = useState<string[]>([]);
  const [reveal, setReveal] = useState(false);
  const e = EMAILS[which];
  const right = ALL_FLAGS.filter((f) => picked.includes(f) === e.flags.includes(f)).length;
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Segmented
            value={which}
            onChange={(v) => {
              setWhich(v);
              setPicked([]);
              setReveal(false);
            }}
            options={[{ value: 'phish', label: 'Email 1' }, { value: 'legit', label: 'Email 2' }]}
          />
          <div className="text-xs font-semibold text-muted">Which red flags are present?</div>
          {ALL_FLAGS.map((f) => (
            <label key={f} className="flex items-start gap-2 text-sm text-ink-soft">
              <input type="checkbox" className="mt-1" checked={picked.includes(f)} onChange={() => setPicked(picked.includes(f) ? picked.filter((x) => x !== f) : [...picked, f])} />
              {f}
            </label>
          ))}
          <Button variant="primary" onClick={() => setReveal(true)}>
            Check
          </Button>
        </>
      }
      stats={reveal ? <Stat label="Flags judged correctly" value={`${right}/${ALL_FLAGS.length}`} tone={right === ALL_FLAGS.length ? 'good' : undefined} /> : undefined}
    >
      <Mono label="Headers">{e.headers}</Mono>
      <Mono label="Body" className="mt-2">
        {e.body}
      </Mono>
      {reveal && (
        <div className="mt-3 rounded-xl border border-line p-3 text-sm text-ink-soft">
          {e.flags.length ? (
            <>
              <b className="text-ink">Verdict: phishing.</b> {e.flags.join('; ')}. Report it, and check whether anyone clicked.
            </>
          ) : (
            <>
              <b className="text-ink">Verdict: legitimate.</b> SPF, DKIM and DMARC pass for the company’s own domain, it comes through the company’s mail server, and it asks you to use the usual portal rather than
              a link. Passing checks alone don’t prove an email is honest (a compromised account passes too), but nothing here asks you to do anything risky.
            </>
          )}
        </div>
      )}
    </LabFrame>
  );
}
