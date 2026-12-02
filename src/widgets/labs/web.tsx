import { useEffect, useMemo, useState } from 'react';
import { ArrowRight, LoaderCircle } from 'lucide-react';
import { Button, Segmented, Stat, Toggle } from '@/components/ui';
import { escapeHtml, findXss } from '@/lib/sec/xss';
import { crackJwtSecret, csrfOutcome, decodeJwt, signJwt, simulateFetch, verifyJwt, WORDLIST, type SameSite, type SsrfDefense } from '@/lib/sec/web';
import { runQuery, sqlEngine, type Database, type QueryResult } from '@/lib/sqljs';
import { cn } from '@/lib/util';
import { LabFrame, Note, str, type WidgetProps } from '../common';
import { Area, Field, Mono } from './kit';

function ResultTable({ res }: { res: QueryResult }) {
  if (res.error) return <div className="rounded-xl bg-rose-500/10 p-3 font-mono text-xs text-bad-ink">SQL error: {res.error}</div>;
  if (!res.rows.length) return <div className="rounded-xl border border-line p-3 text-sm text-muted">No rows.</div>;
  return (
    <div className="max-h-64 overflow-auto rounded-xl border border-line">
      <table className="w-full text-left font-mono text-xs">
        <thead className="sticky top-0 bg-surface-2">
          <tr>
            {res.columns.map((c) => (
              <th key={c} className="px-2 py-1.5 font-semibold text-muted">
                {c}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {res.rows.map((r, i) => (
            <tr key={i} className="border-t border-line">
              {r.map((v, j) => (
                <td key={j} className="px-2 py-1 text-ink">
                  {String(v)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/* ---------------------------------- SQL injection ---------------------------------- */

const SQLI_SETUP = `CREATE TABLE users (id INTEGER, username TEXT, password_hash TEXT, role TEXT);
INSERT INTO users VALUES (1, 'admin', '$argon2id$v=19$m=65536,t=3,p=4$ZXhhbXBsZQ$example-admin-hash', 'admin'),
 (2, 'alice', '$argon2id$v=19$m=65536,t=3,p=4$ZXhhbXBsZQ$example-alice-hash', 'user'),
 (3, 'bob', '$argon2id$v=19$m=65536,t=3,p=4$ZXhhbXBsZQ$example-bob-hash', 'user');
CREATE TABLE products (id INTEGER, name TEXT, price REAL);
INSERT INTO products VALUES (1, 'Turtle mug', 12.5), (2, 'Shell sticker', 2.0), (3, 'Firewall hoodie', 39.0);
CREATE TABLE secrets (id INTEGER, note TEXT, flag TEXT);
INSERT INTO secrets VALUES (1, 'vault code (CTF Arena)', 'CY{un10n_s3l3ct_th3_s3cr3ts}');`;

export function SqlInjection(props: WidgetProps) {
  const [db, setDb] = useState<Database | null>(null);
  const [mode, setMode] = useState<'login' | 'search'>((str(props, 'mode', 'login') as 'login') ?? 'login');
  const [safe, setSafe] = useState(false);
  const [user, setUser] = useState("admin'--");
  const [pass, setPass] = useState('anything');
  const [term, setTerm] = useState("x' UNION SELECT username, password_hash FROM users--");

  useEffect(() => {
    let live = true;
    void sqlEngine().then((SQL) => {
      if (!live) return;
      const d = new SQL.Database();
      d.exec(SQLI_SETUP);
      setDb(d);
    });
    return () => {
      live = false;
    };
  }, []);

  const query = mode === 'login' ? `SELECT id, username, role FROM users WHERE username = '${user}' AND password_hash = '${pass}'` : `SELECT name, price FROM products WHERE name LIKE '%${term}%'`;
  const shown = safe ? (mode === 'login' ? 'SELECT id, username, role FROM users WHERE username = ? AND password_hash = ?' : "SELECT name, price FROM products WHERE name LIKE '%' || ? || '%'") : query;
  const res: QueryResult | null = db
    ? safe
      ? mode === 'login'
        ? runQuery(db, shown, [user, pass])
        : runQuery(db, shown, [term])
      : runQuery(db, query)
    : null;
  const loggedIn = mode === 'login' && res && !res.error && res.rows.length > 0 ? String(res.rows[0][1]) : null;

  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Segmented value={mode} onChange={setMode} options={[{ value: 'login', label: 'Login form' }, { value: 'search', label: 'Product search' }]} />
          {mode === 'login' ? (
            <>
              <Field label="Username" value={user} onChange={setUser} />
              <Field label="Password" value={pass} onChange={setPass} />
            </>
          ) : (
            <Field label="Search" value={term} onChange={setTerm} />
          )}
          <Toggle checked={safe} onChange={setSafe} label="Use a parameterised query" description="The input travels separately from the SQL, so it can never change the query’s structure." />
          <div className="flex flex-wrap gap-1.5">
            {(mode === 'login' ? ["admin'--", "' OR '1'='1' --", 'alice'] : ["x' UNION SELECT username, password_hash FROM users--", "' UNION SELECT name, sql FROM sqlite_master--", "x' UNION SELECT username, password_hash, role FROM users--", 'mug']).map((x) => (
              <button key={x} type="button" onClick={() => (mode === 'login' ? setUser(x) : setTerm(x))} className="rounded-lg border border-line px-2 py-1 font-mono text-[11px] text-muted hover:text-ink">
                {x}
              </button>
            ))}
          </div>
        </>
      }
      stats={
        mode === 'login' ? (
          <Stat label={loggedIn ? 'Logged in as' : 'Result'} value={loggedIn ?? 'Login failed'} tone={loggedIn ? (safe ? 'good' : 'bad') : undefined} />
        ) : (
          <Stat label="Rows returned" value={res?.rows.length ?? '…'} />
        )
      }
    >
      <Mono label={safe ? 'The query (with placeholders)' : 'The query the app builds by gluing strings'}>{shown}</Mono>
      <div className="mt-3">{res ? <ResultTable res={res} /> : <LoaderCircle className="h-5 w-5 animate-spin text-muted" />}</div>
      <Note>
        This is a real SQLite database running in the app. A single quote in the input ends the string the developer opened, and -- comments out the rest. With parameters, the same input is just a
        strange username. The hashes shown are placeholders: real ones would then be cracked offline.
      </Note>
    </LabFrame>
  );
}

/* ------------------------------------- XSS ------------------------------------- */

export function XssSandbox(props: WidgetProps) {
  const [payload, setPayload] = useState('<img src=x onerror="alert(document.cookie)">');
  const [escape, setEscape] = useState(false);
  const [csp, setCsp] = useState(false);
  const html = `<h2>Search results for: ${escape ? escapeHtml(payload) : payload}</h2><p>No products found.</p>`;
  const findings = useMemo(() => findXss(html), [html]);
  const runs = findings.length > 0 && !csp;
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Area label="Your search (reflected into the page)" value={payload} onChange={setPayload} rows={3} />
          <div className="flex flex-wrap gap-1.5">
            {['<script>alert(1)</script>', '<img src=x onerror="alert(document.cookie)">', '<a href="javascript:alert(1)">click me</a>', '<svg onload=alert(1)>', 'turtle mug'].map((x) => (
              <button key={x} type="button" onClick={() => setPayload(x)} className="rounded-lg border border-line px-2 py-1 font-mono text-[11px] text-muted hover:text-ink">
                {x}
              </button>
            ))}
          </div>
          <Toggle checked={escape} onChange={setEscape} label="Escape output" description="Turn < > & ' &quot; into HTML entities before inserting." />
          <Toggle checked={csp} onChange={setCsp} label="Content-Security-Policy" description="script-src 'self': no inline scripts or event handlers." />
        </>
      }
      stats={<Stat label="Attacker’s script" value={runs ? 'Runs' : findings.length ? 'Blocked by CSP' : 'No script'} tone={runs ? 'bad' : 'good'} />}
    >
      <div className="rounded-xl border border-line bg-white p-3 text-slate-900">
        <iframe title="Rendered page" sandbox="" srcDoc={`<!doctype html><body style="font-family:sans-serif">${html}</body>`} className="h-32 w-full" />
      </div>
      <Mono label="The HTML the server sent" className="mt-3">
        {html}
      </Mono>
      {findings.length > 0 && (
        <ul className="mt-3 space-y-1 text-sm">
          {findings.map((f, i) => (
            <li key={i} className={cn('rounded-lg px-3 py-1.5', csp ? 'bg-amber-500/10' : 'bg-rose-500/10')}>
              <b>{f.kind}</b>: <span className="font-mono">{f.code}</span> {csp ? '→ blocked by the policy' : '→ would run with the victim’s session'}
            </li>
          ))}
        </ul>
      )}
      <Note>
        The page is parsed by your browser’s real HTML parser; the attacker’s JavaScript is detected and simulated rather than run. Output encoding is the fix; CSP is the safety net when an encoding is
        missed somewhere.
      </Note>
    </LabFrame>
  );
}

/* ------------------------------------- CSRF ------------------------------------- */

export function CsrfLab(props: WidgetProps) {
  const [sameSite, setSameSite] = useState<SameSite>('None');
  const [method, setMethod] = useState<'GET' | 'POST'>('POST');
  const [token, setToken] = useState(false);
  const r = csrfOutcome({ sameSite, method, topLevel: true, crossSite: true, csrfToken: token });
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <div className="text-xs font-semibold text-muted">Session cookie SameSite</div>
          <Segmented value={sameSite} onChange={setSameSite} options={(['None', 'Lax', 'Strict'] as SameSite[]).map((v) => ({ value: v, label: v }))} />
          <div className="text-xs font-semibold text-muted">The bank’s “change email” endpoint accepts</div>
          <Segmented value={method} onChange={setMethod} options={[{ value: 'POST', label: 'POST' }, { value: 'GET', label: 'GET (bad idea)' }]} />
          <Toggle checked={token} onChange={setToken} label="Require a CSRF token" description="A secret value in the form that other sites cannot read." />
        </>
      }
      stats={
        <>
          <Stat label="Cookie sent?" value={r.cookieSent ? 'Yes' : 'No'} />
          <Stat label="Email changed?" value={r.accepted ? 'Yes: account takeover' : 'No'} tone={r.accepted ? 'bad' : 'good'} />
        </>
      }
    >
      <Mono label="evil.example serves this to a logged-in victim">
        {method === 'POST'
          ? `<form action="https://bank.example/account/email" method="POST">\n  <input name="email" value="attacker@evil.example">\n</form>\n<script>document.forms[0].submit()</script>`
          : `<a href="https://bank.example/account/email?email=attacker@evil.example">You won a prize!</a>`}
      </Mono>
      <p className="mt-3 text-sm text-ink-soft">{r.reason}</p>
      <Note>Chrome and other Chromium-based browsers treat cookies that have no SameSite attribute as Lax, which blocks most CSRF, but not every browser does, so set it explicitly. Defence in depth still means POST-only state changes plus tokens or origin checks.</Note>
    </LabFrame>
  );
}

/* ------------------------------------- SSRF ------------------------------------- */

export function SsrfLab(props: WidgetProps) {
  const [url, setUrl] = useState('http://169.254.169.254/latest/meta-data/iam/security-credentials/web-role');
  const [defense, setDefense] = useState<SsrfDefense>('none');
  const r = simulateFetch(url, defense);
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Field label="URL the “link preview” feature will fetch" value={url} onChange={setUrl} />
          <div className="flex flex-wrap gap-1.5">
            {['http://169.254.169.254/latest/meta-data/', 'http://localhost:8080/admin', 'http://2130706433/admin', 'http://127.1/admin', 'https://images.example.com@127.0.0.1/admin', 'http://rebind.attacker.example/admin', 'https://images.example.com/cat.png'].map((x) => (
              <button key={x} type="button" onClick={() => setUrl(x)} className="rounded-lg border border-line px-2 py-1 font-mono text-[11px] text-muted hover:text-ink">
                {x.replace(/^https?:\/\//, '')}
              </button>
            ))}
          </div>
          <div className="text-xs font-semibold text-muted">Server-side defence</div>
          <Segmented
            value={defense}
            onChange={setDefense}
            options={[
              { value: 'none', label: 'None' },
              { value: 'blocklist', label: 'String blocklist' },
              { value: 'resolve', label: 'Resolve & block internal' },
              { value: 'allowlist', label: 'Allowlist' },
            ]}
          />
        </>
      }
      stats={<Stat label="Outcome" value={!r.allowed ? 'Refused' : r.internal ? 'Reached an internal service!' : 'Fetched a public page'} tone={!r.allowed ? 'good' : r.internal ? 'bad' : undefined} />}
    >
      <p className="text-sm text-ink-soft">{r.reason}</p>
      {r.allowed && <Mono label="Response the attacker gets back">{r.body}</Mono>}
      {defense === 'blocklist' && r.allowed && r.reached === '169.254.169.254' && (
        <div className="mt-3 rounded-xl bg-rose-500/10 p-3 text-sm font-semibold text-bad-ink">You got past the string blocklist to the cloud metadata service. Flag: {'CY{d3c1m4l_1ps_d0dge_bl0ckl1sts}'}</div>
      )}
      <Note>
        Blocklists lose to alternate spellings of an address (decimal, short or octal forms) and to userinfo tricks. Resolving and checking helps, but DNS rebinding can change the answer between check
        and use. Allowlists, plus IMDSv2 on cloud servers, are the durable fix.
      </Note>
    </LabFrame>
  );
}

/* ---------------------------------- IDOR / access control ---------------------------------- */

const INVOICES = [
  { id: 1041, owner: 'alice', amount: '$1,250', item: 'Firewall licence' },
  { id: 1042, owner: 'bob', amount: '$89', item: 'Shell sticker pack' },
  { id: 1043, owner: 'carol', amount: '$14,900', item: 'Incident response retainer' },
  { id: 1050, owner: 'finance-admin', amount: '$0', item: 'Internal test invoice: CY{0n3_numb3r_aw4y}' },
];

export function IdorLab(props: WidgetProps) {
  const [id, setId] = useState(1041);
  const [checkOwner, setCheckOwner] = useState(false);
  const inv = INVOICES.find((x) => x.id === id);
  const denied = checkOwner && inv && inv.owner !== 'alice';
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <div className="text-sm text-ink-soft">
            You are logged in as <b>alice</b>. Your invoice is 1041.
          </div>
          <div className="flex items-center gap-2 font-mono text-sm">
            GET /api/invoices/
            <input type="number" value={id} onChange={(e) => setId(Number(e.target.value))} className="w-24 rounded-lg border border-line bg-surface px-2 py-1" />
          </div>
          <Toggle checked={checkOwner} onChange={setCheckOwner} label="Server checks ownership" description="WHERE id = ? AND owner = current_user" />
        </>
      }
      stats={<Stat label="Response" value={!inv ? '404' : denied ? '404 (not yours)' : '200 OK'} tone={inv && !denied && inv.owner !== 'alice' ? 'bad' : undefined} />}
    >
      <Mono label="Response body">{!inv || denied ? '{"error": "not found"}' : JSON.stringify(inv, null, 2)}</Mono>
      {inv && !denied && inv.owner !== 'alice' && <div className="mt-3 rounded-xl bg-rose-500/10 p-3 text-sm font-semibold text-bad-ink">You just read {inv.owner}’s invoice by changing one number: an IDOR (broken object-level authorization).</div>}
      <Note>Broken access control is number one in the OWASP Top 10:2025. Being logged in is authentication; being allowed to see this object is authorization. Check it on every request, on the server.</Note>
    </LabFrame>
  );
}

/* ------------------------------------- JWT ------------------------------------- */

export function JwtLab(props: WidgetProps) {
  const original = useMemo(() => signJwt({ sub: 'alice', role: 'user', exp: 1_900_000_000 }, 'secret123'), []);
  const [token, setToken] = useState(original);
  const [insecure, setInsecure] = useState(false);
  const [cracked, setCracked] = useState<{ secret: string | null; tried: number } | null>(null);
  const d = decodeJwt(token);
  const v = verifyJwt(token, 'secret123', { insecure });
  const forge = (kind: 'edit' | 'none' | 'resign') => {
    const payload = { ...(d?.payload ?? {}), role: 'admin' };
    if (kind === 'none') setToken(signJwt(payload, '', 'none'));
    else if (kind === 'resign' && cracked?.secret) setToken(signJwt(payload, cracked.secret));
    else {
      const [h, , s] = token.split('.');
      setToken(`${h}.${btoa(JSON.stringify(payload)).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_')}.${s}`);
    }
  };
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <Area label="Token (header.payload.signature)" value={token} onChange={setToken} rows={4} />
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="secondary" onClick={() => forge('edit')}>
              Edit payload: role=admin
            </Button>
            <Button size="sm" variant="secondary" onClick={() => forge('none')}>
              Switch to alg “none”
            </Button>
            <Button size="sm" variant="secondary" onClick={() => setCracked(crackJwtSecret(original, WORDLIST))}>
              Crack the secret offline
            </Button>
            {cracked?.secret && (
              <Button size="sm" variant="primary" onClick={() => forge('resign')}>
                Re-sign as admin
              </Button>
            )}
            <Button size="sm" variant="ghost" onClick={() => setToken(original)}>
              Reset
            </Button>
          </div>
          <Toggle checked={insecure} onChange={setInsecure} label="Server trusts the token’s alg header" description="A misconfigured library that lets the token choose how to verify itself." />
        </>
      }
      stats={
        <>
          <Stat label="Server says" value={v.ok ? `OK, role=${String(v.payload?.role)}` : 'Rejected'} tone={v.ok && v.payload?.role === 'admin' ? 'bad' : v.ok ? 'good' : undefined} />
          {cracked && <Stat label="Wordlist attack" value={cracked.secret ? `"${cracked.secret}"` : 'not found'} sub={`${cracked.tried} guesses`} tone={cracked.secret ? 'bad' : undefined} />}
        </>
      }
    >
      <div className="grid gap-3 sm:grid-cols-2">
        <Mono label="Header">{d ? JSON.stringify(d.header, null, 2) : 'malformed'}</Mono>
        <Mono label="Payload">{d ? JSON.stringify(d.payload, null, 2) : 'malformed'}</Mono>
      </div>
      <p className="mt-3 text-sm text-ink-soft">{v.reason}</p>
      {v.ok && v.payload?.role === 'admin' && (
        <div className="mt-3 rounded-xl bg-rose-500/10 p-3 text-sm font-semibold text-bad-ink">Admin panel unlocked with a forged token. Flag: {'CY{w34k_k3ys_f0rg3_t0k3ns}'}</div>
      )}
      <Note>A JWT is signed, not encrypted: anyone can read the payload. Its safety rests on the server pinning the algorithm and the secret being long and random (or using an asymmetric key).</Note>
    </LabFrame>
  );
}

/* ----------------------------------- OAuth flow ----------------------------------- */

const OAUTH = [
  { who: 'Browser → app', msg: 'Click “Sign in with Larkspur ID”', note: 'The app (the client) wants to act on your behalf without ever seeing your password.' },
  { who: 'App → browser', msg: '302 → id.larkspur.example/authorize?client_id=shop&redirect_uri=https://shop.example/cb&state=Q7x…&code_challenge=Sha…&scope=openid profile', note: 'state ties the response to this browser session (anti-CSRF). code_challenge is the PKCE hash of a secret verifier.' },
  { who: 'Browser ↔ identity provider', msg: 'You log in (and do MFA) at the identity provider, then approve the requested scopes', note: 'Your password only ever goes to the identity provider.' },
  { who: 'Identity provider → browser', msg: '302 → https://shop.example/cb?code=AUTH_CODE&state=Q7x…', note: 'A short-lived, single-use authorization code comes back through the browser.' },
  { who: 'App → identity provider (back channel)', msg: 'POST /token  code=AUTH_CODE  code_verifier=…  redirect_uri=…', note: 'The app swaps the code for tokens. PKCE proves it is the same app that started the flow, so a stolen code is useless.' },
  { who: 'Identity provider → app', msg: '{ access_token, id_token (OpenID Connect), expires_in: 3600 }', note: 'The ID token says who you are (authentication); the access token says what the app may do (authorization).' },
];

export function OAuthFlow(props: WidgetProps) {
  const [step, setStep] = useState(0);
  const [attack, setAttack] = useState<'none' | 'redirect' | 'state' | 'pkce'>('none');
  const ATTACKS = {
    none: '',
    redirect: 'An attacker crafts a link with redirect_uri=https://shop.example.attacker.example/cb. A strict identity provider compares the redirect URI exactly against the registered one and refuses; a loose prefix match would hand the code to the attacker.',
    state: 'Without state, an attacker can feed their own authorization code to your browser (login CSRF): you end up signed in to the attacker’s account, and anything you save goes to them.',
    pkce: 'A malicious app on the same phone intercepts the redirect and steals the code. Without PKCE it could exchange it for tokens; with PKCE it lacks the code_verifier, so the token request fails.',
  };
  return (
    <LabFrame
      compact={props.compact}
      controls={
        <>
          <div className="flex gap-2">
            <Button variant="primary" onClick={() => setStep((s) => Math.min(OAUTH.length, s + 1))} disabled={step >= OAUTH.length}>
              Next <ArrowRight className="h-4 w-4" />
            </Button>
            <Button variant="ghost" onClick={() => setStep(0)}>
              Reset
            </Button>
          </div>
          <div className="text-xs font-semibold text-muted">What goes wrong if…</div>
          <Segmented
            value={attack}
            onChange={setAttack}
            options={[
              { value: 'none', label: 'Normal' },
              { value: 'redirect', label: 'Loose redirect_uri' },
              { value: 'state', label: 'No state' },
              { value: 'pkce', label: 'No PKCE' },
            ]}
          />
        </>
      }
    >
      <ol className="space-y-2">
        {OAUTH.slice(0, step).map((s, i) => (
          <li key={i} className="animate-rise rounded-xl border border-line px-3 py-2 text-sm">
            <div className="text-xs font-bold text-muted">{s.who}</div>
            <div className="font-mono text-xs break-all text-ink">{s.msg}</div>
            <div className="text-xs text-ink-soft">{s.note}</div>
          </li>
        ))}
      </ol>
      {attack !== 'none' && <div className="mt-3 rounded-xl bg-amber-500/10 p-3 text-sm text-ink">{ATTACKS[attack]}</div>}
      <Note>This is the authorization code flow with PKCE, the recommended flow for web, mobile and desktop apps alike. OAuth is about delegated authorization; OpenID Connect adds identity on top.</Note>
    </LabFrame>
  );
}
