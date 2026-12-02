/** Models behind the web-security labs: JWTs, SSRF filters and CSRF cookie rules. */
import { fromBase64, toBase64, utf8Bytes, utf8Text } from './encoding';
import { hmacSha256 } from './hash';
import { formatIPv4, inSubnet, parseIPv4 } from './net';

/* ------------------------------------- JWT ------------------------------------- */

const b64url = (s: string | Uint8Array) => toBase64(typeof s === 'string' ? utf8Bytes(s) : s, true);

export function signJwt(payload: Record<string, unknown>, secret: string, alg: 'HS256' | 'none' = 'HS256'): string {
  const head = b64url(JSON.stringify({ alg, typ: 'JWT' }));
  const body = b64url(JSON.stringify(payload));
  if (alg === 'none') return `${head}.${body}.`;
  return `${head}.${body}.${b64url(hmacSha256(secret, `${head}.${body}`))}`;
}

export function decodeJwt(token: string): { header: Record<string, unknown>; payload: Record<string, unknown>; signature: string } | null {
  const parts = token.trim().split('.');
  if (parts.length !== 3) return null;
  try {
    return { header: JSON.parse(utf8Text(fromBase64(parts[0]))), payload: JSON.parse(utf8Text(fromBase64(parts[1]))), signature: parts[2] };
  } catch {
    return null;
  }
}

/**
 * Verify a token the way a server would. `insecure` mimics a broken library or configuration that trusts
 * the token's own `alg` header (and so accepts "none").
 */
export function verifyJwt(token: string, secret: string, opts: { insecure?: boolean; now?: number } = {}): { ok: boolean; reason: string; payload?: Record<string, unknown> } {
  const d = decodeJwt(token);
  if (!d) return { ok: false, reason: 'Malformed token.' };
  const [head, body, sig] = token.trim().split('.');
  if (d.header.alg === 'none') {
    if (opts.insecure) return { ok: true, reason: 'Accepted an unsigned token because the header said alg=none.', payload: d.payload };
    return { ok: false, reason: 'Rejected: alg "none" is never allowed. The server pins HS256.' };
  }
  if (d.header.alg !== 'HS256') return { ok: false, reason: `Rejected: unexpected algorithm ${String(d.header.alg)}.` };
  const expected = b64url(hmacSha256(secret, `${head}.${body}`));
  if (sig !== expected) return { ok: false, reason: 'Rejected: the signature does not match. The payload was changed or signed with a different key.' };
  const exp = typeof d.payload.exp === 'number' ? d.payload.exp : undefined;
  if (exp !== undefined && (opts.now ?? 1796118060) > exp) return { ok: false, reason: 'Rejected: the token has expired (exp).' };
  return { ok: true, reason: 'Signature valid.', payload: d.payload };
}

/** Offline dictionary attack on an HS256 token's secret: no server involved, just hashing. */
export function crackJwtSecret(token: string, wordlist: string[]): { secret: string | null; tried: number } {
  const [head, body, sig] = token.trim().split('.');
  let tried = 0;
  for (const w of wordlist) {
    tried++;
    if (b64url(hmacSha256(w, `${head}.${body}`)) === sig) return { secret: w, tried };
  }
  return { secret: null, tried };
}

export const WORDLIST = ['password', '123456', 'secret', 'changeme', 'jwtsecret', 'admin', 'letmein', 'supersecret', 'qwerty', 'welcome1', 'larkspur', 'dev', 'test', 'key', 'secret123'];

/* ------------------------------------- SSRF ------------------------------------- */

export type SsrfDefense = 'none' | 'blocklist' | 'resolve' | 'allowlist';

/** Fake DNS for the lab: what names resolve to. */
const DNS: Record<string, string> = {
  'images.example.com': '203.0.113.20',
  'localhost': '127.0.0.1',
  'metadata.internal': '169.254.169.254',
  'rebind.attacker.example': '198.51.100.67',
  'attacker.example': '198.51.100.66',
};

/** Parse the host part of a URL, the way the fetch library actually will (userinfo, ports, odd IP forms). */
export function urlHost(raw: string): string | null {
  const m = raw.trim().match(/^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i);
  if (!m) return null;
  let authority = m[1];
  const at = authority.lastIndexOf('@');
  if (at >= 0) authority = authority.slice(at + 1);
  return authority.replace(/:\d+$/, '').replace(/^\[|\]$/g, '').toLowerCase();
}

/** Normalise numeric IPv4 forms: 2130706433, 0x7f000001, 0177.0.0.1, 127.1. */
export function numericIPv4(host: string): string | null {
  if (/^\d+$/.test(host)) {
    const n = Number(host);
    return n <= 0xffffffff ? formatIPv4(n >>> 0) : null;
  }
  if (/^0x[0-9a-f]+$/i.test(host)) return formatIPv4(parseInt(host, 16) >>> 0);
  const parts = host.split('.');
  if (parts.length >= 2 && parts.length <= 4 && parts.every((p) => /^(0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(p))) {
    const nums = parts.map((p) => (/^0x/i.test(p) ? parseInt(p, 16) : /^0\d/.test(p) ? parseInt(p, 8) : Number(p)));
    const last = nums.pop()!;
    let n = 0;
    nums.forEach((v, i) => (n += v * 2 ** (24 - 8 * i)));
    n += last;
    return formatIPv4(n >>> 0);
  }
  return null;
}

function resolve(host: string): string | null {
  if (host === '::1') return '127.0.0.1';
  return numericIPv4(host) ?? DNS[host] ?? null;
}

const INTERNAL = ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '0.0.0.0/8'];
export const isInternal = (ip: string) => INTERNAL.some((c) => inSubnet(parseIPv4(ip)!, parseIPv4(c.split('/')[0])!, Number(c.split('/')[1])));

export interface SsrfResult {
  allowed: boolean;
  reason: string;
  /** The address the server actually connected to. */
  reached?: string;
  internal?: boolean;
  body?: string;
}

const SERVICES: Record<string, string> = {
  '169.254.169.254': 'iam/security-credentials/web-role → {"AccessKeyId": "EXAMPLE-ONLY", "SecretAccessKey": "EXAMPLE-ONLY", "Token": "..."}',
  '127.0.0.1': '<h1>Admin console</h1> (bound to localhost only, so it has no login)',
  '203.0.113.20': '[image bytes]',
  '198.51.100.66': 'attacker-controlled page',
};

export function simulateFetch(url: string, defense: SsrfDefense): SsrfResult {
  const host = urlHost(url);
  if (!host) return { allowed: false, reason: 'Not a URL the server will fetch.' };
  if (!/^https?:/i.test(url)) return { allowed: false, reason: 'Only http and https URLs are fetched.' };
  if (defense === 'allowlist' && host !== 'images.example.com') return { allowed: false, reason: `Blocked: ${host} is not on the allowlist.` };
  if (defense === 'blocklist' && /localhost|127\.0\.0\.1|169\.254\.169\.254/.test(url.toLowerCase())) return { allowed: false, reason: 'Blocked by the string blocklist.' };
  const ip = resolve(host);
  if (!ip) return { allowed: false, reason: `Could not resolve ${host}.` };
  if (defense === 'resolve' && isInternal(ip)) return { allowed: false, reason: `Blocked: ${host} resolves to internal address ${ip}.` };
  // DNS rebinding: the attacker's name answers with a public address when the filter checks it, then
  // (with a zero TTL) with 127.0.0.1 when the fetch library resolves it again to connect.
  const reached = host === 'rebind.attacker.example' ? '127.0.0.1' : ip;
  return { allowed: true, reason: `Fetched from ${reached}.`, reached, internal: isInternal(reached), body: SERVICES[reached] ?? 'response' };
}

/* ------------------------------------- CSRF ------------------------------------- */

export type SameSite = 'None' | 'Lax' | 'Strict';

/**
 * Would the browser attach the session cookie, and would the server accept the request?
 * Top-level GET navigations send Lax cookies; cross-site POSTs, iframes and fetches do not.
 */
export function csrfOutcome(o: { sameSite: SameSite; method: 'GET' | 'POST'; topLevel: boolean; crossSite: boolean; csrfToken: boolean }): { cookieSent: boolean; accepted: boolean; reason: string } {
  const cookieSent = !o.crossSite || o.sameSite === 'None' || (o.sameSite === 'Lax' && o.method === 'GET' && o.topLevel);
  if (!cookieSent) return { cookieSent, accepted: false, reason: `The browser left the session cookie off (SameSite=${o.sameSite}), so the request arrives logged out.` };
  if (o.csrfToken && o.crossSite) return { cookieSent, accepted: false, reason: 'The cookie was sent, but the request lacked the secret CSRF token, which an attacker’s site cannot read.' };
  if (o.method === 'GET') return { cookieSent, accepted: true, reason: 'Accepted: the state change happened on a GET with the victim’s cookie. State-changing GETs are a bug in themselves.' };
  return { cookieSent, accepted: true, reason: 'Accepted: the server saw a valid session cookie and nothing else to check.' };
}
