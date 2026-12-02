/** Encodings every analyst meets daily: hex, Base64, URL encoding, ROT13, XOR, binary, plus entropy. */

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: false });

export const utf8Bytes = (s: string) => enc.encode(s);
export const utf8Text = (b: Uint8Array) => dec.decode(b);

export const toHex = (b: Uint8Array, sep = '') => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join(sep);

export function fromHex(hex: string): Uint8Array {
  const clean = hex.replace(/^0x/i, '').replace(/[\s:,-]|\\x|0x/gi, '');
  if (clean.length % 2 || /[^0-9a-f]/i.test(clean)) throw new Error('Not valid hex');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function toBase64(b: Uint8Array, url = false): string {
  let out = '';
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0);
    out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63];
    out += i + 1 < b.length ? B64[(n >> 6) & 63] : '=';
    out += i + 2 < b.length ? B64[n & 63] : '=';
  }
  return url ? out.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') : out;
}

export function fromBase64(s: string): Uint8Array {
  let clean = s.trim().replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (/[^A-Za-z0-9+/=]/.test(clean)) throw new Error('Not valid Base64');
  clean = clean.replace(/=+$/, '');
  if (clean.length % 4 === 1) throw new Error('Not valid Base64 (wrong length)');
  const out: number[] = [];
  let buf = 0;
  let bits = 0;
  for (const ch of clean) {
    buf = (buf << 6) | B64.indexOf(ch);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((buf >> bits) & 0xff);
    }
  }
  return Uint8Array.from(out);
}

export const urlEncode = (s: string) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
export function urlDecode(s: string): string {
  return decodeURIComponent(s.replace(/\+/g, ' '));
}

export function rot13(s: string): string {
  return s.replace(/[a-z]/gi, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

/** XOR with a repeating key. */
export function xorBytes(data: Uint8Array, key: Uint8Array): Uint8Array {
  if (!key.length) return Uint8Array.from(data);
  return data.map((x, i) => x ^ key[i % key.length]);
}

export const toBinary = (b: Uint8Array) => Array.from(b, (x) => x.toString(2).padStart(8, '0')).join(' ');

/** Shannon entropy in bits per byte (0 = constant, 8 = indistinguishable from random). */
export function entropy(b: Uint8Array): number {
  if (!b.length) return 0;
  const counts = new Array<number>(256).fill(0);
  for (const x of b) counts[x]++;
  let h = 0;
  for (const c of counts) if (c) h -= (c / b.length) * Math.log2(c / b.length);
  return h;
}

/** Printable view of bytes: ASCII where printable, dots elsewhere. */
export const printable = (b: Uint8Array) => Array.from(b, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('');

/** Classic hexdump lines: offset, 16 hex bytes, ASCII. */
export function hexdump(b: Uint8Array, width = 16): string[] {
  const lines: string[] = [];
  for (let i = 0; i < b.length; i += width) {
    const chunk = b.subarray(i, i + width);
    lines.push(`${i.toString(16).padStart(8, '0')}  ${toHex(chunk, ' ').padEnd(width * 3 - 1)}  |${printable(chunk)}|`);
  }
  return lines;
}

export type Operation = 'to-hex' | 'from-hex' | 'to-base64' | 'from-base64' | 'url-encode' | 'url-decode' | 'rot13' | 'xor' | 'reverse' | 'to-binary';

export const OPERATIONS: { id: Operation; label: string }[] = [
  { id: 'from-base64', label: 'From Base64' },
  { id: 'to-base64', label: 'To Base64' },
  { id: 'from-hex', label: 'From hex' },
  { id: 'to-hex', label: 'To hex' },
  { id: 'url-decode', label: 'URL decode' },
  { id: 'url-encode', label: 'URL encode' },
  { id: 'rot13', label: 'ROT13' },
  { id: 'xor', label: 'XOR with key' },
  { id: 'reverse', label: 'Reverse' },
  { id: 'to-binary', label: 'To binary' },
];

/**
 * Apply one operation to bytes. Text-producing operations return the text's UTF-8 bytes, so recipes
 * chain like CyberChef's: each step's output is the next step's input.
 */
export function applyOperation(input: Uint8Array, op: Operation, key = ''): Uint8Array {
  const text = () => utf8Text(input);
  switch (op) {
    case 'to-hex':
      return utf8Bytes(toHex(input));
    case 'from-hex':
      return fromHex(text());
    case 'to-base64':
      return utf8Bytes(toBase64(input));
    case 'from-base64':
      return fromBase64(text());
    case 'url-encode':
      return utf8Bytes(urlEncode(text()));
    case 'url-decode':
      return utf8Bytes(urlDecode(text()));
    case 'rot13':
      return utf8Bytes(rot13(text()));
    case 'xor':
      return xorBytes(input, utf8Bytes(key));
    case 'reverse':
      return Uint8Array.from(input).reverse();
    case 'to-binary':
      return utf8Bytes(toBinary(input));
  }
}

export function runRecipe(input: string, steps: { op: Operation; key?: string }[]): { ok: true; bytes: Uint8Array } | { ok: false; error: string; step: number } {
  let cur: Uint8Array = utf8Bytes(input);
  for (let i = 0; i < steps.length; i++) {
    try {
      cur = applyOperation(cur, steps[i].op, steps[i].key);
    } catch (e) {
      return { ok: false, error: (e as Error).message, step: i };
    }
  }
  return { ok: true, bytes: cur };
}
