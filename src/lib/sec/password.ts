/**
 * Password strength as an attacker sees it: guesses needed, then time under different attack conditions.
 * A rough model in the spirit of zxcvbn: common passwords and patterns collapse the search space, and
 * only truly random choices earn their full "charset ^ length" keyspace.
 */

/** A short sample of passwords that top every breached-password list. */
export const COMMON = [
  '123456', 'password', '123456789', '12345678', '12345', 'qwerty', 'abc123', 'password1', '111111', '1234567', 'iloveyou', 'admin', 'welcome', 'monkey', 'dragon',
  'letmein', 'football', 'baseball', 'sunshine', 'princess', 'qwerty123', '1q2w3e4r', 'superman', 'trustno1', 'starwars', 'master', 'shadow', 'hello', 'freedom',
  'whatever', 'qazwsx', 'michael', 'charlie', 'login', 'passw0rd', 'secret', 'summer', 'winter', 'spring', 'autumn', 'changeme', 'default', 'root', 'toor', 'guest',
];

const WORDS = ['password', 'welcome', 'summer', 'winter', 'spring', 'autumn', 'monkey', 'dragon', 'football', 'sunshine', 'princess', 'love', 'hello', 'admin', 'secret', 'company', 'london', 'paris', 'shadow', 'master', 'letmein', 'freedom', 'cyber', 'security', 'turtle', 'pizza', 'coffee'];
const LEET: Record<string, string> = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', $: 's', '!': 'i' };
const SEQUENCES = ['0123456789', 'abcdefghijklmnopqrstuvwxyz', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];

export interface Strength {
  /** Estimated guesses an attacker needs (worst case for the defender). */
  guesses: number;
  bits: number;
  charset: number;
  warnings: string[];
}

export function charsetSize(pw: string): number {
  let n = 0;
  if (/[a-z]/.test(pw)) n += 26;
  if (/[A-Z]/.test(pw)) n += 26;
  if (/[0-9]/.test(pw)) n += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) n += 33;
  return n;
}

const deleet = (s: string) => s.toLowerCase().replace(/[013457@$!]/g, (c) => LEET[c] ?? c);

export function estimateStrength(pw: string): Strength {
  const warnings: string[] = [];
  const charset = charsetSize(pw);
  const naive = pw.length ? charset ** pw.length : 1;
  const lower = pw.toLowerCase();
  if (!pw.length) return { guesses: 1, bits: 0, charset, warnings: ['Empty password.'] };

  if (COMMON.includes(lower) || COMMON.includes(deleet(pw))) {
    warnings.push('This is one of the most common passwords: it is in every attacker’s wordlist and falls in the first few guesses.');
    return { guesses: COMMON.indexOf(COMMON.includes(lower) ? lower : deleet(pw)) + 1, bits: Math.log2(COMMON.length), charset, warnings };
  }

  let guesses = naive;
  const base = deleet(pw).replace(/[^a-z]/g, '');
  const word = WORDS.find((w) => base.includes(w));
  if (word) {
    // A dictionary word plus a few digits or symbols, with simple substitutions.
    const extra = pw.length - word.length;
    guesses = Math.min(guesses, 1e5 * 50 * Math.max(1, 95 ** Math.max(0, extra)) ** 0.6);
    warnings.push(`Contains the dictionary word "${word}"${/[013457@$]/.test(pw) ? ' with predictable substitutions (like 0 for o)' : ''}: wordlists plus mangling rules try these early.`);
  }
  if (/(19|20)\d\d/.test(pw)) {
    guesses = Math.min(guesses, Math.max(1e4, guesses / 1e3));
    warnings.push('Contains a year: attackers try years and dates first.');
  }
  for (const seq of SEQUENCES) {
    for (let len = 4; len <= Math.min(seq.length, lower.length); len++) {
      for (let i = 0; i + len <= seq.length; i++) {
        if (lower.includes(seq.slice(i, i + len))) {
          guesses = Math.min(guesses, Math.max(1e3, guesses / 26 ** (len - 2)));
          if (!warnings.some((w) => w.startsWith('Contains a keyboard'))) warnings.push('Contains a keyboard or alphabet sequence (like 1234 or qwerty).');
          i = seq.length;
          len = seq.length + 1;
        }
      }
    }
  }
  if (/(.)\1{2,}/.test(pw)) {
    guesses = Math.min(guesses, Math.max(1e3, guesses / 1e2));
    warnings.push('Repeated characters add little.');
  }
  if (pw.length < 8) warnings.push('Shorter than 8 characters.');
  guesses = Math.max(1, Math.min(guesses, naive));
  return { guesses, bits: Math.log2(guesses), charset, warnings };
}

export interface AttackScenario {
  id: string;
  label: string;
  /** Guesses per second; stated as an assumption, not a benchmark of specific hardware. */
  rate: number;
  note: string;
}

export const SCENARIOS: AttackScenario[] = [
  { id: 'online-limited', label: 'Online, rate-limited', rate: 10 / 3600, note: 'A login page that allows about 10 tries an hour per account.' },
  { id: 'online', label: 'Online, no limits', rate: 100, note: 'A careless login endpoint that never slows anyone down.' },
  { id: 'offline-slow', label: 'Offline, bcrypt (cost 12)', rate: 1e3, note: 'Stolen hashes made with a slow password hash; roughly a thousand guesses a second per GPU.' },
  { id: 'offline-fast', label: 'Offline, fast hash (MD5/SHA-1)', rate: 1e11, note: 'Stolen unsalted fast hashes on a multi-GPU rig: on the order of 10^11 guesses a second.' },
];

export function humanTime(seconds: number): string {
  if (!Number.isFinite(seconds)) return 'forever';
  if (seconds < 1) return 'instantly';
  const units: [number, string][] = [
    [60, 'second'],
    [60, 'minute'],
    [24, 'hour'],
    [365.25, 'day'],
    [1000, 'year'],
    [1000, 'thousand years'],
    [1000, 'million years'],
  ];
  let v = seconds;
  let name = 'second';
  for (const [div, n] of units) {
    name = n;
    if (v < div) break;
    v /= div;
    if (n === 'million years') name = 'billion years';
  }
  if (name === 'billion years' && v > 1000) return 'longer than the age of the universe';
  const r = v < 10 ? Math.round(v * 10) / 10 : Math.round(v);
  return `${r} ${name}${r === 1 || name.endsWith('years') ? '' : 's'}`;
}

/** Average time to crack: on average the right guess comes halfway through. */
export const crackSeconds = (guesses: number, rate: number) => guesses / 2 / rate;
