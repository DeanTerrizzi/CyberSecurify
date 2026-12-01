/**
 * Keyspace Napkin Math: the estimates security people make on the back of an envelope. Every question
 * is generated with exact arithmetic; answers within the tolerance count as correct.
 *
 * Guess rates are stated as assumptions in the question rather than claimed for specific hardware:
 * real rates vary by GPU, hash mode and settings.
 */
import type { Random } from '@/lib/random';

export interface NapkinQuestion {
  text: string;
  answer: number;
  /** Unit shown next to the answer box. */
  unit: string;
  kind: string;
  explanation: string;
  /** Relative tolerance; defaults to NAPKIN_TOLERANCE. */
  tolerance?: number;
}

export const NAPKIN_TOLERANCE = 0.25;

export function napkinCorrect(given: number, q: Pick<NapkinQuestion, 'answer' | 'tolerance'>): boolean {
  const tol = q.tolerance ?? NAPKIN_TOLERANCE;
  return Number.isFinite(given) && Math.abs(given - q.answer) <= tol * Math.abs(q.answer) + 1e-12;
}

/** 1.23e14 → "1.23 × 10^14"; small numbers are printed normally. */
export function sci(x: number, digits = 3): string {
  if (x === 0) return '0';
  const e = Math.floor(Math.log10(Math.abs(x)));
  // Whole numbers below ten million are shown exactly (4,096 must not become 4,100).
  if (Number.isInteger(x) && Math.abs(x) < 1e7) return x.toLocaleString('en-US');
  if (e >= -2 && e < 7) return Number(x.toPrecision(digits)).toLocaleString('en-US', { maximumFractionDigits: 3 });
  const m = x / 10 ** e;
  return `${Number(m.toPrecision(digits))} × 10^${e}`;
}

const CHARSETS = [
  { size: 10, name: 'digits only' },
  { size: 26, name: 'lowercase letters' },
  { size: 36, name: 'lowercase letters and digits' },
  { size: 52, name: 'upper- and lowercase letters' },
  { size: 62, name: 'letters and digits' },
  { size: 95, name: 'all 95 printable ASCII characters' },
];

const RATES = [
  { rate: 1e8, label: '100 million' },
  { rate: 1e9, label: '1 billion' },
  { rate: 1e10, label: '10 billion' },
  { rate: 1e11, label: '100 billion' },
];

type Gen = (r: Random) => NapkinQuestion;

const GENERATORS: Gen[] = [
  // Keyspace size
  (r) => {
    const c = r.choice(CHARSETS);
    const len = r.int(4, 10);
    const n = c.size ** len;
    return {
      kind: 'Keyspace',
      text: `How many possible passwords are there with exactly ${len} characters drawn from ${c.name} (${c.size} symbols)?`,
      answer: n,
      unit: 'passwords',
      explanation: `${c.size}^${len} ≈ ${sci(n)}. Each extra character multiplies the keyspace by ${c.size}.`,
    };
  },
  // Time to exhaust a keyspace
  (r) => {
    const c = r.choice(CHARSETS.slice(1));
    const len = r.int(6, 9);
    const rate = r.choice(RATES);
    const seconds = c.size ** len / rate.rate;
    const hours = seconds / 3600;
    return {
      kind: 'Brute force',
      text: `An offline cracking rig tests ${rate.label} guesses per second against a fast, unsalted hash. How many hours to try every ${len}-character password made of ${c.name}?`,
      answer: hours,
      unit: 'hours',
      explanation: `${c.size}^${len} ≈ ${sci(c.size ** len)} guesses ÷ ${sci(rate.rate)}/s ≈ ${sci(seconds)} s ≈ ${sci(hours)} hours. On average you find a given password halfway through.`,
    };
  },
  // Entropy of a random password
  (r) => {
    const c = r.choice(CHARSETS);
    const len = r.int(8, 20);
    const bits = len * Math.log2(c.size);
    return {
      kind: 'Entropy',
      text: `A password manager generates a ${len}-character password uniformly from ${c.name} (${c.size} symbols). How many bits of entropy does it have?`,
      answer: bits,
      unit: 'bits',
      tolerance: 0.05,
      explanation: `${len} × log₂(${c.size}) = ${len} × ${Math.log2(c.size).toFixed(2)} ≈ ${bits.toFixed(1)} bits. Entropy only counts if the choice is truly random.`,
    };
  },
  // Diceware passphrase
  (r) => {
    const words = r.int(4, 8);
    const bits = words * Math.log2(7776);
    return {
      kind: 'Entropy',
      text: `A Diceware passphrase picks ${words} words at random from a list of 7,776. How many bits of entropy?`,
      answer: bits,
      unit: 'bits',
      tolerance: 0.05,
      explanation: `Each word adds log₂(7776) ≈ 12.9 bits, so ${words} words ≈ ${bits.toFixed(1)} bits.`,
    };
  },
  // Birthday bound
  (r) => {
    const bits = r.choice([32, 40, 48, 64, 80, 96, 128]);
    const n = 1.1774 * 2 ** (bits / 2);
    return {
      kind: 'Birthday bound',
      text: `Roughly how many random ${bits}-bit values must you generate before there is a 50% chance that two are equal?`,
      answer: n,
      unit: 'values',
      explanation: `The birthday bound: about √(2 ln 2 · 2^${bits}) ≈ 1.18 × 2^${bits / 2} ≈ ${sci(n)}. Collisions arrive near the square root of the space, which is why a 128-bit hash gives about 64 bits of collision resistance.`,
    };
  },
  // SIEM log volume
  (r) => {
    const eps = r.choice([500, 2000, 5000, 20000, 50000]);
    const bytes = r.choice([300, 500, 800, 1200]);
    const gb = (eps * bytes * 86400) / 1e9;
    return {
      kind: 'Log volume',
      text: `Your SIEM ingests ${eps.toLocaleString('en-US')} events per second, averaging ${bytes} bytes each. How many gigabytes (10⁹ bytes) per day?`,
      answer: gb,
      unit: 'GB/day',
      explanation: `${eps.toLocaleString('en-US')} × ${bytes} B × 86,400 s ≈ ${sci(gb)} GB/day, before compression or indexing overhead. SIEM licences are often priced on exactly this number.`,
    };
  },
  // Exfiltration time
  (r) => {
    const gb = r.choice([50, 200, 500, 1000, 2000]);
    const mbps = r.choice([10, 50, 100, 500, 1000]);
    const hours = (gb * 8e9) / (mbps * 1e6) / 3600;
    return {
      kind: 'Exfiltration',
      text: `An attacker copies ${gb} GB out through a ${mbps} Mbit/s connection running flat out. How many hours does it take?`,
      answer: hours,
      unit: 'hours',
      explanation: `${gb} GB × 8 = ${gb * 8} Gbit; ÷ ${mbps} Mbit/s ≈ ${sci((gb * 8e9) / (mbps * 1e6))} s ≈ ${sci(hours)} hours. A sustained transfer like that is exactly what egress monitoring should notice.`,
    };
  },
  // Annualised loss expectancy
  (r) => {
    const sle = r.choice([5000, 20000, 40000, 150000, 500000]);
    const aro = r.choice([0.1, 0.25, 0.5, 2, 4]);
    return {
      kind: 'Risk ($)',
      text: `A single incident of this kind costs \\$${sle.toLocaleString('en-US')} (the single loss expectancy) and is expected ${aro} times a year. What is the annualised loss expectancy in dollars?`,
      answer: sle * aro,
      unit: '$ / year',
      tolerance: 0.01,
      explanation: `ALE = SLE × ARO = \\$${sle.toLocaleString('en-US')} × ${aro} = \\$${(sle * aro).toLocaleString('en-US')} per year. A control costing less than the ALE it removes is usually worth buying.`,
    };
  },
  // Phishing: at least one click
  (r) => {
    const n = r.choice([20, 50, 100, 200, 500]);
    const p = r.choice([0.01, 0.02, 0.03, 0.05]);
    const atLeast = 1 - (1 - p) ** n;
    return {
      kind: 'Phishing odds',
      text: `A phishing email reaches ${n} employees, and each independently clicks with probability ${p * 100}%. What is the probability (as a percentage) that at least one clicks?`,
      answer: atLeast * 100,
      unit: '%',
      tolerance: 0.05,
      explanation: `1 − (1 − ${p})^${n} ≈ ${(atLeast * 100).toFixed(1)}%. With enough recipients, someone almost always clicks, so defences must assume it.`,
    };
  },
  // Subnet sizes
  (r) => {
    const prefix = r.int(16, 30);
    const total = 2 ** (32 - prefix);
    const usable = total - 2;
    const askUsable = r.next() < 0.5;
    return {
      kind: 'Subnets',
      text: askUsable ? `How many usable host addresses are in an IPv4 /${prefix} network?` : `How many IPv4 addresses (including network and broadcast) are in a /${prefix}?`,
      answer: askUsable ? usable : total,
      unit: 'addresses',
      tolerance: 0,
      explanation: `2^(32 − ${prefix}) = ${total.toLocaleString('en-US')} addresses${askUsable ? `; minus the network and broadcast addresses leaves ${usable.toLocaleString('en-US')}` : ''}.`,
    };
  },
  // Online guessing with lockout
  (r) => {
    const attempts = r.choice([3, 5, 10]);
    const window = r.choice([15, 30, 60]);
    const space = r.choice([10000, 1000000]);
    const perDay = attempts * ((24 * 60) / window);
    const days = space / perDay;
    return {
      kind: 'Rate limits',
      text: `A login allows ${attempts} attempts per ${window} minutes per account before it locks. How many days would it take to try all ${space.toLocaleString('en-US')} possible ${space === 10000 ? '4-digit PINs' : '6-digit codes'}?`,
      answer: days,
      unit: 'days',
      explanation: `${attempts} × (1,440 ÷ ${window}) = ${perDay} guesses a day, so ${space.toLocaleString('en-US')} ÷ ${perDay} ≈ ${sci(days)} days. Rate limiting turns a tiny keyspace into a long wait; password spraying dodges it by trying one password across many accounts.`,
    };
  },
  // Salts multiply the attacker's work
  (r) => {
    const users = r.choice([1e4, 1e5, 1e6]);
    const words = r.choice([1e6, 1e7, 1e8]);
    return {
      kind: 'Salting',
      text: `An attacker steals ${sci(users)} password hashes and tries a ${sci(words)}-word list. Without salts, one hash of each word checks every account at once. With a unique salt per user, how many hash computations are needed to try the whole list against every account?`,
      answer: users * words,
      unit: 'hashes',
      tolerance: 0.01,
      explanation: `With unique salts each account needs its own pass: ${sci(users)} × ${sci(words)} = ${sci(users * words)}, versus ${sci(words)} without salts. Salts kill precomputed (rainbow) tables and batch cracking.`,
    };
  },
  // Brute-forcing a key
  (r) => {
    const bits = r.choice([56, 64, 80, 128]);
    const rate = 1e12;
    const years = 2 ** bits / rate / (365.25 * 86400);
    return {
      kind: 'Key length',
      text: `How many years would it take to try every ${bits}-bit key at a trillion (10¹²) keys per second?`,
      answer: years,
      unit: 'years',
      explanation: `2^${bits} ≈ ${sci(2 ** bits)} keys ÷ 10¹²/s ÷ 3.16 × 10⁷ s/year ≈ ${sci(years)} years. ${bits <= 64 ? 'Short keys like this are within reach of determined attackers.' : 'Every extra bit doubles the work; 128-bit keys are far beyond brute force.'}`,
    };
  },
];

export function napkinQuestion(r: Random): NapkinQuestion {
  return r.choice(GENERATORS)(r);
}

export const NAPKIN_GENERATOR_COUNT = GENERATORS.length;

const WORDS: Record<string, string> = { thousand: 'e3', k: 'e3', million: 'e6', m: 'e6', mn: 'e6', billion: 'e9', b: 'e9', bn: 'e9', trillion: 'e12', t: 'e12' };

/**
 * Parse an estimate the way people say it: "2e11", "26^8", "3.2 billion", "450k", "1,200".
 * Returns null when it isn't a number.
 */
export function parseEstimate(text: string, evaluate: (s: string) => number | null): number | null {
  const t = text.trim().toLowerCase().replace(/\$/g, '');
  if (!t) return null;
  const m = t.match(/^([\d.,]+(?:e[+-]?\d+)?)\s*(thousand|million|billion|trillion|bn|mn|k|m|b|t)$/);
  if (m) {
    const base = Number(m[1].replace(/,/g, ''));
    return Number.isFinite(base) ? Number(`${base}${WORDS[m[2]]}`) : null;
  }
  return evaluate(t);
}
