/** Classical ciphers and the statistics that break them: frequency analysis and the index of coincidence. */

/** English letter frequencies (A–Z), as fractions. */
export const ENGLISH_FREQ = [
  0.0817, 0.0149, 0.0278, 0.0425, 0.127, 0.0223, 0.0202, 0.0609, 0.0697, 0.0015, 0.0077, 0.0403, 0.0241, 0.0675, 0.0751, 0.0193, 0.001, 0.0599, 0.0633, 0.0906, 0.0276,
  0.0098, 0.0236, 0.0015, 0.0197, 0.0007,
];

const A = 65;

export function caesar(text: string, shift: number): string {
  const k = ((shift % 26) + 26) % 26;
  return text.replace(/[a-z]/gi, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + k) % 26) + base);
  });
}

export function lettersOnly(text: string): string {
  return text.toUpperCase().replace(/[^A-Z]/g, '');
}

export function letterCounts(text: string): number[] {
  const counts = new Array<number>(26).fill(0);
  for (const c of lettersOnly(text)) counts[c.charCodeAt(0) - A]++;
  return counts;
}

/** Chi-squared distance from English letter frequencies (lower = more English-like). */
export function chiSquared(text: string): number {
  const counts = letterCounts(text);
  const n = counts.reduce((a, b) => a + b, 0);
  if (!n) return Infinity;
  return counts.reduce((s, c, i) => {
    const e = ENGLISH_FREQ[i] * n;
    return s + (c - e) ** 2 / e;
  }, 0);
}

/** Try all 26 shifts; the best decryption has the lowest chi-squared score. */
export function crackCaesar(ciphertext: string): { shift: number; plaintext: string; scores: number[] } {
  const scores = Array.from({ length: 26 }, (_, s) => chiSquared(caesar(ciphertext, -s)));
  const shift = scores.indexOf(Math.min(...scores));
  return { shift, plaintext: caesar(ciphertext, -shift), scores };
}

export function vigenere(text: string, key: string, decrypt = false): string {
  const k = lettersOnly(key);
  if (!k.length) return text;
  let j = 0;
  return text.replace(/[a-z]/gi, (c) => {
    const base = c <= 'Z' ? 65 : 97;
    const shift = (k.charCodeAt(j++ % k.length) - A) * (decrypt ? -1 : 1);
    return String.fromCharCode(((((c.charCodeAt(0) - base + shift) % 26) + 26) % 26) + base);
  });
}

/** Index of coincidence: about 0.066 for English, 0.038 for uniformly random letters. */
export function indexOfCoincidence(text: string): number {
  const counts = letterCounts(text);
  const n = counts.reduce((a, b) => a + b, 0);
  if (n < 2) return 0;
  return counts.reduce((s, c) => s + c * (c - 1), 0) / (n * (n - 1));
}

/** Average IoC of the columns you get when you split the text by a guessed key length. */
export function columnIoc(text: string, keyLength: number): number {
  const letters = lettersOnly(text);
  let total = 0;
  for (let col = 0; col < keyLength; col++) {
    let s = '';
    for (let i = col; i < letters.length; i += keyLength) s += letters[i];
    total += indexOfCoincidence(s);
  }
  return total / keyLength;
}

/** Guess the key length: the smallest length whose columns look like English (IoC near 0.066). */
export function guessKeyLength(text: string, maxLen = 12): { length: number; iocs: number[] } {
  const iocs = Array.from({ length: maxLen }, (_, i) => columnIoc(text, i + 1));
  const best = Math.max(...iocs);
  // Prefer the shortest length that is close to the best (multiples of the key score well too).
  const length = iocs.findIndex((v) => v >= best * 0.9) + 1;
  return { length, iocs };
}

/** Recover each key letter by cracking the Caesar shift of its column. */
export function crackVigenere(ciphertext: string, keyLength?: number): { key: string; plaintext: string } {
  const len = keyLength ?? guessKeyLength(ciphertext).length;
  const letters = lettersOnly(ciphertext);
  let key = '';
  for (let col = 0; col < len; col++) {
    let s = '';
    for (let i = col; i < letters.length; i += len) s += letters[i];
    key += String.fromCharCode(A + crackCaesar(s).shift);
  }
  return { key, plaintext: vigenere(ciphertext, key, true) };
}
