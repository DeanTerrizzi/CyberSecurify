import { describe, expect, it } from 'vitest';
import { charsetSize, crackSeconds, estimateStrength, humanTime, SCENARIOS } from '@/lib/sec/password';

describe('password strength', () => {
  it('counts the character set', () => {
    expect(charsetSize('abc')).toBe(26);
    expect(charsetSize('aB3')).toBe(62);
    expect(charsetSize('aB3!')).toBe(95);
  });

  it('flags common passwords, including leetspeak versions', () => {
    expect(estimateStrength('password').guesses).toBeLessThan(10);
    expect(estimateStrength('P@ssw0rd').warnings[0]).toMatch(/most common/);
  });

  it('penalises words, years and sequences', () => {
    const s = estimateStrength('Summer2024!');
    expect(s.warnings.join(' ')).toMatch(/dictionary word "summer"/);
    expect(s.warnings.join(' ')).toMatch(/year/);
    expect(s.bits).toBeLessThan(40);
    expect(estimateStrength('qwerty7781').warnings.join(' ')).toMatch(/keyboard/);
  });

  it('gives long random passwords their full keyspace', () => {
    const s = estimateStrength('vK9#qT2!mZ7@wL4x');
    expect(s.warnings).toEqual([]);
    expect(s.bits).toBeGreaterThan(100);
    const lengthBeatsComplexity = estimateStrength('correct horse battery staple turtle').bits > estimateStrength('Tr0ub4dor&3').bits;
    expect(lengthBeatsComplexity).toBe(true);
  });

  it('turns guesses into human times', () => {
    expect(humanTime(0.2)).toBe('instantly');
    expect(humanTime(90)).toBe('1.5 minutes');
    expect(humanTime(3 * 86400)).toBe('3 days');
    expect(humanTime(1e30)).toBe('longer than the age of the universe');
    const fast = SCENARIOS.find((s) => s.id === 'offline-fast')!;
    expect(crackSeconds(2e11, fast.rate)).toBe(1);
  });
});
