import { describe, expect, it } from 'vitest';
import { EVENTS, FACTS, LOGON_TYPES, PORTS, sprintQuestion } from '@/lib/drills/ports';
import { napkinCorrect, napkinQuestion, sci } from '@/lib/drills/keyspace';
import { SNIPPETS, spotQuestion, VULN_CLASSES } from '@/lib/drills/spotvuln';
import { CASES, drawShift, scoreShift, SHIFT_SIZE } from '@/lib/drills/triage';
import { clampScore, END, maxPoints, SCENARIOS } from '@/lib/drills/tabletop';
import { Random } from '@/lib/random';

describe('Port & Protocol Sprint', () => {
  it('has unique ports, event IDs and logon types', () => {
    expect(new Set(PORTS.map((p) => p.port)).size).toBe(PORTS.length);
    expect(new Set(PORTS.map((p) => p.service)).size).toBe(PORTS.length);
    expect(new Set(EVENTS.map((e) => e.id)).size).toBe(EVENTS.length);
    expect(new Set(LOGON_TYPES.map((l) => l.type)).size).toBe(LOGON_TYPES.length);
    for (const f of FACTS) expect(new Set(f.options).size).toBe(4);
  });

  it('always includes the answer exactly once among four distinct options', () => {
    const r = new Random(7);
    for (let i = 0; i < 2000; i++) {
      const q = sprintQuestion(r);
      expect(q.options).toHaveLength(4);
      expect(new Set(q.options).size).toBe(4);
      expect(q.options.filter((o) => o === q.answer)).toHaveLength(1);
    }
  });

  it('spot-checks well-known ports', () => {
    const port = (s: string) => PORTS.find((p) => p.service === s)?.port;
    expect(port('SSH')).toBe(22);
    expect(port('RDP')).toBe(3389);
    expect(port('SMB')).toBe(445);
    expect(port('Kerberos')).toBe(88);
    expect(port('LDAPS')).toBe(636);
  });
});

describe('Keyspace Napkin Math', () => {
  it('generates finite, positive answers whose own value is judged correct', () => {
    const r = new Random(11);
    for (let i = 0; i < 3000; i++) {
      const q = napkinQuestion(r);
      expect(Number.isFinite(q.answer)).toBe(true);
      expect(q.answer).toBeGreaterThan(0);
      expect(napkinCorrect(q.answer, q)).toBe(true);
      expect(q.text.length).toBeGreaterThan(20);
      expect(q.explanation.length).toBeGreaterThan(20);
    }
  });

  it('applies the tolerance', () => {
    expect(napkinCorrect(120, { answer: 100 })).toBe(true);
    expect(napkinCorrect(130, { answer: 100 })).toBe(false);
    expect(napkinCorrect(255, { answer: 254, tolerance: 0 })).toBe(false);
    expect(napkinCorrect(254, { answer: 254, tolerance: 0 })).toBe(true);
  });

  it('formats large numbers in scientific notation', () => {
    expect(sci(2.09e11)).toBe('2.09 × 10^11');
    expect(sci(4096)).toBe('4,096');
  });
});

describe('Spot the Vuln', () => {
  it('has valid line references and known classes', () => {
    expect(new Set(SNIPPETS.map((s) => s.id)).size).toBe(SNIPPETS.length);
    for (const s of SNIPPETS) {
      expect(VULN_CLASSES[s.vuln]).toBeDefined();
      expect(s.lines.length).toBeGreaterThan(0);
      for (const l of s.lines) expect(l).toBeLessThan(s.code.length);
    }
  });

  it('offers the right class among four distinct options', () => {
    const r = new Random(3);
    for (let i = 0; i < 500; i++) {
      const q = spotQuestion(r);
      expect(q.options).toHaveLength(4);
      expect(new Set(q.options).size).toBe(4);
      expect(q.options).toContain(q.snippet.vuln);
    }
  });

  it('never ships anything shaped like a real AWS access key', () => {
    for (const s of SNIPPETS) for (const line of s.code) expect(line).not.toMatch(/AKIA[0-9A-Z]{16}/);
  });
});

describe('Alert Triage Desk', () => {
  it('draws a shift with every kind of call', () => {
    const r = new Random(5);
    for (let i = 0; i < 200; i++) {
      const shift = drawShift(r);
      expect(shift).toHaveLength(SHIFT_SIZE);
      expect(new Set(shift.map((c) => c.id)).size).toBe(SHIFT_SIZE);
      for (const call of ['escalate', 'benign', 'false-positive'] as const) expect(shift.some((c) => c.answer === call)).toBe(true);
    }
  });

  it('has the assistant wrong often enough to make checking it worthwhile', () => {
    const wrong = CASES.filter((c) => c.ai.call !== c.answer).length;
    expect(wrong / CASES.length).toBeGreaterThan(0.3);
    expect(wrong / CASES.length).toBeLessThan(0.6);
  });

  it('scores overrides of a wrong AI verdict', () => {
    const cases = CASES.slice(0, 3);
    const s = scoreShift(cases, cases.map((c) => c.answer));
    expect(s.correct).toBe(3);
    expect(s.followedWrongAi).toBe(0);
    const followAi = scoreShift(cases, cases.map((c) => c.ai.call));
    expect(followAi.goodOverrides).toBe(0);
    expect(followAi.correct + followAi.followedWrongAi).toBe(3);
  });
});

describe('Incident tabletop', () => {
  it('every choice leads to a real step or the end', () => {
    for (const s of SCENARIOS) {
      expect(s.steps[s.start]).toBeDefined();
      for (const step of Object.values(s.steps)) {
        for (const c of step.choices) expect(c.next === END || Boolean(s.steps[c.next])).toBe(true);
      }
      expect(clampScore(maxPoints(s))).toBe(100);
    }
  });
});

describe('parseEstimate', () => {
  it('reads numbers the way people say them', async () => {
    const { parseEstimate } = await import('@/lib/drills/keyspace');
    const { tryEvaluate } = await import('@/lib/expr');
    expect(parseEstimate('3.2 billion', tryEvaluate)).toBe(3.2e9);
    expect(parseEstimate('450k', tryEvaluate)).toBe(450000);
    expect(parseEstimate('26^8', tryEvaluate)).toBe(26 ** 8);
    expect(parseEstimate('1,200', tryEvaluate)).toBe(1200);
    expect(parseEstimate('banana', tryEvaluate)).toBeNull();
  });
});
