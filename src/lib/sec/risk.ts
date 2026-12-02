/** CVSS v3.1 base scores and risk arithmetic (SLE, ARO, ALE). */

export const CVSS_METRICS = {
  AV: { label: 'Attack Vector', values: { N: ['Network', 0.85], A: ['Adjacent', 0.62], L: ['Local', 0.55], P: ['Physical', 0.2] } },
  AC: { label: 'Attack Complexity', values: { L: ['Low', 0.77], H: ['High', 0.44] } },
  PR: { label: 'Privileges Required', values: { N: ['None', 0.85], L: ['Low', 0.62], H: ['High', 0.27] } },
  UI: { label: 'User Interaction', values: { N: ['None', 0.85], R: ['Required', 0.62] } },
  S: { label: 'Scope', values: { U: ['Unchanged', 0], C: ['Changed', 0] } },
  C: { label: 'Confidentiality', values: { H: ['High', 0.56], L: ['Low', 0.22], N: ['None', 0] } },
  I: { label: 'Integrity', values: { H: ['High', 0.56], L: ['Low', 0.22], N: ['None', 0] } },
  A: { label: 'Availability', values: { H: ['High', 0.56], L: ['Low', 0.22], N: ['None', 0] } },
} as const;

export type CvssKey = keyof typeof CVSS_METRICS;
export type CvssVector = { [K in CvssKey]: keyof (typeof CVSS_METRICS)[K]['values'] };

/** CVSS v3.1 Roundup: the smallest one-decimal number not less than the input (spec Appendix A). */
export function roundup(x: number): number {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

export function cvssBase(v: CvssVector): number {
  const w = <K extends CvssKey>(k: K) => (CVSS_METRICS[k].values as Record<string, readonly [string, number]>)[v[k] as string][1];
  const changed = v.S === 'C';
  const pr = v.PR === 'L' ? (changed ? 0.68 : 0.62) : v.PR === 'H' ? (changed ? 0.5 : 0.27) : 0.85;
  const iss = 1 - (1 - w('C')) * (1 - w('I')) * (1 - w('A'));
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const exploitability = 8.22 * w('AV') * w('AC') * pr * w('UI');
  if (impact <= 0) return 0;
  return changed ? roundup(Math.min(1.08 * (impact + exploitability), 10)) : roundup(Math.min(impact + exploitability, 10));
}

export function severity(score: number): 'None' | 'Low' | 'Medium' | 'High' | 'Critical' {
  if (score === 0) return 'None';
  if (score < 4) return 'Low';
  if (score < 7) return 'Medium';
  if (score < 9) return 'High';
  return 'Critical';
}

export const vectorString = (v: CvssVector) => `CVSS:3.1/${(Object.keys(CVSS_METRICS) as CvssKey[]).map((k) => `${k}:${String(v[k])}`).join('/')}`;

export function parseVector(s: string): CvssVector | null {
  const out: Record<string, string> = {};
  for (const part of s.replace(/^CVSS:3\.[01]\//, '').split('/')) {
    const [k, val] = part.split(':');
    if (k in CVSS_METRICS && val in CVSS_METRICS[k as CvssKey].values) out[k] = val;
  }
  return Object.keys(CVSS_METRICS).every((k) => k in out) ? (out as CvssVector) : null;
}

/** Annualised loss expectancy = single loss expectancy × annual rate of occurrence. */
export const ale = (sle: number, aro: number) => sle * aro;
/** Single loss expectancy = asset value × exposure factor (fraction of the asset lost per incident). */
export const sle = (assetValue: number, exposureFactor: number) => assetValue * exposureFactor;
