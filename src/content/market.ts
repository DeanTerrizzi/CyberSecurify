import type { RoleId } from './curriculum';

/**
 * The Job Market Radar: where security jobs are heading, refreshed with every feature release.
 *
 * Rules for updating:
 * - Use primary or clearly attributed sources, and give each figure its source and period.
 * - Postings data is one signal among several, mostly US-centric, and moves quarter to quarter:
 *   say so, and never present a trend as a promise.
 * - Set `preparedFor` to the release being shipped. tests/market.test.ts fails until it matches the
 *   newest release in releases.ts, so the radar can't silently go stale.
 */

export type Trend = 'growing' | 'steady' | 'mixed' | 'shrinking';

export interface MarketSource {
  id: string;
  label: string;
  publisher: string;
  date: string;
  url: string;
}

export interface MarketStat {
  value: string;
  label: string;
  source: string;
}

export interface RoleOutlook {
  role: Exclude<RoleId, 'curious'>;
  trend: Trend;
  headline: string;
  evidence: { text: string; source?: string }[];
  /** How much AI is changing the day-to-day work (not whether the role disappears). */
  aiImpact: 'high' | 'medium' | 'low';
  aiNote: string;
  skillsRising: string[];
  advice: string;
}

export interface MarketSnapshot {
  asOf: string;
  preparedFor: string;
  summary: string[];
  stats: MarketStat[];
  roles: RoleOutlook[];
  sources: MarketSource[];
  caveats: string[];
}

export const MARKET: MarketSnapshot = {
  asOf: '2026-12-01',
  preparedFor: '0.1.0',
  summary: [
    'Fewer security job postings overall in 2026, and more competition for each one, especially at entry level.',
    'Employers say their biggest problem is missing skills, not missing people, and AI and cloud security top the list.',
    'AI is reshaping the work itself: routine triage and first drafts are increasingly automated, so judgement, investigation and the ability to check AI output matter more.',
    'Securing AI systems is the fastest-growing specialty in the postings data, while some traditional roles (penetration testing, threat hunting, risk analysis) saw sharp drops in postings this year.',
  ],
  stats: [
    { value: '−26%', label: 'US cybersecurity job postings, Jan–Sep 2026 vs the same months of 2025 (a four-year low)', source: 'cybersn-2026' },
    { value: '+268%', label: 'Growth in AI Security Engineer postings over the same period', source: 'cybersn-2026' },
    { value: '59%', label: 'of security teams report critical or significant skills needs (up from 44% a year earlier)', source: 'isc2-2025' },
    { value: '41%', label: 'name AI as their most pressing skills need, ahead of cloud security (36%)', source: 'isc2-2025' },
  ],
  roles: [
    {
      role: 'ai-security',
      trend: 'growing',
      headline: 'The fastest-growing security specialty in 2026 postings.',
      evidence: [
        { text: 'AI Security Engineer postings rose 268% (Jan–Sep 2026, US).', source: 'cybersn-2026' },
        { text: 'AI is the top skills need named by security teams (41%).', source: 'isc2-2025' },
        { text: 'CompTIA launched SecAI+, a certification for securing AI systems, in February 2026.', source: 'comptia-secai' },
      ],
      aiImpact: 'high',
      aiNote: 'AI is the subject of the job: prompt injection, agent permissions, model supply chains and data poisoning.',
      skillsRising: ['Prompt-injection defense', 'Agent and tool permissions', 'Application security', 'Cloud security', 'Threat modeling'],
      advice: 'Build on solid AppSec and cloud skills, then specialise: most AI security work is application and cloud security applied to a new kind of system.',
    },
    {
      role: 'security-engineer',
      trend: 'steady',
      headline: 'Broad demand for people who build and automate controls, especially in cloud and identity.',
      evidence: [
        { text: 'Cloud security is the second most-cited skills need (36%).', source: 'isc2-2025' },
        { text: 'Teams report skills shortages more than headcount shortages: engineers who can code and automate are what they lack.', source: 'isc2-2025' },
      ],
      aiImpact: 'medium',
      aiNote: 'AI speeds up writing code, policies and detections; engineers who can review and test that output stay in demand.',
      skillsRising: ['Cloud IAM', 'Infrastructure as code', 'Detection as code', 'Python automation', 'Identity'],
      advice: 'Show things you built: a scanner, a detection pipeline, hardened infrastructure as code. Engineering roles hire on proof of building.',
    },
    {
      role: 'appsec',
      trend: 'steady',
      headline: 'Secure code review and supply-chain security stay central as more code is written with AI help.',
      evidence: [
        { text: 'The OWASP Top 10:2025 added Software Supply Chain Failures as a top-three risk.', source: 'owasp-2025' },
        { text: 'Product security is among the more remote-friendly security functions (22.9% of postings).', source: 'cybersn-2026' },
      ],
      aiImpact: 'medium',
      aiNote: 'AI code assistants produce more code to review and new bug patterns; AppSec engineers increasingly review, test and guide AI-assisted development.',
      skillsRising: ['Secure code review', 'Threat modeling', 'Supply-chain security', 'AI-assisted code review', 'API security'],
      advice: 'Pair security knowledge with real developer skills: fix vulnerabilities in code, not just in reports.',
    },
    {
      role: 'soc',
      trend: 'mixed',
      headline: 'Monitoring roles still hire, but routine tier-1 triage is the work most exposed to automation.',
      evidence: [
        { text: 'Threat Hunter postings fell 40% and Insider Threat Analyst postings 55.6% (Jan–Sep 2026, US).', source: 'cybersn-2026' },
        { text: 'Many SOCs now use AI tools to draft first-pass triage and investigation summaries, shifting analysts toward checking and deepening that work.' },
      ],
      aiImpact: 'high',
      aiNote: 'Expect to supervise AI triage: verify its verdicts, investigate what it escalates, and handle what it cannot.',
      skillsRising: ['Investigation depth', 'Detection engineering', 'Checking AI verdicts', 'Cloud and identity logs', 'Python for analysis'],
      advice: 'Aim past tier 1: show you can run an investigation end to end and write detections, not just close alerts.',
    },
    {
      role: 'pentester',
      trend: 'shrinking',
      headline: 'Postings fell sharply in 2026; the path is still real but highly competitive.',
      evidence: [
        { text: 'Penetration Tester postings fell 45.9% to 3,063 (Jan–Sep 2026, US).', source: 'cybersn-2026' },
        { text: '23.3% of offensive-security postings now mention AI, up 4.8 points.', source: 'cybersn-2026' },
      ],
      aiImpact: 'medium',
      aiNote: 'AI-assisted recon and testing tools are spreading; human testers focus on logic flaws, chaining and clear reporting.',
      skillsRising: ['Web and API testing', 'Active Directory', 'Cloud attack paths', 'Report writing', 'Practical certifications'],
      advice: 'Build public proof (CTF results, write-ups, a practical certification) and pair offense with AppSec or cloud skills to widen your options.',
    },
    {
      role: 'grc',
      trend: 'mixed',
      headline: 'Risk-analyst postings dropped, but regulation keeps compliance and AI-governance work coming.',
      evidence: [
        { text: 'Cyber Risk Analyst postings fell 51.5% (Jan–Sep 2026, US).', source: 'cybersn-2026' },
        { text: 'GRC postings are among the most remote-friendly in security (31.2% remote).', source: 'cybersn-2026' },
      ],
      aiImpact: 'medium',
      aiNote: 'AI helps draft policies and evidence; AI governance itself (risk assessments of AI systems) is a growing area.',
      skillsRising: ['AI governance', 'Third-party risk', 'Control testing', 'Clear writing', 'Technical fluency'],
      advice: 'Technical fluency sets GRC candidates apart: understand the controls you assess, not just the frameworks.',
    },
    {
      role: 'researcher',
      trend: 'steady',
      headline: 'A small, specialised field that hires on demonstrated research.',
      evidence: [{ text: '32.7% of research-function postings now mention AI, up 11.7 points in a year.', source: 'cybersn-2026' }],
      aiImpact: 'medium',
      aiNote: 'AI-assisted fuzzing and code analysis are changing how bugs are found; researchers who can direct and verify these tools stand out.',
      skillsRising: ['Fuzzing', 'Reverse engineering', 'AI-assisted analysis', 'Exploit development', 'Technical writing'],
      advice: 'Publish: CVEs, write-ups and talks are the résumé in research.',
    },
  ],
  sources: [
    {
      id: 'cybersn-2026',
      label: 'US cybersecurity job postings fall 26% as AI Security Engineer demand soars (CyberSN Cybersecurity Jobs Report, Jan–Sep 2026)',
      publisher: 'SecurityWeek',
      date: '2026-10-18',
      url: 'https://www.securityweek.com/us-cybersecurity-job-postings-fall-26-as-ai-security-engineer-demand-soars/',
    },
    {
      id: 'isc2-2025',
      label: '2025 ISC2 Cybersecurity Workforce Study (16,029 respondents)',
      publisher: 'ISC2',
      date: '2025-12-04',
      url: 'https://www.isc2.org/insights/2025/12/2025-isc2-cybersecurity-workforce-study',
    },
    {
      id: 'comptia-secai',
      label: 'CompTIA SecAI+ (CY0-001), launched 17 February 2026',
      publisher: 'CompTIA',
      date: '2026-02-17',
      url: 'https://www.comptia.org/en-us/certifications/secai/',
    },
    {
      id: 'owasp-2025',
      label: 'OWASP Top 10:2025',
      publisher: 'OWASP',
      date: '2025-11',
      url: 'https://owasp.org/Top10/2025/',
    },
  ],
  caveats: [
    'Postings are one signal, not the whole market: they miss internal moves, referrals and contract work.',
    'The postings figures are for the United States; your local market may differ.',
    'A falling count of postings for a role does not mean nobody is hired into it, only that competition is stiffer.',
    'Figures are refreshed with every CyberSecurify feature release.',
  ],
};

export const sourceById: Record<string, MarketSource> = Object.fromEntries(MARKET.sources.map((s) => [s.id, s]));
