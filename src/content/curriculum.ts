import type { ModuleMeta, TrackMeta } from './types';

/**
 * The curriculum skeleton. Lessons live in src/content/lessons/<track>/<module>/NN-slug.md
 * and are ordered by file name. To add a module, add it here and create its folder.
 *
 * The tracks follow a privilege escalation, from guest to root: you arrive with Guest Access, learn the
 * core skills in User Space, build and defend systems with Sudo, go deep in Ring 0 (the processor's most
 * privileged mode), and Root Access is the last flag: the job.
 */
export const CURRICULUM: Array<TrackMeta & { modules: ModuleMeta[] }> = [
  {
    id: 'guest-access',
    title: 'Guest Access',
    level: 'Beginner',
    tagline: 'Log in and learn the ground rules',
    description: 'How computers, networks and operating systems really work, the command line, Python for security, the basics of cryptography, and the law and ethics of the field.',
    icon: 'DoorOpen',
    theme: {
      gradient: 'from-emerald-400 to-teal-500',
      text: 'text-emerald-600 dark:text-emerald-400',
      soft: 'bg-emerald-500/10',
      ring: 'ring-emerald-400/40',
      dot: 'bg-emerald-400',
      hex: '#34d399',
    },
    modules: [
      { id: 'ga-welcome', title: 'Welcome to Cybersecurity', description: 'What security people actually do, the CIA triad, how attacks unfold, and the law and ethics you must know before touching anything.', icon: 'Compass' },
      { id: 'ga-computers', title: 'How Computers Work', description: 'Binary, hex, encodings, memory and processes: the low-level literacy every attacker and defender relies on.', icon: 'Binary' },
      { id: 'ga-networking', title: 'Networking Essentials', description: 'Layers and packets, IP addressing and subnets, TCP and UDP, ports, DNS and HTTP.', icon: 'Network' },
      { id: 'ga-linux', title: 'Linux & the Command Line', description: 'Navigate, search and administer Linux in a built-in practice shell: files, permissions, processes, services and logs.', icon: 'SquareTerminal' },
      { id: 'ga-windows', title: 'Windows & Active Directory Basics', description: 'Windows internals for defenders, the event logs that matter, PowerShell, and the Active Directory every company runs on.', icon: 'Building2' },
      { id: 'ga-python', title: 'Python for Security', description: 'Strings and bytes, files, regular expressions and automation: the scripting every security job now expects.', icon: 'Code' },
      { id: 'ga-crypto', title: 'Cryptography Basics', description: 'Classical ciphers, hashing, symmetric and public-key crypto, password storage and TLS, with ciphers to crack.', icon: 'KeyRound' },
      { id: 'ga-threats', title: 'Threats & Security Principles', description: 'Who attacks and why, malware, social engineering, and the design principles that stop most of it.', icon: 'ShieldAlert' },
    ],
  },
  {
    id: 'user-space',
    title: 'User Space',
    level: 'Intermediate',
    tagline: 'The core practitioner skills',
    description: 'Identity, network defense, web security, the SOC, incident response, vulnerability management, ethical hacking and GRC: what the job looks like day to day.',
    icon: 'UserCheck',
    theme: {
      gradient: 'from-sky-400 to-cyan-500',
      text: 'text-sky-600 dark:text-sky-400',
      soft: 'bg-sky-500/10',
      ring: 'ring-sky-400/40',
      dot: 'bg-sky-400',
      hex: '#38bdf8',
    },
    modules: [
      { id: 'us-identity', title: 'Identity & Access', description: 'Authentication, MFA and passkeys, sessions and tokens, OAuth and SAML, authorization models and password attacks.', icon: 'Fingerprint' },
      { id: 'us-network-defense', title: 'Network Security & Defense', description: 'Firewalls and segmentation, scanning from both sides, IDS rules, and the classic network attacks.', icon: 'Shield' },
      { id: 'us-web', title: 'Web Application Security', description: 'HTTP in depth, injection, XSS and CSRF, broken access control and SSRF, and the OWASP Top 10:2025.', icon: 'Globe' },
      { id: 'us-soc', title: 'Security Operations', description: 'How a SOC works: SIEM and logs, alert triage alongside AI, MITRE ATT&CK, and phishing analysis.', icon: 'Radar' },
      { id: 'us-ir', title: 'Incident Response & Forensics', description: 'The response lifecycle, evidence and timelines, ransomware, and the forensic artifacts that tell the story.', icon: 'Siren' },
      { id: 'us-vuln', title: 'Vulnerability Management', description: 'CVEs and CWEs, CVSS, EPSS and the KEV catalog, risk-based prioritisation and running a patching programme.', icon: 'ScanSearch' },
      { id: 'us-pentest', title: 'Ethical Hacking & Penetration Testing', description: 'Scoping and rules of engagement, recon, exploitation, privilege escalation and the report that makes it all worthwhile.', icon: 'Swords' },
      { id: 'us-grc', title: 'Governance, Risk & Compliance', description: 'Risk management, NIST CSF 2.0 and ISO 27001, regulations, policies and third-party risk.', icon: 'Scale' },
    ],
  },
  {
    id: 'sudo',
    title: 'Sudo',
    level: 'Engineering',
    tagline: 'Build and defend real systems',
    description: 'Security engineering: secure code, detection engineering, cloud and containers, automation, security architecture, applied cryptography and AI security.',
    icon: 'Wrench',
    theme: {
      gradient: 'from-orange-400 to-rose-500',
      text: 'text-orange-600 dark:text-orange-400',
      soft: 'bg-orange-500/10',
      ring: 'ring-orange-400/40',
      dot: 'bg-orange-400',
      hex: '#fb923c',
    },
    modules: [
      { id: 'su-appsec', title: 'Secure Coding & AppSec', description: 'The secure development lifecycle, threat modeling, secure code review and memory-safe languages, with bugs to fix.', icon: 'FileCode' },
      { id: 'su-detection', title: 'Detection Engineering', description: 'Detections as code, precision and recall, Sigma and YARA, and machine learning for anomalies and beacons.', icon: 'Crosshair' },
      { id: 'su-cloud', title: 'Cloud & Container Security', description: 'Shared responsibility, cloud IAM, cloud logging and detection, containers and Kubernetes.', icon: 'Cloud' },
      { id: 'su-automation', title: 'Automation & DevSecOps', description: 'SOAR playbooks, CI/CD and supply-chain security, and infrastructure as code checked by policy.', icon: 'Workflow' },
      { id: 'su-architecture', title: 'Security Architecture & Zero Trust', description: 'Secure design principles, zero trust, reference architectures, design reviews and building for resilience.', icon: 'Blocks' },
      { id: 'su-applied-crypto', title: 'Applied Cryptography', description: 'Using crypto correctly, the bugs that break it, PKI and TLS in practice, and the move to post-quantum.', icon: 'LockKeyhole' },
      { id: 'su-ai-security', title: 'AI Security', description: 'The AI attack surface, prompt injection, securing AI agents, and working alongside AI in security operations.', icon: 'Bot' },
    ],
  },
  {
    id: 'ring-0',
    title: 'Ring 0',
    level: 'Advanced',
    tagline: 'The deepest layer',
    description: 'Exploitation, reverse engineering, malware analysis, cryptanalysis, advanced web and Active Directory attacks, threat hunting and vulnerability research.',
    icon: 'Cpu',
    theme: {
      gradient: 'from-violet-500 to-fuchsia-500',
      text: 'text-violet-600 dark:text-violet-400',
      soft: 'bg-violet-500/10',
      ring: 'ring-violet-400/40',
      dot: 'bg-violet-400',
      hex: '#a78bfa',
    },
    modules: [
      { id: 'r0-memory', title: 'Memory Corruption & Exploitation', description: 'Stack and heap bugs, format strings and integer bugs, and the mitigations that fight back, in real C.', icon: 'MemoryStick' },
      { id: 'r0-reversing', title: 'Reverse Engineering', description: 'x86-64 assembly, ELF and PE binaries, and static and dynamic analysis.', icon: 'Microscope' },
      { id: 'r0-malware', title: 'Malware Analysis', description: 'The analysis process, obfuscation and how to peel it, persistence and command-and-control.', icon: 'Bug' },
      { id: 'r0-crypto', title: 'Cryptanalysis & Post-Quantum', description: 'The maths behind RSA and its attacks, provable security, and lattice-based post-quantum cryptography.', icon: 'Atom' },
      { id: 'r0-web-advanced', title: 'Advanced Web & API Attacks', description: 'API security, JWT and OAuth attacks, request smuggling, cache poisoning, prototype pollution and race conditions.', icon: 'Webhook' },
      { id: 'r0-ad', title: 'Active Directory Attack & Defense', description: 'Kerberos in depth, the attack paths to Domain Admin, and the tiering and hardening that close them.', icon: 'Network' },
      { id: 'r0-hunting', title: 'Threat Hunting & Intelligence', description: 'Threat intelligence, hypothesis-driven hunting, and finding attackers in the data.', icon: 'Eye' },
      { id: 'r0-vulnresearch', title: 'Vulnerability Research', description: 'Fuzzing, patch diffing and variant analysis, and disclosing what you find responsibly.', icon: 'FlaskConical' },
    ],
  },
  {
    id: 'root-access',
    title: 'Root Access',
    level: 'Career',
    tagline: 'Capture the last flag: the job',
    description: 'Where the jobs are going, the roles and certifications that matter, building a home lab and portfolio, and winning every interview round.',
    icon: 'Crown',
    theme: {
      gradient: 'from-amber-300 to-yellow-500',
      text: 'text-amber-600 dark:text-amber-300',
      soft: 'bg-amber-500/10',
      ring: 'ring-amber-400/40',
      dot: 'bg-amber-400',
      hex: '#fbbf24',
    },
    modules: [
      { id: 'ra-breaking-in', title: 'Breaking Into Cybersecurity', description: 'The roles, where the jobs are going, the certifications that matter and the home lab that proves your skills.', icon: 'Map' },
      { id: 'ra-interviews', title: 'Interview Mastery', description: 'How security interviews work, the technical questions, and the security-design round.', icon: 'Trophy' },
      { id: 'ra-edge', title: 'Build Your Edge', description: 'A portfolio and write-ups, your resume and network, a study plan and the essential reading list.', icon: 'Rocket' },
    ],
  },
];

export interface ProblemTopic {
  id: string;
  title: string;
  icon: string;
  description: string;
}

export const PROBLEM_TOPICS: ProblemTopic[] = [
  { id: 'networking', title: 'Networking & Protocols', icon: 'Network', description: 'Subnets, TCP, DNS, HTTP and the packet-level details interviewers love.' },
  { id: 'systems', title: 'Linux & Windows', icon: 'SquareTerminal', description: 'Permissions, processes, logs, event IDs and the commands analysts use every day.' },
  { id: 'crypto', title: 'Cryptography', icon: 'KeyRound', description: 'Hashes, ciphers, keys, signatures and the mistakes that break them.' },
  { id: 'web', title: 'Web Security', icon: 'Globe', description: 'Injection, XSS, CSRF, access control, SSRF and the OWASP Top 10.' },
  { id: 'network-security', title: 'Network Attacks & Defense', icon: 'Shield', description: 'Firewalls, scanning, IDS rules, spoofing and segmentation.' },
  { id: 'detection', title: 'Logs & Detection', icon: 'Radar', description: 'Reading logs, writing detections, triage and ATT&CK mapping.' },
  { id: 'incident-response', title: 'Incident Response & Forensics', icon: 'Siren', description: 'Scoping, containment, evidence and timelines under pressure.' },
  { id: 'identity-cloud', title: 'Identity & Cloud', icon: 'Cloud', description: 'Authentication, OAuth, IAM policies and cloud misconfigurations.' },
  { id: 'exploitation', title: 'Memory Safety & Exploitation', icon: 'MemoryStick', description: 'Overflows, mitigations, assembly and how exploits really work.' },
  { id: 'malware-re', title: 'Malware & Reverse Engineering', icon: 'Bug', description: 'Obfuscation, persistence, C2 and reading binaries.' },
  { id: 'grc', title: 'GRC & Frameworks', icon: 'Scale', description: 'Risk maths, NIST CSF 2.0, ISO 27001 and compliance scenarios.' },
  { id: 'ai-security', title: 'AI Security', icon: 'Bot', description: 'Prompt injection, agent permissions and the OWASP Top 10 for LLM applications.' },
  { id: 'threat-modeling', title: 'Threat Modeling & Design', icon: 'Blocks', description: 'STRIDE, trust boundaries and secure design scenarios.' },
  { id: 'napkin', title: 'Security Napkin Math', icon: 'NotebookPen', description: 'Keyspaces, cracking times, log volumes and risk in dollars, on the back of an envelope.' },
  { id: 'coding', title: 'Security Coding Challenges', icon: 'Code', description: 'Parse, detect, decode and fix: Python challenges checked by hidden tests.' },
];

/** Categories for the CTF Arena (src/content/ctf/*.md). */
export const CTF_CATEGORIES: ProblemTopic[] = [
  { id: 'crypto', title: 'Crypto', icon: 'KeyRound', description: 'Break weak ciphers, reused keys and bad randomness.' },
  { id: 'web', title: 'Web', icon: 'Globe', description: 'Find the flaw in requests, cookies, tokens and queries.' },
  { id: 'forensics', title: 'Forensics', icon: 'FileSearch', description: 'Dig the flag out of logs, packets and file artifacts.' },
  { id: 'reversing', title: 'Reversing', icon: 'Microscope', description: 'Read code and assembly to recover what it checks.' },
  { id: 'linux', title: 'Linux', icon: 'SquareTerminal', description: 'Use the shell to find, decode and escalate.' },
  { id: 'osint', title: 'OSINT', icon: 'ScanSearch', description: 'Open-source intelligence on fictional people and companies.' },
];

export type RoleId = 'soc' | 'security-engineer' | 'appsec' | 'ai-security' | 'pentester' | 'grc' | 'researcher' | 'curious';

/** Modules emphasised for each target role (used for personalised recommendations). */
export const ROLE_FOCUS: Record<RoleId, { label: string; blurb: string; modules: string[]; topics: string[] }> = {
  soc: {
    label: 'SOC Analyst & Incident Responder',
    blurb: 'Logs, triage, ATT&CK and calm, structured incident handling are the core of SOC and incident-response work, increasingly alongside AI tools you must check.',
    modules: ['ga-linux', 'ga-windows', 'us-soc', 'us-ir', 'us-network-defense', 'su-detection', 'r0-hunting'],
    topics: ['detection', 'incident-response', 'systems', 'networking'],
  },
  'security-engineer': {
    label: 'Security Engineer',
    blurb: 'Identity, cloud, detection, automation and architecture: security engineers build the controls everyone else relies on, and they write code.',
    modules: ['us-identity', 'us-network-defense', 'su-cloud', 'su-automation', 'su-architecture', 'su-detection', 'su-applied-crypto'],
    topics: ['identity-cloud', 'threat-modeling', 'coding', 'network-security'],
  },
  appsec: {
    label: 'Application Security Engineer',
    blurb: 'Web vulnerabilities, secure code review, threat modeling and crypto done right: AppSec engineers help developers ship secure software.',
    modules: ['us-web', 'su-appsec', 'su-applied-crypto', 'su-architecture', 'r0-web-advanced', 'r0-memory'],
    topics: ['web', 'threat-modeling', 'coding', 'crypto'],
  },
  'ai-security': {
    label: 'AI Security Engineer',
    blurb: 'The fastest-growing role in 2026: securing models, agents and the apps built on them, on top of solid application and cloud security.',
    modules: ['su-ai-security', 'su-appsec', 'us-web', 'su-cloud', 'su-architecture', 'su-detection'],
    topics: ['ai-security', 'web', 'threat-modeling', 'coding'],
  },
  pentester: {
    label: 'Penetration Tester & Red Teamer',
    blurb: 'Methodology, web and Active Directory attacks, privilege escalation and clear reports. A competitive path, so practical proof matters most.',
    modules: ['ga-linux', 'ga-networking', 'us-pentest', 'us-web', 'r0-web-advanced', 'r0-ad', 'r0-memory'],
    topics: ['web', 'network-security', 'exploitation', 'systems'],
  },
  grc: {
    label: 'GRC & Risk Analyst',
    blurb: 'Risk, frameworks, regulations and clear writing: GRC analysts turn security into decisions a business can make.',
    modules: ['ga-welcome', 'us-grc', 'us-vuln', 'us-identity', 'us-ir', 'su-architecture'],
    topics: ['grc', 'threat-modeling', 'incident-response'],
  },
  researcher: {
    label: 'Security Researcher',
    blurb: 'Memory corruption, reversing, malware and fuzzing: researchers find what nobody has found yet, and write it up carefully.',
    modules: ['ga-computers', 'r0-memory', 'r0-reversing', 'r0-malware', 'r0-crypto', 'r0-vulnresearch'],
    topics: ['exploitation', 'malware-re', 'crypto', 'coding'],
  },
  curious: {
    label: 'Curious Explorer',
    blurb: 'Follow the tracks in order: each builds on the last.',
    modules: ['ga-welcome', 'ga-networking', 'ga-linux', 'ga-crypto', 'us-web'],
    topics: ['networking', 'crypto', 'napkin'],
  },
};
