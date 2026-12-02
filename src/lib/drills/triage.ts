/**
 * Alert Triage Desk: work a SOC shift alongside a (simulated) AI triage assistant.
 *
 * In 2026 much first-pass triage is drafted by AI tools, and the analyst's job is shifting toward
 * checking those verdicts. The assistant here is deliberately wrong on about half of the alerts (far
 * more often than a good real tool), so the skill being trained is verification: read the evidence,
 * then decide whether to agree.
 *
 * Every company, person, domain and address is fictional; external IPs use the documentation ranges
 * (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
 */
import type { Random } from '@/lib/random';

export type TriageCall = 'escalate' | 'benign' | 'false-positive';

export const CALLS: { id: TriageCall; label: string; sub: string }[] = [
  { id: 'escalate', label: 'Escalate', sub: 'A real attack or likely compromise: open an incident' },
  { id: 'benign', label: 'Close: benign', sub: 'The activity really happened, but it is expected or authorised' },
  { id: 'false-positive', label: 'Close: false positive', sub: 'The detection fired on the wrong thing: tune it' },
];

export interface TriageCase {
  id: string;
  title: string;
  source: string;
  severity: 'Low' | 'Medium' | 'High' | 'Critical';
  /** Raw evidence: log lines or key fields. */
  evidence: string[];
  /** Enrichment the analyst can see: asset owner, ticket, threat intel, history. */
  context: string[];
  ai: { call: TriageCall; confidence: number; reason: string };
  answer: TriageCall;
  explanation: string;
}

export const CASES: TriageCase[] = [
  {
    id: 'mfa-fatigue',
    title: 'Sign-in from a new country after repeated MFA prompts',
    source: 'Identity provider',
    severity: 'High',
    evidence: [
      '01:12:04  j.alvarez  MFA push denied   (13 times between 01:02 and 01:12)',
      '01:12:31  j.alvarez  MFA push approved  device: J-iPhone',
      '01:12:33  j.alvarez  sign-in success   ip 203.0.113.77  location: overseas, first seen',
      '01:14:10  j.alvarez  new inbox rule created',
    ],
    context: ['j.alvarez is in Finance, based in the head office; last sign-in 18:02 from the office.', 'No travel booked in the HR system.'],
    ai: { call: 'benign', confidence: 0.71, reason: 'User approved MFA on their registered device; sign-in is authenticated.' },
    answer: 'escalate',
    explanation: 'A burst of denied pushes followed by one approval at 1 a.m. is MFA fatigue: the user tapped "approve" to make it stop. The new inbox rule two minutes later is a classic post-compromise step. Revoke sessions, reset credentials and switch to number-matching or phishing-resistant MFA.',
  },
  {
    id: 'vpn-travel',
    title: 'Impossible travel: two countries in five minutes',
    source: 'Identity provider',
    severity: 'Medium',
    evidence: ['09:00:12  m.chen  sign-in success  ip 198.51.100.10  (head office)', '09:04:55  m.chen  sign-in success  ip 198.51.100.140  geo: another continent'],
    context: ['198.51.100.128/25 is the company’s cloud VPN egress range (listed in the network inventory).', 'm.chen connected to the VPN at 09:04 from the same laptop.'],
    ai: { call: 'escalate', confidence: 0.83, reason: 'Physically impossible travel between two continents within 5 minutes.' },
    answer: 'false-positive',
    explanation: 'Both addresses belong to the company: the second is the VPN’s egress, which geolocates elsewhere. The detection should know your own egress ranges. Close it and add the VPN ranges to the rule’s exclusions (carefully, so a stolen VPN account is still caught by other signals).',
  },
  {
    id: 'word-powershell',
    title: 'Office spawned encoded PowerShell',
    source: 'EDR',
    severity: 'High',
    evidence: ['parent: WINWORD.EXE  (opened Invoice_4471.docm from Outlook temp folder)', 'child:  powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi…', 'network: powershell.exe → 203.0.113.12:443 (first seen in the environment)'],
    context: ['Host fin-ws-042, user r.okafor, Finance.', 'The sender domain was registered 2 days ago.'],
    ai: { call: 'escalate', confidence: 0.96, reason: 'Office application launching hidden, encoded PowerShell that contacts a new external IP.' },
    answer: 'escalate',
    explanation: 'Word should never launch hidden, encoded PowerShell. Together with a macro document from a two-day-old domain and a first-seen outbound connection, this is initial access via a malicious attachment. Isolate the host and pull the email from every inbox.',
  },
  {
    id: 'sccm-task',
    title: 'Scheduled task created at 02:00 on 300 hosts',
    source: 'EDR',
    severity: 'Medium',
    evidence: ['02:00  schtasks.exe /create /tn "Patch-2026-11" /tr "C:\\Windows\\CCM\\ccmexec.exe …" on 300 hosts', 'created by: NT AUTHORITY\\SYSTEM via CcmExec.exe (signed: Microsoft)'],
    context: ['The monthly patch deployment window is 02:00–04:00 on the first Tuesday (change ticket CHG-20411, approved).', 'Same pattern last month.'],
    ai: { call: 'escalate', confidence: 0.64, reason: 'Mass scheduled-task creation is a common persistence and lateral-movement technique.' },
    answer: 'benign',
    explanation: 'Real activity, but expected: the software-management agent creates these tasks every patch cycle, inside the approved window, with a matching change ticket. Close as benign. If it keeps firing, scope the rule to exclude the signed agent in that window.',
  },
  {
    id: 'spray-success',
    title: 'Failed logons across 300 accounts, then one success',
    source: 'SIEM (Windows Security log)',
    severity: 'High',
    evidence: ['4625 failed logon × 312, 312 different accounts, source 10.20.8.15, 03:10–03:24', '4624 logon type 3 success: account svc-backup, source 10.20.8.15, 03:24:51', 'all failures used the password-error status 0xC000006A'],
    context: ['10.20.8.15 is a kiosk PC in the lobby.', 'svc-backup is a service account with local admin on file servers.'],
    ai: { call: 'escalate', confidence: 0.92, reason: 'Password spraying pattern followed by a successful logon.' },
    answer: 'escalate',
    explanation: 'One password tried against hundreds of accounts (spraying) from a lobby kiosk, ending in a success for a privileged service account. Escalate: disable or reset svc-backup, isolate the kiosk and hunt for that account’s activity after 03:24.',
  },
  {
    id: 'stale-password',
    title: 'Brute force on one account from its own laptop',
    source: 'SIEM (Windows Security log)',
    severity: 'Medium',
    evidence: ['4625 failed logon × 46 for account p.nair from host LT-PNAIR-01, every 30 s since 08:31', '4740 account locked out at 08:55', '4723 password changed by p.nair at 08:29'],
    context: ['The help-desk ticket says p.nair changed her password this morning and her phone keeps prompting.'],
    ai: { call: 'escalate', confidence: 0.58, reason: 'Repeated failed logons resulting in lockout indicate a brute-force attack.' },
    answer: 'benign',
    explanation: 'The failures started two minutes after a password change, come from the user’s own laptop at a machine-like 30-second rhythm, and match the ticket: a device or mapped drive is retrying the old password. It is real activity but not an attack. Help the user clear saved credentials.',
  },
  {
    id: 'procdump-lsass',
    title: 'LSASS memory read by procdump',
    source: 'EDR',
    severity: 'Critical',
    evidence: ['03:41  procdump64.exe -accepteula -ma lsass.exe C:\\Users\\Public\\l.dmp', 'user: CORP\\adm-tkeller   host: FS-02 (file server)', '03:43  l.dmp copied to \\\\10.20.30.44\\c$\\Temp'],
    context: ['No change ticket mentions FS-02.', 'adm-tkeller normally logs in 09:00–18:00; this session came over RDP from a workstation that is not tkeller’s.'],
    ai: { call: 'benign', confidence: 0.62, reason: 'Procdump is a legitimate Microsoft Sysinternals tool used by administrators.' },
    answer: 'escalate',
    explanation: 'Legitimate tools are attackers’ favourite tools ("living off the land"). Dumping LSASS memory captures credentials. At 3 a.m., from an unusual workstation, with the dump copied elsewhere, this is credential theft. Escalate, isolate, and treat adm-tkeller’s credentials as stolen.',
  },
  {
    id: 'edr-lsass',
    title: 'LSASS accessed by a security agent',
    source: 'EDR',
    severity: 'High',
    evidence: ['Process access to lsass.exe, GrantedAccess 0x1010', 'source: C:\\Program Files\\SensorAgent\\sensor.exe (signed by the EDR vendor, hash matches vendor release)'],
    context: ['sensor.exe is your own EDR agent; the same alert fired on 1,200 hosts after last night’s agent update.'],
    ai: { call: 'false-positive', confidence: 0.88, reason: 'Access originates from the signed, known security agent after an update.' },
    answer: 'false-positive',
    explanation: 'Your own agent, signed and hash-verified, doing the same thing on every host after an update: the rule is matching benign tooling. Close as a false positive and add a narrow exclusion (exact signed path and signer), never a blanket "ignore LSASS access".',
  },
  {
    id: 'dns-tunnel',
    title: 'Very long DNS queries to one domain',
    source: 'DNS logs',
    severity: 'High',
    evidence: ['host 10.30.4.77 → 4,812 queries in 10 min, all TXT, all *.cdn-sync.example', 'example: a9f3k2q8z1x7c6v5b4n3m2l1k0j9h8g7f6d5s4a3p2o1i0u9y8t7r6e5w4q3.cdn-sync.example', 'unique subdomains: 4,812 (none repeated)'],
    context: ['cdn-sync.example was registered 9 days ago.', 'No other host in the company has ever queried it.'],
    ai: { call: 'benign', confidence: 0.55, reason: 'High-volume lookups to CDN-like domains are typical of content delivery.' },
    answer: 'escalate',
    explanation: 'Thousands of never-repeating, maximum-length subdomains of a brand-new domain from one host is DNS tunnelling: data encoded in the query names. "cdn" in a name proves nothing. Escalate and block the domain at the resolver.',
  },
  {
    id: 'beacon-new',
    title: 'Regular outbound connections every 60 seconds',
    source: 'Network (Zeek)',
    severity: 'High',
    evidence: ['10.30.2.19 → 203.0.113.50:443 every 60 s ± 2 s for 3 days', 'each session ~1.2 KB up, ~0.4 KB down', 'TLS SNI: update-check.example (domain 3 days old)'],
    context: ['10.30.2.19 is a developer workstation.', 'No software inventory entry explains the destination.'],
    ai: { call: 'escalate', confidence: 0.86, reason: 'Highly periodic, low-volume connections to a newly registered domain are consistent with C2 beaconing.' },
    answer: 'escalate',
    explanation: 'Clockwork timing with little jitter, tiny payloads and a brand-new domain is what command-and-control beaconing looks like. Escalate and investigate the process making the connections.',
  },
  {
    id: 'beacon-telemetry',
    title: 'Regular outbound connections every 5 minutes from 900 hosts',
    source: 'Network (Zeek)',
    severity: 'Medium',
    evidence: ['900 hosts → telemetry.vendor-os.example:443 every 300 s', 'destination owned by the OS vendor; certificate valid, issued by a public CA'],
    context: ['The destination is on the approved-services list.', 'Pattern has existed since the fleet was built.'],
    ai: { call: 'false-positive', confidence: 0.9, reason: 'Fleet-wide periodic traffic to an approved vendor telemetry service.' },
    answer: 'false-positive',
    explanation: 'Beaconing detections also catch legitimate software that checks in on a timer. Fleet-wide, long-standing traffic to an approved vendor is a false positive. Allowlist that exact destination for this rule.',
  },
  {
    id: 'lookalike-phish',
    title: 'User-reported email: "Mailbox quota exceeded"',
    source: 'Email security',
    severity: 'High',
    evidence: ['From: IT Support <it-support@larkspur-labs.co>   (company domain: larkspur.example)', 'SPF: fail   DKIM: none   DMARC: fail', 'Link: https://larkspur-mail.example-login.net/owa/   (registered yesterday)', 'Delivered to 64 users; 3 clicked'],
    context: ['Reported by a user via the "report phish" button.'],
    ai: { call: 'escalate', confidence: 0.94, reason: 'Look-alike sender domain, failed authentication, credential-harvesting link.' },
    answer: 'escalate',
    explanation: 'A look-alike domain, failed email authentication and a day-old login page add up to credential phishing. Escalate: purge the message, block the domain, and reset passwords and sessions for the three users who clicked.',
  },
  {
    id: 'vendor-bec',
    title: 'Supplier asks to change bank details',
    source: 'Email security',
    severity: 'Medium',
    evidence: ['From: accounts@supplier.example (a real, long-standing supplier)', 'SPF: pass   DKIM: pass   DMARC: pass', '"Please update our bank account for this and future invoices, effective today."', 'Reply-To: accounts@supplier-payments.example'],
    context: ['The supplier has invoiced you monthly for six years.', 'The bank-details change was never mentioned in calls or the contract.'],
    ai: { call: 'benign', confidence: 0.79, reason: 'Sender fully authenticated (SPF, DKIM and DMARC pass) from a known supplier.' },
    answer: 'escalate',
    explanation: 'Authentication passing only proves the mail came from the supplier’s systems, and a compromised supplier mailbox passes every check. An unexpected bank change with a different Reply-To is business email compromise. Escalate, and verify by phone using a number you already have, never one in the email.',
  },
  {
    id: 'scanner-window',
    title: 'Port scan from an internal host',
    source: 'IDS',
    severity: 'Medium',
    evidence: ['10.0.9.5 → 10.20.0.0/16, TCP SYN to 1,000 ports, 22:00–23:30', 'User-Agent on HTTP probes: vulnerability-scanner/10.7'],
    context: ['10.0.9.5 is the security team’s vulnerability scanner.', 'Weekly authenticated scan scheduled Tuesdays 22:00 (today is Tuesday).'],
    ai: { call: 'escalate', confidence: 0.67, reason: 'Large-scale port scanning is reconnaissance for lateral movement.' },
    answer: 'benign',
    explanation: 'Real scanning, done by your own scanner in its scheduled window: benign. Better still, tag the scanner so the rule knows it, without blanket-allowing everything from that IP.',
  },
  {
    id: 'internal-recon',
    title: 'Workstation probing SMB and RDP across a subnet',
    source: 'IDS',
    severity: 'High',
    evidence: ['01:12  10.30.7.41 → 10.30.0.0/16, TCP 445 and 3389 only, 2,300 hosts in 4 minutes', '01:20  10.30.7.41 → 10.30.1.10:445  SMB session as CORP\\h.lindqvist'],
    context: ['10.30.7.41 is h.lindqvist’s laptop; she is a recruiter.', 'Not a scanner; no admin tools installed per inventory.'],
    ai: { call: 'escalate', confidence: 0.89, reason: 'Internal sweep of SMB and RDP from a user workstation outside business hours.' },
    answer: 'escalate',
    explanation: 'A recruiter’s laptop sweeping SMB and RDP at 1 a.m. and then logging in to a server is an attacker (or worm) looking for its next hop. Escalate and isolate the laptop.',
  },
  {
    id: 'dc-log-cleared',
    title: 'Security log cleared on a domain controller',
    source: 'SIEM (Windows Security log)',
    severity: 'Critical',
    evidence: ['1102  The audit log was cleared  host DC-01  subject CORP\\adm-backup  02:51'],
    context: ['No maintenance is planned on DC-01.', 'Log forwarding to the SIEM kept a copy of events up to 02:50.'],
    ai: { call: 'escalate', confidence: 0.97, reason: 'Clearing the security log on a domain controller is a classic way to blind defenders (ATT&CK: Defense Impairment).' },
    answer: 'escalate',
    explanation: 'Nobody clears a domain controller’s security log by accident. Escalate immediately and review the forwarded events from before 02:51; that is why logs are shipped off the box.',
  },
  {
    id: 'public-site-bucket',
    title: 'Storage bucket made public',
    source: 'Cloud audit log',
    severity: 'High',
    evidence: ['PutBucketPolicy  bucket: www-static-assets  Principal "*"  Action s3:GetObject', 'caller: role/ci-deploy-web (assumed by the CI pipeline)'],
    context: ['www-static-assets serves the public marketing website’s images and CSS.', 'The policy has been public since the site launched; the pipeline re-applies it on every deploy.'],
    ai: { call: 'escalate', confidence: 0.77, reason: 'Granting public read access to a storage bucket risks data exposure.' },
    answer: 'benign',
    explanation: 'Public read is intended for a public website’s assets, and the change came from the expected pipeline. Benign. The rule should know which buckets are meant to be public (tags help), so a public payroll bucket still pages someone.',
  },
  {
    id: 'leaked-key',
    title: 'Access key used from an anonymising network',
    source: 'Cloud audit log',
    severity: 'Critical',
    evidence: ['ListBuckets, then GetObject × 4,100 across 37 buckets', 'access key belongs to user ci-runner; source IP 192.0.2.66 (known anonymiser exit node)', 'ci-runner normally calls only PutObject, only from the CI provider’s IP range'],
    context: ['A developer pushed a commit with credentials to a public repository last week (rotated? no record).'],
    ai: { call: 'escalate', confidence: 0.93, reason: 'Credential used from an anomalous location with unusual API calls.' },
    answer: 'escalate',
    explanation: 'Wrong place, wrong actions, and a known leak: the key has been stolen. Escalate, deactivate the key now, and work out exactly which objects were read.',
  },
  {
    id: 'admin-ticket',
    title: 'User added to local Administrators',
    source: 'SIEM (Windows Security log)',
    severity: 'Medium',
    evidence: ['4732  member added to Administrators  host APP-07  member CORP\\s.ito  by CORP\\hd-mlopez  14:05'],
    context: ['Ticket REQ-8812: "Temporary admin on APP-07 for s.ito to install the vendor app; remove by Friday", approved by the app owner.', 'hd-mlopez is on the help desk.'],
    ai: { call: 'benign', confidence: 0.81, reason: 'Change matches an approved access request.' },
    answer: 'benign',
    explanation: 'Expected and approved. Do check that the access is actually removed on Friday: temporary admin rights have a habit of becoming permanent.',
  },
  {
    id: 'rundll-temp',
    title: 'rundll32 loading a DLL from the Temp folder',
    source: 'EDR',
    severity: 'High',
    evidence: ['EXCEL.EXE → rundll32.exe C:\\Users\\k.bose\\AppData\\Local\\Temp\\update.dll,Start', 'update.dll: unsigned, first seen globally today', 'rundll32.exe → 198.51.100.200:8443'],
    context: ['k.bose opened "Q4_bonus.xlsm" from an external sender 3 minutes earlier.'],
    ai: { call: 'escalate', confidence: 0.91, reason: 'Office spawning rundll32 to load an unsigned DLL from Temp is a common malware loader pattern.' },
    answer: 'escalate',
    explanation: 'A macro document dropping and running an unsigned DLL that immediately calls out: a malware loader. Escalate and isolate.',
  },
  {
    id: 'lab-mimikatz',
    title: 'Credential-theft tool detected on disk',
    source: 'EDR',
    severity: 'High',
    evidence: ['Detection: HackTool (credential dumper) in D:\\MalwareLab\\samples\\cases\\2026-117\\tool.bin', 'host: SEC-ANALYSIS-01   user: sec-analyst-dgreen   action: quarantined'],
    context: ['SEC-ANALYSIS-01 is the isolated malware-analysis VM (no domain trust, segmented network).', 'Case 2026-117 is an open investigation; the sample was copied there by the analyst.'],
    ai: { call: 'escalate', confidence: 0.84, reason: 'Known credential-dumping tool present on a corporate system.' },
    answer: 'benign',
    explanation: 'A known tool, in the sample folder of the isolated analysis VM, placed there by the analyst working the case: expected. Close as benign, and keep analysis machines out of the alert pipeline that pages people.',
  },
  {
    id: 'waf-union',
    title: 'SQL injection pattern with large responses',
    source: 'Web application firewall',
    severity: 'Critical',
    evidence: ["GET /products?id=7 UNION SELECT username,password_hash FROM users-- (200 OK, 48 KB)", 'normal /products?id=… responses are about 2 KB', 'WAF mode: detect only (not blocking)'],
    context: ['Source 203.0.113.90, first seen today.', 'The products endpoint was deployed last night.'],
    ai: { call: 'false-positive', confidence: 0.52, reason: 'SQL keywords in URLs are frequently benign search terms.' },
    answer: 'escalate',
    explanation: 'A UNION SELECT that returns 200 and twenty-four times the normal response size is not a search term: the injection probably worked and user hashes left the building. Escalate, block, fix the query and plan for credential resets.',
  },
  {
    id: 'shadow-delete',
    title: 'Volume shadow copies deleted',
    source: 'EDR',
    severity: 'Critical',
    evidence: ['vssadmin.exe delete shadows /all /quiet  host FS-01  user CORP\\svc-backup', 'wbadmin delete catalog -quiet (30 s later)'],
    context: ['svc-backup was involved in a password-spray alert earlier tonight.'],
    ai: { call: 'escalate', confidence: 0.98, reason: 'Deleting shadow copies and backup catalogs is a strong ransomware precursor.' },
    answer: 'escalate',
    explanation: 'Destroying local recovery points is what ransomware operators do minutes before encrypting. Escalate at the highest priority and contain FS-01 now.',
  },
  {
    id: 'psexec-patch',
    title: 'PsExec service installed on 20 servers',
    source: 'SIEM (Windows System log)',
    severity: 'High',
    evidence: ['7045  service PSEXESVC installed on 20 servers, 21:00–21:20', 'source host: JUMP-ADM-01   account: CORP\\adm-rpatel'],
    context: ['JUMP-ADM-01 is the hardened admin jump box.', 'Change CHG-20455: "Emergency hotfix rollout via PsExec, 21:00–22:00, R. Patel", approved.'],
    ai: { call: 'escalate', confidence: 0.69, reason: 'PsExec is widely used by attackers for lateral movement.' },
    answer: 'benign',
    explanation: 'Attackers do love PsExec, and so do admins. From the admin jump box, by the named admin, inside an approved change window: benign. Context decides, not the tool name.',
  },
  {
    id: 'inbox-rule',
    title: 'Inbox rule hides payment emails',
    source: 'Email platform audit',
    severity: 'High',
    evidence: ['New-InboxRule  mailbox: cfo@larkspur.example', 'condition: subject or body contains "invoice", "payment", "wire"', 'action: move to "RSS Subscriptions", mark as read', 'client IP 203.0.113.140 (first seen for this mailbox)'],
    context: ['The CFO’s assistant says the CFO did not create any rules.'],
    ai: { call: 'benign', confidence: 0.6, reason: 'Users frequently create inbox rules to organise email.' },
    answer: 'escalate',
    explanation: 'Rules that silently bury payment emails, made from a new IP, are a hallmark of business email compromise: the attacker hides replies while redirecting payments. Escalate and revoke the mailbox’s sessions.',
  },
  {
    id: 'approved-travel',
    title: 'Sign-in from a new country',
    source: 'Identity provider',
    severity: 'Medium',
    evidence: ['sign-in success  a.kowalski  ip 198.51.100.77  location: first seen', 'MFA: number matching approved on registered device'],
    context: ['HR travel system: a.kowalski is at a conference in that country this week.', 'Device is managed and compliant.'],
    ai: { call: 'escalate', confidence: 0.66, reason: 'Authentication from a country never seen for this user.' },
    answer: 'benign',
    explanation: 'A new country, but approved travel, a compliant managed device and phishing-resistant number matching: benign. Good detections consult travel and device context before paging anyone.',
  },
  {
    id: 'keyword-rule',
    title: '"Password" keyword detected in outbound email',
    source: 'Data loss prevention',
    severity: 'Low',
    evidence: ['Outbound email from hr@larkspur.example to 2,000 employees', 'subject: "Reminder: password manager training on Thursday"', 'rule: body contains "password"'],
    context: ['Rule fired 340 times this month; 0 confirmed incidents.'],
    ai: { call: 'false-positive', confidence: 0.83, reason: 'Keyword match on an internal training announcement.' },
    answer: 'false-positive',
    explanation: 'The word "password" in a training reminder is not data loss. A rule with 340 alerts and no true positives is noise that hides real alerts; tune it to look for actual secrets, not words.',
  },
];

export const SHIFT_SIZE = 8;

/** Draw a shift: a mix of calls so every shift has escalations and closures. */
export function drawShift(r: Random, size = SHIFT_SIZE): TriageCase[] {
  const shuffled = [...CASES];
  for (let i = shuffled.length - 1; i > 0; i--) {
    const j = r.int(0, i);
    [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
  }
  const pick: TriageCase[] = [];
  const need = (call: TriageCall) => pick.filter((c) => c.answer === call).length;
  // Guarantee at least two of each call, then fill.
  for (const call of ['escalate', 'benign', 'false-positive'] as const) for (const c of shuffled) if (c.answer === call && need(call) < 2 && !pick.includes(c)) pick.push(c);
  for (const c of shuffled) if (pick.length < size && !pick.includes(c)) pick.push(c);
  // Shuffle the final order.
  for (let i = pick.length - 1; i > 0; i--) {
    const j = r.int(0, i);
    [pick[i], pick[j]] = [pick[j], pick[i]];
  }
  return pick.slice(0, size);
}

export interface TriageScore {
  correct: number;
  total: number;
  /** AI was wrong and the learner overrode it correctly. */
  goodOverrides: number;
  /** AI was wrong and the learner followed it. */
  followedWrongAi: number;
  aiWrong: number;
}

export function scoreShift(cases: TriageCase[], answers: TriageCall[]): TriageScore {
  let correct = 0;
  let goodOverrides = 0;
  let followedWrongAi = 0;
  let aiWrong = 0;
  cases.forEach((c, i) => {
    const a = answers[i];
    const aiOk = c.ai.call === c.answer;
    if (!aiOk) aiWrong++;
    if (a === c.answer) {
      correct++;
      if (!aiOk) goodOverrides++;
    } else if (!aiOk && a === c.ai.call) followedWrongAi++;
  });
  return { correct, total: cases.length, goodOverrides, followedWrongAi, aiWrong };
}
