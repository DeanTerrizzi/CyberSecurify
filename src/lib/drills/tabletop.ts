/**
 * Incident tabletop: branching scenarios where you make the calls an incident lead makes. Each choice
 * carries points and a consequence; the score is clamped to 0–100. Organisations run exercises like
 * this to rehearse before a real incident.
 */

export interface TabletopChoice {
  text: string;
  points: number;
  /** What happens because of this choice. */
  outcome: string;
  next: string;
}

export interface TabletopStep {
  id: string;
  time: string;
  situation: string;
  choices: TabletopChoice[];
}

export interface Scenario {
  id: string;
  title: string;
  blurb: string;
  start: string;
  steps: Record<string, TabletopStep>;
  /** Shown at the end, whatever the score. */
  lessons: string[];
}

export const END = 'end';

export const SCENARIOS: Scenario[] = [
  {
    id: 'ransomware',
    title: 'Ransomware at 2 a.m.',
    blurb: 'You are the on-call incident lead at a 900-person company when file servers start getting encrypted.',
    start: 'first',
    steps: {
      first: {
        id: 'first',
        time: '02:07',
        situation: 'The EDR console lights up: mass file renames to *.lkd on three file servers, and RESTORE-FILES.txt notes appearing in shared folders. What is your first move?',
        choices: [
          { text: 'Network-isolate the affected servers through the EDR, but leave them powered on', points: 20, outcome: 'Encryption stops spreading from those hosts, and their memory (with keys and attacker tools) is preserved for forensics.', next: 'scope' },
          { text: 'Shut down every server in the company immediately', points: 5, outcome: 'It stops the spread, but you lose volatile evidence and take down services that were never affected. Sometimes necessary, rarely the first choice.', next: 'scope' },
          { text: 'Email the whole company: "We have been hacked, do not touch anything"', points: -10, outcome: 'Panic, and the attackers, who are likely in your email, now know you have noticed. Use out-of-band channels for incident communication.', next: 'scope' },
          { text: 'Wait until the morning to confirm before waking people up', points: -25, outcome: 'By 06:00 the encryption has reached 40 servers and the backup server. Speed matters in ransomware.', next: 'spread' },
        ],
      },
      spread: {
        id: 'spread',
        time: '06:00',
        situation: 'Forty servers are encrypted, including the backup server. You now have a much bigger incident. What now?',
        choices: [
          { text: 'Isolate everything affected, activate the incident-response plan and call your IR retainer', points: 10, outcome: 'Late, but the right structure: containment first, then expert help.', next: 'scope' },
          { text: 'Try to decrypt files yourself with tools from the internet', points: -10, outcome: 'Random "decryptors" can destroy data or be malware themselves. Check reputable sources such as No More Ransom, but contain first.', next: 'scope' },
        ],
      },
      scope: {
        id: 'scope',
        time: '03:30',
        situation: 'Containment is holding. To scope the incident, what do you look for first?',
        choices: [
          { text: 'How they got in and where they went: EDR timelines, VPN and RDP logins, new admin accounts, recent privileged logons', points: 20, outcome: 'You find a VPN login for svc-backup from an overseas IP five days ago, followed by RDP to the file servers. Patient zero and the entry point are in sight.', next: 'ceo' },
          { text: 'Run a full antivirus scan on every machine', points: 5, outcome: 'It finds the ransomware binary, but not the stolen account or the remote-access tool the attackers installed. Scans don’t scope an intrusion.', next: 'ceo' },
          { text: 'Restore the servers from backup right away to get the business running', points: -15, outcome: 'Two restored servers are re-encrypted within an hour: the attackers still had access. Eradicate before you recover.', next: 'ceo' },
        ],
      },
      ceo: {
        id: 'ceo',
        time: '07:45',
        situation: 'The CEO calls. The ransom demand is the equivalent of \\$2 million in cryptocurrency. "Should we just pay?"',
        choices: [
          { text: 'Not yet: bring in legal counsel, the IR firm and the cyber insurer, confirm the backups are intact, and check sanctions rules before any payment discussion', points: 20, outcome: 'The right process. Paying may be prohibited if the group is sanctioned, decryptors are often slow or broken, and paying doesn’t stop leaked data from being published.', next: 'backups' },
          { text: 'Pay now: it’s the fastest way back', points: -15, outcome: 'You pay, the decryptor is slow and corrupts some files, the stolen data is published anyway, and you are now known as a company that pays.', next: 'backups' },
          { text: '"Paying is always illegal, so no"', points: -5, outcome: 'Not accurate: paying is generally not illegal in itself, but it can be if the recipient is sanctioned, and it is a business and legal decision, not one to make by reflex.', next: 'backups' },
        ],
      },
      backups: {
        id: 'backups',
        time: '11:00',
        situation: 'You learn the attackers deleted shadow copies and tried to wipe the backup catalog, but last night’s offline, immutable backups are intact. How do you recover?',
        choices: [
          { text: 'Rebuild servers from known-good images, reset all credentials (including resetting the KRBTGT account twice), close the VPN entry point, then restore data from the immutable backups', points: 20, outcome: 'Clean recovery: the attackers lose their footholds and stolen credentials stop working.', next: 'exfil' },
          { text: 'Restore the data onto the existing, infected servers', points: -10, outcome: 'You restore data next to the attacker’s persistence and re-infect yourself.', next: 'exfil' },
          { text: 'Restore everything at once, in any order, to be quick', points: 0, outcome: 'It works eventually, but without priorities critical systems wait behind unimportant ones. Recovery should follow business priority (and RTOs).', next: 'exfil' },
        ],
      },
      exfil: {
        id: 'exfil',
        time: 'Day 2',
        situation: 'Firewall logs show 120 GB left the network to a cloud-storage service the day before encryption: "double extortion". What do you do about it?',
        choices: [
          { text: 'Work with legal on notification duties to regulators and affected people, preserve the evidence, and consider involving law enforcement', points: 20, outcome: 'Breach-notification laws often set short deadlines (some within 72 hours of becoming aware). Handled properly, notifications protect people and the company.', next: 'review' },
          { text: 'Keep it quiet: maybe the data wasn’t sensitive', points: -20, outcome: 'The attackers publish employee and customer records a week later. Regulators take a dim view of breaches that were hidden.', next: 'review' },
        ],
      },
      review: {
        id: 'review',
        time: 'Week 3',
        situation: 'Operations are back. What is the most valuable thing to do now?',
        choices: [
          { text: 'A blameless post-incident review: timeline, root causes, what worked, and actions with owners and dates (MFA on VPN, admin tiering, tested immutable backups)', points: 10, outcome: 'This is how the organisation actually gets better, and the review becomes evidence for auditors, insurers and the board.', next: END },
          { text: 'Find and fire whoever had the weak password', points: -10, outcome: 'People stop reporting mistakes, and the real causes (no MFA on VPN, a privileged service account with a guessable password) remain.', next: END },
        ],
      },
    },
    lessons: [
      'Contain first, keep evidence: isolate rather than wipe or power off when you can.',
      'Scope before recovering: find the entry point and the attacker’s footholds, or you will be reinfected.',
      'Ransom decisions involve legal, insurers and sanctions checks, never a reflex.',
      'Offline, immutable, tested backups turn a catastrophe into a bad week.',
      'Modern ransomware steals data too: plan for notification as well as restoration.',
    ],
  },
  {
    id: 'bec',
    title: 'The CFO’s inbox',
    blurb: 'Accounts payable is about to wire \\$480,000 to a supplier’s "new bank account". Something feels off.',
    start: 'call',
    steps: {
      call: {
        id: 'call',
        time: 'Tuesday 10:20',
        situation: 'An AP clerk forwards an email from the CFO approving an urgent payment to a supplier’s new bank details. The CFO is on a flight. What first?',
        choices: [
          { text: 'Freeze the payment and verify by phone with the supplier and the CFO’s assistant, using numbers you already have', points: 25, outcome: 'The supplier never changed banks. Out-of-band verification just saved \\$480,000.', next: 'mailbox' },
          { text: 'Reply to the email asking the CFO to confirm', points: -15, outcome: 'The attacker, who controls the mailbox, replies "Confirmed, please hurry." Never verify through the channel that might be compromised.', next: 'mailbox' },
          { text: 'Let it go through: it came from the CFO’s real address', points: -30, outcome: 'The money is gone within the hour. Contact your bank immediately: rapid recall requests occasionally succeed.', next: 'mailbox' },
        ],
      },
      mailbox: {
        id: 'mailbox',
        time: '10:45',
        situation: 'The CFO’s mailbox shows a sign-in from an unfamiliar IP three days ago and an inbox rule that hides emails containing "payment". Next step?',
        choices: [
          { text: 'Revoke all sessions and tokens, reset the password, confirm MFA, delete the rule, and review what the attacker read and sent', points: 25, outcome: 'Access is cut, and the audit log shows the attacker also emailed two other suppliers. You warn them.', next: 'scope' },
          { text: 'Just change the password', points: 0, outcome: 'Existing sessions and refresh tokens can survive a password change. The attacker is still in for another day.', next: 'scope' },
        ],
      },
      scope: {
        id: 'scope',
        time: '14:00',
        situation: 'How did they get in? The CFO had MFA.',
        choices: [
          { text: 'Check for adversary-in-the-middle phishing: a proxy login page that steals the session cookie after MFA succeeds', points: 25, outcome: 'Found it: a "shared document" link last week led to a proxy phishing page. Phishing-resistant MFA (passkeys or FIDO2 keys) would have stopped it.', next: 'improve' },
          { text: 'Assume the CFO shared their password', points: -5, outcome: 'Blaming the user skips the real lesson: some phishing kits defeat push and code-based MFA.', next: 'improve' },
        ],
      },
      improve: {
        id: 'improve',
        time: 'Next week',
        situation: 'Which control change helps most?',
        choices: [
          { text: 'Phishing-resistant MFA for executives and finance, plus a rule that bank-detail changes are verified by phone, with alerts on suspicious inbox rules', points: 25, outcome: 'A mix of technical and process controls aimed at exactly how this attack worked.', next: END },
          { text: 'A one-off phishing awareness email to all staff', points: 5, outcome: 'Awareness helps a little, but it would not have stopped a well-made proxy phishing page or a fraudulent payment request.', next: END },
        ],
      },
    },
    lessons: [
      'Verify payment changes out of band, using contact details you already had.',
      'Passing SPF, DKIM and DMARC only proves where an email came from, not that the sender is honest.',
      'Revoke sessions and tokens, not just passwords: stolen session cookies survive resets.',
      'Push and code MFA can be phished by proxy pages; passkeys and FIDO2 keys resist it.',
    ],
  },
];

export const scenarioById: Record<string, Scenario> = Object.fromEntries(SCENARIOS.map((s) => [s.id, s]));

export function clampScore(points: number): number {
  return Math.max(0, Math.min(100, points));
}

/** Highest total available along any path (used by tests and the results screen). */
export function maxPoints(s: Scenario): number {
  const memo = new Map<string, number>();
  const best = (id: string): number => {
    if (id === END) return 0;
    if (memo.has(id)) return memo.get(id)!;
    const step = s.steps[id];
    const v = Math.max(...step.choices.map((c) => c.points + best(c.next)));
    memo.set(id, v);
    return v;
  };
  return best(s.start);
}
