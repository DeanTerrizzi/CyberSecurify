---
topic: incident-response
---

:::problem
id: ir-first-step
title: First move on ransomware
difficulty: 1
tags: ransomware, containment
--- prompt
Ransomware is actively encrypting a file server. What should happen first?
--- choices
+ Isolate the server from the network (keeping it powered on if possible)
- Power it off immediately
- Pay the ransom
- Start restoring backups onto it
--- solution
**Isolation** stops the spread while preserving memory evidence. Restoring onto a still-compromised network invites re-encryption.
:::

:::problem
id: ir-volatility
title: Order of volatility
difficulty: 1
tags: forensics, evidence
--- prompt
Which should you collect first from a live compromised host?
--- choices
+ Memory
- The hard disk image
- Backups from last month
- Printed documents
--- solution
Collect the most **volatile** evidence first: memory disappears at shutdown.
:::

:::problem
id: ir-utc
title: Time zones
difficulty: 2
tags: timelines
answer: 17
--- prompt
An EDR event at 22:41 local time (UTC−5) and a firewall event at 03:58 UTC the next day. How many minutes apart are they?
--- solution
22:41 at UTC−5 is 03:41 UTC, so they're **17** minutes apart.
:::

:::problem
id: ir-phase
title: Which phase?
difficulty: 1
tags: ir lifecycle
--- prompt
Removing attacker persistence and resetting the krbtgt password belong to which phase?
--- choices
+ Eradication
- Preparation
- Detection and analysis
- Lessons learned
--- solution
**Eradication** removes every foothold; containment only stops the spread.
:::

:::problem
id: ir-bec
title: Business email compromise
difficulty: 2
tags: bec, email
--- prompt
A finance user's mailbox has a new rule forwarding emails containing "invoice" to an external address. Which actions are needed? (Choose the most complete answer.)
--- choices
+ Remove the rule, revoke sessions and tokens, reset the password, check MFA methods and app consents, and review what was sent and forwarded
- Delete the rule only
- Reset the password only
- Block the external domain only
--- solution
Inbox rules are a classic **BEC persistence** trick. Attackers often hold session tokens or OAuth grants that survive a password reset, so revoke everything and scope what they saw.
:::

:::problem
id: ir-restore-point
title: Which backup?
difficulty: 2
tags: ransomware, recovery
--- prompt
The first compromise was on 28 November; encryption happened on 1 December. Which backup should you restore from, all else being equal?
--- choices
+ The latest verified, immutable backup taken before 28 November
- The backup from 30 November, because it's newest
- Any backup, they're all the same
- The backup from 1 December
--- solution
Backups from the **dwell time** may contain the attacker's persistence. Restore from before the first compromise and re-apply later clean data carefully.
:::

:::problem
id: ir-gdpr-hours
title: GDPR clock
difficulty: 1
tags: compliance, notification
answer: 72
--- prompt
Within how many hours of becoming aware of a personal data breach must a controller normally notify its supervisory authority under GDPR (where feasible)?
--- solution
**72** hours, counted in calendar hours (weekends included). If full details aren't known yet, notify on time and add information in phases. Affected people must also be told without undue delay when the risk to them is high.
:::

:::problem
id: ir-prefetch
title: Evidence of execution
difficulty: 2
tags: windows forensics
--- prompt
Which Windows artifact is strong evidence that a program actually **ran**?
--- choices
+ A Prefetch file for the program
- The program's file being present on disk
- An entry in the Recycle Bin
- A desktop shortcut
--- solution
**Prefetch** is created on execution. Presence on disk or a shortcut only shows the file existed.
:::

:::problem
id: ir-chain-of-custody
title: Chain of custody
difficulty: 1
tags: evidence
--- prompt
Why record a chain of custody for collected evidence?
--- choices
+ To prove who handled the evidence, when and how, so its integrity can be trusted later
- To encrypt the evidence
- Because forensics tools require it to run
- To speed up analysis
--- solution
Hashes prove the evidence didn't change; the **chain of custody** proves who held it at every point.
:::

:::problem
id: ir-pay-ransom
title: Paying the ransom
difficulty: 2
tags: ransomware, legal
--- prompt
Which consideration is specific to paying a ransom, beyond whether decryption works?
--- choices
+ Payments to sanctioned groups can be illegal (for example under US OFAC rules)
- Paying always guarantees the data is deleted
- Paying removes the attacker's access
- Insurance always covers it
--- solution
Paying can breach **sanctions law**, doesn't guarantee deletion of stolen data, and doesn't remove persistence. It's a legal and business decision taken with counsel.
:::

:::problem
id: ir-scope
title: Scoping a phishing incident
difficulty: 2
tags: phishing, scoping
--- prompt
A user clicked a credential-phishing link. What's the most important scoping question?
--- choices
+ Who else received the email, who clicked, and who entered credentials
- What colour the phishing page was
- Which browser the user had
- Whether the email had a logo
--- solution
Scope first: **recipients, clicks and credential entries** (from email, proxy and sign-in logs). Then purge, block, reset and revoke.
:::

:::problem
id: ir-tabletop-open
title: Run the first hour
difficulty: 3
tags: incident command, interview
--- prompt
At 02:00 the EDR reports mass file renames on three file servers. You're the incident commander. Outline the first hour.
--- solution
- **Mobilise**: open an incident channel (out of band if email may be compromised), call in IR, IT operations, and later legal and communications.
- **Contain**: isolate affected servers and any host showing the same behaviour; consider blocking SMB between segments; disable accounts seen in the activity.
- **Preserve**: capture memory from at least one affected host; keep logs; don't wipe anything.
- **Scope**: which accounts and hosts are involved; look for the initial access and for data exfiltration (large uploads).
- **Protect recovery**: confirm backups are isolated and intact; take them offline if needed.
- **Decide and document**: record decisions and times; start the notification clock assessment with legal; plan the next check-in.
:::
