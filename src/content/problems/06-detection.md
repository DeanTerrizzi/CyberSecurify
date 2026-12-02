---
topic: detection
---

:::problem
id: det-precision
title: Precision from counts
difficulty: 1
tags: metrics
answer: 0.2
tolerance: 0.001
--- prompt
A detection fired 50 times last month; 10 alerts were real attacks. What is its precision?
--- solution
Precision = TP / (TP + FP) = 10 / 50 = **0.2**.
:::

:::problem
id: det-recall
title: Recall from counts
difficulty: 1
tags: metrics
answer: 0.75
tolerance: 0.001
--- prompt
A red team ran 8 credential-dumping attempts. Your detection caught 6. What is its recall?
--- solution
Recall = 6 / 8 = **0.75**.
:::

:::problem
id: det-base-rate
title: Base rates
difficulty: 3
tags: statistics, base rate
answer: 999
tolerance: 1
--- prompt
A detector has a false-positive rate of 0.1% and catches 99% of attacks. You process 1,000,000 events a day, of which 10 are attacks. Roughly how many **false** alerts per day? (Whole number.)
--- solution
False positives = $0.001 \times 999{,}990 \approx 999.99$: about **1,000** a day, against roughly 10 true alerts. Precision is under 1%.
:::

:::problem
id: det-attack-tactic
title: Map it to ATT&CK
difficulty: 1
tags: att&ck
--- prompt
An attacker creates a scheduled task that runs their implant at every boot. Which ATT&CK tactic is this?
--- choices
+ Persistence
- Exfiltration
- Reconnaissance
- Impact
--- solution
Surviving reboots is **Persistence** (Scheduled Task/Job, T1053).
:::

:::problem
id: det-stealth-vs-impairment
title: Stealth or Defense Impairment?
difficulty: 2
tags: att&ck
--- prompt
In ATT&CK v19 and later, which tactic covers an attacker renaming their tool to `svchost.exe` to blend in?
--- choices
+ Stealth
- Defense Impairment
- Execution
- Discovery
--- solution
Masquerading hides the activity: **Stealth** (TA0005). Defense Impairment (TA0112) is for breaking defenders' tools, such as disabling EDR or clearing logs.
:::

:::problem
id: det-office-child
title: Suspicious parent-child
difficulty: 1
tags: edr, process trees
--- prompt
Which process tree is most suspicious on a typical office laptop?
--- choices
+ winword.exe → powershell.exe -enc …
- explorer.exe → chrome.exe
- services.exe → svchost.exe
- explorer.exe → winword.exe
--- solution
Office applications spawning PowerShell with an **encoded command** is a classic malicious macro pattern.
:::

:::problem
id: det-sigma-logic
title: Sigma logic
difficulty: 2
tags: sigma
--- prompt
A Sigma selection has `Image|endswith: '\rundll32.exe'` and `CommandLine|contains: ['javascript:', 'http']`. Which event matches?
--- choices
+ Image C:\Windows\System32\rundll32.exe with command line rundll32 javascript:"\..\mshtml…"
- Image C:\Windows\System32\cmd.exe with command line http://example
- Image rundll32.exe with command line rundll32 shell32.dll,Control_RunDLL
- Any event from rundll32 regardless of command line
--- solution
Fields are **ANDed**; list values are **ORed**. The image must end with `\rundll32.exe` **and** the command line must contain one of the strings.
:::

:::problem
id: det-impossible-travel
title: Impossible travel
difficulty: 2
tags: identity, detection
--- prompt
A user signs in from London at 09:00 and from Singapore at 09:40. Which is the best **first** step?
--- choices
+ Check whether either sign-in used a VPN or proxy, then look at MFA events, sessions and recent account changes
- Disable the account permanently
- Ignore it, travel alerts are always false positives
- Reset every password in the company
--- solution
Corporate VPNs and cloud proxies cause many **false positives**. Verify before acting, but if the evidence points to compromise, revoke sessions and reset credentials quickly.
:::

:::problem
id: det-alert-budget
title: Alert budget
difficulty: 2
tags: soc operations
answer: 25
--- prompt
A SOC receives 1,200 alerts a day and each takes about 10 minutes to triage. How many analyst shifts of 8 hours are needed per day just for triage?
--- solution
$1{,}200 \times 10 = 12{,}000$ minutes $= 200$ hours, divided by 8: **25** shifts. Tuning, which removes noisy alerts, is usually cheaper than hiring.
:::

:::problem
id: det-kerberoast
title: Detecting Kerberoasting
difficulty: 3
tags: active directory, kerberos
--- prompt
Which signal best detects Kerberoasting?
--- choices
+ One account requesting RC4-encrypted service tickets (event 4769, type 0x17) for many different SPNs in a short time
- Many failed logons (4625) for one account
- A new service being installed (7045)
- DNS queries for the domain controller
--- solution
Kerberoasting requests service tickets to crack offline, preferring **RC4**. Bursts of 4769 events across many SPNs from one account, or any request for a **honeypot SPN**, are strong signals.
:::

:::problem
id: det-behavior-vs-ioc
title: Durable detections
difficulty: 2
tags: detection engineering
--- prompt
Which detection will most likely still work against next year's version of the same ransomware?
--- choices
+ Alerting when shadow copies are deleted with vssadmin or wmic
- Blocking this year's sample's SHA-256 hash
- Blocking the C2 IP address from the last report
- Searching for the ransom note's exact file name
--- solution
Behaviours that the attack **needs** (destroying recovery options) are much harder to change than hashes, IPs or file names.
:::

:::problem
id: det-build-open
title: Build a detection
difficulty: 3
tags: detection engineering, interview
--- prompt
Walk through how you'd build and validate a detection for "new local administrator added on a workstation".
--- solution
- **Data**: Windows event 4732 (member added to a security-enabled local group) for the Administrators group, from all workstations; confirm it's collected.
- **Logic**: alert when the group is Administrators and the actor isn't an approved provisioning account or tool.
- **Context**: add the user, host, actor, and recent logons on the host.
- **Test**: reproduce it in a lab (or with an Atomic Red Team test) for a true positive; run the query over 30 days of history to measure noise.
- **Tune**: exclude sanctioned tools by account and host, not by broad wildcards.
- **Deploy** with severity, ATT&CK mapping (Persistence, T1098) and a runbook; review precision monthly.
:::
