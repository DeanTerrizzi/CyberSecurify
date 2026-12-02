---
id: mitre-attack
title: Speaking MITRE ATT&CK
summary: Tactics, techniques and procedures, the 2026 changes to the matrix, and how SOCs use ATT&CK for detection coverage and reporting.
minutes: 16
xp: 80
tags: mitre att&ck, ttps, detection coverage, threat intelligence
---

**MITRE ATT&CK** is a free, constantly updated knowledge base of how real adversaries behave, built from public incident reports. It has become the common language of detection engineering, threat intelligence and red teaming.

## TTPs

- **Tactics**: the adversary's goal at a moment (the *why*). Enterprise ATT&CK has 15: Reconnaissance, Resource Development, Initial Access, Execution, Persistence, Privilege Escalation, **Stealth**, **Defense Impairment**, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration and Impact.
- **Techniques and sub-techniques**: *how* (T1003.001 is credential dumping from LSASS memory).
- **Procedures**: how a specific group actually did it, with tools and details.

Version 19 (April 2026) split the long-standing Defense Evasion tactic in two: **Stealth** (TA0005, hiding activity, such as masquerading) and **Defense Impairment** (TA0112, breaking defenders' tools, such as disabling EDR or clearing logs). The old Impair Defenses technique (T1562) was replaced by **T1685 Disable or Modify Tools**. Older reports and tools still use the previous names, so you'll meet both for a while. The current release in December 2026 is v20.1.

:::widget attack-mapper
:::

## How SOCs use it

- **Describing incidents** in shared terms ("initial access via spearphishing attachment, persistence via a Run key").
- **Coverage mapping**: lay your detections over the matrix to see which techniques you'd catch, which you'd only log, and which you'd miss entirely. Prioritise gaps by what threat groups targeting your industry actually use.
- **Threat-informed defence**: pick the techniques of the groups most likely to target you and test whether your controls stop or detect them (often with purple-team exercises).
- **Writing detections** that target techniques rather than single indicators. Changing an IP address is trivial for an attacker; changing how they dump credentials is not.

:::callout tip The pyramid of pain
Hashes and IP addresses are easy for attackers to change; their tools and especially their TTPs are hard. Detections aimed at behaviour cause attackers the most pain, which is why ATT&CK-based detection is worth the extra effort.
:::

:::quiz
Q: Which ATT&CK tactic covers an attacker stopping the EDR agent, according to the 2026 matrix?
+ Defense Impairment
- Stealth
- Impact
- Execution
E: Version 19 created Defense Impairment for breaking defenders' tools and visibility.

Q: What is the difference between a technique and a procedure?
+ A technique is a general method; a procedure is a specific group's real-world implementation of it
- They're the same
- Procedures are only for Windows
- Techniques are for defenders, procedures for attackers
E: Procedures are the concrete "how it was done" details.

Q: Why are behaviour-based detections more valuable than indicator-based ones?
+ Attackers can change IPs and hashes easily, but changing their techniques costs them far more
- Indicators are illegal to use
- Behaviour detections never produce false positives
- Indicators only work on Linux
E: That's the pyramid of pain: aim detections at what's hardest for attackers to change.
:::
