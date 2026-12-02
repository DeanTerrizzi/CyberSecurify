---
id: how-attacks-happen
title: How Attacks Happen
summary: The stages of an intrusion, from reconnaissance to impact, through the kill chain, MITRE ATT&CK and a real breach.
minutes: 15
xp: 60
tags: kill chain, mitre att&ck, case study, breaches
---

Breaches feel sudden from the outside: one morning the systems are encrypted or the data is on a leak site. From the inside, they are usually a *sequence*: many steps over days or weeks, each one a chance for defenders to notice.

## The kill chain

In 2011 Lockheed Martin described attacks as a **cyber kill chain** with seven stages:

1. **Reconnaissance**: research the target (staff names, exposed systems, software versions).
2. **Weaponisation**: build the attack, such as a malicious document.
3. **Delivery**: get it to the target, for example by email.
4. **Exploitation**: trigger a vulnerability or trick a user into running code.
5. **Installation**: put malware in place that survives a reboot.
6. **Command and control (C2)**: the malware calls home for instructions.
7. **Actions on objectives**: steal data, encrypt files, move money.

The idea behind the name: break *any* link and the attack fails. A defender doesn't need to stop everything at the front door.

## MITRE ATT&CK

The kill chain is a simple story. **MITRE ATT&CK** is the detailed encyclopaedia defenders use today. It catalogues real adversary behaviour as:

- **Tactics**: the attacker's goal at a given moment (the *why*): Initial Access, Execution, Persistence, Privilege Escalation, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration, Impact and more. Version 19 (April 2026) split the old Defense Evasion tactic into **Stealth** and **Defense Impairment**, so the Enterprise matrix now has 15 tactics.
- **Techniques and sub-techniques**: *how* they do it, each with an ID. T1566 is Phishing; T1566.001 is phishing with an attachment.

Security teams use ATT&CK to describe incidents in a shared language, to measure which techniques their detections cover, and to plan red-team tests. You'll map a full intrusion to it in the Security Operations module.

:::callout key Defenders think in lists, attackers think in graphs
An attacker doesn't care which team owns which system; they hop from whatever they have to whatever they can reach. Thinking in paths, not checklists, is one of the most useful habits you can build.
:::

## A real breach, step by step

In 2017, attackers broke into the credit bureau Equifax. Public reports from the US Government Accountability Office and Congress describe the sequence:

- **Initial access:** in March 2017 a critical flaw in the Apache Struts web framework (CVE-2017-5638) was announced, with a patch. One of Equifax's online dispute portals was never patched, and attackers exploited it in May.
- **Discovery and lateral movement:** inside, they found credentials stored in plain text and used them to query databases far beyond the portal.
- **Exfiltration:** over about two and a half months they pulled out personal data on roughly 147 million people.
- **Detection, finally:** a device meant to inspect encrypted outbound traffic had an expired certificate, so it wasn't inspecting anything. When the certificate was renewed at the end of July, the suspicious traffic was spotted almost immediately.

Almost every link in that chain could have been broken: patch management, network segmentation, credential storage, monitoring. That is defense in depth in reverse.

:::callout history Common entry points
Across industry breach reports, the most common ways in are stolen or guessed credentials, phishing, and exploiting vulnerable internet-facing systems, especially VPNs, firewalls and file-transfer software. Exotic zero-days are the exception, not the rule.
:::

:::widget attack-mapper
:::

:::quiz
Q: In ATT&CK, what is the difference between a tactic and a technique?
+ A tactic is the attacker's goal; a technique is how they achieve it
- A tactic is a type of malware; a technique is a vulnerability
- They are two names for the same thing
- A tactic is for Windows; a technique is for Linux
E: Tactics are the "why" (such as Credential Access); techniques are the "how" (such as dumping LSASS memory).

Q: In the Equifax breach, which failure let the initial exploit succeed?
- A zero-day vulnerability no one knew about
+ A known vulnerability with an available patch was never applied
- A stolen administrator password
- A malicious insider
E: The Apache Struts flaw had been public and patched for about two months. Patch management failed.

Q: What is the main lesson of the kill chain model for defenders?
- Only the first stage matters
+ Breaking any stage can stop the attack, so defend in layers
- Attacks always take exactly seven steps
- Detection is less important than prevention
E: Every stage is an opportunity. Layered defences give you many chances to stop or notice an attacker.
:::
