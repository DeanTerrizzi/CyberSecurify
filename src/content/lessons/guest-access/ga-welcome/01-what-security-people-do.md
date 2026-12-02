---
id: what-security-people-do
title: What Security People Actually Do
summary: The jobs behind the word "cybersecurity", what a working day looks like in each, and how this app will take you from guest to root.
minutes: 12
xp: 50
tags: careers, overview, roles
---

"Cybersecurity" sounds like one job. It is really a family of a dozen or more, with very different days. Some people spend the morning reading logs; others write code all day; others interview managers about how a payment process works. What they share is a goal: **keep the right people able to do the right things with systems and data, and keep everyone else out.**

## Defenders, attackers and the people in between

The field is often described by colour:

- **Blue team**: defenders. They build and run controls, watch for attacks and respond when something gets through.
- **Red team**: authorised attackers. They test defences the way a real adversary would, with permission and strict rules.
- **Purple team**: the two working together, so every attack the red team tries becomes a detection the blue team keeps.

Most jobs are blue. Every company needs defending; far fewer can afford dedicated attackers.

## The roles this app prepares you for

| Role | A typical day |
|---|---|
| **SOC analyst and incident responder** | Triage alerts from a SIEM, investigate the suspicious ones, and lead the response when an attack is real. More and more of the first-pass triage is drafted by AI tools that the analyst checks. |
| **Security engineer** | Build and automate the controls: identity, cloud guardrails, logging pipelines, detections. Mostly code and infrastructure. |
| **Application security (AppSec) engineer** | Review code and designs, find vulnerabilities before release, and help developers fix them. |
| **AI security engineer** | Secure the AI systems a company builds or buys: models, agents and the apps around them. The fastest-growing specialty in 2026 job postings. |
| **Penetration tester and red teamer** | Break into systems you have written permission to test, then explain clearly how to fix what you found. |
| **GRC and risk analyst** | Governance, risk and compliance: turn security into policies, risk decisions and evidence that auditors and regulators accept. |
| **Security researcher** | Find what nobody has found yet: vulnerabilities, malware behaviour, new attack techniques. |

You will pick a dream role during setup, and the app will highlight the modules that matter most for it. You can change it any time in your profile.

:::callout key The one-sentence version
Security work is about trust: deciding who and what to trust, making that trust hard to abuse, and noticing quickly when it is abused anyway.
:::

## What all of them need

Whatever the role, the same foundations keep coming up:

1. **How computers and networks really work.** You can't spot what's abnormal if you don't know what normal looks like. This is the whole of the Guest Access track.
2. **Linux, Windows and the command line.** Attackers live there, and so do the logs.
3. **Scripting**, usually Python. Almost every security job now asks for it, because the volume of data is far too big to handle by hand.
4. **Clear writing.** A pentest is only as good as its report; an incident is only handled if people understand the update.
5. **Judgement and ethics.** You will hold keys to other people's data. Lesson 3 is about the law and the line you never cross.

## How this app is built

Your journey follows a privilege escalation, the way an attacker climbs from a guest account to full control:

- **Guest Access** (beginner): computers, networks, Linux, Windows, Python, cryptography and the threat landscape.
- **User Space** (intermediate): the practitioner skills, from identity and web security to the SOC, incident response, ethical hacking and GRC.
- **Sudo** (engineering): secure code, detection engineering, cloud, automation, architecture, applied cryptography and AI security.
- **Ring 0** (advanced): exploitation, reverse engineering, malware, cryptanalysis, Active Directory and vulnerability research.
- **Root Access** (career): where the jobs are going, certifications, your portfolio and interviews.

Every lesson asks you to *do* something: a quiz, a lab, code to write or a flag to capture. Every lab that involves attacking something targets a system that lives entirely inside this app.

:::quiz
Q: Which team is responsible for building controls, watching for attacks and responding to incidents?
+ Blue team
- Red team
- Purple team
- Green team
E: The blue team defends. The red team attacks with permission; purple teaming is the two collaborating.

Q: A colleague's job is mostly writing code that enforces cloud guardrails and ships logs to the detection pipeline. Which role fits best?
- GRC analyst
+ Security engineer
- Penetration tester
- SOC analyst
E: Security engineers build and automate controls. It is one of the most code-heavy roles in the field.

Q: Which skills show up across almost every security role? (Select all that apply.)
+ Knowing how networks and operating systems work
+ Scripting, usually in Python
+ Writing clearly for other people
- Knowing every exploit by heart
E: Foundations, scripting and communication travel everywhere. Nobody memorises every exploit; good people know how to find, test and explain them.
:::
