---
id: ir-lifecycle
title: The Incident Response Lifecycle
summary: Preparation, detection, containment, eradication, recovery and lessons learned, how NIST's 2025 guidance reframed them, and who does what when it all goes wrong.
minutes: 16
xp: 80
tags: incident response, nist, playbooks, crisis management
---

An **incident** is an event that actually threatens the confidentiality, integrity or availability of systems or data: a compromised account, ransomware, a leaked database. **Incident response (IR)** is the discipline of handling one so the damage is as small as possible and it doesn't happen again the same way.

## The classic lifecycle

Most teams still think in the phases from NIST's long-running guide (SP 800-61 Rev. 2) and the closely related SANS model:

1. **Preparation**: plans, playbooks, contacts, logging, tools, training and exercises, all *before* anything happens.
2. **Detection and analysis**: spot the incident, confirm it, work out scope and severity.
3. **Containment**: stop it spreading. Short-term (isolate hosts, disable accounts, block IPs) then longer-term (rebuild, segment).
4. **Eradication**: remove the attacker completely: malware, persistence, stolen credentials, the vulnerability they used.
5. **Recovery**: restore systems carefully, watching for the attacker returning.
6. **Lessons learned**: a blameless review of what happened and what to change.

In April 2025 NIST replaced that guide with **SP 800-61 Rev. 3**, which organises incident response around the six **NIST CSF 2.0** functions (Govern, Identify, Protect, Detect, Respond, Recover). The message: incident response isn't a separate activity that starts when an alarm goes off; it's part of how the whole organisation manages risk, and preparation and improvement never stop.

## Containment decisions are trade-offs

Pulling a server off the network stops the attack, and also stops the business process it runs, and tells the attacker you've noticed. Watching quietly gathers intelligence, while the attacker keeps going. There's no universal right answer: it depends on what's at stake, how fast it's moving, and what the attacker can still reach. Decide deliberately, and write down why.

:::callout warning Don't destroy your evidence
Powering a machine off loses memory (running processes, network connections, encryption keys, fileless malware). Unless something is actively destroying data, **isolate** the machine from the network instead, and capture memory first.
:::

## Who's involved

An incident is never only technical. Expect: the incident commander (runs the response and makes calls), technical responders, IT operations, legal counsel (often directing the investigation to protect privilege), communications/PR, HR (insider cases), executives, the data protection officer, and outside help: an IR retainer firm, cyber insurer, law enforcement and regulators. Many organisations must notify regulators within strict deadlines (the compliance lesson covers them), which is why the clock matters from the first hour.

**Playbooks** turn this into checklists for common incident types (phishing, ransomware, lost laptop, cloud key leak), and **tabletop exercises** rehearse them. Try one in the Tabletop drill in Interview Prep.

:::quiz
Q: A responder finds active ransomware encrypting a file server. Which first move fits best?
+ Isolate the server from the network (and capture memory if possible) rather than powering it off
- Power it off immediately
- Wait and watch to gather intelligence
- Pay the ransom
E: Isolation stops the spread while keeping volatile evidence. Watching isn't an option while data is actively being destroyed.

Q: In which phase do you remove attacker persistence and reset stolen credentials?
- Containment
+ Eradication
- Recovery
- Preparation
E: Containment stops the spread; eradication removes every foothold.

Q: What was the big idea of NIST SP 800-61 Rev. 3 (2025)?
+ Integrating incident response into overall cybersecurity risk management using the CSF 2.0 functions
- Replacing incident response with AI
- Requiring every incident to be reported to NIST
- Abolishing the lessons-learned phase
E: Rev. 3 is a CSF 2.0 community profile: IR is woven through Govern, Identify, Protect, Detect, Respond and Recover.
:::
