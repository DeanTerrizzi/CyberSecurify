---
id: cia-triad-and-risk
title: The CIA Triad, Threats and Risk
summary: Confidentiality, integrity and availability, the vocabulary of threats and vulnerabilities, and how security turns into risk decisions.
minutes: 15
xp: 60
tags: fundamentals, risk, cia triad, security+
---

Security people argue about many things, but they share a small vocabulary. Learn it now and every later lesson will be easier, and you will sound like you belong in an interview.

## Confidentiality, integrity, availability

The **CIA triad** names the three properties we protect:

- **Confidentiality**: only authorised people can read the data. Breaking it: a leaked customer database, an eavesdropper on café Wi-Fi.
- **Integrity**: data and systems are not changed without authorisation, and changes can be detected. Breaking it: an attacker editing bank account numbers on invoices.
- **Availability**: systems and data are there when legitimate users need them. Breaking it: ransomware encrypting the file servers, a flood of traffic knocking a website offline.

Two more properties often join them. **Authenticity** means you can trust who or what something came from. **Non-repudiation** means someone can't credibly deny an action they took, which digital signatures and good audit logs provide.

:::callout example One attack, three properties
Ransomware crews now usually *steal* data before encrypting it. The theft breaks confidentiality, the encryption breaks availability, and if they tamper with backups on the way, integrity too.
:::

## Identity: AAA

Most controls rest on three questions, often called **AAA**:

1. **Authentication**: who are you? (a password, a passkey, a certificate)
2. **Authorization**: what are you allowed to do? (read this file, approve that payment)
3. **Accounting**: what did you do? (logs that record actions so they can be reviewed)

Mixing up the first two causes some of the most common vulnerabilities on the web. Being logged in (authenticated) is not the same as being allowed to see *this* record (authorized). You will exploit exactly that gap in the web security module.

## Assets, threats, vulnerabilities and risk

- An **asset** is anything of value: data, systems, money, reputation, people's safety.
- A **threat** is something that could harm an asset: a criminal group, a careless insider, a flood.
- A **vulnerability** is a weakness a threat could exploit: an unpatched server, a weak password, a missing approval step.
- An **exploit** is the method or code that takes advantage of a vulnerability.
- **Risk** combines how likely harm is with how bad it would be.

A common shorthand is

$$\text{risk} \approx \text{likelihood} \times \text{impact}$$

It is not precise physics; it is a way to compare and prioritise. A critical vulnerability on a server nobody can reach may be a lower risk than a medium one on the company's login page.

## Controls

A **control** is anything that reduces risk. Controls are usually described two ways:

| By what they do | Examples |
|---|---|
| **Preventive**: stop it happening | MFA, firewalls, input validation |
| **Detective**: notice it happening | Log monitoring, intrusion detection, audits |
| **Corrective**: fix it afterwards | Restoring from backup, patching, revoking accounts |
| **Deterrent** and **compensating** | Warning banners; an extra check when the ideal control isn't possible |

| By how they work | Examples |
|---|---|
| **Technical** | Encryption, EDR, access control lists |
| **Administrative** (managerial) | Policies, training, background checks |
| **Physical** | Locks, badges, cameras |

**Defense in depth** means layering several kinds, so one failure doesn't mean a breach. A phishing email might get past the mail filter (preventive), but MFA stops the stolen password being used (preventive) and an alert on the strange login catches the attempt (detective).

:::callout interview Interview insight
"What's the difference between a threat, a vulnerability and a risk?" is a very common early question. Give one example that uses all three: *a ransomware group (threat) exploits an unpatched VPN appliance (vulnerability); the risk is the chance that happens times the cost of the outage.*
:::

:::quiz
Q: Attackers alter the bank details on unpaid invoices stored in a finance system. Which property is primarily broken?
- Confidentiality
+ Integrity
- Availability
- Non-repudiation
E: Data was changed without authorisation: an integrity failure (with big financial consequences).

Q: A user is logged in, but by changing a number in the URL they can read other customers' orders. Which of the AAA functions failed?
- Authentication
+ Authorization
- Accounting
E: The system knew who they were (authentication worked). It failed to check whether they were allowed to see that record.

Q: A server room badge reader is which kind of control? (Select all that apply.)
+ Physical
+ Preventive
- Corrective
- Administrative
E: It's a physical control that prevents unauthorised entry (and its logs can also make it detective).

Q: On a 1–5 scale, a risk has likelihood 4 and impact 3. Another has likelihood 2 and impact 5. Using likelihood × impact, what is the score of the higher one?
= 12
E: 4 × 3 = 12 versus 2 × 5 = 10. The scores are for comparison only; context (such as a catastrophic but rare impact) still matters.
:::
