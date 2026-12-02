---
id: law-and-ethics
title: The Law, Ethics and Permission
summary: Why authorisation is the line between security work and crime, what scope and rules of engagement are, and how responsible disclosure works.
minutes: 16
xp: 60
tags: ethics, law, authorization, disclosure
---

Here is the most important sentence in this app: **only ever test systems you own, or that you have explicit, written permission to test.** The same keystrokes can be a paid penetration test or a crime. The difference is authorisation.

This lesson is general education, not legal advice. Laws differ by country, and when in doubt, ask a lawyer before you act.

## The laws you will hear about

Most countries make unauthorised access to computers a crime:

- **United States: the Computer Fraud and Abuse Act (CFAA).** It criminalises accessing a computer "without authorization" or "exceeding authorized access". In *Van Buren v. United States* (2021), the Supreme Court read the second phrase narrowly: it covers entering parts of a system you aren't entitled to, not misusing data you were allowed to see. In 2022 the Department of Justice also said it would not charge good-faith security research. Neither protects you if you poke at systems without permission.
- **United Kingdom: the Computer Misuse Act 1990.** Unauthorised access, access with intent to commit further offences, and impairing a computer's operation are all offences.
- **European Union:** a 2013 directive requires member states to criminalise illegal access, system and data interference and interception.

Privacy laws (such as the EU's GDPR) add another layer: even with permission to test a system, you may not copy or keep the personal data inside it.

## Permission, in writing

Professional testers never start without:

1. **A signed authorisation** from someone who actually has the right to grant it (owning the laptop isn't enough if the company owns the network).
2. **A scope**: exactly which systems, addresses, applications and accounts are in bounds, and which are not.
3. **Rules of engagement**: when testing may happen, which techniques are allowed (is phishing staff allowed? denial of service? physical entry?), who to call if something breaks, and how to handle sensitive data you find.

Cloud providers and third parties matter too. A company can authorise testing of *its* application, but not of the cloud provider's underlying infrastructure; most providers publish what customers may test.

:::callout warning Things that are not permission
"It was publicly reachable." "I was only looking." "I meant to report it." "My friend said it was fine." None of these are authorisation. Many well-meaning people have been prosecuted or sued for exactly this.
:::

## Responsible (coordinated) disclosure

Sometimes you stumble on a vulnerability by accident, or find one during legitimate research. The professional path is **coordinated disclosure**:

1. Stop. Don't access more data than needed to confirm the issue, and don't keep any.
2. Find the right contact: a `security.txt` file on the website, a published vulnerability disclosure policy, or a bug bounty programme.
3. Report privately, with enough detail to reproduce it.
4. Give the vendor reasonable time to fix it (90 days is a common norm) before talking about it publicly.

**Bug bounty programmes** pay for valid reports and usually include *safe harbour* language, promising not to pursue researchers who follow the rules. Read the rules: they define the scope just like a pentest contract.

## Ethics beyond the law

Security people are trusted with keys to other people's lives. Professional bodies write that down. ISC2's code of ethics, for example, asks members to protect society and the infrastructure, act honourably and legally, serve their principals diligently, and advance the profession.

In practice that means: collect the minimum, tell the truth in your reports (including when you got something wrong), protect the data you see, and never use your skills against people. Every lab in this app attacks a system that lives inside the app, so you can practise freely. Outside it, use legal practice sites such as picoCTF, OverTheWire, Hack The Box, TryHackMe and PortSwigger's Web Security Academy.

:::quiz
Q: You notice that a shop's website exposes a database admin page with no password. What is the professional thing to do?
- Log in briefly to confirm it's real, then tell them
- Post about it publicly so they fix it fast
+ Don't access it, and report it privately through their disclosure contact
- Download a sample of the data as proof
E: Accessing it would be unauthorised access, and copying data makes it worse. Report what you observed, privately.

Q: Which belong in a penetration test's rules of engagement? (Select all that apply.)
+ Which techniques are allowed, such as phishing or denial of service
+ Testing windows and emergency contacts
+ How to handle sensitive data found during the test
- The tester's personal social media accounts
E: Rules of engagement define how the test may be done safely and who to call when something goes wrong.

Q: A company gives you permission to test its web app hosted with a cloud provider. Does that let you attack the provider's own infrastructure?
- Yes, because the app runs on it
+ No: only the provider can authorise testing of its infrastructure
- Yes, if you don't cause downtime
E: Authorisation must come from whoever owns the system. Cloud providers publish what customers may and may not test.
:::
