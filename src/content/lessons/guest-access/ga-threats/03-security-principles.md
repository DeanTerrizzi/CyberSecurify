---
id: security-principles
title: Security Principles That Last
summary: Least privilege, defense in depth, secure defaults, separation of duties and the other ideas that outlive every technology change.
minutes: 14
xp: 60
tags: principles, least privilege, defense in depth, zero trust
---

Technologies change every few years; good security principles barely change at all. Many come from a 1975 paper by Jerome Saltzer and Michael Schroeder that still reads as if it were written for cloud architects. Learn these and you can reason about systems you've never seen before.

## The principles

- **Least privilege**: give every user, process and service only the access it needs, for only as long as it needs it. The cheapest control there is: every permission you don't grant is an attack path that doesn't exist.
- **Defense in depth**: layer independent controls so one failure isn't a breach.
- **Secure by default**: the out-of-the-box configuration should be the safe one. Users rarely change defaults.
- **Fail securely**: when something breaks, deny access rather than allow it. (An authorization check that returns "allowed" on error is a real, common bug.)
- **Complete mediation**: check permissions on every access, not just the first.
- **Economy of mechanism**: keep security mechanisms small and simple, so they can be understood and tested.
- **Open design**: security shouldn't depend on keeping the design secret (Kerckhoffs again).
- **Separation of duties**: no single person can complete a sensitive task alone, such as creating and approving a payment.
- **Need to know**: access to information is limited to people who need it for their work, even if they have the clearance.
- **Psychological acceptability**: if security is painful, people work around it. Usable security is effective security.

## Assume breach

A modern addition: design as if attackers are already inside. That changes questions from "how do we keep everyone out?" to "how far could an intruder get, how fast would we notice, and how would we recover?" **Zero trust** applies the same thinking to networks: no request is trusted just because it comes from inside the corporate network; every request is authenticated, authorised and checked. You'll build on this in the Security Architecture module.

:::callout interview Interview insight
When you're asked how you'd secure a system you don't know well, walking through these principles out loud (who needs access, what's the default, what happens on failure, how would we detect misuse) shows structured thinking, which matters more than naming products.
:::

:::quiz
Q: An authorization service times out, and the application lets the request through anyway. Which principle is violated?
- Least privilege
+ Fail securely
- Open design
- Need to know
E: Errors should result in denial. "Fail open" turns every outage into a security hole.

Q: The same employee can create a new supplier and approve payments to it. Which principle is missing?
+ Separation of duties
- Defense in depth
- Economy of mechanism
- Secure by default
E: Splitting sensitive steps between people stops one person (or one compromised account) from completing the fraud.

Q: What does "assume breach" mean in practice?
+ Design and monitor as if an attacker is already inside, limiting and detecting their movement
- Assume every alert is a breach
- Stop investing in prevention
- Shut down the network after every incident
E: It shifts attention to containment, detection and recovery, alongside prevention.
:::
