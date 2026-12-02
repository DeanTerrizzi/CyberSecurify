---
id: security-design-interviews
title: Security Design Interviews
summary: How to approach "design or secure this system" questions step by step, with a worked example (a secure file-sharing service) and the trade-offs interviewers want to hear.
minutes: 18
xp: 90
tags: careers, interviews, architecture, threat modeling, design
---

Engineering, AppSec, cloud and architecture roles usually include a **design interview**: "Design a secure file-sharing service", "How would you secure our CI/CD pipeline?", "Design authentication for a new mobile app", "Architect logging for 10,000 servers". There's no single right answer. Interviewers assess how you structure an open problem, what you prioritise, and how you handle trade-offs.

## A repeatable approach

1. **Clarify** (2–5 minutes): who uses it, what data, what scale, what regulations, what already exists? State your assumptions out loud.
2. **Sketch** the components and data flows, and mark **trust boundaries**.
3. **Identify assets and threats**: what would an attacker want, and how would they get it? Use STRIDE or attacker stories.
4. **Prioritise**: the few highest risks first; don't list fifty controls.
5. **Design controls** in layers: prevent, detect, respond and recover.
6. **Discuss trade-offs**: usability, cost, performance, operational burden, what you'd defer.
7. **Close the loop**: how you'd test it, monitor it and know it's working.

## Worked example: a secure file-sharing service

**Clarify**: employees share documents internally and with external partners; some files are confidential; tens of thousands of users; must meet GDPR.

**Key threats**: account takeover; unauthorised access to other users' files (IDOR); over-sharing through public links; malware uploads; data leaks by insiders; compromise of the storage back end; denial of service.

**Controls**:

- **Identity**: SSO with phishing-resistant MFA for employees; external partners invited per share with their own MFA; short sessions.
- **Authorisation**: per-file access lists checked server-side on every request; share links that expire, can be restricted to named people and can be revoked; never guessable object IDs alone.
- **Data protection**: TLS everywhere; encryption at rest with envelope encryption and per-tenant keys in a KMS; optional customer-managed keys.
- **Uploads**: size limits, file-type checks, malware scanning in a sandboxed service; serve downloads from a separate domain with `Content-Disposition: attachment` so uploaded HTML can't run in your origin.
- **Detection**: audit logs of every access and share change to the SIEM; alerts on mass downloads, unusual external sharing and access from new countries.
- **Abuse and availability**: rate limits, quotas, CDN and autoscaling.
- **Operations**: least-privilege admin access with just-in-time elevation; backups with versioning to recover from ransomware or deletion.

**Trade-offs to mention**: link sharing convenience versus control; client-side end-to-end encryption (stronger confidentiality, but no server-side malware scanning or search); cost of retention and logging.

## Common mistakes

- Jumping to tools ("we'd buy a WAF") before understanding the system.
- Listing every control you know without priorities.
- Ignoring detection, response and recovery: assume something will fail.
- Forgetting usability, so the design gets routed around.

:::quiz
Q: What should you do first in a security design interview?
+ Clarify requirements, users, data and constraints, and state your assumptions
- Name the products you'd buy
- Start drawing the database schema
- List all OWASP Top 10 items
E: Good designs start from the problem, not the tools.

Q: Why serve user-uploaded files from a separate domain?
+ So an uploaded HTML or script file can't execute within the main application's origin
- It's faster
- Search engines prefer it
- It reduces storage costs
E: Origin isolation limits the damage of malicious uploads.

Q: An interviewer pushes back on client-side end-to-end encryption for the file service. What's the best response?
+ Discuss the trade-off: stronger confidentiality, but no server-side scanning, search or easy recovery, and decide based on requirements
- Insist end-to-end encryption is always better
- Drop encryption entirely
- Change the subject
E: Design interviews reward reasoning about trade-offs.
:::
