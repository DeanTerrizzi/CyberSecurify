---
topic: threat-modeling
---

:::problem
id: tm-stride-repudiation
title: Which STRIDE threat?
difficulty: 1
tags: stride
--- prompt
A user denies approving a payment, and there's no trustworthy log of who approved it. Which STRIDE category is this?
--- choices
+ Repudiation
- Spoofing
- Tampering
- Denial of service
--- solution
**Repudiation**: actions can't be proven. Fix with tamper-evident audit logs tied to strong authentication.
:::

:::problem
id: tm-stride-element
title: STRIDE per element
difficulty: 2
tags: stride
--- prompt
Under STRIDE per element, which threats apply to a **data flow**?
--- choices
+ Tampering, information disclosure and denial of service
- Spoofing and repudiation only
- All six
- Elevation of privilege only
--- solution
Data flows can be **modified, read or blocked** in transit. Processes get all six; external entities get spoofing and repudiation.
:::

:::problem
id: tm-trust-boundary
title: Trust boundaries
difficulty: 1
tags: dfd
--- prompt
Where should a threat modeller look hardest in a data flow diagram?
--- choices
+ Where data crosses a trust boundary
- Inside a single trusted process
- At the diagram's legend
- Only at the database
--- solution
**Trust boundaries** are where assumptions about the sender change, so validation and authentication matter most.
:::

:::problem
id: tm-four-questions
title: The four questions
difficulty: 1
tags: threat modeling
--- prompt
Which is **not** one of the four questions of the Four Question Framework?
--- choices
+ Which scanner should we buy?
- What are we working on?
- What can go wrong?
- What are we going to do about it?
--- solution
The fourth is "Did we do a good job?". Tool choice isn't part of the framework.
:::

:::problem
id: tm-fail-closed
title: Failing safely
difficulty: 2
tags: design principles
--- prompt
The authorisation service is down. What should the API gateway do with requests that need an authorisation decision?
--- choices
+ Deny them (fail closed) and alert
- Allow them so users aren't blocked
- Allow read requests only, without checks
- Cache and replay yesterday's decisions forever
--- solution
**Fail closed**. Failing open turns every outage, including attacker-induced ones, into an authorisation bypass (OWASP A10:2025).
:::

:::problem
id: tm-least-common
title: Shared service accounts
difficulty: 2
tags: design principles
--- prompt
Twenty applications share one database service account. Which principle is violated most directly?
--- choices
+ Least common mechanism (and least privilege)
- Open design
- Psychological acceptability
- Economy of mechanism
--- solution
Shared mechanisms let one compromise affect all; separate accounts with minimal rights **limit the blast radius**.
:::

:::problem
id: tm-upload-origin
title: User uploads
difficulty: 2
tags: design, web
--- prompt
Why serve user-uploaded files from a separate domain such as `usercontent.example`?
--- choices
+ So uploaded HTML or SVG can't run scripts in the main application's origin
- Because browsers can't download from the main domain
- To improve SEO
- To bypass CORS
--- solution
**Origin isolation**: a malicious upload rendered on the main domain could steal sessions (stored XSS).
:::

:::problem
id: tm-attack-tree
title: Attack trees
difficulty: 2
tags: attack trees
--- prompt
In an attack tree for "read the CEO's email", what do the child nodes of the root represent?
--- choices
+ Alternative (OR) or required (AND) ways to achieve the goal
- The CEO's contacts
- Network devices
- Compliance controls
--- solution
Attack trees decompose a **goal into ways to achieve it**, with AND/OR nodes, which helps prioritise defences on the cheapest paths.
:::

:::problem
id: tm-defense-depth
title: Defence in depth
difficulty: 1
tags: design principles
--- prompt
Which is the best example of defence in depth against ransomware?
--- choices
+ Phishing-resistant MFA, EDR, segmentation and immutable backups together
- A single next-generation firewall
- Strong passwords only
- Annual security awareness training only
--- solution
**Independent layers** mean one failure doesn't become a catastrophe.
:::

:::problem
id: tm-privacy-linddun
title: Privacy threats
difficulty: 3
tags: linddun, privacy
--- prompt
Which threat modelling framework focuses specifically on **privacy** threats such as linkability and identifiability?
--- choices
+ LINDDUN
- STRIDE
- PASTA
- CVSS
--- solution
**LINDDUN** covers Linking, Identifying, Non-repudiation, Detecting, Data disclosure, Unawareness and Non-compliance.
:::

:::problem
id: tm-blast-radius
title: Blast radius
difficulty: 2
tags: architecture
--- prompt
After compromising a single workstation, an attacker reached the domain controller via a helpdesk admin's cached credentials. Which design change removes that path most directly?
--- choices
+ Stop privileged admins signing in to ordinary workstations (tiered admin model with privileged access workstations)
- Install a second antivirus product
- Increase password length for all users
- Disable USB ports
--- solution
Credentials of higher tiers must **never be exposed on lower-tier machines**.
:::

:::problem
id: tm-model-open
title: Threat model a feature
difficulty: 3
tags: stride, interview
--- prompt
Threat-model a "password reset by email" feature: list the main threats and mitigations.
--- solution
- **Spoofing**: requesting resets for others; reset links sent to an attacker-controlled email after account changes. Mitigate with single-use, short-lived, random tokens bound to the account; notify the old address on email changes.
- **Tampering**: host-header injection making links point to an attacker's domain; build links from configuration, not request headers.
- **Information disclosure**: user enumeration through different responses; respond identically. Tokens leaking via Referer or logs: keep them out of third-party requests and logs.
- **Denial of service**: email flooding; rate-limit per account and IP.
- **Elevation of privilege**: resets for admin accounts without MFA; require MFA after reset and invalidate existing sessions.
- **Repudiation**: log requests and completions with IP and device.
:::
