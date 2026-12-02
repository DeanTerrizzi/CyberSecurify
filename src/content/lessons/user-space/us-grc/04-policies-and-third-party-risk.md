---
id: policies-and-third-party-risk
title: Policies and Third-Party Risk
summary: How policies, standards and procedures fit together, security awareness that works, and managing the risk that comes with every vendor and supplier.
minutes: 16
xp: 80
tags: grc, policy, third-party risk, supply chain, awareness
---

Most of an organisation's security depends on people following agreed rules, and on companies it doesn't control. Policy and third-party risk management are how GRC teams handle both.

## The document hierarchy

| Document | Says | Example |
|---|---|---|
| **Policy** | What and why; approved by leadership; rarely changes | "All remote access requires multi-factor authentication." |
| **Standard** | Mandatory specifics | "Use phishing-resistant MFA (FIDO2) for administrators; TLS 1.2 or later." |
| **Procedure** | Step-by-step how | "How to enrol a security key." |
| **Guideline** | Recommended, not mandatory | "Prefer a password manager for personal accounts." |

Core policies include information security, acceptable use, access control, data classification and handling, incident response, and, increasingly, an **AI use policy**: which AI tools staff may use, and what data must never be pasted into them.

## Awareness that works

Training helps when it's short, relevant and frequent, and when reporting is easy and rewarded. Phishing simulations should measure the **report rate** (how many people flagged it), not just the click rate, and never shame people: a culture where staff report their own mistakes quickly is worth more than a low click rate.

## Third-party risk management (TPRM)

Every vendor with access to your data or network extends your attack surface. Major incidents keep proving it:

- In 2023, the Cl0p extortion group exploited a zero-day in the **MOVEit Transfer** file-transfer product and stole data from thousands of organisations, many of which had never heard of MOVEit because their *suppliers* used it.
- In July 2024 a faulty **CrowdStrike** content update crashed roughly 8.5 million Windows machines worldwide. Not an attack, but a lesson in **concentration risk**: many organisations depended on the same single vendor.

A TPRM program:

1. **Inventories** vendors, including the "free tools" teams signed up for.
2. **Tiers** them by data sensitivity, network access and business criticality, so the effort goes where the risk is.
3. **Assesses** them proportionally: questionnaires (such as SIG or CAIQ), SOC 2 Type II reports and ISO 27001 certificates, penetration test summaries.
4. **Contracts** for security: requirements, breach notification within a set time, the right to audit, approval of subcontractors (fourth parties), and data return and deletion at exit.
5. **Monitors** continuously, and **offboards** properly: revoke access, retrieve or delete data.

:::callout tip Read the SOC 2 report properly
Check its scope (does it cover the service you use?), the period, any **exceptions** the auditor found, and the "complementary user entity controls": the things *you* must do for the vendor's controls to work.
:::

:::quiz
Q: "Administrators must use FIDO2 security keys" is most likely which kind of document?
+ A standard
- A policy
- A guideline
- A procedure
E: Standards set mandatory specifics that implement a policy.

Q: Why did the MOVEit breaches affect organisations that never bought MOVEit?
+ Their vendors and service providers used it and held their data
- MOVEit was installed on every Windows machine
- It was spread by email
- They downloaded it without knowing
E: Your data's security depends on your suppliers' suppliers too.

Q: A phishing simulation shows 9% of staff clicked and 41% reported it. What does the 41% tell you?
+ How well the organisation detects phishing through its people, often the more useful metric
- Nothing: only clicks matter
- That the email was too obvious
- That 41% of staff need disciplining
E: Fast reports let the SOC purge a real campaign before most people see it.
:::
