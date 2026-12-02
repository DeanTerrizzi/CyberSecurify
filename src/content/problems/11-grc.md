---
topic: grc
---

:::problem
id: grc-ale
title: Annualised loss expectancy
difficulty: 1
tags: risk, quantitative
answer: 200000
--- prompt
A risk has a single loss expectancy of \$400,000 and is expected once every two years. What is its ALE in dollars?
--- solution
ALE = SLE × ARO = \$400,000 × 0.5 = **\$200,000** per year.
:::

:::problem
id: grc-sle
title: Single loss expectancy
difficulty: 1
tags: risk, quantitative
answer: 750000
--- prompt
An asset worth \$2,500,000 would lose 30% of its value in one incident. What is the SLE in dollars?
--- solution
SLE = asset value × exposure factor = \$2,500,000 × 0.3 = **\$750,000**.
:::

:::problem
id: grc-control-value
title: Is the control worth it?
difficulty: 2
tags: risk, roi
answer: 60000
--- prompt
A control costs \$90,000 a year and reduces ALE from \$200,000 to \$50,000. What is its net annual value in dollars?
--- solution
Reduction \$150,000 minus cost \$90,000 = **\$60,000** a year.
:::

:::problem
id: grc-treatment
title: Risk treatment
difficulty: 1
tags: risk
--- prompt
A company decides to stop storing customers' card numbers altogether, using a payment provider instead. Which treatment is this?
--- choices
+ Avoid
- Accept
- Transfer
- Mitigate
--- solution
Removing the activity that creates the risk is **avoidance** (it also shrinks PCI DSS scope dramatically).
:::

:::problem
id: grc-csf-govern
title: CSF 2.0 functions
difficulty: 1
tags: nist csf
--- prompt
In NIST CSF 2.0, which function covers cybersecurity supply chain risk management?
--- choices
+ Govern
- Identify
- Protect
- Respond
--- solution
CSF 2.0 moved supply-chain risk management into the new **Govern** function.
:::

:::problem
id: grc-soc2
title: SOC 2 types
difficulty: 2
tags: soc 2, assurance
--- prompt
What does a SOC 2 **Type II** report show that a Type I doesn't?
--- choices
+ That controls operated effectively over a period of time, not just that they were designed properly at one point
- That the company is ISO 27001 certified
- That the company has no vulnerabilities
- That penetration tests passed
--- solution
**Type II** tests operation over a period (often 6–12 months); Type I only assesses design at a point in time.
:::

:::problem
id: grc-iso-controls
title: ISO 27001 Annex A
difficulty: 2
tags: iso 27001
answer: 93
--- prompt
How many controls are listed in Annex A of ISO/IEC 27001:2022?
--- solution
**93**, grouped into organisational, people, physical and technological themes.
:::

:::problem
id: grc-sec-8k
title: SEC disclosure
difficulty: 2
tags: regulation, sec
answer: 4
--- prompt
Within how many business days of determining that a cybersecurity incident is material must a US public company file a Form 8-K?
--- solution
**4** business days from the materiality determination (not from the start of the incident).
:::

:::problem
id: grc-nis2
title: NIS2 early warning
difficulty: 2
tags: regulation, nis2
answer: 24
--- prompt
Under NIS2, within how many hours of becoming aware of a significant incident must an essential or important entity send an early warning?
--- solution
**24** hours for the early warning, 72 hours for the incident notification, and a final report within a month.
:::

:::problem
id: grc-policy-standard
title: Policy or standard?
difficulty: 1
tags: policy
--- prompt
"All laptops must use full-disk encryption with XTS-AES-256" is best described as:
--- choices
+ A standard
- A policy
- A guideline
- A procedure
--- solution
**Standards** set mandatory specifics; the policy states the intent ("protect data on portable devices"), and procedures give the steps.
:::

:::problem
id: grc-compliance-security
title: Compliant but breached
difficulty: 2
tags: compliance
--- prompt
A company passed its audit last month and was breached this month. What's the most accurate conclusion?
--- choices
+ Compliance shows controls met a standard at a point in time; it doesn't guarantee security
- The auditor must have been dishonest
- The standard is worthless
- Breaches can't happen to compliant companies
--- solution
**Compliance is a floor**, not proof of security. Use findings from the breach to strengthen real controls.
:::

:::problem
id: grc-vendor-open
title: Assess a vendor
difficulty: 3
tags: third-party risk, interview
--- prompt
Marketing wants a new SaaS tool that will hold customer email addresses and purchase history. Describe your third-party risk assessment.
--- solution
- **Tier** the vendor: personal data, moderate volume, no network access: medium-high.
- **Evidence**: SOC 2 Type II (check scope, period, exceptions and complementary user entity controls) or ISO 27001 certificate; security questionnaire for gaps; pen test summary.
- **Data protection**: encryption, data location and transfers (GDPR), retention and deletion, subprocessors.
- **Access**: SSO and MFA support, roles, audit logs available to you.
- **Contract**: breach notification timeline, right to audit, data processing agreement, deletion at exit.
- **Decision**: approve, approve with conditions (for example SSO required, data minimised) or reject; record residual risk with an owner and review date.
:::
