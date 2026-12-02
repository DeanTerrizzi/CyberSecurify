---
id: compliance-and-privacy
title: Compliance and Privacy Law
summary: GDPR, US state and sector laws, SEC disclosure, NIS2, DORA and the Cyber Resilience Act, the deadlines that start the moment an incident is found, and why compliance isn't security.
minutes: 19
xp: 100
tags: grc, compliance, privacy, gdpr, nis2, sec, regulation
---

Laws and regulations turn security from a good idea into an obligation, with deadlines and fines. Security people don't need to be lawyers, but they need to know which rules apply, what they demand, and when to call legal.

## Privacy: protecting people's data

- **GDPR** (EU and UK versions): applies to anyone processing personal data of people in the EU/UK. It requires a lawful basis for processing, data protection by design and default, security "appropriate to the risk", and **breach notification to the regulator within 72 hours** of becoming aware (where feasible), plus telling affected people without undue delay when the risk to them is high. Fines reach €20 million or 4% of worldwide annual turnover, whichever is higher.
- **United States**: no single federal privacy law. Instead, state laws (California's CCPA/CPRA and a growing list of others), sector laws (HIPAA for health data, GLBA for financial institutions) and breach-notification laws in all 50 states, each with its own rules on what counts as a breach and whom to notify.

## Cybersecurity regulation

- **SEC (US public companies)**: a material cybersecurity incident must be disclosed on **Form 8-K within four business days** of the company determining it's material, and annual reports must describe cyber risk management and governance.
- **NIS2 (EU)**: covers "essential" and "important" entities across many sectors, with an **early warning within 24 hours** of becoming aware of a significant incident, a **notification within 72 hours** and a final report within a month. Management bodies are personally accountable for oversight.
- **DORA (EU financial sector)**: applies from January 2025, covering ICT risk management, incident reporting, resilience testing and oversight of critical tech providers.
- **Cyber Resilience Act (EU)**: security requirements for products with digital elements. Manufacturers must report actively exploited vulnerabilities from **11 September 2026**, with the full obligations applying from December 2027.
- **PCI DSS v4.0.1**: the card industry's standard for anyone storing, processing or transmitting card data; its newer requirements became mandatory in March 2025.

:::callout warning Compliance is not security
Passing an audit means you met a checklist on the day. Many breached companies were fully compliant. Use compliance as a floor and a lever for budget, not as the goal.
:::

:::exercise
id: notify-deadlines
title: Notification clocks
--- prompt
Write `gdpr_deadline(aware_at)`, which returns the datetime 72 hours after `aware_at` (calendar hours, weekends included), and `sec_8k_deadline(determined)`, which returns the date **four business days** after the materiality determination date (skip Saturdays and Sundays; ignore public holidays for this exercise).
--- starter
from datetime import datetime, date, timedelta

def gdpr_deadline(aware_at: datetime) -> datetime:
    pass

def sec_8k_deadline(determined: date) -> date:
    pass
--- solution
from datetime import datetime, date, timedelta

def gdpr_deadline(aware_at: datetime) -> datetime:
    return aware_at + timedelta(hours=72)

def sec_8k_deadline(determined: date) -> date:
    d = determined
    added = 0
    while added < 4:
        d += timedelta(days=1)
        if d.weekday() < 5:
            added += 1
    return d
--- tests
assert gdpr_deadline(datetime(2026, 12, 4, 16, 30)) == datetime(2026, 12, 7, 16, 30), "Friday afternoon plus 72 hours is Monday afternoon: weekends count"
assert sec_8k_deadline(date(2026, 12, 3)) == date(2026, 12, 9), "Thursday plus four business days is the next Wednesday"
assert sec_8k_deadline(date(2026, 12, 4)) == date(2026, 12, 10), "Friday plus four business days is the next Thursday"
assert sec_8k_deadline(date(2026, 12, 7)) == date(2026, 12, 11), "Monday plus four business days is Friday"
--- hint
`timedelta(hours=72)` handles GDPR. For the SEC rule, step forward one day at a time and count only days whose `weekday()` is below 5.
:::

:::quiz
Q: Within how many hours must a GDPR personal data breach usually be reported to the regulator after the organisation becomes aware of it?
= 72
E: 72 hours, where feasible; delays must be explained.

Q: When does the SEC's four-business-day clock for Form 8-K start?
+ When the company determines the incident is material
- When the attacker first gets in
- When the incident is fully resolved
- When the media reports it
E: The clock runs from the materiality determination, which must be made without unreasonable delay.

Q: A company passed its PCI DSS assessment and was breached two months later. What does that show?
+ Compliance shows controls met a standard at a point in time; it doesn't guarantee security
- The assessor must have lied
- PCI DSS is irrelevant to security
- Breaches can't happen to compliant companies
E: Compliance is a floor, not a finish line.
:::
