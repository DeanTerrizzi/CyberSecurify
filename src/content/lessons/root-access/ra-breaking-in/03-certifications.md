---
id: certifications
title: Certifications Worth Knowing
summary: Which certifications matter for which paths, the new Security+ SY0-801, practical versus multiple-choice exams, the AI security credentials, and building a study plan by exam weight.
minutes: 16
xp: 80
tags: careers, certifications, security+, cissp, oscp, study planning
---

Certifications help you get past résumé filters, satisfy contract and government requirements, and structure your study. They don't replace skill, and employers know the difference. Choose them for the role you want.

## The landscape

| Stage | Certifications | Notes |
|---|---|---|
| Foundation | **CompTIA Security+**, ISC2 **Certified in Cybersecurity (CC)**, CompTIA Network+ | Security+ is the most requested entry-level certification and a common baseline for US government roles |
| Defence and SOC | CompTIA **CySA+**, GIAC GCIH and GCIA, Blue Team Level 1 | GIAC exams are respected but usually tied to expensive SANS training |
| Offence | **OSCP** (now OSCP+), PNPT, HTB CPTS, CompTIA PenTest+ | Practical, hands-on exams carry the most weight with technical hiring managers |
| Cloud | AWS Security Specialty, Microsoft SC-200 and AZ-500, Google Professional Cloud Security Engineer | Pair with real cloud work |
| AI security | **CompTIA SecAI+** (launched February 2026) | New; check how employers in your target area treat it |
| Advanced and management | **CISSP**, CISM, CompTIA **SecurityX** (formerly CASP+) | CISSP requires five years of relevant paid experience (an associate route exists for those without it) |
| GRC and audit | CISA, CRISC, ISO 27001 Lead Implementer or Auditor | Valued in assurance and consulting |

## Security+ SY0-801

CompTIA launched the new **Security+ SY0-801** exam on **17 November 2026**. It has up to 90 questions in 90 minutes, and the passing score is 750 on a 100–900 scale. The English version of the previous exam (SY0-701) retires on 11 June 2027. Its domains and weights:

| Domain | Weight |
|---|---|
| General Security Concepts | 16% |
| Threats, Vulnerabilities, and Attacks | 24% |
| Security Architecture | 19% |
| Security Operations | 27% |
| Security Program Management and Oversight | 14% |

## Choosing well

- **Match the role**: SOC → Security+, then CySA+ or a blue-team practical; pentesting → a practical offensive exam; cloud → the provider you use; management → CISSP or CISM once you have the experience.
- **Prefer practical exams** when you can: they prove you can do the work.
- **Check job adverts** in your area to see what's actually asked for.
- **Budget for renewals**: most certifications need continuing education and annual fees.
- **Study by weight**: put your hours where the exam's marks are.

:::exercise
id: study-hours
title: Allocate study hours by exam weight
--- prompt
Write `allocate(total_hours, weights)` that splits a whole number of study hours across exam domains in proportion to their weights (percentages that sum to 100), returning a dict of whole hours that **sums exactly to `total_hours`**. Use the largest remainder method: give each domain the floor of its exact share, then hand the leftover hours one at a time to the domains with the largest remainders (ties go to the domain listed first). Weights are whole numbers.
--- starter
def allocate(total_hours: int, weights: dict) -> dict:
    pass
--- solution
def allocate(total_hours: int, weights: dict) -> dict:
    total_w = sum(weights.values())
    hours, remainder = {}, {}
    for d, w in weights.items():
        hours[d], remainder[d] = divmod(total_hours * w, total_w)
    leftover = total_hours - sum(hours.values())
    order = sorted(weights, key=lambda d: -remainder[d])
    for d in order[:leftover]:
        hours[d] += 1
    return hours
--- tests
sy0_801 = {"General Security Concepts": 16, "Threats, Vulnerabilities, and Attacks": 24, "Security Architecture": 19, "Security Operations": 27, "Security Program Management and Oversight": 14}
plan = allocate(60, sy0_801)
assert sum(plan.values()) == 60, "Every hour is allocated"
assert plan == {"General Security Concepts": 10, "Threats, Vulnerabilities, and Attacks": 15, "Security Architecture": 11, "Security Operations": 16, "Security Program Management and Oversight": 8}, "The largest remainder (0.6) gets an hour, then the first of the tied 0.4s"
assert allocate(100, sy0_801) == sy0_801, "100 hours matches the percentages exactly"
assert allocate(3, {"a": 1, "b": 1, "c": 1}) == {"a": 1, "b": 1, "c": 1}
assert allocate(2, {"a": 1, "b": 1, "c": 1}) == {"a": 1, "b": 1, "c": 0}, "Ties go to the earlier domain"
--- hint
Use integer arithmetic to avoid rounding surprises: `divmod(total_hours * w, total_weight)` gives each domain's whole hours and remainder. Sort domains by remainder, largest first (Python's sort is stable, so ties keep their original order), and add one hour to the first `leftover` of them.
:::

:::quiz
Q: Which Security+ SY0-801 domain carries the most weight?
+ Security Operations (27%)
- General Security Concepts (16%)
- Security Architecture (19%)
- Security Program Management and Oversight (14%)
E: Threats, Vulnerabilities, and Attacks is next at 24%.

Q: Why do technical hiring managers value practical exams such as OSCP?
+ Candidates must actually compromise systems under time pressure, which demonstrates skill
- They're the cheapest
- They're multiple choice
- They never expire
E: Practical exams are closer to the real work.

Q: What does CISSP require before full certification?
+ Five years of relevant paid work experience (with an associate route for those without it)
- A computer science degree
- A security clearance
- Nothing beyond passing the exam
E: Without the experience, you can become an Associate of ISC2 after passing.
:::
