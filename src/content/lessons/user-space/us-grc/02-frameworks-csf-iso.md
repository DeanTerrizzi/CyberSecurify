---
id: frameworks-csf-iso
title: Security Frameworks
summary: NIST CSF 2.0, ISO/IEC 27001, SOC 2, the CIS Controls and NIST SP 800-53, what each is for, and how one control can satisfy several.
minutes: 18
xp: 90
tags: grc, nist csf, iso 27001, soc 2, cis controls
---

Frameworks give organisations a structured way to build, measure and prove a security program. They overlap heavily; the skill is knowing which one answers which question, and mapping between them.

## NIST Cybersecurity Framework 2.0

Released in February 2024, **CSF 2.0** is voluntary and used worldwide, by organisations of every size. Its six **functions**:

- **Govern** (new in 2.0): strategy, roles, policy, oversight, and supply-chain risk management
- **Identify**: assets, risk assessment, improvement
- **Protect**: identity and access, training, data security, platform security, resilience of technology
- **Detect**: continuous monitoring and analysis of adverse events
- **Respond**: incident management, analysis, mitigation, reporting and communication
- **Recover**: restoring assets and operations, and communicating during recovery

Organisations describe their **current profile** and **target profile** and plan the gap between them.

:::widget csf-mapper
:::

## ISO/IEC 27001

An international standard for an **information security management system (ISMS)**: a managed cycle of risk assessment, controls, monitoring and improvement. It's **certifiable**: an accredited auditor checks you and issues a certificate, which customers (especially in Europe and Asia) often ask for. The 2022 edition's Annex A lists **93 controls** in four themes: organisational, people, physical and technological. ISO/IEC 27002 explains how to implement them.

## SOC 2

A US attestation (an auditor's report, not a certificate), based on the AICPA's Trust Services Criteria: security, plus optionally availability, processing integrity, confidentiality and privacy. A **Type I** report checks control design at a point in time; a **Type II** report checks the controls actually *operated* over a period, usually several months to a year. SaaS companies live by SOC 2 Type II reports, and so do the teams that review their vendors.

## CIS Controls and NIST SP 800-53

- The **CIS Critical Security Controls** (v8.1) are 18 prioritised, practical control areas. **Implementation Group 1** defines essential cyber hygiene for smaller organisations, which makes it a great starting checklist.
- **NIST SP 800-53 Rev. 5** is a large catalogue of controls used for US federal systems (and FedRAMP for cloud services). Detailed and demanding.

## One control, many frameworks

"Require phishing-resistant MFA for administrators" satisfies requirements in CSF (PR.AA), ISO 27001, SOC 2, CIS Controls and PCI DSS at once. Mature programs keep a **common control framework**: each control implemented and tested once, mapped to every framework that needs it, so audits reuse the same evidence.

:::exercise
id: csf-coverage
title: Score coverage by CSF function
--- prompt
Controls are dicts with `function` (`GV`, `ID`, `PR`, `DE`, `RS` or `RC`) and `status` (`implemented`, `partial` or `missing`). Write `coverage(controls)` returning `(scores, weakest)`: `scores` maps each function that appears to its coverage percentage rounded to one decimal place (implemented counts 1, partial 0.5, missing 0), and `weakest` is the function with the lowest score (ties: alphabetically first).
--- starter
def coverage(controls: list) -> tuple:
    pass
--- solution
def coverage(controls: list) -> tuple:
    points = {"implemented": 1.0, "partial": 0.5, "missing": 0.0}
    totals = {}
    for c in controls:
        got, n = totals.get(c["function"], (0.0, 0))
        totals[c["function"]] = (got + points[c["status"]], n + 1)
    scores = {f: round(100 * got / n, 1) for f, (got, n) in totals.items()}
    weakest = min(scores, key=lambda f: (scores[f], f))
    return scores, weakest
--- tests
controls = [
    {"function": "GV", "status": "partial"}, {"function": "GV", "status": "missing"},
    {"function": "ID", "status": "implemented"}, {"function": "ID", "status": "partial"},
    {"function": "PR", "status": "implemented"}, {"function": "PR", "status": "implemented"}, {"function": "PR", "status": "partial"},
    {"function": "DE", "status": "partial"}, {"function": "DE", "status": "missing"}, {"function": "DE", "status": "missing"},
    {"function": "RS", "status": "implemented"},
    {"function": "RC", "status": "missing"}, {"function": "RC", "status": "implemented"},
]
scores, weakest = coverage(controls)
assert scores == {"GV": 25.0, "ID": 75.0, "PR": 83.3, "DE": 16.7, "RS": 100.0, "RC": 50.0}, "Percentages per function"
assert weakest == "DE", "Detection is the biggest gap"
assert coverage([{"function": "RS", "status": "missing"}, {"function": "DE", "status": "missing"}])[1] == "DE", "Ties go to the alphabetically first function"
--- hint
Keep a running (points, count) pair per function, then convert to percentages. `min` with the key `(score, name)` handles ties.
:::

:::quiz
Q: Which function did NIST add in CSF 2.0?
+ Govern
- Recover
- Detect
- Identify
E: Govern covers strategy, roles, policy, oversight and supply-chain risk.

Q: A customer wants proof that a SaaS vendor's controls actually worked over the past year. What should they ask for?
+ A SOC 2 Type II report
- A SOC 2 Type I report
- The vendor's CSF profile
- A list of the vendor's firewalls
E: Type II covers operating effectiveness over a period; Type I only covers design at a point in time.

Q: What is the main difference between ISO/IEC 27001 and NIST CSF?
+ ISO 27001 specifies a certifiable management system; CSF is a voluntary framework of outcomes
- CSF is only for the US military
- ISO 27001 is only about encryption
- They are identical
E: You can be certified against ISO 27001; nobody is "CSF certified".
:::
