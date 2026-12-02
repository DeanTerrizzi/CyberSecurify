---
id: cves-and-scoring
title: CVEs, CWEs and CVSS
summary: How vulnerabilities get names, the weakness types behind them, and how CVSS scores severity, by hand and with the calculator.
minutes: 18
xp: 100
tags: cve, cwe, cvss, vulnerability management
---

Thousands of vulnerabilities are published every year. To manage them at all, the industry needs shared names, shared categories and a shared way to describe severity.

## CVE: a name for each vulnerability

A **CVE ID** (Common Vulnerabilities and Exposures), such as `CVE-2021-44228` (Log4Shell), is a unique name for one publicly disclosed vulnerability. IDs are assigned by **CVE Numbering Authorities (CNAs)**, mostly vendors and researchers, under a program run by MITRE with US government funding. In April 2025 that funding came within a day of lapsing, a reminder of how much global security depends on a few shared services.

The US **National Vulnerability Database (NVD)** adds analysis such as scores and affected product lists (CPEs). Since early 2024 it has struggled with a large backlog, so many teams now pull scores and details from vendors, CNAs and other databases too.

## CWE: the weakness behind it

**CWE** (Common Weakness Enumeration) classifies the underlying *type* of mistake: CWE-79 is cross-site scripting, CWE-89 SQL injection, CWE-787 out-of-bounds write. CVEs are instances; CWEs are categories. MITRE's yearly CWE Top 25 shows which mistakes cause the most damage, which is useful for deciding what developers should learn first.

## CVSS: describing severity

The **Common Vulnerability Scoring System** turns a vulnerability's characteristics into a 0–10 score. Version 3.1 is still what most advisories and scanners show; **CVSS v4.0** (published by FIRST in late 2023) refines it and is being adopted gradually. The 3.1 base metrics:

| Metric | Question | Values |
|---|---|---|
| Attack Vector (AV) | From where? | Network, Adjacent, Local, Physical |
| Attack Complexity (AC) | Special conditions needed? | Low, High |
| Privileges Required (PR) | Account needed first? | None, Low, High |
| User Interaction (UI) | Victim must do something? | None, Required |
| Scope (S) | Can it affect other components? | Unchanged, Changed |
| C / I / A | Impact on confidentiality, integrity, availability | High, Low, None |

Severity bands: 0.1–3.9 Low, 4.0–6.9 Medium, 7.0–8.9 High, 9.0–10.0 Critical.

:::widget cvss
:::

:::callout warning Severity is not risk
CVSS describes the vulnerability in general, not your situation. A 9.8 on an isolated lab machine can matter less than a 6.5 on your internet-facing login page that attackers are actively exploiting. The next lesson is about closing that gap.
:::

:::exercise
id: cvss-score
title: Compute a CVSS 3.1 base score
--- prompt
Finish `base_score(vector)` for vectors like `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`. The weights and the official `roundup` are provided. The CVSS 3.1 formula:

- ISS = 1 − (1 − C)(1 − I)(1 − A)
- Impact = 6.42 × ISS if scope is Unchanged; otherwise 7.52 × (ISS − 0.029) − 3.25 × (ISS − 0.02)^15
- Exploitability = 8.22 × AV × AC × PR × UI (PR uses the scope-changed weights when S:C)
- If Impact ≤ 0 the score is 0. Otherwise roundup(min(Impact + Exploitability, 10)) for Unchanged, or roundup(min(1.08 × (Impact + Exploitability), 10)) for Changed.
--- starter
import math

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

def roundup(x):
    i = round(x * 100000)
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0

def base_score(vector: str) -> float:
    pass
--- solution
import math

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

def roundup(x):
    i = round(x * 100000)
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0

def base_score(vector: str) -> float:
    m = dict(part.split(":") for part in vector.split("/")[1:])
    changed = m["S"] == "C"
    iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    pr = (PR_CHANGED if changed else PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]
    if impact <= 0:
        return 0.0
    total = 1.08 * (impact + exploitability) if changed else impact + exploitability
    return roundup(min(total, 10))
--- tests
assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0, "Log4Shell scores 10.0"
assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5, "Heartbleed scores 7.5"
assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1, "Typical reflected XSS scores 6.1"
assert base_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H") == 7.8, "Local privilege escalation scores 7.8"
assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8, "Unauthenticated remote code execution scores 9.8"
assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0, "No impact means a score of 0"
--- hint
Split the vector on `/`, skip the first part (`CVSS:3.1`), and split each remaining part on `:` into a dict. Then follow the formula line by line.
:::

:::quiz
Q: What is the difference between a CVE and a CWE?
+ A CVE names one specific vulnerability; a CWE names a type of weakness
- They're the same thing
- CWEs are only for hardware
- CVEs are scores and CWEs are names
E: CVE-2021-44228 is one vulnerability; CWE-502 (deserialization of untrusted data) and CWE-917 describe the weakness types behind it.

Q: A vulnerability needs a logged-in user to click a crafted link. Which CVSS 3.1 metrics reflect that?
+ Privileges Required: Low and User Interaction: Required
- Attack Vector: Physical
- Scope: Changed
- Attack Complexity: High
E: Needing an account raises PR; needing the victim to act sets UI to Required.

Q: Why isn't a CVSS base score enough to decide what to patch first?
+ It ignores whether the flaw is being exploited and how exposed and important your affected system is
- CVSS scores are random
- CVSS only applies to Linux
- High scores are always false positives
E: Severity describes the vulnerability in general; risk depends on threat and context.
:::
