---
id: running-vuln-management
title: Running a Vulnerability Management Program
summary: Asset inventory, scanning, remediation SLAs, exceptions and the metrics that show whether the program actually works.
minutes: 16
xp: 90
tags: vulnerability management, patching, slas, metrics
---

Finding vulnerabilities is the easy part. The hard part is getting thousands of them fixed by other teams, on systems you don't own, without breaking the business. That's what a vulnerability management (VM) program is for.

## The cycle

1. **Know what you have.** You can't protect what you don't know about. Combine sources (cloud APIs, endpoint agents, network discovery, CMDB) into an asset inventory with owners and criticality.
2. **Discover vulnerabilities.** Authenticated scans (with credentials) see installed software versions and find far more than unauthenticated ones. Add agent-based scanning, container image scanning, cloud configuration scanning and software composition analysis for code dependencies.
3. **Prioritise** (previous lesson).
4. **Remediate**: patch, upgrade, reconfigure, or apply a mitigation. Route work to the owning team in their own ticketing system.
5. **Verify** with a rescan, and **report**.

## SLAs and exceptions

Most programs set **remediation SLAs** by priority, for example critical in 15 days, high in 30, medium in 90, low in 180. Exploited-in-the-wild issues on exposed systems often get days or hours.

When a fix isn't possible in time (a vendor hasn't released a patch, a legacy system can't be updated), the owner requests an **exception**: a documented **risk acceptance**, signed off at the right level, with compensating controls and an expiry date. Exceptions without expiry dates become permanent holes.

## Metrics that mean something

- **Coverage**: what share of assets is actually scanned?
- **Mean time to remediate (MTTR)**, by priority.
- **SLA compliance**: what share were fixed in time, and how many are overdue?
- **Exposure trends**: KEV-listed vulnerabilities open on internet-facing systems, over time.

Raw counts ("we have 48,000 vulnerabilities") are almost meaningless on their own; trends in the riskiest slice are what leadership needs.

:::callout tip Work with IT, not against it
VM succeeds through relationships. Fix the noisiest root causes (an outdated base image, a missing patch policy) rather than filing ten thousand tickets, give teams dashboards they can self-serve, and celebrate burned-down backlogs.
:::

:::exercise
id: sla-breaches
title: Find overdue findings
--- prompt
Findings are dicts with `id`, `severity` (`critical`, `high`, `medium` or `low`), `found` (ISO date `YYYY-MM-DD`) and `fixed` (an ISO date, or `None` if still open). Using `SLA_DAYS`, write `overdue(findings, today)` that returns a list of `(id, days_overdue)` for **open** findings whose age in days exceeds their SLA, sorted by days overdue (most first), then id.
--- starter
from datetime import date

SLA_DAYS = {"critical": 15, "high": 30, "medium": 90, "low": 180}

def overdue(findings: list, today: str) -> list:
    pass
--- solution
from datetime import date

SLA_DAYS = {"critical": 15, "high": 30, "medium": 90, "low": 180}

def overdue(findings: list, today: str) -> list:
    now = date.fromisoformat(today)
    out = []
    for f in findings:
        if f["fixed"] is not None:
            continue
        late = (now - date.fromisoformat(f["found"])).days - SLA_DAYS[f["severity"]]
        if late > 0:
            out.append((f["id"], late))
    return sorted(out, key=lambda x: (-x[1], x[0]))
--- tests
fs = [
    {"id": "VM-101", "severity": "critical", "found": "2026-11-01", "fixed": None},
    {"id": "VM-102", "severity": "critical", "found": "2026-11-20", "fixed": None},
    {"id": "VM-103", "severity": "high", "found": "2026-09-15", "fixed": "2026-10-01"},
    {"id": "VM-104", "severity": "medium", "found": "2026-08-01", "fixed": None},
    {"id": "VM-105", "severity": "low", "found": "2026-06-04", "fixed": None},
    {"id": "VM-106", "severity": "high", "found": "2026-10-17", "fixed": None},
]
assert overdue(fs, "2026-12-01") == [("VM-104", 32), ("VM-101", 15), ("VM-106", 15)], "Most overdue first; ties broken by id"
assert overdue([f for f in fs if f["found"] <= "2026-10-30"], "2026-10-30") == [], "On 30 October nothing has passed its SLA yet"
assert ("VM-105", 1) in overdue(fs, "2026-12-02"), "The low finding passes its 180 days on 2 December"
--- hint
Age is `(today - found).days`. Overdue means age minus the SLA is greater than zero. Skip anything with a `fixed` date.
:::

:::quiz
Q: Why do authenticated scans find more than unauthenticated ones?
+ With credentials the scanner can read installed software versions and configuration instead of guessing from the outside
- They scan faster
- They use exploits
- They ignore firewalls
E: From outside you only see exposed services; inside, you see every outdated package.

Q: What should every risk-acceptance exception have?
+ An owner, an approver at the right level, compensating controls and an expiry date
- Only a ticket number
- Nothing, if the system is old
- A CVSS score above 9
E: Expiry dates force a re-decision; without them exceptions become permanent.

Q: Which metric best tells leadership whether exposure is improving?
+ The trend of known-exploited vulnerabilities open on internet-facing systems
- The total number of vulnerabilities found
- The number of scans run
- The number of tickets filed
E: Focus on the riskiest slice and how it changes over time.
:::
