---
id: secure-sdlc
title: The Secure Development Lifecycle
summary: Building security into every stage of software delivery (requirements, design, code, test, release and response), and the frameworks that measure it.
minutes: 17
xp: 100
tags: appsec, sdlc, ssdf, secure by design, devsecops
---

Bugs are cheapest to fix before they exist. A **secure software development lifecycle (SSDLC)** puts security activities into each stage of building software, instead of a penetration test the week before launch that finds problems nobody has time to fix.

## Security at every stage

| Stage | Activities |
|---|---|
| Requirements | Security and privacy requirements; abuse cases ("as an attacker, I want to…") |
| Design | Threat modeling; secure design patterns; choosing safe frameworks and languages |
| Implementation | Secure coding standards; code review; IDE linters; secrets kept out of code |
| Verification | SAST, dependency scanning (SCA), secrets scanning, DAST, fuzzing, pentests for risky changes |
| Release | Signed builds, SBOMs, hardened configuration, security sign-off for high-risk changes |
| Response | A vulnerability disclosure policy, a product security incident response team (PSIRT), fixing whole bug classes |

**Security champions** (developers in each team with extra training and a direct line to the AppSec team) scale this far better than a central team reviewing everything.

## Frameworks

- **NIST SSDF** (SP 800-218): practices grouped as Prepare the Organization, Protect the Software, Produce Well-Secured Software and Respond to Vulnerabilities. Software sold to the US government must attest to it.
- **OWASP SAMM**: a maturity model to measure and plan an AppSec program.
- **CISA Secure by Design**: pushes vendors to own security outcomes for customers: MFA and no default passwords out of the box, eliminating whole vulnerability classes (such as SQL injection and memory-safety bugs), and publishing CVEs with root-cause CWEs.

:::callout key Eliminate classes, not instances
Fixing one SQL injection is good; making it impossible by giving developers a database layer that only accepts parameters is far better. The best AppSec teams invest in **paved roads**: secure-by-default frameworks, libraries and templates that make the right thing the easy thing.
:::

## Gates without gridlock

Security checks in CI/CD can block a release, but noisy blocking gates get switched off. Common practice: block only on new, high-confidence, high-severity findings (and any leaked secret), track existing findings separately as a **baseline**, and allow time-limited, documented suppressions.

:::exercise
id: ci-gate
title: A CI security gate
--- prompt
Findings are dicts with `id`, `rule`, `severity` (`critical`, `high`, `medium`, `low`) and `kind` (`sast`, `sca` or `secret`). Write `gate(findings, baseline, suppressions, today)` returning `(passed, blocking)` where `blocking` is the sorted list of ids that fail the build:

- any `secret` finding blocks, always;
- other findings block if they're `critical` or `high` **and** their id isn't in `baseline`;
- a finding whose id is in `suppressions` (a dict of id → expiry date `YYYY-MM-DD`) doesn't block while `today` is on or before the expiry. Secrets can't be suppressed.

`passed` is `True` when nothing blocks.
--- starter
def gate(findings: list, baseline: set, suppressions: dict, today: str) -> tuple:
    pass
--- solution
def gate(findings: list, baseline: set, suppressions: dict, today: str) -> tuple:
    blocking = []
    for f in findings:
        if f["kind"] == "secret":
            blocking.append(f["id"])
            continue
        if f["severity"] not in ("critical", "high") or f["id"] in baseline:
            continue
        expiry = suppressions.get(f["id"])
        if expiry is not None and today <= expiry:
            continue
        blocking.append(f["id"])
    blocking.sort()
    return (len(blocking) == 0, blocking)
--- tests
fs = [
    {"id": "F1", "rule": "sql-injection", "severity": "critical", "kind": "sast"},
    {"id": "F2", "rule": "old-lodash", "severity": "high", "kind": "sca"},
    {"id": "F3", "rule": "weak-hash", "severity": "medium", "kind": "sast"},
    {"id": "F4", "rule": "aws-access-key", "severity": "high", "kind": "secret"},
    {"id": "F5", "rule": "ssrf", "severity": "high", "kind": "sast"},
]
ok, blocking = gate(fs, {"F2"}, {"F5": "2026-12-15", "F4": "2027-01-01"}, "2026-12-01")
assert not ok and blocking == ["F1", "F4"], "New critical blocks; baselined and suppressed don't; secrets always do"
ok, blocking = gate(fs, {"F2"}, {"F5": "2026-12-15"}, "2026-12-16")
assert blocking == ["F1", "F4", "F5"], "An expired suppression blocks again"
assert gate([fs[2]], set(), {}, "2026-12-01") == (True, []), "Mediums don't block"
--- hint
Handle secrets first (always blocking), then skip anything that isn't critical/high or is in the baseline, then skip suppressions that haven't expired. ISO dates compare correctly as strings.
:::

:::quiz
Q: In which stage is threat modeling most valuable?
+ Design, before the code is written
- After release
- Only during a penetration test
- During incident response
E: Design flaws are cheapest to fix before they're built.

Q: Why do mature AppSec teams build "paved roads"?
+ Secure-by-default frameworks remove whole classes of bugs and make the secure way the easy way
- To slow developers down
- To replace code review entirely
- To avoid writing tests
E: Eliminating classes beats fixing instances one by one.

Q: Why shouldn't every scanner finding block the build?
+ Noisy gates get bypassed or switched off; block on high-confidence, high-severity, new findings and track the rest
- Scanners are always wrong
- Security doesn't matter in CI
- Builds should never fail
E: A gate developers trust is worth more than a strict one they disable.
:::
