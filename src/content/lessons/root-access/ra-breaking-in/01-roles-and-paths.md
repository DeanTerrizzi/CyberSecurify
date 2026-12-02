---
id: roles-and-paths
title: Security Roles and Paths In
summary: What the main security jobs involve day to day, the skills each one hires on, the realistic routes in, and mapping your own gaps.
minutes: 16
xp: 80
tags: careers, roles, soc, security engineering, appsec, pentesting, grc
---

"Cybersecurity" covers jobs as different as auditing a supplier's controls and writing kernel exploits. Choosing a direction early lets you focus your learning and build the right evidence.

## The main role families

| Role | Day to day | Hires on | Start with |
|---|---|---|---|
| **SOC analyst / incident responder** | Triage alerts, investigate, respond, write up | Investigation, logs, networking, Windows and identity, calm under pressure | User Space: SOC, IR |
| **Security engineer** (cloud, infrastructure, detection) | Build and automate controls, pipelines and detections | Coding (Python), cloud IAM, infrastructure as code, Linux | Sudo: cloud, automation, detection |
| **AppSec / product security** | Threat models, code review, security tooling for developers | Real development skills, web and API security | User Space: web; Sudo: AppSec |
| **AI security** | Securing AI features and agents, red-teaming models, AI governance | AppSec and cloud foundations plus AI-specific attacks | Sudo: AI security |
| **Penetration tester / red team** | Authorised attacks and reports | Web, AD and cloud exploitation, reporting, persistence | User Space: pentesting; Ring 0 |
| **GRC / risk / privacy** | Risk assessments, audits, policies, third-party risk, regulation | Clear writing, frameworks, enough technical depth to judge controls | User Space: GRC |
| **Researcher** | Find new vulnerabilities and techniques, publish | Reverse engineering, fuzzing, deep systems knowledge | Ring 0 |

Many other paths branch from these: security architecture, identity engineering, threat intelligence, forensics, cryptography engineering, and eventually leadership.

## Realistic routes in

Most security professionals didn't start in security. Common routes:

- **From IT**: help desk → system or network administration → SOC or security engineering. Hands-on infrastructure experience is valuable on a security CV.
- **From software development**: into AppSec, product security, AI security or security engineering, often the fastest route because coding skill is scarce in security teams.
- **From audit, risk, law or compliance**: into GRC and privacy.
- **Straight into a junior role** from a degree, apprenticeship, military service or self-study. This works, but in 2026 entry-level openings are scarcer and competition is stiffer (see the next lesson), so evidence of practical skill matters more than ever.

No course or certificate guarantees a job. What consistently helps: demonstrable skills, visible work, adjacent experience and people who can vouch for you.

:::exercise
id: skills-gap
title: Map your skills gap
--- prompt
Write `gap(required, mine)`: `required` maps skills to the level a target role needs (1–5) and `mine` maps skills to your current level (missing skills are 0). Return a list of `(skill, shortfall)` for skills where you're below the requirement, sorted by shortfall (largest first), then skill name.
--- starter
def gap(required: dict, mine: dict) -> list:
    pass
--- solution
def gap(required: dict, mine: dict) -> list:
    out = [(skill, need - mine.get(skill, 0)) for skill, need in required.items() if mine.get(skill, 0) < need]
    return sorted(out, key=lambda x: (-x[1], x[0]))
--- tests
cloud_engineer = {"python": 4, "cloud iam": 4, "linux": 3, "infrastructure as code": 3, "networking": 3, "detection": 2}
me = {"python": 2, "linux": 4, "networking": 3, "windows": 4}
assert gap(cloud_engineer, me) == [("cloud iam", 4), ("infrastructure as code", 3), ("detection", 2), ("python", 2)], "Biggest gaps first, ties alphabetical"
assert gap({"linux": 2}, {"linux": 5}) == [], "No gap"
--- hint
Use `mine.get(skill, 0)` for skills you don't have yet, keep only positive shortfalls, and sort with the key `(-shortfall, skill)`.
:::

:::quiz
Q: Which route into security is often fastest for an experienced software developer?
+ AppSec, product security or security engineering, where coding skill is scarce
- Starting over as a tier-1 SOC analyst
- GRC auditing only
- There's no route without a security degree
E: Build on what you already do well.

Q: What does a GRC role most need besides framework knowledge?
+ Clear writing and enough technical depth to judge whether controls really work
- Exploit development
- Kernel programming
- Malware reverse engineering
E: Technical fluency separates strong GRC candidates.

Q: What is the honest answer to "will this certificate get me a job?"
+ No single course or certificate guarantees a job; demonstrable skills, visible work and adjacent experience improve your odds
- Yes, always
- Only if it's expensive
- Certificates don't matter at all
E: Credentials help get past filters; evidence of skill gets offers.
:::
