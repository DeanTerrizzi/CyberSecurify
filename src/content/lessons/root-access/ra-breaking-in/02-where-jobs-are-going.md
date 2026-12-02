---
id: where-jobs-are-going
title: Where Security Jobs Are Going
summary: What the 2026 data says about hiring (fewer postings, a skills squeeze, the rise of AI security), how AI is reshaping each role, and how to read job-market numbers critically.
minutes: 17
xp: 90
tags: careers, job market, ai, trends, data literacy
---

The security job market changed sharply in 2025 and 2026. This lesson summarises what the best available data says, what it means for each path, and how to read such numbers without being misled. The **Job Market Radar** in the app holds the same data with sources, and is refreshed with every release.

## The headline numbers

- **Fewer postings.** US cybersecurity job postings from January to September 2026 were **26.4% lower** than in the same months of 2025 (235,786 versus 320,210), a four-year low, according to CyberSN's analysis.
- **A skills squeeze, not just a people shortage.** In the 2025 ISC2 Cybersecurity Workforce Study (16,029 respondents), **95%** of respondents reported at least one skills need on their team, and **59%** called their skills needs critical or significant, up from 44% a year earlier. **AI** (41%) and **cloud security** (36%) topped the list of skills needed.
- **AI security is the breakout specialty.** **AI Security Engineer** postings rose **268%** over the same period.
- **Some traditional roles shrank.** Postings for Penetration Testers fell 45.9%, Threat Hunters 40%, Insider Threat Analysts 55.6% and Cyber Risk Analysts 51.5%.
- **AI is showing up in job descriptions.** 32.7% of research-function postings and 23.3% of offensive-security postings now mention AI.
- **Remote work varies by function**: about 31% of GRC postings were remote, 25% in offensive security and 23% in product security.

## What's driving it

- **Budgets and consolidation**: tighter spending and tool consolidation mean fewer, broader roles.
- **Automation of routine work**: first-pass triage, report drafting and routine queries are increasingly done with AI tools, which mostly affects entry-level task mixes.
- **New attack surface**: every AI feature and agent a company ships needs threat modelling, testing and governance.
- **Regulation**: NIS2, DORA, the Cyber Resilience Act and SEC disclosure rules keep compliance and incident-readiness work coming.

## What it means for you

- Entry-level competition is real. **Evidence beats claims**: projects, write-ups, labs, CTF results.
- Skills employers say they lack (AI security, cloud, automation, investigation depth) are the safest bets.
- Learn to **work with and check AI tools** in whatever role you choose: supervising automation is becoming part of every job.
- Breadth plus one deep specialty beats breadth alone.

## Reading job-market numbers critically

- **Postings aren't hires.** They miss referrals, internal moves and contract work, and one posting can be advertised many times.
- **Check the geography and period.** These postings figures are for the United States.
- **Percentages of small numbers mislead.** A 268% rise from a small base is still a small number of jobs.
- **Surveys reflect who answered.** Look at the sample and the questions.
- **A drop isn't zero.** Penetration testers are still hired, just with more competition.

:::exercise
id: read-the-numbers
title: Check the numbers yourself
--- prompt
Write `pct_change(old, new)` returning the percentage change rounded to one decimal place, and `trend(old, new, threshold)` returning `"growing"`, `"shrinking"` or `"steady"` depending on whether the change is above `+threshold`%, below `-threshold`%, or in between.
--- starter
def pct_change(old: float, new: float) -> float:
    pass

def trend(old: float, new: float, threshold: float) -> str:
    pass
--- solution
def pct_change(old: float, new: float) -> float:
    return round((new - old) / old * 100, 1)

def trend(old: float, new: float, threshold: float) -> str:
    change = (new - old) / old * 100
    if change > threshold:
        return "growing"
    if change < -threshold:
        return "shrinking"
    return "steady"
--- tests
assert pct_change(320210, 235786) == -26.4, "CyberSN's headline figure checks out"
assert pct_change(100, 368) == 268.0
assert trend(320210, 235786, 5) == "shrinking"
assert trend(1000, 1030, 5) == "steady", "Small moves are noise"
assert trend(50, 184, 5) == "growing", "A big percentage from a small base"
--- hint
Percentage change is (new − old) / old × 100.
:::

:::quiz
Q: Which skills did teams in the 2025 ISC2 study most often say they need?
+ AI (41%) and cloud security (36%)
- COBOL and mainframes
- Physical security
- Social media marketing
E: Both are areas where demand outruns supply.

Q: AI Security Engineer postings grew 268%. What's a sensible caution when reading that?
+ Large percentage growth can start from a small base, so check absolute numbers too
- It means most security jobs are now AI jobs
- Percentages are always misleading
- It means the data is wrong
E: Percentages and absolute numbers tell different stories.

Q: Penetration Tester postings fell 45.9% in 2026. What follows?
+ Competition for those roles is stiffer, so stronger evidence and adjacent skills (AppSec, cloud) help
- Nobody hires penetration testers any more
- Pentesting is illegal now
- You should never learn offensive skills
E: A drop in postings isn't the end of a career path.
:::
