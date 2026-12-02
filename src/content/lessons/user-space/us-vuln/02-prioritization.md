---
id: prioritization
title: What to Patch First
summary: Moving beyond CVSS with known-exploited lists, exploit prediction and decision trees, plus exposure and asset importance.
minutes: 16
xp: 90
tags: vulnerability management, kev, epss, ssvc, prioritization
---

A medium-sized company's scanners can report tens of thousands of open vulnerabilities. Nobody fixes them all at once, and patching strictly by CVSS score wastes effort: a large share of vulnerabilities rated High or Critical are never exploited in the wild, while some actively exploited ones score lower. Good prioritisation asks a different question: **which of these are attackers actually likely to use against us?**

## Signals that matter

- **Known exploitation**: CISA's **Known Exploited Vulnerabilities (KEV)** catalog lists vulnerabilities with reliable evidence of exploitation in the wild. US federal agencies must fix KEV entries by set deadlines; everyone else can use it as a free, high-signal list. Many vendors and threat-intel feeds publish their own exploitation lists too.
- **Exploit prediction**: FIRST's **EPSS** (Exploit Prediction Scoring System) estimates the probability that a vulnerability will be exploited in the next 30 days, updated daily from real-world data. An EPSS of 0.94 means very likely; 0.0004 means very unlikely.
- **Exposure**: is the vulnerable system reachable from the internet? From every laptop? Only from an isolated network?
- **Asset importance**: the domain controller, the payment system and the customer database matter more than a test VM.
- **Compensating controls**: a WAF rule, disabled feature or segmentation can lower urgency (but write down that you relied on them).

## Decision frameworks

CISA's **SSVC** (Stakeholder-Specific Vulnerability Categorization) replaces a single number with a decision tree: exploitation status, technical impact, whether it's automatable, and the mission and well-being impact lead to one of four actions: **Track**, **Track\***, **Attend** or **Act**. Whatever framework you use, write the rules down so decisions are consistent and defensible.

:::callout key Edge devices first
VPN gateways, firewalls, file-transfer servers and other internet-facing appliances have been among the most exploited targets of recent years, often within days of a disclosure. A KEV-listed flaw on an edge device is as urgent as it gets.
:::

:::exercise
id: prioritize-vulns
title: Build a patch queue
--- prompt
Each vulnerability is a dict with `id`, `cvss` (0–10), `epss` (0–1), `kev` (bool) and `internet_facing` (bool). Write `prioritize(vulns)` that returns the ids in fix order using these tiers:

1. In KEV **and** internet-facing
2. In KEV, or EPSS ≥ 0.5
3. CVSS ≥ 7.0 and EPSS ≥ 0.05
4. Everything else

Within a tier, sort by EPSS (highest first), then CVSS (highest first), then id (alphabetical).
--- starter
def prioritize(vulns: list) -> list:
    pass
--- solution
def prioritize(vulns: list) -> list:
    def tier(v):
        if v["kev"] and v["internet_facing"]:
            return 1
        if v["kev"] or v["epss"] >= 0.5:
            return 2
        if v["cvss"] >= 7.0 and v["epss"] >= 0.05:
            return 3
        return 4
    return [v["id"] for v in sorted(vulns, key=lambda v: (tier(v), -v["epss"], -v["cvss"], v["id"]))]
--- tests
vulns = [
    {"id": "CVE-A", "cvss": 9.8, "epss": 0.002, "kev": False, "internet_facing": True},
    {"id": "CVE-B", "cvss": 6.5, "epss": 0.91, "kev": True, "internet_facing": True},
    {"id": "CVE-C", "cvss": 7.5, "epss": 0.12, "kev": False, "internet_facing": False},
    {"id": "CVE-D", "cvss": 8.8, "epss": 0.40, "kev": True, "internet_facing": False},
    {"id": "CVE-E", "cvss": 5.3, "epss": 0.62, "kev": False, "internet_facing": False},
    {"id": "CVE-F", "cvss": 7.8, "epss": 0.12, "kev": False, "internet_facing": True},
    {"id": "CVE-G", "cvss": 4.3, "epss": 0.001, "kev": False, "internet_facing": False},
]
order = prioritize(vulns)
assert order[0] == "CVE-B", "A KEV-listed flaw on an internet-facing system comes first, despite CVSS 6.5"
assert order[1:3] == ["CVE-E", "CVE-D"], "Tier 2 sorted by EPSS"
assert order[3:5] == ["CVE-F", "CVE-C"], "Equal EPSS: higher CVSS first"
assert order[5:] == ["CVE-A", "CVE-G"], "The 9.8 with tiny EPSS lands in the last tier"
--- hint
Write a `tier(v)` helper, then sort with the key `(tier(v), -v["epss"], -v["cvss"], v["id"])`.
:::

:::quiz
Q: What does an EPSS score of 0.85 mean?
+ An estimated 85% probability of exploitation activity in the next 30 days
- The vulnerability is 85% severe
- 85% of systems are affected
- The CVSS score is 8.5
E: EPSS is a probability of exploitation, not a severity.

Q: Which vulnerability should usually be fixed first?
+ A KEV-listed flaw with CVSS 7.2 on an internet-facing VPN gateway
- A CVSS 9.8 flaw with no known exploitation on an isolated lab server
- A CVSS 5.0 flaw on a test VM
E: Known exploitation plus internet exposure beats a high score in isolation.

Q: Which are the four possible outcomes of CISA's SSVC decision tree?
+ Track, Track*, Attend, Act
- Low, Medium, High, Critical
- Accept, Avoid, Transfer, Mitigate
- Identify, Protect, Detect, Respond
E: SSVC produces actions, not scores.
:::
