---
id: threat-intelligence
title: Cyber Threat Intelligence
summary: Turning information about adversaries into decisions: the intelligence cycle, strategic to technical levels, the Diamond Model, STIX and TLP, source grading, and the limits of indicator feeds.
minutes: 20
xp: 140
tags: threat intelligence, cti, diamond model, tlp, stix, analysis
---

**Threat intelligence** is analysed information about adversaries (who they are, what they want, how they operate) that helps someone make a better decision. The last part matters most: intelligence that nobody acts on is just trivia.

## Levels of intelligence

| Level | Audience | Example |
|---|---|---|
| **Strategic** | Executives, boards | "Ransomware groups are increasingly targeting manufacturers in our region through edge devices" |
| **Operational** | Security leadership, IR | "This group's campaigns start with VPN exploits and reach domain admin within 48 hours" |
| **Tactical** | SOC, detection engineers | The group's TTPs mapped to ATT&CK, and detections for them |
| **Technical** | Tools | Indicators: hashes, domains, IP addresses |

## The intelligence cycle

1. **Direction**: what decisions need support? (Priority intelligence requirements.)
2. **Collection**: internal incidents, open sources, ISACs, government advisories, vendor reports, commercial feeds, closed communities.
3. **Processing**: normalise, deduplicate, translate.
4. **Analysis**: connect, assess, and say how confident you are.
5. **Dissemination**: the right format for each audience.
6. **Feedback**: did it help? Adjust the requirements.

## Models and standards

- The **Diamond Model** links four features of every intrusion: **adversary, capability, infrastructure, victim**. Pivoting between them (this malware also used that server, which also hosted this other domain) is how analysts expand what they know.
- **ATT&CK** describes behaviour; the **kill chain** describes the stages of an intrusion.
- **STIX 2.1** is a standard format for intelligence objects (indicators, malware, threat actors, relationships); **TAXII** transports it.
- The **Traffic Light Protocol (TLP 2.0)** marks how far information may be shared: **TLP:RED** (named recipients only), **TLP:AMBER+STRICT** (the recipient's organisation only), **TLP:AMBER** (the organisation and its clients, on a need-to-know basis), **TLP:GREEN** (the wider community, but not public channels) and **TLP:CLEAR** (no restrictions).

## Analytic rigour

- Grade sources and information separately: the **Admiralty system** rates source reliability (A–F) and information credibility (1–6).
- Use **estimative language** consistently ("likely", "almost certainly") and state confidence.
- Watch for **cognitive biases**: confirmation bias, anchoring on the first hypothesis, mirror imaging.
- **Attribution** is hard and often unnecessary for defence. Knowing *how* an adversary operates usually matters more than *who* they are.
- Indicator feeds without context or expiry create noise: IPs get reassigned, domains get sinkholed, and yesterday's C2 server is tomorrow's innocent web host.

:::exercise
id: tlp-and-iocs
title: Handle intelligence correctly
--- prompt
Write `may_share(tlp, audience)` implementing TLP 2.0. Audiences, from narrowest to widest: `"named"`, `"organisation"`, `"clients"`, `"community"`, `"public"`. The widest audience allowed is `named` for `RED`, `organisation` for `AMBER+STRICT`, `clients` for `AMBER`, `community` for `GREEN` and `public` for `CLEAR`. Then write `active_indicators(indicators, today, max_age_days, min_confidence)` returning the sorted, de-duplicated `value`s of indicators whose `last_seen` (ISO date) is at most `max_age_days` before `today` and whose `confidence` is at least `min_confidence`.
--- starter
from datetime import date

def may_share(tlp: str, audience: str) -> bool:
    pass

def active_indicators(indicators: list, today: str, max_age_days: int, min_confidence: int) -> list:
    pass
--- solution
from datetime import date

ORDER = ["named", "organisation", "clients", "community", "public"]
WIDEST = {"RED": "named", "AMBER+STRICT": "organisation", "AMBER": "clients", "GREEN": "community", "CLEAR": "public"}

def may_share(tlp: str, audience: str) -> bool:
    return ORDER.index(audience) <= ORDER.index(WIDEST[tlp])

def active_indicators(indicators: list, today: str, max_age_days: int, min_confidence: int) -> list:
    now = date.fromisoformat(today)
    keep = {i["value"] for i in indicators if (now - date.fromisoformat(i["last_seen"])).days <= max_age_days and i["confidence"] >= min_confidence}
    return sorted(keep)
--- tests
assert may_share("CLEAR", "public")
assert may_share("GREEN", "community") and not may_share("GREEN", "public"), "GREEN stays out of public channels"
assert may_share("AMBER", "clients") and not may_share("AMBER+STRICT", "clients"), "STRICT means your organisation only"
assert may_share("RED", "named") and not may_share("RED", "organisation"), "RED is for named recipients only"
iocs = [
    {"value": "203.0.113.12", "last_seen": "2026-11-28", "confidence": 90},
    {"value": "203.0.113.12", "last_seen": "2026-11-29", "confidence": 85},
    {"value": "cdn-update.example", "last_seen": "2026-06-01", "confidence": 95},
    {"value": "198.51.100.77", "last_seen": "2026-11-30", "confidence": 30},
    {"value": "lkd-loader.sha256.9f86d0", "last_seen": "2026-10-15", "confidence": 70},
]
assert active_indicators(iocs, "2026-12-01", 60, 50) == ["203.0.113.12", "lkd-loader.sha256.9f86d0"], "Old and low-confidence indicators age out; duplicates collapse"
--- hint
Compare positions in the ordered audience list. For indicators, keep a set of values that pass both the age and the confidence tests.
:::

:::quiz
Q: A report is marked TLP:AMBER+STRICT. Who may you share it with?
+ People in your own organisation, on a need-to-know basis
- Your clients
- Your industry ISAC
- Anyone
E: AMBER allows clients too; AMBER+STRICT doesn't.

Q: Which Diamond Model feature does a C2 server belong to?
+ Infrastructure
- Capability
- Victim
- Adversary
E: Capability is the malware or exploit; infrastructure is what delivers and controls it.

Q: Why should IP-address indicators expire?
+ IPs are reassigned and reused, so old indicators cause false positives against innocent hosts
- STIX requires it
- They're encrypted
- IP addresses never change
E: Indicators decay; attach dates, context and confidence.
:::
