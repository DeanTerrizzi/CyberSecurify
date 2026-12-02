---
id: hypothesis-hunting
title: Hypothesis-Driven Threat Hunting
summary: Proactively searching for attackers who evaded detection: forming hypotheses from intelligence and ATT&CK, data-driven stacking and baselines, the PEAK framework, and turning hunts into detections.
minutes: 20
xp: 140
tags: threat hunting, hypothesis, stacking, peak, detection
---

Detections catch what someone anticipated. **Threat hunting** is the proactive, human-led search for activity that slipped past them: assume compromise, then go looking. Successful hunts end in one of three outcomes, all of them valuable: an incident found, a new or improved detection, or a visibility gap identified and fixed.

## Kinds of hunts

- **Hypothesis-driven**: based on intelligence or ATT&CK. "Ransomware groups targeting our sector use remote management tools for persistence. If that's happened here, we'll see RMM software installed outside IT's standard list."
- **Intelligence-driven**: sweeping for indicators or behaviours from a fresh report.
- **Data-driven (analytics)**: looking for outliers without a specific threat in mind: rare parent-child process pairs, first-seen binaries, unusual login times.
- **Entity-driven**: focusing on the crown jewels and the accounts and systems around them.

## A good hypothesis

It's **specific, testable and tied to data**:

- Weak: "Attackers might be in our network."
- Strong: "An attacker with domain user access may have Kerberoasted service accounts; we'd see one account requesting RC4 service tickets for many SPNs in a short window (4769 events)."

## Process

Frameworks such as **PEAK** (Prepare, Execute, Act with Knowledge, published by Splunk's SURGe team in 2023) structure hunts:

1. **Prepare**: choose the topic, write the hypothesis, check the data exists and is good enough.
2. **Execute**: query, filter, pivot, enrich; separate the benign from the suspicious; escalate anything real immediately.
3. **Act**: document what you did and found, turn reliable patterns into **detections**, and file the visibility gaps.

## Stacking: the hunter's favourite technique

**Stacking** (least-frequency-of-occurrence analysis) counts how often each value appears across the environment. In a fleet of 5,000 laptops, an autorun entry present on 4,987 machines is the standard build; one present on **two** machines deserves a look. The same works for services, scheduled tasks, parent-child process pairs, user agents and DNS domains.

:::exercise
id: stack-rare
title: Stack autoruns across the fleet
--- prompt
`records` are dicts like `{"host": ..., "name": ..., "path": ...}` describing autorun entries collected from many machines. Write `rare(records, key, max_hosts)` returning a list of `(value, hosts)` for every value of `records[key]` found on **at most `max_hosts` distinct hosts**, where `hosts` is the sorted list of those hosts. Sort the result by number of hosts (fewest first), then by value.
--- starter
def rare(records: list, key: str, max_hosts: int) -> list:
    pass
--- solution
def rare(records: list, key: str, max_hosts: int) -> list:
    seen = {}
    for r in records:
        seen.setdefault(r[key], set()).add(r["host"])
    out = [(value, sorted(hosts)) for value, hosts in seen.items() if len(hosts) <= max_hosts]
    return sorted(out, key=lambda x: (len(x[1]), x[0]))
--- tests
recs = []
for i in range(200):
    h = f"ws-{i:03d}"
    recs.append({"host": h, "name": "OneDrive", "path": r"C:\Program Files\Microsoft OneDrive\OneDrive.exe"})
    recs.append({"host": h, "name": "SecurityHealth", "path": r"C:\Windows\System32\SecurityHealthSystray.exe"})
recs.append({"host": "ws-017", "name": "Updater", "path": r"C:\Users\pat\AppData\Roaming\lkd\svchost.exe"})
recs.append({"host": "ws-142", "name": "Updater", "path": r"C:\Users\sam\AppData\Roaming\lkd\svchost.exe"})
recs.append({"host": "ws-142", "name": "Updater", "path": r"C:\Users\sam\AppData\Roaming\lkd\svchost.exe"})
recs.append({"host": "fin-ws-042", "name": "AnyDeskMSI", "path": r"C:\ProgramData\AnyDesk\AnyDesk.exe"})
by_name = rare(recs, "name", 3)
assert by_name == [("AnyDeskMSI", ["fin-ws-042"]), ("Updater", ["ws-017", "ws-142"])], "The rare entries stand out; duplicates on one host count once"
by_path = rare(recs, "path", 1)
assert [v for v, _ in by_path] == [r"C:\ProgramData\AnyDesk\AnyDesk.exe", r"C:\Users\pat\AppData\Roaming\lkd\svchost.exe", r"C:\Users\sam\AppData\Roaming\lkd\svchost.exe"], "Stacking by path splits the per-user copies"
--- hint
Map each value to a set of hosts, keep values whose set is small enough, then sort by `(len(hosts), value)`.
:::

:::quiz
Q: Which is the strongest hunting hypothesis?
+ "Attackers may use scheduled tasks created by Office processes for persistence; we'd see 4698 events whose creating process is winword.exe or excel.exe"
- "There might be hackers in the network"
- "Let's look at all the logs"
- "Our antivirus may be missing things"
E: Specific, testable and tied to a data source.

Q: A hunt finds nothing malicious. Was it wasted?
+ No: it can still produce a new detection, confirm a technique is covered, or reveal a data gap
- Yes, hunts must find attackers
- Yes, unless the CEO was notified
- It depends on the weather
E: Negative results with good documentation still improve defences.

Q: What does stacking look for?
+ Values that are rare across the environment, which often reveal anomalies hidden among standard configurations
- The most common values
- Encrypted traffic only
- Vulnerabilities
E: Least frequency of occurrence: the long tail is where outliers live.
:::
