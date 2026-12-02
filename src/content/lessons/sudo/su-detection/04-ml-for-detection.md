---
id: ml-for-detection
title: Machine Learning for Detection
summary: Where ML genuinely helps defenders, why labels, base rates and drift make it hard, beacon detection with statistics, and how attackers evade models.
minutes: 19
xp: 110
tags: machine learning, anomaly detection, beaconing, detection, ai
---

Machine learning has been part of security products for years: spam filters, malware classifiers, user-behaviour analytics. It's powerful where data is huge and patterns are subtle, and it fails in characteristic ways that every detection engineer should recognise.

## Where ML helps

- **Classification at scale**: spam and phishing, malicious files and URLs, algorithmically generated (DGA) domains.
- **Baselining behaviour**: what's normal for this user, host or service account, and what isn't (UEBA).
- **Spotting regularity humans miss**, such as malware **beaconing** to its command-and-control server.
- **Language models** now summarise alerts, explain scripts, draft queries and triage (see the AI security module), with their own new risks.

## Why it's hard in security

- **Labels are scarce**: confirmed attacks are rare and often unlabelled, so supervised models have little to learn from.
- **Base rates**: attacks are a tiny fraction of events, so modest false-positive rates swamp analysts (previous lessons).
- **Rare isn't malicious**: anomaly detectors find unusual things, and most unusual things are just unusual: the CFO's first trip abroad, a new backup job.
- **Drift**: networks, software and users change constantly, so yesterday's baseline goes stale.
- **Adversaries adapt**: attackers add jitter to beacons, mimic normal traffic, and probe models to find their blind spots.
- **Explainability**: an analyst needs to know *why* something scored high in order to investigate it.
- **Evaluation leakage**: splitting data randomly instead of by time lets a model "see the future" and look far better than it will in production.

## Beacon detection

Implants often check in on a timer. Even with some random **jitter**, their connection intervals are more regular than human browsing. A simple, explainable statistic is the **coefficient of variation** (standard deviation divided by mean) of the gaps between connections: near zero for a strict timer, large for humans.

:::widget beacon-detector
:::

:::exercise
id: beacon-cv
title: Score beacon-like connections
--- prompt
`conns` is a list of `(src, dst, t)` tuples (t in seconds, unordered). Write `beacons(conns, min_count, max_cv)` that groups connections by `(src, dst)`, sorts each group's times, computes the gaps between consecutive connections, and returns a sorted list of `(src, dst, cv)` for pairs with **at least `min_count` connections** whose coefficient of variation (population standard deviation of the gaps ÷ their mean) is **at most `max_cv`**. Round `cv` to 3 decimals.
--- starter
from statistics import mean, pstdev

def beacons(conns: list, min_count: int, max_cv: float) -> list:
    pass
--- solution
from statistics import mean, pstdev

def beacons(conns: list, min_count: int, max_cv: float) -> list:
    groups = {}
    for src, dst, t in conns:
        groups.setdefault((src, dst), []).append(t)
    out = []
    for (src, dst), times in groups.items():
        if len(times) < min_count:
            continue
        times.sort()
        gaps = [b - a for a, b in zip(times, times[1:])]
        m = mean(gaps)
        if m <= 0:
            continue
        cv = pstdev(gaps) / m
        if cv <= max_cv:
            out.append((src, dst, round(cv, 3)))
    return sorted(out)
--- tests
import random
rng = random.Random(7)
conns = [("10.0.0.23", "203.0.113.12", 60 * i + rng.uniform(-3, 3)) for i in range(40)]
t = 0.0
for _ in range(40):
    t += rng.expovariate(1 / 90)
    conns.append(("10.0.0.23", "198.51.100.20", t))
conns += [("10.0.0.31", "203.0.113.99", 300 * i) for i in range(4)]
rng.shuffle(conns)
found = beacons(conns, 6, 0.2)
assert [(s, d) for s, d, _ in found] == [("10.0.0.23", "203.0.113.12")], "Only the 60-second jittered beacon"
assert found[0][2] < 0.1, "Small jitter keeps the CV low"
assert beacons(conns, 3, 0.2)[0][:2] == ("10.0.0.23", "203.0.113.12") and ("10.0.0.31", "203.0.113.99", 0.0) in beacons(conns, 3, 0.2), "Lowering min_count includes the perfectly regular 4-connection pair"
--- hint
Group times in a dict keyed by `(src, dst)`, sort them, take differences of neighbours with `zip(times, times[1:])`, then `pstdev(gaps) / mean(gaps)`.
:::

:::quiz
Q: Why is "anomalous" not the same as "malicious"?
+ Many unusual events are benign, so anomaly detectors produce false positives unless combined with other context
- Attackers are never anomalous
- Anomalies are always malicious
- ML can't detect anomalies
E: Rare things happen all the time in large organisations.

Q: How do attackers try to evade beacon detection?
+ Adding random jitter to intervals and blending with normal traffic patterns
- Using HTTPS, which hides timing
- Beaconing every second
- Using IPv6
E: Jitter raises the coefficient of variation, though often not to human-like levels.

Q: Why should you split training and test data by time for detection models?
+ A random split lets the model learn from the "future", making results look better than real-world performance
- It makes training faster
- Time splits use less memory
- It doesn't matter
E: Production models only ever see the past.
:::
